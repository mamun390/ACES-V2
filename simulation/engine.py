"""Discrete-event simulation of a robot swarm running one security protocol profile.

Physical layer : IEEE 802.15.4 O-QPSK BER, log-distance path loss + shadowing, SINR with
                 every overlapping transmission, half duplex, Gilbert-Elliott burst loss.
MAC            : unslotted CSMA/CA (802.15.4 defaults), unicast with ACK and retries,
                 broadcast without ACK, drop-tail queue.
Security       : per-frame overhead and AEAD time from the profile, EDHOC handshakes as
                 real unicast frames with X25519 CPU time, level choice per message.
Attacks        : forged-frame injection (denial of sleep), jamming, downgrade attempts.
"""
import dataclasses
import heapq
import itertools
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field

import numpy as np

from protocol.threat import Evidence
from . import mobility, params as P, radio
from .protocols import LevelChooser, Profile


@dataclass
class Frame:
    src: int
    dst: int                 # -1 broadcast
    nbytes: int              # bytes on air (PHY + MAC + payload + security)
    sec_bytes: int
    app_bytes: int
    cls: int                 # 0 handshake, 1..3 message class, -1 forged
    level: int
    t_gen: float
    kind: str = "data"       # data | hs | forged
    hs: tuple = None         # (pair, step)
    retries: int = 0
    intended: np.ndarray = None
    start: float = 0.0
    end: float = 0.0


@dataclass
class Node:
    queue: deque = field(default_factory=deque)
    busy: bool = False
    nb: int = 0
    be: int = P.MIN_BE
    tx_time: float = 0.0
    rx_time: float = 0.0
    cpu_time: float = 0.0


class Simulation:
    def __init__(self, cfg: P.SimConfig, prof: Profile):
        self.cfg, self.prof = cfg, prof
        self.rng = np.random.default_rng(cfg.seed)
        self.n = cfg.n_robots
        self.na = cfg.n_attackers
        self.ple = cfg.path_loss_exp
        if cfg.pos_rate != 10.0:
            cfg.streams = tuple(dataclasses.replace(s, rate=cfg.pos_rate) if s.name == "GLOBAL_POSITION_INT" else s
                                for s in cfg.streams)
        self.R = radio.comm_range(100, n=self.ple)
        cfg.comm_range = self.R
        side = mobility.arena_side(self.n, self.R, cfg.mean_neighbours)
        self.mob = mobility.MODELS[cfg.mobility](self.n, side, cfg.speed, self.rng)
        self.att = mobility.RandomWaypoint(max(self.na, 1), side, (1.0, 3.0), self.rng)
        self.jammer = self.rng.random(2) * side
        self.nodes = [Node() for _ in range(self.n + self.na)]
        self.ge = radio.GilbertElliott(self.n + self.na, cfg.extra_loss, cfg.burst_len, self.rng)
        self.events, self.seq = [], itertools.count()
        self.now = 0.0
        self.active, self.recent = [], deque()
        self.pairs = {}                      # (a, b) -> {"state": none|pending|up, "t": time, "l3": bool}
        self.pending_crit = defaultdict(list)
        app_rate_bytes = sum(s.rate * s.size for s in cfg.streams)
        budget = app_rate_bytes * (cfg.duration + cfg.warmup)
        self.choosers = [LevelChooser(prof, budget, self.rng) for _ in range(self.n)]
        self.rx_window = np.zeros(self.n)
        self.fail_window = np.zeros(self.n)
        self.expected_rx = None
        self.m = Counter()
        self.lat = defaultdict(list)
        self.levels = defaultdict(Counter)
        self.tau_trace = []
        self._update_geometry()

    # ------------------------------------------------------------------ helpers
    def at(self, t, kind, *data):
        heapq.heappush(self.events, (t, next(self.seq), kind, data))

    def measuring(self):
        return self.now >= self.cfg.warmup

    def battery(self):
        frac = min(self.now / (self.cfg.duration + self.cfg.warmup), 1.0)
        return self.cfg.battery_start + (self.cfg.battery_end - self.cfg.battery_start) * frac

    def _update_geometry(self):
        pos = np.vstack([self.mob.pos, self.att.pos[: self.na]]) if self.na else self.mob.pos
        self.pos = pos
        d = np.linalg.norm(pos[:, None, :] - pos[None, :, :], axis=2)
        self.dist = d
        self.mean_rx_dbm = P.TX_POWER_DBM - radio.path_loss_db(d, self.ple)
        noise = np.full(len(pos), P.NOISE_FLOOR_DBM)
        if self.cfg.jam_rise_db > 0:
            inside = np.linalg.norm(pos - self.jammer, axis=1) < self.cfg.jam_radius
            noise[inside] += self.cfg.jam_rise_db
        self.noise_mw = radio.dbm_to_mw(noise)
        self.neigh = (d <= self.R) & ~np.eye(len(pos), dtype=bool)
        self.neigh[self.n:, :] = False
        self.neigh[:, self.n:] = False

    # ------------------------------------------------------------------ run
    def run(self):
        cfg = self.cfg
        end = cfg.warmup + cfg.duration
        for i in range(self.n):
            for k, s in enumerate(cfg.streams):
                self.at(self.rng.uniform(0, 1 / s.rate if not s.poisson else self.rng.exponential(1 / s.rate)),
                        "gen", i, k)
        self.at(0.0, "move")
        self.at(1.0, "tick")
        for a in range(self.na):
            if cfg.dos_rate > 0:
                self.at(self.rng.exponential(1 / cfg.dos_rate), "forge", self.n + a)
        while self.events:
            t, _, kind, data = heapq.heappop(self.events)
            if t > end:
                break
            self.now = t
            getattr(self, "ev_" + kind)(*data)
        return self.results()

    # ------------------------------------------------------------------ traffic
    def ev_gen(self, i, k):
        s = self.cfg.streams[k]
        nxt = self.rng.exponential(1 / s.rate) if s.poisson else 1 / s.rate
        self.at(self.now + nxt, "gen", i, k)
        ch = self.choosers[i]
        level = ch.choose(s.cls, self.battery(), self.now)
        if self.prof.adaptive == "qlearn":
            ch.learn(lambda st, a: -2.0 * max(st[0] + 1 - (a + 1), 0) - 0.5 * ((a + 1) > st[0] + 1))
        if self.measuring():
            self.levels[s.cls][level] += 1
            if level < s.cls:
                self.m["below_min_level_sent"] += 1
        dst = -1
        if s.unicast:
            nb = np.flatnonzero(self.neigh[i, : self.n])
            if nb.size == 0:
                return
            dst = int(self.rng.choice(nb))
        sec = self.prof.overhead[level]
        f = Frame(i, dst, P.PHY_OVERHEAD + P.MAC_OVERHEAD + s.size + sec, sec, s.size, s.cls, level, self.now)
        if dst >= 0:
            pair = (min(i, dst), max(i, dst))
            st = self.pairs.get(pair)
            if level == 3 and st is not None:
                st["l3"] = True
            if st is None or st["state"] != "up":
                self.pending_crit[pair].append(f)
                self.start_handshake(pair, initiator=i)
                return
        self.encrypt_and_queue(i, f)

    def encrypt_and_queue(self, i, f):
        t_enc = P.aead_time(self.prof.aead, f.app_bytes)
        self.nodes[i].cpu_time += t_enc
        if f.dst < 0:
            f.intended = np.flatnonzero(self.neigh[i, : self.n])
        else:
            f.intended = np.array([f.dst])
        if self.measuring():
            self.m[f"intended_{f.cls}"] += len(f.intended)
        self.at(self.now + t_enc, "enqueue", i, f)

    def ev_enqueue(self, i, f):
        node = self.nodes[i]
        if len(node.queue) >= P.QUEUE_LIMIT:
            self.m[f"drop_queue_{f.kind}"] += 1
            return
        node.queue.append(f)
        if not node.busy:
            self.start_csma(i)

    # ------------------------------------------------------------------ handshakes
    def start_handshake(self, pair, initiator):
        st = self.pairs.setdefault(pair, {"state": "none", "t": -1e9, "l3": False, "rekeying": False})
        if st["state"] == "pending" or st.get("rekeying"):
            return
        if st["state"] == "up":          # re-key: keep using the current session until the new one is ready
            st.update(rekeying=True, l3=False)
        else:
            st.update(state="pending", t=self.now, l3=False)
        resp = pair[1] if initiator == pair[0] else pair[0]
        self.m["hs_started"] += 1
        self.send_hs(pair, 0, initiator, resp, cpu_ops=1)

    def send_hs(self, pair, step, src, dst, cpu_ops):
        size = self.prof.handshake_bytes[step]
        t_cpu = cpu_ops * P.X25519_TIME
        self.nodes[src].cpu_time += t_cpu
        f = Frame(src, dst, P.PHY_OVERHEAD + P.MAC_OVERHEAD + size, size, 0, 0, 0, self.now,
                  kind="hs", hs=(pair, step, src, dst))
        f.intended = np.array([dst])
        self.m["hs_bytes"] += f.nbytes
        self.at(self.now + t_cpu, "enqueue", src, f)

    def hs_delivered(self, f):
        pair, step, src, dst = f.hs
        steps = len(self.prof.handshake_bytes)
        if step + 1 < steps:
            ops = 3 if step == 0 else 3
            self.send_hs(pair, step + 1, dst, src, cpu_ops=ops)
        else:
            self.nodes[dst].cpu_time += P.X25519_TIME
            self.at(self.now + P.X25519_TIME, "hs_done", pair)

    def ev_hs_done(self, pair):
        st = self.pairs[pair]
        st.update(state="up", t=self.now, l3=False, rekeying=False)
        self.m["hs_completed"] += 1
        for f in self.pending_crit.pop(pair, []):
            self.encrypt_and_queue(f.src, f)

    def hs_failed(self, f):
        pair = f.hs[0]
        st = self.pairs[pair]
        if st.get("rekeying"):
            st["rekeying"] = False       # old session stays valid; try again at the next check
        else:
            st["state"] = "none"
        self.m["hs_failed"] += 1
        if self.pending_crit.get(pair):
            self.at(self.now + 0.5, "retry_hs", pair, f.hs[2])

    def ev_retry_hs(self, pair, initiator):
        if self.pairs.get(pair, {}).get("state") != "up" and self.dist[pair] <= self.R:
            self.start_handshake(pair, initiator)
        else:
            for f in self.pending_crit.pop(pair, []):
                self.m["drop_no_session"] += 1
                if f.t_gen >= self.cfg.warmup:
                    self.m[f"intended_{f.cls}"] += 1

    # ------------------------------------------------------------------ MAC
    def start_csma(self, i):
        node = self.nodes[i]
        if not node.queue:
            node.busy = False
            return
        node.busy, node.nb, node.be = True, 0, P.MIN_BE
        self.backoff(i)

    def backoff(self, i):
        node = self.nodes[i]
        delay = self.rng.integers(0, 2 ** node.be) * P.UNIT_BACKOFF
        self.at(self.now + delay + P.CCA_TIME, "cca", i)

    def channel_busy(self, i):
        """CC2420 CCA mode 3: busy on a detectable 802.15.4 signal or on energy above the threshold."""
        srcs = [f.src for f in self.active if f.src != i]
        if not srcs:
            return False
        p = self.mean_rx_dbm[np.array(srcs, dtype=int), i]
        return bool(p.max() > P.SENSITIVITY_DBM or radio.mw_to_dbm(radio.dbm_to_mw(p).sum()) > P.CCA_THRESHOLD_DBM)

    def ev_cca(self, i):
        node = self.nodes[i]
        if self.channel_busy(i):
            node.nb += 1
            node.be = min(node.be + 1, P.MAX_BE)
            if node.nb > P.MAX_CSMA_BACKOFFS:
                f = node.queue.popleft()
                self.m[f"drop_cca_{f.kind}"] += 1
                if f.kind == "hs":
                    self.hs_failed(f)
                self.start_csma(i)
            else:
                self.backoff(i)
            return
        self.at(self.now + P.TURNAROUND, "tx_start", i)

    def ev_tx_start(self, i, f=None):
        node = self.nodes[i]
        f = f or node.queue[0]
        f.start = self.now
        f.end = self.now + f.nbytes * P.BYTE_TIME
        self.active.append(f)
        self.recent.append(f)
        node.tx_time += f.end - f.start
        if self.measuring() and i < self.n:
            self.m["airtime"] += f.end - f.start
            self.m[f"bytes_{f.kind}"] += f.nbytes
            self.m["sec_bytes"] += f.sec_bytes if f.kind == "data" else 0
            self.m["app_bytes"] += f.app_bytes
            self.m["frames"] += 1
        self.at(f.end, "tx_end", i, f)

    def receptions(self, f, receivers):
        """Return a boolean array: which receivers decode frame f."""
        if receivers.size == 0:
            return np.zeros(0, bool)
        sig_dbm = self.mean_rx_dbm[f.src, receivers] + self.rng.normal(0, P.SHADOWING_DB, receivers.size)
        interf = np.zeros(receivers.size)
        busy_rx = np.zeros(receivers.size, bool)
        for g in self.recent:
            if g is f or g.end <= f.start or g.start >= f.end:
                continue
            interf += radio.dbm_to_mw(self.mean_rx_dbm[g.src, receivers])
            busy_rx |= receivers == g.src
        sinr = radio.dbm_to_mw(sig_dbm) / (self.noise_mw[receivers] + interf)
        ok = self.rng.random(receivers.size) < radio.prr(sinr, f.nbytes)
        ok &= ~busy_rx
        ok &= ~self.ge.step(f.src, receivers)
        if self.measuring() and f.kind == "data":
            clean = radio.prr(radio.dbm_to_mw(sig_dbm) / self.noise_mw[receivers], f.nbytes) > 0.5
            self.m["collisions"] += int(((~ok) & clean & (interf > 0)).sum())
        return ok

    def ev_tx_end(self, i, f):
        self.active.remove(f)
        while self.recent and self.recent[0].end < self.now - 0.05:
            self.recent.popleft()
        # every robot in range spends receive time on the frame
        hear = np.flatnonzero(self.mean_rx_dbm[f.src, : self.n] > -95.0)
        hear = hear[hear != f.src]
        for j in hear:
            self.nodes[j].rx_time += f.end - f.start
        if f.kind == "forged":
            self.forged_received(f, hear)
            return
        ok = self.receptions(f, f.intended)
        node = self.nodes[i]
        if f.dst < 0:                                # broadcast: no ACK
            self.deliver(f, f.intended[ok])
            node.queue.popleft()
            self.start_csma(i)
            return
        if ok.size and ok[0]:                        # unicast delivered; ACK
            ack_ok = self.rng.random() < radio.mean_prr_at(self.dist[f.src, f.dst], P.ACK_BYTES, self.ple)
            self.deliver(f, f.intended)
            if ack_ok:
                node.queue.popleft()
                self.at(self.now + P.TURNAROUND + P.ACK_BYTES * P.BYTE_TIME, "next", i)
                return
        f.retries += 1
        if f.retries > P.MAX_FRAME_RETRIES:
            node.queue.popleft()
            self.m[f"drop_retry_{f.kind}"] += 1
            if f.kind == "hs":
                self.hs_failed(f)
            self.at(self.now + P.ACK_WAIT, "next", i)
        else:
            self.at(self.now + P.ACK_WAIT, "retry", i)

    def ev_next(self, i):
        self.start_csma(i)

    def ev_retry(self, i):
        node = self.nodes[i]
        node.nb, node.be = 0, P.MIN_BE
        self.backoff(i)

    def deliver(self, f, receivers):
        if f.kind == "hs":
            if f.dst in receivers and f.hs is not None and not getattr(f, "_done", False):
                f._done = True
                self.hs_delivered(f)
            return
        if f.dst >= 0:                               # unicast retransmission after a lost ACK
            if getattr(f, "_delivered", False):
                return
            f._delivered = True
        t_dec = P.aead_time(self.prof.aead, f.app_bytes)
        for j in receivers:
            self.nodes[j].cpu_time += t_dec
            if j < self.n:
                self.rx_window[j] += 1
        if not self.measuring() or f.t_gen < self.cfg.warmup:
            return
        self.m[f"delivered_{f.cls}"] += len(receivers)
        if len(receivers):
            lat = self.now + t_dec - f.t_gen
            self.lat[f.cls].append(lat)

    # ------------------------------------------------------------------ attacks
    def ev_forge(self, a):
        self.at(self.now + self.rng.exponential(1 / self.cfg.dos_rate), "forge", a)
        f = Frame(a, -1, P.PHY_OVERHEAD + P.MAC_OVERHEAD + 60, 0, 0, -1, 1, self.now, kind="forged")
        if self.measuring():
            self.m["forged_sent"] += 1
        self.ev_tx_start(a, f)          # attacker ignores CSMA

    def forged_received(self, f, hear):
        ok = self.receptions(f, hear)
        t_dec = P.aead_time(self.prof.aead, 60)
        for j in hear[ok]:
            self.nodes[j].cpu_time += t_dec          # passes early checks, fails AEAD
            self.fail_window[j] += 1
            self.rx_window[j] += 1
            if self.measuring():
                self.m["forged_rejected"] += 1

    # ------------------------------------------------------------------ periodic
    def ev_move(self):
        self.mob.step(mobility.DT)
        if self.na:
            self.att.step(mobility.DT)
        self._update_geometry()
        a, b = np.nonzero(np.triu(self.neigh[: self.n, : self.n]))
        for p in zip(a.tolist(), b.tolist()):
            st = self.pairs.get(p)
            if st is None:
                self.start_handshake(p, initiator=p[0])
            elif st["state"] == "up" and self.prof.rekey_l3 and st["l3"] and self.now - st["t"] >= 60.0:
                self.start_handshake(p, initiator=p[0])
        self.at(self.now + mobility.DT, "move")

    def ev_tick(self):
        """Once per second: threat evidence -> estimator, metrics sampling."""
        if self.expected_rx is None:
            self.expected_rx = np.maximum(self.rx_window, 1.0)
        for i, ch in enumerate(self.choosers):
            got = self.rx_window[i]
            ev = Evidence(aead_fail_rate=self.fail_window[i] / max(got, 1.0),
                          rx_rate_ratio=got / self.expected_rx[i])
            ch.threat.update(ev)
        self.expected_rx = 0.9 * self.expected_rx + 0.1 * np.maximum(self.rx_window - self.fail_window, 1.0)
        if self.measuring():
            self.tau_trace.append(float(np.mean([c.threat.tau for c in self.choosers])))
        self.rx_window[:] = 0
        self.fail_window[:] = 0
        self.at(self.now + 1.0, "tick")

    # ------------------------------------------------------------------ results
    def results(self):
        m, cfg = self.m, self.cfg
        dur = cfg.duration
        out = {"protocol": self.prof.name, "n": self.n, "seed": cfg.seed, "comm_range_m": self.R}
        for c in (1, 2, 3):
            inten = m[f"intended_{c}"]
            out[f"pdr_{c}"] = m[f"delivered_{c}"] / inten if inten else float("nan")
            lat = np.array(self.lat[c]) * 1e3
            out[f"lat_p50_ms_{c}"] = float(np.percentile(lat, 50)) if lat.size else float("nan")
            out[f"lat_p95_ms_{c}"] = float(np.percentile(lat, 95)) if lat.size else float("nan")
            tot = sum(self.levels[c].values())
            for l in (1, 2, 3):
                out[f"share_L{l}_cls{c}"] = self.levels[c][l] / tot if tot else 0.0
        delivered = sum(m[f"delivered_{c}"] for c in (1, 2, 3))
        out["airtime_per_robot_s_per_s"] = m["airtime"] / dur / self.n
        out["bytes_on_air_per_delivered"] = (m["bytes_data"] + m["bytes_hs"]) / max(delivered, 1)
        out["sec_bytes_per_delivered"] = (m["sec_bytes"] + m["bytes_hs"]) / max(delivered, 1)
        out["sec_share_of_bytes"] = (m["sec_bytes"] + m["bytes_hs"]) / max(m["bytes_data"] + m["bytes_hs"], 1)
        out["collisions_per_s"] = m["collisions"] / dur
        out["handshakes_per_robot_min"] = m["hs_completed"] / self.n / ((dur + cfg.warmup) / 60)
        out["hs_failed"] = m["hs_failed"]
        out["below_min_level_sent"] = m["below_min_level_sent"]
        out["forged_rejected"] = m["forged_rejected"]
        out["drops_queue"] = m["drop_queue_data"]
        out["drops_cca"] = m["drop_cca_data"]
        out["mean_tau"] = float(np.mean(self.tau_trace)) if self.tau_trace else 0.0
        out["level_switches"] = sum(c.switches for c in self.choosers)
        govs = [c.gov for c in self.choosers if c.gov is not None]
        out["escalation_requests"] = sum(c.esc_requests for c in self.choosers)
        out["escalations_granted"] = sum(g.granted for g in govs) if govs else out["escalation_requests"]
        out["escalations_denied_budget"] = sum(g.denied_budget for g in govs)
        out["escalations_denied_low_battery"] = sum(g.denied_low_battery for g in govs)
        out["lowbatt_noncritical_requests"] = sum(c.lowbatt_requests for c in self.choosers)
        out["lowbatt_noncritical_granted"] = sum(c.lowbatt_granted for c in self.choosers)
        out["budget_used_share"] = (sum(g.spent for g in govs) / sum(g.budget for g in govs)) if govs else float("nan")
        e_tx = sum(nd.tx_time for nd in self.nodes[: self.n]) * P.V_SUPPLY * P.I_TX
        e_rx = sum(nd.rx_time for nd in self.nodes[: self.n]) * P.V_SUPPLY * P.I_RX
        e_cpu = sum(nd.cpu_time for nd in self.nodes[: self.n]) * P.MCU_POWER
        out["energy_tx_J"], out["energy_rx_J"], out["energy_cpu_J"] = e_tx, e_rx, e_cpu
        out["energy_per_delivered_mJ"] = (e_tx + e_rx + e_cpu) / max(delivered, 1) * 1e3
        return out
