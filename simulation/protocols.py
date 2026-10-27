"""Protocol profiles compared in the simulation (proposal Section 6.5).

Each profile defines the security overhead per frame, the AEAD used (for CPU time), the
handshake pattern, and how a security level is chosen for each message.
"""
from dataclasses import dataclass, field

import numpy as np

from protocol import controller as ctl
from protocol.governor import LOW_BATTERY, Governor
from protocol.policy import MsgClass
from protocol.threat import ThreatEstimator

ACES_OVERHEAD = {3: 22, 2: 21, 1: 12}     # protocol/constants.py
PRIORITY = {1: 0.1, 2: 0.5, 3: 0.9}       # protocol/policy.py


@dataclass
class Profile:
    name: str
    overhead: dict                 # level -> security bytes per frame
    aead: str                      # key into params.AEAD_THROUGHPUT
    handshake_bytes: tuple         # handshake messages (bytes each)
    rekey_l3: bool                 # periodic fresh handshake (T3) while Level 3 is used
    adaptive: str = "none"         # none | aces | qlearn | fixed
    fixed_level: int = 3
    min_level_floor: bool = True   # sender raises to MinLevel(type)
    receiver_policy: bool = True   # receiver rejects type below MinLevel
    level_binding: bool = True     # level authenticated / per-level keys
    hysteresis: bool = True
    governor: bool = True
    extra: dict = field(default_factory=dict)


EDHOC = (37, 45, 19)

PROFILES = {
    "ACES-V2": Profile("ACES-V2", ACES_OVERHEAD, "ascon", EDHOC, True, adaptive="aces"),
    # B1: EDHOC + OSCORE (RFC 9528/8613): CoAP header 4 + OSCORE option (1 hdr + 1 flags + 2 PIV + 1 kid) + 8-byte tag
    "B1 EDHOC+OSCORE": Profile("B1 EDHOC+OSCORE", {1: 17, 2: 17, 3: 17}, "aesccm", EDHOC, False,
                               adaptive="fixed", fixed_level=3),
    # B2: X25519 + ChaCha20-Poly1305: key id 1 + explicit 12-byte nonce + 16-byte tag; 2-message DH exchange
    "B2 X25519+ChaCha20": Profile("B2 X25519+ChaCha20", {1: 29, 2: 29, 3: 29}, "chacha20poly1305", (50, 50), False,
                                  adaptive="fixed", fixed_level=3),
    # B3: ACES framing fixed at Level 3 (static maximum security)
    "B3 Static Ascon L3": Profile("B3 Static Ascon L3", ACES_OVERHEAD, "ascon", EDHOC, True,
                                  adaptive="fixed", fixed_level=3),
    # B4: Q-learning level selection in the style of Premakumari et al. (no MinLevel policy)
    "B4 Q-learning": Profile("B4 Q-learning", ACES_OVERHEAD, "ascon", EDHOC, True, adaptive="qlearn",
                             min_level_floor=False, receiver_policy=False),
    # ablations of ACES-V2
    "A1 no hysteresis": Profile("A1 no hysteresis", ACES_OVERHEAD, "ascon", EDHOC, True, adaptive="aces",
                                hysteresis=False),
    "A2 no receiver policy": Profile("A2 no receiver policy", ACES_OVERHEAD, "ascon", EDHOC, True,
                                     adaptive="aces", receiver_policy=False),
    "A3 no governor": Profile("A3 no governor", ACES_OVERHEAD, "ascon", EDHOC, True, adaptive="aces",
                              governor=False),
    "A4 fixed L2": Profile("A4 fixed L2", ACES_OVERHEAD, "ascon", EDHOC, True, adaptive="fixed", fixed_level=2),
    # fairness check for B4: the same Q-learning with the ACES-V2 MinLevel floor and receiver policy
    "B4F Q-learning + MinLevel": Profile("B4F Q-learning + MinLevel", ACES_OVERHEAD, "ascon", EDHOC, True,
                                         adaptive="qlearn"),
}
# governor budget sweep (S10): rho = share of the mission's application bytes that escalation may add
for _rho in (0.005, 0.01, 0.02, 0.04):
    _name = f"ACES-V2 rho={_rho * 100:g}%"
    PROFILES[_name] = Profile(_name, ACES_OVERHEAD, "ascon", EDHOC, True, adaptive="aces", extra={"rho": _rho})


class LevelChooser:
    """Per-robot level selection for one profile."""

    def __init__(self, prof: Profile, mission_budget_bytes: float, rng: np.random.Generator):
        self.p = prof
        self.rng = rng
        self.threat = ThreatEstimator()
        self.gov = Governor(mission_budget_bytes, rho=prof.extra.get("rho", 0.10)) if prof.governor else None
        if prof.hysteresis:
            self.sel = {c: ctl.LevelSelector(initial=c) for c in (1, 2, 3)}
        else:
            self.sel = {c: ctl.LevelSelector(initial=c, delta=0.0, dwell_s=0.0) for c in (1, 2, 3)}
        self.q = np.zeros((3, 3, 3))      # Q[threat bucket, battery bucket, action]
        self.last = None
        self.switches = 0
        self._prev = {}
        self.esc_requests = 0            # desired level above the MinLevel floor
        self.lowbatt_requests = 0        # ... while battery < 15 % for non-critical traffic
        self.lowbatt_granted = 0         # ... and actually escalated

    def choose(self, cls: int, battery: float, now: float) -> int:
        p = self.p
        floor = cls if p.min_level_floor else 1
        if p.adaptive == "fixed":
            return max(p.fixed_level, floor)
        if p.adaptive == "qlearn":
            s = (min(int(self.threat.tau * 3), 2), min(int(battery * 3), 2))
            a = int(self.rng.integers(3)) if self.rng.random() < 0.1 else int(np.argmax(self.q[s]))
            self.last = (s, a)
            return max(a + 1, floor)
        # ACES-V2: monotone fuzzy controller + hysteresis, MinLevel floor, governor bound
        omega = ctl.fuzzy_score(battery, PRIORITY[cls], self.threat.tau)
        desired = max(self.sel[cls].update(omega, now), floor)
        if desired != self._prev.get(cls, desired):
            self.switches += 1
        self._prev[cls] = desired
        if desired <= floor:
            return desired
        self.esc_requests += 1
        low = battery < LOW_BATTERY and cls != 3
        self.lowbatt_requests += low
        if self.gov is None:
            self.lowbatt_granted += low
            return desired
        extra = p.overhead[desired] - p.overhead[floor]
        ok = self.gov.allow_escalation(battery, MsgClass(cls), extra)
        self.lowbatt_granted += low and ok
        return desired if ok else floor

    def learn(self, reward_fn):
        """Q-learning update after each decision (B4)."""
        if self.p.adaptive != "qlearn" or self.last is None:
            return
        s, a = self.last
        r = reward_fn(s, a)
        self.q[s][a] += 0.1 * (r + 0.9 * self.q[s].max() - self.q[s][a])
