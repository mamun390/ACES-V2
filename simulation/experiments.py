"""Experiment grid (proposal Section 6.6) and parallel runner.

Usage:
  python -m simulation.experiments --list
  python -m simulation.experiments S1 [S2 ...] [--seeds 50] [--workers 8]

Each run appends one row to results/data/<scenario>.csv; finished runs are skipped,
so an interrupted experiment can be resumed with the same command.
"""
import argparse
import csv
import dataclasses
import itertools
import os
import time
from concurrent.futures import ProcessPoolExecutor, as_completed

from .engine import Simulation
from .params import SimConfig
from .protocols import PROFILES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "data")

MAIN = ["ACES-V2", "B1 EDHOC+OSCORE", "B2 X25519+ChaCha20", "B3 Static Ascon L3", "B4 Q-learning"]
ABLATIONS = ["A1 no hysteresis", "A2 no receiver policy", "A3 no governor", "A4 fixed L2"]

# scenario -> (description, protocols, list of config overrides, default seeds)
SCENARIOS = {
    "S1": ("Normal mission, swarm size sweep", MAIN + ABLATIONS,
           [{"n_robots": n} for n in (10, 25, 50, 100)], 50),
    "S2": ("Lossy channel: added Gilbert-Elliott burst loss", MAIN,
           [{"n_robots": 25, "extra_loss": x} for x in (0.0, 0.1, 0.2, 0.3, 0.4)], 30),
    "S4": ("Denial of sleep: forged-frame injection by 2 attackers", MAIN + ["A1 no hysteresis", "A3 no governor"],
           [{"n_robots": 25, "n_attackers": 2, "dos_rate": r} for r in (0.0, 20.0, 50.0, 100.0)], 30),
    "S5": ("Jamming: noise-floor rise inside a 300 m disk", ["ACES-V2", "B1 EDHOC+OSCORE", "B3 Static Ascon L3"],
           [{"n_robots": 25, "jam_rise_db": j, "jam_radius": 300.0} for j in (0.0, 10.0, 20.0)], 30),
    "S8": ("Ground robots: slow mobility, communication-subsystem energy", MAIN,
           [{"n_robots": n, "mobility": "rwp", "speed": (0.5, 2.0)} for n in (25, 50)], 30),
    "S9": ("Sensitivity: path-loss exponent, position rate, density (25 robots)",
           ["ACES-V2", "B1 EDHOC+OSCORE", "B3 Static Ascon L3"],
           [{"n_robots": 25, "path_loss_exp": x} for x in (2.0, 3.0)]
           + [{"n_robots": 25, "pos_rate": r} for r in (5.0, 20.0)]
           + [{"n_robots": 25, "mean_neighbours": k} for k in (4.0, 10.0)], 20),
    "S10": ("Governor and low-battery rule under a strong denial-of-sleep attack (25 robots, 100 forged frames/s)",
            ["ACES-V2", "ACES-V2 rho=4%", "ACES-V2 rho=2%", "ACES-V2 rho=1%", "ACES-V2 rho=0.5%", "A3 no governor"],
            [{"n_robots": 25, "n_attackers": 2, "dos_rate": 100.0},
             {"n_robots": 25, "n_attackers": 2, "dos_rate": 100.0, "battery_start": 0.30, "battery_end": 0.05}], 30),
    "S11": ("Fairness check: Q-learning with the ACES-V2 MinLevel floor (25 robots)",
            ["ACES-V2", "B4 Q-learning", "B4F Q-learning + MinLevel"],
            [{"n_robots": 25}, {"n_robots": 25, "n_attackers": 2, "dos_rate": 50.0}], 30),
    "S7": ("Mobility: static, random waypoint slow/fast, flocking", ["ACES-V2", "B1 EDHOC+OSCORE", "B3 Static Ascon L3"],
           [{"n_robots": 25, "mobility": "static"},
            {"n_robots": 25, "mobility": "rwp", "speed": (2.0, 8.0)},
            {"n_robots": 25, "mobility": "rwp", "speed": (8.0, 15.0)},
            {"n_robots": 25, "mobility": "flock", "speed": (4.0, 8.0)}], 30),
}

CONFIG_KEYS = ["n_robots", "extra_loss", "n_attackers", "dos_rate", "jam_rise_db", "mobility", "speed",
               "path_loss_exp", "pos_rate", "mean_neighbours", "battery_start", "battery_end"]
DEFAULTS = {k: getattr(SimConfig(), k) for k in CONFIG_KEYS}


def run_one(scenario, protocol, overrides, seed):
    cfg = SimConfig(duration=60.0, warmup=10.0, seed=seed, **overrides)
    t0 = time.time()
    res = Simulation(cfg, PROFILES[protocol]).run()
    row = {"scenario": scenario, "seed": seed, "protocol": protocol}
    for k in CONFIG_KEYS:
        v = getattr(cfg, k)
        row[k] = "-".join(map(str, v)) if isinstance(v, tuple) else v
    row.update({k: v for k, v in res.items() if k not in ("protocol", "seed", "n")})
    row["runtime_s"] = round(time.time() - t0, 2)
    return row


def _norm(k, v):
    if isinstance(v, tuple):
        v = "-".join(map(str, v))
    try:
        return str(float(v))
    except (TypeError, ValueError):
        return str(v)


def key_of(row):
    """Run identity; columns missing from older CSV files take their default value."""
    return (row["protocol"], str(row["seed"]), *[_norm(k, row.get(k, DEFAULTS[k])) for k in CONFIG_KEYS])


def run_scenario(name, seeds, workers):
    desc, protocols, grid, _ = SCENARIOS[name]
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, f"{name}.csv")
    done = set()
    if os.path.exists(path):
        with open(path, newline="") as f:
            done = {key_of(r) for r in csv.DictReader(f)}
    jobs = []
    for ov, proto, seed in itertools.product(grid, protocols, range(1, seeds + 1)):
        cfg = dataclasses.replace(SimConfig(seed=seed), **ov)
        probe = {"protocol": proto, "seed": seed}
        probe.update({k: ("-".join(map(str, getattr(cfg, k))) if isinstance(getattr(cfg, k), tuple)
                          else getattr(cfg, k)) for k in CONFIG_KEYS})
        if key_of(probe) not in done:
            jobs.append((name, proto, ov, seed))
    print(f"{name}: {desc}: {len(jobs)} runs to do ({len(done)} done)", flush=True)
    if not jobs:
        return
    t0 = time.time()
    writer, fh = None, None
    with ProcessPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(run_one, *j) for j in jobs]
        for k, fut in enumerate(as_completed(futs), 1):
            row = fut.result()
            if writer is None:
                new = not os.path.exists(path)
                fh = open(path, "a", newline="")
                writer = csv.DictWriter(fh, fieldnames=list(row))
                if new:
                    writer.writeheader()
            writer.writerow(row)
            fh.flush()
            if k % 50 == 0 or k == len(jobs):
                print(f"  {name}: {k}/{len(jobs)} ({time.time() - t0:.0f} s)", flush=True)
    fh.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenarios", nargs="*")
    ap.add_argument("--seeds", type=int, default=None)
    ap.add_argument("--workers", type=int, default=os.cpu_count())
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()
    if args.list or not args.scenarios:
        for k, (d, p, g, s) in SCENARIOS.items():
            print(f"{k}: {d} | {len(p)} protocols x {len(g)} settings x {s} seeds")
        return
    for s in args.scenarios:
        run_scenario(s, args.seeds or SCENARIOS[s][3], args.workers)


if __name__ == "__main__":
    main()
