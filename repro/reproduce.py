"""One-command reproducibility check for ACES-V2.

Steps (each writes a log to repro/logs/):
  1. pytest                         full test suite
  2. controller check               exhaustive 0.01-grid invariant check
  3. ProVerif (optional)            handshake + record models and ablations, outcomes vs expectations
  4. S3 attack harness              re-run and compare with results/summary/S3_downgrade.csv
  5. experiment spot-check          re-run K randomly chosen runs per scenario, compare every metric
                                    with the committed row in results/data/S*.csv
  6. analysis regeneration          re-run all analysis scripts; committed outputs must not change
Writes repro/REPORT.md.

Usage: python repro/reproduce.py [--proverif PATH] [--spot 3]
"""
import argparse
import csv
import dataclasses
import hashlib
import importlib.metadata as md
import math
import os
import platform
import random
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS = os.path.join(ROOT, "repro", "logs")
sys.path.insert(0, ROOT)


def sh(cmd, log, cwd=ROOT, timeout=7200):
    t0 = time.time()
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    with open(os.path.join(LOGS, log), "w", encoding="utf-8") as f:
        f.write(f"$ {' '.join(cmd)}\n\n{p.stdout}\n{p.stderr}")
    return p.returncode, time.time() - t0, p.stdout


def digest(paths):
    h = hashlib.sha256()
    for p in sorted(paths):
        with open(os.path.join(ROOT, p), "rb") as f:
            h.update(p.encode() + f.read())
    return h.hexdigest()[:16]


def spot_check(k, log):
    from simulation.experiments import CONFIG_KEYS, SCENARIOS, _norm, run_one
    from simulation.params import SimConfig
    rng = random.Random(2026)
    lines, bad, total = [], 0, 0
    for name, (_, _, grid, _) in SCENARIOS.items():
        path = os.path.join(ROOT, "results", "data", f"{name}.csv")
        if not os.path.exists(path):
            continue
        rows = list(csv.DictReader(open(path, newline="")))
        for row in rng.sample(rows, min(k, len(rows))):
            ov = None
            for g in grid:                       # find the grid setting this row came from
                cfg = dataclasses.replace(SimConfig(), **g)
                if all(_norm(c, row.get(c, getattr(cfg, c))) == _norm(c, getattr(cfg, c)) for c in CONFIG_KEYS):
                    ov = g
                    break
            new = run_one(name, row["protocol"], ov, int(row["seed"]))
            diffs = []
            for key, old in row.items():
                if key in ("runtime_s", "scenario", "protocol", "mobility", "speed") or key not in new:
                    continue
                a, b = float(old), float(new[key])
                if not ((math.isnan(a) and math.isnan(b)) or abs(a - b) <= 1e-9 * max(1.0, abs(a))):
                    diffs.append(f"{key}: {old} -> {new[key]}")
            total += 1
            bad += bool(diffs)
            lines.append(f"{name} {row['protocol']} seed={row['seed']} {ov}: {'IDENTICAL' if not diffs else diffs}")
    with open(os.path.join(LOGS, log), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return bad, total


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proverif", default=None)
    ap.add_argument("--spot", type=int, default=3, help="runs re-executed per scenario")
    args = ap.parse_args()
    os.makedirs(LOGS, exist_ok=True)
    py = sys.executable
    report = ["# Reproducibility report", ""]
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    pkgs = {p: md.version(p) for p in ("numpy", "pandas", "scipy", "matplotlib", "cryptography", "lakers-python", "pyulog", "pytest")}
    report += [f"- Commit: `{commit}`", f"- Python {platform.python_version()} on {platform.platform()}",
               f"- Packages: {', '.join(f'{k} {v}' for k, v in pkgs.items())}",
               f"- Date: {time.strftime('%Y-%m-%d %H:%M')}", "", "| Step | Result | Time | Log |", "|---|---|---|---|"]
    ok_all = True

    def add(step, ok, secs, log, detail=""):
        nonlocal ok_all
        ok_all &= ok
        report.append(f"| {step} | {'PASS' if ok else 'FAIL'} {detail} | {secs:.0f} s | `repro/logs/{log}` |")
        print(step, "PASS" if ok else "FAIL", detail, flush=True)

    rc, t, out = sh([py, "-m", "pytest", "-q"], "01_pytest.log")
    add("1. Test suite", rc == 0, t, "01_pytest.log", out.strip().splitlines()[-1] if out.strip() else "")
    rc, t, out = sh([py, "verification/controller_invariant_check.py"], "02_controller.log")
    add("2. Controller exhaustive check", rc == 0, t, "02_controller.log")
    if args.proverif:
        rc, t, out = sh([py, "verification/run_proverif.py", "--proverif", args.proverif], "03_proverif.log")
        add("3. ProVerif models and ablations", rc == 0, t, "03_proverif.log", "(all outcomes as expected)" if rc == 0 else "")
    else:
        report.append("| 3. ProVerif | skipped (no --proverif path given) | | |")
    before = open(os.path.join(ROOT, "results", "summary", "S3_downgrade.csv")).read()
    rc, t, _ = sh([py, "results/downgrade_attack.py"], "04_s3_attacks.log")
    after = open(os.path.join(ROOT, "results", "summary", "S3_downgrade.csv")).read()
    add("4. S3 attack harness", rc == 0 and before == after, t, "04_s3_attacks.log", "(identical to committed)")
    t0 = time.time()
    bad, total = spot_check(args.spot, "05_spot_check.log")
    add("5. Experiment spot-check", bad == 0, time.time() - t0, "05_spot_check.log", f"({total - bad}/{total} runs identical)")
    outputs = [os.path.relpath(os.path.join(dp, f), ROOT) for d in ("results/summary", "results/figures")
               for dp, _, fs in os.walk(os.path.join(ROOT, d)) for f in fs] + ["results/RESULTS.md"]
    h0 = digest(outputs)
    t0 = time.time()
    for script in ("node_capture.py", "energy_ground.py", "sensitivity.py", "governor_fairness.py", "analyze.py"):
        rc, _, _ = sh([py, script], f"06_{script}.log", cwd=os.path.join(ROOT, "results"))
        if rc:
            break
    h1 = digest(outputs)
    add("6. Analysis regeneration", rc == 0 and h0 == h1, time.time() - t0, "06_analyze.py.log",
        f"(outputs {'unchanged' if h0 == h1 else 'CHANGED'}, digest {h1})")
    report += ["", f"**Overall: {'PASS' if ok_all else 'FAIL'}**", ""]
    with open(os.path.join(ROOT, "repro", "REPORT.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(report))
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()
