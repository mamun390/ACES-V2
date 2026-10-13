"""Show progress of the experiment grid as a percentage bar with an estimated time left.

Usage: python -m simulation.progress
Runs are weighted by their expected cost (a 100-robot run costs much more than a 10-robot run).
"""
import csv
import os
import time

from .experiments import OUT, SCENARIOS

COST = {10: 1.6, 25: 5.5, 50: 13.0, 100: 33.0}   # seconds per single-core run (measured)
START_FILE = os.path.join(OUT, ".started")


def bar(frac, width=30):
    full = int(round(frac * width))
    return "#" * full + "-" * (width - full)


def measured_costs():
    """Mean measured runtime per swarm size, falling back to COST."""
    sums, counts = {}, {}
    for name in SCENARIOS:
        path = os.path.join(OUT, f"{name}.csv")
        if os.path.exists(path):
            for r in csv.DictReader(open(path, newline="")):
                n = int(r["n_robots"])
                sums[n] = sums.get(n, 0.0) + float(r["runtime_s"])
                counts[n] = counts.get(n, 0) + 1
    return {n: sums[n] / counts[n] if counts.get(n) else c for n, c in COST.items()}


def main():
    total = done = 0.0
    lines = []
    cost = measured_costs()
    for name, (desc, protos, grid, seeds) in SCENARIOS.items():
        path = os.path.join(OUT, f"{name}.csv")
        rows = list(csv.DictReader(open(path, newline=""))) if os.path.exists(path) else []
        s_total = sum(cost[g.get("n_robots", 25)] for g in grid) * len(protos) * seeds
        s_done = sum(cost[int(r["n_robots"])] for r in rows)
        n_total = len(grid) * len(protos) * seeds
        total += s_total
        done += min(s_done, s_total)
        lines.append(f"  {name} [{bar(min(s_done / s_total, 1), 20)}] {min(len(rows), n_total):5d}/{n_total} runs  {desc}")
    frac = done / total
    print(f"Overall [{bar(frac)}] {frac:6.1%} complete, {1 - frac:6.1%} remaining")
    if os.path.exists(START_FILE) and frac > 0:
        elapsed = time.time() - os.path.getmtime(START_FILE)
        left = elapsed / frac * (1 - frac)
        print(f"Elapsed {elapsed / 60:.0f} min, estimated time left {left / 60:.0f} min "
              f"(finish around {time.strftime('%H:%M', time.localtime(time.time() + left))})")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
