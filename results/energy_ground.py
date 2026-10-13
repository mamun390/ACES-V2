"""H1b: communication-subsystem energy for small ground robots (scenario S8).

Energy per robot over each run (70 s including warm-up) from the simulator:
  transmit (CC2420 17.4 mA), receive of frames (18.8 mA), crypto CPU (STM32L4A6 31 mW),
  and idle listening: the radio stays in receive mode between frames (always-on 802.15.4,
  no duty cycling), which costs the same for every protocol.
Battery for the communication subsystem: 2 x AA alkaline, 2500 mAh at 3 V = 27 kJ (assumption).
Writes results/summary/S8_energy.csv, results/summary/S8_tests.csv, results/figures/F11_S8_energy.{pdf,png}.
"""
import os
import sys

import matplotlib

os.environ.setdefault("SOURCE_DATE_EPOCH", "0")   # reproducible PDF metadata

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy import stats  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from simulation import params as P  # noqa: E402
from analyze import COLORS, FIG, MAIN, MARKERS, SUMMARY, ci95, holm, style  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RUN_S = 70.0
BATTERY_J = 2 * 1.5 * 2.5 * 3600 * 1.0 * 1.0   # 2 x AA, 2500 mAh at 1.5 V each = 27 kJ


def main():
    df = pd.read_csv(os.path.join(HERE, "data", "S8.csv"))
    n = df.n_robots.astype(float)
    t_tx = df.energy_tx_J / (P.V_SUPPLY * P.I_TX)
    t_rx = df.energy_rx_J / (P.V_SUPPLY * P.I_RX)
    t_idle = (n * RUN_S - t_tx - t_rx).clip(lower=0)
    e_idle = t_idle * P.V_SUPPLY * P.I_RX
    df["active_mW"] = (df.energy_tx_J + df.energy_rx_J + df.energy_cpu_J) / (n * RUN_S) * 1e3
    df["total_mW"] = df.active_mW + e_idle / (n * RUN_S) * 1e3
    df["lifetime_h"] = BATTERY_J / (df.total_mW / 1e3) / 3600
    df["active_only_lifetime_h"] = BATTERY_J / (df.active_mW / 1e3) / 3600

    rows, tests = [], []
    metrics = ["active_mW", "total_mW", "lifetime_h", "energy_per_delivered_mJ", "pdr_2"]
    for (nr, p), g in df.groupby(["n_robots", "protocol"]):
        r = {"n_robots": nr, "protocol": p, "runs": len(g)}
        for m in metrics:
            r[m], r[m + "_ci95"] = ci95(g[m])
        rows.append(r)
    for nr, g in df.groupby("n_robots"):
        ref = g[g.protocol == "ACES-V2"].set_index("seed")
        for p in g.protocol.unique():
            if p == "ACES-V2":
                continue
            o = g[g.protocol == p].set_index("seed")
            s = ref.index.intersection(o.index)
            for m in ("active_mW", "total_mW", "energy_per_delivered_mJ"):
                a, b = ref.loc[s, m], o.loc[s, m]
                tests.append({"n_robots": nr, "versus": p, "metric": m, "relative_diff": (a.mean() - b.mean()) / b.mean(),
                              "p": stats.wilcoxon(a, b).pvalue})
    out = pd.DataFrame(rows)
    t = pd.DataFrame(tests)
    t["p_holm"] = holm(t.p.values)
    out.to_csv(os.path.join(SUMMARY, "S8_energy.csv"), index=False, float_format="%.5g")
    t.to_csv(os.path.join(SUMMARY, "S8_tests.csv"), index=False, float_format="%.4g")

    fig, axes = plt.subplots(1, 2, figsize=(7.4, 3.0))
    for ax, (m, title, unit) in zip(axes, [("active_mW", "Active communication power", "mW"),
                                           ("energy_per_delivered_mJ", "Energy per delivered message", "mJ")]):
        d = out[out.n_robots == 25].set_index("protocol").reindex(MAIN)
        x = np.arange(len(MAIN))
        for k, p in enumerate(MAIN):          # points + CI: the axis does not start at zero, so no bars
            ax.errorbar(x[k], d.loc[p, m], yerr=d.loc[p, m + "_ci95"], fmt=MARKERS[p], color=COLORS[p],
                        markersize=8, capsize=4, elinewidth=1.5, markeredgecolor="white", zorder=3)
        ax.set_xticks(x, [p.split(" ")[0] for p in MAIN])
        ax.set_xlim(-0.6, len(MAIN) - 0.4)
        ax.set_axisbelow(True)
        style(ax, title, "Protocol (25 ground robots)", unit)
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(FIG, f"F11_S8_energy.{ext}"), dpi=300 if ext == "png" else None,
                    bbox_inches="tight", facecolor="white")
    plt.close(fig)
    with pd.option_context("display.width", 220):
        print(out[["n_robots", "protocol", "active_mW", "total_mW", "lifetime_h", "energy_per_delivered_mJ"]].round(3).to_string(index=False))
        print(t.round(4).to_string(index=False))


if __name__ == "__main__":
    main()
