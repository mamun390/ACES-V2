"""Sensitivity analysis (scenario S9): do the main conclusions hold when the environment changes?

Varied one at a time around the baseline (25 robots, path-loss exponent 2.4, 10 Hz position
messages, 6 neighbours on average): path-loss exponent 2.0 / 3.0, position rate 5 / 20 Hz,
neighbours 4 / 10. The baseline comes from S1 (25 robots, seeds 1-20).
Writes results/summary/S9_sensitivity.csv and results/figures/F12_S9_sensitivity.{pdf,png}.
"""
import os

import matplotlib

os.environ.setdefault("SOURCE_DATE_EPOCH", "0")   # reproducible PDF metadata

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy import stats  # noqa: E402

from analyze import COLORS, FIG, MARKERS, SUMMARY, holm, style  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PROTOS = ["B1 EDHOC+OSCORE", "B3 Static Ascon L3"]


def label(r):
    if r.path_loss_exp != 2.4:
        return f"Path-loss exponent {r.path_loss_exp:g}"
    if r.pos_rate != 10.0:
        return f"Position rate {r.pos_rate:g} Hz"
    if r.mean_neighbours != 6.0:
        return f"{r.mean_neighbours:g} neighbours"
    return "Baseline"


def main():
    s9 = pd.read_csv(os.path.join(HERE, "data", "S9.csv"))
    s1 = pd.read_csv(os.path.join(HERE, "data", "S1.csv"))
    base = s1[(s1.n_robots == 25) & (s1.seed <= 20) & s1.protocol.isin(["ACES-V2"] + PROTOS)].copy()
    for k, v in {"path_loss_exp": 2.4, "pos_rate": 10.0, "mean_neighbours": 6.0}.items():
        base[k] = v
    df = pd.concat([base, s9], ignore_index=True)
    df["setting"] = df.apply(label, axis=1)
    order = ["Baseline", "Path-loss exponent 2", "Path-loss exponent 3", "Position rate 5 Hz",
             "Position rate 20 Hz", "4 neighbours", "10 neighbours"]
    rows = []
    for setting in order:
        g = df[df.setting == setting]
        ref = g[g.protocol == "ACES-V2"].set_index("seed")
        for p in PROTOS:
            o = g[g.protocol == p].set_index("seed")
            s = ref.index.intersection(o.index)
            for m in ("airtime_per_robot_s_per_s", "pdr_2"):
                a, b = ref.loc[s, m], o.loc[s, m]
                rel = (a / b - 1).values
                rows.append({"setting": setting, "versus": p, "metric": m, "n": len(s),
                             "mean_relative_diff": rel.mean(),
                             "ci95": stats.t.ppf(0.975, len(rel) - 1) * rel.std(ddof=1) / np.sqrt(len(rel)),
                             "p": stats.wilcoxon(a, b).pvalue if not np.allclose(a, b) else 1.0})
    out = pd.DataFrame(rows)
    out["p_holm"] = np.nan
    for m, idx in out.groupby("metric").groups.items():       # Holm per metric (14 comparisons each)
        out.loc[idx, "p_holm"] = holm(out.loc[idx, "p"].values)
    out.to_csv(os.path.join(SUMMARY, "S9_sensitivity.csv"), index=False, float_format="%.4g")

    fig, axes = plt.subplots(1, 2, figsize=(7.6, 3.4), sharey=True)
    y = np.arange(len(order))
    for ax, (m, title) in zip(axes, [("airtime_per_robot_s_per_s", "ACES-V2 airtime vs baseline"),
                                     ("pdr_2", "ACES-V2 coordination delivery vs baseline")]):
        for k, p in enumerate(PROTOS):
            d = out[(out.metric == m) & (out.versus == p)].set_index("setting").reindex(order)
            ax.errorbar(d.mean_relative_diff * 100, y + (k - 0.5) * 0.25, xerr=d.ci95 * 100, fmt=MARKERS[p],
                        color=COLORS[p], markersize=6, capsize=3, markeredgecolor="white", label=p, zorder=3)
        ax.axvline(0, color="#52514e", linewidth=1, zorder=2)
        ax.set_yticks(y, order)
        style(ax, title, "difference (%)", "")
        ax.grid(axis="x", color="#e4e3df", linewidth=0.8)
        ax.grid(axis="y", visible=False)
    axes[0].invert_yaxis()                 # shared y axis: invert once
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=2, frameon=False, fontsize=8, bbox_to_anchor=(0.55, -0.06))
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(FIG, f"F12_S9_sensitivity.{ext}"), dpi=300 if ext == "png" else None,
                    bbox_inches="tight", facecolor="white")
    plt.close(fig)
    with pd.option_context("display.width", 200):
        print(out.assign(rel=lambda d: (d.mean_relative_diff * 100).round(2))[["setting", "versus", "metric", "rel", "p"]].to_string(index=False))


if __name__ == "__main__":
    main()
