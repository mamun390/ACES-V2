"""S10 governor / low-battery rule and S11 Q-learning fairness check.

S10: 25 robots, 2 attackers injecting 100 forged frames/s each, governor budget rho in
     {0.5, 1, 2, 4, 10 (default)} % and no governor (A3); battery 100->40 % (normal) or
     30->5 % (low; crosses the 15 % rule).
S11: ACES-V2 vs B4 Q-learning vs B4F (same Q-learning with MinLevel floor + receiver policy),
     normal mission and a 50 frames/s denial-of-sleep attack.
Writes results/summary/S10_governor.csv, S10_tests.csv, S11_fairness.csv, S11_tests.csv and
results/figures/F13_S10_governor.{pdf,png}.
"""
import os

import matplotlib

os.environ.setdefault("SOURCE_DATE_EPOCH", "0")   # reproducible PDF metadata
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy import stats  # noqa: E402

from analyze import COLORS, FIG, GRID, INK, MUTED, SUMMARY, ci95, holm, style  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RHO = [("ACES-V2 rho=0.5%", 0.5), ("ACES-V2 rho=1%", 1.0), ("ACES-V2 rho=2%", 2.0), ("ACES-V2 rho=4%", 4.0),
       ("ACES-V2", 10.0), ("A3 no governor", np.inf)]
S10_METRICS = ["share_L3_cls1", "share_L3_cls2", "share_L3_cls3", "airtime_per_robot_s_per_s", "pdr_2",
               "budget_used_share", "escalations_denied_budget", "escalations_denied_low_battery",
               "lowbatt_noncritical_requests", "lowbatt_noncritical_granted", "energy_per_delivered_mJ"]
S11_METRICS = ["airtime_per_robot_s_per_s", "sec_share_of_bytes", "pdr_2", "pdr_3", "share_L1_cls3",
               "share_L2_cls3", "below_min_level_sent", "energy_per_delivered_mJ"]


def summarise(df, by, metrics):
    rows = []
    for key, g in df.groupby(by):
        r = dict(zip(by, key if isinstance(key, tuple) else (key,)))
        r["runs"] = len(g)
        for m in metrics:
            r[m], r[m + "_ci95"] = ci95(g[m])
        rows.append(r)
    return pd.DataFrame(rows)


def paired(df, ref, others, metrics, by):
    rows = []
    for key, g in df.groupby(by):
        a0 = g[g.protocol == ref].set_index("seed")
        for o in others:
            b0 = g[g.protocol == o].set_index("seed")
            s = a0.index.intersection(b0.index)
            for m in metrics:
                a, b = a0.loc[s, m].astype(float), b0.loc[s, m].astype(float)
                p = stats.wilcoxon(a, b).pvalue if len(s) >= 5 and not np.allclose(a, b) else 1.0
                rows.append({by: key, "protocol": ref, "versus": o, "metric": m, "n": len(s),
                             "mean_diff": (a - b).mean(), "p": p})
    t = pd.DataFrame(rows)
    t["p_holm"] = holm(t.p.values)
    return t


def main():
    s10 = pd.read_csv(os.path.join(HERE, "data", "S10.csv"))
    s10["battery"] = np.where(s10.battery_end < 0.15, "30 -> 5 %", "100 -> 40 %")
    summ10 = summarise(s10, ["battery", "protocol"], S10_METRICS)
    summ10["rho_percent"] = summ10.protocol.map(dict(RHO))
    summ10.sort_values(["battery", "rho_percent"]).to_csv(os.path.join(SUMMARY, "S10_governor.csv"), index=False,
                                                          float_format="%.5g")
    t10 = pd.concat([paired(s10, p, ["A3 no governor"], ["share_L3_cls1", "airtime_per_robot_s_per_s",
                                                        "lowbatt_noncritical_granted"], "battery")
                     for p, _ in RHO[:-1]])
    t10["p_holm"] = holm(t10.p.values)
    t10.to_csv(os.path.join(SUMMARY, "S10_tests.csv"), index=False, float_format="%.4g")

    s11 = pd.read_csv(os.path.join(HERE, "data", "S11.csv"))
    s11["attack"] = np.where(s11.dos_rate > 0, "DoS 50 frames/s", "normal")
    summ11 = summarise(s11, ["attack", "protocol"], S11_METRICS)
    summ11.to_csv(os.path.join(SUMMARY, "S11_fairness.csv"), index=False, float_format="%.5g")
    t11 = paired(s11, "ACES-V2", ["B4 Q-learning", "B4F Q-learning + MinLevel"],
                 ["airtime_per_robot_s_per_s", "pdr_2", "pdr_3", "energy_per_delivered_mJ"], "attack")
    t11.to_csv(os.path.join(SUMMARY, "S11_tests.csv"), index=False, float_format="%.4g")

    # figure: effect of the budget (normal battery) and of the 15 % rule (low battery)
    fig, axes = plt.subplots(1, 3, figsize=(10.2, 3.1))
    labels = ["0.5", "1", "2", "4", "10\n(default)", "none\n(A3)"]
    x = np.arange(len(RHO))
    for ax, (m, title, scale, unit, batt) in zip(axes, [
            ("share_L3_cls1", "Routine traffic escalated to Level 3", 100, "%", "100 -> 40 %"),
            ("budget_used_share", "Escalation budget used", 100, "%", "100 -> 40 %"),
            ("lowbatt_noncritical_granted", "Escalations granted below 15 % battery", 1, "count per run", "30 -> 5 %")]):
        d = summ10[summ10.battery == batt].set_index("protocol").reindex([p for p, _ in RHO])
        y, e = d[m].values * scale, d[m + "_ci95"].values * scale
        ok = ~np.isnan(y)
        ax.errorbar(x[ok], y[ok], yerr=e[ok], fmt="o", color=COLORS["ACES-V2"], markersize=6, capsize=3,
                    elinewidth=1.5, markeredgecolor="white", zorder=3)
        if ok[-1]:
            ax.errorbar(x[-1:], y[-1:], yerr=e[-1:], fmt="*", color=COLORS["A3 no governor"], markersize=9,
                        capsize=3, elinewidth=1.5, markeredgecolor="white", zorder=4)
        ax.set_xticks(x, labels)
        ax.set_ylim(bottom=0)
        ax.set_axisbelow(True)
        style(ax, title, f"Governor budget rho (%), battery {batt}", unit)
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(FIG, f"F13_S10_governor.{ext}"), dpi=300 if ext == "png" else None,
                    bbox_inches="tight", facecolor="white")
    plt.close(fig)
    with pd.option_context("display.width", 250, "display.max_columns", 30):
        print(summ10[["battery", "protocol", "share_L3_cls1", "share_L3_cls3", "airtime_per_robot_s_per_s",
                      "budget_used_share", "escalations_denied_budget", "lowbatt_noncritical_requests",
                      "lowbatt_noncritical_granted"]].round(4).to_string(index=False))
        print(summ11[["attack", "protocol", "airtime_per_robot_s_per_s", "pdr_2", "pdr_3", "share_L1_cls3",
                      "below_min_level_sent"]].round(4).to_string(index=False))


if __name__ == "__main__":
    main()
