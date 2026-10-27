"""Statistics and figures for the ACES-V2 simulation experiments (proposal Section 6.8).

Reads results/data/S*.csv and writes:
  results/summary/<scenario>_summary.csv   mean and 95 % CI per setting and protocol
  results/summary/tests.csv                paired Wilcoxon tests ACES-V2 vs others, Holm-corrected
  results/figures/*.pdf, *.png             paper figures
  results/RESULTS.md                       key tables
"""
import glob
import os

import matplotlib

os.environ.setdefault("SOURCE_DATE_EPOCH", "0")   # reproducible PDF metadata

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy import stats  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DATA, SUMMARY, FIG = (os.path.join(HERE, d) for d in ("data", "summary", "figures"))

# reference categorical palette (dataviz skill), fixed order; text stays neutral
COLORS = {
    "ACES-V2": "#2a78d6", "B1 EDHOC+OSCORE": "#eb6834", "B2 X25519+ChaCha20": "#1baf7a",
    "B3 Static Ascon L3": "#eda100", "B4 Q-learning": "#e87ba4",
    "A1 no hysteresis": "#008300", "A2 no receiver policy": "#4a3aa7", "A3 no governor": "#e34948",
    "A4 fixed L2": "#52514e",
}
MARKERS = {"ACES-V2": "o", "B1 EDHOC+OSCORE": "s", "B2 X25519+ChaCha20": "^", "B3 Static Ascon L3": "D",
           "B4 Q-learning": "v", "A1 no hysteresis": "P", "A2 no receiver policy": "X", "A3 no governor": "*",
           "A4 fixed L2": "h"}
MAIN = ["ACES-V2", "B1 EDHOC+OSCORE", "B2 X25519+ChaCha20", "B3 Static Ascon L3", "B4 Q-learning"]
INK, MUTED, GRID = "#0b0b0b", "#52514e", "#e4e3df"

METRICS = {
    "airtime_per_robot_s_per_s": ("Airtime per robot", 100, "%"),
    "sec_share_of_bytes": ("Security share of bytes on air", 100, "%"),
    "pdr_2": ("Delivery ratio, coordination", 100, "%"),
    "pdr_3": ("Delivery ratio, critical", 100, "%"),
    "lat_p95_ms_2": ("95th-percentile latency, coordination", 1, "ms"),
    "lat_p95_ms_3": ("95th-percentile latency, critical", 1, "ms"),
    "collisions_per_s": ("Collisions", 1, "per s"),
    "energy_per_delivered_mJ": ("Energy per delivered message", 1, "mJ"),
    "handshakes_per_robot_min": ("Handshakes per robot", 1, "per min"),
    "mean_tau": ("Mean threat score", 1, ""),
    "share_L3_cls1": ("Routine traffic sent at Level 3", 100, "%"),
    "share_L3_cls2": ("Coordination traffic sent at Level 3", 100, "%"),
    "below_min_level_sent": ("Messages sent below MinLevel", 1, "count"),
    "level_switches": ("Level switches", 1, "count"),
}
SETTING = {"S1": "n_robots", "S2": "extra_loss", "S4": "dos_rate", "S5": "jam_rise_db", "S7": "mobility_label"}
XLABEL = {"S1": "Swarm size (robots)", "S2": "Added burst loss", "S4": "Forged frames per attacker per second",
          "S5": "Noise-floor rise in jammed area (dB)", "S7": "Mobility"}


def load():
    frames = []
    for f in sorted(glob.glob(os.path.join(DATA, "S*.csv"))):
        if os.path.basename(f)[:-4] in SETTING:          # S8/S9 have their own scripts
            frames.append(pd.read_csv(f))
    df = pd.concat(frames, ignore_index=True)
    df["mobility_label"] = df["mobility"] + np.where(df["mobility"] == "rwp", " " + df["speed"].astype(str) + " m/s", "")
    return df


def ci95(x):
    x = np.asarray(x, float)
    x = x[~np.isnan(x)]
    if x.size < 2:
        return np.nan, np.nan
    h = stats.t.ppf(0.975, x.size - 1) * x.std(ddof=1) / np.sqrt(x.size)
    return x.mean(), h


def summarise(df):
    os.makedirs(SUMMARY, exist_ok=True)
    rows = []
    for (sc, setting, proto), g in df.groupby(["scenario", "setting", "protocol"]):
        r = {"scenario": sc, "setting": setting, "protocol": proto, "runs": len(g)}
        for m in METRICS:
            mean, h = ci95(g[m])
            r[m], r[m + "_ci95"] = mean, h
        rows.append(r)
    out = pd.DataFrame(rows)
    for sc, g in out.groupby("scenario"):
        g.to_csv(os.path.join(SUMMARY, f"{sc}_summary.csv"), index=False, float_format="%.5g")
    return out


def holm(p):
    p = np.asarray(p, float)
    order = np.argsort(p)
    adj = np.empty_like(p)
    running = 0.0
    for rank, i in enumerate(order):
        running = max(running, (len(p) - rank) * p[i])
        adj[i] = min(running, 1.0)
    return adj


def paired_tests(df):
    rows = []
    for (sc, setting), g in df.groupby(["scenario", "setting"]):
        ref = g[g.protocol == "ACES-V2"].set_index("seed")
        for proto in g.protocol.unique():
            if proto == "ACES-V2":
                continue
            other = g[g.protocol == proto].set_index("seed")
            seeds = ref.index.intersection(other.index)
            for m in METRICS:
                a, b = ref.loc[seeds, m].astype(float), other.loc[seeds, m].astype(float)
                ok = ~(a.isna() | b.isna())
                a, b = a[ok], b[ok]
                if len(a) < 5 or np.allclose(a.values, b.values):
                    p = 1.0 if len(a) >= 5 else np.nan
                else:
                    p = stats.wilcoxon(a, b).pvalue
                diff = (a - b).median() if len(a) else np.nan
                rel = (a.mean() - b.mean()) / abs(b.mean()) if len(a) and b.mean() else np.nan
                rows.append({"scenario": sc, "setting": setting, "versus": proto, "metric": m, "n": len(a),
                             "median_diff_aces_minus_other": diff, "relative_diff": rel, "p": p})
    t = pd.DataFrame(rows)
    t["p_holm"] = np.nan
    for (sc, m), idx in t.groupby(["scenario", "metric"]).groups.items():
        sub = t.loc[idx, "p"]
        valid = sub.notna()
        t.loc[sub[valid].index, "p_holm"] = holm(sub[valid].values)
    t.to_csv(os.path.join(SUMMARY, "tests.csv"), index=False, float_format="%.4g")
    return t


def style(ax, title, xlabel, ylabel):
    ax.set_title(title, loc="left", fontsize=10, color=INK, pad=8)
    ax.set_xlabel(xlabel, fontsize=9, color=MUTED)
    ax.set_ylabel(ylabel, fontsize=9, color=MUTED)
    ax.tick_params(colors=MUTED, labelsize=8, length=0)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)


MOBILITY_ORDER = {"static": "Static", "rwp 2.0-8.0 m/s": "RWP\n2-8 m/s", "rwp 8.0-15.0 m/s": "RWP\n8-15 m/s",
                  "flock": "Flocking"}


def line_panel(ax, summ, sc, metric, protos, categorical=False):
    label, scale, unit = METRICS[metric]
    s = summ[summ.scenario == sc]
    if categorical:
        settings = [k for k in MOBILITY_ORDER if k in set(s.setting)]
    else:
        settings = sorted(s.setting.unique(), key=lambda v: (str(type(v)), v))
    xs = np.arange(len(settings)) if categorical else np.array(settings, float)
    # ablations dashed; ACES-V2 drawn last so it stays visible when it coincides with an ablation
    order = [p for p in protos if p != "ACES-V2"] + (["ACES-V2"] if "ACES-V2" in protos else [])
    for k, p in enumerate(order):
        g = s[s.protocol == p].set_index("setting").reindex(settings)
        if g[metric].isna().all():
            continue
        y, e = g[metric].values * scale, g[metric + "_ci95"].values * scale
        z = 4 if p == "ACES-V2" else 3
        if categorical:                       # unordered categories: points with error bars, no lines
            off = (protos.index(p) - (len(protos) - 1) / 2) * 0.18
            ax.errorbar(xs + off, y, yerr=e, fmt=MARKERS[p], color=COLORS[p], markersize=6, capsize=3,
                        elinewidth=1.5, markeredgecolor="white", markeredgewidth=1.0, label=p, zorder=z)
            continue
        ls = "--" if p.startswith("A") and p != "ACES-V2" else "-"
        ax.plot(xs, y, color=COLORS[p], linewidth=2, linestyle=ls, marker=MARKERS[p], markersize=6,
                markeredgecolor="white", markeredgewidth=1.0, label=p, zorder=z)
        ax.fill_between(xs, y - e, y + e, color=COLORS[p], alpha=0.12, linewidth=0, zorder=2)
    if categorical:
        ax.set_xticks(xs, [MOBILITY_ORDER[v] for v in settings])
        ax.set_xlim(-0.5, len(settings) - 0.5)
    else:
        ax.set_xticks(xs)
    style(ax, label, XLABEL[sc], unit)


def figure(summ, sc, metrics, protos, name, categorical=False, ncols=2):
    if summ[(summ.scenario == sc) & summ.protocol.isin(protos)].empty:
        return
    rows = int(np.ceil(len(metrics) / ncols))
    fig, axes = plt.subplots(rows, ncols, figsize=(3.6 * ncols, 2.8 * rows), squeeze=False)
    for ax, m in zip(axes.flat, metrics):
        line_panel(ax, summ, sc, m, protos, categorical)
    for ax in list(axes.flat)[len(metrics):]:
        ax.axis("off")
    hl = dict(zip(*axes.flat[0].get_legend_handles_labels()[::-1]))
    labels = [p for p in protos if p in hl]
    handles = [hl[p] for p in labels]
    fig.legend(handles, labels, loc="lower center", ncol=min(len(labels), 3), frameon=False, fontsize=8,
               labelcolor=INK, bbox_to_anchor=(0.5, -0.02))
    fig.tight_layout(rect=(0, 0.08 if len(labels) <= 3 else 0.12, 1, 1))
    os.makedirs(FIG, exist_ok=True)
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(FIG, f"{name}.{ext}"), dpi=300 if ext == "png" else None, bbox_inches="tight",
                    facecolor="white")
    plt.close(fig)


def level_shares(df):
    """Stacked shares of Level 1/2/3 per message class, S1 n=25 (fixed gray-blue ramp = ordered levels)."""
    s = df[(df.scenario == "S1") & (df.n_robots == 25)]
    protos = [p for p in ["ACES-V2", "B3 Static Ascon L3", "B4 Q-learning", "A4 fixed L2"] if p in s.protocol.unique()]
    if not protos:
        return
    seq = {1: "#9dc2f0", 2: "#2a78d6", 3: "#0f3f7a"}       # one hue, light -> dark = Level 1 -> 3
    fig, ax = plt.subplots(figsize=(7.2, 4.2))
    ax.set_axisbelow(True)
    names = {1: "Routine", 2: "Coordination", 3: "Critical"}
    y, labels = 0, []
    for p in protos:
        g = s[s.protocol == p]
        for c in (1, 2, 3):
            left = 0.0
            for lvl in (1, 2, 3):
                w = g[f"share_L{lvl}_cls{c}"].mean() * 100
                ax.barh(y, w, left=left, color=seq[lvl], height=0.82, edgecolor="white", linewidth=1.5,
                        label=f"Level {lvl}" if (p == protos[0] and c == 1) else None)
                left += w
            labels.append(f"{p} - {names[c]}")
            y += 1
        y += 0.6
    ax.set_yticks([i + 0.6 * (i // 3) for i in range(len(labels))], labels, fontsize=7)
    ax.invert_yaxis()
    style(ax, "Share of messages per security level (25 robots, normal mission)", "% of messages", "")
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.grid(axis="y", visible=False)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, -0.24), ncol=3, frameon=False, fontsize=8)
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(FIG, f"F8_level_shares.{ext}"), dpi=300 if ext == "png" else None,
                    bbox_inches="tight", facecolor="white")
    plt.close(fig)


def fmt(m, v, h):
    _, scale, unit = METRICS[m]
    if np.isnan(v):
        return "-"
    return f"{v * scale:.3g} ± {h * scale:.2g}"


def report(summ, tests):
    lines = ["# Simulation results", "",
             "Generated by `results/analyze.py` from `results/data/*.csv` (simulator: `simulation/`). "
             "Values are mean ± 95 % confidence half-width over seeds; tests are paired Wilcoxon "
             "signed-rank (ACES-V2 vs. each protocol, same seeds), Holm-corrected per scenario and metric.", ""]
    for sc, title in [("S1", "S1 Normal mission (25 robots)"), ("S1b", "S1 Normal mission (100 robots)")]:
        n = 25 if sc == "S1" else 100
        s = summ[(summ.scenario == "S1") & (summ.setting == n)]
        if s.empty:
            continue
        ms = ["airtime_per_robot_s_per_s", "sec_share_of_bytes", "pdr_2", "pdr_3", "lat_p95_ms_2",
              "lat_p95_ms_3", "energy_per_delivered_mJ", "below_min_level_sent"]
        lines += [f"## {title}", "", "| Protocol | " + " | ".join(f"{METRICS[m][0]} ({METRICS[m][2]})" for m in ms) + " |",
                  "|---" * (len(ms) + 1) + "|"]
        for _, r in s.sort_values("protocol").iterrows():
            lines.append(f"| {r.protocol} | " + " | ".join(fmt(m, r[m], r[m + '_ci95']) for m in ms) + " |")
        lines.append("")
    for sc in ("S2", "S4", "S5", "S7"):
        s = summ[summ.scenario == sc]
        if s.empty:
            continue
        ms = {"S2": ["pdr_2", "pdr_3", "lat_p95_ms_2"], "S4": ["mean_tau", "share_L3_cls1", "pdr_2", "airtime_per_robot_s_per_s"],
              "S5": ["mean_tau", "share_L3_cls1", "pdr_2"], "S7": ["handshakes_per_robot_min", "pdr_3", "lat_p95_ms_3"]}[sc]
        lines += [f"## {sc}", "", f"| {XLABEL[sc]} | Protocol | " + " | ".join(f"{METRICS[m][0]} ({METRICS[m][2]})" for m in ms) + " |",
                  "|---" * (len(ms) + 2) + "|"]
        for _, r in s.sort_values(["setting", "protocol"]).iterrows():
            lines.append(f"| {r.setting} | {r.protocol} | " + " | ".join(fmt(m, r[m], r[m + '_ci95']) for m in ms) + " |")
        lines.append("")
    key = tests[(tests.metric.isin(["airtime_per_robot_s_per_s", "pdr_2", "lat_p95_ms_3"])) & (tests.scenario == "S1")]
    if not key.empty:
        lines += ["## Paired tests, S1 (ACES-V2 vs. others)", "",
                  "| Robots | Versus | Metric | Relative difference | Holm p |", "|---|---|---|---|---|"]
        for _, r in key.sort_values(["setting", "metric", "versus"]).iterrows():
            lines.append(f"| {r.setting} | {r.versus} | {METRICS[r.metric][0]} | {r.relative_diff:+.1%} | {r.p_holm:.3g} |")
        lines.append("")
    extra = [("S6_node_capture.csv", "S6 Node capture (analytical, from S1 reception rates; `results/node_capture.py`)",
              lambda d: d.assign(**{"window (s)": d.mean_backward_window_s.round(0),
                                    "exposed (% of the robot's received traffic)": (d.share_of_robot_traffic * 100).round(1)})
              [["mission", "protocol", "class", "window (s)", "exposed (% of the robot's received traffic)"]]),
             ("S8_energy.csv", "S8 Ground robots, communication-subsystem energy (`results/energy_ground.py`)",
              lambda d: d.assign(**{"active power (mW)": d.active_mW.round(2), "total power incl. idle listening (mW)": d.total_mW.round(2),
                                    "lifetime on 2xAA (h)": d.lifetime_h.round(1), "energy per delivered (mJ)": d.energy_per_delivered_mJ.round(3)})
              [["n_robots", "protocol", "active power (mW)", "total power incl. idle listening (mW)", "lifetime on 2xAA (h)", "energy per delivered (mJ)"]]),
             ("S9_sensitivity.csv", "S9 Sensitivity: ACES-V2 relative to baselines (`results/sensitivity.py`)",
              lambda d: d.assign(**{"ACES-V2 vs baseline (%)": (d.mean_relative_diff * 100).round(2),
                                    "Holm p": d.p_holm.map(lambda v: f"{v:.2g}")})
              [["setting", "versus", "metric", "ACES-V2 vs baseline (%)", "Holm p"]])]
    extra += [
        ("S3_downgrade.csv", "S3 Downgrade and forgery attacks on the implementation (`results/downgrade_attack.py`; accepted / 500 attempts)",
         lambda d: d.pivot(index="attack", columns="variant", values="accepted").reset_index()
         [["attack", "ACES-V2", "no receiver policy", "no level binding", "no binding, no policy"]]),
        ("S10_governor.csv", "S10 Governor budget and low-battery rule, 2 attackers x 100 forged frames/s (`results/governor_fairness.py`)",
         lambda d: d.assign(**{"rho (%)": d.rho_percent, "routine at L3 (%)": (d.share_L3_cls1 * 100).round(1),
                               "coordination at L3 (%)": (d.share_L3_cls2 * 100).round(1),
                               "critical at L3 (%)": (d.share_L3_cls3 * 100).round(1),
                               "airtime (%)": (d.airtime_per_robot_s_per_s * 100).round(3),
                               "budget used (%)": (d.budget_used_share * 100).round(1),
                               "denied (budget)": d.escalations_denied_budget.round(0),
                               "non-critical escalations below 15 %: requested / granted":
                                   d.lowbatt_noncritical_requests.round(0).astype(str) + " / " + d.lowbatt_noncritical_granted.round(0).astype(str)})
         [["battery", "protocol", "rho (%)", "routine at L3 (%)", "coordination at L3 (%)", "critical at L3 (%)", "airtime (%)",
           "budget used (%)", "denied (budget)", "non-critical escalations below 15 %: requested / granted"]]),
        ("S11_fairness.csv", "S11 Q-learning fairness check (`results/governor_fairness.py`)",
         lambda d: d.assign(**{"airtime (%)": (d.airtime_per_robot_s_per_s * 100).round(3),
                               "coordination delivery (%)": (d.pdr_2 * 100).round(1),
                               "critical delivery (%)": (d.pdr_3 * 100).round(1),
                               "critical sent at L1 (%)": (d.share_L1_cls3 * 100).round(1),
                               "messages below MinLevel": d.below_min_level_sent.round(0),
                               "energy per delivered (mJ)": d.energy_per_delivered_mJ.round(3)})
         [["attack", "protocol", "airtime (%)", "coordination delivery (%)", "critical delivery (%)",
           "critical sent at L1 (%)", "messages below MinLevel", "energy per delivered (mJ)"]]),
    ]
    for fname, title, view in extra:
        path = os.path.join(SUMMARY, fname)
        if not os.path.exists(path):
            continue
        d = view(pd.read_csv(path))
        lines += [f"## {title}", "", "| " + " | ".join(d.columns) + " |", "|---" * len(d.columns) + "|"]
        lines += ["| " + " | ".join(str(v) for v in r) + " |" for r in d.itertuples(index=False)]
        lines.append("")
    lines += ["## Notes", "",
              "- A1-A3 coincide with ACES-V2 when there is no attack: hysteresis and the governor only act when "
              "the threat score moves, and the receiver policy only acts on forged low-level frames, which the "
              "network simulator does not inject (its effect is shown in S3 and in `verification/RESULTS.md`).",
              "- A3 (no governor) is identical to ACES-V2 in S1-S9: escalating all routine and coordination traffic "
              "adds at most 6.9 % bytes, below the default budget (10 %); in Figure F6 the A3 line is hidden under "
              "ACES-V2. S10 shows the effect of smaller budgets and of the 15 % battery rule.",
              "- S10: 'budget used' is averaged over all robots; robots near the attackers exhaust their own budget "
              "(hence the budget denials) while distant robots use little, so the average stays below 100 %.",
              "- S5: the simulator feeds only AEAD failures and the receive-rate ratio into the threat estimator; "
              "S5 therefore shows that jamming-induced loss does not raise the threat score through these signals.",
              "- B1-B3 have no adaptive levels; their 'Level 3' share is 100 % by definition.",
              "- Critical-message latency includes waiting for an EDHOC session with a robot that has just come "
              "into range (8 X25519 operations at 36.6 ms on an 80 MHz Cortex-M4).",
              "- S8: on the CC2420 receiving draws more current (18.8 mA) than transmitting (17.4 mA), so with an "
              "always-on radio total power barely depends on the protocol; active energy is the meaningful comparison.",
              "- Paired tests compare runs with the same seed; confidence intervals of independent means can overlap "
              "while paired differences are significant.", ""]
    with open(os.path.join(HERE, "RESULTS.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main():
    df = load()
    df["setting"] = [r[SETTING[r.scenario]] for _, r in df.iterrows()]
    summ = summarise(df)
    tests = paired_tests(df)
    figure(summ, "S1", ["airtime_per_robot_s_per_s", "sec_share_of_bytes", "pdr_2", "lat_p95_ms_2"], MAIN, "F1_S1_main")
    figure(summ, "S1", ["pdr_3", "lat_p95_ms_3", "energy_per_delivered_mJ", "handshakes_per_robot_min"], MAIN, "F2_S1_critical_energy")
    figure(summ, "S1", ["airtime_per_robot_s_per_s", "share_L3_cls2"],
           ["ACES-V2", "A1 no hysteresis", "A3 no governor", "A4 fixed L2"], "F3_S1_ablations")
    figure(summ, "S2", ["pdr_2", "pdr_3", "lat_p95_ms_2", "lat_p95_ms_3"], MAIN, "F4_S2_loss")
    figure(summ, "S4", ["mean_tau", "share_L3_cls1", "pdr_2", "airtime_per_robot_s_per_s"],
           ["ACES-V2", "B1 EDHOC+OSCORE", "B3 Static Ascon L3", "B4 Q-learning"], "F5_S4_dos")
    figure(summ, "S4", ["level_switches", "share_L3_cls1"], ["ACES-V2", "A1 no hysteresis", "A3 no governor"],
           "F6_S4_dos_ablations")
    figure(summ, "S5", ["mean_tau", "share_L3_cls1", "pdr_2"], ["ACES-V2", "B1 EDHOC+OSCORE", "B3 Static Ascon L3"],
           "F7_S5_jamming")
    figure(summ, "S7", ["handshakes_per_robot_min", "pdr_3", "lat_p95_ms_3"],
           ["ACES-V2", "B1 EDHOC+OSCORE", "B3 Static Ascon L3"], "F9_S7_mobility", categorical=True)
    level_shares(df)
    report(summ, tests)
    print("written:", sorted(os.listdir(FIG)))


if __name__ == "__main__":
    main()
