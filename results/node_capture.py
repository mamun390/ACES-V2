"""S6 node capture (proposal goal G6): traffic exposed when one robot is captured.

Adversary: records every frame from the start of the mission and captures robot c at a
uniformly random time t_c, extracting all keys c holds at that moment. Neighbours revoke c
D seconds later (signed revocation, re-key).

What c's keys open: frames sent to c (its pairwise sessions) and broadcasts c was entitled to
receive, back to the start of the current key epoch, and forward until revocation. Traffic
between other robots is never exposed (pairwise keys), for every protocol.

Key epochs:
  ACES-V2 / B3 / B4 : one-way key update per level: Level 1 every 3600 s, Level 2 every 600 s,
                      Level 3 fresh EDHOC every 60 s (protocol/constants.py); old keys erased
  B1 EDHOC+OSCORE, B2: session keys from the first handshake, no re-keying
Reception rates and level shares come from the S1 simulation runs (25 robots).
Writes results/summary/S6_node_capture.csv and results/figures/F10_S6_node_capture.{pdf,png}.
"""
import os

import matplotlib

os.environ.setdefault("SOURCE_DATE_EPOCH", "0")   # reproducible PDF metadata

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from analyze import COLORS, FIG, GRID, INK, MAIN, MUTED, SUMMARY, style  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
EPOCH = {1: 3600.0, 2: 600.0, 3: 60.0}
NO_REKEY = {"B1 EDHOC+OSCORE", "B2 X25519+ChaCha20"}
D_REVOKE = 5.0
K_NEIGHBOURS = 6.0
RATE = {1: 2.5, 2: 10.0, 3: 1 / 60}          # messages/s per robot (simulation/params.py STREAMS)
CLASS = {1: "Routine", 2: "Coordination", 3: "Critical"}
MISSIONS = {"Drone flight (25 min)": 1500.0, "Ground robot shift (12 h)": 43200.0}


def mean_backward_window(epoch: float, mission: float) -> float:
    """E[min(age of current epoch, t_c)] with t_c ~ U(0, M) and epoch phase ~ U(0, T)."""
    t = np.linspace(0, mission, 2001)[1:]
    a = np.linspace(0, epoch, 401)[1:]
    return float(np.minimum(a[None, :], t[:, None]).mean())


def main():
    s1 = pd.read_csv(os.path.join(HERE, "data", "S1.csv"))
    s1 = s1[s1.n_robots == 25]
    rows = []
    for mission_name, M in MISSIONS.items():
        for p in MAIN:
            g = s1[s1.protocol == p]
            for c in (1, 2, 3):
                pdr = g[f"pdr_{c}"].mean()
                rx = RATE[c] * (K_NEIGHBOURS if c < 3 else 1.0) * pdr      # receptions per s at robot c
                if p in NO_REKEY:
                    window = M / 2
                else:
                    shares = {l: g[f"share_L{l}_cls{c}"].mean() for l in (1, 2, 3)}
                    window = sum(sh * mean_backward_window(EPOCH[l], M) for l, sh in shares.items())
                exposed = rx * (window + D_REVOKE)
                total = rx * M
                rows.append({"mission": mission_name, "protocol": p, "class": CLASS[c],
                             "mean_backward_window_s": window, "exposed_messages": exposed,
                             "share_of_robot_traffic": exposed / total})
    out = pd.DataFrame(rows)
    out.to_csv(os.path.join(SUMMARY, "S6_node_capture.csv"), index=False, float_format="%.4g")

    fig, axes = plt.subplots(1, 2, figsize=(7.4, 3.0), sharey=True)
    for ax, mission_name in zip(axes, MISSIONS):
        d = out[out.mission == mission_name]
        x = np.arange(3)
        w = 0.16
        for k, p in enumerate(MAIN):
            y = [d[(d.protocol == p) & (d["class"] == CLASS[c])].share_of_robot_traffic.iloc[0] * 100 for c in (1, 2, 3)]
            ax.bar(x + (k - 2) * w, y, width=w * 0.9, color=COLORS[p], label=p, zorder=3)
        ax.set_xticks(x, [CLASS[c] for c in (1, 2, 3)])
        ax.set_ylim(0, 100)
        ax.set_axisbelow(True)
        style(ax, mission_name, "Message class", "% of received traffic exposed")
    axes[1].set_ylabel("")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=3, frameon=False, fontsize=8, bbox_to_anchor=(0.5, -0.1))
    fig.tight_layout(rect=(0, 0.1, 1, 1))
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(FIG, f"F10_S6_node_capture.{ext}"), dpi=300 if ext == "png" else None,
                    bbox_inches="tight", facecolor="white")
    plt.close(fig)
    with pd.option_context("display.width", 200):
        print(out.assign(share=lambda d: (d.share_of_robot_traffic * 100).round(1),
                         window=lambda d: d.mean_backward_window_s.round(0))[["mission", "protocol", "class", "window", "share"]].to_string(index=False))


if __name__ == "__main__":
    main()
