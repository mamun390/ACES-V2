"""Summarise attack signatures from the UAV Attack Dataset (Whelan et al., IEEE DataPort,
doi:10.21227/00dg-0d12) into data/calibration/attack_signatures.csv.

The rows are used to calibrate the threat-evidence model (Section 4.6 of the proposal):
MAVLink receive load and CPU load under Ping DoS, and GNSS/radio indicators under live
GPS jamming and spoofing, each compared with benign flights of the same vehicle.

Needs the dataset unzipped in data/attacks/uav_attack_dataset/ (manual download, login required).
Run:  python data/scripts/extract_attack_signatures.py
"""
import glob
import os

import numpy as np
import pandas as pd

DATA = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.join(DATA, "attacks", "uav_attack_dataset")
OUT = os.path.join(DATA, "calibration", "attack_signatures.csv")


def stats(prefix, series):
    s = pd.to_numeric(series, errors="coerce").dropna()
    if s.empty:
        return {}
    return {f"{prefix}_mean": s.mean(), f"{prefix}_p95": s.quantile(0.95), f"{prefix}_max": s.max()}


def per_log(folder):
    """Group CSVs in a folder by log prefix (everything before the topic name)."""
    logs = {}
    for f in glob.glob(os.path.join(folder, "*.csv")):
        base = os.path.basename(f)
        for topic in ("telemetry_status", "cpuload", "vehicle_gps_position", "radio_status"):
            tag = f"_{topic}_0.csv"
            if base.endswith(tag):
                logs.setdefault(base[: -len(tag)], {})[topic] = f
    return logs


def summarise(source, vehicle, condition, folder):
    rows = []
    for log, topics in sorted(per_log(folder).items()):
        row = {"source": source, "vehicle": vehicle, "condition": condition, "log": log}
        if "telemetry_status" in topics:
            t = pd.read_csv(topics["telemetry_status"])
            row["duration_s"] = (t["timestamp"].iloc[-1] - t["timestamp"].iloc[0]) / 1e6
            for col in ("rate_rx", "rate_tx", "rate_txerr", "rx_rate_avg", "tx_rate_avg", "rx_message_lost_rate"):
                if col in t:
                    row.update(stats(col, t[col]))
        if "cpuload" in topics:
            c = pd.read_csv(topics["cpuload"])
            row.update(stats("cpu_load", c["load"]))
        if "vehicle_gps_position" in topics:
            g = pd.read_csv(topics["vehicle_gps_position"])
            for col in ("jamming_indicator", "noise_per_ms", "satellites_used", "eph"):
                if col in g:
                    row.update(stats(f"gps_{col}", g[col]))
        if "radio_status" in topics:
            r = pd.read_csv(topics["radio_status"])
            for col in ("rssi", "noise", "rxerrors"):
                row.update(stats(f"radio_{col}", r[col]))
        rows.append(row)
    return rows


def main():
    rows = []
    sim = os.path.join(ROOT, "Simulated - OTU Survey")
    for vdir in sorted(glob.glob(os.path.join(sim, "PX4-*"))):
        for cdir in sorted(glob.glob(os.path.join(vdir, "*"))):
            if os.path.isdir(cdir):
                rows += summarise("simulated", os.path.basename(vdir), os.path.basename(cdir), cdir)
    live = os.path.join(ROOT, "Live GPS Spoofing and Jamming")
    for cdir in sorted(glob.glob(os.path.join(live, "*"))):
        if os.path.isdir(cdir):
            rows += summarise("live", "Holybro-S500", os.path.basename(cdir), cdir)

    df = pd.DataFrame(rows)
    df.to_csv(OUT, index=False, float_format="%.4f")
    print(f"{OUT}: {len(df)} logs")

    keep = [c for c in ("rate_rx_mean", "rate_rx_max", "cpu_load_mean", "cpu_load_max",
                        "gps_jamming_indicator_mean", "gps_noise_per_ms_mean", "gps_satellites_used_mean",
                        "radio_rssi_mean", "radio_noise_mean") if c in df]
    summary = df.groupby(["source", "vehicle", "condition"])[keep].mean(numeric_only=True)
    summary.insert(0, "n_logs", df.groupby(["source", "vehicle", "condition"]).size())
    summary.to_csv(OUT.replace(".csv", "_summary.csv"), float_format="%.4f")
    with pd.option_context("display.width", 250, "display.max_columns", 20):
        print(summary.round(3))


if __name__ == "__main__":
    np.seterr(all="ignore")
    main()
