"""Build ACES-V2 calibration tables from the raw data in data/.

Outputs (written to data/calibration/):
  mavlink_message_sizes.csv   payload and MAVLink 2 wire sizes for every common.xml message
  px4_telemetry_summary.csv   real MAVLink link statistics per log and per MAVLink instance
  px4_flight_summary.csv      flight duration, speed, battery power and commands per log
  dji_m100_flight_power.csv   mean electrical power per flight (DJI Matrice 100 dataset)

Run:  python data/scripts/build_calibration_tables.py
Needs: pyulog, numpy, pandas
"""
import csv
import glob
import os
import xml.etree.ElementTree as ET

import numpy as np
import pandas as pd
from pyulog import ULog

DATA = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(DATA, "calibration")
os.makedirs(OUT, exist_ok=True)

# ---------------------------------------------------------------- MAVLink sizes
TYPE_SIZE = {"uint8_t": 1, "int8_t": 1, "char": 1, "uint8_t_mavlink_version": 1,
             "uint16_t": 2, "int16_t": 2, "uint32_t": 4, "int32_t": 4, "float": 4,
             "uint64_t": 8, "int64_t": 8, "double": 8}
MAV2_HEADER, MAV2_CRC, MAV2_SIGNATURE = 10, 2, 13


def field_size(ftype):
    if "[" in ftype:
        base, n = ftype.rstrip("]").split("[")
        return TYPE_SIZE[base] * int(n)
    return TYPE_SIZE[ftype]


def mavlink_sizes():
    rows = []
    for xml_name in ("minimal.xml", "common.xml"):
        root = ET.parse(os.path.join(DATA, "traffic_mavlink", xml_name)).getroot()
        for msg in root.iter("message"):
            base, ext, in_ext = 0, 0, False
            for child in msg:
                if child.tag == "extensions":
                    in_ext = True
                elif child.tag == "field":
                    size = field_size(child.get("type"))
                    if in_ext:
                        ext += size
                    else:
                        base += size
            payload_max = base + ext
            rows.append({
                "id": int(msg.get("id")), "name": msg.get("name"), "source": xml_name,
                "payload_base_B": base, "payload_max_B": payload_max,
                "mav2_wire_unsigned_B": MAV2_HEADER + payload_max + MAV2_CRC,
                "mav2_wire_signed_B": MAV2_HEADER + payload_max + MAV2_CRC + MAV2_SIGNATURE,
            })
    rows.sort(key=lambda r: r["id"])
    path = os.path.join(OUT, "mavlink_message_sizes.csv")
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"{path}: {len(rows)} messages")


# ---------------------------------------------------------------- PX4 logs
TOPICS = ["telemetry_status", "vehicle_command", "battery_status",
          "vehicle_local_position", "vehicle_status"]


def rate(counter, t_s):
    """Messages per second from a cumulative counter."""
    if len(counter) < 2 or t_s[-1] <= t_s[0]:
        return float("nan")
    return float(counter[-1] - counter[0]) / (t_s[-1] - t_s[0])


def px4_summaries():
    meta = {}
    sel = os.path.join(DATA, "px4_logs", "selected_logs.csv")
    if os.path.exists(sel):
        for r in csv.DictReader(open(sel, encoding="utf-8")):
            meta[r["log_id"]] = r
    tel_rows, flight_rows = [], []
    for path in sorted(glob.glob(os.path.join(DATA, "px4_logs", "*.ulg"))):
        log_id = os.path.splitext(os.path.basename(path))[0]
        ulog = ULog(path, TOPICS)
        hw = meta.get(log_id, {}).get("sys_hw", "")
        topics = {}
        for d in ulog.data_list:
            topics.setdefault(d.name, []).append(d)
        duration = (ulog.last_timestamp - ulog.start_timestamp) / 1e6

        for d in topics.get("telemetry_status", []):
            x = d.data
            t = x["timestamp"] / 1e6
            tel_rows.append({
                "log_id": log_id, "hardware": hw, "instance": d.multi_id,
                "link_type": int(np.median(x["type"])), "mavlink_v2": int(np.median(x["mavlink_v2"])),
                "configured_data_rate_Bps": float(np.median(x["data_rate"])),
                "tx_rate_avg_Bps": float(np.mean(x["tx_rate_avg"])),
                "rx_rate_avg_Bps": float(np.mean(x["rx_rate_avg"])),
                "tx_msgs_per_s": rate(x["tx_message_count"], t),
                "rx_msgs_per_s": rate(x["rx_message_count"], t),
                "mean_tx_bytes_per_msg": float(np.mean(x["tx_rate_avg"])) / max(rate(x["tx_message_count"], t), 1e-9),
                "rx_message_lost_rate_mean": float(np.mean(x["rx_message_lost_rate"])),
                "streams": int(np.median(x["streams"])),
            })

        row = {"log_id": log_id, "hardware": hw, "duration_s": round(duration, 1)}
        bat = topics.get("battery_status", [None])[0]
        if bat is not None:
            v, i = bat.data["voltage_v"], bat.data["current_a"]
            ok = (v > 1) & (i > 0)
            p = v[ok] * i[ok]
            row.update({
                "battery_voltage_mean_V": float(np.mean(v[ok])) if ok.any() else float("nan"),
                "battery_current_mean_A": float(np.mean(i[ok])) if ok.any() else float("nan"),
                "electrical_power_mean_W": float(np.mean(p)) if ok.any() else float("nan"),
                "electrical_power_p95_W": float(np.percentile(p, 95)) if ok.any() else float("nan"),
                "discharged_mAh": float(np.nanmax(bat.data["discharged_mah"])),
                "capacity_mAh": float(np.median(bat.data["capacity"])),
            })
        pos = topics.get("vehicle_local_position", [None])[0]
        if pos is not None:
            speed = np.hypot(pos.data["vx"], pos.data["vy"])
            row.update({"horizontal_speed_mean_mps": float(np.nanmean(speed)),
                        "horizontal_speed_max_mps": float(np.nanmax(speed))})
        cmd = topics.get("vehicle_command", [None])[0]
        if cmd is not None:
            ext = cmd.data["from_external"].astype(bool)
            row.update({"vehicle_commands_total": int(len(ext)),
                        "vehicle_commands_external": int(ext.sum()),
                        "external_commands_per_min": 60.0 * ext.sum() / max(duration, 1)})
        flight_rows.append(row)
        print(f"processed {log_id} ({hw})")

    pd.DataFrame(tel_rows).to_csv(os.path.join(OUT, "px4_telemetry_summary.csv"), index=False, float_format="%.3f")
    pd.DataFrame(flight_rows).to_csv(os.path.join(OUT, "px4_flight_summary.csv"), index=False, float_format="%.3f")


# ---------------------------------------------------------------- DJI M100
def dji_power():
    base = os.path.join(DATA, "drone_energy_dji_m100")
    params = pd.read_csv(os.path.join(base, "parameters.csv"))
    rows = []
    for _, p in params.iterrows():
        f = os.path.join(base, "flights", "flights", f"{int(p['flight'])}.csv")
        if not os.path.exists(f):
            continue
        d = pd.read_csv(f)
        power = d["battery_voltage"] * d["battery_current"].abs()
        dt = d["time"].diff().fillna(0)
        rows.append({
            "flight": int(p["flight"]), "route": p["route"], "speed_mps": p["speed"],
            "payload_g": p["payload"], "altitude_m": p["altitude"],
            "duration_s": float(d["time"].iloc[-1]),
            "power_mean_W": float(power.mean()), "power_p95_W": float(power.quantile(0.95)),
            "energy_Wh": float((power * dt).sum() / 3600.0),
            "voltage_start_V": float(d["battery_voltage"].iloc[0]),
            "voltage_end_V": float(d["battery_voltage"].iloc[-1]),
        })
    out = pd.DataFrame(rows).sort_values("flight")
    out.to_csv(os.path.join(OUT, "dji_m100_flight_power.csv"), index=False, float_format="%.3f")
    flights = out[out["route"].str.startswith(("R", "H"))]
    print(f"DJI: {len(out)} flights; flying mean power {flights['power_mean_W'].mean():.1f} W")


if __name__ == "__main__":
    mavlink_sizes()
    dji_power()
    px4_summaries()
