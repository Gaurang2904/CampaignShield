"""
Phase 2 — Feature Engineering
Computes a 19-dimensional behavioural fingerprint per source IP per 1-hour window.
"""

import os
import argparse
from datetime import datetime

import numpy as np
import pandas as pd
from scipy.stats import entropy as scipy_entropy
from dotenv import load_dotenv

load_dotenv()

IOT_PORTS = {23, 2323, 8080, 8443, 5555, 7547, 37777, 9527, 554, 1900, 5000, 49152}

FEATURE_NAMES = [
    "f01_scan_entropy",       # F1
    "f02_beacon_cov",         # F2
    "f03_payload_asymmetry",  # F3
    "f04_proto_entropy",      # F4
    "f05_port_affinity",      # F5
    "f06_burst_score",        # F6
    "f07_night_ratio",        # F7
    "f08_flow_count",
    "f09_unique_dst_ips",
    "f10_unique_dst_ports",
    "f11_unique_src_ports",
    "f12_mean_duration",
    "f13_std_duration",
    "f14_tcp_ratio",
    "f15_udp_ratio",
    "f16_icmp_ratio",
    "f17_mean_pkt_size",
    "f18_syn_ratio",
    "f19_bytes_per_flow",
]


def _safe_entropy(series: pd.Series) -> float:
    counts = series.value_counts(normalize=True).values
    return float(scipy_entropy(counts, base=2)) if len(counts) > 1 else 0.0


def _beacon_cov(ts_series: pd.Series) -> float:
    if len(ts_series) < 3:
        return 0.0
    sorted_ts = ts_series.sort_values().values.astype("datetime64[s]").astype(np.int64)
    gaps = np.diff(sorted_ts)
    if gaps.mean() == 0:
        return 0.0
    return float(gaps.std() / gaps.mean())


def compute_fingerprints(flows_df: pd.DataFrame) -> pd.DataFrame:
    """
    Given a normalised flows DataFrame, compute one fingerprint row
    per (src_ip, hour_window) pair.
    """
    df = flows_df.copy()
    df["ts"] = pd.to_datetime(df["ts"])
    df["hour_window"] = df["ts"].dt.floor("h")

    total_flows_per_ip = df.groupby("src_ip").size().rename("ip_total_flows")
    df = df.join(total_flows_per_ip, on="src_ip")

    # Keep only IPs with ≥10 flows — removes noisy single-connection background IPs
    # and dramatically reduces the number of groups. Botnet IPs have 100s of flows.
    df = df[df["ip_total_flows"] >= 10]

    records = []
    grouped = df.groupby(["src_ip", "hour_window"])

    for (src_ip, hour_window), grp in grouped:
        n = len(grp)

        # F1 — Scan Entropy
        f01 = _safe_entropy(grp["dst_ip"])

        # F2 — C2 Beacon CoV
        f02 = _beacon_cov(grp["ts"])

        # F3 — Payload Asymmetry
        dst_bytes_sum = grp["dst_bytes"].sum()
        f03 = float(grp["src_bytes"].sum() / dst_bytes_sum) if dst_bytes_sum > 0 else 1.0

        # F4 — Protocol Entropy
        f04 = _safe_entropy(grp["proto"])

        # F5 — Port Affinity
        iot_flows = grp["dst_port"].isin(IOT_PORTS).sum()
        f05 = float(iot_flows / n)

        # F6 — Burst Score (peak hour flows / total flows for this IP)
        ip_total = grp["ip_total_flows"].iloc[0]
        f06 = float(n / ip_total) if ip_total > 0 else 0.0

        # F7 — Night-time Ratio (22:00–06:00)
        hours = grp["ts"].dt.hour
        night_mask = (hours >= 22) | (hours < 6)
        f07 = float(night_mask.sum() / n)

        # Derived stats F8–F19
        f08 = float(n)
        f09 = float(grp["dst_ip"].nunique())
        f10 = float(grp["dst_port"].nunique())
        f11 = float(grp["src_port"].nunique())
        f12 = float(grp["duration"].mean())
        f13 = float(grp["duration"].std()) if n > 1 else 0.0
        total_bytes = grp["src_bytes"].sum() + grp["dst_bytes"].sum()
        protos = grp["proto"].str.lower()
        f14 = float((protos == "tcp").sum() / n)
        f15 = float((protos == "udp").sum() / n)
        f16 = float((protos == "icmp").sum() / n)
        f17 = float(total_bytes / n) if n > 0 else 0.0
        # SYN approximation: tcp flows to a new dst_port with short duration
        syn_mask = (protos == "tcp") & (grp["duration"] < 0.1) & (grp["dst_bytes"] == 0)
        f18 = float(syn_mask.sum() / n)
        f19 = float(total_bytes / n) if n > 0 else 0.0

        label = grp["label"].mode()[0] if "label" in grp.columns else ""

        records.append({
            "src_ip":       src_ip,
            "hour_window":  hour_window,
            "f01": f01, "f02": f02, "f03": f03, "f04": f04, "f05": f05,
            "f06": f06, "f07": f07, "f08": f08, "f09": f09, "f10": f10,
            "f11": f11, "f12": f12, "f13": f13, "f14": f14, "f15": f15,
            "f16": f16, "f17": f17, "f18": f18, "f19": f19,
            "label": label,
        })

    result = pd.DataFrame(records)
    result = result.replace([np.inf, -np.inf], 0.0).fillna(0.0)
    return result


def run(job_id: str) -> pd.DataFrame:
    from database.db import get_session, Flow, Fingerprint

    session = get_session()
    try:
        rows = session.query(Flow).filter(Flow.job_id == job_id).all()
        if not rows:
            raise ValueError(f"No flows found for job_id={job_id}")

        flows_df = pd.DataFrame([{
            "ts": r.ts, "src_ip": r.src_ip, "dst_ip": r.dst_ip,
            "src_port": r.src_port, "dst_port": r.dst_port,
            "proto": r.proto, "src_bytes": r.src_bytes,
            "dst_bytes": r.dst_bytes, "duration": r.duration,
            "label": r.label,
        } for r in rows])

        print(f"[features] Computing fingerprints for {len(flows_df):,} flows ...")
        fp_df = compute_fingerprints(flows_df)
        fp_df["job_id"] = job_id
        fp_df["created_at"] = datetime.utcnow()

        col_map = {f"f{i:02d}": f"f{i:02d}" for i in range(1, 20)}
        records = []
        for _, row in fp_df.iterrows():
            rec = {"job_id": job_id, "src_ip": row["src_ip"],
                   "hour_window": row["hour_window"], "label": row["label"],
                   "created_at": row["created_at"]}
            for i in range(1, 20):
                rec[f"f{i:02d}"] = row[f"f{i:02d}"]
            records.append(rec)

        CHUNK = 2000
        for i in range(0, len(records), CHUNK):
            session.bulk_insert_mappings(Fingerprint, records[i:i + CHUNK])
            session.commit()

        print(f"[features] {len(fp_df):,} fingerprints stored.")
        return fp_df

    finally:
        session.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CampaignShield Phase 2 — Features")
    parser.add_argument("--job-id", required=True)
    args = parser.parse_args()
    run(args.job_id)
