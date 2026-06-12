"""
CampaignShield Pipeline Orchestrator
Chains all 9 phases. Supports --demo mode (synthetic data, no DB/API keys needed)
and --zip mode (real CTU-13 data).

Usage:
  python src/pipeline.py --demo
  python src/pipeline.py --zip C:/path/to/CTU-13.zip
  python src/pipeline.py --zip C:/path/to/CTU-13.zip --max-scenarios 2
"""

import os
import sys
import argparse
import uuid
import importlib.util
from datetime import datetime

import numpy as np
import pandas as pd
from dotenv import load_dotenv

load_dotenv()

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load(name: str, filepath: str):
    spec = importlib.util.spec_from_file_location(name, filepath)
    mod  = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SRC = os.path.join(os.path.dirname(__file__))

ingest_mod       = _load("ingest",       os.path.join(SRC, "01_ingest.py"))
features_mod     = _load("features",     os.path.join(SRC, "02_features.py"))
clustering_mod   = _load("clustering",   os.path.join(SRC, "03_clustering.py"))
infra_mod        = _load("infra",        os.path.join(SRC, "04_infrastructure.py"))
timing_mod       = _load("timing",       os.path.join(SRC, "05_timing.py"))
attribution_mod  = _load("attribution",  os.path.join(SRC, "06_attribution.py"))
threat_mod       = _load("threat",       os.path.join(SRC, "07_threat_intel.py"))
drift_mod        = _load("drift",        os.path.join(SRC, "08_drift.py"))
report_mod       = _load("report",       os.path.join(SRC, "09_report.py"))


def _build_campaign_records(fp_df: pd.DataFrame) -> list[dict]:
    records = []
    for cluster_id in sorted(fp_df["cluster_kmeans"].unique()):
        mask = fp_df["cluster_kmeans"] == cluster_id
        ips  = list(fp_df.loc[mask, "src_ip"].unique())
        records.append({
            "cluster_id": int(cluster_id),
            "ips":        ips,
            "ip_count":   len(ips),
        })
    return records


def run_pipeline(
    job_id: str,
    flows_df: pd.DataFrame,
    demo: bool = False,
) -> list[dict]:
    print(f"\n{'='*60}")
    print(f"  CampaignShield Pipeline  job_id={job_id}")
    print(f"  Mode={'DEMO' if demo else 'LIVE'}  Flows={len(flows_df):,}")
    print(f"{'='*60}\n")

    # Phase 2 — Feature engineering
    print("[pipeline] Phase 2: Feature engineering ...")
    fp_df = features_mod.compute_fingerprints(flows_df)
    print(f"[pipeline] {len(fp_df):,} fingerprint vectors computed.")

    # Phase 3 — Clustering
    print("[pipeline] Phase 3: Clustering ...")
    fp_df, best_k, sil_scores = clustering_mod.run_in_memory(fp_df)

    # Build campaign stubs
    campaign_records = _build_campaign_records(fp_df)

    # Phase 4 — Infrastructure overlap
    print("[pipeline] Phase 4: Infrastructure overlap ...")
    campaign_records = infra_mod.run(job_id, fp_df, campaign_records)

    # Phase 5 — Timing correlation
    print("[pipeline] Phase 5: Timing correlation ...")
    campaign_records = timing_mod.run(fp_df, campaign_records)

    # Phase 7 — Threat intel (before attribution so M is ready)
    print("[pipeline] Phase 7: Threat intelligence ...")
    campaign_records = threat_mod.run(campaign_records)

    # Phase 6 — Attribution confidence
    print("[pipeline] Phase 6: Attribution confidence ...")
    campaign_records = attribution_mod.run(job_id, fp_df, campaign_records)

    # Phase 8 — Temporal drift
    print("[pipeline] Phase 8: Temporal drift ...")
    campaign_records = drift_mod.run(job_id, fp_df, campaign_records)

    # Phase 9 — Reports
    print("[pipeline] Phase 9: Generating reports ...")
    paths = report_mod.run(job_id, campaign_records)

    # ── Persist data for dashboard (no DB needed) ──
    import json as _json
    from pathlib import Path as _Path
    _proc = _Path("data/processed")
    _proc.mkdir(parents=True, exist_ok=True)

    # Add semantic feature names as extra columns (AttribIQ-style naming)
    _SEMANTIC = {
        "f01": "scan_entropy",    "f02": "c2_beacon_score",  "f03": "payload_asymmetry",
        "f04": "proto_entropy",   "f05": "port_affinity",    "f06": "burst_score",
        "f07": "night_ratio",     "f08": "flow_count",       "f09": "unique_dst_ips",
        "f10": "unique_dst_ports","f11": "unique_src_ports", "f12": "avg_duration",
        "f13": "std_duration",    "f14": "tcp_ratio",        "f15": "udp_ratio",
        "f16": "icmp_ratio",      "f17": "bytes_per_pkt",    "f18": "syn_ratio",
        "f19": "bytes_per_flow",
    }
    fp_save = fp_df.copy()
    for old, new in _SEMANTIC.items():
        if old in fp_save.columns:
            fp_save[new] = fp_save[old]

    # Save fingerprints with cluster labels and semantic names
    try:
        fp_save.to_parquet(str(_proc / "fingerprints.parquet"), index=False)
    except Exception:
        fp_save.to_csv(str(_proc / "fingerprints.csv"), index=False)

    # Derive per-campaign top label from fingerprints
    for rec in campaign_records:
        cid  = rec["cluster_id"]
        mask = fp_df["cluster_kmeans"] == cid
        labels = fp_df.loc[mask, "label"] if "label" in fp_df.columns else []
        if len(labels) > 0:
            from collections import Counter
            rec["top_label"] = Counter(labels).most_common(1)[0][0]
        else:
            rec["top_label"] = "Unknown"
        # Dominant /24 subnet
        ips = rec.get("ips", [])
        if ips:
            subnets = [".".join(ip.split(".")[:3]) for ip in ips]
            rec["dominant_subnet"] = Counter(subnets).most_common(1)[0][0]
        else:
            rec["dominant_subnet"] = ""

    # Save rich result for dashboard
    result = {
        "job_id":      job_id,
        "generated":   datetime.utcnow().isoformat() + "Z",
        "total_flows": len(flows_df),
        "total_ips":   int(fp_df["src_ip"].nunique()) if "src_ip" in fp_df.columns else 0,
        "demo":        demo,
        "campaigns":   campaign_records,
    }
    (_proc / "latest_result.json").write_text(
        _json.dumps(result, indent=2, default=str)
    )

    # Print summary table
    print(f"\n{'='*60}")
    print(f"  RESULTS — {len(campaign_records)} campaigns identified")
    print(f"{'='*60}")
    print(f"  {'C':>4}  {'IPs':>5}  {'B':>5}  {'I':>5}  {'T':>5}  {'M':>5}  {'C(k)':>6}  Drift")
    print(f"  {'-'*52}")
    for r in sorted(campaign_records, key=lambda x: -x.get("confidence", 0)):
        print(
            f"  C{r['cluster_id']:>3}  {r['ip_count']:>5}  "
            f"{r.get('cohesion',0):>5.2f}  "
            f"{r.get('infra_overlap',0):>5.2f}  "
            f"{r.get('timing_corr',0):>5.2f}  "
            f"{r.get('threat_match',0):>5.2f}  "
            f"{r.get('confidence',0):>6.2f}  "
            f"{'YES' if r.get('drift_flagged') else 'no'}"
        )
    print(f"\n  Reports: {paths}")
    return campaign_records


def run_demo() -> list[dict]:
    from src.demo_generator import generate_demo_flows
    job_id   = f"demo-{uuid.uuid4().hex[:8]}"
    flows_df = generate_demo_flows(n=40000)
    return run_pipeline(job_id, flows_df, demo=True)


def run_zip(zip_path: str, max_scenarios: int | None = None) -> list[dict]:
    job_id   = str(uuid.uuid4())
    flows_df = ingest_mod.ingest_zip_to_df(zip_path, max_scenarios=max_scenarios)
    return run_pipeline(job_id, flows_df, demo=False)


def run_csv(csv_path: str, sample: int | None = None) -> list[dict]:
    job_id   = str(uuid.uuid4())
    flows_df = ingest_mod.ingest_csv_to_df(csv_path, sample=sample)
    return run_pipeline(job_id, flows_df, demo=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CampaignShield Pipeline")
    group  = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--demo", action="store_true", help="Run on 40k synthetic flows")
    group.add_argument("--zip",  help="Path to CTU-13 zip archive")
    group.add_argument("--csv",  help="Path to a single CTU-13 CSV file")
    parser.add_argument("--max-scenarios", type=int, help="Limit binetflow files from zip")
    parser.add_argument("--sample", type=int, help="Random sample N rows from CSV (e.g. 200000)")
    args = parser.parse_args()

    if args.demo:
        run_demo()
    elif args.zip:
        run_zip(args.zip, args.max_scenarios)
    else:
        run_csv(args.csv, args.sample)
