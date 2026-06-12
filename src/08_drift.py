"""
Phase 8 — Temporal Drift Detection  F14
Splits each campaign timeline into 6-hour windows, computes the centroid
fingerprint per window, and flags campaigns where consecutive centroid
cosine distance > 0.15 (indicating a mid-campaign tactic change).

drift(w, w+1) = 1 - cos(centroid_w, centroid_{w+1})
"""

import argparse
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
from sklearn.metrics.pairwise import cosine_similarity
from dotenv import load_dotenv

load_dotenv()

FEATURE_COLS  = [f"f{i:02d}" for i in range(1, 20)]
WINDOW_HOURS  = 6
DRIFT_THRESHOLD = 0.15


def compute_drift(
    fp_df: pd.DataFrame,
    cluster_id: int,
) -> tuple[bool, list[dict]]:
    """
    Returns (drift_flagged, [drift_event_dicts]).
    drift_event_dicts have keys: window_start, window_end, drift_score.
    """
    mask  = fp_df["cluster_kmeans"] == cluster_id
    cdf   = fp_df.loc[mask].copy()
    cdf["hour_window"] = pd.to_datetime(cdf["hour_window"])
    cdf["window_6h"]   = cdf["hour_window"].dt.floor(f"{WINDOW_HOURS}h")

    windows = sorted(cdf["window_6h"].unique())
    if len(windows) < 2:
        return False, []

    centroids = {}
    for w in windows:
        X = cdf.loc[cdf["window_6h"] == w, FEATURE_COLS].values.astype(np.float32)
        centroids[w] = X.mean(axis=0)

    events = []
    flagged = False
    for i in range(len(windows) - 1):
        w0, w1 = windows[i], windows[i + 1]
        c0 = centroids[w0].reshape(1, -1)
        c1 = centroids[w1].reshape(1, -1)
        cos_sim = cosine_similarity(c0, c1)[0][0]
        drift_score = float(1.0 - cos_sim)
        if drift_score > DRIFT_THRESHOLD:
            flagged = True
            events.append({
                "window_start": w0.to_pydatetime(),
                "window_end":   w1.to_pydatetime(),
                "drift_score":  drift_score,
            })

    return flagged, events


def run(
    job_id: str,
    fp_df: pd.DataFrame,
    campaign_records: list[dict],
) -> list[dict]:
    """
    Adds 'drift_flagged' and 'drift_events' to each campaign record.
    Persists drift events to DB.
    """
    from database.db import get_session, DriftEvent, Campaign

    print(f"[drift] Detecting temporal drift for {len(campaign_records)} campaigns ...")
    # Compute drift in-memory first
    for rec in campaign_records:
        cluster_id = rec["cluster_id"]
        flagged, events = compute_drift(fp_df, cluster_id)
        rec["drift_flagged"] = flagged
        rec["drift_events"]  = events
        status = "DRIFT DETECTED" if flagged else "stable"
        print(f"[drift]   cluster {cluster_id:2d}  {status}  ({len(events)} events)")

    # Best-effort DB persist
    try:
        session = get_session()
        for rec in campaign_records:
            db_id  = rec.get("db_id")
            if rec["drift_flagged"] and db_id:
                session.query(Campaign).filter_by(id=db_id).update({"drift_flagged": 1})
                for ev in rec["drift_events"]:
                    session.add(DriftEvent(
                        campaign_id  = db_id,
                        window_start = ev["window_start"],
                        window_end   = ev["window_end"],
                        drift_score  = ev["drift_score"],
                    ))
        session.commit()
        session.close()
    except Exception as e:
        print(f"[drift] DB unavailable (demo mode ok): {e.__class__.__name__}")

    return campaign_records


if __name__ == "__main__":
    print("Phase 8 is called by the pipeline orchestrator with in-memory data.")
