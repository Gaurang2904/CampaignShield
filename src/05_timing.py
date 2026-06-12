"""
Phase 5 — Timing Correlation  T(k)
Computes the Pearson |r| between a campaign's hourly activity profile
and the global hourly traffic profile.
"""

import argparse
import numpy as np
import pandas as pd
from scipy.stats import pearsonr
from dotenv import load_dotenv

load_dotenv()


def _hourly_series(ts_series: pd.Series, bins: int = 24) -> np.ndarray:
    """Returns a 24-bin hourly flow-count histogram."""
    hours = pd.to_datetime(ts_series).dt.hour
    counts = np.zeros(bins, dtype=float)
    for h, c in hours.value_counts().items():
        counts[int(h)] = c
    return counts


def compute_timing_correlation(
    campaign_ts: pd.Series,
    global_ts: pd.Series,
) -> float:
    """
    T(k) = |Pearson r| between campaign hourly profile and global hourly profile.
    Returns value in [0, 1].
    """
    h_campaign = _hourly_series(campaign_ts)
    h_global   = _hourly_series(global_ts)

    if h_campaign.std() == 0 or h_global.std() == 0:
        return 0.0

    r, _ = pearsonr(h_campaign, h_global)
    return float(abs(r))


def run(fp_df: pd.DataFrame, campaign_records: list[dict]) -> list[dict]:
    """
    fp_df must have columns: src_ip, hour_window, cluster_kmeans.
    Adds 'timing_corr' to each campaign record.
    """
    print(f"[timing] Computing timing correlation for {len(campaign_records)} campaigns ...")

    global_ts = fp_df["hour_window"]

    for rec in campaign_records:
        cluster_mask = fp_df["cluster_kmeans"] == rec["cluster_id"]
        campaign_ts  = fp_df.loc[cluster_mask, "hour_window"]

        T_k = compute_timing_correlation(campaign_ts, global_ts)
        rec["timing_corr"] = T_k
        print(f"[timing]   cluster {rec['cluster_id']}  T(k)={T_k:.3f}")

    return campaign_records


if __name__ == "__main__":
    print("Phase 5 is called by the pipeline orchestrator with in-memory data.")
