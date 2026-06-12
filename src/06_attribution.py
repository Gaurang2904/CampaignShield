"""
Phase 6 — Attribution Confidence  C(k)
Computes:
  B(k) — Behavioural Cohesion (mean pairwise cosine similarity)
  C(k) = 0.35·B(k) + 0.25·I(k) + 0.20·T(k) + 0.20·M(k)
Persists campaign records to MySQL.
"""

import argparse
from datetime import datetime

import numpy as np
import pandas as pd
from sklearn.metrics.pairwise import cosine_similarity
from dotenv import load_dotenv

load_dotenv()

FEATURE_COLS = [f"f{i:02d}" for i in range(1, 20)]
W1, W2, W3, W4 = 0.35, 0.25, 0.20, 0.20  # weights sum to 1.0


def compute_behavioural_cohesion(X: np.ndarray) -> float:
    """
    B(k) = mean pairwise cosine similarity.
    Uses 200 random pairs for large clusters (AttribIQ approach) — O(n) instead of O(n²).
    """
    n = X.shape[0]
    if n < 2:
        return 1.0
    if n <= 10:
        sim_matrix = cosine_similarity(X)
        upper = sim_matrix[np.triu_indices(n, k=1)]
        return float(upper.mean())
    # Sample 200 random pairs for large clusters
    rng = np.random.default_rng(42)
    sims = []
    for _ in range(200):
        i, j = rng.choice(n, size=2, replace=False)
        norm_i = np.linalg.norm(X[i])
        norm_j = np.linalg.norm(X[j])
        if norm_i > 0 and norm_j > 0:
            sims.append(float(np.dot(X[i], X[j]) / (norm_i * norm_j)))
    return float(np.mean(sims)) if sims else 0.0


def compute_confidence(B: float, I: float, T: float, M: float) -> float:
    """C(k) = 0.35·B + 0.25·I + 0.20·T + 0.20·M  ∈ [0, 1]"""
    return float(np.clip(W1 * B + W2 * I + W3 * T + W4 * M, 0.0, 1.0))


def run(
    job_id: str,
    fp_df: pd.DataFrame,
    campaign_records: list[dict],
) -> list[dict]:
    """
    fp_df: fingerprint DataFrame with cluster_kmeans column.
    campaign_records: list of dicts with infra_overlap, timing_corr, threat_match.
    Returns updated records with cohesion, confidence; persists to DB.
    """
    from database.db import get_session, Campaign, CampaignIP

    print(f"[attribution] Computing confidence scores for {len(campaign_records)} campaigns ...")

    # Compute scores in-memory first (no DB dependency)
    for rec in campaign_records:
        cluster_id = rec["cluster_id"]
        mask = fp_df["cluster_kmeans"] == cluster_id
        X = fp_df.loc[mask, FEATURE_COLS].values.astype(np.float32)

        B = compute_behavioural_cohesion(X)
        I = rec.get("infra_overlap", 0.0)
        T = rec.get("timing_corr", 0.0)
        M = rec.get("threat_match", 0.0)
        C = compute_confidence(B, I, T, M)

        rec.update({"cohesion": B, "confidence": C})
        rec.setdefault("ips", list(fp_df.loc[mask, "src_ip"].unique()))
        rec["db_id"] = None

        print(
            f"[attribution]   cluster {cluster_id:2d}  "
            f"B={B:.3f}  I={I:.3f}  T={T:.3f}  M={M:.3f}  C={C:.3f}"
        )

    # Best-effort DB persist (skipped if MySQL not running)
    try:
        session = get_session()
        for rec in campaign_records:
            cluster_id = rec["cluster_id"]
            ips = rec.get("ips", [])
            ip_asns  = rec.get("ip_asns", {})
            ip_scores = rec.get("ip_scores", {})

            campaign = Campaign(
                job_id        = job_id,
                cluster_id    = cluster_id,
                ip_count      = len(ips),
                cohesion      = rec["cohesion"],
                infra_overlap = rec.get("infra_overlap", 0.0),
                timing_corr   = rec.get("timing_corr", 0.0),
                threat_match  = rec.get("threat_match", 0.0),
                confidence    = rec["confidence"],
                drift_flagged = 0,
                created_at    = datetime.utcnow(),
            )
            session.add(campaign)
            session.flush()
            for ip in ips:
                session.add(CampaignIP(
                    campaign_id = campaign.id,
                    ip          = ip,
                    asn         = ip_asns.get(ip, ""),
                    abuse_score = ip_scores.get(ip, {}).get("abuse", 0),
                    vt_score    = ip_scores.get(ip, {}).get("vt", 0),
                ))
            rec["db_id"] = campaign.id
        session.commit()
        session.close()
    except Exception as e:
        print(f"[attribution] DB unavailable (demo mode ok): {e.__class__.__name__}")

    return campaign_records


if __name__ == "__main__":
    print("Phase 6 is called by the pipeline orchestrator with in-memory data.")
