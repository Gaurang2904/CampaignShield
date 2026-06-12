"""
Phase 3 — Clustering
Runs K-Means (k=2..15) and HDBSCAN on the 19-dim fingerprint vectors.
Selects optimal k by maximising Silhouette Score (F8).
Assigns each fingerprint to a campaign cluster.
"""

import argparse
from datetime import datetime

import numpy as np
import pandas as pd
from sklearn.cluster import KMeans, HDBSCAN
from sklearn.metrics import silhouette_score
from sklearn.preprocessing import StandardScaler
from dotenv import load_dotenv

load_dotenv()

FEATURE_COLS = [f"f{i:02d}" for i in range(1, 20)]
K_MIN, K_MAX = 2, 15
RANDOM_STATE = 42


def _load_fingerprints(job_id: str) -> pd.DataFrame:
    from database.db import get_session, Fingerprint
    session = get_session()
    try:
        rows = session.query(Fingerprint).filter(Fingerprint.job_id == job_id).all()
        if not rows:
            raise ValueError(f"No fingerprints for job_id={job_id}")
        data = [{
            "id": r.id, "src_ip": r.src_ip, "hour_window": r.hour_window,
            "label": r.label,
            **{f"f{i:02d}": getattr(r, f"f{i:02d}") for i in range(1, 20)}
        } for r in rows]
        return pd.DataFrame(data)
    finally:
        session.close()


def select_optimal_k(X: np.ndarray) -> tuple[int, dict[int, float]]:
    """Sweep k=2..15, return (best_k, {k: silhouette_score})."""
    scores: dict[int, float] = {}
    n_samples = X.shape[0]
    k_max = min(K_MAX, n_samples - 1)

    for k in range(K_MIN, k_max + 1):
        km = KMeans(n_clusters=k, random_state=RANDOM_STATE, n_init=10)
        labels = km.fit_predict(X)
        if len(set(labels)) < 2:
            continue
        s = silhouette_score(X, labels)
        scores[k] = float(s)
        print(f"[cluster] k={k:2d}  silhouette={s:.4f}")

    best_k = max(scores, key=scores.get)
    return best_k, scores


def run_kmeans(X: np.ndarray, k: int) -> np.ndarray:
    km = KMeans(n_clusters=k, random_state=RANDOM_STATE, n_init=10)
    return km.fit_predict(X)


def run_hdbscan(X: np.ndarray, min_cluster_size: int = 5) -> np.ndarray:
    clusterer = HDBSCAN(min_cluster_size=min_cluster_size, metric="euclidean")
    return clusterer.fit_predict(X)


def run(job_id: str) -> pd.DataFrame:
    from database.db import get_session, Fingerprint

    fp_df = _load_fingerprints(job_id)
    print(f"[cluster] Loaded {len(fp_df):,} fingerprint vectors.")

    X_raw = fp_df[FEATURE_COLS].values.astype(np.float32)
    scaler = StandardScaler()
    X = scaler.fit_transform(X_raw)

    # Select optimal k
    best_k, sil_scores = select_optimal_k(X)
    print(f"[cluster] Optimal k={best_k}  (silhouette={sil_scores[best_k]:.4f})")

    # K-Means assignment
    km_labels = run_kmeans(X, best_k)
    fp_df["cluster_kmeans"] = km_labels

    # HDBSCAN for validation
    hdb_labels = run_hdbscan(X)
    fp_df["cluster_hdbscan"] = hdb_labels

    noise_pct = (hdb_labels == -1).mean() * 100
    hdb_clusters = len(set(hdb_labels) - {-1})
    print(f"[cluster] HDBSCAN: {hdb_clusters} clusters, {noise_pct:.1f}% noise points.")

    # Persist cluster assignments back to fingerprints table
    session = get_session()
    try:
        for _, row in fp_df.iterrows():
            session.query(__import__("database.db", fromlist=["Fingerprint"]).Fingerprint)\
                .filter_by(id=int(row["id"]))\
                .update({"f08": float(row["cluster_kmeans"])})
        session.commit()
    finally:
        session.close()

    print(f"[cluster] Cluster assignments stored. Campaign count (K-Means): {best_k}")
    return fp_df, best_k, sil_scores


def run_in_memory(fp_df: pd.DataFrame) -> tuple[pd.DataFrame, int, dict]:
    """In-memory version used by pipeline.py (no DB dependency)."""
    X_raw = fp_df[FEATURE_COLS].values.astype(np.float32)
    scaler = StandardScaler()
    X = scaler.fit_transform(X_raw)

    best_k, sil_scores = select_optimal_k(X)
    print(f"[cluster] Optimal k={best_k}  (silhouette={sil_scores[best_k]:.4f})")

    km_labels  = run_kmeans(X, best_k)
    hdb_labels = run_hdbscan(X)

    fp_df = fp_df.copy()
    fp_df["cluster_kmeans"]  = km_labels
    fp_df["cluster_hdbscan"] = hdb_labels
    return fp_df, best_k, sil_scores


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CampaignShield Phase 3 — Clustering")
    parser.add_argument("--job-id", required=True)
    args = parser.parse_args()
    run(args.job_id)
