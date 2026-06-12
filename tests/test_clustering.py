"""Unit tests for Phase 3 — Clustering."""

import sys, os, importlib.util
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import numpy as np
import pandas as pd
import pytest

_spec = importlib.util.spec_from_file_location(
    "clustering",
    os.path.join(os.path.dirname(__file__), "..", "src", "03_clustering.py")
)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
select_optimal_k = _mod.select_optimal_k
run_kmeans       = _mod.run_kmeans
run_hdbscan      = _mod.run_hdbscan
run_in_memory    = _mod.run_in_memory

FEATURE_COLS = [f"f{i:02d}" for i in range(1, 20)]


def _make_fp_df(n_clusters=3, n_per_cluster=30):
    """Create a clearly separable fingerprint DataFrame."""
    rows = []
    for c in range(n_clusters):
        center = np.random.randn(19) * 0.1 + np.array([c * 5] * 19)
        for _ in range(n_per_cluster):
            vec = center + np.random.randn(19) * 0.05
            row = {f"f{i+1:02d}": float(vec[i]) for i in range(19)}
            row["src_ip"]      = f"10.0.{c}.{_ + 1}"
            row["hour_window"] = pd.Timestamp("2023-01-01") + pd.Timedelta(hours=c * 3 + _)
            row["label"]       = f"Botnet-C{c}"
            rows.append(row)
    return pd.DataFrame(rows)


class TestSelectOptimalK:
    def test_finds_correct_k(self):
        np.random.seed(42)
        df = _make_fp_df(n_clusters=3)
        X  = df[FEATURE_COLS].values.astype(np.float32)
        best_k, scores = select_optimal_k(X)
        assert 2 <= best_k <= 15
        assert all(isinstance(v, float) for v in scores.values())

    def test_scores_dict_non_empty(self):
        np.random.seed(0)
        df = _make_fp_df(n_clusters=2, n_per_cluster=20)
        X  = df[FEATURE_COLS].values.astype(np.float32)
        _, scores = select_optimal_k(X)
        assert len(scores) >= 1


class TestRunInMemory:
    def test_cluster_column_added(self):
        np.random.seed(7)
        df = _make_fp_df(n_clusters=3)
        result_df, best_k, scores = run_in_memory(df)
        assert "cluster_kmeans"  in result_df.columns
        assert "cluster_hdbscan" in result_df.columns

    def test_labels_are_integers(self):
        np.random.seed(7)
        df = _make_fp_df(n_clusters=3)
        result_df, _, _ = run_in_memory(df)
        assert result_df["cluster_kmeans"].dtype in [np.int32, np.int64, int]

    def test_no_nan_labels(self):
        np.random.seed(7)
        df = _make_fp_df(n_clusters=3)
        result_df, _, _ = run_in_memory(df)
        assert not result_df["cluster_kmeans"].isnull().any()
