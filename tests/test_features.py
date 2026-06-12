"""Unit tests for Phase 2 feature engineering formulas."""

import sys, os, importlib.util
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import numpy as np
import pandas as pd
import pytest
from datetime import datetime, timedelta

_spec = importlib.util.spec_from_file_location(
    "features",
    os.path.join(os.path.dirname(__file__), "..", "src", "02_features.py")
)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
compute_fingerprints = _mod.compute_fingerprints
_beacon_cov = _mod._beacon_cov
_safe_entropy = _mod._safe_entropy


def _make_flows(n=20, src_ip="1.2.3.4", hour="2023-01-01 10:00:00",
                dst_ips=None, protos=None, src_bytes=100, dst_bytes=500,
                duration=0.5, label="Botnet"):
    base = datetime.strptime(hour, "%Y-%m-%d %H:%M:%S")
    rows = []
    for i in range(n):
        rows.append({
            "ts":        base + timedelta(seconds=i * 30),
            "src_ip":    src_ip,
            "dst_ip":    dst_ips[i % len(dst_ips)] if dst_ips else f"10.0.0.{i % 20}",
            "src_port":  10000 + i,
            "dst_port":  80,
            "proto":     protos[i % len(protos)] if protos else "tcp",
            "src_bytes": src_bytes,
            "dst_bytes": dst_bytes,
            "duration":  duration,
            "label":     label,
        })
    return pd.DataFrame(rows)


class TestSafeEntropy:
    def test_uniform_distribution(self):
        s = pd.Series(["a", "b", "c", "d"])
        h = _safe_entropy(s)
        assert abs(h - 2.0) < 0.01  # log2(4) = 2

    def test_single_value(self):
        s = pd.Series(["a", "a", "a"])
        assert _safe_entropy(s) == 0.0


class TestBeaconCoV:
    def test_regular_beacon(self):
        base = datetime(2023, 1, 1, 10, 0, 0)
        ts = pd.Series([base + timedelta(seconds=30 * i) for i in range(20)])
        cov = _beacon_cov(ts)
        assert cov < 0.01  # perfectly regular → CoV ≈ 0

    def test_irregular_traffic(self):
        base = datetime(2023, 1, 1, 10, 0, 0)
        gaps = [1, 300, 2, 400, 5, 600, 3]
        ts_vals = [base]
        for g in gaps:
            ts_vals.append(ts_vals[-1] + timedelta(seconds=g))
        cov = _beacon_cov(pd.Series(ts_vals))
        assert cov > 0.5

    def test_too_few_flows(self):
        base = datetime(2023, 1, 1)
        ts = pd.Series([base, base + timedelta(seconds=10)])
        assert _beacon_cov(ts) == 0.0


class TestComputeFingerprints:
    def test_output_shape(self):
        df = _make_flows(n=30)
        fp = compute_fingerprints(df)
        assert len(fp) >= 1
        for col in [f"f{i:02d}" for i in range(1, 20)]:
            assert col in fp.columns

    def test_no_inf_or_nan(self):
        df = _make_flows(n=30)
        fp = compute_fingerprints(df)
        numeric = fp[[f"f{i:02d}" for i in range(1, 20)]]
        assert not numeric.isnull().any().any()
        assert not np.isinf(numeric.values).any()

    def test_payload_asymmetry_exfil(self):
        """High src_bytes vs low dst_bytes → F3 >> 1 (exfiltration pattern)."""
        df = _make_flows(n=20, src_bytes=10000, dst_bytes=10)
        fp = compute_fingerprints(df)
        assert fp["f03"].iloc[0] > 5.0

    def test_night_ratio_all_night(self):
        df = _make_flows(n=20, hour="2023-01-01 23:00:00")
        fp = compute_fingerprints(df)
        assert fp["f07"].iloc[0] == pytest.approx(1.0)

    def test_port_affinity_iot(self):
        """All flows to IoT port 23 → F5 = 1.0"""
        df = _make_flows(n=20)
        df["dst_port"] = 23
        fp = compute_fingerprints(df)
        assert fp["f05"].iloc[0] == pytest.approx(1.0)

    def test_protocol_entropy_single_proto(self):
        """Single protocol → F4 = 0"""
        df = _make_flows(n=20, protos=["tcp"])
        fp = compute_fingerprints(df)
        assert fp["f04"].iloc[0] == pytest.approx(0.0)

    def test_multiple_ips_grouped_separately(self):
        df1 = _make_flows(n=20, src_ip="1.1.1.1")
        df2 = _make_flows(n=20, src_ip="2.2.2.2")
        fp = compute_fingerprints(pd.concat([df1, df2], ignore_index=True))
        assert set(fp["src_ip"]) == {"1.1.1.1", "2.2.2.2"}
