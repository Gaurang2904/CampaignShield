"""Unit tests for Phase 6 — Attribution Confidence formulas."""

import sys, os, importlib.util
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import numpy as np
import pytest

_spec = importlib.util.spec_from_file_location(
    "attribution",
    os.path.join(os.path.dirname(__file__), "..", "src", "06_attribution.py")
)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
compute_behavioural_cohesion = _mod.compute_behavioural_cohesion
compute_confidence           = _mod.compute_confidence
W1, W2, W3, W4              = _mod.W1, _mod.W2, _mod.W3, _mod.W4


class TestWeights:
    def test_weights_sum_to_one(self):
        assert abs(W1 + W2 + W3 + W4 - 1.0) < 1e-9


class TestBehaviouralCohesion:
    def test_identical_vectors_return_one(self):
        X = np.ones((10, 19))
        assert compute_behavioural_cohesion(X) == pytest.approx(1.0, abs=1e-4)

    def test_single_vector_returns_one(self):
        X = np.random.randn(1, 19)
        assert compute_behavioural_cohesion(X) == pytest.approx(1.0)

    def test_opposite_vectors_return_low(self):
        v1 = np.ones(19)
        v2 = -np.ones(19)
        X  = np.vstack([v1, v2])
        B  = compute_behavioural_cohesion(X)
        assert B < 0.1

    def test_range_zero_to_one(self):
        np.random.seed(0)
        X = np.random.randn(20, 19)
        B = compute_behavioural_cohesion(X)
        assert 0.0 <= B <= 1.0


class TestComputeConfidence:
    def test_all_zeros(self):
        assert compute_confidence(0, 0, 0, 0) == pytest.approx(0.0)

    def test_all_ones(self):
        assert compute_confidence(1, 1, 1, 1) == pytest.approx(1.0)

    def test_weighted_correctly(self):
        C = compute_confidence(B=1.0, I=0.0, T=0.0, M=0.0)
        assert C == pytest.approx(W1, abs=1e-6)

    def test_clipped_above_one(self):
        assert compute_confidence(1.5, 1.5, 1.5, 1.5) == pytest.approx(1.0)

    def test_clipped_below_zero(self):
        assert compute_confidence(-1, -1, -1, -1) == pytest.approx(0.0)

    def test_typical_botnet_campaign(self):
        C = compute_confidence(B=0.85, I=0.72, T=0.60, M=0.90)
        assert C >= 0.6
