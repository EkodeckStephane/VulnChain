"""Tests for vulnchain.eval.bootstrap (Story S10.5)."""

from __future__ import annotations

import pytest

pytest.importorskip("numpy")

from vulnchain.eval import bootstrap_f1_ci  # noqa: E402

# ---------------------------------------------------------------------------
# Sanity / dégénérés
# ---------------------------------------------------------------------------


def test_perfect_match_yields_high_f1() -> None:
    truth = {(f"f{i}", 1, "CWE-89") for i in range(20)}
    res = bootstrap_f1_ci(truth, truth, B=200, seed=42)
    assert res["f1_mean"] == 1.0
    assert res["f1_lo"] == 1.0
    assert res["f1_hi"] == 1.0


def test_zero_match_yields_zero_f1() -> None:
    pred = {("a", 1, "CWE-89")}
    truth = {("b", 2, "CWE-22")}
    res = bootstrap_f1_ci(pred, truth, B=100, seed=42)
    assert res["f1_mean"] == 0.0
    assert res["f1_lo"] == 0.0
    assert res["f1_hi"] == 0.0


def test_empty_universe_handled() -> None:
    res = bootstrap_f1_ci(set(), set(), B=100, seed=42)
    assert res["f1_mean"] == 0.0
    assert res["n_universe"] == 0


# ---------------------------------------------------------------------------
# Determinism
# ---------------------------------------------------------------------------


def test_seed_determinism() -> None:
    truth = {(f"f{i}", 1, "CWE-89") for i in range(15)}
    pred = {(f"f{i}", 1, "CWE-89") for i in range(10)}  # 10 TP, 5 FN
    res_a = bootstrap_f1_ci(pred, truth, B=200, seed=42)
    res_b = bootstrap_f1_ci(pred, truth, B=200, seed=42)
    assert res_a == res_b


def test_different_seeds_can_yield_different_samples() -> None:
    truth = {(f"f{i}", 1, "CWE-89") for i in range(15)}
    pred = {(f"f{i}", 1, "CWE-89") for i in range(10)}
    res_42 = bootstrap_f1_ci(pred, truth, B=200, seed=42)
    res_43 = bootstrap_f1_ci(pred, truth, B=200, seed=43)
    # f1_mean should be very close but not necessarily equal across seeds
    assert res_42["f1_mean"] != res_43["f1_mean"] or res_42["f1_lo"] != res_43["f1_lo"]


# ---------------------------------------------------------------------------
# Invariants
# ---------------------------------------------------------------------------


def test_lo_le_mean_le_hi() -> None:
    truth = {(f"f{i}", 1, "CWE-89") for i in range(30)}
    pred = {(f"f{i}", 1, "CWE-89") for i in range(20)}  # 20 TP, 10 FN
    res = bootstrap_f1_ci(pred, truth, B=500, seed=42)
    assert res["f1_lo"] <= res["f1_mean"] <= res["f1_hi"]


def test_default_b_is_1000() -> None:
    truth = {("a", 1, "x")}
    res = bootstrap_f1_ci(truth, truth, seed=42)
    assert res["B"] == 1000


def test_default_alpha_is_05() -> None:
    truth = {("a", 1, "x")}
    res = bootstrap_f1_ci(truth, truth, B=10, seed=42)
    assert res["alpha"] == 0.05


# ---------------------------------------------------------------------------
# Universe + samples
# ---------------------------------------------------------------------------


def test_explicit_universe_changes_n() -> None:
    pred = {("a", 1, "x")}
    truth = {("a", 1, "x")}
    universe = {("a", 1, "x"), ("extra1", 2, "y"), ("extra2", 3, "z")}
    res = bootstrap_f1_ci(pred, truth, universe=universe, B=10, seed=42)
    assert res["n_universe"] == 3


def test_return_samples_false_default() -> None:
    truth = {("a", 1, "x")}
    res = bootstrap_f1_ci(truth, truth, B=100, seed=42)
    assert "samples" not in res


def test_return_samples_true_returns_list() -> None:
    truth = {("a", 1, "x")}
    res = bootstrap_f1_ci(
        truth, truth, B=100, seed=42, return_samples=True
    )
    assert "samples" in res
    samples = res["samples"]
    assert isinstance(samples, list)
    assert len(samples) == 100  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Type contract
# ---------------------------------------------------------------------------


def test_returns_floats_for_metrics_ints_for_diag() -> None:
    truth = {(f"f{i}", 1, "CWE-89") for i in range(10)}
    res = bootstrap_f1_ci(truth, truth, B=50, seed=42)
    assert isinstance(res["f1_mean"], float)
    assert isinstance(res["f1_lo"], float)
    assert isinstance(res["f1_hi"], float)
    assert isinstance(res["B"], int)
    assert isinstance(res["seed"], int)
    assert isinstance(res["n_universe"], int)
