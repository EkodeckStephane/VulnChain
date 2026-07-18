"""Tests for vulnchain.eval.h3.schema (Story S11.4)."""

from __future__ import annotations

import math

import pytest
from pydantic import ValidationError

from vulnchain.eval.h3 import ExploitabilityAnnotation, compute_e_score

# ---------------------------------------------------------------------------
# compute_e_score
# ---------------------------------------------------------------------------


def test_compute_e_score_minimum() -> None:
    # has_path=False, l_exp=1, verified=False → (0+1+0)/7 = 1/7
    assert compute_e_score(False, 1, False) == pytest.approx(1 / 7)


def test_compute_e_score_maximum() -> None:
    # has_path=True, l_exp=5, verified=True → 7/7 = 1.0
    assert compute_e_score(True, 5, True) == 1.0


def test_compute_e_score_intermediate_values() -> None:
    assert compute_e_score(True, 3, False) == pytest.approx(4 / 7)
    assert compute_e_score(False, 4, True) == pytest.approx(5 / 7)
    assert compute_e_score(True, 2, True) == pytest.approx(4 / 7)


def test_compute_e_score_l_exp_zero_raises() -> None:
    with pytest.raises(ValueError, match=r"\[1, 5\]"):
        compute_e_score(True, 0, True)


def test_compute_e_score_l_exp_six_raises() -> None:
    with pytest.raises(ValueError, match=r"\[1, 5\]"):
        compute_e_score(True, 6, True)


def test_compute_e_score_returns_float() -> None:
    assert isinstance(compute_e_score(True, 3, True), float)


def test_compute_e_score_range_invariant() -> None:
    """E ∈ [1/7, 1] for every valid input."""
    for has_path in (False, True):
        for l_exp in range(1, 6):
            for verified in (False, True):
                e = compute_e_score(has_path, l_exp, verified)
                assert 1 / 7 <= e <= 1.0


# ---------------------------------------------------------------------------
# ExploitabilityAnnotation
# ---------------------------------------------------------------------------


def _make(
    *,
    vuln_id: str = "v1",
    method: str = "vulnchain",
    has_path: bool = True,
    l_exp: int = 4,
    verified: bool = True,
    annotator_id: str = "delano",
    notes: str = "",
) -> ExploitabilityAnnotation:
    return ExploitabilityAnnotation(
        vuln_id=vuln_id,
        method=method,  # type: ignore[arg-type]
        has_path=has_path,
        l_exp=l_exp,
        verified=verified,
        annotator_id=annotator_id,
        notes=notes,
    )


def test_annotation_score_matches_compute_function() -> None:
    a = _make(has_path=True, l_exp=3, verified=False)
    assert a.score == compute_e_score(True, 3, False)


def test_annotation_method_literal_validated() -> None:
    with pytest.raises(ValidationError):
        ExploitabilityAnnotation(
            vuln_id="v1",
            method="other",  # type: ignore[arg-type]
            has_path=True,
            l_exp=3,
            verified=True,
            annotator_id="x",
        )


def test_annotation_method_accepts_all_literals() -> None:
    for m in ("vulnchain", "sast", "C2", "C3"):
        a = _make(method=m)
        assert a.method == m


def test_annotation_l_exp_in_range_1_5() -> None:
    for l in range(1, 6):
        a = _make(l_exp=l)
        assert a.l_exp == l
    with pytest.raises(ValidationError):
        _make(l_exp=0)
    with pytest.raises(ValidationError):
        _make(l_exp=6)


def test_annotation_frozen() -> None:
    a = _make()
    with pytest.raises(ValidationError):
        a.l_exp = 5  # type: ignore[misc]


def test_annotation_extra_fields_ignored() -> None:
    """extra='ignore' so JSONL round-trip preserves the computed score."""
    a = ExploitabilityAnnotation(
        vuln_id="v1",
        method="vulnchain",
        has_path=True,
        l_exp=3,
        verified=True,
        annotator_id="x",
        unknown="dropped",  # type: ignore[call-arg]
    )
    assert not hasattr(a, "unknown")


def test_annotation_round_trip_json() -> None:
    a = _make(has_path=False, l_exp=2, verified=True)
    raw = a.model_dump_json()
    b = ExploitabilityAnnotation.model_validate_json(raw)
    assert a == b
    assert math.isclose(b.score, a.score)


def test_annotation_default_notes_empty() -> None:
    assert _make().notes == ""


def test_annotation_vuln_id_required() -> None:
    with pytest.raises(ValidationError):
        _make(vuln_id="")


def test_annotation_annotator_id_required() -> None:
    with pytest.raises(ValidationError):
        _make(annotator_id="")
