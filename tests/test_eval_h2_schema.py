"""Tests for vulnchain.eval.h2.schema (Story S11.1)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from vulnchain.agents.models import PropagationStatus
from vulnchain.eval.h2 import StatusAnnotation

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_annotation(
    *,
    vuln_id: str = "vc-001",
    predicted: PropagationStatus = PropagationStatus.NEUTRALIZED,
    annotated: PropagationStatus = PropagationStatus.NEUTRALIZED,
    justification: str = "Sanitiser called at the entry point.",
    annotator_id: str = "delano",
    confidence: float = 0.9,
) -> StatusAnnotation:
    return StatusAnnotation(
        vuln_id=vuln_id,
        predicted_status=predicted,
        annotated_status=annotated,
        justification=justification,
        annotator_id=annotator_id,
        confidence=confidence,
    )


# ---------------------------------------------------------------------------
# Construction
# ---------------------------------------------------------------------------


def test_create_with_required_fields() -> None:
    a = _make_annotation()
    assert a.vuln_id == "vc-001"
    assert a.predicted_status is PropagationStatus.NEUTRALIZED
    assert a.annotated_status is PropagationStatus.NEUTRALIZED
    assert a.annotator_id == "delano"


# ---------------------------------------------------------------------------
# is_correct
# ---------------------------------------------------------------------------


def test_is_correct_when_statuses_match() -> None:
    a = _make_annotation(
        predicted=PropagationStatus.AMPLIFIED,
        annotated=PropagationStatus.AMPLIFIED,
    )
    assert a.is_correct is True


def test_is_correct_false_when_statuses_differ() -> None:
    a = _make_annotation(
        predicted=PropagationStatus.NEUTRALIZED,
        annotated=PropagationStatus.AMPLIFIED,
    )
    assert a.is_correct is False


def test_is_correct_for_each_combination() -> None:
    for p in PropagationStatus:
        for an in PropagationStatus:
            a = _make_annotation(predicted=p, annotated=an)
            assert a.is_correct == (p is an), f"failed for ({p}, {an})"


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def test_frozen_immutable() -> None:
    a = _make_annotation()
    with pytest.raises(ValidationError):
        a.predicted_status = PropagationStatus.AMPLIFIED  # type: ignore[misc]


def test_extra_fields_ignored_on_input() -> None:
    """Extra fields are silently dropped (computed_field round-trip support)."""
    a = StatusAnnotation(
        vuln_id="vc-001",
        predicted_status=PropagationStatus.NEUTRALIZED,
        annotated_status=PropagationStatus.NEUTRALIZED,
        justification="A long enough justification here.",
        annotator_id="x",
        confidence=0.5,
        unexpected="dropped",  # type: ignore[call-arg]
    )
    assert not hasattr(a, "unexpected")


def test_justification_min_length_rejected() -> None:
    with pytest.raises(ValidationError, match="at least 10"):
        _make_annotation(justification="short")


def test_justification_min_length_accepted() -> None:
    a = _make_annotation(justification="0123456789")  # exactly 10
    assert a.justification == "0123456789"


def test_annotator_id_empty_rejected() -> None:
    with pytest.raises(ValidationError):
        _make_annotation(annotator_id="")


def test_vuln_id_empty_rejected() -> None:
    with pytest.raises(ValidationError):
        _make_annotation(vuln_id="")


def test_confidence_in_unit_interval() -> None:
    _make_annotation(confidence=0.0)
    _make_annotation(confidence=1.0)
    _make_annotation(confidence=0.5)
    with pytest.raises(ValidationError):
        _make_annotation(confidence=-0.1)
    with pytest.raises(ValidationError):
        _make_annotation(confidence=1.1)


def test_invalid_propagation_status_rejected() -> None:
    with pytest.raises(ValidationError):
        StatusAnnotation(
            vuln_id="v1",
            predicted_status="bogus",  # type: ignore[arg-type]
            annotated_status=PropagationStatus.NEUTRALIZED,
            justification="A long enough justification.",
            annotator_id="x",
            confidence=0.5,
        )


# ---------------------------------------------------------------------------
# Round-trip
# ---------------------------------------------------------------------------


def test_serialization_round_trip() -> None:
    a = _make_annotation(
        predicted=PropagationStatus.AMPLIFIED,
        annotated=PropagationStatus.NEUTRALIZED,
        confidence=0.7,
    )
    raw = a.model_dump_json()
    b = StatusAnnotation.model_validate_json(raw)
    assert a == b
    # is_correct preserved across serialization
    assert b.is_correct is False


def test_dict_round_trip_contains_is_correct() -> None:
    a = _make_annotation()
    d = a.model_dump()
    assert d["is_correct"] is True
