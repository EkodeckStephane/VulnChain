"""Tests for vulnchain.datasets.splits (Story S7.4)."""

from __future__ import annotations

from typing import Any

import pytest

from vulnchain.datasets import (
    AnnotationOrigin,
    DatasetLanguage,
    Severity,
    SourceDataset,
    UniformVulnRecord,
    class_distribution,
    record_id_v4,
    stratified_split,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _record(*, cwe: str = "CWE-89", **overrides: Any) -> UniformVulnRecord:
    base = dict(
        record_id=record_id_v4(),
        source_dataset=SourceDataset.CVEFIXES,
        project_id="proj",
        file_path="a.py",
        function_name=None,
        line_start=1,
        line_end=1,
        cwe_id=cwe,
        cwe_name="X",
        severity=Severity.LOW,
        label=1,
        cve_id=None,
        language=DatasetLanguage.PYTHON,
        commit_hash=None,
        annotation_origin=AnnotationOrigin.AUTOMATIC,
        notes="",
    )
    base.update(overrides)
    return UniformVulnRecord(**base)


def _records_for_distribution(
    distribution: dict[str, int],
) -> list[UniformVulnRecord]:
    return [_record(cwe=cwe) for cwe, n in distribution.items() for _ in range(n)]


# ---------------------------------------------------------------------------
# Stratification correcte
# ---------------------------------------------------------------------------


def test_stratified_split_preserves_class_distribution() -> None:
    """Each split contains roughly the same proportion of each CWE class."""
    records = _records_for_distribution(
        {"CWE-89": 40, "CWE-79": 30, "CWE-22": 20, "CWE-78": 10}
    )
    train, val, test = stratified_split(records, ratios=(0.7, 0.15, 0.15), seed=42)

    # All 4 classes appear in train (the largest split)
    assert set(r.cwe_id for r in train) == {"CWE-89", "CWE-79", "CWE-22", "CWE-78"}

    # Per-class ratios approximately respected (±1 record tolerance)
    for cwe in ("CWE-89", "CWE-79", "CWE-22", "CWE-78"):
        n_class = sum(1 for r in records if r.cwe_id == cwe)
        n_train = sum(1 for r in train if r.cwe_id == cwe)
        n_val = sum(1 for r in val if r.cwe_id == cwe)
        n_test = sum(1 for r in test if r.cwe_id == cwe)
        assert abs(n_train - 0.7 * n_class) <= 1, (cwe, n_train, n_class)
        assert abs(n_val - 0.15 * n_class) <= 1, (cwe, n_val, n_class)
        assert abs(n_test - 0.15 * n_class) <= 1, (cwe, n_test, n_class)


def test_stratified_split_total_count_preserved() -> None:
    records = _records_for_distribution({"CWE-89": 100, "CWE-79": 50})
    train, val, test = stratified_split(records)
    assert len(train) + len(val) + len(test) == len(records) == 150


def test_stratified_split_no_overlap() -> None:
    records = _records_for_distribution({"CWE-89": 100, "CWE-79": 50})
    train, val, test = stratified_split(records)
    train_ids = {r.record_id for r in train}
    val_ids = {r.record_id for r in val}
    test_ids = {r.record_id for r in test}
    assert train_ids.isdisjoint(val_ids)
    assert train_ids.isdisjoint(test_ids)
    assert val_ids.isdisjoint(test_ids)


def test_stratified_split_ratios_global() -> None:
    records = _records_for_distribution({"CWE-89": 1000})  # single class
    train, val, test = stratified_split(records, ratios=(0.7, 0.15, 0.15))
    assert abs(len(train) / 1000 - 0.7) < 0.05
    assert abs(len(val) / 1000 - 0.15) < 0.05
    assert abs(len(test) / 1000 - 0.15) < 0.05


# ---------------------------------------------------------------------------
# Déterminisme (P1)
# ---------------------------------------------------------------------------


def test_stratified_split_is_deterministic() -> None:
    records = _records_for_distribution({"CWE-89": 50, "CWE-79": 30})
    a = stratified_split(records, seed=42)
    b = stratified_split(records, seed=42)
    # Same partition, same order
    for sa, sb in zip(a, b):
        assert [r.record_id for r in sa] == [r.record_id for r in sb]


def test_stratified_split_different_seed_changes_partition() -> None:
    records = _records_for_distribution({"CWE-89": 100})
    train_42, _, _ = stratified_split(records, seed=42)
    train_43, _, _ = stratified_split(records, seed=43)
    assert [r.record_id for r in train_42] != [r.record_id for r in train_43]


# ---------------------------------------------------------------------------
# Validation des ratios
# ---------------------------------------------------------------------------


def test_stratified_split_rejects_invalid_ratios() -> None:
    records = _records_for_distribution({"CWE-89": 10})
    with pytest.raises(ValueError, match="sum"):
        stratified_split(records, ratios=(0.7, 0.2, 0.2))  # sum > 1
    with pytest.raises(ValueError, match=">"):
        stratified_split(records, ratios=(0.7, 0.0, 0.3))  # zero entry
    with pytest.raises(ValueError, match="length"):
        stratified_split(records, ratios=(0.5, 0.5))  # type: ignore[arg-type]


def test_stratified_split_rejects_negative_ratios() -> None:
    records = _records_for_distribution({"CWE-89": 10})
    with pytest.raises(ValueError, match=">"):
        stratified_split(records, ratios=(0.8, -0.1, 0.3))


# ---------------------------------------------------------------------------
# Cas limites
# ---------------------------------------------------------------------------


def test_stratified_split_handles_empty_input() -> None:
    train, val, test = stratified_split([])
    assert train == [] and val == [] and test == []


def test_stratified_split_handles_single_class_only() -> None:
    records = _records_for_distribution({"CWE-89": 10})
    train, val, test = stratified_split(records)
    # All splits non-empty for n=10 with 70/15/15
    assert len(train) >= 6
    assert {r.cwe_id for r in train + val + test} == {"CWE-89"}


def test_stratified_split_undersized_class_test_may_be_empty() -> None:
    """For n=1, test split is empty — documented behaviour."""
    records = _records_for_distribution({"CWE-89": 1})
    train, val, test = stratified_split(records)
    # The single record lands in train (round(0.7) = 1)
    assert len(train) == 1
    assert len(val) == 0
    assert len(test) == 0


# ---------------------------------------------------------------------------
# class_distribution
# ---------------------------------------------------------------------------


def test_class_distribution_counts_per_cwe() -> None:
    records = _records_for_distribution({"CWE-89": 3, "CWE-79": 2})
    dist = class_distribution(records)
    assert dist == {"CWE-79": 2, "CWE-89": 3}  # alphabetical key order
    # Sum equals total
    assert sum(dist.values()) == len(records)


def test_class_distribution_on_empty_records() -> None:
    assert class_distribution([]) == {}
