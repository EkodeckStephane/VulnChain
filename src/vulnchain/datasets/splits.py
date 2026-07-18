"""Stratified train/val/test splits for :class:`UniformVulnRecord` (Story S7.4).

Implements the deterministic 70/15/15 split prescribed by the
experimentation guide §6.3 cell 6, stratified by ``cwe_id`` so each
CWE class is represented proportionally in every split. Pure module:
no I/O, no external dependency beyond the Python standard library.
"""

from __future__ import annotations

import random
from collections import Counter, defaultdict
from collections.abc import Sequence

from .schema import UniformVulnRecord

_DEFAULT_RATIOS: tuple[float, float, float] = (0.7, 0.15, 0.15)


def stratified_split(
    records: Sequence[UniformVulnRecord],
    *,
    ratios: tuple[float, float, float] = _DEFAULT_RATIOS,
    seed: int = 42,
) -> tuple[
    list[UniformVulnRecord], list[UniformVulnRecord], list[UniformVulnRecord]
]:
    """Partition ``records`` into (train, val, test) stratified by ``cwe_id``.

    Each CWE class is shuffled independently with the same RNG and
    sliced according to ``ratios``. The same ``records`` + ``seed`` pair
    always returns the exact same partition (P1 — determinism).

    Classes containing fewer records than the sum of denominators may
    end up with empty val/test slices (mathematically unavoidable);
    H1 should filter classes with too few samples upstream.

    Raises :class:`ValueError` if ``ratios`` is malformed (length != 3,
    any non-positive entry, or sum not within 1e-9 of 1.0).
    """
    if len(ratios) != 3:
        raise ValueError(f"ratios must have length 3; got {len(ratios)}")
    if any(r <= 0 for r in ratios):
        raise ValueError(f"all ratios must be > 0; got {ratios}")
    total = sum(ratios)
    if abs(total - 1.0) > 1e-9:
        raise ValueError(f"ratios must sum to 1.0; got sum={total}")

    groups: dict[str, list[UniformVulnRecord]] = defaultdict(list)
    for r in records:
        groups[r.cwe_id].append(r)

    rng = random.Random(seed)
    train: list[UniformVulnRecord] = []
    val: list[UniformVulnRecord] = []
    test: list[UniformVulnRecord] = []

    for cwe in sorted(groups):  # sorted → independent of input order
        bucket = list(groups[cwe])
        rng.shuffle(bucket)
        n = len(bucket)
        n_train = int(round(n * ratios[0]))
        n_val = int(round(n * ratios[1]))
        # Test absorbs the residual so that train+val+test == n exactly.
        n_train = min(n_train, n)
        n_val = min(n_val, n - n_train)
        train.extend(bucket[:n_train])
        val.extend(bucket[n_train : n_train + n_val])
        test.extend(bucket[n_train + n_val :])

    return train, val, test


def class_distribution(records: Sequence[UniformVulnRecord]) -> dict[str, int]:
    """Return the per-CWE record count, sorted by ``cwe_id`` for stable diffs."""
    counts = Counter(r.cwe_id for r in records)
    return dict(sorted(counts.items()))


__all__ = ["stratified_split", "class_distribution"]
