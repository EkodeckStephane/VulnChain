"""Matching helpers for H1 (Story S10.3).

A detection is matched against the ground truth on the canonical triple
``(file_path, line_start, cwe_id)``. Functions here translate a list of
:class:`UniformDetection` (the unified format produced by SAST C₁,
LLM C₂/C₃ and VulnChain) into a set of such triples and report
TP/FP/FN/precision/recall/F1 against a reference set.

Pure module — no I/O, no mutable state. The only dependency is
``UniformDetection`` for type access at runtime.
"""

from __future__ import annotations

from collections.abc import Hashable, Iterable

from ..datasets.schema import Tool, UniformDetection


def detection_keys(
    detections: Iterable[UniformDetection],
    *,
    by_tool: Tool | None = None,
) -> set[tuple[str, int, str]]:
    """Extract the canonical ``(file_path, line_start, cwe_id)`` triples.

    Parameters
    ----------
    detections:
        Iterable of :class:`UniformDetection`. Typically loaded from a
        JSONL file via :func:`vulnchain.datasets.io.read_jsonl` and
        re-validated as :class:`UniformDetection` by the caller.
    by_tool:
        When non-``None``, only detections produced by ``by_tool`` are
        included. Useful when a single JSONL aggregates several SAST
        tools (Bandit + Semgrep + ESLint share ``baseline_sast.jsonl``)
        and the matching needs to isolate one of them.

    Returns
    -------
    set[tuple[str, int, str]]
        Deduplicated set of triples — directly consumable by
        :func:`precision_recall_f1` and :func:`compare_against_truth`.
    """
    return {
        (d.file_path, d.line_start, d.cwe_id)
        for d in detections
        if by_tool is None or d.tool is by_tool
    }


def compare_against_truth(
    predicted: Iterable[Hashable],
    truth: Iterable[Hashable],
) -> dict[str, float | int]:
    """Compare predicted keys against truth keys (alias enrichi de S6.2).

    Returns the same fields as :func:`precision_recall_f1` plus
    ``n_predicted`` and ``n_truth`` so the cellule N6 can render
    a readable comparison table without recomputing the cardinalities.

    Inputs may be any iterable of hashable items; duplicates are
    collapsed (same convention as :func:`precision_recall_f1`).
    """
    # Imported lazily to avoid a circular ``__init__`` evaluation order.
    from . import precision_recall_f1

    pred_set = frozenset(predicted)
    truth_set = frozenset(truth)
    base = precision_recall_f1(pred_set, truth_set)
    base["n_predicted"] = len(pred_set)
    base["n_truth"] = len(truth_set)
    return base


__all__ = ["compare_against_truth", "detection_keys"]
