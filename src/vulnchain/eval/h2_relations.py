"""H2 propagation as **relations**, not paths (Story S18.3).

Counting raw propagation *paths* is misleading: enumerating every simple path in
the import DAG inflates one ``config.py`` finding into hundreds of "paths". The
meaningful unit is the **propagation relation** — a triple
``(cwe_id, source_file, observed_file)`` saying "the vulnerability of kind
``cwe`` originating in ``source_file`` reaches ``observed_file``". This module
extracts those relations from a Reporter ``FinalReport`` (or its JSON dict),
applying the S18.1 propagability filter, so the over-propagation can be measured
in *units* and compared against the ground-truth import chains.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from ..agents.propagation_policy import is_propagable


@dataclass(frozen=True)
class PropagationRelation:
    """A single ``source_file → observed_file`` propagation of one CWE."""

    cwe_id: str
    source_file: str
    observed_file: str


def extract_relations(
    final_report: dict[str, Any],
    *,
    propagable_only: bool = True,
) -> set[PropagationRelation]:
    """Extract the set of propagation relations from a FinalReport dict.

    A relation is created for every multi-file propagation path
    ``[source, ..., observer]`` of every detailed vulnerability: the pair
    ``(source_file, last_file)``. Length-1 paths (the vulnerability observed at
    its own source) are ignored — they are not propagation. When
    ``propagable_only`` is True (default), only data-flow-sink CWEs are kept
    (cf. :func:`vulnchain.agents.propagation_policy.is_propagable`).
    """
    relations: set[PropagationRelation] = set()
    for vuln in final_report.get("detailed_vulnerabilities", []) or []:
        cwe = vuln.get("cwe_id", "")
        if propagable_only and not is_propagable(cwe):
            continue
        source = vuln.get("source_file", "")
        for path in vuln.get("propagation_paths", []) or []:
            if not isinstance(path, (list, tuple)) or len(path) < 2:
                continue
            observer = path[-1]
            if observer and observer != source:
                relations.add(PropagationRelation(cwe, source, observer))
    return relations


def count_relations(final_report: dict[str, Any], *, propagable_only: bool = True) -> int:
    """Number of distinct propagation relations (the honest over-propagation gauge)."""
    return len(extract_relations(final_report, propagable_only=propagable_only))


def relations_by_cwe(
    relations: Iterable[PropagationRelation],
) -> dict[str, int]:
    """Count relations grouped by CWE, for a quick over-propagation breakdown."""
    out: dict[str, int] = {}
    for rel in relations:
        out[rel.cwe_id] = out.get(rel.cwe_id, 0) + 1
    return out


__all__ = [
    "PropagationRelation",
    "count_relations",
    "extract_relations",
    "relations_by_cwe",
]
