"""Tests for H2 propagation-relation extraction (Story S18.3)."""

from __future__ import annotations

from vulnchain.eval.h2_relations import (
    PropagationRelation,
    count_relations,
    extract_relations,
    relations_by_cwe,
)


def _report() -> dict:
    return {
        "detailed_vulnerabilities": [
            {  # propagable sink, two observers via multiple paths
                "cwe_id": "CWE-918",
                "source_file": "menu/utils.py",
                "propagation_paths": [
                    ["menu/utils.py"],  # length-1: ignored
                    ["menu/utils.py", "menu/svc_a.py"],
                    ["menu/utils.py", "x.py", "menu/svc_a.py"],  # same endpoint, dup relation
                    ["menu/utils.py", "menu/svc_b.py"],
                ],
            },
            {  # non-propagable module property: dropped when propagable_only
                "cwe_id": "CWE-798",
                "source_file": "config.py",
                "propagation_paths": [["config.py", "a.py"], ["config.py", "b.py"]],
            },
        ]
    }


def test_extract_dedupes_paths_into_relations() -> None:
    rels = extract_relations(_report())
    assert PropagationRelation("CWE-918", "menu/utils.py", "menu/svc_a.py") in rels
    assert PropagationRelation("CWE-918", "menu/utils.py", "menu/svc_b.py") in rels
    # The two SSRF observers only (config CWE-798 filtered out, length-1 ignored).
    assert len(rels) == 2


def test_propagable_filter_drops_module_properties() -> None:
    with_filter = count_relations(_report(), propagable_only=True)
    without = count_relations(_report(), propagable_only=False)
    assert with_filter == 2  # SSRF only
    assert without == 4      # SSRF (2) + config CWE-798 (2)


def test_relations_by_cwe() -> None:
    by = relations_by_cwe(extract_relations(_report(), propagable_only=False))
    assert by == {"CWE-918": 2, "CWE-798": 2}
