"""Tests for vulnchain.eval (Story S6.2)."""

from __future__ import annotations

import math

from vulnchain.agents.models import (
    DetailedVulnerability,
    FinalReport,
    Severity,
    Summary,
)
from vulnchain.eval import precision_recall_f1, vuln_keys

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _vuln(
    *,
    id: str = "v1",
    cwe: str = "CWE-89",
    source: str = "auth.py",
    line: int = 42,
    severity: Severity = Severity.HIGH,
) -> DetailedVulnerability:
    return DetailedVulnerability(
        id=id,
        cwe_id=cwe,
        cwe_name="SQL Injection",
        severity=severity,
        source_file=source,
        line=line,
        description="User input concatenated into the SQL query.",
        propagation_paths=(),
        verification_procedure=(),
        remediation="Use parameterised queries with bind variables.",
    )


def _report(
    *,
    detailed: list[DetailedVulnerability] | None = None,
    neutralized: list[DetailedVulnerability] | None = None,
) -> FinalReport:
    detailed = detailed or []
    neutralized = neutralized or []
    by_severity: dict[str, int] = {}
    by_cwe: dict[str, int] = {}
    for v in detailed:
        by_severity[v.severity.value] = by_severity.get(v.severity.value, 0) + 1
        by_cwe[v.cwe_id] = by_cwe.get(v.cwe_id, 0) + 1
    return FinalReport(
        project_name="demo",
        summary=Summary(
            total_vulnerabilities=len(detailed),
            by_severity=by_severity,
            by_cwe=by_cwe,
        ),
        detailed_vulnerabilities=detailed,
        neutralized=neutralized,
    )


# ---------------------------------------------------------------------------
# precision_recall_f1
# ---------------------------------------------------------------------------


def test_perfect_match() -> None:
    metrics = precision_recall_f1({"a", "b", "c"}, {"a", "b", "c"})
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["f1"] == 1.0
    assert metrics["tp"] == 3
    assert metrics["fp"] == 0
    assert metrics["fn"] == 0


def test_no_overlap() -> None:
    metrics = precision_recall_f1({"a", "b"}, {"c", "d"})
    assert metrics["precision"] == 0.0
    assert metrics["recall"] == 0.0
    assert metrics["f1"] == 0.0
    assert metrics["tp"] == 0
    assert metrics["fp"] == 2
    assert metrics["fn"] == 2


def test_partial_overlap() -> None:
    """predicted={a,b,c}, truth={b,c,d} → tp=2, fp=1, fn=1, P=R=F1=2/3."""
    metrics = precision_recall_f1({"a", "b", "c"}, {"b", "c", "d"})
    assert metrics["tp"] == 2
    assert metrics["fp"] == 1
    assert metrics["fn"] == 1
    assert math.isclose(metrics["precision"], 2 / 3, rel_tol=1e-9)
    assert math.isclose(metrics["recall"], 2 / 3, rel_tol=1e-9)
    assert math.isclose(metrics["f1"], 2 / 3, rel_tol=1e-9)


def test_predicted_empty_truth_non_empty() -> None:
    metrics = precision_recall_f1(set(), {"a", "b"})
    assert metrics["precision"] == 0.0  # 0/0 → 0 (zero_division=0)
    assert metrics["recall"] == 0.0
    assert metrics["f1"] == 0.0
    assert metrics["tp"] == 0
    assert metrics["fp"] == 0
    assert metrics["fn"] == 2


def test_predicted_non_empty_truth_empty() -> None:
    metrics = precision_recall_f1({"a", "b"}, set())
    assert metrics["precision"] == 0.0
    assert metrics["recall"] == 0.0  # 0/0 → 0
    assert metrics["f1"] == 0.0
    assert metrics["tp"] == 0
    assert metrics["fp"] == 2
    assert metrics["fn"] == 0


def test_both_empty() -> None:
    """Degenerate but valid case: no exceptions, all zeros."""
    metrics = precision_recall_f1(set(), set())
    assert metrics["precision"] == 0.0
    assert metrics["recall"] == 0.0
    assert metrics["f1"] == 0.0
    assert metrics["tp"] == 0
    assert metrics["fp"] == 0
    assert metrics["fn"] == 0


def test_accepts_any_hashable_type() -> None:
    """ints, strings, tuples — all hashable, all accepted."""
    pr_int = precision_recall_f1({1, 2, 3}, {2, 3, 4})
    pr_tup = precision_recall_f1(
        {("a", 1), ("b", 2)}, {("a", 1), ("c", 3)}
    )
    assert pr_int["tp"] == 2
    assert pr_tup["tp"] == 1


def test_returns_int_counts() -> None:
    """tp/fp/fn must be Python ``int`` instances, not floats or numpy."""
    metrics = precision_recall_f1({"a", "b"}, {"b"})
    assert isinstance(metrics["tp"], int)
    assert isinstance(metrics["fp"], int)
    assert isinstance(metrics["fn"], int)


def test_input_iterables_with_duplicates() -> None:
    """Lists with duplicates collapse to the same set internally."""
    pr_list = precision_recall_f1(["a", "a", "b", "b"], ["a", "c"])
    pr_set = precision_recall_f1({"a", "b"}, {"a", "c"})
    assert pr_list == pr_set


# ---------------------------------------------------------------------------
# vuln_keys
# ---------------------------------------------------------------------------


def test_vuln_keys_extracts_canonical_triples() -> None:
    report = _report(
        detailed=[
            _vuln(id="v1", source="auth.py", line=42, cwe="CWE-89"),
            _vuln(id="v2", source="views.py", line=17, cwe="CWE-79"),
        ]
    )
    keys = vuln_keys(report)
    assert keys == {("auth.py", 42, "CWE-89"), ("views.py", 17, "CWE-79")}


def test_vuln_keys_excludes_neutralized_by_default() -> None:
    v1 = _vuln(id="v1", source="auth.py", line=42, cwe="CWE-89")
    v2 = _vuln(id="v2", source="views.py", line=17, cwe="CWE-79")
    report = _report(detailed=[v1, v2], neutralized=[v2])
    keys = vuln_keys(report)
    assert keys == {("auth.py", 42, "CWE-89")}


def test_vuln_keys_includes_neutralized_when_flag_false() -> None:
    v1 = _vuln(id="v1", source="auth.py", line=42, cwe="CWE-89")
    v2 = _vuln(id="v2", source="views.py", line=17, cwe="CWE-79")
    report = _report(detailed=[v1, v2], neutralized=[v2])
    keys = vuln_keys(report, exclude_neutralized=False)
    assert keys == {("auth.py", 42, "CWE-89"), ("views.py", 17, "CWE-79")}


def test_vuln_keys_on_empty_report() -> None:
    report = _report()
    assert vuln_keys(report) == set()


def test_vuln_keys_feeds_precision_recall_f1() -> None:
    """End-to-end smoke check: vuln_keys() → precision_recall_f1()."""
    report = _report(
        detailed=[
            _vuln(id="v1", source="auth.py", line=42, cwe="CWE-89"),
            _vuln(id="v2", source="views.py", line=17, cwe="CWE-79"),
        ]
    )
    truth = {("auth.py", 42, "CWE-89")}
    metrics = precision_recall_f1(vuln_keys(report), truth)
    assert metrics["tp"] == 1
    assert metrics["fp"] == 1
    assert metrics["fn"] == 0
    assert math.isclose(metrics["precision"], 0.5)
    assert metrics["recall"] == 1.0


# ---------------------------------------------------------------------------
# Module exposure
# ---------------------------------------------------------------------------


def test_eval_is_accessible_via_vulnchain_namespace() -> None:
    """``import vulnchain; vulnchain.eval.precision_recall_f1`` must work."""
    import vulnchain

    assert hasattr(vulnchain, "eval")
    assert callable(vulnchain.eval.precision_recall_f1)
    assert callable(vulnchain.eval.vuln_keys)
