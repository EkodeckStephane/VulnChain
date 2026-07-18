"""Tests for vulnchain.agents.consolidation (Story S4.3)."""

from __future__ import annotations

from vulnchain.agents import (
    FlatVuln,
    InheritedVuln,
    LocalReport,
    PropagatedReport,
    PropagationStatus,
    ReportStatus,
    Severity,
    VulnCluster,
    Vulnerability,
    deduplicate,
    flatten_reports,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _vuln(
    *,
    line: int = 12,
    cwe: str = "CWE-89",
    severity: Severity = Severity.HIGH,
) -> Vulnerability:
    return Vulnerability(
        line=line,
        cwe_id=cwe,
        cwe_name="SQL Injection",
        severity=severity,
        description="User input concatenated into the SQL query directly.",
        code_snippet='cursor.execute(f"SELECT * FROM u WHERE id={uid}")',
        confidence=0.9,
    )


def _local(file_path: str, vulns: list[Vulnerability]) -> LocalReport:
    return LocalReport(file_path=file_path, vulnerabilities=vulns)


def _propagated(
    file_path: str,
    *,
    locals_: list[Vulnerability] | None = None,
    inheriteds: list[InheritedVuln] | None = None,
) -> PropagatedReport:
    return PropagatedReport(
        file_path=file_path,
        vulnerabilities_local=locals_ or [],
        vulnerabilities_inherited=inheriteds or [],
    )


def _inherited(
    *,
    cwe: str = "CWE-22",
    source_file: str = "src/leaf.py",
    line: int = 4,
    status: PropagationStatus = PropagationStatus.PROPAGATED,
    observed_in: str = "src/api.py",
) -> InheritedVuln:
    return InheritedVuln(
        original=Vulnerability(
            line=line,
            cwe_id=cwe,
            cwe_name="Path Traversal",
            severity=Severity.MEDIUM,
            description="open() called with raw user-controlled path.",
            code_snippet="open(path).read()",
            confidence=0.8,
        ),
        source_file=source_file,
        status=status,
        justification="Reachable via the wrapper function below.",
        propagation_path=(source_file, observed_in),
        confidence=0.7,
    )


def _flat(
    vuln: Vulnerability,
    *,
    source_file: str = "src/db.py",
    observed_in: str = "src/db.py",
    status: PropagationStatus | None = None,
) -> FlatVuln:
    return FlatVuln(
        vulnerability=vuln,
        source_file=source_file,
        observed_in_file=observed_in,
        status=status,
    )


# ---------------------------------------------------------------------------
# flatten_reports
# ---------------------------------------------------------------------------


def test_flatten_empty_dict_returns_empty_list() -> None:
    assert flatten_reports({}) == []


def test_flatten_local_report() -> None:
    report = _local("src/db.py", [_vuln(line=10), _vuln(line=20)])
    flat = flatten_reports({"src/db.py": report})

    assert len(flat) == 2
    for fv in flat:
        assert fv.source_file == "src/db.py"
        assert fv.observed_in_file == "src/db.py"
        assert fv.status is None


def test_flatten_propagated_report_locals() -> None:
    report = _propagated("src/api.py", locals_=[_vuln(line=15)])
    flat = flatten_reports({"src/api.py": report})

    [fv] = flat
    assert fv.source_file == "src/api.py"
    assert fv.observed_in_file == "src/api.py"
    assert fv.status is None


def test_flatten_skips_not_applicable_inherited() -> None:
    """A gated (NOT_APPLICABLE) inherited vuln must not generate a relation (S18.2/F1)."""
    report = _propagated(
        "src/api.py",
        inheriteds=[
            _inherited(status=PropagationStatus.NOT_APPLICABLE),
            _inherited(status=PropagationStatus.PROPAGATED, cwe="CWE-89"),
        ],
    )
    flat = flatten_reports({"src/api.py": report})
    # Only the PROPAGATED entry survives; the NOT_APPLICABLE one is dropped.
    assert len(flat) == 1
    assert flat[0].vulnerability.cwe_id == "CWE-89"
    assert flat[0].status is PropagationStatus.PROPAGATED


def test_flatten_propagated_report_inheriteds() -> None:
    inherited = _inherited(
        cwe="CWE-22",
        source_file="src/leaf.py",
        status=PropagationStatus.AMPLIFIED,
        observed_in="src/api.py",
    )
    report = _propagated("src/api.py", inheriteds=[inherited])
    flat = flatten_reports({"src/api.py": report})

    [fv] = flat
    assert fv.vulnerability == inherited.original
    assert fv.source_file == "src/leaf.py"
    assert fv.observed_in_file == "src/api.py"
    assert fv.status is PropagationStatus.AMPLIFIED


def test_flatten_skips_error_reports() -> None:
    error_report = LocalReport(
        file_path="src/broken.py",
        vulnerabilities=[],
        status=ReportStatus.ERROR,
        error="LLM failure",
    )
    flat = flatten_reports({"src/broken.py": error_report})
    assert flat == []


def test_flatten_is_deterministic() -> None:
    """Identical input dicts produce identical output lists."""
    reports = {
        "src/api.py": _local("src/api.py", [_vuln(line=10)]),
        "src/db.py": _local("src/db.py", [_vuln(line=20)]),
    }
    a = flatten_reports(reports)
    b = flatten_reports(reports)
    assert a == b
    # Sorted by file_path keys: db.py first, api.py second.
    assert a[0].source_file == "src/api.py"
    assert a[1].source_file == "src/db.py"


# ---------------------------------------------------------------------------
# deduplicate
# ---------------------------------------------------------------------------


def test_deduplicate_empty() -> None:
    assert deduplicate([]) == []


def test_deduplicate_singleton() -> None:
    fv = _flat(_vuln())
    [c] = deduplicate([fv])
    assert isinstance(c, VulnCluster)
    assert c.representative == fv.vulnerability
    assert c.members == (fv,)


def test_deduplicate_groups_within_2_lines() -> None:
    a = _flat(_vuln(line=10))
    b = _flat(_vuln(line=12))
    c = _flat(_vuln(line=13))
    # Within-2 case
    [cluster] = deduplicate([a, b])
    assert len(cluster.members) == 2
    # Beyond-2 case: 10 vs 13 -> distance 3 > 2 -> 2 clusters
    clusters = deduplicate([a, c])
    assert len(clusters) == 2


def test_deduplicate_strict_line_distance_zero_S20_2() -> None:
    """S20.2 — line_distance=0 disables the ±2 tolerance entirely.

    On webapp_alpha v6, CWE-22 entries on lines 68 and 71 (distance 3) were
    NOT merged (correct behaviour at threshold 2), but lines 10 and 11 of
    the same CWE WERE merged. The strict mode reproduces the
    "exact-line-or-nothing" semantic that the protocol asks for when
    reporting per-line H1 metrics.
    """
    a = _flat(_vuln(line=10))
    b = _flat(_vuln(line=11))  # distance 1 ≤ default 2 → merged by default
    c = _flat(_vuln(line=10))  # same line as a → merged in strict mode too

    # Default (line_distance=2): lines 10 and 11 collapse.
    [cluster_default] = deduplicate([a, b])
    assert len(cluster_default.members) == 2

    # Strict (line_distance=0): lines 10 and 11 stay separate.
    clusters_strict = deduplicate([a, b], line_distance=0)
    assert len(clusters_strict) == 2, (
        "S20.2: line_distance=0 must keep distinct lines as distinct clusters"
    )

    # Strict still merges *identical* lines.
    [cluster_same] = deduplicate([a, c], line_distance=0)
    assert len(cluster_same.members) == 2


def test_deduplicate_custom_line_distance_S20_2() -> None:
    """S20.2 — Arbitrary line_distance values control the tolerance."""
    a = _flat(_vuln(line=10))
    d = _flat(_vuln(line=15))  # distance 5

    # distance=2 → not merged
    assert len(deduplicate([a, d], line_distance=2)) == 2
    # distance=5 → merged
    [cluster] = deduplicate([a, d], line_distance=5)
    assert len(cluster.members) == 2
    # distance=10 → also merged
    [cluster10] = deduplicate([a, d], line_distance=10)
    assert len(cluster10.members) == 2


def test_deduplicate_keeps_apart_different_cwe() -> None:
    a = _flat(_vuln(line=10, cwe="CWE-89"))
    b = _flat(_vuln(line=10, cwe="CWE-22"))
    clusters = deduplicate([a, b])
    assert len(clusters) == 2


def test_deduplicate_keeps_apart_different_source_file() -> None:
    a = _flat(_vuln(line=10), source_file="src/db.py")
    b = _flat(_vuln(line=10), source_file="src/api.py")
    clusters = deduplicate([a, b])
    assert len(clusters) == 2


def test_deduplicate_picks_max_severity_representative() -> None:
    low = _flat(_vuln(line=10, severity=Severity.LOW))
    high = _flat(_vuln(line=11, severity=Severity.HIGH))
    [cluster] = deduplicate([low, high])
    assert cluster.representative.severity is Severity.HIGH


def test_deduplicate_picks_min_line_on_severity_tie() -> None:
    a = _flat(_vuln(line=12))
    b = _flat(_vuln(line=10))
    [cluster] = deduplicate([a, b])
    assert cluster.representative.line == 10


def test_deduplicate_first_encountered_on_full_tie() -> None:
    """Two strictly-identical entries → representative is the first one (stable)."""
    first = _flat(_vuln(line=10), observed_in="src/a.py")
    second = _flat(_vuln(line=10), observed_in="src/b.py")
    [cluster] = deduplicate([first, second])
    # Both vulnerabilities are equal by value, so we just check stability.
    assert cluster.representative == first.vulnerability
    assert cluster.members[0] is first


def test_deduplicate_aggregates_observed_in_files() -> None:
    a = _flat(_vuln(line=10), observed_in="src/a.py")
    b = _flat(_vuln(line=11), observed_in="src/b.py")
    c = _flat(_vuln(line=12), observed_in="src/c.py")
    [cluster] = deduplicate([a, b, c])
    assert cluster.observed_in_files == frozenset(
        {"src/a.py", "src/b.py", "src/c.py"}
    )


def test_deduplicate_aggregates_statuses_filtering_none() -> None:
    a = _flat(_vuln(line=10), status=PropagationStatus.PROPAGATED)
    b = _flat(_vuln(line=11), status=PropagationStatus.AMPLIFIED)
    c = _flat(_vuln(line=12), status=None)  # local — should be filtered
    [cluster] = deduplicate([a, b, c])
    assert cluster.statuses == frozenset(
        {PropagationStatus.PROPAGATED, PropagationStatus.AMPLIFIED}
    )


def test_deduplicate_non_transitive_chain() -> None:
    """Lines 10/12/14 same (cwe, source_file) — greedy puts them in 1 cluster
    even though 10 and 14 are not directly equivalent (|10-14|=4 > 2).

    The 12 in the middle bridges the cluster — documented design choice
    from story S4.3.
    """
    a = _flat(_vuln(line=10))
    b = _flat(_vuln(line=12))
    c = _flat(_vuln(line=14))
    [cluster] = deduplicate([a, b, c])
    assert len(cluster.members) == 3
    assert cluster.representative.line == 10  # min line on severity tie


def test_deduplicate_preserves_total_count() -> None:
    """I3: every flat entry lands in exactly one cluster — no silent loss."""
    flat = [
        _flat(_vuln(line=10)),
        _flat(_vuln(line=11)),
        _flat(_vuln(line=50, cwe="CWE-22")),
        _flat(_vuln(line=51, cwe="CWE-22")),
        _flat(_vuln(line=80, severity=Severity.LOW)),
    ]
    clusters = deduplicate(flat)
    assert sum(len(c.members) for c in clusters) == len(flat)


# ---------------------------------------------------------------------------
# Integration — flatten then deduplicate on a realistic mix
# ---------------------------------------------------------------------------


def test_flatten_then_deduplicate_real_world() -> None:
    """Mixed LocalReport + PropagatedReport → flatten → deduplicate end-to-end."""
    db = _local("src/db.py", [_vuln(line=10)])
    api = _propagated(
        "src/api.py",
        locals_=[_vuln(line=20, cwe="CWE-79", severity=Severity.MEDIUM)],
        inheriteds=[
            _inherited(
                cwe="CWE-89",
                source_file="src/db.py",
                line=11,
                status=PropagationStatus.AMPLIFIED,
                observed_in="src/api.py",
            )
        ],
    )
    flat = flatten_reports({"src/db.py": db, "src/api.py": api})
    clusters = deduplicate(flat)

    # Two CWE-89 entries (line 10 in db.py, line 11 inherited) collapse.
    cwe_89_clusters = [c for c in clusters if c.cwe_id == "CWE-89"]
    assert len(cwe_89_clusters) == 1
    [cluster] = cwe_89_clusters
    assert cluster.observed_in_files == frozenset({"src/db.py", "src/api.py"})
    assert cluster.statuses == frozenset({PropagationStatus.AMPLIFIED})

    # Plus a separate CWE-79 cluster from api.py local.
    cwe_79_clusters = [c for c in clusters if c.cwe_id == "CWE-79"]
    assert len(cwe_79_clusters) == 1


# ---------------------------------------------------------------------------
# Exposition
# ---------------------------------------------------------------------------


def test_consolidation_exports_via_agents_package() -> None:
    from vulnchain import agents

    for name in ("FlatVuln", "VulnCluster", "flatten_reports", "deduplicate"):
        assert hasattr(agents, name), f"Missing export: {name}"
        assert name in agents.__all__
