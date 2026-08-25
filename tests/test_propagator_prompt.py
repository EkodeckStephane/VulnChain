"""Tests for the Propagator prompt and request builder (Story S3.3)."""

from __future__ import annotations

import json
import re

from vulnchain.agents import (
    InheritedVuln,
    LocalReport,
    PropagatedReport,
    PropagationStatus,
    Severity,
    Vulnerability,
)
from vulnchain.agents.schemas import propagated_report_schema
from vulnchain.llm.base import LLMRequest
from vulnchain.llm.validation import validate_json_against
from vulnchain.prompts import (
    PROPAGATOR_PROMPT_VERSION,
    PromptTemplate,
    build_propagator_prompt,
    load_propagator_prompt,
)
from vulnchain.security_flow import (
    SecurityEdgeKind,
    SecurityFlowEdge,
    SecurityFlowLocation,
)

PRIORITY_CWES: list[str] = [
    "CWE-79",
    "CWE-89",
    "CWE-22",
    "CWE-502",
    "CWE-78",
    "CWE-352",
    "CWE-918",
]

STATUS_LITERALS: list[str] = [
    "NEUTRALIZED",
    "AMPLIFIED",
    "PROPAGATED",
    "NOT_APPLICABLE",
]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _vuln(line: int = 12, cwe: str = "CWE-89") -> Vulnerability:
    return Vulnerability(
        line=line,
        cwe_id=cwe,
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        description="Concatenation of user input directly into the SQL query.",
        code_snippet='cursor.execute(f"SELECT * FROM u WHERE id={uid}")',
        confidence=0.92,
    )


def _inherited(
    *,
    cwe: str = "CWE-22",
    source_file: str = "src/fs.py",
) -> InheritedVuln:
    return InheritedVuln(
        original=Vulnerability(
            line=4,
            cwe_id=cwe,
            cwe_name="Path Traversal",
            severity=Severity.MEDIUM,
            description="open() called with raw user-controlled path without normalisation.",
            code_snippet="open(path).read()",
            confidence=0.8,
        ),
        source_file=source_file,
        status=PropagationStatus.PROPAGATED,
        justification="The dangerous sink is reachable from the current file.",
        propagation_path=(source_file, "src/lib.py"),
        confidence=0.7,
    )


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def test_load_propagator_prompt_returns_template() -> None:
    template = load_propagator_prompt()
    assert isinstance(template, PromptTemplate)
    assert template.name == "propagator_prompt"
    assert template.version == PROPAGATOR_PROMPT_VERSION
    assert template.content


def test_load_propagator_prompt_is_cached() -> None:
    a = load_propagator_prompt()
    b = load_propagator_prompt()
    assert a is b


# ---------------------------------------------------------------------------
# Prompt content
# ---------------------------------------------------------------------------


def test_prompt_has_required_sections() -> None:
    content = load_propagator_prompt().content
    for header in [
        "## ROLE",
        "## INPUT",
        "## OBJECTIVE",
        "## CWE-LEVEL HINTS",
        "## CAUTION RULES",
        "## OUTPUT FORMAT",
        "## EXAMPLES",
    ]:
        assert header in content, f"Missing section header: {header}"


def test_prompt_lists_four_propagation_statuses() -> None:
    content = load_propagator_prompt().content
    for status in STATUS_LITERALS:
        assert status in content, f"Missing status keyword: {status}"


def test_prompt_lists_priority_cwes() -> None:
    content = load_propagator_prompt().content
    for cwe in PRIORITY_CWES:
        assert cwe in content, f"Priority CWE missing from prompt: {cwe}"


def test_prompt_mentions_role_and_security() -> None:
    content = load_propagator_prompt().content.lower()
    assert "expert" in content
    assert "security" in content


def test_prompt_mentions_propagated_default_for_doubt() -> None:
    """The prudent fallback must be textually present in the prompt."""
    content = load_propagator_prompt().content
    # `PROPAGATED` keyword + an English word signalling doubt nearby.
    assert "PROPAGATED" in content
    assert "doubt" in content.lower() or "default" in content.lower()


def test_prompt_examples_are_valid_propagated_reports() -> None:
    """Each embedded JSON example must validate against PropagatedReport."""
    content = load_propagator_prompt().content
    schema = propagated_report_schema()
    json_blocks = re.findall(r"```json\s*(\{.*?\})\s*```", content, flags=re.DOTALL)
    assert len(json_blocks) >= 3, "Expected at least 3 JSON examples"
    for block in json_blocks:
        decoded = json.loads(block)
        assert "file_path" in decoded
        assert validate_json_against(schema, block), (
            f"Example does not validate against PropagatedReport schema:\n{block}"
        )


def test_no_example_uses_original_line_1() -> None:
    """S14.10 — Aucun exemple ne doit utiliser `original.line: 1`.

    Le bug pré-S14.10 : les 3 exemples mettaient ``line=1``, ce qui
    apprenait au modèle par few-shot à toujours renvoyer 1 pour les
    vulns héritées. La cause racine de ~25 % des détections à line=1
    sur pygoat.
    """
    content = load_propagator_prompt().content
    json_blocks = re.findall(r"```json\s*(\{.*?\})\s*```", content, flags=re.DOTALL)
    for block in json_blocks:
        decoded = json.loads(block)
        for inherited in decoded.get("vulnerabilities_inherited", []):
            assert inherited["original"]["line"] != 1, (
                f"Example uses original.line=1 (S14.10 regression):\n{block}"
            )


def test_prompt_requires_line_grounding_rule() -> None:
    """S14.10 — The prompt must state the line-reproduction rule.

    S14.11 — wording switched to English (reproduce/copy/echo + line +
    default).
    """
    content = load_propagator_prompt().content.lower()
    assert "original.line" in content
    has_rule = (
        ("reproduce" in content or "copy" in content or "echo" in content)
        and "line" in content
    )
    assert has_rule, "Prompt should explicitly require line grounding"
    # Forbidden default value 1.
    assert "by default" in content or "default to `1`" in content


def test_prompt_version_bumped_after_english_rewrite() -> None:
    """S14.11 — Frontmatter version ≥ 0.3.0 after English rewrite."""
    template = load_propagator_prompt()
    parts = template.version.split(".")
    assert len(parts) >= 2
    major, minor = int(parts[0]), int(parts[1])
    assert (major, minor) >= (0, 3), f"Got version {template.version}"


# ---------------------------------------------------------------------------
# build_propagator_prompt — request shape
# ---------------------------------------------------------------------------


def test_build_request_returns_llm_request() -> None:
    request = build_propagator_prompt("src/api.py", "x = 1\n", [])
    assert isinstance(request, LLMRequest)


def test_build_request_temperature_zero() -> None:
    request = build_propagator_prompt("src/api.py", "x = 1\n", [])
    assert request.temperature == 0.0


def test_build_request_uses_propagated_report_schema() -> None:
    request = build_propagator_prompt("src/api.py", "x = 1\n", [])
    assert request.schema == propagated_report_schema()


def test_build_request_system_is_non_empty_role() -> None:
    request = build_propagator_prompt("src/api.py", "x = 1\n", [])
    assert request.system
    assert "expert" in request.system.lower()


def test_build_request_user_includes_file_path_and_code() -> None:
    request = build_propagator_prompt(
        "src/api.py", "MARKER_PROPAGATOR = 1\n", []
    )
    assert "src/api.py" in request.user
    assert "MARKER_PROPAGATOR" in request.user


# ---------------------------------------------------------------------------
# Context injection
# ---------------------------------------------------------------------------


def test_build_request_with_no_context_mentions_empty() -> None:
    request = build_propagator_prompt("src/api.py", "code\n", [])
    assert "[V1]" not in request.user
    assert "no inherited" in request.user.lower()


def test_build_request_with_local_report_context() -> None:
    report = LocalReport(
        file_path="src/db.py",
        vulnerabilities=[_vuln(line=10, cwe="CWE-89")],
    )
    request = build_propagator_prompt("src/api.py", "code\n", [report])
    assert "[V1]" in request.user
    assert "CWE-89" in request.user
    assert "src/db.py" in request.user
    # No second entry expected.
    assert "[V2]" not in request.user


def test_build_request_with_propagated_report_context() -> None:
    """Propagated reports contribute both their local and inherited.original vulns."""
    report = PropagatedReport(
        file_path="src/orm.py",
        vulnerabilities_local=[_vuln(line=20, cwe="CWE-89")],
        vulnerabilities_inherited=[_inherited(cwe="CWE-22", source_file="src/fs.py")],
    )
    request = build_propagator_prompt("src/api.py", "code\n", [report])
    assert "[V1]" in request.user
    assert "[V2]" in request.user
    # Local vuln annotated with the propagated report's file_path.
    assert "src/orm.py" in request.user
    # Inherited vuln annotated with the inherited's source_file (farthest ancestor).
    assert "src/fs.py" in request.user
    # Both CWEs visible.
    assert "CWE-89" in request.user
    assert "CWE-22" in request.user


def test_build_request_context_mixes_local_and_propagated() -> None:
    local = LocalReport(
        file_path="src/dep1.py",
        vulnerabilities=[_vuln(line=1, cwe="CWE-79")],
    )
    propagated = PropagatedReport(
        file_path="src/dep2.py",
        vulnerabilities_local=[_vuln(line=2, cwe="CWE-89")],
        vulnerabilities_inherited=[_inherited(cwe="CWE-22", source_file="src/leaf.py")],
    )
    request = build_propagator_prompt("src/api.py", "code\n", [local, propagated])
    # 1 + 1 + 1 = 3 contextual vulnerabilities, contiguous numbering.
    assert "[V1]" in request.user
    assert "[V2]" in request.user
    assert "[V3]" in request.user
    assert "[V4]" not in request.user


def test_build_request_truncates_long_descriptions() -> None:
    long_description = "a very long source-sink description " * 20  # ~720 chars
    long_vuln = Vulnerability(
        line=1,
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        description=long_description.strip(),
        code_snippet="x",
        confidence=0.9,
    )
    report = LocalReport(file_path="src/db.py", vulnerabilities=[long_vuln])
    request = build_propagator_prompt("src/api.py", "code\n", [report])
    # The full untruncated description should not appear verbatim.
    assert long_description.strip() not in request.user
    # But the prompt still mentions the entry.
    assert "[V1]" in request.user


# ---------------------------------------------------------------------------
# S19.2 — Augmented propagator (linkages)
# ---------------------------------------------------------------------------


def test_prompt_version_is_0_9_0_after_typed_flow_evidence() -> None:
    """V14.2 — Bump after adding typed candidate-flow evidence."""
    template = load_propagator_prompt()
    assert template.version == "0.9.0", f"Expected 0.9.0, got {template.version!r}"
    assert PROPAGATOR_PROMPT_VERSION == "0.9.0"


def test_prompt_v0_8_0_mentions_context_revealed_S21_5() -> None:
    """S21.5 — The prompt explicitly mentions the 'context-revealed' mandate."""
    content = load_propagator_prompt().content.lower()
    assert "context-revealed" in content, (
        "S21.5: the prompt must explicitly mention 'context-revealed' to "
        "instruct the Propagator to find vulns the Analyzer misses"
    )
    assert "isolation" in content or "isolated" in content, (
        "S21.5: the prompt should reference what an isolated analyser misses"
    )


def test_prompt_v0_8_0_lists_disqualifying_findings_S21_5() -> None:
    """S21.5 — The prompt lists CWE classes the Propagator must NOT duplicate."""
    content = load_propagator_prompt().content.lower()
    # Must explicitly exclude classes that the standalone Analyzer covers.
    assert "do not duplicate" in content or "do not" in content
    # At least 3 specific CWEs called out as Analyzer's responsibility
    excluded = ["cwe-352", "cwe-307", "cwe-489", "cwe-798"]
    hits = [c for c in excluded if c in content]
    assert len(hits) >= 3, (
        f"S21.5: prompt should explicitly call out ≥3 Analyzer-territory CWEs "
        f"(found: {hits})"
    )


def test_build_request_renders_typed_security_flow_evidence() -> None:
    edge = SecurityFlowEdge(
        source=SecurityFlowLocation(file="src/api.py", line=4, symbol="read_id"),
        target=SecurityFlowLocation(file="src/db.py", line=12, symbol="execute"),
        kind=SecurityEdgeKind.TAINT,
        provider="codeql",
        rule_id="py/sql-injection",
        cwe_ids=("CWE-89",),
        path_id="r0:q0:f0:t0",
    )

    request = build_propagator_prompt(
        "src/db.py", "execute(value)\n", [], security_evidence=(edge,)
    )

    assert "[F1] TAINT" in request.user
    assert "`src/api.py:4 (read_id)` → `src/db.py:12 (execute)`" in request.user
    assert "provider=codeql" in request.user
    assert "rule=py/sql-injection" in request.user
    assert "cwe=CWE-89" in request.user
    assert "path=r0:q0:f0:t0" in request.user


def test_build_request_without_security_evidence_preserves_explicit_empty_block() -> None:
    request = build_propagator_prompt("src/api.py", "code\n", [])

    assert "Typed security-flow evidence" in request.user
    assert "No external security-flow evidence" in request.user
    assert "[F1]" not in request.user


def test_build_request_caps_typed_security_flow_evidence() -> None:
    edges = tuple(
        SecurityFlowEdge(
            source=SecurityFlowLocation(file=f"src/source_{index}.py", line=1),
            target=SecurityFlowLocation(file="src/target.py", line=index + 1),
            kind=SecurityEdgeKind.CALL,
            provider="codeql",
        )
        for index in range(52)
    )

    request = build_propagator_prompt(
        "src/target.py", "code\n", [], security_evidence=edges
    )

    assert "[F50]" in request.user
    assert "[F51]" not in request.user
    assert "2 additional candidate edge(s) omitted" in request.user


def test_prompt_has_linkages_section() -> None:
    """S19.2 — A dedicated section explains how to emit linkages."""
    content = load_propagator_prompt().content
    assert "## LINKAGES" in content


def test_prompt_mentions_three_linkage_kinds() -> None:
    """S19.2 — The three LinkageKind values must all appear in the prompt."""
    content = load_propagator_prompt().content.lower()
    assert "reveals" in content
    assert "chain_amplified" in content
    assert "local_neutralizes" in content


def test_output_format_describes_linkages_field() -> None:
    """S19.2 — OUTPUT FORMAT lists the new top-level `linkages` field."""
    content = load_propagator_prompt().content
    # Find the OUTPUT FORMAT section body until the next "##" header.
    match = re.search(
        r"## OUTPUT FORMAT\s*\n(.*?)(?=\n##\s)",
        content,
        flags=re.DOTALL,
    )
    assert match is not None, "OUTPUT FORMAT section not found"
    section = match.group(1)
    assert "linkages" in section, (
        "OUTPUT FORMAT section must describe the new `linkages` top-level field"
    )


def test_at_least_one_example_demonstrates_linkages() -> None:
    """S19.2 — At least one embedded JSON example produces a non-empty `linkages`."""
    content = load_propagator_prompt().content
    json_blocks = re.findall(r"```json\s*(\{.*?\})\s*```", content, flags=re.DOTALL)
    examples_with_linkage = [
        block for block in json_blocks
        if json.loads(block).get("linkages")  # non-empty list
    ]
    assert examples_with_linkage, (
        "Expected at least one example with a non-empty `linkages` array; "
        "linkages were introduced by S19.2 and must be demonstrated in the few-shot."
    )


def test_linkage_examples_validate_against_schema() -> None:
    """S19.2 — Examples carrying linkages still validate against the extended schema."""
    content = load_propagator_prompt().content
    schema = propagated_report_schema()
    json_blocks = re.findall(r"```json\s*(\{.*?\})\s*```", content, flags=re.DOTALL)
    linkage_blocks = [block for block in json_blocks if json.loads(block).get("linkages")]
    assert linkage_blocks, "Need at least one linkage example to validate"
    for block in linkage_blocks:
        decoded = json.loads(block)
        # The Pydantic model rejects out-of-range indices; the JSON Schema does
        # not (it only checks ge=0). We assert both: schema validation AND a
        # PropagatedReport round-trip succeed.
        assert validate_json_against(schema, block), (
            f"Linkage example fails JSON Schema validation:\n{block}"
        )
        # Round-trip through the typed model — this catches range/uniqueness.
        report = PropagatedReport.model_validate(decoded)
        assert report.linkages, "Round-tripped example must keep its linkages"


def test_role_mentions_augmented_analyser() -> None:
    """S19.2 — The ROLE section signals the augmented-analyser shift."""
    content = load_propagator_prompt().content.lower()
    assert "augmented" in content, (
        "ROLE section should mention the augmented-analyser stance (S19.2)"
    )


# ---------------------------------------------------------------------------
# S20.1 — sanitisers section (debloquer H2 neutralizations)
# ---------------------------------------------------------------------------


def test_prompt_has_sanitizers_section_S20_1() -> None:
    """S20.1 — Dedicated SANITIZERS section that lists neutralization patterns."""
    content = load_propagator_prompt().content
    assert "SANITIZERS" in content, (
        "Prompt should have a SANITIZERS section listing neutralization patterns"
    )


def test_sanitizers_section_lists_concrete_patterns_S20_1() -> None:
    """S20.1 — The section names at least 3 concrete sanitiser patterns."""
    content = load_propagator_prompt().content.lower()
    # At least 3 of these well-known sanitiser names must appear.
    patterns = [
        "html.escape",
        "parametriz",  # parametrized / parameterized (US/UK spellings)
        "shlex.quote",
        "realpath",
        "allowlist",
        "domain allowlist",
        "shell=false",
        "encodeuricomponent",
        "safe_load",
    ]
    hits = [p for p in patterns if p in content]
    assert len(hits) >= 3, (
        f"Expected ≥3 well-known sanitiser patterns in the prompt; found {hits!r}"
    )


def test_propagator_prompt_supports_dep_code_provider_S20_4() -> None:
    """S20.4 — Passing a dep_code_provider injects code excerpts into the user message.

    Without a provider: only the textual summary `[V1] CWE-X line N: ...` appears.
    With a provider: the summary is followed by an `Excerpt around line N` block
    showing ±5 lines of the dependency's source code.
    """
    report = LocalReport(
        file_path="src/db.py",
        vulnerabilities=[_vuln(line=3, cwe="CWE-89")],
    )
    # Without provider — sanity check
    req_no_excerpt = build_propagator_prompt("src/api.py", "code\n", [report])
    assert "Excerpt around line" not in req_no_excerpt.user

    # With provider — excerpt must appear
    dep_code = (
        "import db\n"
        "\n"
        "def fetch_user(uid):\n"
        "    query = f'SELECT * FROM users WHERE id={uid}'\n"
        "    return cursor.execute(query).fetchone()\n"
    )
    def provider(rel_path: str) -> str | None:
        return dep_code if rel_path == "src/db.py" else None

    req_with = build_propagator_prompt(
        "src/api.py", "code\n", [report], dep_code_provider=provider
    )
    assert "Excerpt around line 3" in req_with.user
    # The function body around line 3 should appear (with line numbers).
    assert "fetch_user" in req_with.user
    assert "SELECT * FROM users" in req_with.user


def test_at_least_one_example_demonstrates_neutralization_S20_1() -> None:
    """S20.1 — At least one embedded JSON example uses status=neutralized."""
    content = load_propagator_prompt().content
    json_blocks = re.findall(r"```json\s*(\{.*?\})\s*```", content, flags=re.DOTALL)
    neutralized_examples = []
    for block in json_blocks:
        decoded = json.loads(block)
        for w in decoded.get("vulnerabilities_inherited", []):
            if w.get("status") == "neutralized":
                neutralized_examples.append(block)
                break
    assert neutralized_examples, (
        "Expected at least one example with status=neutralized. The S20.1 "
        "addition (Examples 5/6: SQLi parametrized, SSRF allowlist) provides this."
    )
    # And these examples must still validate against the schema.
    schema = propagated_report_schema()
    for block in neutralized_examples:
        assert validate_json_against(schema, block), (
            f"Neutralization example fails schema validation:\n{block}"
        )
