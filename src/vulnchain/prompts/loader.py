"""Prompt loading and request building for VulnChain agents.

The prompts are kept on disk as Markdown files with an optional YAML
front-matter (``---`` delimited). Loading is cached so the typical
``build_*_prompt`` call path adds no I/O once warm.

Two layers, one role:

- :class:`PromptTemplate` — the typed, frozen view of a prompt file
  (path + content + metadata). Useful for tests and audits.
- ``build_analyzer_prompt(file_path, code)`` /
  ``build_propagator_prompt(file_path, code, context_reports)`` — the
  high-level helpers an agent uses to obtain a fully wired
  :class:`LLMRequest` ready to pass to
  :func:`vulnchain.llm.call_llm_validated`.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ..agents.models import (
    LocalReport,
    PropagatedReport,
    Vulnerability,
)
from ..agents.propagation_policy import is_propagable
from ..agents.schemas import (
    local_report_schema,
    propagated_report_schema,
    verification_procedure_schema,
)
from ..llm.base import LLMRequest
from ..security_flow import SecurityFlowEdge

# Pinned in source so a `pip install` of the package always knows which
# revision of the prompt is active. Keep in sync with the front-matter
# inside the corresponding markdown file.
ANALYZER_PROMPT_VERSION = "0.3.0"
PROPAGATOR_PROMPT_VERSION = "0.9.0"
VERIFICATION_PROMPT_VERSION = "0.2.0"

_PROMPT_DIR = Path(__file__).parent
_ANALYZER_PROMPT_PATH = _PROMPT_DIR / "analyzer_prompt.md"
_PROPAGATOR_PROMPT_PATH = _PROMPT_DIR / "propagator_prompt.md"
_VERIFICATION_PROMPT_PATH = _PROMPT_DIR / "verification_prompt.md"

_CTX_DESCRIPTION_MAX_CHARS = 200
# Story S20.4 — sizing of dependency code excerpts injected into the propagator
# prompt. ``_EXCERPT_RADIUS`` lines on each side of the cited vuln line; the
# overall excerpt budget caps the prompt growth on projects with many inherited
# entries (zeta produced 163 inherited vulns on a single non-leaf in v7).
_EXCERPT_RADIUS = 5
_EXCERPT_TOTAL_BUDGET = 8000  # characters across all excerpts
_SECURITY_EVIDENCE_MAX_EDGES = 50


class PromptTemplate(BaseModel):
    """Frozen view of a prompt file."""

    model_config = ConfigDict(frozen=True)

    name: str
    version: str
    path: Path
    content: str = Field(min_length=1, description="Body of the prompt (front-matter stripped).")
    metadata: dict[str, Any] = Field(default_factory=dict)


def _split_front_matter(text: str) -> tuple[dict[str, Any], str]:
    """Parse a YAML-style ``---`` front-matter block at the top of ``text``.

    Returns ``(metadata, body)``. If no front-matter is found, returns
    ``({}, text)``.

    Implements a *minimal* YAML parser (key: value lines, no nesting)
    so the package stays dependency-free for prompt loading. Anything
    fancier (lists, nested dicts) would be over-engineered for what the
    prompts actually need (name, version, language, agent, mode...).
    """
    if not text.startswith("---"):
        return {}, text
    # Locate the closing fence on its own line.
    parts = text.split("\n", 1)
    if len(parts) < 2:
        return {}, text
    body_after_open = parts[1]
    end_marker_idx = body_after_open.find("\n---")
    if end_marker_idx < 0:
        return {}, text
    raw_meta = body_after_open[:end_marker_idx]
    body = body_after_open[end_marker_idx + len("\n---"):].lstrip("\n")
    metadata: dict[str, Any] = {}
    for line in raw_meta.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        metadata[key.strip()] = value.strip().strip('"').strip("'")
    return metadata, body


@lru_cache(maxsize=8)
def _load_template(path: Path, name: str, fallback_version: str) -> PromptTemplate:
    """Read ``path`` from disk and return the parsed :class:`PromptTemplate`.

    Cached on ``(path, name)`` so repeated calls during a long run are
    free. The ``fallback_version`` kicks in only when the front-matter
    does not declare a version field.
    """
    text = path.read_text(encoding="utf-8")
    metadata, body = _split_front_matter(text)
    return PromptTemplate(
        name=metadata.get("name", name),
        version=metadata.get("version", fallback_version),
        path=path,
        content=body.strip(),
        metadata=metadata,
    )


def load_analyzer_prompt() -> PromptTemplate:
    """Return the cached :class:`PromptTemplate` for the analyser system prompt."""
    return _load_template(
        _ANALYZER_PROMPT_PATH,
        name="analyzer_prompt",
        fallback_version=ANALYZER_PROMPT_VERSION,
    )


def load_propagator_prompt() -> PromptTemplate:
    """Return the cached :class:`PromptTemplate` for the propagator system prompt."""
    return _load_template(
        _PROPAGATOR_PROMPT_PATH,
        name="propagator_prompt",
        fallback_version=PROPAGATOR_PROMPT_VERSION,
    )


def load_verification_prompt() -> PromptTemplate:
    """Return the cached :class:`PromptTemplate` for the verification prompt."""
    return _load_template(
        _VERIFICATION_PROMPT_PATH,
        name="verification_prompt",
        fallback_version=VERIFICATION_PROMPT_VERSION,
    )


def build_analyzer_prompt(file_path: str, code: str) -> LLMRequest:
    """Compose the :class:`LLMRequest` an Analyser agent should send.

    The system prompt is the analyser markdown body. The user message
    embeds the file path and the code in a fenced block so that the
    LLM cannot confuse them with the surrounding instructions. The
    schema is :func:`local_report_schema` so adapter-level structured
    output (Anthropic ``tools``, OpenAI ``response_format``) is engaged.
    """
    template = load_analyzer_prompt()
    user_message = (
        f"# File: {file_path}\n\n"
        "```\n"
        f"{code}\n"
        "```\n\n"
        "Produce the LocalReport JSON compliant with the provided schema."
    )
    return LLMRequest(
        system=template.content,
        user=user_message,
        schema=local_report_schema(),
        temperature=0.0,
    )


def build_propagator_prompt(
    file_path: str,
    code: str,
    context_reports: Iterable[LocalReport | PropagatedReport],
    *,
    dep_code_provider: Callable[[str], str | None] | None = None,
    security_evidence: Iterable[SecurityFlowEdge] = (),
) -> LLMRequest:
    """Compose the :class:`LLMRequest` a Propagator agent should send.

    The system prompt is the propagator markdown body. The user
    message embeds the file path, the code in a fenced block, and a
    compact, indexed listing of the **context vulnerabilities** the
    LLM must classify (``[V1]``, ``[V2]``, …). Each entry carries the
    minimal fields needed for classification: ``cwe_id``, ``severity``,
    ``source_file`` and a truncated description.

    ``context_reports`` may mix :class:`LocalReport` and
    :class:`PropagatedReport` instances. For each entry:

    - :class:`LocalReport` → its ``vulnerabilities`` are taken verbatim,
      annotated with ``source_file = report.file_path``.
    - :class:`PropagatedReport` → its ``vulnerabilities_local`` are
      taken (annotated with the report's ``file_path``), plus the
      ``original`` of every entry in ``vulnerabilities_inherited``
      (annotated with the inherited's ``source_file`` — i.e. the
      farthest ancestor where the vulnerability was first detected).
      The previously decided ``status`` is **not** propagated: each
      node re-classifies from its own code (§6.4 — local decision).

    ``dep_code_provider`` (Story S20.4, optional) is a callable
    ``rel_path → source_code_str_or_None`` that lets the builder fetch
    a short excerpt (±``_EXCERPT_RADIUS`` lines) around each inherited
    vuln's cited line. When provided, each entry of the user message
    grows with a fenced code block showing the offending lines from
    the dependency. Capped at ``_EXCERPT_TOTAL_BUDGET`` characters
    across all excerpts. When ``None``, behaviour is unchanged
    (backward compat).
    """
    template = load_propagator_prompt()
    context = _flatten_context(context_reports)
    user_message = _build_propagator_user_message(
        file_path,
        code,
        context,
        dep_code_provider=dep_code_provider,
        security_evidence=tuple(security_evidence),
    )
    return LLMRequest(
        system=template.content,
        user=user_message,
        schema=propagated_report_schema(),
        temperature=0.0,
    )


def _flatten_context(
    reports: Iterable[LocalReport | PropagatedReport],
) -> list[tuple[Vulnerability, str]]:
    """Reduce ``reports`` to a list of ``(vuln, source_file)`` tuples.

    The Propagator's contract is to classify each upstream vulnerability
    individually; this helper produces the exact list the prompt has to
    show, in encounter order, with the correct ``source_file`` attribution
    for each entry.
    """
    flat: list[tuple[Vulnerability, str]] = []
    for report in reports:
        if isinstance(report, LocalReport):
            for v in report.vulnerabilities:
                if is_propagable(v.cwe_id):
                    flat.append((v, report.file_path))
        elif isinstance(report, PropagatedReport):
            for v in report.vulnerabilities_local:
                if is_propagable(v.cwe_id):
                    flat.append((v, report.file_path))
            for w in report.vulnerabilities_inherited:
                if is_propagable(w.original.cwe_id):
                    flat.append((w.original, w.source_file))
        # Anything else is silently ignored — agents control inputs.
    return flat


def _build_propagator_user_message(
    file_path: str,
    code: str,
    context: list[tuple[Vulnerability, str]],
    *,
    dep_code_provider: Callable[[str], str | None] | None = None,
    security_evidence: tuple[SecurityFlowEdge, ...] = (),
) -> str:
    """Assemble the user message: file header + code fence + context block.

    When ``dep_code_provider`` is provided (Story S20.4), each context
    entry is augmented with a short code excerpt (±``_EXCERPT_RADIUS``
    lines) around the cited line in the dependency. The total excerpt
    budget is capped at ``_EXCERPT_TOTAL_BUDGET`` characters; once the
    budget is exhausted, subsequent entries lose their excerpt (but the
    textual summary `[VN] ...` always stays).
    """
    lines: list[str] = [
        f"# File: {file_path}",
        "",
        "```",
        code,
        "```",
        "",
        "## Inherited vulnerabilities (to classify)",
        "",
    ]
    if not context:
        lines.append(
            "No inherited vulnerability. Only detect new local "
            "vulnerabilities in the current file."
        )
    else:
        excerpt_used = 0  # running total of characters consumed by excerpts (S20.4)
        for index, (vuln, source_file) in enumerate(context, start=1):
            description = vuln.description
            if len(description) > _CTX_DESCRIPTION_MAX_CHARS:
                description = description[: _CTX_DESCRIPTION_MAX_CHARS - 1] + "…"
            lines.append(
                f"- [V{index}] {vuln.cwe_id} ({vuln.severity.value}) "
                f"in `{source_file}` line {vuln.line}: {description}"
            )
            if dep_code_provider is None or excerpt_used >= _EXCERPT_TOTAL_BUDGET:
                continue
            excerpt = _build_dep_excerpt(
                vuln, source_file, dep_code_provider
            )
            if not excerpt:
                continue
            if excerpt_used + len(excerpt) > _EXCERPT_TOTAL_BUDGET:
                continue  # would blow the budget; skip this excerpt
            excerpt_used += len(excerpt)
            lines.append(f"  Excerpt around line {vuln.line}:")
            lines.append("  ```")
            for line in excerpt.splitlines():
                lines.append(f"  {line}")
            lines.append("  ```")
    lines.extend(["", "## Typed security-flow evidence (candidate paths)", ""])
    if not security_evidence:
        lines.append("No external security-flow evidence was supplied for this file.")
    else:
        for index, edge in enumerate(
            security_evidence[:_SECURITY_EVIDENCE_MAX_EDGES], start=1
        ):
            lines.append(_format_security_edge(index, edge))
        remaining = len(security_evidence) - _SECURITY_EVIDENCE_MAX_EDGES
        if remaining > 0:
            lines.append(
                f"- … {remaining} additional candidate edge(s) omitted by the prompt budget."
            )
    lines.extend(
        [
            "",
            "Produce the PropagatedReport JSON compliant with the provided schema.",
        ]
    )
    return "\n".join(lines)


def _format_security_edge(index: int, edge: SecurityFlowEdge) -> str:
    """Render one deterministic, compact external-flow evidence line."""

    source = _format_security_location(
        edge.source.file, edge.source.line, edge.source.symbol
    )
    target = _format_security_location(
        edge.target.file, edge.target.line, edge.target.symbol
    )
    metadata = [f"provider={edge.provider}"]
    if edge.rule_id:
        metadata.append(f"rule={edge.rule_id}")
    if edge.cwe_ids:
        metadata.append(f"cwe={','.join(edge.cwe_ids)}")
    if edge.path_id:
        metadata.append(f"path={edge.path_id}")
    return (
        f"- [F{index}] {edge.kind.value.upper()} `{source}` → `{target}`; "
        + "; ".join(metadata)
    )


def _format_security_location(file: str, line: int | None, symbol: str | None) -> str:
    location = f"{file}:{line}" if line is not None else file
    return f"{location} ({symbol})" if symbol else location


def _build_dep_excerpt(
    vuln: Vulnerability,
    source_file: str,
    dep_code_provider: Callable[[str], str | None],
) -> str:
    """Return a ±``_EXCERPT_RADIUS`` line excerpt around ``vuln.line``.

    Returns the empty string when the source file is not available
    (provider returned ``None``) or when the cited line falls outside
    the file (defensive). Lines are prefixed with their 1-based number
    so the LLM can reason about them by line, matching the protocol's
    line-grounding rule.
    """
    code = dep_code_provider(source_file)
    if code is None:
        return ""
    source_lines = code.splitlines()
    if not source_lines:
        return ""
    anchor = vuln.line
    # Clamp the window into [1, len(source_lines)].
    start = max(1, anchor - _EXCERPT_RADIUS)
    end = min(len(source_lines), anchor + _EXCERPT_RADIUS)
    if start > end:
        return ""
    rendered: list[str] = []
    for line_number in range(start, end + 1):
        rendered.append(f"{line_number:4}: {source_lines[line_number - 1]}")
    return "\n".join(rendered)


def build_verification_prompt(
    vulnerability: Vulnerability,
    source_file: str,
    propagation_paths: tuple[tuple[str, ...], ...],
) -> LLMRequest:
    """Compose the :class:`LLMRequest` the Reporter uses to derive ``Θ``.

    Called once per critical/high vulnerability (spec §6.5 lines 5-9).
    The user message presents the vulnerability with its propagation
    context; the system prompt forbids destructive actions and caps
    the procedure at 3-7 steps.
    """
    template = load_verification_prompt()
    user_message = _build_verification_user_message(
        vulnerability, source_file, propagation_paths
    )
    return LLMRequest(
        system=template.content,
        user=user_message,
        schema=verification_procedure_schema(),
        temperature=0.0,
    )


def _build_verification_user_message(
    vulnerability: Vulnerability,
    source_file: str,
    propagation_paths: tuple[tuple[str, ...], ...],
) -> str:
    """Assemble the user message: vuln metadata + code snippet + paths."""
    paths_block = (
        "\n".join(f"- {' → '.join(path)}" for path in propagation_paths)
        if propagation_paths
        else "- (no propagation path)"
    )
    return (
        f"# Vulnerability to verify\n\n"
        f"- CWE: {vulnerability.cwe_id} ({vulnerability.cwe_name})\n"
        f"- Severity: {vulnerability.severity.value}\n"
        f"- Source file: {source_file}:{vulnerability.line}\n"
        f"- Description: {vulnerability.description}\n\n"
        f"## Code excerpt\n\n"
        f"```\n{vulnerability.code_snippet}\n```\n\n"
        f"## Propagation paths\n\n"
        f"{paths_block}\n\n"
        f"Produce the verification procedure as JSON compliant with the schema."
    )


__all__ = [
    "ANALYZER_PROMPT_VERSION",
    "PROPAGATOR_PROMPT_VERSION",
    "PromptTemplate",
    "VERIFICATION_PROMPT_VERSION",
    "build_analyzer_prompt",
    "build_propagator_prompt",
    "build_verification_prompt",
    "load_analyzer_prompt",
    "load_propagator_prompt",
    "load_verification_prompt",
]
