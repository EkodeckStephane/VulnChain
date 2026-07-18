"""JSON Schema Draft 7 exports for agent outputs.

These schemas are the contract between the LLM layer (S2.2) and the
agent models. The LLM layer uses them to:

- ask the provider for structured output where supported (Anthropic
  ``tools``, OpenAI ``response_format``, etc.) ;
- validate replies via ``jsonschema`` before promoting them to typed
  Pydantic models.

Pydantic v2 emits Draft 2020-12 by default; we coerce to Draft 7 (the
profile referenced by spec §6.6) by setting the ``$schema`` URI.
"""

from __future__ import annotations

from typing import Any

from .models import (
    DetailedVulnerability,
    FinalReport,
    InheritedVuln,
    Linkage,
    LocalReport,
    PropagatedReport,
    Summary,
    VerificationProcedure,
    Vulnerability,
)

DRAFT_7_URI = "http://json-schema.org/draft-07/schema#"


def vulnerability_schema() -> dict[str, Any]:
    """JSON Schema for a single :class:`Vulnerability`."""
    schema = Vulnerability.model_json_schema()
    schema["$schema"] = DRAFT_7_URI
    return schema


def local_report_schema() -> dict[str, Any]:
    """JSON Schema for a :class:`LocalReport`."""
    schema = LocalReport.model_json_schema()
    schema["$schema"] = DRAFT_7_URI
    return schema


def inherited_vuln_schema() -> dict[str, Any]:
    """JSON Schema for a single :class:`InheritedVuln` (spec §6.4).

    Pydantic emits ``status`` as an ``enum`` over the four members of
    ``Σ``, which means invariant **I4** (``status ∈ Σ``) is enforced
    *both* by Pydantic at the model level and by the JSON Schema
    validator at the LLM layer — double belt and suspenders.
    """
    schema = InheritedVuln.model_json_schema()
    schema["$schema"] = DRAFT_7_URI
    return schema


def propagated_report_schema() -> dict[str, Any]:
    """JSON Schema for a :class:`PropagatedReport` (spec §6.4, extended S19.1).

    Pydantic generates the nested definitions automatically (``$defs``)
    for :class:`Vulnerability`, :class:`InheritedVuln`, :class:`Linkage`,
    :class:`LinkageKind`, :class:`Severity`, :class:`PropagationStatus`,
    :class:`ReportStatus`. The schema is suitable as ``LLMRequest.schema``
    for Anthropic ``tools.input_schema`` and OpenAI
    ``response_format.json_schema``.

    Story S19.1 introduces the ``linkages`` property: an array of
    :class:`Linkage` items relating each local vulnerability to an inherited
    one (kind ∈ {reveals, chain_amplified, local_neutralizes}).
    """
    schema = PropagatedReport.model_json_schema()
    schema["$schema"] = DRAFT_7_URI
    return schema


def linkage_schema() -> dict[str, Any]:
    """JSON Schema for a single :class:`Linkage` (Story S19.1).

    Exposed for symmetry with the other top-level helpers and to let third-party
    consumers (notebooks, downstream tools) validate ``Linkage`` payloads
    without depending on Pydantic. Cross-field invariants on the parent
    :class:`PropagatedReport` (range and uniqueness of indices) live at the
    Pydantic layer only.
    """
    schema = Linkage.model_json_schema()
    schema["$schema"] = DRAFT_7_URI
    return schema


def summary_schema() -> dict[str, Any]:
    """JSON Schema for the :class:`Summary` aggregate counters (spec §6.5, ``Ω``).

    Unlike the Analyser/Propagator schemas, this one is **not** passed
    to a provider as a structured-output hint — the FinalReport is
    assembled by code, not by an LLM. The schema is exposed so that
    third-party consumers (notebooks, CI dashboards) can validate
    Reporter output without depending on Pydantic.
    """
    schema = Summary.model_json_schema()
    schema["$schema"] = DRAFT_7_URI
    return schema


def detailed_vulnerability_schema() -> dict[str, Any]:
    """JSON Schema for a :class:`DetailedVulnerability` (spec §6.5, 9-tuple).

    Pydantic emits the ``Severity`` enum under ``$defs`` and the
    ``cwe_id`` pattern in-line. Cross-field invariants (start of each
    propagation path equals ``source_file``, acyclic paths) live at the
    Pydantic layer only.
    """
    schema = DetailedVulnerability.model_json_schema()
    schema["$schema"] = DRAFT_7_URI
    return schema


def final_report_schema() -> dict[str, Any]:
    """JSON Schema for the project-level :class:`FinalReport` (spec §6.5).

    Pydantic generates ``$defs`` for :class:`Summary`,
    :class:`DetailedVulnerability` and :class:`Severity`. The
    cross-field invariants ``summary.total == len(detailed)`` and
    ``neutralized/amplified ⊆ detailed`` are **not** expressible in
    JSON Schema; they remain enforced at the Pydantic layer only.
    """
    schema = FinalReport.model_json_schema()
    schema["$schema"] = DRAFT_7_URI
    return schema


def verification_procedure_schema() -> dict[str, Any]:
    """JSON Schema for the :class:`VerificationProcedure` (spec §6.5, ``Θ``).

    Used as ``LLMRequest.schema`` for the Reporter's verification call:
    a single LLM round per critical/high vulnerability that produces
    an ordered list of steps to confirm exploitability.
    """
    schema = VerificationProcedure.model_json_schema()
    schema["$schema"] = DRAFT_7_URI
    return schema


__all__ = [
    "DRAFT_7_URI",
    "detailed_vulnerability_schema",
    "final_report_schema",
    "inherited_vuln_schema",
    "linkage_schema",
    "local_report_schema",
    "propagated_report_schema",
    "summary_schema",
    "verification_procedure_schema",
    "vulnerability_schema",
]
