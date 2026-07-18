"""Common data models for VulnChain LLM agents.

Mirrors the formal definitions in approche-vulnchain.tex §5–§7, §6.3, §6.4,
§6.5 and §15.2:

- :class:`Vulnerability` — the 7-tuple
  ``v = <line, cwe_id, cwe_name, severity, description, code_snippet, confidence>``
  produced by the Analyser and consumed by every downstream agent. Field
  naming and string-length constraints follow spec §15.2 (definitive).
- :class:`LocalReport` — the per-file output of the Analyser
  ``L_i = <file_path, V_i>``, plus a ``status`` flag for the error path.
- :class:`InheritedVuln` — the 6-tuple
  ``w = <original, source_file, status, justification, propagation_path, confidence>``
  produced by the Propagator (§6.4) for every vulnerability inherited
  from upstream dependencies.
- :class:`PropagatedReport` — per-file output of the Propagator
  ``P_i = <f_i, V_loc, V_her>`` with cross-field invariants enforced.
- :class:`PropagationStatus` — the closed enumeration ``Σ`` (§7, I4).

These models are deliberately **frozen** (where applicable) so an agent
cannot mutate a vulnerability after emission. Re-emitting (deduplication,
propagation inheritance) builds new instances.
"""

from __future__ import annotations

import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Severity(StrEnum):
    """Severity ladder with a strict total order (spec §6.5).

    The ordering reflects the relation
    ``critical ≻ high ≻ medium ≻ low``.

    All four comparison operators are overridden explicitly: inheriting
    from ``str`` brings lexicographic comparators that would otherwise
    answer ``"critical" > "high"`` by string order rather than by
    severity rank, so we shadow them with rank-based versions while
    keeping the JSON wire format as the string value (``"critical"``
    etc.).
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Integer rank, 0 (low) to 3 (critical). Higher = more severe."""
        return _SEVERITY_RANK[self]

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


class ReportStatus(StrEnum):
    """Outcome of an LLM call as seen from the agent layer (spec §6.3)."""

    SUCCESS = "success"
    ERROR = "error"


class Vulnerability(BaseModel):
    """A single vulnerability detected in a source file.

    Corresponds to the 7-tuple
    ``v = <ℓ, κ, ν, s, δ, γ, c>`` defined in spec §6.5.

    The model is frozen: agents that need to "amend" a vulnerability (e.g.
    the Reporter during deduplication) must construct a new instance.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    line: int = Field(
        ge=1,
        description="1-based line number where the vulnerability is anchored.",
    )
    cwe_id: str = Field(
        pattern=r"^CWE-\d+$",
        description="CWE identifier in the canonical 'CWE-N' form.",
    )
    cwe_name: str = Field(
        min_length=1,
        description="Human-readable CWE name.",
    )
    severity: Severity
    description: str = Field(
        min_length=20,
        description="Natural-language description of the vulnerability (spec §15.2).",
    )
    code_snippet: str = Field(
        min_length=1,
        description="Source-code excerpt illustrating the vulnerability.",
    )
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="Model-reported confidence in [0, 1].",
    )


class LocalReport(BaseModel):
    """Per-file output of the Analyser agent (spec §6.3).

    Cross-field invariants enforced by validators:

    - ``status == SUCCESS`` ⇒ ``error is None``
    - ``status == ERROR``   ⇒ ``error`` is a non-empty string AND
                              ``vulnerabilities`` is empty
    """

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(
        min_length=1,
        description="POSIX relative path of the analysed file.",
    )
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    status: ReportStatus = ReportStatus.SUCCESS
    error: str | None = Field(
        default=None,
        description="Failure message when status == ERROR; None otherwise.",
    )

    @model_validator(mode="after")
    def _check_status_consistency(self) -> LocalReport:
        if self.status is ReportStatus.SUCCESS:
            if self.error is not None:
                raise ValueError(
                    "LocalReport with status=success must have error=None"
                )
        else:  # ERROR
            if not self.error:
                raise ValueError(
                    "LocalReport with status=error must carry a non-empty error message"
                )
            if self.vulnerabilities:
                raise ValueError(
                    "LocalReport with status=error must have no vulnerabilities "
                    "(post-condition §6.3)"
                )
        return self


class PropagationStatus(StrEnum):
    """Closed set ``Σ`` of propagation statuses (spec §6.4, §7 I4).

    Each inherited vulnerability carries exactly one of these statuses,
    typed at the model level so an out-of-set string can never reach
    downstream agents (Reporter consolidation in particular).

    - ``NEUTRALIZED`` — the upstream vulnerability is no longer
      reachable from this file (e.g. the dangerous sink is wrapped by
      a sanitiser at the call site).
    - ``AMPLIFIED`` — the upstream vulnerability is *more* exploitable
      from here (e.g. an HTTP route now exposes it without auth).
    - ``PROPAGATED`` — the vulnerability passes through unchanged. Also
      the **prudent fallback** when the LLM response is ambiguous (I4).
    - ``NOT_APPLICABLE`` — the LLM is confident this code path never
      reaches the upstream vulnerability.
    """

    NEUTRALIZED = "neutralized"
    AMPLIFIED = "amplified"
    PROPAGATED = "propagated"
    NOT_APPLICABLE = "not_applicable"


class InheritedVuln(BaseModel):
    """A vulnerability inherited from an upstream dependency (spec §6.4).

    Corresponds to the 6-tuple
    ``w = <v_0, f_src, σ, β, π, c>`` where:

    - ``v_0`` is the original :class:`Vulnerability` (immutable),
    - ``f_src`` the file where it was originally detected,
    - ``σ ∈ Σ`` the propagation status (typed by
      :class:`PropagationStatus`, guaranteeing invariant I4),
    - ``β`` a non-empty textual justification,
    - ``π`` the propagation path
      ``(f_src, ..., file_path)`` of length ≥ 2,
    - ``c`` the LLM-reported confidence.

    Frozen: callers that need to "amend" an inherited vulnerability
    (e.g. confidence drop after consolidation) must construct a new
    instance.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    original: Vulnerability = Field(
        description="The original Vulnerability instance, carried verbatim from the upstream report.",
    )
    source_file: str = Field(
        min_length=1,
        description="POSIX relative path of the file where the vulnerability was first detected.",
    )
    status: PropagationStatus = Field(
        description="Propagation classification σ ∈ Σ (invariant I4).",
    )
    justification: str = Field(
        min_length=10,
        description="Non-empty textual justification of the chosen status (the WHY).",
    )
    propagation_path: tuple[str, ...] = Field(
        min_length=2,
        description="Ordered tuple of files traversed, from source_file to the current file.",
    )
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="LLM-reported confidence in [0, 1].",
    )
    # --- Explainability of the propagation (Story S18.2) --------------------
    # These make the inter-file link auditable AND act as the propagation gate:
    # PROPAGATED/AMPLIFIED require a concrete usage site, otherwise the
    # PropagatorAgent downgrades the entry to NOT_APPLICABLE. Optional at the
    # model level (default empty) so persisted reports and the I4 fallback stay
    # valid; the gate lives in PropagatorAgent, not in this validator.
    vulnerable_symbol: str = Field(
        default="",
        description="WHAT is vulnerable in source_file: the function/class/symbol "
        "carrying the weakness (e.g. 'fetch_image_from_url').",
    )
    usage_line: int | None = Field(
        default=None,
        ge=1,
        description="WHERE the current file uses that symbol: 1-based line of the "
        "call site in this file (None when not applicable/neutralized).",
    )
    usage_explanation: str = Field(
        default="",
        description="HOW the current file uses the vulnerable symbol and how "
        "attacker-influenced data reaches it (required for propagated/amplified).",
    )

    @model_validator(mode="after")
    def _check_path_invariants(self) -> InheritedVuln:
        path = self.propagation_path
        if path[0] != self.source_file:
            raise ValueError(
                f"propagation_path must start with source_file; "
                f"got path[0]={path[0]!r}, source_file={self.source_file!r}"
            )
        if len(set(path)) != len(path):
            raise ValueError(
                f"propagation_path must be acyclic (cycles are contracted "
                f"into SuperNodes by the Parser); got {path!r}"
            )
        return self


class LinkageKind(StrEnum):
    """Kind of relation between a local vulnerability and an inherited one
    (Story S19.1 — propagateur augmenté).

    The Propagator, when acting as a *context-augmented analyzer* (S19), can
    explicit how a newly detected local vulnerability relates to a vulnerability
    inherited from an upstream dependency. Three relations are recognised:

    - ``REVEALS`` — the local vulnerability would **not** have been detected by
      an isolated analyser; the inherited context revealed the sink (e.g. the
      dependency exposes a function whose insecure usage is now visible in
      this file).
    - ``CHAIN_AMPLIFIED`` — both the local vuln and the inherited vuln are
      real on their own, but combined they form a more dangerous chain (e.g.
      a local format-string sink fed by an inherited tainted source).
    - ``LOCAL_NEUTRALIZES`` — the "local finding" is in fact a sanitiser /
      wrapper whose presence neutralises the inherited vulnerability. This is
      the symmetric counterpart of an inherited
      :class:`PropagationStatus.NEUTRALIZED`.

    The set is intentionally small and closed: validators downstream rely on
    exact-match enumeration.
    """

    REVEALS = "reveals"
    CHAIN_AMPLIFIED = "chain_amplified"
    LOCAL_NEUTRALIZES = "local_neutralizes"


class Linkage(BaseModel):
    """Explicit relation between a local vulnerability and an inherited one
    (Story S19.1 — propagateur augmenté).

    A :class:`Linkage` carries:

    - ``local_index`` — 0-based index into
      :attr:`PropagatedReport.vulnerabilities_local`.
    - ``inherited_index`` — 0-based index into
      :attr:`PropagatedReport.vulnerabilities_inherited`.
    - ``kind`` ∈ :class:`LinkageKind` — type of the relation.
    - ``justification`` — natural-language explanation (≥ 10 chars) of why this
      pair is linked.
    - ``confidence`` ∈ [0, 1] — LLM-reported confidence in the relation.

    Cross-field invariants (range of indices, uniqueness of triples) are
    enforced on the parent :class:`PropagatedReport`, not here, because they
    depend on the surrounding lists.

    Frozen: the Propagator emits an instance; downstream agents must not mutate
    it.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    local_index: int = Field(
        ge=0,
        description="0-based index into vulnerabilities_local of the parent report.",
    )
    inherited_index: int = Field(
        ge=0,
        description="0-based index into vulnerabilities_inherited of the parent report.",
    )
    kind: LinkageKind = Field(
        description="Relation kind (LinkageKind: REVEALS | CHAIN_AMPLIFIED | LOCAL_NEUTRALIZES).",
    )
    justification: str = Field(
        min_length=10,
        description="Natural-language justification of the relation (≥ 10 chars).",
    )
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="LLM-reported confidence in [0, 1].",
    )


class PropagatedReport(BaseModel):
    """Per-file output of the Propagator agent (spec §6.4, extended by S19.1).

    Splits the file's vulnerabilities along their provenance:

    - ``vulnerabilities_local`` — newly detected in ``file_path``
      (structurally identical to a :class:`LocalReport`'s output). Starting
      with Sprint 19, the Propagator acts as a *context-augmented analyser*
      and these entries are first-class outputs (no longer discarded by
      ``ScanOrchestrator``).
    - ``vulnerabilities_inherited`` — flowed up from dependencies, each
      classified by an :class:`InheritedVuln`.
    - ``linkages`` — explicit :class:`Linkage` relations between a local and
      an inherited vulnerability (Story S19.1). Optional and empty by default
      so persisted reports and the S18.2 fallback path remain valid.

    Cross-field invariants enforced by the validator:

    - ``status == SUCCESS`` ⇒ ``error is None``
    - ``status == ERROR``   ⇒ ``error`` non-empty AND both vulnerability lists
                              empty AND ``linkages`` empty.
    - For every linkage, ``local_index`` is a valid index into
      ``vulnerabilities_local`` and ``inherited_index`` into
      ``vulnerabilities_inherited``.
    - No two linkages share the same triple
      ``(local_index, inherited_index, kind)``. A given pair may carry several
      *distinct* kinds (e.g. ``CHAIN_AMPLIFIED`` and ``REVEALS`` together).
    """

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(
        min_length=1,
        description="POSIX relative path of the analysed file.",
    )
    vulnerabilities_local: list[Vulnerability] = Field(default_factory=list)
    vulnerabilities_inherited: list[InheritedVuln] = Field(default_factory=list)
    linkages: list[Linkage] = Field(
        default_factory=list,
        description="Explicit relations between local and inherited vulnerabilities "
        "(Story S19.1). Empty by default; populated by the augmented Propagator (S19.2+).",
    )
    status: ReportStatus = ReportStatus.SUCCESS
    error: str | None = Field(
        default=None,
        description="Failure message when status == ERROR; None otherwise.",
    )

    @model_validator(mode="after")
    def _check_status_consistency(self) -> PropagatedReport:
        if self.status is ReportStatus.SUCCESS:
            if self.error is not None:
                raise ValueError(
                    "PropagatedReport with status=success must have error=None"
                )
        else:  # ERROR
            if not self.error:
                raise ValueError(
                    "PropagatedReport with status=error must carry a non-empty error message"
                )
            if (
                self.vulnerabilities_local
                or self.vulnerabilities_inherited
                or self.linkages
            ):
                raise ValueError(
                    "PropagatedReport with status=error must have no vulnerabilities "
                    "and no linkages (post-condition §6.4 / S19.1)"
                )
        return self

    @model_validator(mode="after")
    def _check_linkages(self) -> PropagatedReport:
        """Range and uniqueness checks for ``linkages`` (S19.1)."""
        n_local = len(self.vulnerabilities_local)
        n_inherited = len(self.vulnerabilities_inherited)
        seen: set[tuple[int, int, LinkageKind]] = set()
        for position, link in enumerate(self.linkages):
            if link.local_index >= n_local:
                raise ValueError(
                    f"linkages[{position}].local_index={link.local_index} is out of "
                    f"range (len(vulnerabilities_local)={n_local})"
                )
            if link.inherited_index >= n_inherited:
                raise ValueError(
                    f"linkages[{position}].inherited_index={link.inherited_index} is "
                    f"out of range (len(vulnerabilities_inherited)={n_inherited})"
                )
            triple = (link.local_index, link.inherited_index, link.kind)
            if triple in seen:
                raise ValueError(
                    f"duplicate linkage at index {position}: "
                    f"(local={link.local_index}, inherited={link.inherited_index}, "
                    f"kind={link.kind.value!r}) already present"
                )
            seen.add(triple)
        return self


_VALID_SEVERITY_KEYS = {s.value for s in Severity}
_CWE_KEY_PATTERN = re.compile(r"^CWE-\d+$")


class Summary(BaseModel):
    """Aggregate counters of the FinalReport (spec §6.5, ``Ω``).

    Carries:

    - ``total_vulnerabilities`` — number of distinct entries in
      ``FinalReport.detailed_vulnerabilities``.
    - ``by_severity`` — counts indexed by ``Severity`` value.
    - ``by_cwe`` — counts indexed by canonical ``CWE-N`` identifier.

    Cross-field validators ensure each breakdown sums back to
    ``total_vulnerabilities`` so a `FinalReport` can never present
    inconsistent statistics to its consumer.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    total_vulnerabilities: int = Field(ge=0)
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_cwe: dict[str, int] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_counters(self) -> Summary:
        for key in self.by_severity:
            if key not in _VALID_SEVERITY_KEYS:
                raise ValueError(
                    f"Summary.by_severity has invalid key {key!r}; "
                    f"expected one of {sorted(_VALID_SEVERITY_KEYS)}"
                )
        for value in self.by_severity.values():
            if value < 0:
                raise ValueError("Summary.by_severity values must be ≥ 0")
        for key in self.by_cwe:
            if not _CWE_KEY_PATTERN.match(key):
                raise ValueError(
                    f"Summary.by_cwe has invalid key {key!r}; expected 'CWE-N' shape"
                )
        for value in self.by_cwe.values():
            if value < 0:
                raise ValueError("Summary.by_cwe values must be ≥ 0")
        if sum(self.by_severity.values()) != self.total_vulnerabilities:
            raise ValueError(
                "Summary.by_severity counters must sum to total_vulnerabilities"
            )
        if sum(self.by_cwe.values()) != self.total_vulnerabilities:
            raise ValueError(
                "Summary.by_cwe counters must sum to total_vulnerabilities"
            )
        return self


class DetailedVulnerability(BaseModel):
    """Consolidated vulnerability emitted by the Reporter (spec §6.5).

    Corresponds to the 9-tuple
    ``v* = <id, κ, s, f, ℓ, δ, Π, Θ, ρ>`` where:

    - ``id`` — stable identifier produced by the deduplication step.
    - ``κ`` (``cwe_id``), ``s`` (``severity``), ``ℓ`` (``line``),
      ``δ`` (``description``) — inherited from the original
      :class:`Vulnerability`.
    - ``f`` (``source_file``) — file where the vulnerability was first
      detected (i.e. ``f_src``).
    - ``Π`` (``propagation_paths``) — observed propagation paths;
      each path is a tuple of files starting with ``source_file``.
    - ``Θ`` (``verification_procedure``) — ordered verification steps,
      filled by the Reporter only for ``critical``/``high`` severities
      (empty tuple otherwise; this invariant is enforced by the agent,
      not by the model).
    - ``ρ`` (``remediation``) — non-empty remediation hint pulled from
      the per-CWE table.

    The instance is frozen: amending a detailed vulnerability builds a
    new instance via :meth:`model_copy`.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(min_length=1, description="Stable identifier (S4.3 controls the format).")
    cwe_id: str = Field(pattern=r"^CWE-\d+$")
    cwe_name: str = Field(min_length=1)
    severity: Severity
    source_file: str = Field(min_length=1, description="f_src — file where the vuln originated.")
    line: int = Field(ge=1)
    description: str = Field(min_length=20)
    propagation_paths: tuple[tuple[str, ...], ...] = Field(default_factory=tuple)
    verification_procedure: tuple[str, ...] = Field(default_factory=tuple)
    remediation: str = Field(min_length=1)

    @model_validator(mode="after")
    def _check_paths(self) -> DetailedVulnerability:
        for path in self.propagation_paths:
            if not path:
                raise ValueError("propagation_paths entries must be non-empty")
            if path[0] != self.source_file:
                raise ValueError(
                    f"each propagation path must start with source_file; "
                    f"got {path[0]!r}, expected {self.source_file!r}"
                )
            if len(set(path)) != len(path):
                raise ValueError(
                    f"propagation paths must be acyclic; got {path!r}"
                )
        return self


class FinalReport(BaseModel):
    """Project-level vulnerability report emitted by the Reporter (§6.5).

    Holds the 6-tuple ``R = <μ, Ω, V*, N, A, Γ>`` plus an out-of-spec
    ``warnings`` field used for empty-project signalling (§22 edge case).

    Cross-field invariants:

    - ``summary.total_vulnerabilities == len(detailed_vulnerabilities)``.
    - ``neutralized``, ``amplified`` are sub-projections of
      ``detailed_vulnerabilities`` (matched by ``id``); their
      intersection is allowed (a vuln can be neutralised on one path
      and amplified on another).
    """

    model_config = ConfigDict(extra="forbid")

    project_name: str = Field(min_length=1)
    summary: Summary
    detailed_vulnerabilities: list[DetailedVulnerability] = Field(default_factory=list)
    neutralized: list[DetailedVulnerability] = Field(default_factory=list)
    amplified: list[DetailedVulnerability] = Field(default_factory=list)
    graph_visualization: str = Field(default="")
    warnings: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_inclusions(self) -> FinalReport:
        if self.summary.total_vulnerabilities != len(self.detailed_vulnerabilities):
            raise ValueError(
                f"summary.total_vulnerabilities ({self.summary.total_vulnerabilities}) "
                f"must equal len(detailed_vulnerabilities) ({len(self.detailed_vulnerabilities)})"
            )
        detailed_ids = {dv.id for dv in self.detailed_vulnerabilities}
        for label, projection in (
            ("neutralized", self.neutralized),
            ("amplified", self.amplified),
        ):
            for entry in projection:
                if entry.id not in detailed_ids:
                    raise ValueError(
                        f"FinalReport.{label} contains id={entry.id!r} "
                        f"absent from detailed_vulnerabilities"
                    )
        return self


class VerificationProcedure(BaseModel):
    """Reporter LLM-generated verification procedure (spec §6.5, ``Θ``).

    Holds the ordered steps a developer can run in under ten minutes to
    confirm or rule out a vulnerability's exploitability. Only emitted
    by the Reporter for ``critical`` / ``high`` vulnerabilities (§22.5,
    P5 budget).

    Constraints:

    - ``steps`` length ∈ [1, 10]: an empty procedure is useless, more
      than 10 steps is a hallucination signal.
    - Each ``step`` must contain ≥ 10 non-whitespace characters: blocks
      pads of spaces from sneaking past ``min_length``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    steps: tuple[str, ...] = Field(min_length=1, max_length=10)

    @model_validator(mode="after")
    def _check_step_content(self) -> VerificationProcedure:
        for index, step in enumerate(self.steps):
            if len(step.strip()) < 10:
                raise ValueError(
                    f"VerificationProcedure.steps[{index}] must contain at least "
                    f"10 non-whitespace characters; got {step!r}"
                )
        return self


__all__ = [
    "DetailedVulnerability",
    "FinalReport",
    "InheritedVuln",
    "Linkage",
    "LinkageKind",
    "LocalReport",
    "PropagatedReport",
    "PropagationStatus",
    "ReportStatus",
    "Severity",
    "Summary",
    "VerificationProcedure",
    "Vulnerability",
]
