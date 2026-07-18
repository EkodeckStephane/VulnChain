"""Local-vuln auditor (Story S20.3, prompt revised in S20.4.2).

After the Analyzer/Propagator pass, vulnerabilities flagged with
``confidence < threshold`` are re-checked by a dedicated LLM call. The call
is minimal: the vulnerable code excerpt, the candidate CWE, and a yes/no
decision with a one-sentence justification. Vulns confirmed (``confirmed:
true``) survive into the consolidation; vulns rejected are dropped.

Rationale (v6/v7 measurements 2026-05-28): VulnChain on zeta produces 17 FP
(precision 0.49). A non-trivial share of these FPs carries ``confidence`` in
the 0.5–0.7 band — exactly the band where a focussed second pass can flip
them. The audit prompt is intentionally narrow (one vuln at a time, no
free-form analysis) to avoid re-introducing the dilution effect we already
observed in S19.3 / S19.3.1.

Prompt history:
- S20.3 — initial narrow audit prompt.
- S20.4.1 — addendum protecting Python config files (settings.py/wsgi.py)
  and an enumerated list of CWEs. Superseded: the enumeration encoded
  evaluation-set knowledge and biased the auditor toward Python.
- S20.4.2 (current) — declarative-layer principle expressed in language-
  and CWE-agnostic terms (file role + absence-of-control), citable from
  OWASP ASVS V14. Removes the overfitting-to-test-set concern.

This module is opt-in: ``ScanOrchestrator.run(..., verify_low_confidence=0.7)``
enables it; the default (None) preserves the historical behaviour.
"""

from __future__ import annotations

import json
import warnings
from collections.abc import Iterable, Sequence

from pydantic import BaseModel, ConfigDict, Field

from ..llm.base import LLMClient, LLMError, LLMRequest, LLMSchemaInvalid
from ..llm.cache import DiskCache
from ..llm.cost import TokenCounter
from ..llm.orchestrator import call_llm_validated
from .models import Vulnerability


class _AuditDecision(BaseModel):
    """LLM response: keep the vuln or drop it (Story S20.3)."""

    model_config = ConfigDict(extra="forbid")

    confirmed: bool = Field(
        description="True if the vulnerability is real and exploitable in this code; "
        "False if it's a false positive (e.g. sanitised, not reachable, harmless)."
    )
    reasoning: str = Field(
        min_length=10,
        description="One-sentence justification anchored in the visible code (≥10 chars).",
    )


_AUDIT_SYSTEM_PROMPT = """\
## ROLE

You are a senior security reviewer auditing a candidate vulnerability that a junior \
analyser flagged with low confidence. Your job is to confirm the finding or reject it.

## INPUT

The user message gives you:

1. The candidate CWE (e.g. CWE-89) and a short description from the analyser.
2. The line number in the file and a code excerpt around it.
3. The full source code of the file for context.

## OBJECTIVE

Decide whether the candidate vulnerability is **real and exploitable in this code**.

A vulnerability is **CONFIRMED** when:
- The reported CWE matches a real defect at the cited line, AND
- Attacker-influenced data can reach the dangerous operation, AND
- No sanitiser/validator is applied before the operation.

A vulnerability is **REJECTED** when any of the following holds:
- The cited code uses a sanitiser/parameterised query/allowlist that defeats the \
  CWE-N attack class (CWE-79: `html.escape`; CWE-89: parameterised queries / ORM; \
  CWE-78: `subprocess.run([...], shell=False)`; CWE-22: realpath+startswith; etc.).
- The dangerous operation is invoked only with hard-coded, trusted constants \
  (no taint path from attacker input).
- The cited code is in a test, demo, or dead-branch context.
- The CWE attribution is plainly wrong (the code does not exhibit that defect).

## DECLARATIVE-LAYER PRINCIPLE (Story S20.4.2)

Some files exist to **declare a security control** rather than to execute a \
data-flow operation: configuration modules, environment manifests, deployment \
descriptors, framework bootstrap files, security-policy documents. When the \
candidate vulnerability is reported in such a file and the defect is the \
**absence of a declared control** — for example: a secret pinned in the \
source instead of injected at runtime; a missing rate-limit / timeout / \
retry-cap policy; a permissive default (CORS, headers, cookie attributes, \
TLS version, hashing algorithm); debug/verbose modes enabled in a non-test \
file; an insecure-by-default cryptographic primitive selection — you MUST \
**CONFIRM** the finding.

Rationale: at the declarative layer, the *absence* of the control IS the \
defect, regardless of whether a runtime call path is visible in the file \
itself. Other modules consume these declarations transitively, so the lack \
of a control here propagates project-wide. This principle is independent \
of programming language and file naming convention — it follows from the \
role the file plays in the project (declaring rather than executing). \
This aligns with OWASP ASVS section V14 (Configuration).

Do NOT reject such findings on the grounds that the file "contains no \
attacker-reachable sink". The reachability lives in the consumers; the \
defect lives in the declaration.

When you're genuinely uncertain, **confirm** (false negatives are more harmful than \
false positives for low-confidence candidates — the candidate had reasons to be \
flagged in the first place).

## OUTPUT FORMAT

Return a single JSON object: `{"confirmed": true|false, "reasoning": "..."}`. \
The `reasoning` is a single sentence (≥10 chars) anchored in the visible code; \
cite a line number, a function name, or a sanitiser name when relevant. No \
preamble, no Markdown wrapper.
"""


def _build_audit_request(vuln: Vulnerability, code: str) -> LLMRequest:
    """Compose the :class:`LLMRequest` for auditing a single local vuln."""
    schema = _AuditDecision.model_json_schema()
    schema["$schema"] = "http://json-schema.org/draft-07/schema#"
    user_message = (
        f"# Candidate vulnerability to audit\n\n"
        f"- CWE: {vuln.cwe_id} ({vuln.cwe_name})\n"
        f"- Reported line: {vuln.line}\n"
        f"- Severity (analyser): {vuln.severity.value}\n"
        f"- Confidence (analyser): {vuln.confidence:.2f}\n"
        f"- Description: {vuln.description}\n\n"
        f"## Code excerpt at line {vuln.line}\n\n"
        f"```\n{vuln.code_snippet}\n```\n\n"
        f"## Full file source\n\n"
        f"```\n{code}\n```\n\n"
        f"Return the audit decision as JSON compliant with the schema."
    )
    return LLMRequest(
        system=_AUDIT_SYSTEM_PROMPT,
        user=user_message,
        schema=schema,
        temperature=0.0,
    )


class LocalAuditor:
    """LLM-backed auditor that confirms/rejects low-confidence local vulns.

    Usage::

        auditor = LocalAuditor(clients=clients, cache=cache, counter=counter)
        kept = auditor.audit(
            file_path="src/api.py",
            code=source,
            vulns=[v for v in report.vulnerabilities if v.confidence < 0.7],
        )

    The returned list contains only the vulns the LLM **confirmed** as real
    (decision ``confirmed=true``). Vulns with confidence ≥ the threshold are
    not audited — callers pre-filter the input.

    On LLM failure (provider down, schema invalid), the auditor falls back to
    **keeping** the vuln (UserWarning emitted): under-detection is more costly
    than a borderline FP.
    """

    def __init__(
        self,
        clients: Sequence[LLMClient],
        *,
        cache: DiskCache | None = None,
        counter: TokenCounter | None = None,
        max_retries: int = 2,
    ) -> None:
        if not clients:
            raise ValueError("LocalAuditor requires at least one LLMClient")
        self._clients = list(clients)
        self._cache = cache
        self._counter = counter
        self._max_retries = max_retries

    def audit(
        self,
        file_path: str,
        code: str,
        vulns: Iterable[Vulnerability],
    ) -> list[Vulnerability]:
        """Return the sublist of ``vulns`` confirmed by the LLM audit."""
        kept: list[Vulnerability] = []
        for vuln in vulns:
            if self._audit_one(file_path, vuln, code):
                kept.append(vuln)
        return kept

    def _audit_one(
        self, file_path: str, vuln: Vulnerability, code: str
    ) -> bool:
        """Audit a single vuln; return True to keep, False to drop."""
        request = _build_audit_request(vuln, code)
        try:
            response = call_llm_validated(
                request,
                self._clients,
                cache=self._cache,
                counter=self._counter,
                max_retries=self._max_retries,
            )
            payload = json.loads(response.content)
            decision = _AuditDecision.model_validate(payload)
            return decision.confirmed
        except (LLMSchemaInvalid, LLMError, json.JSONDecodeError, ValueError) as exc:
            warnings.warn(
                f"LocalAuditor: audit of {file_path}:{vuln.line} ({vuln.cwe_id}) "
                f"failed ({type(exc).__name__}: {exc}); keeping vulnerability "
                f"as conservative default.",
                stacklevel=2,
            )
            return True
        except Exception as exc:  # noqa: BLE001 — defensive against unknown LLM errors
            warnings.warn(
                f"LocalAuditor: unexpected LLM failure on {file_path}:{vuln.line} "
                f"({type(exc).__name__}: {exc}); keeping vulnerability.",
                stacklevel=2,
            )
            return True


__all__ = ["LocalAuditor"]
