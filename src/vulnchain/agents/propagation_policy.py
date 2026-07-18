"""Propagability policy — which vulnerabilities can propagate by import (S18.1, S19.6).

The dependency graph only tells us *reachability* (``A`` imports ``B``), not
*exploitability*. A vulnerability can only flow from a dependency ``B`` to an
importer ``A`` when it lives in a **callable** whose danger depends on the data
the caller passes in — i.e. a *data-flow sink* (injection, SSRF, deserialization,
path traversal, signature-verification bypass, authorization bypass…). By
contrast, a *module property* — a hardcoded secret, an insecure setting,
weak crypto config, a missing security control on a route — is a characteristic
of the file where it is, not something a caller "inherits" by importing the
module. Treating the latter as propagable is exactly what floods ``config.py``'s
hardcoded secret to every transitive importer (cf. Sprint 18 diagnosis).

This module draws the line **deterministically by CWE family**: only sink CWEs
are eligible to enter the Propagator's context. Everything else stays a local
finding (still detected by the Analyzer — H1 is unaffected).

The set is intentionally conservative: when unsure whether a CWE is a data-flow
sink, it is *excluded* from propagation (a false "not propagable" only costs a
missed inter-file chain; a false "propagable" reintroduces the noise we are
removing).

**Story S19.6 extension** — after the ground-truth H2 audit of 2026-05-28,
seven CWE families were added because they all describe a callable in the
dependency that becomes dangerous through attacker-influenced data passed by
the importer:

- CWE-285, CWE-639, CWE-862, CWE-863 (authorization on user-id payloads)
- CWE-290, CWE-302 (authentication bypass via spoofable / mutable client data)
- CWE-347 (improper cryptographic signature verification — e.g. JWT
  ``verify=False`` callable in an auth helper)

The local-property CWEs explicitly **not** added (and explicitly tested in
``test_propagation_policy.py``) include: CWE-200/CWE-359 (info exposure),
CWE-256/CWE-312/CWE-798 (secrets at rest), CWE-326/CWE-327/CWE-330 (weak
crypto), CWE-352 (CSRF: property of the route, not of an imported callable),
CWE-489/CWE-209 (debug exposure), CWE-306 (missing auth on route),
CWE-307/CWE-613 (rate-limiting / session expiry on local logic), CWE-532
(sensitive info in log), CWE-778 (insufficient logging), CWE-942 (permissive
CORS — typically static config).
"""

from __future__ import annotations

# Data-flow sink CWEs: the weakness is triggered by attacker-influenced data
# reaching a callable, so an importer that calls it can genuinely inherit it.
PROPAGABLE_CWES: frozenset[str] = frozenset(
    {
        # Injection family
        "CWE-77",   # Command injection (generic)
        "CWE-78",   # OS command injection
        "CWE-79",   # Cross-site scripting
        "CWE-89",   # SQL injection
        "CWE-90",   # LDAP injection
        "CWE-91",   # XML injection
        "CWE-94",   # Code injection
        "CWE-95",   # Eval injection
        "CWE-96",   # Static code injection
        "CWE-74",   # Injection (generic parent)
        "CWE-88",   # Argument injection
        "CWE-93",   # CRLF injection
        "CWE-116",  # Improper encoding/escaping of output
        "CWE-117",  # Log injection
        "CWE-643",  # XPath injection
        "CWE-1336", # Server-side template injection
        "CWE-943",  # NoSQL / data-query injection (common in JS/Node)
        "CWE-470",  # Unsafe reflection
        "CWE-1321", # Prototype pollution (common in JS)
        # Traversal / file
        "CWE-22",   # Path traversal
        "CWE-23",   # Relative path traversal
        "CWE-434",  # Unrestricted file upload
        "CWE-98",   # PHP remote file inclusion
        # Deserialization / parsing
        "CWE-502",  # Deserialization of untrusted data
        "CWE-611",  # XXE
        # Request forgery / redirect
        "CWE-918",  # SSRF
        "CWE-601",  # Open redirect
        # Mass assignment (caller-supplied fields reach a writable sink)
        "CWE-915",  # Improperly controlled modification of object attributes
        # --- S19.6 extension (2026-05-28) -----------------------------------
        # Authentication bypass: a helper accepts spoofable client data
        # (header, cookie) and grants access without validation.
        "CWE-290",  # Authentication bypass by spoofing
        "CWE-302",  # Authentication bypass by assumed-immutable data
        # Authorization bypass: a helper receives an attacker-influenced
        # identifier and accesses an object without an ownership check.
        "CWE-285",  # Improper authorization
        "CWE-639",  # Authorization bypass through user-controlled key (IDOR)
        "CWE-862",  # Missing authorization (parent of 639)
        "CWE-863",  # Incorrect authorization
        # Cryptographic signature verification: a helper decodes a token
        # the caller passes in but skips signature verification.
        "CWE-347",  # Improper verification of cryptographic signature
    }
)


def is_propagable(cwe_id: str | None) -> bool:
    """Return True when a ``cwe_id`` denotes a data-flow sink that can propagate.

    Tolerant to ``None``, surrounding whitespace and case. Any CWE outside
    :data:`PROPAGABLE_CWES` (secrets, insecure config, missing controls,
    information exposure, auth/authz design, crypto settings) is treated as a
    **local module property** and never enters the Propagator's context.
    """
    if not cwe_id:
        return False
    return cwe_id.strip().upper() in PROPAGABLE_CWES


__all__ = ["PROPAGABLE_CWES", "is_propagable"]
