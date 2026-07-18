"""CWE-indexed remediation suggestions (spec §6.5, ``ρ``).

Deterministic lookup table consumed by the Reporter for every
:class:`DetailedVulnerability` it emits, regardless of severity. The
table covers the priority CWEs of the Analyser (S2.3) plus the bonus
entries from the Propagator's ``tab:cwe_rules`` (S3.3).

Unknown CWEs are not an error: the function returns a generic fallback
that points to the upstream MITRE/OWASP guidance, so a Reporter can
still produce a usable report even on rare CWE classes.
"""

from __future__ import annotations

import re

_CWE_PATTERN = re.compile(r"^CWE-\d+$")


CWE_REMEDIATION: dict[str, str] = {
    "CWE-79": (
        "Use a templating engine with auto-escaping (Jinja2 autoescape, "
        "React JSX) or call html.escape() / encodeURIComponent before "
        "rendering user-controlled data."
    ),
    "CWE-89": (
        "Use parameterised queries (cursor.execute(sql, params), prepare) "
        "or an ORM. Never concatenate user input into raw SQL."
    ),
    "CWE-22": (
        "Validate user-provided paths against an allow-list, normalise "
        "with os.path.realpath, and assert the result starts with the "
        "trusted base directory."
    ),
    "CWE-78": (
        "Pass arguments as a list to subprocess.run([...], shell=False). "
        "Avoid os.system, shell=True, and string concatenation in command "
        "construction."
    ),
    "CWE-94": (
        "Never call eval, exec, or Function() on user-controlled data. "
        "Replace with explicit parsers (e.g. json.loads) and structured "
        "deserialisation."
    ),
    "CWE-117": (
        "Sanitise log inputs (escape newlines, control characters) or use "
        "a structured logger that handles encoding (e.g. structlog, JSON "
        "logs)."
    ),
    "CWE-307": (
        "Add rate limiting on authentication endpoints (token bucket, "
        "exponential backoff) and lock accounts after a threshold of "
        "failed attempts."
    ),
    "CWE-352": (
        "Enable a CSRF middleware (Django, Flask-WTF) that validates a "
        "per-session token on every state-changing request. Verify the "
        "Origin / Referer header."
    ),
    "CWE-502": (
        "Avoid pickle.loads / yaml.load on untrusted input. Use json.loads "
        "with a strict typed schema (Pydantic) or yaml.safe_load."
    ),
    "CWE-732": (
        "Restrict file/directory permissions to the minimum required "
        "(chmod 600 for secrets). Avoid world-writable paths and validate "
        "umask."
    ),
    "CWE-798": (
        "Move secrets to environment variables or a secret manager (Vault, "
        "AWS Secrets Manager). Never commit credentials to version control."
    ),
    "CWE-918": (
        "Validate user-supplied URLs against an allow-list of domains. "
        "Block private IP ranges (RFC 1918, link-local, loopback) and DNS "
        "rebinding."
    ),
}


def lookup_remediation(cwe_id: str) -> str:
    """Return a remediation hint for ``cwe_id`` (spec §6.5, ``ρ``).

    Falls back to a generic pointer when the CWE is not in the table.
    Raises :class:`ValueError` on malformed input — the upstream
    :class:`Vulnerability` model already enforces the ``CWE-N`` shape,
    so this guard catches programmer errors only.
    """
    if not _CWE_PATTERN.match(cwe_id):
        raise ValueError(
            f"Invalid CWE identifier {cwe_id!r}; expected pattern 'CWE-N'"
        )
    if cwe_id in CWE_REMEDIATION:
        return CWE_REMEDIATION[cwe_id]
    return (
        f"Refer to the official CWE description and OWASP Top 10 guidance "
        f"for {cwe_id}."
    )


__all__ = ["CWE_REMEDIATION", "lookup_remediation"]
