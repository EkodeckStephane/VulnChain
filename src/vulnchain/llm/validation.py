"""JSON Schema Draft 7 validation utilities for LLM responses (P2).

The orchestrator calls :func:`validate_json_against` on every raw response
before promoting it to a typed Pydantic model. The function is split from
the schema *production* (``vulnchain.agents.schemas``) so that one can be
swapped without touching the other.
"""

from __future__ import annotations

import json
from typing import Any

import jsonschema
from jsonschema import Draft7Validator

from .base import LLMSchemaInvalid


def validate_json_against(schema: dict[str, Any], payload: str) -> bool:
    """Return True iff ``payload`` parses as JSON and validates against ``schema``.

    The two failure modes are deliberately distinguished:

    - **Not JSON at all** → :class:`LLMSchemaInvalid` is raised.
      The orchestrator treats this as a hard miss; retrying is useful
      because temperature 0 + structured output should always emit JSON.
    - **JSON but non-conforming** → ``False`` is returned silently.
      The orchestrator retries similarly, but tests can distinguish the
      two cases easily.
    """
    try:
        decoded = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise LLMSchemaInvalid(f"Response is not valid JSON: {exc}") from exc

    validator = Draft7Validator(schema)
    return validator.is_valid(decoded)


def explain_validation(schema: dict[str, Any], payload: str) -> list[str]:
    """Return a list of validator error messages — useful for debug logging.

    Empty list ⇔ the payload is conforming. Errors are formatted with
    JSON path so a developer reading logs can locate them quickly.
    """
    decoded = json.loads(payload)
    validator = Draft7Validator(schema)
    out: list[str] = []
    for err in validator.iter_errors(decoded):
        path = "/".join(str(p) for p in err.absolute_path) or "<root>"
        out.append(f"{path}: {err.message}")
    return out


__all__ = [
    "Draft7Validator",
    "explain_validation",
    "jsonschema",
    "validate_json_against",
]
