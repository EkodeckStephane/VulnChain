"""On-disk cache for validated LLM responses (spec §6.6, idempotence P1).

Key derivation hashes the four axes that fully determine the response:
the system prompt, the user prompt, the model id, and the JSON schema
(canonicalised to be permutation-stable). Temperature is **not** part of
the key because the layer pins it to 0 — including it would only bloat
keys without adding entropy.

The cache is intentionally simple: one JSON file per key under ``root``.
This trades raw throughput for transparent debugging — you can ``cat``
or ``jq`` any cache file to inspect what was served.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .base import LLMRequest, LLMResponse


def _canonical_schema(schema: dict[str, Any] | None) -> str:
    """Permutation-stable JSON serialisation of a schema (or ``""``)."""
    if schema is None:
        return ""
    return json.dumps(schema, sort_keys=True, separators=(",", ":"))


def cache_key(request: LLMRequest, model_id: str) -> str:
    """SHA-256 hex digest of (model, system, user, schema).

    Exposed for tests and for the orchestrator (which needs the key
    twice: once for ``get``, once for ``put`` after a successful call).
    """
    blob = "\n".join([
        model_id,
        _canonical_schema(request.schema),
        request.system,
        request.user,
    ]).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


class DiskCache:
    """File-backed cache of :class:`LLMResponse` objects.

    Concurrency: single-process. Concurrent writes from multiple
    processes on the same key would race; in practice the orchestrator
    is sequential per agent and re-running with the same input is
    idempotent (latest write wins, content is identical).
    """

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    # -- Internal helpers ---------------------------------------------------

    def _path_for(self, key: str) -> Path:
        return self.root / f"{key}.json"

    # -- Public API ---------------------------------------------------------

    def get(self, request: LLMRequest, model_id: str) -> LLMResponse | None:
        """Return a cached response for ``(request, model_id)`` or ``None``."""
        path = self._path_for(cache_key(request, model_id))
        if not path.exists():
            return None
        try:
            payload = path.read_text(encoding="utf-8")
            response = LLMResponse.model_validate_json(payload)
        except Exception:
            # Corrupt cache entry: pretend it does not exist so the caller
            # re-queries. Do not raise — a cache miss is always recoverable.
            return None
        # Force the cached marker so consumers can distinguish hits.
        return response.model_copy(update={"cached": True})

    def put(self, request: LLMRequest, model_id: str, response: LLMResponse) -> None:
        """Persist ``response`` under the key derived from ``(request, model_id)``.

        Stored *without* the ``cached`` flag set: the flag is a transient
        property of the read path, not of the underlying response.
        """
        path = self._path_for(cache_key(request, model_id))
        payload = response.model_copy(update={"cached": False}).model_dump_json()
        # Atomic-ish write: use a tmp file then rename to avoid leaving a
        # half-written entry visible if the process is killed mid-write.
        tmp = path.with_suffix(".tmp")
        tmp.write_text(payload, encoding="utf-8")
        tmp.replace(path)


__all__ = [
    "DiskCache",
    "cache_key",
]
