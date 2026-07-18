"""Minimal ``.env`` loader (Sprint 17).

``python-dotenv`` is not installed in this environment, and nothing in the
codebase loads ``.env`` automatically. This helper parses a ``KEY=VALUE`` file
into :data:`os.environ` and returns **only the names** of the keys it set — it
never returns or logs the secret values.
"""

from __future__ import annotations

import os
from pathlib import Path


def load_env_file(path: Path | str, *, override: bool = False) -> list[str]:
    """Load ``path`` (``KEY=VALUE`` lines) into ``os.environ``.

    Lines that are blank or start with ``#`` are ignored. Surrounding quotes
    on the value are stripped. Returns the sorted list of variable **names**
    that were set (never the values), so callers can confirm what loaded
    without leaking secrets.

    Parameters
    ----------
    override:
        When ``False`` (default), a variable already present in the
        environment is left untouched. When ``True``, the file wins.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f".env not found: {p}")

    names: list[str] = []
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if not key or not value:
            continue
        if override or key not in os.environ:
            os.environ[key] = value
        names.append(key)
    return sorted(set(names))


__all__ = ["load_env_file"]
