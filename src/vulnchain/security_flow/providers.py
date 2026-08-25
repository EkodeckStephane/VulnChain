"""Provider interface for typed security-flow evidence."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from .models import SecurityFlowGraph


class SecurityFlowProvider(Protocol):
    """Adapter contract implemented by external program-analysis backends."""

    def build(self, project_root: Path) -> SecurityFlowGraph:
        """Build normalized evidence for ``project_root``."""


__all__ = ["SecurityFlowProvider"]
