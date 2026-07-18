"""VulnChain — multi-agent vulnerability detection via bottom-up propagation.

The package-level namespace intentionally uses lazy imports.  Deterministic
subsystems such as :mod:`vulnchain.parser` must not pay the import cost of the
LLM / JSON-schema stack when they are used on their own (for example during
graph construction, CI checks, or structural H2 evaluation).
"""

from __future__ import annotations

from importlib import import_module
from types import ModuleType

__version__ = "0.2.0"

__all__ = ["baselines", "datasets", "eval"]


def __getattr__(name: str) -> ModuleType:
    if name in __all__:
        module = import_module(f"{__name__}.{name}")
        globals()[name] = module
        return module
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
