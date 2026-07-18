"""H2 evaluation helpers — propagation status precision (Sprint 11).

Validates whether VulnChain correctly classifies inherited vulnerabilities
into ``Σ = {NEUTRALIZED, AMPLIFIED, PROPAGATED, NOT_APPLICABLE}`` (guide §4.4).

Public API:

- :class:`StatusAnnotation` — pydantic model storing one human-vs-system
  classification (S11.1).
- :func:`wilson_precision_ci` — Wilson 95 % confidence interval on a
  precision (S11.2).
- :func:`cohen_kappa` — inter-annotator agreement (S11.2).
- :func:`aggregate_h2` — load annotations, compute precision over the
  non-trivial cases ``N ∪ A`` and the optional Cohen κ (S11.3).
"""

from .aggregate import aggregate_h2
from .kappa import cohen_kappa
from .schema import StatusAnnotation
from .wilson import wilson_precision_ci

__all__ = [
    "StatusAnnotation",
    "aggregate_h2",
    "cohen_kappa",
    "wilson_precision_ci",
]
