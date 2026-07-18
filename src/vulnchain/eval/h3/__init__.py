"""H3 evaluation helpers — exploitability score & Wilcoxon (Sprint 11).

Quantifies the actionable quality of a vulnerability report (guide §4.6):

.. math::

    E = \\frac{\\mathbb{1}[\\text{path}] + L_{\\text{exp}} + \\mathbb{1}[\\text{verif}]}{7}

with :math:`L_{\\text{exp}} \\in \\{1, 2, 3, 4, 5\\}`, so :math:`E \\in [1/7, 1]`.

Public API:

- :func:`compute_e_score` — pure formula (S11.4).
- :class:`ExploitabilityAnnotation` — pydantic model storing one
  blind evaluation (S11.4).
- :func:`wilcoxon_signed_test` — paired Wilcoxon test (S11.5).
- :func:`aggregate_h3` — load annotations, pair vulnchain vs sast,
  validate H3 (S11.5).
"""

from .aggregate import aggregate_h3
from .schema import ExploitabilityAnnotation, compute_e_score
from .wilcoxon import wilcoxon_signed_test

__all__ = [
    "ExploitabilityAnnotation",
    "aggregate_h3",
    "compute_e_score",
    "wilcoxon_signed_test",
]
