"""H3 annotation schema + score formula (Story S11.4).

The composite exploitability score (guide §4.6):

.. math::

    E = \\frac{\\mathbb{1}[\\text{path}] + L_{\\text{exp}} + \\mathbb{1}[\\text{verif}]}{7}

with :math:`L_{\\text{exp}} \\in \\{1, 2, 3, 4, 5\\}`. The denominator is 7
because :math:`L_{\\text{exp}}^{\\max} + \\mathbb{1}^{\\max} + \\mathbb{1}^{\\max} = 7`.
Range: :math:`E \\in [1/7, 1]`.

The model is JSONL-friendly (``frozen=True``, ``extra="ignore"``) so
that round-tripping through ``model_dump_json`` / ``model_validate_json``
preserves the computed ``score`` field on output and ignores it on input.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field

Method = Literal["vulnchain", "sast", "C2", "C3"]


def compute_e_score(
    has_path: bool,
    l_exp: int,
    verified: bool,
) -> float:
    """Compute the exploitability score E ∈ [1/7, 1].

    Parameters
    ----------
    has_path:
        Whether the report contains a complete propagation path.
    l_exp:
        Likert quality of the explanation, 1-5.
    verified:
        Whether the report contains a reproducible verification
        procedure (≤ 10 minutes, per guide §4.6).

    Raises
    ------
    ValueError
        If ``l_exp`` is outside ``[1, 5]``.
    """
    if not 1 <= l_exp <= 5:
        raise ValueError(f"l_exp must be in [1, 5]; got {l_exp}")
    return (int(has_path) + l_exp + int(verified)) / 7


class ExploitabilityAnnotation(BaseModel):
    """One blind evaluation of a vulnerability report (H3)."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    vuln_id: str = Field(
        min_length=1,
        description="Identifier of the vulnerability being evaluated.",
    )
    method: Method = Field(
        description="Method that produced the report ('vulnchain' / 'sast' / 'C2' / 'C3').",
    )
    has_path: bool = Field(
        description="True iff the report exhibits a complete propagation path.",
    )
    l_exp: int = Field(
        ge=1,
        le=5,
        description="Likert quality score of the explanation (1-5).",
    )
    verified: bool = Field(
        description="True iff the report includes a reproducible verification procedure.",
    )
    annotator_id: str = Field(
        min_length=1,
        description="Stable identifier of the human evaluator.",
    )
    notes: str = Field(
        default="",
        description="Free-form annotator commentary.",
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def score(self) -> float:
        """Computed E score in [1/7, 1]."""
        return compute_e_score(self.has_path, self.l_exp, self.verified)


__all__ = ["ExploitabilityAnnotation", "Method", "compute_e_score"]
