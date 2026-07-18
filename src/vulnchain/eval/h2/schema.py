"""H2 annotation schema (Story S11.1).

A :class:`StatusAnnotation` records one human classification of a
propagation status (``Σ``) against the value VulnChain produced for the
same inherited vulnerability. The set of annotations feeds the H2
metric :math:`\\text{Precision}_{N \\cup A}` and the optional Cohen κ
(S11.3).

Designed to be JSONL-serialisable so annotations can live next to the
unified detection records (Annexe B) on Drive.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, computed_field

from ...agents.models import PropagationStatus


class StatusAnnotation(BaseModel):
    """One human classification of a propagation status σ ∈ Σ.

    The ``is_correct`` computed field is included in ``model_dump`` /
    ``model_dump_json`` outputs but ignored on re-validation
    (``extra="ignore"``) so JSONL round-trips work cleanly.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    vuln_id: str = Field(
        min_length=1,
        description="Identifier of the DetailedVulnerability being annotated.",
    )
    predicted_status: PropagationStatus = Field(
        description="The status VulnChain assigned (consolidated by the Reporter).",
    )
    annotated_status: PropagationStatus = Field(
        description="The status the human annotator assigned after manual review.",
    )
    justification: str = Field(
        min_length=10,
        description="Free-form rationale for the human classification (≥ 10 chars).",
    )
    annotator_id: str = Field(
        min_length=1,
        description="Stable identifier of the human annotator (e.g. 'delano', 'encadrant_1').",
    )
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="Annotator's confidence in their own classification (0–1).",
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_correct(self) -> bool:
        """``True`` iff the system and the human agree on the status."""
        return self.predicted_status is self.annotated_status


__all__ = ["StatusAnnotation"]
