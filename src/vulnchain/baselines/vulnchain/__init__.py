"""VulnChain pipeline as a baseline emitter (Story S10.1, S10.2).

Maps the output of the full ``ScanOrchestrator`` (``FinalReport``) to the
unified :class:`UniformDetection` schema used by every other baseline
(SAST C₁, LLM C₂, LLM C₃). The H1 evaluation in cellule N6 then sees
four homogeneous JSONL files and a single matching routine.
"""

from .mapping import final_report_to_detections
from .runner import run_vulnchain_baseline

__all__ = ["final_report_to_detections", "run_vulnchain_baseline"]
