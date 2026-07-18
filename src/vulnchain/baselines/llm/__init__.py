"""LLM baselines wrapped to emit :class:`UniformDetection` records.

Two baselines are exposed (cf. experimentation guide §3.2 and
``output_raid/experiment-artifacts/experiment_protocol.md`` lines
104-130):

- :func:`local_report_to_detections` — pure mapping
  ``LocalReport`` → ``list[UniformDetection]`` (Story S9.1). Shared
  by both wrappers below.
- :func:`run_baseline_llm_isolated` — baseline ``C_2`` (Story S9.2).
  Calls :class:`AnalyzerAgent` file by file, no dependency context.
- :func:`run_baseline_llm_raw_context` — baseline ``C_3`` (Story S9.3).
  Same, but the prompt is enriched with the raw code of direct
  dependencies (``out_neighbours`` of the file in the project graph).
  No top-down propagation logic — that is what VulnChain itself
  provides and what H1 measures.
"""

from .isolated import run_baseline_llm_isolated
from .mapping import local_report_to_detections
from .raw_context import run_baseline_llm_raw_context

__all__ = [
    "local_report_to_detections",
    "run_baseline_llm_isolated",
    "run_baseline_llm_raw_context",
]
