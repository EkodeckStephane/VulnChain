"""Dataset layer — uniform schema and (later) converters / splits.

This package implements the data plane of the experimentation protocol
(``v2/doc/rapport/guide-experimentation.tex`` §6.3, Annex B). It is
deliberately independent from :mod:`vulnchain.agents` and
:mod:`vulnchain.llm`: importing it must not pull any LLM client or
model — the notebooks consume it from very small CI-friendly contexts.
"""

from .converters import from_cvefixes_row, from_vudenc_entry
from .io import read_jsonl, write_jsonl
from .schema import (
    AnnotationOrigin,
    DatasetLanguage,
    Severity,
    SourceDataset,
    Tool,
    UniformDetection,
    UniformVulnRecord,
    record_id_v4,
)
from .splits import class_distribution, stratified_split

__all__ = [
    "AnnotationOrigin",
    "DatasetLanguage",
    "Severity",
    "SourceDataset",
    "Tool",
    "UniformDetection",
    "UniformVulnRecord",
    "class_distribution",
    "from_cvefixes_row",
    "from_vudenc_entry",
    "read_jsonl",
    "record_id_v4",
    "stratified_split",
    "write_jsonl",
]
