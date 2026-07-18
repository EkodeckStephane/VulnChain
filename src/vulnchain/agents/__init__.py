"""Agent layer — typed models, schemas, and LLM-backed agents."""

from .analyzer import AnalyzerAgent
from .consolidation import (
    FlatVuln,
    VulnCluster,
    compute_propagation_paths,
    deduplicate,
    flatten_reports,
)
from .models import (
    DetailedVulnerability,
    FinalReport,
    InheritedVuln,
    Linkage,
    LinkageKind,
    LocalReport,
    PropagatedReport,
    PropagationStatus,
    ReportStatus,
    Severity,
    Summary,
    VerificationProcedure,
    Vulnerability,
)
from .propagator import PropagatorAgent
from .remediation import CWE_REMEDIATION, lookup_remediation
from .reporter import ReporterAgent
from .scan import ScanOrchestrator
from .schemas import local_report_schema, vulnerability_schema
from .serializers import to_json, to_markdown

__all__ = [
    "AnalyzerAgent",
    "CWE_REMEDIATION",
    "DetailedVulnerability",
    "FinalReport",
    "FlatVuln",
    "InheritedVuln",
    "Linkage",
    "LinkageKind",
    "LocalReport",
    "PropagatedReport",
    "PropagationStatus",
    "PropagatorAgent",
    "ReportStatus",
    "ReporterAgent",
    "ScanOrchestrator",
    "Severity",
    "Summary",
    "VerificationProcedure",
    "VulnCluster",
    "Vulnerability",
    "compute_propagation_paths",
    "deduplicate",
    "flatten_reports",
    "local_report_schema",
    "lookup_remediation",
    "to_json",
    "to_markdown",
    "vulnerability_schema",
]
