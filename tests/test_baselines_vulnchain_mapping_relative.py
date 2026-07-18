"""Tests S14.4 — final_report_to_detections produit des chemins relatifs.

Régression : avant S14.4, `dv.source_file` (chemin absolu) était recopié verbatim
dans `UniformDetection.file_path`. Le matching contre le ground truth (qui utilise
des chemins relatifs au projet) échouait systématiquement.
"""

from __future__ import annotations

from pathlib import Path

from vulnchain.agents.models import (
    DetailedVulnerability,
    FinalReport,
    Severity,
    Summary,
)
from vulnchain.baselines.vulnchain.mapping import final_report_to_detections


def _detailed(source_file: str, cwe: str = "CWE-89", line: int = 42) -> DetailedVulnerability:
    return DetailedVulnerability(
        id=f"{cwe.lower()}-{source_file.replace('/', '_')}-{line}",
        cwe_id=cwe,
        cwe_name="Injection",
        severity=Severity.HIGH,
        source_file=source_file,
        line=line,
        description="x" * 40,
        propagation_paths=((source_file,),),
        verification_procedure=(),
        remediation="patch",
    )


def _report(vulns: list[DetailedVulnerability]) -> FinalReport:
    return FinalReport(
        project_name="testproj",
        summary=Summary(
            total_vulnerabilities=len(vulns),
            by_severity={"high": len(vulns)},
            by_cwe={v.cwe_id: 1 for v in vulns},
        ),
        detailed_vulnerabilities=vulns,
    )


def test_relative_path_when_project_root_given():
    """Avec project_root, un dv.source_file absolu devient relatif POSIX."""
    abs_path = "/repos/myproj/src/views.py"
    report = _report([_detailed(abs_path)])
    dets = final_report_to_detections(
        report,
        project_id="myproj",
        project_root=Path("/repos/myproj"),
    )
    assert len(dets) == 1
    assert dets[0].file_path == "src/views.py", (
        f"Expected relative POSIX path 'src/views.py', got {dets[0].file_path!r}"
    )
    # La ligne et le CWE doivent être conservés.
    assert dets[0].line_start == 42
    assert dets[0].cwe_id == "CWE-89"


def test_absolute_path_when_no_project_root_backward_compat():
    """Sans project_root (signature historique), le chemin est inchangé."""
    abs_path = "/repos/myproj/src/views.py"
    report = _report([_detailed(abs_path)])
    dets = final_report_to_detections(report, project_id="myproj")
    assert dets[0].file_path == abs_path


def test_relative_path_input_unchanged_with_project_root():
    """Un dv.source_file déjà relatif reste relatif (idempotent)."""
    report = _report([_detailed("src/views.py")])
    dets = final_report_to_detections(
        report, project_id="myproj", project_root=Path("/anywhere"),
    )
    assert dets[0].file_path == "src/views.py"


def test_absolute_outside_root_kept_verbatim():
    """Un chemin absolu hors du project_root est retourné verbatim (sécurité)."""
    report = _report([_detailed("/elsewhere/file.py")])
    dets = final_report_to_detections(
        report, project_id="myproj", project_root=Path("/repos/myproj"),
    )
    assert dets[0].file_path == "/elsewhere/file.py"
