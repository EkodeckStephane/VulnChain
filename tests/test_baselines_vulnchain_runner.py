"""Tests for vulnchain.baselines.vulnchain.runner (Story S10.2).

The wrapper composes :class:`ScanOrchestrator` with
:func:`final_report_to_detections`. Tests mock ``ScanOrchestrator`` so
no LLM call is ever attempted — the focus is on the wrapper's contract:
input validation, error policy, parameter pass-through, and result
mapping fidelity.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from vulnchain.agents.models import (
    DetailedVulnerability,
    FinalReport,
    Severity,
    Summary,
)
from vulnchain.baselines.vulnchain import run_vulnchain_baseline
from vulnchain.datasets import SourceDataset, Tool
from vulnchain.parser.models import Language

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _stub_client() -> MagicMock:
    return MagicMock(name="LLMClient")


def _make_dv(
    *,
    id: str = "vc-001",
    line: int = 10,
    cwe_id: str = "CWE-89",
    source_file: str = "src/db.py",
) -> DetailedVulnerability:
    return DetailedVulnerability(
        id=id,
        cwe_id=cwe_id,
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        source_file=source_file,
        line=line,
        description="Tainted input flows into the SQL execute call.",
        propagation_paths=(),
        verification_procedure=(),
        remediation="Use parameterised queries.",
    )


def _make_report(
    *,
    project_name: str = "demo",
    detailed: list[DetailedVulnerability] | None = None,
) -> FinalReport:
    detailed = detailed or []
    by_severity: dict[str, int] = {}
    by_cwe: dict[str, int] = {}
    for dv in detailed:
        by_severity[dv.severity.value] = by_severity.get(dv.severity.value, 0) + 1
        by_cwe[dv.cwe_id] = by_cwe.get(dv.cwe_id, 0) + 1
    return FinalReport(
        project_name=project_name,
        summary=Summary(
            total_vulnerabilities=len(detailed),
            by_severity=by_severity,
            by_cwe=by_cwe,
        ),
        detailed_vulnerabilities=detailed,
    )


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


def test_invalid_path_raises_value_error(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    with pytest.raises(ValueError, match="must be an existing"):
        run_vulnchain_baseline(
            missing, project_id="p1", clients=[_stub_client()]
        )


def test_file_path_raises_value_error(tmp_path: Path) -> None:
    f = tmp_path / "single.py"
    f.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must be an existing"):
        run_vulnchain_baseline(
            f, project_id="p1", clients=[_stub_client()]
        )


# ---------------------------------------------------------------------------
# Pass-through to ScanOrchestrator
# ---------------------------------------------------------------------------


def test_orchestrator_called_with_clients_cache_counter(tmp_path: Path) -> None:
    cache = MagicMock(name="DiskCache")
    counter = MagicMock(name="TokenCounter")
    clients = [_stub_client()]
    with patch(
        "vulnchain.baselines.vulnchain.runner.ScanOrchestrator"
    ) as orch_cls:
        orch_cls.return_value.run.return_value = _make_report()
        run_vulnchain_baseline(
            tmp_path,
            project_id="p1",
            clients=clients,
            cache=cache,
            counter=counter,
            max_retries=5,
        )
    orch_cls.assert_called_once()
    kwargs = orch_cls.call_args.kwargs
    assert kwargs["clients"] is clients
    assert kwargs["cache"] is cache
    assert kwargs["counter"] is counter
    assert kwargs["max_retries"] == 5


def test_orchestrator_run_invoked_with_project_id_as_project_name(
    tmp_path: Path,
) -> None:
    with patch(
        "vulnchain.baselines.vulnchain.runner.ScanOrchestrator"
    ) as orch_cls:
        instance = orch_cls.return_value
        instance.run.return_value = _make_report()
        run_vulnchain_baseline(
            tmp_path, project_id="my_proj", clients=[_stub_client()]
        )
    instance.run.assert_called_once()
    kwargs = instance.run.call_args.kwargs
    assert kwargs["project_name"] == "my_proj"


def test_languages_default_python_only(tmp_path: Path) -> None:
    with patch(
        "vulnchain.baselines.vulnchain.runner.ScanOrchestrator"
    ) as orch_cls:
        instance = orch_cls.return_value
        instance.run.return_value = _make_report()
        run_vulnchain_baseline(
            tmp_path, project_id="p1", clients=[_stub_client()]
        )
    kwargs = instance.run.call_args.kwargs
    assert kwargs["languages"] == (Language.PYTHON,)


def test_exclude_tests_propagated(tmp_path: Path) -> None:
    with patch(
        "vulnchain.baselines.vulnchain.runner.ScanOrchestrator"
    ) as orch_cls:
        instance = orch_cls.return_value
        instance.run.return_value = _make_report()
        run_vulnchain_baseline(
            tmp_path,
            project_id="p1",
            clients=[_stub_client()],
            exclude_tests=True,
        )
    kwargs = instance.run.call_args.kwargs
    assert kwargs["exclude_tests"] is True


# ---------------------------------------------------------------------------
# Output mapping
# ---------------------------------------------------------------------------


def test_returns_mapped_detections(tmp_path: Path) -> None:
    dvs = [_make_dv(id=f"vc-{i:03d}", line=i + 1) for i in range(3)]
    with patch(
        "vulnchain.baselines.vulnchain.runner.ScanOrchestrator"
    ) as orch_cls:
        orch_cls.return_value.run.return_value = _make_report(detailed=dvs)
        out = run_vulnchain_baseline(
            tmp_path, project_id="p1", clients=[_stub_client()]
        )
    assert len(out) == 3
    assert all(d.tool is Tool.VULNCHAIN for d in out)
    assert all(d.project_id == "p1" for d in out)


def test_empty_report_returns_empty_list(tmp_path: Path) -> None:
    with patch(
        "vulnchain.baselines.vulnchain.runner.ScanOrchestrator"
    ) as orch_cls:
        orch_cls.return_value.run.return_value = _make_report(detailed=[])
        out = run_vulnchain_baseline(
            tmp_path, project_id="p1", clients=[_stub_client()]
        )
    assert out == []


def test_source_dataset_param_propagated(tmp_path: Path) -> None:
    dv = _make_dv()
    with patch(
        "vulnchain.baselines.vulnchain.runner.ScanOrchestrator"
    ) as orch_cls:
        orch_cls.return_value.run.return_value = _make_report(detailed=[dv])
        out = run_vulnchain_baseline(
            tmp_path,
            project_id="p1",
            clients=[_stub_client()],
            source_dataset=SourceDataset.CVE,
        )
    assert out[0].source_dataset is SourceDataset.CVE


# ---------------------------------------------------------------------------
# Error policy
# ---------------------------------------------------------------------------


def test_on_error_raise_propagates_exception(tmp_path: Path) -> None:
    with patch(
        "vulnchain.baselines.vulnchain.runner.ScanOrchestrator"
    ) as orch_cls:
        orch_cls.return_value.run.side_effect = RuntimeError("LLM down")
        with pytest.raises(RuntimeError, match="LLM down"):
            run_vulnchain_baseline(
                tmp_path,
                project_id="p1",
                clients=[_stub_client()],
                on_error="raise",
            )


def test_on_error_skip_returns_empty_and_warns(tmp_path: Path) -> None:
    with patch(
        "vulnchain.baselines.vulnchain.runner.ScanOrchestrator"
    ) as orch_cls:
        orch_cls.return_value.run.side_effect = RuntimeError("LLM down")
        with pytest.warns(UserWarning, match="ScanOrchestrator failed"):
            out = run_vulnchain_baseline(
                tmp_path,
                project_id="p1",
                clients=[_stub_client()],
                on_error="skip",
            )
    assert out == []


# ---------------------------------------------------------------------------
# Sequence input for clients (Sequence, not just list)
# ---------------------------------------------------------------------------


def test_accepts_tuple_clients(tmp_path: Path) -> None:
    """Signature is Sequence[LLMClient] — tuple should also be accepted."""
    with patch(
        "vulnchain.baselines.vulnchain.runner.ScanOrchestrator"
    ) as orch_cls:
        orch_cls.return_value.run.return_value = _make_report()
        run_vulnchain_baseline(
            tmp_path,
            project_id="p1",
            clients=(_stub_client(),),
        )
    orch_cls.assert_called_once()
