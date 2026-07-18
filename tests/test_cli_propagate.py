"""Tests for the ``vulnchain propagate`` CLI command (Story S3.5)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from vulnchain import cli as cli_module
from vulnchain.agents.models import (
    InheritedVuln,
    LocalReport,
    PropagatedReport,
    PropagationStatus,
    ReportStatus,
    Severity,
    Vulnerability,
)
from vulnchain.cli import _format_propagate_summary, main
from vulnchain.llm.base import LLMResponse, LLMUnavailable, TokenUsage
from vulnchain.llm.testing import ScriptedLLMClient

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


VULN_DICT = {
    "line": 12,
    "cwe_id": "CWE-89",
    "cwe_name": "SQL Injection",
    "severity": "high",
    "description": "User input concatenated into SQL query directly.",
    "code_snippet": 'cursor.execute(f"SELECT * FROM u WHERE id={uid}")',
    "confidence": 0.9,
}


INHERITED_DICT = {
    "original": {
        "line": 4,
        "cwe_id": "CWE-22",
        "cwe_name": "Path Traversal",
        "severity": "medium",
        "description": "open() called with raw user-controlled path.",
        "code_snippet": "open(path).read()",
        "confidence": 0.8,
    },
    "source_file": "src/fs.py",
    "status": "propagated",
    "justification": "The dangerous sink is reachable from the current file.",
    "propagation_path": ["src/fs.py", "src/api.py"],
    "confidence": 0.7,
}


def _success_payload(file_path: str, *, with_inherited: bool = True) -> str:
    return json.dumps(
        {
            "file_path": file_path,
            "vulnerabilities_local": [],
            "vulnerabilities_inherited": [INHERITED_DICT] if with_inherited else [],
            "status": "success",
            "error": None,
        }
    )


def _resp(content: str, model: str = "scripted-m") -> LLMResponse:
    return LLMResponse(
        content=content,
        model=model,
        usage=TokenUsage(input_tokens=15, output_tokens=50),
        cost_usd=0.0,
    )


def _patch_clients(monkeypatch: pytest.MonkeyPatch, clients: list) -> None:
    """Force ``build_default_clients`` to return the given chain."""
    monkeypatch.setattr(cli_module, "build_default_clients", lambda config: clients)


def _make_source(tmp_path: Path, name: str = "api.py") -> Path:
    f = tmp_path / name
    f.write_text("def handler():\n    return 1\n", encoding="utf-8")
    return f


def _make_local_context(tmp_path: Path, file_path: str = "src/db.py") -> Path:
    """Write a LocalReport JSON to ``tmp_path`` and return its path."""
    report = LocalReport(
        file_path=file_path,
        vulnerabilities=[Vulnerability(**VULN_DICT)],
    )
    out = tmp_path / "ctx_local.json"
    out.write_text(report.model_dump_json(), encoding="utf-8")
    return out


def _make_propagated_context(tmp_path: Path, file_path: str = "src/orm.py") -> Path:
    """Write a PropagatedReport JSON to ``tmp_path`` and return its path."""
    inherited = InheritedVuln(
        original=Vulnerability(**VULN_DICT),
        source_file="src/leaf.py",
        status=PropagationStatus.PROPAGATED,
        justification="Reachable via the wrapper function below.",
        propagation_path=("src/leaf.py", file_path),
        confidence=0.8,
    )
    report = PropagatedReport(
        file_path=file_path,
        vulnerabilities_local=[Vulnerability(**VULN_DICT)],
        vulnerabilities_inherited=[inherited],
    )
    out = tmp_path / "ctx_propagated.json"
    out.write_text(report.model_dump_json(), encoding="utf-8")
    return out


# ---------------------------------------------------------------------------
# Successful analysis paths
# ---------------------------------------------------------------------------


def test_propagate_outputs_propagated_report_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _make_source(tmp_path)
    ctx = _make_local_context(tmp_path)
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload(str(src)))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        ["propagate", str(src), "--context", str(ctx), "--no-cache"],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["status"] == "success"
    assert payload["file_path"] == str(src)
    assert len(payload["vulnerabilities_inherited"]) == 1


def test_propagate_summary_lists_local_and_inherited(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _make_source(tmp_path)
    ctx = _make_local_context(tmp_path)
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload(str(src)))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        ["propagate", str(src), "--context", str(ctx), "--summary", "--no-cache"],
    )

    assert result.exit_code == 0, result.output
    assert str(src) in result.output
    assert "local" in result.output
    assert "inherited" in result.output
    assert "CWE-22" in result.output


def test_propagate_writes_output_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _make_source(tmp_path)
    ctx = _make_local_context(tmp_path)
    out = tmp_path / "report.json"
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload(str(src)))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "propagate",
            str(src),
            "--context",
            str(ctx),
            "-o",
            str(out),
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    assert out.exists()
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["status"] == "success"
    assert "vulnerabilities_inherited" not in result.stdout


# ---------------------------------------------------------------------------
# Multiple contexts
# ---------------------------------------------------------------------------


def test_propagate_accepts_multiple_context_options(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _make_source(tmp_path)
    ctx1 = _make_local_context(tmp_path)
    ctx2_path = tmp_path / "ctx_local2.json"
    ctx2_path.write_text(
        LocalReport(
            file_path="src/orm.py",
            vulnerabilities=[Vulnerability(**VULN_DICT)],
        ).model_dump_json(),
        encoding="utf-8",
    )
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload(str(src)))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "propagate",
            str(src),
            "--context",
            str(ctx1),
            "--context",
            str(ctx2_path),
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    sent_user = client.calls[0].user
    assert "src/db.py" in sent_user
    assert "src/orm.py" in sent_user
    assert "[V1]" in sent_user
    assert "[V2]" in sent_user


def test_propagate_loads_propagated_report_context(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A context file that is a PropagatedReport is parsed as such (not as LocalReport)."""
    src = _make_source(tmp_path)
    ctx = _make_propagated_context(tmp_path)
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload(str(src)))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        ["propagate", str(src), "--context", str(ctx), "--no-cache"],
    )

    assert result.exit_code == 0, result.output
    sent_user = client.calls[0].user
    # Both the propagated's local vuln and its inherited.original must show up.
    assert "src/orm.py" in sent_user  # the propagated report's own file_path (local vuln)
    assert "src/leaf.py" in sent_user  # the inherited.source_file (root)


# ---------------------------------------------------------------------------
# Error paths
# ---------------------------------------------------------------------------


def test_propagate_exits_2_when_no_provider(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _make_source(tmp_path)
    ctx = _make_local_context(tmp_path)
    _patch_clients(monkeypatch, [])

    runner = CliRunner()
    result = runner.invoke(
        main,
        ["propagate", str(src), "--context", str(ctx), "--no-cache"],
    )

    assert result.exit_code == 2
    assert "no LLM provider configured" in result.output
    assert "DEEPSEEK_API_KEY" in result.output


def test_propagate_exits_2_on_invalid_context_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Syntactically broken JSON in a context file → exit 2 with a clear error."""
    src = _make_source(tmp_path)
    bad_ctx = tmp_path / "bad.json"
    bad_ctx.write_text("not json at all {", encoding="utf-8")
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload(str(src)))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        ["propagate", str(src), "--context", str(bad_ctx), "--no-cache"],
    )

    assert result.exit_code == 2
    assert "context file" in result.output
    assert "cannot parse" in result.output or "cannot read" in result.output


def test_propagate_exits_2_on_unparseable_context_schema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valid JSON but neither LocalReport nor PropagatedReport → exit 2."""
    src = _make_source(tmp_path)
    bad_ctx = tmp_path / "wrong_shape.json"
    bad_ctx.write_text(json.dumps({"random": 1}), encoding="utf-8")
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload(str(src)))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        ["propagate", str(src), "--context", str(bad_ctx), "--no-cache"],
    )

    assert result.exit_code == 2
    assert "cannot parse" in result.output
    assert "LocalReport" in result.output or "PropagatedReport" in result.output


def test_propagate_exits_1_on_status_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _make_source(tmp_path)
    ctx = _make_local_context(tmp_path)
    client = ScriptedLLMClient("scripted-m", [LLMUnavailable("no key")])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        ["propagate", str(src), "--context", str(ctx), "--no-cache"],
    )

    assert result.exit_code == 1
    payload = json.loads(result.output)
    assert payload["status"] == "error"
    assert payload["error"]
    assert payload["vulnerabilities_local"] == []
    assert payload["vulnerabilities_inherited"] == []


# ---------------------------------------------------------------------------
# --no-cache option
# ---------------------------------------------------------------------------


def test_propagate_no_cache_passes_none_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _make_source(tmp_path)
    ctx = _make_local_context(tmp_path)
    captured: dict = {}

    real_agent_cls = cli_module.PropagatorAgent

    def spy_factory(*args, **kwargs):  # type: ignore[no-untyped-def]
        captured.update(kwargs)
        return real_agent_cls(*args, **kwargs)

    monkeypatch.setattr(cli_module, "PropagatorAgent", spy_factory)
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload(str(src)))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    runner.invoke(
        main,
        ["propagate", str(src), "--context", str(ctx), "--no-cache"],
    )

    assert captured.get("cache") is None


def test_propagate_with_cache_constructs_disk_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _make_source(tmp_path)
    ctx = _make_local_context(tmp_path)
    captured: dict = {}

    real_agent_cls = cli_module.PropagatorAgent

    def spy_factory(*args, **kwargs):  # type: ignore[no-untyped-def]
        captured.update(kwargs)
        return real_agent_cls(*args, **kwargs)

    monkeypatch.setenv("VULNCHAIN_LLM_CACHE_DIR", str(tmp_path / "llm-cache"))
    monkeypatch.setattr(cli_module, "PropagatorAgent", spy_factory)
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload(str(src)))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    runner.invoke(main, ["propagate", str(src), "--context", str(ctx)])

    assert captured.get("cache") is not None


# ---------------------------------------------------------------------------
# _format_propagate_summary unit tests
# ---------------------------------------------------------------------------


def test_format_summary_no_vulnerabilities() -> None:
    report = PropagatedReport(file_path="x.py")
    line = _format_propagate_summary(report)
    assert "x.py" in line
    assert "no vulnerabilities" in line


def test_format_summary_error_report() -> None:
    report = PropagatedReport(
        file_path="x.py",
        status=ReportStatus.ERROR,
        error="boom",
    )
    line = _format_propagate_summary(report)
    assert "x.py" in line
    assert "boom" in line
    assert "error" in line


def test_format_summary_lists_each_inherited_with_status() -> None:
    inherited = InheritedVuln(
        original=Vulnerability(
            line=12,
            cwe_id="CWE-89",
            cwe_name="SQL Injection",
            severity=Severity.HIGH,
            description="User input concatenated into the SQL query.",
            code_snippet="execute(...)",
            confidence=0.9,
        ),
        source_file="src/db.py",
        status=PropagationStatus.AMPLIFIED,
        justification="Exposed via HTTP route at line 7.",
        propagation_path=("src/db.py", "src/api.py"),
        confidence=0.85,
    )
    report = PropagatedReport(
        file_path="src/api.py",
        vulnerabilities_inherited=[inherited],
    )
    out = _format_propagate_summary(report)
    assert "src/db.py" in out
    assert "amplified" in out
    assert "CWE-89" in out
