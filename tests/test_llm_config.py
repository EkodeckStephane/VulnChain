"""Tests for ``vulnchain.llm.config`` (Story S10.0 hotfix).

Covers the DeepSeek-specific provider path: when ``_build_client`` constructs
an ``OpenAIClient`` for DeepSeek, ``strict_json_schema`` must be ``False`` —
DeepSeek's API rejects ``response_format={"type": "json_schema", ...}`` with
``BadRequestError 400`` (regression discovered 2026-05-07 during demo prep).
"""

from __future__ import annotations

import pytest

from vulnchain.llm.config import _build_client, load_llm_config
from vulnchain.llm.openai_client import OpenAIClient

# Skip cleanly when the openai SDK isn't installed in CI.
pytest.importorskip("openai")


def test_build_client_deepseek_disables_strict_schema() -> None:
    """DeepSeek provider must use ``json_object`` mode (strict=False)."""
    client = _build_client(
        provider="deepseek",
        model="deepseek-v4-flash",
        api_key="sk-fake-test-key",
        base_url="https://api.deepseek.com",
    )
    assert isinstance(client, OpenAIClient)
    assert client._strict is False, (
        "DeepSeek does not support response_format=json_schema; "
        "_build_client must pass strict_json_schema=False"
    )
    assert client._default_request_args == {
        "extra_body": {"thinking": {"type": "disabled"}}
    }


def test_default_model_is_current_deepseek_flash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VULNCHAIN_DEFAULT_MODEL", raising=False)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)

    assert load_llm_config().model == "deepseek-v4-flash"
