"""Tests for the Gemini provider (Story S15.1).

Covers the wiring of ``GeminiClient`` into ``_build_client`` and the api_key
guard. Construction does not perform any network call, so a fake key is
sufficient; the SDK itself is required and skipped cleanly when absent.
"""

from __future__ import annotations

import pytest

from vulnchain.llm.base import LLMUnavailable, TokenUsage
from vulnchain.llm.config import _build_client
from vulnchain.llm.cost import MODEL_PRICING, compute_cost


def test_gemini_client_requires_api_key() -> None:
    """An empty api_key must raise LLMUnavailable (before any SDK import)."""
    from vulnchain.llm.gemini_client import GeminiClient

    with pytest.raises(LLMUnavailable):
        GeminiClient(model_id="gemini-2.0-flash", api_key=None)


def test_build_client_gemini_returns_gemini_client() -> None:
    """``_build_client`` must construct a GeminiClient for provider 'gemini'."""
    pytest.importorskip("google.genai")
    from vulnchain.llm.gemini_client import GeminiClient

    client = _build_client(
        provider="gemini",
        model="gemini-2.0-flash",
        api_key="fake-test-key",
        base_url=None,
    )
    assert isinstance(client, GeminiClient)
    assert client.model_id == "gemini-2.0-flash"


def test_gemini_timeout_passed_to_http_options() -> None:
    """The timeout must reach the SDK HTTP layer in ms (Story S17.10).

    Without this, a hung request blocks the whole campaign forever.
    """
    pytest.importorskip("google.genai")
    from vulnchain.llm.gemini_client import GeminiClient

    client = GeminiClient(model_id="gemini-2.0-flash", api_key="fake-test-key", timeout=42.0)
    http_opts = client._client._api_client._http_options
    # google-genai stores the timeout in milliseconds.
    assert int(http_opts.timeout) == 42000


def test_gemini_preview_model_has_pricing() -> None:
    """The model used in Sprint 15 runs must not trigger the 'no pricing' warning."""
    assert "gemini-3-flash-preview" in MODEL_PRICING
    # Known model => deterministic cost (0.0 for the preview tier), not the
    # unknown-model fallback path.
    cost = compute_cost(TokenUsage(input_tokens=1000, output_tokens=1000), "gemini-3-flash-preview")
    assert cost == 0.0
