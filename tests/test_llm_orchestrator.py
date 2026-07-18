"""Tests for vulnchain.llm.orchestrator (Story S2.2)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnchain.llm.base import (
    LLMAllProvidersFailed,
    LLMRateLimit,
    LLMRequest,
    LLMResponse,
    LLMUnavailable,
    TokenUsage,
)
from vulnchain.llm.cache import DiskCache
from vulnchain.llm.cost import TokenCounter
from vulnchain.llm.orchestrator import call_llm_validated
from vulnchain.llm.testing import ScriptedLLMClient

SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "type": "object",
    "properties": {"ok": {"type": "boolean"}},
    "required": ["ok"],
    "additionalProperties": False,
}


def _resp(content: str, model: str = "test-m") -> LLMResponse:
    return LLMResponse(
        content=content,
        model=model,
        usage=TokenUsage(input_tokens=10, output_tokens=5),
        cost_usd=0.0,
    )


def _req(schema: dict | None = SCHEMA) -> LLMRequest:
    return LLMRequest(system="sys", user="u", schema=schema)


# ---------------------------------------------------------------------------
# Sleep recorder used to verify backoff timing
# ---------------------------------------------------------------------------


class SleepRecorder:
    def __init__(self) -> None:
        self.calls: list[float] = []

    def __call__(self, delay: float) -> None:
        self.calls.append(delay)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_first_client_first_try_success() -> None:
    client = ScriptedLLMClient("client-A", [_resp(json.dumps({"ok": True}))])
    sleep = SleepRecorder()
    response = call_llm_validated(_req(), [client], sleep=sleep)
    assert response.cached is False
    assert response.model == "test-m"
    assert sleep.calls == []
    assert len(client.calls) == 1


def test_retry_on_invalid_then_success() -> None:
    client = ScriptedLLMClient(
        "client-A",
        [
            _resp("not json"),
            _resp(json.dumps({"ok": True})),
        ],
    )
    sleep = SleepRecorder()
    response = call_llm_validated(_req(), [client], sleep=sleep)
    assert response.content == json.dumps({"ok": True})
    # One sleep before the second attempt: base_delay * 2^(1-1) = 1.0.
    assert sleep.calls == [1.0]
    assert len(client.calls) == 2


def test_fallback_to_second_client() -> None:
    a = ScriptedLLMClient(
        "client-A",
        [_resp("garbage"), _resp("more garbage"), _resp("still garbage")],
    )
    b = ScriptedLLMClient("client-B", [_resp(json.dumps({"ok": True}))])
    response = call_llm_validated(_req(), [a, b], sleep=SleepRecorder())
    assert response.model == "test-m"
    assert len(a.calls) == 3  # max_retries(2) + 1
    assert len(b.calls) == 1


def test_all_clients_fail_raises() -> None:
    a = ScriptedLLMClient("client-A", [_resp("bad")] * 3)
    b = ScriptedLLMClient("client-B", [_resp("bad")] * 3)
    with pytest.raises(LLMAllProvidersFailed) as exc_info:
        call_llm_validated(_req(), [a, b], sleep=SleepRecorder())
    assert len(exc_info.value.failures) == 2
    models = [m for m, _ in exc_info.value.failures]
    assert models == ["client-A", "client-B"]


def test_cache_hit_skips_client(tmp_path: Path) -> None:
    cache = DiskCache(tmp_path)
    pre = ScriptedLLMClient("client-A", [_resp(json.dumps({"ok": True}))])
    request = _req()
    # Pre-populate the cache.
    call_llm_validated(request, [pre], cache=cache, sleep=SleepRecorder())
    # New client; should not be called because cache is warm.
    fresh = ScriptedLLMClient("client-A", [])
    response = call_llm_validated(request, [fresh], cache=cache, sleep=SleepRecorder())
    assert response.cached is True
    assert fresh.calls == []


def test_cache_miss_then_populated(tmp_path: Path) -> None:
    cache = DiskCache(tmp_path)
    client = ScriptedLLMClient("client-A", [_resp(json.dumps({"ok": True}))])
    first = call_llm_validated(_req(), [client], cache=cache, sleep=SleepRecorder())
    assert first.cached is False
    # Second call; same request: cache must serve it.
    fresh = ScriptedLLMClient("client-A", [])
    second = call_llm_validated(_req(), [fresh], cache=cache, sleep=SleepRecorder())
    assert second.cached is True


def test_backoff_delays_exponential() -> None:
    client = ScriptedLLMClient("client-A", [_resp("bad"), _resp("bad"), _resp("bad")])
    sleep = SleepRecorder()
    with pytest.raises(LLMAllProvidersFailed):
        call_llm_validated(
            _req(), [client], sleep=sleep, max_retries=2, base_delay=1.0
        )
    # Sleeps before retry 1 and retry 2: 1.0, 2.0.
    assert sleep.calls == [1.0, 2.0]


def test_token_counter_records_only_on_success() -> None:
    client = ScriptedLLMClient(
        "client-A", [_resp("bad"), _resp(json.dumps({"ok": True}))]
    )
    counter = TokenCounter()
    call_llm_validated(_req(), [client], counter=counter, sleep=SleepRecorder())
    assert len(counter) == 1


def test_no_record_on_cache_hit(tmp_path: Path) -> None:
    cache = DiskCache(tmp_path)
    client = ScriptedLLMClient("client-A", [_resp(json.dumps({"ok": True}))])
    counter = TokenCounter()
    call_llm_validated(_req(), [client], cache=cache, counter=counter, sleep=SleepRecorder())
    assert len(counter) == 1
    # Second call hits the cache; no new record.
    fresh = ScriptedLLMClient("client-A", [])
    call_llm_validated(_req(), [fresh], cache=cache, counter=counter, sleep=SleepRecorder())
    assert len(counter) == 1


def test_no_schema_skips_validation() -> None:
    client = ScriptedLLMClient("client-A", [_resp("anything goes here")])
    response = call_llm_validated(_req(schema=None), [client], sleep=SleepRecorder())
    assert response.content == "anything goes here"


def test_unavailable_skips_to_next_client() -> None:
    a = ScriptedLLMClient(
        "client-A",
        [LLMUnavailable("missing key")],
    )
    b = ScriptedLLMClient("client-B", [_resp(json.dumps({"ok": True}))])
    response = call_llm_validated(_req(), [a, b], sleep=SleepRecorder())
    assert response.model == "test-m"
    assert len(a.calls) == 1  # No retry on Unavailable.
    assert len(b.calls) == 1


def test_rate_limit_triggers_retry_same_client() -> None:
    a = ScriptedLLMClient(
        "client-A",
        [LLMRateLimit("slow down"), _resp(json.dumps({"ok": True}))],
    )
    response = call_llm_validated(_req(), [a], sleep=SleepRecorder())
    assert response.content == json.dumps({"ok": True})
    assert len(a.calls) == 2


def test_empty_clients_raises_value_error() -> None:
    with pytest.raises(ValueError):
        call_llm_validated(_req(), [], sleep=SleepRecorder())
