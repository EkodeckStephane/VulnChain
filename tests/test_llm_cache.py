"""Tests for vulnchain.llm.cache (Story S2.2)."""

from __future__ import annotations

from pathlib import Path

from vulnchain.llm.base import LLMRequest, LLMResponse, TokenUsage
from vulnchain.llm.cache import DiskCache, cache_key


def _resp(content: str = '{"ok": true}', model: str = "test-m") -> LLMResponse:
    return LLMResponse(
        content=content,
        model=model,
        usage=TokenUsage(input_tokens=10, output_tokens=5),
        cost_usd=0.001,
    )


def _req(system: str = "sys", user: str = "u", schema: dict | None = None) -> LLMRequest:
    return LLMRequest(system=system, user=user, schema=schema)


def test_cache_miss_returns_none(tmp_path: Path) -> None:
    cache = DiskCache(tmp_path)
    assert cache.get(_req(), "test-m") is None


def test_cache_put_and_get(tmp_path: Path) -> None:
    cache = DiskCache(tmp_path)
    request = _req()
    cache.put(request, "test-m", _resp())
    got = cache.get(request, "test-m")
    assert got is not None
    assert got.content == '{"ok": true}'
    assert got.model == "test-m"


def test_cache_isolated_by_model(tmp_path: Path) -> None:
    cache = DiskCache(tmp_path)
    request = _req()
    cache.put(request, "model-A", _resp(content='{"a": 1}'))
    cache.put(request, "model-B", _resp(content='{"b": 2}'))
    assert cache.get(request, "model-A").content == '{"a": 1}'  # type: ignore[union-attr]
    assert cache.get(request, "model-B").content == '{"b": 2}'  # type: ignore[union-attr]


def test_cache_isolated_by_schema(tmp_path: Path) -> None:
    cache = DiskCache(tmp_path)
    schema_a = {"type": "object", "properties": {"a": {"type": "integer"}}}
    schema_b = {"type": "object", "properties": {"b": {"type": "integer"}}}
    cache.put(_req(schema=schema_a), "test-m", _resp(content='{"a": 1}'))
    cache.put(_req(schema=schema_b), "test-m", _resp(content='{"b": 2}'))
    assert cache.get(_req(schema=schema_a), "test-m").content == '{"a": 1}'  # type: ignore[union-attr]
    assert cache.get(_req(schema=schema_b), "test-m").content == '{"b": 2}'  # type: ignore[union-attr]


def test_cache_persistent_across_instances(tmp_path: Path) -> None:
    DiskCache(tmp_path).put(_req(), "test-m", _resp())
    other = DiskCache(tmp_path)
    got = other.get(_req(), "test-m")
    assert got is not None
    assert got.cached is True


def test_cache_marks_response_cached(tmp_path: Path) -> None:
    cache = DiskCache(tmp_path)
    cache.put(_req(), "test-m", _resp())
    got = cache.get(_req(), "test-m")
    assert got is not None
    assert got.cached is True


def test_cache_key_stable(tmp_path: Path) -> None:
    request = _req(schema={"type": "object", "properties": {"a": {"type": "integer"}}})
    k1 = cache_key(request, "model-X")
    k2 = cache_key(request, "model-X")
    assert k1 == k2
    assert len(k1) == 64  # SHA-256 hex digest length


def test_cache_key_independent_of_schema_property_order(tmp_path: Path) -> None:
    schema_1 = {"type": "object", "properties": {"a": {"type": "integer"}, "b": {"type": "string"}}}
    schema_2 = {"properties": {"b": {"type": "string"}, "a": {"type": "integer"}}, "type": "object"}
    k1 = cache_key(_req(schema=schema_1), "m")
    k2 = cache_key(_req(schema=schema_2), "m")
    assert k1 == k2


def test_corrupt_cache_entry_treated_as_miss(tmp_path: Path) -> None:
    cache = DiskCache(tmp_path)
    request = _req()
    key = cache_key(request, "test-m")
    (tmp_path / f"{key}.json").write_text("not valid json")
    assert cache.get(request, "test-m") is None
