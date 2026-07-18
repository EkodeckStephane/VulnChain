"""Tests for vulnchain.llm.cost (Story S2.2)."""

from __future__ import annotations

import threading

from vulnchain.llm.base import TokenUsage
from vulnchain.llm.cost import MODEL_PRICING, TokenCounter, compute_cost


def test_compute_cost_known_model() -> None:
    in_price, _ = MODEL_PRICING["deepseek-chat"]
    cost = compute_cost(TokenUsage(input_tokens=1_000_000, output_tokens=0), "deepseek-chat")
    assert cost == in_price


def test_compute_cost_aggregates_input_and_output() -> None:
    model = "deepseek-chat"
    in_price, out_price = MODEL_PRICING[model]
    cost = compute_cost(TokenUsage(input_tokens=2_000_000, output_tokens=500_000), model)
    expected = 2 * in_price + 0.5 * out_price
    assert cost == expected


def test_compute_cost_unknown_model_returns_zero() -> None:
    cost = compute_cost(TokenUsage(input_tokens=10_000, output_tokens=10_000), "unobtainium-1")
    assert cost == 0.0


def test_token_counter_aggregates() -> None:
    counter = TokenCounter()
    counter.record("deepseek-chat", TokenUsage(input_tokens=100, output_tokens=50))
    counter.record("deepseek-chat", TokenUsage(input_tokens=200, output_tokens=80))
    counter.record("gemini-2.0-flash", TokenUsage(input_tokens=400, output_tokens=160))
    totals = counter.total_tokens()
    assert totals.input_tokens == 700
    assert totals.output_tokens == 290
    assert counter.total_cost() > 0


def test_token_counter_breakdown_by_model() -> None:
    counter = TokenCounter()
    counter.record("deepseek-chat", TokenUsage(input_tokens=100, output_tokens=10))
    counter.record("gemini-2.0-flash", TokenUsage(input_tokens=200, output_tokens=20))
    breakdown = counter.breakdown()
    assert set(breakdown) == {"deepseek-chat", "gemini-2.0-flash"}
    assert breakdown["deepseek-chat"]["input_tokens"] == 100
    assert breakdown["gemini-2.0-flash"]["input_tokens"] == 200


def test_token_counter_thread_safe() -> None:
    counter = TokenCounter()

    def worker() -> None:
        for _ in range(100):
            counter.record("deepseek-chat", TokenUsage(input_tokens=1, output_tokens=1))

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(counter) == 1000
    totals = counter.total_tokens()
    assert totals.input_tokens == 1000
    assert totals.output_tokens == 1000
