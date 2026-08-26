"""OpenAI-compatible adapter — transport for DeepSeek.

DeepSeek (``base_url="https://api.deepseek.com"``) exposes the OpenAI
Chat Completions wire format, so VulnChain reaches it through this
OpenAI-compatible client.

Structured output uses the ``response_format`` hint. DeepSeek's support
for ``{"type": "json_schema", ...}`` is partial, so we fall back to
``{"type": "json_object"}`` when ``strict`` is unsupported — JSON syntax
is then guaranteed but schema conformance is checked a posteriori by
:func:`validate_json_against`.

Lazy imports the ``openai`` package so the module can be loaded even
when the SDK is absent.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .base import (
    LLMError,
    LLMRateLimit,
    LLMRequest,
    LLMResponse,
    LLMTimeout,
    LLMUnavailable,
    TokenUsage,
)
from .cost import compute_cost


class OpenAIClient:
    """Concrete :class:`LLMClient` for OpenAI and OpenAI-compatible providers."""

    def __init__(
        self,
        model_id: str,
        api_key: str | None,
        *,
        base_url: str | None = None,
        timeout: float = 60.0,
        strict_json_schema: bool = True,
        default_request_args: Mapping[str, Any] | None = None,
    ) -> None:
        if not api_key:
            raise LLMUnavailable(
                "OpenAIClient requires a non-empty api_key "
                "(check DEEPSEEK_API_KEY in your environment)."
            )
        try:
            import openai  # noqa: F401
        except ImportError as exc:
            raise LLMUnavailable(
                "The 'openai' SDK is not installed. "
                "Install with: pip install 'vulnchain[llm]'"
            ) from exc

        from openai import OpenAI

        self.model_id = model_id
        self._client = OpenAI(api_key=api_key, base_url=base_url, timeout=timeout)
        self._strict = strict_json_schema
        self._default_request_args = dict(default_request_args or {})

    def call(self, request: LLMRequest) -> LLMResponse:
        try:
            kwargs = self._build_kwargs(request)
            # Non-streaming call → ChatCompletion. Annotated ``Any`` because the
            # overloaded ``create`` signature also allows a streaming ``Stream``
            # return, which we never request.
            response: Any = self._client.chat.completions.create(**kwargs)
        except Exception as exc:
            self._reraise(exc)
            raise  # pragma: no cover

        content = response.choices[0].message.content or ""
        raw_usage = response.usage
        usage = TokenUsage(
            input_tokens=raw_usage.prompt_tokens if raw_usage else 0,
            output_tokens=raw_usage.completion_tokens if raw_usage else 0,
        )
        return LLMResponse(
            content=content,
            model=self.model_id,
            usage=usage,
            cost_usd=compute_cost(usage, self.model_id),
            cached=False,
        )

    # ------------------------------------------------------------------

    def _build_kwargs(self, request: LLMRequest) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "model": self.model_id,
            "temperature": request.temperature,
            "messages": [
                {"role": "system", "content": request.system},
                {"role": "user", "content": request.user},
            ],
        }
        if request.schema is not None:
            if self._strict:
                kwargs["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {
                        "name": "report",
                        "schema": request.schema,
                        "strict": True,
                    },
                }
            else:
                kwargs["response_format"] = {"type": "json_object"}
        kwargs.update(self._default_request_args)
        kwargs.update(request.extra)
        return kwargs

    @staticmethod
    def _reraise(exc: BaseException) -> None:
        """Map provider exceptions to the VulnChain hierarchy."""
        cls = type(exc).__name__
        if cls == "RateLimitError":
            raise LLMRateLimit(str(exc)) from exc
        if cls in {"APITimeoutError", "APIConnectionError"}:
            raise LLMTimeout(str(exc)) from exc
        raise LLMError(f"OpenAI call failed ({cls}): {exc}") from exc


__all__ = ["OpenAIClient"]
