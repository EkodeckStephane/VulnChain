"""Google Gemini adapter for the LLM layer.

Uses the unified ``google-genai`` SDK (``from google import genai``), which
exposes ``client.models.generate_content``. Structured output is requested via
``response_mime_type="application/json"``: this guarantees JSON *syntax*, while
schema conformance is checked a posteriori by :func:`validate_json_against`.
Unlike OpenAI's strict mode, Gemini does not accept an arbitrary JSON-Schema
dict, so we take the same posture as the DeepSeek path (``strict=False``).

Lazy imports ``google.genai`` so the module can be loaded even when the SDK is
not installed (e.g. CI runs that exercise only the orchestrator with a
:class:`ScriptedLLMClient`).
"""

from __future__ import annotations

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


class GeminiClient:
    """Concrete :class:`LLMClient` for Google Gemini models."""

    def __init__(
        self,
        model_id: str,
        api_key: str | None,
        *,
        timeout: float = 60.0,
    ) -> None:
        if not api_key:
            raise LLMUnavailable(
                "GeminiClient requires a non-empty api_key "
                "(check GEMINI_API_KEY in your environment)."
            )
        try:
            from google import genai  # noqa: F401  (used through self._client)
        except ImportError as exc:
            raise LLMUnavailable(
                "The 'google-genai' SDK is not installed. "
                "Install with: pip install 'vulnchain[llm]'"
            ) from exc

        from google import genai
        from google.genai import types

        self.model_id = model_id
        self._timeout = timeout
        # google-genai expects the HTTP timeout in **milliseconds** on the
        # client. Without it the request can hang forever (root cause of the
        # frozen gemini campaigns — cf. Story S17.10).
        self._client = genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(timeout=int(timeout * 1000)),
        )

    def call(self, request: LLMRequest) -> LLMResponse:
        try:
            from google.genai import types

            config = types.GenerateContentConfig(
                system_instruction=request.system or None,
                temperature=request.temperature,
            )
            if request.schema is not None:
                # Guarantee JSON syntax; schema conformance verified downstream.
                config.response_mime_type = "application/json"
            response = self._client.models.generate_content(
                model=self.model_id,
                contents=request.user,
                config=config,
            )
        except Exception as exc:
            self._reraise(exc)
            raise  # pragma: no cover — _reraise always raises

        content = response.text or ""
        meta = getattr(response, "usage_metadata", None)
        usage = TokenUsage(
            input_tokens=getattr(meta, "prompt_token_count", 0) or 0,
            output_tokens=getattr(meta, "candidates_token_count", 0) or 0,
        )
        return LLMResponse(
            content=content,
            model=self.model_id,
            usage=usage,
            cost_usd=compute_cost(usage, self.model_id),
            cached=False,
        )

    # ------------------------------------------------------------------

    @staticmethod
    def _reraise(exc: BaseException) -> None:
        """Map Gemini SDK exceptions to the VulnChain hierarchy.

        ``google-genai`` raises ``ClientError`` (4xx) / ``ServerError`` (5xx)
        carrying the HTTP status in the message; we inspect by class name and
        status code to stay decoupled from the SDK's import surface.
        """
        cls = type(exc).__name__
        msg = str(exc)
        if "429" in msg or "RESOURCE_EXHAUSTED" in msg or cls == "ResourceExhausted":
            raise LLMRateLimit(msg) from exc
        if cls in {"DeadlineExceeded", "APITimeoutError"} or "timeout" in msg.lower():
            raise LLMTimeout(msg) from exc
        raise LLMError(f"Gemini call failed ({cls}): {exc}") from exc


__all__ = ["GeminiClient"]
