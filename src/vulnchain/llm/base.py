"""Core types and protocol of the LLM layer (spec §6.6).

Defines the data exchanged with every provider (request, response, token
usage) plus the duck-typed interface every concrete client must satisfy.
SDK-specific code lives in :mod:`openai_client` / :mod:`gemini_client`
so that this module — and therefore importing :mod:`vulnchain.llm` — has
no third-party dependency beyond ``pydantic`` and the standard library.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field


class TokenUsage(BaseModel):
    """Tokens consumed by a single LLM call."""

    model_config = ConfigDict(frozen=True)

    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)

    @property
    def total(self) -> int:
        return self.input_tokens + self.output_tokens


class LLMResponse(BaseModel):
    """Validated, accounted response of an LLM call.

    ``content`` is the *raw* string returned by the provider — typically
    JSON when ``schema`` was passed in the request. Higher layers parse
    it with their typed Pydantic model (e.g. :class:`LocalReport`).
    """

    model_config = ConfigDict(frozen=True)

    content: str = Field(description="Raw response payload, usually JSON.")
    model: str = Field(description="Identifier of the model that produced this response.")
    usage: TokenUsage
    cost_usd: float = Field(ge=0.0)
    cached: bool = Field(default=False, description="True iff served from the on-disk cache.")


@dataclass(frozen=True)
class LLMRequest:
    """A single LLM call request, agnostic of any provider.

    ``schema`` (when provided) is consumed in two ways downstream:

    - by the adapter to opt into structured output where the provider
      supports it (Anthropic ``tools``, OpenAI ``response_format``);
    - by :func:`vulnchain.llm.validation.validate_json_against` to gate
      the response after the call.
    """

    system: str
    user: str
    schema: dict[str, Any] | None = None
    temperature: float = 0.0
    extra: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class LLMClient(Protocol):
    """Duck type every concrete provider client must satisfy.

    The :func:`runtime_checkable` decorator lets ``isinstance(x, LLMClient)``
    work for type guards, but the canonical way to write a client is to
    declare ``model_id`` and ``call`` on a normal class without inheriting
    from this Protocol.
    """

    model_id: str

    def call(self, request: LLMRequest) -> LLMResponse:
        """Single shot of the request — no retry, no validation here.

        Implementations MUST raise :class:`LLMError` (or a subclass) on
        failure rather than returning a malformed response, so the
        orchestrator can react with retry / fallback policies.
        """
        ...


# ---------------------------------------------------------------------------
# Exception hierarchy
# ---------------------------------------------------------------------------


class LLMError(Exception):
    """Base class for any LLM-layer failure."""


class LLMTimeout(LLMError):  # noqa: N818 - stable public exception API
    """Provider did not respond in time."""


class LLMRateLimit(LLMError):  # noqa: N818 - stable public exception API
    """Provider returned a rate-limit error; retry with backoff is appropriate."""


class LLMUnavailable(LLMError):  # noqa: N818 - stable public exception API
    """Provider is unreachable, mis-configured, or its SDK is not installed.

    The orchestrator skips such a client immediately and moves on to the
    next entry of the fallback chain — retrying makes no sense here.
    """


class LLMSchemaInvalid(LLMError):  # noqa: N818 - stable public exception API
    """A response could not even be parsed as JSON before schema validation."""


class LLMAllProvidersFailed(LLMError):  # noqa: N818 - stable public exception API
    """Every client in the fallback chain has been exhausted.

    The original errors are accumulated in :attr:`failures` so the caller
    can log the full diagnostic.
    """

    def __init__(self, failures: list[tuple[str, BaseException]]) -> None:
        self.failures = failures
        message_parts = [f"{model}: {type(err).__name__}: {err}" for model, err in failures]
        super().__init__(
            "All LLM providers failed.\n  - " + "\n  - ".join(message_parts)
        )


__all__ = [
    "LLMAllProvidersFailed",
    "LLMClient",
    "LLMError",
    "LLMRateLimit",
    "LLMRequest",
    "LLMResponse",
    "LLMSchemaInvalid",
    "LLMTimeout",
    "LLMUnavailable",
    "TokenUsage",
]
