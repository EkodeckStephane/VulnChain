"""Resolve LLM configuration from environment variables.

Honours the variables defined in ``v2/.env``:

- ``DEEPSEEK_API_KEY``, ``GEMINI_API_KEY`` — provider credentials.
- ``VULNCHAIN_DEFAULT_MODEL`` — model identifier (e.g. ``deepseek-v4-flash``)
  used to determine the primary provider.
- ``VULNCHAIN_LLM_CACHE_DIR`` — optional override for the on-disk cache
  location. Defaults to ``~/.cache/vulnchain/llm``.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .base import LLMClient, LLMUnavailable
from .gemini_client import GeminiClient
from .openai_client import OpenAIClient

Provider = Literal["deepseek", "gemini"]


_PROVIDER_BY_PREFIX: list[tuple[str, Provider]] = [
    ("deepseek", "deepseek"),
    ("gemini", "gemini"),
]


_API_KEY_VAR: dict[Provider, str] = {
    "deepseek": "DEEPSEEK_API_KEY",
    "gemini": "GEMINI_API_KEY",
}


_DEFAULT_CACHE_DIR = Path.home() / ".cache" / "vulnchain" / "llm"


class LLMConfig(BaseModel):
    """Resolved configuration ready to instantiate clients."""

    model_config = ConfigDict(frozen=True)

    provider: Provider
    model: str
    api_key: str | None = Field(default=None, repr=False)
    cache_dir: Path = Field(default=_DEFAULT_CACHE_DIR)
    available_providers: tuple[Provider, ...] = Field(default_factory=tuple)


def _detect_provider(model: str) -> Provider:
    """Map a model id to its provider via prefix matching."""
    lower = model.lower()
    for prefix, provider in _PROVIDER_BY_PREFIX:
        if lower.startswith(prefix):
            return provider
    raise LLMUnavailable(
        f"Cannot infer provider for model {model!r}; "
        "set VULNCHAIN_DEFAULT_MODEL to a known prefix (deepseek-, gemini-)."
    )


def load_llm_config(env: Mapping[str, str] | None = None) -> LLMConfig:
    """Read environment variables and return a frozen :class:`LLMConfig`.

    ``env`` is injectable for tests; defaults to :data:`os.environ`.
    """
    if env is None:
        env = os.environ

    model = env.get("VULNCHAIN_DEFAULT_MODEL", "deepseek-v4-flash")
    provider = _detect_provider(model)
    api_key = env.get(_API_KEY_VAR[provider])

    cache_override = env.get("VULNCHAIN_LLM_CACHE_DIR")
    cache_dir = Path(cache_override) if cache_override else _DEFAULT_CACHE_DIR

    available: list[Provider] = [
        prov for prov, var in _API_KEY_VAR.items() if env.get(var)
    ]

    return LLMConfig(
        provider=provider,
        model=model,
        api_key=api_key,
        cache_dir=cache_dir,
        available_providers=tuple(available),
    )


def build_default_clients(
    config: LLMConfig,
    env: Mapping[str, str] | None = None,
) -> list[LLMClient]:
    """Instantiate the documented fallback chain (spec §6.6).

    Order: DeepSeek-V4-Flash ≻ Gemini-Flash, restricted to
    providers whose API key is configured.

    The ``primary`` model from ``config`` is always tried first when
    available; the rest follow as fallbacks.
    """
    if env is None:
        env = os.environ

    chain: list[LLMClient] = []
    seen_providers: set[Provider] = set()

    primary = _build_primary(config, env)
    if primary is not None:
        chain.append(primary)
        seen_providers.add(config.provider)

    fallback_specs: list[tuple[Provider, str, str | None]] = [
        ("deepseek", "deepseek-v4-flash", "https://api.deepseek.com"),
        ("gemini", "gemini-2.0-flash", None),
    ]
    for provider, model, base_url in fallback_specs:
        if provider in seen_providers:
            continue
        key = env.get(_API_KEY_VAR[provider])
        if not key:
            continue
        client = _build_client(provider, model, key, base_url)
        if client is not None:
            chain.append(client)
            seen_providers.add(provider)
    return chain


def _build_primary(
    config: LLMConfig,
    env: Mapping[str, str],
) -> LLMClient | None:
    """Build the client for ``config.provider`` and ``config.model``."""
    if not config.api_key:
        return None
    base_url = "https://api.deepseek.com" if config.provider == "deepseek" else None
    return _build_client(config.provider, config.model, config.api_key, base_url)


def _build_client(
    provider: Provider,
    model: str,
    api_key: str,
    base_url: str | None,
) -> LLMClient | None:
    """Construct a single client, swallowing :class:`LLMUnavailable`.

    Returning ``None`` rather than raising lets the caller silently drop
    a provider whose SDK isn't installed locally.
    """
    try:
        if provider == "deepseek":
            # DeepSeek exposes an OpenAI-compatible API; reuse OpenAIClient.
            # DeepSeek rejects response_format=json_schema → json_object mode.
            # V4 enables thinking by default. Disable it explicitly so the
            # frozen temperature=0 campaign remains deterministic and the
            # response contains only the schema-constrained JSON payload.
            return OpenAIClient(
                model_id=model,
                api_key=api_key,
                base_url=base_url,
                strict_json_schema=False,
                default_request_args={
                    "extra_body": {"thinking": {"type": "disabled"}}
                },
            )
        if provider == "gemini":
            return GeminiClient(model_id=model, api_key=api_key)
        return None
    except LLMUnavailable:
        return None


__all__ = [
    "LLMConfig",
    "Provider",
    "build_default_clients",
    "load_llm_config",
]
