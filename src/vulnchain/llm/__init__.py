"""LLM layer — multi-provider abstraction with retry, fallback, cache (spec §6.6).

The package keeps a strict separation between:

- :mod:`base` — types and Protocol, no third-party dependency;
- :mod:`validation` — JSON Schema Draft 7 gating;
- :mod:`cache`, :mod:`cost` — operational concerns;
- :mod:`openai_client`, :mod:`gemini_client` — provider adapters with
  *lazy* SDK imports;
- :mod:`orchestrator` — retry + fallback + cache wiring;
- :mod:`config` — environment-driven bootstrap;
- :mod:`testing` — :class:`ScriptedLLMClient` for unit tests.
"""

from .base import (
    LLMAllProvidersFailed,
    LLMClient,
    LLMError,
    LLMRateLimit,
    LLMRequest,
    LLMResponse,
    LLMSchemaInvalid,
    LLMTimeout,
    LLMUnavailable,
    TokenUsage,
)
from .cache import DiskCache, cache_key
from .config import LLMConfig, Provider, build_default_clients, load_llm_config
from .cost import MODEL_PRICING, CostRecord, TokenCounter, compute_cost
from .gemini_client import GeminiClient
from .openai_client import OpenAIClient
from .orchestrator import call_llm_validated
from .testing import ScriptedLLMClient
from .validation import explain_validation, validate_json_against

__all__ = [
    "CostRecord",
    "DiskCache",
    "GeminiClient",
    "LLMAllProvidersFailed",
    "LLMClient",
    "LLMConfig",
    "LLMError",
    "LLMRateLimit",
    "LLMRequest",
    "LLMResponse",
    "LLMSchemaInvalid",
    "LLMTimeout",
    "LLMUnavailable",
    "MODEL_PRICING",
    "OpenAIClient",
    "Provider",
    "ScriptedLLMClient",
    "TokenCounter",
    "TokenUsage",
    "build_default_clients",
    "cache_key",
    "call_llm_validated",
    "compute_cost",
    "explain_validation",
    "load_llm_config",
    "validate_json_against",
]
