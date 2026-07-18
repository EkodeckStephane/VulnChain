"""Retry + fallback + cache orchestration for LLM calls (spec §6.6).

The single public entry point is :func:`call_llm_validated`. Concrete
agents (Analyser, Propagator, Reporter) build an :class:`LLMRequest`
and pass a fallback chain of :class:`LLMClient` instances; the
orchestrator handles every operational concern.

Retry/fallback semantics, deviating from the spec only where it is
strictly stronger:

- For each client, try at most ``max_retries + 1`` times. Sleep
  ``base_delay * 2**(k-1)`` seconds before retry ``k`` (no sleep on the
  first attempt) — matches §6.6 with ``t_0 = 1s`` and ``K_max = 2``.
- A :class:`LLMRateLimit` triggers a retry on the **same** client.
- A :class:`LLMUnavailable` (or any other unhandled exception) skips
  immediately to the next client — retrying a misconfigured provider
  is wasteful.
- A response that fails JSON schema validation triggers a retry on the
  same client; the orchestrator never returns invalid JSON.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence

from .base import (
    LLMAllProvidersFailed,
    LLMClient,
    LLMError,
    LLMRateLimit,
    LLMRequest,
    LLMResponse,
    LLMSchemaInvalid,
    LLMUnavailable,
)
from .cache import DiskCache
from .cost import TokenCounter
from .validation import validate_json_against

SleepFn = Callable[[float], None]


def call_llm_validated(
    request: LLMRequest,
    clients: Sequence[LLMClient],
    *,
    cache: DiskCache | None = None,
    counter: TokenCounter | None = None,
    max_retries: int = 2,
    base_delay: float = 1.0,
    sleep: SleepFn = time.sleep,
) -> LLMResponse:
    """Run ``request`` through the fallback chain with retry, cache, accounting.

    Parameters
    ----------
    request:
        Prompt + schema + sampling parameters. Reused for every client.
    clients:
        Fallback chain. The orchestrator tries them in order, moving on
        as soon as one client is unrecoverably broken.
    cache:
        Optional :class:`DiskCache`. When set, every client first does a
        cache lookup; on success a :class:`LLMResponse` with ``cached=True``
        is returned without consulting any provider.
    counter:
        Optional :class:`TokenCounter`. Records *only* genuine successful
        calls (cache hits and failed retries are not counted, by design —
        see story S2.2 notes).
    max_retries:
        Number of retries per client (so ``max_retries + 1`` total tries).
    base_delay:
        Seed of the exponential backoff: sleep ``base_delay * 2**(k-1)``
        seconds before retry ``k`` (``k >= 1``).
    sleep:
        Injection seam for tests; defaults to :func:`time.sleep`.

    Raises
    ------
    LLMAllProvidersFailed
        If every client of the chain ran out of retries or failed in a
        non-recoverable way. Carries the per-client failure list.
    """
    if not clients:
        raise ValueError("clients must contain at least one LLMClient")

    failures: list[tuple[str, BaseException]] = []

    for client in clients:
        # ---- Cache lookup ------------------------------------------------
        if cache is not None:
            hit = cache.get(request, client.model_id)
            if hit is not None:
                return hit

        # ---- Retry loop on this client -----------------------------------
        last_error: BaseException | None = None
        for attempt in range(max_retries + 1):
            if attempt > 0:
                sleep(base_delay * (2 ** (attempt - 1)))
            try:
                response = client.call(request)
            except LLMUnavailable as exc:
                last_error = exc
                break  # Misconfigured provider — skip retries, go to next client.
            except LLMRateLimit as exc:
                last_error = exc
                continue  # Honour the rate limit by retrying with backoff.
            except (LLMError, Exception) as exc:
                # Any other exception: keep retrying within the same client.
                # If retries exhaust, we move on to the next one.
                last_error = exc
                continue

            # ---- Schema validation -----------------------------------
            if request.schema is not None:
                try:
                    valid = validate_json_against(request.schema, response.content)
                except LLMSchemaInvalid as exc:
                    last_error = exc
                    continue
                if not valid:
                    last_error = LLMError(
                        f"Response from {client.model_id} did not match the JSON schema"
                    )
                    continue

            # ---- Success ---------------------------------------------
            if cache is not None:
                cache.put(request, client.model_id, response)
            if counter is not None:
                counter.record(client.model_id, response.usage)
            return response

        if last_error is not None:
            failures.append((client.model_id, last_error))

    raise LLMAllProvidersFailed(failures)


__all__ = ["call_llm_validated"]
