"""Test helpers — scriptable LLM clients used in unit tests and notebooks.

Lives in the shipped package (not under ``tests/``) so notebooks can
import it for reproducible demonstrations of the orchestrator without
hitting any provider.
"""

from __future__ import annotations

from collections.abc import Iterable

from .base import LLMClient, LLMError, LLMRequest, LLMResponse


class ScriptedLLMClient(LLMClient):
    """LLM client that returns pre-baked responses or raises pre-baked errors.

    Each call consumes one entry of the script. ``LLMError`` instances
    are raised; everything else is returned. Once the script is empty,
    further calls raise :class:`StopIteration`. Calls are recorded in
    :attr:`calls` so a test can assert on the prompt that reached the
    "provider".
    """

    def __init__(
        self,
        model_id: str,
        responses: Iterable[LLMResponse | LLMError],
    ) -> None:
        self.model_id = model_id
        self._iter = iter(list(responses))
        self.calls: list[LLMRequest] = []

    def call(self, request: LLMRequest) -> LLMResponse:
        self.calls.append(request)
        try:
            item = next(self._iter)
        except StopIteration as exc:
            raise StopIteration(
                f"ScriptedLLMClient({self.model_id!r}) ran out of scripted responses "
                f"after {len(self.calls)} call(s)"
            ) from exc
        if isinstance(item, LLMError):
            raise item
        return item


__all__ = ["ScriptedLLMClient"]
