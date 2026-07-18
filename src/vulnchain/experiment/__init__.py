"""Sprint 17 — resumable, fully-logged experiment harness over ``test_data``.

Public API:

- :func:`vulnchain.experiment.env.load_env_file` — load ``.env`` into the
  process environment without ever echoing secret values.
- :class:`vulnchain.experiment.runner.ExperimentRunner` — run the four-method
  comparison (SAST, LLM isolated, LLM raw-context, VulnChain) for a single
  model, one project at a time, with step-level checkpoints and exhaustive
  per-module / per-LLM-call logging.
"""

from .env import load_env_file
from .runner import ExperimentRunner, model_slug

__all__ = ["load_env_file", "ExperimentRunner", "model_slug"]
