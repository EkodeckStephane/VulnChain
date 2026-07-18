"""SAST baselines wrapped to emit :class:`UniformDetection` records.

Tools currently wrapped:

- :mod:`.bandit` — Bandit (Python only)
- :mod:`.semgrep` — Semgrep (Python + JavaScript / TypeScript, ruleset
  ``auto``)
- :mod:`.eslint` — ESLint with ``eslint-plugin-security``
  (JavaScript / TypeScript)

Orchestrator (:mod:`.runner`):

- :func:`run_all_sast` — invoke the relevant tools according to the
  languages detected in the project tree, aggregate the results.
"""

from .bandit import parse_bandit_output, run_bandit
from .eslint import parse_eslint_output, run_eslint
from .runner import run_all_sast
from .semgrep import parse_semgrep_output, run_semgrep

__all__ = [
    "parse_bandit_output",
    "parse_eslint_output",
    "parse_semgrep_output",
    "run_all_sast",
    "run_bandit",
    "run_eslint",
    "run_semgrep",
]
