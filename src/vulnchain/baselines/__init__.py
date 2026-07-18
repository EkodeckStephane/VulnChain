"""Baseline detectors used as comparison points in H1 evaluation.

Three baseline families are wrapped here (cf. experimentation guide §3):

- ``sast`` — classical static analysis tools ($C_1$): Bandit, Semgrep,
  ESLint security. Each tool is wrapped to emit ``UniformDetection``
  records identical in shape to the VulnChain output, so H1 can compare
  apples to apples.
- ``llm_isolated`` ($C_2$) and ``llm_raw_context`` ($C_3$) — to be added
  in Sprint 09.

The package is independent from :mod:`vulnchain.agents`: a notebook can
import baseline wrappers without pulling the LLM client chain.
"""
