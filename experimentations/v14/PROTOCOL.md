# VulnChain V14 — Prospective project and inter-file validation protocol

## Status and purpose

This protocol is committed before selecting the held-out validation projects
and before observing V14 outcomes. It defines the evidence required to assess
project-level generalization and typed inter-file propagation. V13 data remain
historical pilot evidence and are excluded from V14 project selection.

## Experimental units

- Primary independent unit: one software repository at one immutable commit.
- Nested technical unit: one model execution with a frozen model, prompt,
  temperature, matching policy and configuration.
- Technical repetitions estimate within-project stochasticity. They are
  aggregated before project-level inference.

## Project inclusion criteria

Each project must:

1. be a distinct codebase with an independently maintained history;
2. contain Python or JavaScript/TypeScript Web code supported by the parser;
3. build or expose sufficient source structure for CodeQL database creation;
4. use an immutable commit recorded in `project_manifest.yaml`;
5. provide reviewable vulnerability evidence and at least one candidate
   inter-file source-to-sink relation;
6. satisfy the criteria before its VulnChain outcomes are inspected.

Framework, language, size and CWE-family strata are recorded prospectively.
Project recruitment stops at the planned sample size rather than at a target
p-value.

## Configurations

The paired comparison uses the same project commits and local candidates.

- **C2**: isolated local analysis.
- **V13-structural**: reviewed pipeline with import/template dependencies.
- **V14-flow**: reviewed pipeline supplied with normalized typed SARIF flows.
- **V14-flow-ablation**: typed flows with LLM qualification removed, used to
  separate backend retrieval from semantic qualification.

CodeQL CLI, query packs, custom models, model identifiers, prompts and matching
rules are pinned before campaign execution.

The V14 LLM pin is `deepseek-v4-flash` through the OpenAI-compatible endpoint,
with thinking explicitly disabled, temperature `0.0`, JSON-object output and
post-response schema validation. The retired `deepseek-chat` identifier remains
limited to historical V13 artifacts and is excluded from V14 execution.

## V14.2 executable binding

The implementation exposes two distinct, auditable boundaries:

1. `vulnchain codeql-security-flow` runs a required CodeQL CLI version and an
   explicit query list, persists command logs and normalizes successful SARIF;
2. `vulnchain scan --mode flow --security-flow GRAPH.json` performs an
   isolated pass over every file and a second pass over typed inter-file edges.

The pilot CLI pin is `2.26.1`. Campaign manifests must additionally identify
the resolved query suite or pack and preserve its local SHA-256. A campaign may
adopt another CodeQL release by changing the prospective manifest before any
outcome is observed. Version mismatch, process failure, missing SARIF, an empty
SARIF run list and an unsuccessful SARIF invocation each fail the run.

Reference command:

```bash
vulnchain codeql-security-flow PROJECT_ROOT \
  --artifact-dir ARTIFACT_DIR \
  --language python \
  --query PINNED_LOCAL_QUERY_SUITE \
  --expected-version 2.26.1 \
  --codeql /absolute/path/to/codeql

vulnchain scan PROJECT_ROOT \
  --project-name PROJECT_ID \
  --mode flow \
  --security-flow ARTIFACT_DIR/security-flow-python.json \
  --format json \
  --output ARTIFACT_DIR/vulnchain-flow.json
```

The CodeQL CLI command contracts and SARIF format are documented in the
[CodeQL CLI manual](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli-manual)
and the
[SARIF output reference](https://docs.github.com/en/code-security/reference/code-scanning/codeql/codeql-cli/sarif-output).

### Deterministic flow semantics

- Only typed edges whose source and target belong to the parsed project enter
  the propagation schedule.
- Inter-file edges supply both source-report context and compact `[F…]` path
  evidence to the Propagator prompt.
- Strongly connected components form sorted processing groups; every member
  reads the same isolated-report snapshot for intra-component sources.
- The Reporter combines observed typed paths with structural import paths.
- `iso` and `prop` remain unchanged comparison configurations.

## Project-level outcome

The primary project outcome is the paired difference in project-balanced
F1 between V14-flow and C2. Precision, recall, TP, FP and FN are retained for
every project and configuration. Technical repetitions are summarized within
project before the cross-project comparison.

The primary inferential report contains:

- two-sided exact sign test over project-level F1 differences;
- wins, losses and ties;
- project-cluster bootstrap confidence interval for the mean difference;
- every individual project difference;
- pooled micro-F1 as a secondary result.

Directional one-sided tests may appear only as prespecified sensitivity
analyses and are labelled explicitly.

## Sample-size rule

The exact power calculation is generated by `power_plan.py`. The planning
scenario uses a conditional project win probability of 0.80, two-sided
alpha 0.05 and power 0.80. This yields 20 non-tied projects. Recruitment may
target up to 30 projects to accommodate ties; the final recruitment count and
tie allowance are frozen in the manifest before the first V14 execution.

## Inter-file oracle

The oracle records both positive and negative ordered relations. A positive
relation requires an adjudicated, feasible flow from an input/source to a
security-sensitive sink under the recorded framework semantics. Sanitized,
unreachable or semantically incompatible relations form negative controls.

Each record contains:

- immutable project and commit identifiers;
- source, intermediate and sink locations;
- CWE family and framework;
- expected direction;
- source, sink, sanitizer, route and middleware evidence;
- two independent annotations, adjudicated label and rationale.

## Inter-file outcomes

Primary outcomes are project-balanced chain precision, recall and F1 for exact
ordered endpoint pairs. Exact path recall, endpoint-only recall, false
propagation count and top-k path recall are secondary outcomes. Results are
reported by CWE family, framework and project.

The paired ablation distinguishes:

1. structural reachability;
2. typed path retrieval;
3. deterministic source/sink/sanitizer qualification;
4. LLM qualification;
5. final propagated decision.

## Artifact and execution gates

Every run must preserve:

- project commit and source hash;
- environment and executable versions;
- CodeQL database and query-pack lock metadata;
- raw SARIF and normalized `SecurityFlowGraph` JSON;
- model, prompt and matching-policy hashes;
- per-run and per-project measurements;
- annotation files and adjudication record;
- fail-fast logs and exit codes.

A failed external analysis produces a failed run artifact. It never becomes an
empty successful graph.
