"""Resumable, fully-logged experiment runner (Sprint 17, Story S17.2).

Runs the four-method comparison (C1 SAST, C2 LLM isolated, C3 LLM raw-context,
VulnChain) for **one model**, **one project at a time**, over ``test_data``.

Design goals (verbatim user requirements):

- only ``test_data`` projects;
- two models run **separately**, each in its **own folder**
  (``experimentations/v2/<model_slug>/<project>/``);
- **resumable**: step-level checkpoints (``checkpoint.json``) skip completed
  steps; the per-model on-disk LLM cache makes re-runs of an interrupted step
  essentially free;
- **everything logged**: every per-module agent report (``module_reports/``),
  every LLM call (``llm_calls/``), and a structured timeline (``run_log.jsonl``).

A single model is wired with **no fallback chain** so each run is attributable
to exactly one model.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

from ..agents import to_json
from ..agents.scan import ScanOrchestrator
from ..baselines.llm import run_baseline_llm_isolated, run_baseline_llm_raw_context
from ..baselines.sast import run_all_sast
from ..baselines.vulnchain.mapping import final_report_to_detections
from ..eval.test_data_ground_truth import find_ground_truth_yaml, load_test_data_ground_truth
from ..llm.base import LLMClient, LLMRequest, LLMResponse
from ..llm.cache import DiskCache
from ..llm.config import _API_KEY_VAR, _build_client, _detect_provider
from ..llm.cost import TokenCounter, compute_cost
from ..parser import Language

# Source extensions / languages broad enough for the test_data mix
# (Flask/Django Python + Next.js/Node JS-TS).
# Code + template/view files: XSS and hard-coded secrets often live in views.
_EXTS = (
    ".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".html", ".htm", ".jinja", ".jinja2", ".j2",
    ".ejs", ".hbs", ".handlebars", ".mustache", ".twig", ".vue", ".svelte",
)
_LANGS = (Language.PYTHON, Language.JAVASCRIPT, Language.TEMPLATE)

# Canonical pipeline steps, in order. A run resumes at the first step not yet
# recorded in checkpoint.json.
_STEPS = ("graph", "sast", "c2_llm_isolated", "c3_llm_raw_context", "vulnchain", "h1_metrics", "h2_metrics")


def model_slug(model: str) -> str:
    """Filesystem-safe folder name for a model id (``gemini-3.5-flash`` → same)."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", model)


def _now() -> str:
    return datetime.now(UTC).isoformat()


class _RunLog:
    """Append-only JSONL timeline. Each record is one structured event."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: str, **fields: object) -> dict:
        record = {"ts": _now(), "event": event, **fields}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        return record


class LoggingLLMClient:
    """Decorator over an :class:`LLMClient` that logs every call to disk.

    Each call writes ``llm_calls/NNNNN.json`` (prompt, raw response, tokens,
    USD cost, latency) and appends an ``llm_call`` event to the run log. The
    wrapped client's ``model_id`` and ``call`` contract are preserved, so this
    plugs transparently into the agents and baselines.
    """

    def __init__(
        self,
        wrapped: LLMClient,
        calls_dir: Path,
        run_log: _RunLog,
        counter: TokenCounter,
    ) -> None:
        self._wrapped = wrapped
        self._dir = calls_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        self._log = run_log
        self._counter = counter
        self._n = 0
        # Plain attribute (not a property) to satisfy the LLMClient Protocol.
        self.model_id: str = wrapped.model_id

    def call(self, request: LLMRequest) -> LLMResponse:
        self._n += 1
        idx = self._n
        t0 = time.perf_counter()
        try:
            resp = self._wrapped.call(request)
        except Exception as exc:  # noqa: BLE001 — log then re-raise
            self._log.log("llm_call_error", index=idx, model=self.model_id, error=f"{type(exc).__name__}: {exc}")
            raise
        latency = time.perf_counter() - t0
        cost = compute_cost(resp.usage, resp.model)
        self._counter.record(resp.model, resp.usage)
        (self._dir / f"{idx:05d}.json").write_text(
            json.dumps(
                {
                    "index": idx,
                    "ts": _now(),
                    "model": resp.model,
                    "latency_s": round(latency, 3),
                    "input_tokens": resp.usage.input_tokens,
                    "output_tokens": resp.usage.output_tokens,
                    "cost_usd": cost,
                    "system": request.system,
                    "user": request.user,
                    "has_schema": request.schema is not None,
                    "response": resp.content,
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        self._log.log(
            "llm_call",
            index=idx,
            model=resp.model,
            input_tokens=resp.usage.input_tokens,
            output_tokens=resp.usage.output_tokens,
            cost_usd=cost,
            latency_s=round(latency, 3),
        )
        return resp


def _build_single_client(model: str, env: Mapping[str, str]) -> LLMClient:
    """Build exactly one client for ``model`` — no fallback chain."""
    provider = _detect_provider(model)
    key = env.get(_API_KEY_VAR[provider])
    if not key:
        raise RuntimeError(f"missing API key {_API_KEY_VAR[provider]} for model {model!r}")
    base_url = "https://api.deepseek.com" if provider == "deepseek" else None
    client = _build_client(provider, model, key, base_url)
    if client is None:
        raise RuntimeError(f"could not build client for {model!r} (SDK missing?)")
    return client


def _write_detections(path: Path, detections: Sequence[object]) -> int:
    """Write a list of pydantic detections to JSONL. Returns the count."""
    with path.open("w", encoding="utf-8") as fh:
        for det in detections:
            fh.write(det.model_dump_json() + "\n")  # type: ignore[attr-defined]
    return len(detections)


class ExperimentRunner:
    """Drive the resumable, logged experiment for a single model.

    Parameters
    ----------
    model:
        Model id (e.g. ``"deepseek-v4-flash"`` or ``"gemini-3.5-flash"``).
    out_root:
        Root of the v2 experiment tree (``experimentations/v2``).
    test_data_root:
        Root of ``test_data`` (projects + ``ground_truth/``).
    env:
        Environment mapping providing the API keys. Defaults to ``os.environ``.
    """

    def __init__(
        self,
        model: str,
        *,
        out_root: Path | str,
        test_data_root: Path | str,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.model = model
        self.slug = model_slug(model)
        self.out_root = Path(out_root)
        self.test_data_root = Path(test_data_root)
        self.env = dict(os.environ if env is None else env)
        self.model_dir = self.out_root / self.slug
        self.model_dir.mkdir(parents=True, exist_ok=True)
        # Per-model isolated cache (resumability + cost savings, no cross-model mix).
        self._cache = DiskCache(self.model_dir / "_cache")

    # -- checkpoint helpers -------------------------------------------------
    @staticmethod
    def _load_ckpt(path: Path) -> dict:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        return {"completed": [], "model": None, "started_at": _now()}

    @staticmethod
    def _save_ckpt(path: Path, ckpt: dict) -> None:
        ckpt["updated_at"] = _now()
        path.write_text(json.dumps(ckpt, ensure_ascii=False, indent=2), encoding="utf-8")

    # -- main entry points --------------------------------------------------
    def run_project(self, project: str, *, force: bool = False) -> dict:
        """Run all steps for ``project``, skipping those already checkpointed.

        Returns a small summary dict. Safe to call again after an interruption:
        completed steps are skipped and cached LLM calls are replayed for free.
        """
        project_dir = self.test_data_root / project
        if not project_dir.is_dir():
            raise FileNotFoundError(f"project not found in test_data: {project_dir}")
        out = self.model_dir / project
        (out / "module_reports").mkdir(parents=True, exist_ok=True)
        (out / "llm_calls").mkdir(parents=True, exist_ok=True)
        (out / "figures").mkdir(parents=True, exist_ok=True)

        ckpt_path = out / "checkpoint.json"
        ckpt = self._load_ckpt(ckpt_path)
        ckpt["model"] = self.model
        if force:
            ckpt["completed"] = []
        done = set(ckpt["completed"])

        run_log = _RunLog(out / "run_log.jsonl")
        counter = TokenCounter()
        client = LoggingLLMClient(
            _build_single_client(self.model, self.env), out / "llm_calls", run_log, counter
        )
        run_log.log("project_start", project=project, model=self.model, resumed_from=sorted(done))

        def step(name: str) -> bool:
            if name in done and not force:
                run_log.log("step_skipped", step=name)
                return False
            run_log.log("step_start", step=name)
            return True

        def mark(name: str) -> None:
            done.add(name)
            ckpt["completed"] = sorted(done, key=_STEPS.index)
            self._save_ckpt(ckpt_path, ckpt)
            run_log.log("step_done", step=name)

        # --- Step: dependency graph ---------------------------------------
        if step("graph"):
            from ..parser import run_parser

            _graph_backend = os.environ.get("VULNCHAIN_GRAPH_BACKEND", "import")
            graph = run_parser(project_dir, languages=_LANGS, graph_backend=_graph_backend)
            (out / "graph.json").write_text(graph.model_dump_json(indent=2), encoding="utf-8")
            run_log.log("graph_built", nodes=len(graph.nodes), edges=len(graph.edges))
            # Figure produced as soon as the graph exists (incremental).
            self._fig_code_graph(out, run_log)
            mark("graph")

        # --- Step: C1 SAST -------------------------------------------------
        if step("sast"):
            dets = run_all_sast(project_dir, project_id=project, on_error="skip")
            n = _write_detections(out / "baseline_sast.jsonl", dets)
            run_log.log("sast_done", detections=n)
            mark("sast")

        # --- Step: C2 LLM isolated ----------------------------------------
        if step("c2_llm_isolated"):
            dets = run_baseline_llm_isolated(
                project_dir, project_id=project, clients=[client],
                cache=self._cache, counter=counter, exts=_EXTS, on_error="skip",
            )
            n = _write_detections(out / "baseline_llm_isolated.jsonl", dets)
            run_log.log("c2_done", detections=n)
            mark("c2_llm_isolated")

        # --- Step: C3 LLM raw-context -------------------------------------
        if step("c3_llm_raw_context"):
            dets = run_baseline_llm_raw_context(
                project_dir, project_id=project, clients=[client],
                cache=self._cache, counter=counter, exts=_EXTS, on_error="skip",
            )
            n = _write_detections(out / "baseline_llm_raw_context.jsonl", dets)
            run_log.log("c3_done", detections=n)
            mark("c3_llm_raw_context")

        # --- Step: VulnChain (via ScanOrchestrator, with per-module logging)
        if step("vulnchain"):
            orch = ScanOrchestrator([client], cache=self._cache, counter=counter)
            mod_dir = out / "module_reports"

            def on_report(relpath: str, report: object) -> None:
                safe = re.sub(r"[^A-Za-z0-9._-]+", "_", relpath)
                (mod_dir / f"{safe}.json").write_text(
                    report.model_dump_json(indent=2), encoding="utf-8"  # type: ignore[attr-defined]
                )
                kind = type(report).__name__
                status = getattr(report, "status", None)
                run_log.log("module_report", file=relpath, kind=kind, status=str(status))

            # Story S21.4 — let the experiment campaign override the
            # propagator_local_threshold via the env var
            # ``VULNCHAIN_PROPAGATOR_THRESHOLD`` (e.g. ``0.9``). Default 1.01
            # preserves the S19.3.2 behaviour exactly.
            _prop_threshold = float(os.environ.get("VULNCHAIN_PROPAGATOR_THRESHOLD", "1.01"))
            # Story S20.3 — let the campaign enable LLM verification of locals
            # below the given confidence threshold. Default None (no audit).
            _verify_raw = os.environ.get("VULNCHAIN_VERIFY_LOW_CONFIDENCE")
            _verify = float(_verify_raw) if _verify_raw else None
            final = orch.run(
                project_dir,
                project,
                languages=_LANGS,
                propagator_local_threshold=_prop_threshold,
                verify_low_confidence=_verify,
                graph_backend=os.environ.get("VULNCHAIN_GRAPH_BACKEND", "import"),
                on_report=on_report,
            )
            (out / "final_report.json").write_text(to_json(final), encoding="utf-8")
            dets = final_report_to_detections(final, project_id=project, project_root=project_dir)
            n = _write_detections(out / "vulnchain_results.jsonl", dets)
            run_log.log(
                "vulnchain_done",
                detections=n,
                total=final.summary.total_vulnerabilities,
                neutralized=len(final.neutralized),
                amplified=len(final.amplified),
            )
            # Figures available once VulnChain has run (overlay/propagation/
            # status σ from module reports, CWE distribution).
            self._fig_vulnchain_set(project, out, run_log)
            mark("vulnchain")

        # --- Step: H1 metrics ---------------------------------------------
        if step("h1_metrics"):
            metrics = self._compute_h1(project, project_dir, out, run_log)
            (out / "h1_metrics.json").write_text(
                json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            run_log.log("h1_metrics_done", f1_vulnchain=metrics["metrics_by_method"].get("VulnChain", {}).get("f1"))
            # F1 comparison figure once metrics exist.
            self._fig_f1(out, run_log)
            mark("h1_metrics")

        # --- Step: H2 metrics (propagation relations, Story S18.3) ---------
        if step("h2_metrics"):
            h2 = self._compute_h2(project, project_dir, out, run_log)
            (out / "h2_metrics.json").write_text(
                json.dumps(h2, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            run_log.log(
                "h2_metrics_done",
                n_relations=h2.get("n_relations_propagable"),
                n_paths_raw=h2.get("n_paths_raw"),
            )
            mark("h2_metrics")

        # --- run metadata --------------------------------------------------
        meta = {
            "project": project, "model": self.model, "model_slug": self.slug,
            "seed": self.env.get("PYTHONHASHSEED", "42"),
            "ended_at": _now(),
            "total_cost_usd": counter.total_cost(),
            "total_tokens_in": counter.total_tokens().input_tokens,
            "total_tokens_out": counter.total_tokens().output_tokens,
            "llm_calls": client._n,
            "completed_steps": ckpt["completed"],
        }
        (out / "run_metadata.json").write_text(
            json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        run_log.log("project_done", **{k: meta[k] for k in ("total_cost_usd", "total_tokens_in", "total_tokens_out", "llm_calls")})
        return meta

    def _read_detections(self, path: Path):
        from ..datasets.schema import UniformDetection

        if not path.exists():
            return []
        out = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                out.append(UniformDetection.model_validate_json(line))
        return out

    def _compute_h1(self, project: str, project_dir: Path, out: Path, run_log: _RunLog) -> dict:
        # Vuln-level matching tolerant to secondary files + CWE family
        # (cf. TestDataGroundTruth.match_h1). Avoids the primary-file / exact-CWE
        # artefacts documented in the alpha analysis.
        gt = load_test_data_ground_truth(
            find_ground_truth_yaml(self.test_data_root / "ground_truth" / project)
        )
        # Evaluation scope (Story S17.4): only the files actually analysed by
        # VulnChain (graph nodes). Every method is scored on this same universe,
        # so vulns living in files outside the dependency-graph approach (IaC,
        # Dockerfile, package.json...) do not penalise any method.
        analyzed_files = self._analyzed_files(out, project_dir)
        files = {
            "C1_SAST": out / "baseline_sast.jsonl",
            "C2_LLM_isolated": out / "baseline_llm_isolated.jsonl",
            "C3_LLM_raw_context": out / "baseline_llm_raw_context.jsonl",
            "VulnChain": out / "vulnchain_results.jsonl",
        }
        metrics_by_method: dict[str, dict] = {}
        for name, path in files.items():
            dets = self._read_detections(path)
            m = gt.match_h1(dets, project_dir, analyzed_files=analyzed_files)
            metrics_by_method[name] = m
            run_log.log("h1_method", method=name, **{k: m[k] for k in ("precision", "recall", "f1", "tp", "fp", "fn")})
        c2 = metrics_by_method.get("C2_LLM_isolated", {})
        vc = metrics_by_method.get("VulnChain", {})
        n_total = len(gt.h1())
        n_in_scope = next(iter(metrics_by_method.values()), {}).get("n_truth", n_total)
        return {
            "project_id": project,
            "model": self.model,
            "scope": "analyzed-files (graph nodes)",
            "n_analyzed_files": len(analyzed_files) if analyzed_files is not None else None,
            "n_truth_h1_total": n_total,
            "n_truth_h1_in_scope": n_in_scope,
            "n_out_of_scope": n_total - n_in_scope,
            "n_truth_h1": n_in_scope,  # back-compat alias (in-scope denominator)
            "matching": "vuln-level (secondary files + CWE family), scope = analyzed files",
            "metrics_by_method": metrics_by_method,
            "delta_F1_VC_minus_C2": round(float(vc.get("f1", 0)) - float(c2.get("f1", 0)), 4),
        }

    def _compute_h2(self, project: str, project_dir: Path, out: Path, run_log: _RunLog) -> dict:
        """Measure propagation as **relations** (Story S18.3).

        Reads ``final_report.json`` and reports the number of propagation
        relations (source→observer) — the honest over-propagation gauge — both
        raw (all paths), propagable-only (S18.1 filter) and the per-CWE
        breakdown. Best-effort recall against the ground-truth ``import`` chains
        (vulns whose ``propagation`` field is ``import`` and ``detection_profile.h2``).
        """
        import yaml

        from ..eval.h2_relations import extract_relations, relations_by_cwe

        fr_path = out / "final_report.json"
        if not fr_path.exists():
            return {"project_id": project, "model": self.model, "error": "no final_report"}
        report = json.loads(fr_path.read_text(encoding="utf-8"))

        # Raw path count (all CWEs) — the misleading number we are replacing.
        n_paths_raw = sum(
            1
            for v in report.get("detailed_vulnerabilities", []) or []
            for p in (v.get("propagation_paths") or [])
            if isinstance(p, (list, tuple)) and len(p) >= 2
        )
        rels_all = extract_relations(report, propagable_only=False)
        rels = extract_relations(report, propagable_only=True)

        # Ground-truth import chains: vulns flagged propagation=import + h2.
        # A chain is "found" when a produced relation matches BOTH the GT vuln's
        # CWE family AND one of its files as the relation source (directional,
        # CWE-aware) — avoids the spurious credit a file-overlap-only match would
        # give (e.g. a CWE-915 relation in utils.py crediting a CWE-330 secret).
        from ..eval.test_data_ground_truth import _cwe_equivalent

        gt_import = 0
        gt_import_found = 0
        try:
            gt_yaml = find_ground_truth_yaml(self.test_data_root / "ground_truth" / project)
            raw = yaml.safe_load(Path(gt_yaml).read_text(encoding="utf-8")) or {}
            rel_src_cwe = {(r.source_file, r.cwe_id) for r in rels}
            for entry in raw.get("vulnerabilities", []) or []:
                prof = entry.get("detection_profile", {}) or {}
                if str(entry.get("propagation", "")).lower() != "import" or not prof.get("h2"):
                    continue
                gt_import += 1
                vfiles = {f.split("/", 1)[-1] if f.startswith(project + "/") else f
                          for f in (entry.get("files", []) or [])}
                gt_cwes = entry.get("cwe", [])
                gt_cwes = [gt_cwes] if isinstance(gt_cwes, str) else list(gt_cwes)
                if any(
                    src in vfiles and any(_cwe_equivalent(cwe, gc) for gc in gt_cwes)
                    for src, cwe in rel_src_cwe
                ):
                    gt_import_found += 1
        except (FileNotFoundError, OSError, ValueError):
            gt_import = gt_import_found = 0

        return {
            "project_id": project,
            "model": self.model,
            "scope": "analyzed-files (graph nodes)",
            "n_paths_raw": n_paths_raw,
            "n_relations_all_cwe": len(rels_all),
            "n_relations_propagable": len(rels),
            "relations_by_cwe": relations_by_cwe(rels),
            "gt_import_chains": gt_import,
            "gt_import_chains_found": gt_import_found,
            "relations": sorted(
                [[r.cwe_id, r.source_file, r.observed_file] for r in rels]
            ),
        }

    def _analyzed_files(self, out: Path, project_dir: Path) -> set[str] | None:
        """Project-relative posix paths of files analysed by VulnChain.

        The scope is the set of dependency-graph nodes, read from the persisted
        ``graph.json``. Returns ``None`` if the graph is unavailable (then H1
        matching falls back to the unrestricted, whole-project behaviour).
        """
        gpath = out / "graph.json"
        if not gpath.exists():
            return None
        root = Path(project_dir).resolve()
        scope: set[str] = set()

        def _add(rel: str) -> None:
            p = Path(rel)
            if p.is_absolute():
                try:
                    rel = p.relative_to(root).as_posix()
                except ValueError:
                    rel = p.as_posix()
            else:
                rel = p.as_posix()
            scope.add(rel.lstrip("./"))

        data = json.loads(gpath.read_text(encoding="utf-8"))
        for node in data.get("nodes", []):
            single = node.get("relative_path") or node.get("path")
            if single:
                _add(single)
            # SuperNode (contracted cycle): expand its member files into scope.
            for member in node.get("members", []) or []:
                _add(member)
        return scope or None

    def _status_counts_from_modules(self, out: Path) -> dict[str, int]:
        """REAL propagation-status distribution from persisted module reports.

        Unlike the v1 proxy (which lumped every detection into ``propagated``),
        this counts the actual ``status`` of each *inherited* vulnerability
        across all PropagatedReports — the honest σ distribution.
        """
        from collections import Counter

        c: Counter[str] = Counter(
            {"neutralized": 0, "amplified": 0, "propagated": 0, "not_applicable": 0}
        )
        for f in sorted((out / "module_reports").glob("*.json")):
            d = json.loads(f.read_text(encoding="utf-8"))
            for inh in d.get("vulnerabilities_inherited", []) or []:
                status = str(inh.get("status", "")).lower()
                if status in c:
                    c[status] += 1
        return dict(c)

    @staticmethod
    def _setup_mpl():
        import matplotlib
        matplotlib.use("Agg")
        from ..viz import apply_theme
        apply_theme()

    def _save(self, ax, name: str, out: Path, run_log: _RunLog) -> None:
        from ..viz import save_figure
        try:
            save_figure(ax.figure, name, out_dir=out / "figures", formats=("png", "svg"))
            run_log.log("figure_saved", figure=name)
        except Exception as exc:  # noqa: BLE001
            run_log.log("figure_error", figure=name, error=str(exc))

    def _fig_code_graph(self, out: Path, run_log: _RunLog) -> None:
        """Dependency-graph diagram — generated right after the graph step."""
        self._setup_mpl()
        from ..parser.models import ProjectGraph
        from ..viz import plot_project_graph
        try:
            graph = ProjectGraph.model_validate_json((out / "graph.json").read_text(encoding="utf-8"))
            ax = plot_project_graph(graph, use_graphviz=False, include_isolated=True)
            self._save(ax, "code_graph", out, run_log)
        except Exception as exc:  # noqa: BLE001
            run_log.log("figure_error", figure="code_graph", error=str(exc))

    def _fig_vulnchain_set(self, project: str, out: Path, run_log: _RunLog) -> None:
        """Overlay, propagation, status σ and CWE — after the VulnChain step."""
        self._setup_mpl()
        import pandas as pd

        from ..agents.models import FinalReport
        from ..parser.models import ProjectGraph
        from ..viz import (
            plot_code_graph_with_propagation,
            plot_cwe_distribution,
            plot_propagation_graph,
            plot_status_distribution,
        )

        # Real status distribution from module reports.
        try:
            counts = self._status_counts_from_modules(out)
            ax = plot_status_distribution(counts)
            self._save(ax, "h2_status_distribution", out, run_log)
            run_log.log("status_distribution", **counts)
        except Exception as exc:  # noqa: BLE001
            run_log.log("figure_error", figure="h2_status_distribution", error=str(exc))

        # CWE distribution (truth + VulnChain detections).
        try:
            from ..eval.test_data_ground_truth import (
                find_ground_truth_yaml,
                load_test_data_ground_truth,
            )

            gt = load_test_data_ground_truth(
                find_ground_truth_yaml(self.test_data_root / "ground_truth" / project)
            )
            rows = [{"cwe_id": c, "source": "truth"} for v in gt.h1() for c in v.cwes]
            for det in self._read_detections(out / "vulnchain_results.jsonl"):
                rows.append({"cwe_id": det.cwe_id, "source": "VulnChain"})
            if rows:
                ax = plot_cwe_distribution(pd.DataFrame(rows))
                self._save(ax, "cwe_distribution", out, run_log)
        except Exception as exc:  # noqa: BLE001
            run_log.log("figure_error", figure="cwe_distribution", error=str(exc))

        # Graph overlays (reload persisted graph + final report).
        graph = final = None
        try:
            graph = ProjectGraph.model_validate_json((out / "graph.json").read_text(encoding="utf-8"))
            final = FinalReport.model_validate_json((out / "final_report.json").read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            run_log.log("figure_error", figure="graph_final_reload", error=str(exc))
        if final is not None:
            try:
                ax = plot_propagation_graph(final, graph, use_graphviz=False)
                self._save(ax, "propagation_graph", out, run_log)
            except Exception as exc:  # noqa: BLE001
                run_log.log("figure_error", figure="propagation_graph", error=str(exc))
        if graph is not None and final is not None:
            try:
                ax = plot_code_graph_with_propagation(graph, final, use_graphviz=False, include_isolated=True)
                self._save(ax, "overlay_graph", out, run_log)
            except Exception as exc:  # noqa: BLE001
                run_log.log("figure_error", figure="overlay_graph", error=str(exc))
        # Ground-truth overlay: where the real vulnerabilities live, with VC's
        # TP/FN/FP overlay on top. Requires both the project graph and the GT
        # yaml — the latter is loaded best-effort (missing GT skips the figure).
        if graph is not None:
            try:
                from ..eval.test_data_ground_truth import (
                    find_ground_truth_yaml,
                    load_test_data_ground_truth,
                )
                from ..viz import plot_code_graph_with_ground_truth
                gt_dir = self.test_data_root / "ground_truth" / project
                gt = load_test_data_ground_truth(find_ground_truth_yaml(gt_dir))
                ax = plot_code_graph_with_ground_truth(
                    graph, gt, final_report=final
                )
                self._save(ax, "ground_truth_graph", out, run_log)
            except Exception as exc:  # noqa: BLE001
                run_log.log("figure_error", figure="ground_truth_graph", error=str(exc))

    def _fig_f1(self, out: Path, run_log: _RunLog) -> None:
        """F1-by-method bar chart — after the H1 metrics step."""
        self._setup_mpl()
        import pandas as pd

        from ..viz import plot_f1_grouped_bar
        try:
            m = json.loads((out / "h1_metrics.json").read_text(encoding="utf-8"))
            row = {name: [v["f1"]] for name, v in m["metrics_by_method"].items()}
            f1_df = pd.DataFrame(row, index=pd.Index([m.get("project_id", "project")], name="dataset"))
            ax = plot_f1_grouped_bar(f1_df)
            self._save(ax, "f1_comparison", out, run_log)
        except Exception as exc:  # noqa: BLE001
            run_log.log("figure_error", figure="f1_comparison", error=str(exc))

    def run_all(self, projects: Sequence[str], *, force: bool = False) -> list[dict]:
        """Run every project in ``projects`` sequentially. Resumable per project."""
        summaries = []
        for project in projects:
            summaries.append(self.run_project(project, force=force))
        return summaries


__all__ = ["ExperimentRunner", "LoggingLLMClient", "model_slug"]
