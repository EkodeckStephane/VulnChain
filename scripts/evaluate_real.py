"""Évaluation H1 sur **ground truth réel** des projets CTF clonés (Story S13.2).

Contrairement à :mod:`simulate_run` qui utilise un vote majoritaire ≥ 2-méthodes
comme proxy de truth sur des projets démo (`/tmp/demo_vulns`...), ce script :

1. Itère sur ``data/ctf_projects/cloned/{project}/`` (créés par S13.1).
2. Charge ``data/ctf_projects/_ground_truth/{project}.yaml`` (validé par S13.1).
3. Exécute les 4 baselines (SAST, C2 LLM isolé, C3 LLM raw context, VulnChain).
4. Match chaque détection contre le truth via
   :func:`vulnchain.eval.match_detection` (tolérance ligne paramétrable).
5. Calcule F1 / précision / rappel / McNemar / bootstrap CI 95 % / ΔF1 par CWE.
6. Persiste ``simulation_run/results/metrics_summary_real.json`` et figures
   §5.5–5.6 sous ``simulation_run/figures_real/``.

Usage (depuis ``v2/``, après ``set -a && source .env && set +a``)::

    python scripts/evaluate_real.py                       # 4 projets
    python scripts/evaluate_real.py --projects dsvw       # 1 projet
    python scripts/evaluate_real.py --projects dsvw pygoat
    python scripts/evaluate_real.py --line-drift 10       # tolérance accrue

Cette copie du script vit dans ``v2/scripts/`` (bundle Colab — Story S14.1).
La version originale à la racine du repo (``scripts/evaluate_real.py``) reste
en place pour les tests legacy. Les deux divergent par une seule ligne
(``sys.path.insert`` qui pointe vers ``ROOT / "src"`` ici vs ``ROOT / "v2" / "src"``
là-bas). Garder les deux versions synchronisées lors des évolutions futures.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import warnings
from pathlib import Path

# Make the vulnchain src/ importable without re-installing.
# This copy of the script lives in v2/scripts/ — so ROOT == v2/.
# (The original at repo root uses ROOT / "v2" / "src".)
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vulnchain.baselines.llm.isolated import run_baseline_llm_isolated  # noqa: E402
from vulnchain.baselines.llm.raw_context import run_baseline_llm_raw_context  # noqa: E402
from vulnchain.baselines.sast.runner import run_all_sast  # noqa: E402
from vulnchain.baselines.vulnchain import run_vulnchain_baseline  # noqa: E402
from vulnchain.datasets.io import write_jsonl  # noqa: E402
from vulnchain.datasets.schema import UniformDetection  # noqa: E402
from vulnchain.eval import (  # noqa: E402
    bootstrap_f1_ci,
    compare_against_truth,
    load_project_ground_truth,
    mcnemar_test,
    predicted_keys_against_gt,
    truth_keys,
)
from vulnchain.llm.cache import DiskCache  # noqa: E402
from vulnchain.llm.config import build_default_clients, load_llm_config  # noqa: E402
from vulnchain.llm.cost import TokenCounter  # noqa: E402

OUT = ROOT / "simulation_run"
DET_DIR = OUT / "detections_real"
RESULTS_DIR = OUT / "results"
FIGURES_DIR = OUT / "figures_real"
CLONED_DIR = ROOT / "data/ctf_projects/cloned"
GT_DIR = ROOT / "data/ctf_projects/_ground_truth"


def _log(section: str, msg: str) -> None:
    print(f"[{section}] {msg}", flush=True)


# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------


def setup_outputs() -> None:
    for d in (OUT, DET_DIR, RESULTS_DIR, FIGURES_DIR):
        d.mkdir(parents=True, exist_ok=True)
    _log("setup", f"output tree under {OUT}")


def check_env(project_names: list[str]) -> None:
    keys = [k for k in ("DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY") if os.environ.get(k)]
    _log("env", f"detected provider keys: {keys or '∅'}")
    if not keys:
        raise RuntimeError("no provider API key set; source v2/.env first")
    for name in project_names:
        clone = CLONED_DIR / name
        gt = GT_DIR / f"{name}.yaml"
        if not clone.exists():
            raise RuntimeError(
                f"{clone} absent. Exécutez `python scripts/fetch_ctf_projects.py` au préalable."
            )
        if not gt.exists():
            raise RuntimeError(f"{gt} absent.")
        n_py = sum(1 for _ in clone.rglob("*.py"))
        _log("env", f"  {name}: {n_py} .py files, gt={gt.name}")


# ---------------------------------------------------------------------------
# Baselines per project
# ---------------------------------------------------------------------------


def run_baselines(
    project_name: str,
    project_path: Path,
    *,
    clients,
    counter: TokenCounter,
    cache: DiskCache,
) -> dict[str, list[UniformDetection]]:
    _log("scan", f"=== {project_name} ===")

    t0 = time.time()
    sast = run_all_sast(project_path, project_id=project_name, on_error="skip")
    _log("scan", f"  C1 SAST    : {len(sast):3d} detections ({time.time() - t0:5.1f}s)")

    t0 = time.time()
    c2 = run_baseline_llm_isolated(
        project_path,
        project_id=project_name,
        clients=clients,
        counter=counter,
        cache=cache,
        on_error="skip",
        max_retries=1,
    )
    _log("scan", f"  C2 isolated: {len(c2):3d} detections ({time.time() - t0:5.1f}s)")

    t0 = time.time()
    c3 = run_baseline_llm_raw_context(
        project_path,
        project_id=project_name,
        clients=clients,
        counter=counter,
        cache=cache,
        on_error="skip",
        max_retries=1,
    )
    _log("scan", f"  C3 raw     : {len(c3):3d} detections ({time.time() - t0:5.1f}s)")

    t0 = time.time()
    vc = run_vulnchain_baseline(
        project_path,
        project_id=project_name,
        clients=clients,
        counter=counter,
        cache=cache,
        on_error="skip",
        max_retries=1,
    )
    _log("scan", f"  VulnChain  : {len(vc):3d} detections ({time.time() - t0:5.1f}s)")
    _log("scan", f"  cumulative cost: ${counter.total_cost():.4f}")

    return {"SAST": sast, "C2": c2, "C3": c3, "VulnChain": vc}


def persist_detections(
    project_name: str, det_by_method: dict[str, list[UniformDetection]]
) -> None:
    proj_dir = DET_DIR / project_name
    proj_dir.mkdir(parents=True, exist_ok=True)
    for method, detections in det_by_method.items():
        write_jsonl(proj_dir / f"{method}.jsonl", detections)


# ---------------------------------------------------------------------------
# H1 aggregation against REAL truth
# ---------------------------------------------------------------------------


def compute_h1(
    all_dets: dict[str, dict[str, list[UniformDetection]]],
    all_truth: dict[str, list[tuple[str, int | None, str]]],
    *,
    tolerate_line_drift: int,
) -> dict:
    """Agrège les détections de tous les projets et calcule H1 vs truth réel.

    Pour chaque projet, on appelle :func:`predicted_keys_against_gt` qui
    rabat les détections sur les clés de truth quand elles matchent (set
    semantics, collapse multi-détections). On accumule sur l'ensemble du
    corpus pour les statistiques globales.
    """
    # Per-method keys accumulés cross-projets
    by_method: dict[str, set[tuple[str, int | None, str]]] = {}
    # Truth global = union des truth keys
    truth_all: set[tuple[str, int | None, str]] = set()

    for project_name, project_dets in all_dets.items():
        gt = all_truth[project_name]
        clone = CLONED_DIR / project_name
        # gt is a ProjectGroundTruth instance — convert keys lazily
        proj_truth_keys = truth_keys(gt)
        truth_all.update(proj_truth_keys)
        for method, dets in project_dets.items():
            keys = predicted_keys_against_gt(
                dets,
                gt,
                project_root=clone,
                tolerate_line_drift=tolerate_line_drift,
            )
            by_method.setdefault(method, set()).update(keys)

    universe = sorted(truth_all | set().union(*by_method.values()))

    # F1 par méthode
    f1_by_method = {
        m: compare_against_truth(keys, truth_all)
        for m, keys in by_method.items()
    }

    # Bootstrap CI 95 %
    bootstrap_ci = {
        m: {
            k: float(v)
            for k, v in bootstrap_f1_ci(
                keys, truth_all, universe=universe, B=500, seed=42
            ).items()
        }
        for m, keys in by_method.items()
    }

    # McNemar : VulnChain vs chacun
    vc_keys = by_method.get("VulnChain", set())
    mcnemar = {}
    for method, keys in by_method.items():
        if method == "VulnChain":
            continue
        result = mcnemar_test(
            method_a_keys=vc_keys,
            method_b_keys=keys,
            truth_keys=truth_all,
            universe=universe,
        )
        mcnemar[method] = {
            "b": int(result["b"]),
            "c": int(result["c"]),
            "chi2": float(result["chi2"]),
            "p_value": float(result["p_value"]),
            "reject_null": bool(result["reject_null"]),
        }

    # ΔF1 par CWE (vs C2)
    truth_cwes = sorted({cwe for (_, _, cwe) in truth_all})
    delta_per_cwe = {}
    c2_keys = by_method.get("C2", set())
    for cwe in truth_cwes:
        truth_cwe = {k for k in truth_all if k[2] == cwe}
        if not truth_cwe:
            continue
        c2_cwe = compare_against_truth({k for k in c2_keys if k[2] == cwe}, truth_cwe)
        delta_per_cwe[cwe] = {}
        for method, keys in by_method.items():
            m_cwe = compare_against_truth({k for k in keys if k[2] == cwe}, truth_cwe)
            delta_per_cwe[cwe][method] = float(m_cwe["f1"]) - float(c2_cwe["f1"])

    delta_f1 = float(f1_by_method["VulnChain"]["f1"]) - float(f1_by_method["C2"]["f1"])
    return {
        "f1_by_method": {m: float(v["f1"]) for m, v in f1_by_method.items()},
        "delta_f1_vc_vs_c2": delta_f1,
        "delta_threshold": 0.15,
        "h1_validated": delta_f1 >= 0.15,
        "mcnemar": mcnemar,
        "bootstrap_ci_95": bootstrap_ci,
        "delta_f1_by_cwe": delta_per_cwe,
        "n_truth": len(truth_all),
        "n_universe": len(universe),
        "tolerate_line_drift": tolerate_line_drift,
        "per_method_detail": {
            m: {k: float(v) if isinstance(v, (int, float)) else v
                for k, v in d.items()}
            for m, d in f1_by_method.items()
        },
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="evaluate_real")
    parser.add_argument(
        "--projects",
        nargs="+",
        default=None,
        help="Sous-ensemble (défaut : tous ceux clonés et annotés).",
    )
    parser.add_argument(
        "--line-drift",
        type=int,
        default=5,
        help="Tolérance de dérive ligne pour match_detection (défaut : 5).",
    )
    return parser


def discover_projects() -> list[str]:
    """Projets disponibles = ceux qui ont à la fois un clone et un YAML."""
    if not CLONED_DIR.exists() or not GT_DIR.exists():
        return []
    cloned = {p.name for p in CLONED_DIR.iterdir() if p.is_dir()}
    annotated = {p.stem for p in GT_DIR.glob("*.yaml") if not p.name.startswith("_")}
    return sorted(cloned & annotated)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    available = discover_projects()
    selected = args.projects if args.projects else available
    missing = [p for p in selected if p not in available]
    if missing:
        print(f"ERROR: projets non disponibles (clone + yaml manquants): {missing}", file=sys.stderr)
        return 1

    setup_outputs()
    check_env(selected)

    config = load_llm_config()
    clients = build_default_clients(config)
    counter = TokenCounter()
    cache = DiskCache(OUT / "llm_cache_real")

    all_dets: dict[str, dict[str, list[UniformDetection]]] = {}
    all_truth: dict[str, object] = {}
    project_stats: list[dict] = []

    for name in selected:
        clone = CLONED_DIR / name
        gt = load_project_ground_truth(GT_DIR / f"{name}.yaml")
        _log("gt", f"  {name}: {len(gt.vulnerabilities)} truth entries (sha={gt.commit_sha[:10]})")
        det_by_method = run_baselines(
            name, clone, clients=clients, counter=counter, cache=cache
        )
        persist_detections(name, det_by_method)
        all_dets[name] = det_by_method
        all_truth[name] = gt
        project_stats.append({
            "project": name,
            "n_files": sum(1 for _ in clone.rglob("*.py")),
            "n_truth": len(gt.vulnerabilities),
            "n_detections_vulnchain": len(det_by_method["VulnChain"]),
        })

    h1 = compute_h1(all_dets, all_truth, tolerate_line_drift=args.line_drift)
    _log("eval", f"H1 ΔF1 VC vs C2: {h1['delta_f1_vc_vs_c2']:+.3f} "
                 f"(threshold {h1['delta_threshold']}, validated={h1['h1_validated']})")
    for m, f1 in h1["f1_by_method"].items():
        ci = h1["bootstrap_ci_95"][m]
        _log("eval", f"  F1[{m:9s}] = {f1:.3f}  CI95=[{ci['f1_lo']:.3f}, {ci['f1_hi']:.3f}]")
    _log("eval", f"  n_truth={h1['n_truth']}, n_universe={h1['n_universe']}")

    summary = {
        "H1": h1,
        "corpus": {
            "project_stats": project_stats,
            "n_projects": len(selected),
            "selected_projects": selected,
        },
        "_meta": {
            "truth_source": "data/ctf_projects/_ground_truth/*.yaml",
            "clone_root": str(CLONED_DIR),
            "tolerate_line_drift": args.line_drift,
            "comment": (
                "Real-ground-truth evaluation produced by scripts/evaluate_real.py "
                "(Story S13.2). H2/H3 require manual annotation (Sprint 16) and "
                "are not emitted here."
            ),
        },
    }
    out_path = RESULTS_DIR / "metrics_summary_real.json"
    out_path.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    _log("io", f"wrote {out_path} ({out_path.stat().st_size} B)")

    print("\n=== EVALUATE_REAL COMPLETE ===")
    print(f"  metrics_summary_real.json : {out_path}")
    print(f"  detections                : {DET_DIR}")
    print(f"  cost LLM                  : ${counter.total_cost():.4f}")
    return 0


if __name__ == "__main__":
    warnings.filterwarnings("default")
    raise SystemExit(main())
