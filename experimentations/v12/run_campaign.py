"""Sprint 20 — campagne v12 (post-S20.1 à S20.4).

v12 mesure l'effet cumulé des 4 améliorations du sprint 20 par rapport à v7 :

- S20.1 : prompt propagator v0.7.0 (section SANITIZERS + 2 exemples NEUTRALIZED).
  Cible : 0 → ≥5 neutralizations sur zeta.
- S20.2 : dédup configurable. Par défaut conservé (2). Mode strict via `--dedup-lines 0`.
- S20.3 : verification LLM des locaux à confidence < 0.7 (--verify-low-confidence 0.7).
  Cible : précision +5-10% (drop des FP borderline).
- S20.4 : extraits de code des dépendances (±5 lignes) dans le prompt Propagator.
  Cible : récupérer les TPs cross-file que VC manque vs C3 (alpha CWE-434, etc.).

Cache LLM invalidé par S20.1 (prompt) et S20.4 (builder de message) → repart de
zéro. v7 reste accessible comme référence "avant S20".

Cibles : alpha + epsilon + zeta + beta + delta (5 projets, validation H1/H2).

Note : la campagne **n'active pas** automatiquement S20.3 (`--verify-low-confidence`).
Le runner d'expérimentation appelle `ScanOrchestrator.run` directement et ne
passe pas ce paramètre. Pour activer S20.3 en v12, il faudrait étendre le runner.
S20.1, S20.2 (défaut 2 conservé) et S20.4 sont actifs **par défaut** dans v12.

Modèle : gemini-3.5-flash (deepseek est out of credit).

Usage :
    PYTHONHASHSEED=42 .venv/bin/python experimentations/v12/run_campaign.py [model] [project ...]
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))
os.environ["PATH"] = f"{REPO / '.venv' / 'bin'}:{os.environ.get('PATH', '')}"
os.environ.setdefault("PYTHONHASHSEED", "42")

from vulnchain.experiment import ExperimentRunner, load_env_file  # noqa: E402

MODELS = ["gemini-3.5-flash"]
PROJECTS = ["webapp_alpha", "webapp_epsilon", "webapp_zeta", "webapp_beta", "webapp_delta"]


def main() -> int:
    load_env_file(REPO / "src" / "vulnchain" / ".env")
    args = sys.argv[1:]
    models = [args[0]] if args else MODELS
    projects = args[1:] if len(args) > 1 else PROJECTS
    print(f"[v12] models={models} projects={projects}", flush=True)
    grand = 0.0
    for model in models:
        runner = ExperimentRunner(
            model,
            out_root=REPO / "experimentations" / "v12",
            test_data_root=REPO / "test_data",
        )
        for project in projects:
            t0 = time.time()
            print(f"[v12] >>> {model} / {project}", flush=True)
            try:
                meta = runner.run_project(project)
                grand += float(meta["total_cost_usd"])
                print(
                    f"[v12] <<< {model} / {project} {time.time()-t0:.0f}s "
                    f"${meta['total_cost_usd']:.4f} calls={meta['llm_calls']}",
                    flush=True,
                )
            except Exception as exc:  # noqa: BLE001
                print(
                    f"[v12] !!! {model} / {project} {type(exc).__name__}: {exc}",
                    flush=True,
                )
    print(f"[v12] DONE ~${grand:.4f}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
