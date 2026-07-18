"""Sprint 20 — campagne v13 (validation S20.4.2 — prompt LocalAuditor générique).

v13 mesure l'effet du prompt **mode A** (S20.4.2 — principe générique
indépendant du langage et des CWE) par rapport à v12 (S20.4.1 — listes
explicites Python + 20 CWE).

Configuration **identique** à v12 — seule la formulation du prompt change :

- Modèle : ``deepseek-chat`` (Gemini capé, DeepSeek = quota restant).
- ``VULNCHAIN_VERIFY_LOW_CONFIDENCE = 0.9`` — audit actif (comme v12).
- ``VULNCHAIN_PROPAGATOR_THRESHOLD`` non défini → 1.01 par défaut
  (comme v12, comportement S19.3.2 préservé).
- ``PYTHONHASHSEED = 42`` (déterminisme).
- Cache LLM : un nouveau cache disque (``_cache/v13``) — le prompt système
  de l'auditeur a changé ⇒ clés SHA-256 invalidées de toute façon ; on
  isole par dossier pour faciliter l'audit a posteriori.

Cibles initiales : ``webapp_zeta`` (le projet le plus discriminant pour
VC > C2 : ΔF1 v12 = +0.017) puis ``webapp_epsilon`` (anti-régression vs
v11 qui était à −0.060).

Hypothèse à valider : le principe générique préserve les gains observés en
v12 (ΔF1 zeta ≥ +0.017, ΔF1 epsilon ≥ +0.013) **sans** encoder de
connaissance du jeu d'évaluation.

Usage :
    PYTHONHASHSEED=42 .venv/bin/python experimentations/v13/run_campaign.py [model] [project ...]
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
# S20.3 audit actif comme en v12 ; seuil 0.9 = "audite presque tout local".
os.environ.setdefault("VULNCHAIN_VERIFY_LOW_CONFIDENCE", "0.9")

from vulnchain.experiment import ExperimentRunner, load_env_file  # noqa: E402

MODELS = ["deepseek-chat"]
PROJECTS = ["webapp_zeta", "webapp_epsilon"]


def main() -> int:
    load_env_file(REPO / "src" / "vulnchain" / ".env")
    args = sys.argv[1:]
    models = [args[0]] if args else MODELS
    projects = args[1:] if len(args) > 1 else PROJECTS
    print(f"[v13] models={models} projects={projects}", flush=True)
    print(
        f"[v13] env VULNCHAIN_VERIFY_LOW_CONFIDENCE="
        f"{os.environ.get('VULNCHAIN_VERIFY_LOW_CONFIDENCE')}",
        flush=True,
    )
    grand = 0.0
    for model in models:
        runner = ExperimentRunner(
            model,
            out_root=REPO / "experimentations" / "v13",
            test_data_root=REPO / "test_data",
        )
        for project in projects:
            t0 = time.time()
            print(f"[v13] >>> {model} / {project}", flush=True)
            try:
                meta = runner.run_project(project)
                grand += float(meta["total_cost_usd"])
                print(
                    f"[v13] <<< {model} / {project} {time.time()-t0:.0f}s "
                    f"${meta['total_cost_usd']:.4f} calls={meta['llm_calls']}",
                    flush=True,
                )
            except Exception as exc:  # noqa: BLE001
                print(
                    f"[v13] !!! {model} / {project} {type(exc).__name__}: {exc}",
                    flush=True,
                )
    print(f"[v13] DONE ~${grand:.4f}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
