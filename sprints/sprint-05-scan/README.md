# Sprint 05 — Pipeline orchestration `vulnchain scan`

- Date de début : 2026-05-06
- Date de fin cible : 2026-05-13
- Date de clôture effective : 2026-05-06
- Objectif : livrer l'orchestrateur full-pipeline `ScanOrchestrator.run(path, project_name) → FinalReport` qui assemble Parseur + Analyseur + Propagateur + Rapporteur en une seule fonction, et l'exposer derrière la sous-commande `vulnchain scan` clé en main.

## Périmètre

À la sortie du sprint, le pipeline complet est utilisable en une seule commande :

```bash
# Markdown sur stdout
vulnchain scan tests/fixtures/py_simple --project-name py_simple

# JSON dans un fichier
vulnchain scan tests/fixtures/py_simple \
    --project-name py_simple \
    --format json -o final.json
```

Et l'API Python :

```python
from vulnchain.agents import ScanOrchestrator
from vulnchain.llm.config import build_default_clients, load_llm_config

config = load_llm_config()
clients = build_default_clients(config)

orchestrator = ScanOrchestrator(clients=clients)
final = orchestrator.run(
    path=Path("/path/to/project"),
    project_name="MyApp",
)
```

L'algorithme suit fidèlement la spec §22.3 (Phase 4) :

```
for m in topo_order:                # leaves first (reverse topo)
    deps = out_neighbours(m)        # what m imports
    if not deps:
        R[m] ← Analyseur(file_m)
    else:
        R[m] ← Propagateur(file_m, ctx={R[d] for d in deps})

final ← Rapporteur(R, graph, project_name)
```

Hors périmètre :

- **Concurrence** (multi-thread) : on traite séquentiellement ; H1 ne demande pas de gain de latence.
- **Reprise sur échec** : si le pipeline échoue à mi-course, on lève une exception et on n'écrit rien sur disque (les rapports intermédiaires en mémoire sont perdus). Cas rare ; à raffiner si l'expérience le justifie.
- **Sortie HTML** : héritage du sprint 04, toujours reportée.

## Conformité spec

- **§6.2 / §1-3** — Parser invoqué une seule fois en début de pipeline.
- **§6.3 / §22.3 mode local** — Analyseur sur les fichiers feuilles (pas de dépendances).
- **§6.4 / §22.3 mode propagé** — Propagateur sur les nœuds non-feuilles, avec le contexte des rapports amont.
- **§6.5 / §22.5** — Rapporteur en fin de pipeline pour produire le `FinalReport`.
- **§22.3 — Topo-ordre inverse** : `graph.topo_order` (leaves first par construction du Parser).
- **§7-I3** (préservation) : aucun rapport n'est silencieusement perdu lors du parcours.
- **P1** (déterminisme) — pipeline reproductible sur la même entrée.
- **P5** (budget) — au plus `|V'|` appels LLM pour les agents 2/3 + `O(|V*_crit|)` pour le Rapporteur.

## Epics

### Epic 14 — Orchestrateur full-pipeline
- Objectif : la classe `ScanOrchestrator` qui compose les 4 agents et expose `run(path, project_name) → FinalReport`.
- Stories :
  - [`S5.1` — `ScanOrchestrator.run(path, project_name) → FinalReport`](stories/S5.1-scan-orchestrator.md) — `Terminé`

### Epic 15 — CLI `vulnchain scan`
- Objectif : exposer l'orchestrateur derrière une commande utilisable.
- Stories :
  - [`S5.2` — Sous-commande `vulnchain scan`](stories/S5.2-scan-cli.md) — `Terminé`

### Epic 16 — Tests bout-en-bout
- Objectif : valider le pipeline complet sur une fixture réaliste avec `ScriptedLLMClient`.
- Stories :
  - [`S5.3` — Tests d'intégration end-to-end](stories/S5.3-scan-e2e.md) — `Terminé`

## Bilan

### Livré

| Story | Sujet | Tests ajoutés |
| --- | --- | --- |
| S5.1 | `ScanOrchestrator.run(path, project_name) → FinalReport` (algorithme §22.3) | 9 |
| S5.2 | Sous-commande `vulnchain scan` (5e CLI, pipeline en un appel) | 9 |
| S5.3 | Tests E2E sur fixture `py_simple` + déterminisme (P1) | 5 |

**Total** : 3 stories `Terminé`, **23 tests ajoutés** (356 → 379), aucune régression sur les sprints 01-04.

### Pipeline complet utilisable

À la sortie du sprint, le système est utilisable de bout en bout en une commande :

```bash
vulnchain scan tests/fixtures/py_simple --project-name py_simple --format json -o final.json
```

Les 4 agents (Parseur · Analyseur · Propagateur · Rapporteur) sont enchaînés par `ScanOrchestrator` selon §22.3 (alternance leaves-first / nœuds-propagés en topo-ordre inverse). Sortie Markdown ou JSON conforme à `final_report_schema()`.

### Décisions retenues

- **Concurrence reportée** — séquentiel suffit pour H1 ; pas de gain attendu en latence pour la soutenance, complexité en cas de retry/cache shared évitée.
- **SuperNodes : 1 appel par membre** — préserve le mental model « 1 LocalReport par fichier », au prix d'un coût LLM légèrement plus élevé sur les composantes fortement connexes (rares en pratique).
- **Exit code 0 toujours pour `scan`** (cohérent avec `report`) — le `FinalReport` est un livrable, pas un verdict pass/fail. CI strict via `jq '.warnings | length == 0'`.
- **Helpers `_local_report_json` / `_propagated_report_json` recopiés** entre `test_scan_orchestrator.py`, `test_cli_scan.py`, `test_scan_e2e.py` — extraction `conftest.py` repoussée jusqu'à un 4e usage (cf. la charte du projet, pas d'abstraction prématurée).

### Reporté

- **HTML serializer** — héritage Sprint 04, toujours non priorisé.
- **`--strict` mode** (exit ≠ 0 si warnings/critical) — utile en CI mais pas bloquant pour H1/H3.
- **`--checkpoint`** (rapports intermédiaires sur disque) — utile en debug, pas critique.
- **Concurrence Phase 4** — repensée si l'expérimentation H1 demande un gain de latence.
- **Reprise sur échec** — actuellement le pipeline lève une exception et perd les rapports en mémoire ; à raffiner si rencontré en pratique.

### Leçons apprises

- **Test E2E sur fixture réelle** = filet de sécurité minimal pour le mémoire : 5 tests qui valident *bout en bout* ce qu'une démo soutiendra.
- **`ScriptedLLMClient` + `monkeypatch.setattr(cli_module, "build_default_clients", ...)`** est devenu le pattern stable pour les tests CLI (réutilisé dans `test_cli_analyze.py`, `test_cli_propagate.py`, `test_cli_report.py`, `test_cli_scan.py`, `test_scan_e2e.py`). Bonne candidate pour `conftest.py` au prochain sprint qui ajoute une commande.
- **Le test de déterminisme P1** (deux runs → JSON égal) coûte ~5 lignes et donne une garantie forte ; à généraliser si on ajoute des sources de non-déterminisme (tri, sets, dict insertion order).
