# Sprint 02 — Couche LLM et Agent Analyseur

- Date de début : 2026-05-04
- Date de fin cible : 2026-05-11
- Date de clôture effective : 2026-05-05
- Objectif : livrer la couche LLM multi-provider et l'Agent Analyseur (Phase 4 mode local), capables de produire un `LocalReport` validé par schéma JSON pour un fichier source isolé.

## Périmètre

À l'issue du sprint, le pipeline supporte la commande `vulnchain analyze <fichier>` qui :
1. lit le code source d'un fichier (Python ou JavaScript) ;
2. construit un prompt système Analyseur conforme au §6.3 de la spec ;
3. appelle un LLM via la couche multi-provider (température 0, retry, validation JSON, cache disque) ;
4. retourne un `LocalReport` typé contenant la liste des `Vulnerability` détectées.

Hors périmètre : Agent Propagateur (Sprint 03), Agent Rapporteur (Sprint 04), orchestration full-pipeline `vulnchain scan` (Sprint 05).

## Conformité spec

- §6.3 — Agent Analyseur (signature, pseudo-code, post-conditions).
- §6.6 — Couche LLM (algorithme avec retry, fallback, cache).
- §6.5 — Modèle conceptuel des `Vulnerability` (7-uplet $\langle \ell, \kappa, \nu, s, \delta, \gamma, c \rangle$).
- P1 (déterminisme contrôlé) — température 0, prompts versionnés, cache idempotent.
- P2 (sortie structurée) — toute réponse LLM valide un JSON Schema Draft 7.

## Epics

### Epic 2 — Schémas et couche LLM
- Objectif : poser les fondations typées (Pydantic) et l'abstraction multi-provider qui serviront aux agents 1, 2, 3.
- Stories :
  - [`S2.1` — Schémas JSON des rapports](stories/S2.1-json-schemas.md) — `Terminé`
  - [`S2.2` — Couche LLM multi-provider](stories/S2.2-llm-layer.md) — `Terminé`

### Epic 3 — Agent Analyseur
- Objectif : implémenter l'analyse locale d'un fichier source avec validation stricte de la sortie LLM.
- Stories :
  - [`S2.3` — Prompt système Analyseur](stories/S2.3-analyzer-prompt.md) — `Terminé`
  - [`S2.4` — Agent Analyseur (mode local)](stories/S2.4-analyzer-agent.md) — `Terminé`
  - [`S2.5` — CLI `analyze` + tests d'intégration](stories/S2.5-analyze-cli.md) — `Terminé`

## Bilan

### Livrés (5/5 stories — 100 %)

| Story | Livrable | Tests |
| --- | --- | --- |
| S2.1 | `Vulnerability`, `LocalReport`, `Severity` (frozen, total order), `local_report_schema()` Draft 7 | `test_agent_models.py` (15) |
| S2.2 | `LLMRequest/Response`, hiérarchie d'exceptions, `call_llm_validated` (retry + fallback + cache + counter), clients Anthropic/OpenAI/DeepSeek lazy, `ScriptedLLMClient`, `load_llm_config` + `build_default_clients` | `test_llm_validation.py` (7), `test_llm_cache.py` (9), `test_llm_cost.py` (6), `test_llm_orchestrator.py` (13) |
| S2.3 | `analyzer_prompt.md` (6 sections, 12 CWE, 3 exemples), `PromptTemplate` + `build_analyzer_prompt`, alignement §15.2 (`code_snippet`, `description.min_length=20`) | `test_prompts.py` (13) |
| S2.4 | `AnalyzerAgent` (façade `analyze` + `analyze_file`), normalisation `file_path`, chemin d'erreur typé | `test_analyzer_agent.py` (12) |
| S2.5 | Sous-commande `vulnchain analyze` (JSON / `--summary` / `-o` / `--no-cache`), exit codes 0/1/2 | `test_cli_analyze.py` (12) |

**Total tests** : 126 verts en ≈ 3 s. Couverture sprint 02 : 87 nouveaux tests (39 hérités du sprint 01).

### Conformité spec

- §6.3 (Agent Analyseur) — signature, pseudo-code, post-conditions implémentés à l'identique.
- §6.5 / §15.2 — modèle `Vulnerability` aligné sur le 7-uplet `<ℓ, κ, ν, s, δ, γ, c>` ; `code_snippet` et `description.min_length=20` corrigés en cours de sprint après détection de l'écart §6.5/§15.2.
- §6.6 (Couche LLM) — retry exponentiel (`t_k = t_0 × 2^(k-1)`, K_max = 2), fallback inter-providers, cache disque idempotent (SHA-256 sur `model‖schema_canonical‖system‖user`).
- P1 (déterminisme) — température 0 figée dans `build_analyzer_prompt`, prompts versionnés (`ANALYZER_PROMPT_VERSION = 0.1.0`), cache invalidé par toute modification du prompt.
- P2 (sortie structurée) — JSON Schema Draft 7 imposé en amont (Anthropic `tools`, OpenAI `response_format`) puis re-validé en aval (Pydantic `model_validate_json`).

### Décisions notables

- **Modification rétroactive S2.1 → §15.2** assumée et tracée dans S2.3 (story figée mais documentée). Précédent à reproduire si un écart spec/code est détecté après merge.
- **Pas de schéma JSON inline dans le prompt** : la couche LLM injecte le schéma au niveau API (Anthropic `tools.input_schema`, OpenAI `response_format.json_schema`). Économie de tokens + contrainte côté provider.
- **Aucun retry côté agent** : tout est délégué à l'orchestrateur (§6.6). Évite la double boucle et facilite l'observabilité du `TokenCounter`.
- **Normalisation `file_path` côté agent** : §6.3 définit `L_F = ⟨file_path, V_F⟩` avec `file_path` provenant du caller ; le LLM ne décide pas du chemin.
- **CLI sans `--model` ni `--temperature`** : reproductibilité (P1). La sélection passe par `VULNCHAIN_DEFAULT_MODEL`.

### Leçons apprises

1. **Lire la spec en entier avant d'implémenter le modèle.** L'écart `snippet`/`code_snippet` (§6.5 vs §15.2) aurait été évité par une lecture croisée. Coût rétro : 1 commit de re-alignement + mise à jour des fixtures de test.
2. **`Severity(str, Enum)` ne se range pas comme on croit.** `@total_ordering` est masqué par les comparateurs lexicographiques de `str` ; il faut surcharger explicitement `__lt__`, `__le__`, `__gt__`, `__ge__`. Test dédié pour ne pas le perdre.
3. **Click 8.2 a supprimé `mix_stderr`.** La séparation stdout/stderr est désormais le défaut. Coût : 1 ligne corrigée.
4. **Méthodologie sprint/story tient la charge.** L'enchaînement S2.1 → S2.5 n'a généré aucune réécriture de logique : chaque story a posé un contrat (modèles, schémas, signatures) que la suivante a consommé sans surprise.

### Pas livré (par décision)

- Provider Gemini : `LLMUnavailable` retourné silencieusement par `_build_client` ; à activer en Sprint 04 ou 05 selon besoin de coût.
- Logging structuré dans l'agent et la CLI : reporté tant qu'aucun cas d'usage ne le réclame.
- Option `--verbose` côté CLI : idem.

