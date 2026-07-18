# Sprint 04 — Agent Rapporteur (Phase 5 — Consolidation et FinalReport)

- Date de début : 2026-05-05
- Date de fin cible : 2026-05-15
- Date de clôture effective : 2026-05-06
- Objectif : livrer l'Agent Rapporteur (Phase 5) capable, à partir d'un dictionnaire `R : V → P_rep` et du `ProjectGraph`, de produire un `FinalReport` consolidé, dédupliqué, enrichi (chemins de propagation Π, procédures de vérification Θ pour les vulnérabilités critiques, remédiation ρ par CWE), et de le sérialiser en Markdown ou JSON.

## Périmètre

À la sortie du sprint, le pipeline supporte la commande `vulnchain report` qui consolide les rapports d'un projet :

```bash
# Génère un rapport Markdown final à partir d'un répertoire de PropagatedReport / LocalReport JSON
vulnchain report --reports reports/ --graph graph.json --project-name MyApp --format md -o report.md

# Variante JSON (machine-readable)
vulnchain report --reports reports/ --graph graph.json --project-name MyApp --format json -o final.json
```

Et l'API Python :

```python
from vulnchain.agents import ReporterAgent

agent = ReporterAgent(clients=build_default_clients(load_llm_config()))
final = agent.report(
    reports={file_path: report for file_path, report in pipeline_outputs.items()},
    graph=project_graph,
    project_name="MyApp",
)
markdown = final.render_markdown()
```

Hors périmètre :

- **Orchestration full-pipeline `vulnchain scan`** (Sprint 05) — le rapporteur est appelable mais n'est pas encore branché derrière un parcours topologique automatique.
- **Sortie HTML** — reportée à un sprint dédié (templating + CSS hors scope critique).
- **Visualisation graphe interactive** — le `Γ` est rendu en Mermaid statique seulement.

## Conformité spec

- **§6.5 / §22.5** — Agent Rapporteur (signature, pseudo-code, post-conditions).
- **§5** — entité $R = \langle \mu, \Omega, \mathcal{V}^{\star}, \mathcal{N}, \mathcal{A}, \Gamma\rangle$ et 9-uplet $v^{\star} = \langle \text{id}, \kappa, s, f, \ell, \delta, \Pi, \Theta, \rho\rangle$.
- **§22.5 — Relation de déduplication** $v_a \sim v_b \iff \kappa(v_a) = \kappa(v_b) \land f_{\text{src}}(v_a) = f_{\text{src}}(v_b) \land |\ell(v_a) - \ell(v_b)| \leq 2$. Réflexive et symétrique mais **non transitive** → regroupement glouton avec représentant canonique (sévérité maximale, ligne minimale).
- **§22.5 — Tri lexicographique** $\langle s, |\Pi|, f \rangle$ (sévérité décroissante, nombre de chemins de propagation décroissant, fichier croissant).
- **§22.5 — Spécificité LLM** : un seul appel LLM par vulnérabilité **critique ou haute** pour générer Θ ; les `low`/`medium` n'en consomment pas (P5 contrainte budget).
- **P1, P2, P5** — déterminisme contrôlé, sortie structurée, budget maîtrisé.

## Epics

### Epic 8 — Modèles et schémas du FinalReport
- Objectif : poser les types Pydantic (frozen) et leur dérivation JSON Schema, fondations consommées par les autres stories.
- Stories :
  - [`S4.1` — Modèles `DetailedVulnerability`, `Summary`, `FinalReport`](stories/S4.1-final-report-models.md) — `Terminé`
  - [`S4.2` — Schémas JSON Draft 7 du `FinalReport`](stories/S4.2-final-report-schemas.md) — `Terminé`

### Epic 9 — Consolidation déterministe
- Objectif : implémenter l'aplatissement, la déduplication par la relation ~, et le calcul des chemins de propagation Π. Aucun appel LLM dans cet epic.
- Stories :
  - [`S4.3` — Aplatissement + déduplication (relation ~)](stories/S4.3-flatten-dedupe.md) — `Terminé`
  - [`S4.4` — Calcul des chemins de propagation Π (DFS sur `ProjectGraph`)](stories/S4.4-propagation-paths.md) — `Terminé`

### Epic 10 — Vérification LLM + Remédiation
- Objectif : générer la procédure de vérification Θ (un appel LLM par vuln critical/high) et la suggestion de remédiation ρ (table par CWE, déterministe).
- Stories :
  - [`S4.5` — Prompt système Vérification + table de remédiation par CWE](stories/S4.5-verification-remediation.md) — `Terminé`

### Epic 11 — Sérialisation multi-format
- Objectif : exposer un sérialiseur Markdown lisible par un humain et un sérialiseur JSON machine-readable. HTML reporté.
- Stories :
  - [`S4.6` — Sérialiseurs Markdown et JSON](stories/S4.6-serializers.md) — `Terminé`

### Epic 12 — Agent Rapporteur
- Objectif : assembler les pièces des epics 9, 10, 11 dans une façade typée `ReporterAgent.report(...)`.
- Stories :
  - [`S4.7` — `ReporterAgent.report(reports, graph, project_name) → FinalReport`](stories/S4.7-reporter-agent.md) — `Terminé`

### Epic 13 — CLI report
- Objectif : exposer le rapporteur derrière une commande utilisable, clore le sprint.
- Stories :
  - [`S4.8` — Sous-commande `vulnchain report`](stories/S4.8-report-cli.md) — `Terminé`

## Bilan

### Livrés (8/8 stories — 100 %)

| Story | Livrable | Tests |
| --- | --- | --- |
| S4.1 | Modèles `Summary` (compteurs cohérents), `DetailedVulnerability` (9-uplet frozen, chemins acycliques), `FinalReport` (invariants summary.total == \|V*\|, N ⊆ V*, A ⊆ V*, warnings §22) | `test_final_report_models.py` (22) |
| S4.2 | Schémas JSON Draft 7 — `summary_schema`, `detailed_vulnerability_schema`, `final_report_schema` | `test_final_report_schemas.py` (20) |
| S4.3 | Consolidation déterministe : `flatten_reports`, `deduplicate` (relation ~ §22.5, glouton non-transitif, représentant canonique severity max + line min, I3 préservée) | `test_consolidation.py` (20) |
| S4.4 | Calcul des chemins de propagation Π : DFS itératif sur graphe inversé, gestion SuperNode, limites max_depth=10 / max_paths=50 | `test_propagation_paths.py` (11) |
| S4.5 | `VerificationProcedure` + `verification_procedure_schema`, prompt système `verification_prompt.md` (interdit destructive actions), `build_verification_prompt`, table CWE_REMEDIATION + `lookup_remediation` (12 CWE prioritaires + fallback) | `test_verification_prompt.py` (20), `test_remediation.py` (6) |
| S4.6 | Sérialiseurs `to_markdown` et `to_json` ; rendu Mermaid, ordonnancement sévérité critical→low + CWE lexico, cas projet vide, accents français | `test_serializers.py` (20) |
| S4.7 | `ReporterAgent.report(reports, graph, project_name)` : assemblage complet du pseudo-code §6.5 (1-14), gate severity stricte, fallback gracieux LLM, projections N/A, IDs stables | `test_reporter_agent.py` (16) |
| S4.8 | Sous-commande `vulnchain report` (`--reports`, `--graph`, `--project-name`, `--format md/json`, `-o`, `--no-cache`), exit codes 0/2 | `test_cli_report.py` (10) |

**Total tests** : 356 verts en ≈ 11 s. Couverture sprint 04 : **145 nouveaux tests** (211 hérités des sprints 01–03).

### Conformité spec

- **§6.5** (Agent Rapporteur) — pseudo-code lignes 1-14 fidèlement reproduit dans `ReporterAgent.report`.
- **§22.5 — Relation de déduplication** $\sim$ : κ + f_src + |Δℓ| ≤ 2, **non-transitive assumée** (test glouton dédié).
- **§22.5 — Tri lexicographique** ⟨severity desc, |Π| desc, file asc⟩ implémenté et testé.
- **§22.5 — Spécificité LLM** : un seul appel par vuln critical/high. Vérifié par compteur (`test_report_calls_llm_only_for_critical_and_high`).
- **§22 — Cas projet vide** : `warnings = ["Aucun fichier source trouvé"]`, **aucun appel LLM** (testé).
- **§7-I3** (préservation) : aplatissement → déduplication → projection garantissent qu'aucune vuln n'est silencieusement perdue.
- **P1, P2, P5** : déterminisme (tri lexico spécifié, IDs stables, graphe Mermaid déterministe), sortie structurée (JSON Schema Draft 7), budget maîtrisé (gate severity stricte).
- **H3** (exploitabilité) — la procédure Θ matérialise la mesure attendue.

### Décisions notables

- **Cas projet vide** : court-circuit dans `ReporterAgent.report` avant tout appel LLM. Cohérent avec §22 sans surcharge de logique aval.
- **`clusters_by_id`** : mapping interne pour les projections N/A après tri (le `DetailedVulnerability` ne porte pas son cluster — contrat public stable).
- **Fallback gracieux LLM** sur Vérification : `Θ = ()` + warning typé plutôt qu'exception. L'utilisateur garde son rapport.
- **Mermaid avec sanitisation** des `node_id` (`/`, `.`, `-`, `#` → `_`) + label `[original]` pour le rendu visuel. Déterministe.
- **IDs stables** `cwe-XX-source_file_slug-line` avec résolution de collision par suffixe `-2`, `-3` (improbable post-dédup).
- **Sérialiseurs en pur Python** (pas de Jinja2) — 8 sections Markdown gérées en LOC raisonnable. Si HTML un jour, on ajoutera Jinja2 dans une story dédiée.
- **Séparateur ` → ` U+2192** pour les chemins de propagation — lisibilité, compatible terminaux modernes.
- **Pas de TOC** dans le Markdown — pas de bénéfice pour les rapports typiques.
- **Schéma `FinalReport` exposé** alors qu'aucun LLM ne le génère — service rendu aux consommateurs tiers (notebooks, dashboards), cohérence avec les autres familles.
- **`glob("*.json")` non récursif** dans `--reports` — évite les rapports égarés (caches, logs).
- **Pas d'auto-détection `reports/graph.json`** — explicite > magique.
- **Exit code `0` même avec warnings** — le `FinalReport` est un livrable même partiel ; à l'utilisateur de filtrer en CI (`jq '.warnings | length == 0'`).

### Leçons apprises

1. **Click 8.2 strict sur le typage `Path` requis** : un test qui crée un fichier `bad_graph.json` sans `exists=False` écraserait l'option. Pas vu de cas direct ici, mais notable.
2. **Symétrie entre commandes CLI paye** : factorisation `_die_no_provider` (S2.5/S3.5/S4.8), réutilisation du pattern `_load_*_directory` / `_parse_report` simplifie la régression.
3. **Le `_load_template` `lru_cache` à 8** — anticipatif du sprint 04 (3e prompt) : aucun trou de cache rencontré.
4. **`flatten_reports` + `deduplicate` + `compute_propagation_paths` sont totalement déterministes** — elles servent de socle aux tests d'intégration de l'agent sans avoir à mock le LLM.

### Pas livré (par décision)

- **Sortie HTML** — nécessite Jinja2 + CSS, hors périmètre critique.
- **Filtrage CLI `--include-low` / `--exclude-cwes`** — option future si besoin.
- **Mode `--strict` qui exit 1 sur warnings** — option future.
- **Vérification cross-LLM** (§16 point 4) — toujours reportée à H3 réelle.
- **Logging structuré** — toujours reporté.
