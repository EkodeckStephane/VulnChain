# Sprint 03 — Agent Propagateur (Phase 4, mode propagé)

- Date de début : 2026-05-05
- Date de fin cible : 2026-05-12
- Date de clôture effective : 2026-05-05
- Objectif : livrer l'Agent Propagateur (Phase 4 mode propagé) capable, pour un nœud non-feuille, de produire un `PropagatedReport` typé contenant (a) les vulnérabilités nouvellement détectées dans le fichier et (b) les vulnérabilités héritées des dépendances avec leur classification ∈ {neutralized, amplified, propagated, not_applicable}. C'est la pièce qui matérialise H1 — le gain de F1 ≥ 0.15 sur les vulnérabilités inter-fichiers.

## Périmètre

À la sortie du sprint, le pipeline supporte l'usage suivant :

```python
from vulnchain.agents import PropagatorAgent

agent = PropagatorAgent(clients=build_default_clients(load_llm_config()))
report = agent.propagate(
    file_path="src/api.py",
    code=Path("src/api.py").read_text(),
    context_reports=[local_report_for_dep1, propagated_report_for_dep2],
)
assert report.status is ReportStatus.SUCCESS
for v in report.vulnerabilities_local:        # nouvelles dans api.py
    print(v.cwe_id, v.line)
for w in report.vulnerabilities_inherited:    # héritées des deps
    print(w.original.cwe_id, w.status, w.propagation_path)
```

Hors périmètre :

- Orchestration full-pipeline `vulnchain scan` (Sprint 05) — l'agent expose `propagate(...)` mais le parcours topologique du `ProjectGraph` est ailleurs.
- Agent Rapporteur (Sprint 04).
- Génération du Markdown final, déduplication globale, procédure de vérification (toutes Sprint 04).

## Conformité spec

- **§6.4 / §22.3** — Agent Propagateur (signature, pseudo-code, post-conditions).
- **§5** — entité $P_i = \langle f_i, \mathcal{V}_i^{\text{loc}}, \mathcal{V}_i^{\text{her}}\rangle$ et 6-uplet $\langle v_0, f_{\text{src}}, \sigma, \beta, \pi, c\rangle$ pour les vulnérabilités héritées.
- **§7** — Invariants pipeline :
  - **I3** (préservation) — aucune vulnérabilité du `LocalReport` source n'est silencieusement supprimée par la propagation.
  - **I4** (statut total) — chaque `InheritedVuln` a un `status ∈ Σ` ; **fallback prudent** vers `propagated` si la réponse LLM est ambiguë.
- **§22 — Phase 4** : alternance Analyseur (feuilles) / Propagateur (nœuds avec dépendances) en topo-ordre inverse.
- **§15.3** — prompt Propagateur (cf. spec) avec injection du contexte des dépendances.
- **P1, P2, P3** — déterminisme contrôlé, sortie structurée, fallback prudent (continuité directe avec S2.x).

## Epics

### Epic 4 — Modèles propagés
- Objectif : poser les types Pydantic et les schémas JSON Draft 7 du `PropagatedReport`, fondations consommées par le prompt et l'agent.
- Stories :
  - [`S3.1` — Modèles `PropagationStatus`, `InheritedVuln`, `PropagatedReport`](stories/S3.1-propagation-models.md) — `Terminé`
  - [`S3.2` — Schémas JSON Draft 7 du `PropagatedReport`](stories/S3.2-propagation-schemas.md) — `Terminé`

### Epic 5 — Prompt Propagateur
- Objectif : matérialiser le prompt système §15.3 et le constructeur de requête.
- Stories :
  - [`S3.3` — Prompt système Propagateur + `build_propagator_prompt`](stories/S3.3-propagator-prompt.md) — `Terminé`

### Epic 6 — Agent Propagateur
- Objectif : implémenter l'agent qui collecte le contexte, appelle le LLM, applique le fallback prudent (I4), et construit les chemins de propagation.
- Stories :
  - [`S3.4` — Agent Propagateur (mode propagé)](stories/S3.4-propagator-agent.md) — `Terminé`

### Epic 7 — CLI debug + intégration
- Objectif : exposer une commande de debug `vulnchain propagate` (utile pour notebooks et tests manuels) et boucler la régression.
- Stories :
  - [`S3.5` — CLI `propagate` (debug) + tests d'intégration](stories/S3.5-propagate-cli.md) — `Terminé`

## Bilan

### Livrés (5/5 stories — 100 %)

| Story | Livrable | Tests |
| --- | --- | --- |
| S3.1 | `PropagationStatus` (Σ closed enum), `InheritedVuln` 6-uplet (frozen, propagation_path acyclique de longueur ≥ 2), `PropagatedReport` avec invariant croisé status↔error↔vulns | `test_propagation_models.py` (18) |
| S3.2 | `inherited_vuln_schema()`, `propagated_report_schema()` — Draft 7, double ceinture I4 (enum côté JSON Schema + Pydantic) | `test_propagation_schemas.py` (17) |
| S3.3 | `propagator_prompt.md` (7 sections, 4 statuts Σ explicités, 7 CWE, 3 exemples NEUTRALIZED/AMPLIFIED/NOT_APPLICABLE), `build_propagator_prompt(file, code, context_reports)` avec injection contextuelle indexée `[V1] [V2]…` | `test_propagator_prompt.py` (18) |
| S3.4 | `PropagatorAgent` (façade `propagate` + `propagate_file`), normalisation `file_path`, **fallback prudent I4 post-LLM** (regex citation + force `PROPAGATED` + préfixe `FALLBACK_I4: `) | `test_propagator_agent.py` (18) |
| S3.5 | Sous-commande `vulnchain propagate` (`--context` répétable, `--summary`, `-o`, `--no-cache`), auto-détection format contexte, exit codes 0/1/2, factorisation `_die_no_provider` avec `analyze` | `test_cli_propagate.py` (14) |

**Total tests** : 211 verts en ≈ 3.65 s. Couverture sprint 03 : **85 nouveaux tests** (197 hérités des sprints 01–02).

### Conformité spec

- **§6.4** (Agent Propagateur) — signature, pseudo-code (lignes 1-14), post-conditions implémentés à l'identique. Le fallback prudent (lignes 9-12) est **factorisé** dans l'agent, pas répété dans le prompt.
- **§7-I3** (préservation) — testée par `test_propagate_preserves_all_context_vulnerabilities` : 3 vulns du contexte amont → 3 dans le rapport final, jamais perdues silencieusement.
- **§7-I4** (statut total) — **double ceinture** :
  1. **Côté provider** : enum strict sur Σ dans le JSON Schema → le LLM ne peut pas répondre `"weird"` ou `"neutralised"`.
  2. **Côté Pydantic** : `PropagationStatus` typé, `model_validate_json` re-vérifie.
  3. **Côté agent** : `_force_propagated_if_line_off_file` vérifie que toute ligne citée par la `justification` est dans le fichier ; sinon force `PROPAGATED` + préfixe d'audit.
- **§15.3** — squelette du prompt système Propagateur fidèle (7 sections, table CWE rules issue de tab:cwe_rules, fallback prudent textuellement présent).
- **§22.3** (Phase 4) — l'agent expose `propagate(...)` ; le parcours topologique du `ProjectGraph` reste pour le sprint 05.
- **P1** (déterminisme), **P2** (sortie structurée), **P3** (fallback prudent) — tous matérialisés.

### Décisions notables

- **Identifiants `[VN]` dans le user message** — choix conscient (S3.3) pour donner au LLM une référence textuelle stable, plutôt que de matcher par `(line, cwe_id, source_file)` qui peut être ambigu.
- **`PropagatedReport` essayé avant `LocalReport`** dans le chargement du contexte CLI (S3.5) — le sur-ensemble structurel en premier, économie de parse.
- **Pas de propagation des σ déjà décidés** (S3.3) — chaque nœud re-classifie depuis son propre code (§6.4 : décision locale). On ne reprend que les `original` des `InheritedVuln` amont.
- **Préfixe textuel `FALLBACK_I4: `** plutôt qu'un champ booléen séparé (S3.4) — pas de migration de schéma, self-describing, idempotent.
- **Pas de `--validate` cross-LLM** (§16 point 4) — reporté tant que H1 n'est pas mesurée.
- **Pas de `--analyze-deps` automatique sur la CLI** (S3.5) — séparation des responsabilités, c'est le sprint 05 (`vulnchain scan`).

### Leçons apprises

1. **Heuristique regex Pareto pour la citation de ligne** : le code couvre `ligne N`, `line N`, `file.py:N`. Limite assumée — pas de range, pas de référence par bloc. Si H1 montre des faux positifs/négatifs autour de cette détection, on raffine.
2. **Méthodologie sprint/story scale linéairement avec la complexité** : Sprint 03 a 5 stories vs 5 du Sprint 02, mais avec plus de cross-references entre stories (S3.4 dépend de toutes les autres). Aucune réécriture, aucun désalignement.
3. **`tuple()` à l'entrée d'un agent qui prend `Iterable`** : précaution salutaire — un générateur passé deux fois (test I3 + body) aurait été silencieusement vide la 2e fois sans cette matérialisation.
4. **Click 8.2 a déjà cassé une fois** (mix_stderr supprimé en S2.5) ; cette fois aucun nouveau breakage rencontré sur `propagate`. Cohérent avec les conventions internes posées.

### Pas livré (par décision)

- **Vérification AST des noms de fonction cités** dans `justification` (anti-hallucination point 3 §16) — coût d'introduction (re-tree-sitter, AST-walk) supérieur au gain attendu. À envisager si H1 stagne.
- **Provider Gemini fonctionnel** — toujours en `LLMUnavailable` silencieux (héritage S2.2). À activer en sprint dédié si nécessaire.
- **Logging structuré** — toujours reporté (héritage S2.x).
