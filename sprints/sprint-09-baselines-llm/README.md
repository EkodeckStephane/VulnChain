# Sprint 09 — Baselines LLM ($C_2$ isolé, $C_3$ contexte brut)

- Date de début : 2026-05-06
- Date de fin cible : 2026-05-13
- Date de clôture effective : 2026-05-07
- Objectif : livrer le module `vulnchain.baselines.llm` qui produit deux baselines LLM normalisées en `UniformDetection` (Annexe B) — $C_2$ « LLM isolé » (Analyseur seul, fichier par fichier) et $C_3$ « LLM + contexte brut » (Analyseur + code des dépendances directes injecté dans le prompt). À la sortie du sprint, les baselines $C_2$ et $C_3$ du guide §3.2 (lignes 739-762) et §6.5 sont exécutables depuis le notebook `protocole_experimental.ipynb` section N4 sans pseudo-code, et leurs détections sont prêtes à être comparées aux baselines SAST ($C_1$) et au pipeline VulnChain en Sprint 10 (métriques H1, gain $F1 \geq 0.15$).

## Périmètre

À la sortie du sprint :

```python
from pathlib import Path
from vulnchain.baselines.llm import (
    run_baseline_llm_isolated,        # C_2
    run_baseline_llm_raw_context,     # C_3
    local_report_to_detections,       # mapping pur
)
from vulnchain.llm.config import build_default_clients, load_llm_config

clients = build_default_clients(load_llm_config())

# Baseline C_2 — Analyseur seul, sans contexte
detections_c2 = run_baseline_llm_isolated(
    Path("projects/pyload"),
    project_id="pyload/pyload",
    clients=clients,
)

# Baseline C_3 — Analyseur + dépendances directes brutes
detections_c3 = run_baseline_llm_raw_context(
    Path("projects/pyload"),
    project_id="pyload/pyload",
    clients=clients,
)
# → list[UniformDetection], chaque détection annotée tool ∈ {LLM_ISOLATED, LLM_RAW_CONTEXT}
```

Et dans le notebook `protocole_experimental.ipynb`, la section N4 :

- importe ces helpers depuis `vulnchain.baselines.llm` ;
- exécute $C_2$ et $C_3$ (en stub `if False:` car nécessite clé API + accès aux projets clonés Drive) ;
- agrège les résultats dans `vulnchain/results/baseline_llm_isolated.jsonl` et `baseline_llm_raw_context.jsonl` via `write_jsonl` (livré en S7.4).

Hors périmètre (reportés à des sprints dédiés) :

- **Lancement réel des appels LLM en CI** — les tests mockent `AnalyzerAgent` / `call_llm_validated` ; aucun coût API consommé pendant le sprint.
- **Comparaison des résultats** $C_2$/$C_3$ vs ground truth — c'est H1 (Sprint 10).
- **Calibration / agrégation des coûts (`TokenCounter` snapshot par baseline)** — la stub existante du notebook reste, mais l'agrégation détaillée (DataFrame `df_cost`) est différée à Sprint 10.
- **Support JS/TS** — l'Analyseur actuel (S2.x) est calibré Python ; pour le M2 le périmètre est **Python uniquement** (cf. menace external validity §8 du protocole expérimental). Les wrappers exposent une signature `exts` paramétrable mais le défaut est `(".py",)`.
- **Mode propagé** — c'est VulnChain (Sprint 05 déjà livré), pas une baseline.
- **Fine-tuning** — exclu protocole §3.1.

## Conformité spec

- **Guide §3.2** (lignes 739-762) — baseline $C_2$ = Analyseur seul (mode local) ; baseline $C_3$ = Analyseur + contexte brut des dépendances. Mêmes données, même budget compute, $T = 0$.
- **Protocole expérimental §3** (`output_raid/experiment-artifacts/experiment_protocol.md` lignes 104-130) — Fairness Checklist : mêmes 129 fichiers CTF, même préprocessing, $T = 0$ retry $2 \times$ timeout 60 s, métrique F1 identique pour H1.
- **Guide §6.5** (cellule N4) — algorithme prescrit : « Pour chaque fichier source : $C_2$ = `Analyzer(file)` ; $C_3$ = `Analyzer(file, ctx=concat(deps_code))` ; conversion vers `UniformDetection` ; sauvegarde dans `baseline_llm_{isolated,raw_context}.jsonl` ».
- **Annexe B** — chaque détection est un `UniformDetection` avec `tool ∈ {LLM_ISOLATED, LLM_RAW_CONTEXT}` (déjà défini en S7.1, lignes 79-80 de `schema.py`).
- **Architecture §22.3** — la propagation top-down est *exclue* de $C_3$ par construction (c'est précisément ce qu'on veut isoler dans H1). $C_3$ n'utilise PAS le `PropagatorAgent` et ne fait PAS la passe Kahn.
- **P1 (déterminisme)** — pour la même version du modèle et le même cache disque, les sorties LLM sont reproductibles ($T = 0$, retry borné). Les wrappers passent `cache: DiskCache` au `AnalyzerAgent` pour idempotence des replays.

## Epics

### Epic 27 — Mapping `LocalReport` → `UniformDetection`
- Objectif : fonction pure testable sans LLM qui transforme la sortie typée de l'Analyseur (S2.x, `LocalReport`) en liste de `UniformDetection`.
- Stories :
  - [`S9.1` — `local_report_to_detections` (mapping pur)](stories/S9.1-local-report-to-detections.md) — `Terminé`

### Epic 28 — Wrapper $C_2$ — LLM isolé (Analyseur seul)
- Objectif : `run_baseline_llm_isolated(project_path, *, project_id, clients) -> list[UniformDetection]` qui itère les fichiers Python du projet et appelle `AnalyzerAgent.analyze` sur chacun.
- Stories :
  - [`S9.2` — Wrapper $C_2$ « LLM isolé »](stories/S9.2-isolated-wrapper.md) — `Terminé`

### Epic 29 — Wrapper $C_3$ — LLM avec contexte brut
- Objectif : `run_baseline_llm_raw_context(project_path, *, project_id, clients) -> list[UniformDetection]` qui construit le graphe via `run_parser`, concatène le code des dépendances directes au fichier cible, et appelle l'Analyseur sur l'agrégat. Pas de logique de propagation.
- Stories :
  - [`S9.3` — Wrapper $C_3$ « contexte brut »](stories/S9.3-raw-context-wrapper.md) — `Terminé`

### Epic 30 — Intégration notebook N4
- Objectif : cellule N4 du `protocole_experimental.ipynb` réécrite (intro markdown + cellule live mockée + 2 stubs production Drive) — utilise les helpers livrés par S9.1–S9.3 + `write_jsonl`.
- Stories :
  - [`S9.4` — Intégration cellule N4 + tests structurels](stories/S9.4-runner-notebook-n4.md) — `Terminé`

## Bilan

### Livré

- **Mapping pur `LocalReport` → `list[UniformDetection]`** (S9.1) — `vulnchain.baselines.llm.mapping.local_report_to_detections` (~60 LOC), totale (court-circuit `[]` sur `status=ERROR` ou `vulnerabilities=[]`), supporte `file_path_override` (utilisé par $C_3$), troncature `notes[:200]` cohérente avec ESLint (S8.3). Pattern uniforme aux parsers SAST (S8.1-S8.3).
- **Wrapper $C_2$ — LLM isolé** (S9.2) — `run_baseline_llm_isolated(project_path, *, project_id, clients, ...)` (~110 LOC) : walk Python (`(.py, .pyi)`), `AnalyzerAgent.analyze` par fichier, mapping S9.1, modes `raise`/`skip`. Encoding UTF-8 avec `errors="replace"` pour les fichiers legacy.
- **Wrapper $C_3$ — LLM avec contexte brut** (S9.3) — `run_baseline_llm_raw_context(project_path, ...)` (~250 LOC) : `run_parser` invoqué une fois par projet ; pour chaque fichier cible, deps directes (`out_neighbours`) lues, concaténées avec markers `# === TARGET FILE: ... ===` / `# === DEPENDENCY: ... ===` ; `_filter_target_vulns` drop les vulns dont `line > target_line_count` ; `file_path_override=target_rel` garantit le matching `(file, line, cwe)` cohérent avec $C_2$. Dégradation gracieuse vers $C_2$ si `run_parser` échoue (mode `skip`) ou si la cible est hors graphe. Caps `max_dep_files=8` et `max_total_chars=80_000` avec drop en cascade des deps les plus tardives + warning.
- **Factorisation `_walk.py`** (S9.2) — `vulnchain.baselines._walk` expose `SKIP_DIRS`, `iter_files_with_exts`, `iter_python_files`, `PYTHON_EXTS`. Le SAST runner (S8.4) a été refactoré pour utiliser ce walker partagé (~50 LOC retirées de `sast/runner.py`, comportement identique, tests S8.4 verts sans modification).
- **Cellule N4 du notebook** (S9.4) — `protocole_experimental.ipynb` section N4 réécrite : 2 markdowns (intro + algo) + 1 cellule live mockée via `ScriptedLLMClient` (3 réponses pour la fixture `py_simple`) + 2 stubs Drive (`C_2`, `C_3` avec `write_jsonl` + `DiskCache` + `TokenCounter`) + 1 stub agrégation des coûts. Pattern aligné sur N3 (S8.4).
- **Suite de tests** — 72 nouveaux tests verts (23 mapping + 15 isolated + 29 raw_context + 5 structurels N4). 696/696 passants à la fin du sprint, 3 skips (intégrations SAST héritées de S08).

### Décisions techniques notables

- **`Tool.LLM_ISOLATED` / `Tool.LLM_RAW_CONTEXT` déjà définis** (S7.1, `schema.py:79-80`) — pas de migration d'enum nécessaire pour ce sprint.
- **`Severity` partagé** — `vulnchain.datasets.schema.Severity` est un re-export de `vulnchain.agents.models.Severity` (`schema.py:29`) ; le mapping `LocalReport.Vulnerability.severity → UniformDetection.severity` est donc l'identité, pas une conversion.
- **Option B+C pour $C_3$ (markers + filtre par ligne)** — ce sont les deux choix décisifs documentés dans S9.3 : (B) markers explicites guidant le LLM dans la structure cible/deps, (C) drop des vulns trouvées dans la portion deps. Garantit que `(file_path, line)` reste comparable à $C_2$ et VulnChain pour le matching H1 (Sprint 10).
- **`projection` au lieu de `path_to_node`** — découvert pendant l'implémentation S9.3 : l'attribut `ProjectGraph` qui mappe `relative_path → node_id` s'appelle `projection` (et non `path_to_node` comme drafté). Story corrigée en cours d'implémentation.
- **`SuperNode` (SCC) traité comme un agrégat de fichiers** — `_resolve_dep_paths` étend les `members` d'un `SuperNode` au lieu de pointer un seul fichier. Cohérent avec la sémantique du Parser (les SCC sont contractés en super-noeuds pour Kahn ; pour le LLM on injecte tous les membres).
- **`AnalyzerAgent` retourne toujours un `LocalReport` bien-formé** — sur erreur LLM, `LocalReport(status=ERROR, vulnerabilities=[])` ; les wrappers $C_2$/$C_3$ ne mettent donc PAS de try/except autour de `analyze`, ils inspectent juste `report.status`.
- **`ScriptedLLMClient` pour la cellule live** — réutilisé depuis `vulnchain.llm.testing` (livré S2.x). 3 réponses scriptées correspondant aux 3 fichiers de `py_simple` ; le `ScanOrchestrator` n'est PAS impliqué (c'est précisément $C_2$ : Analyseur seul).
- **Tests structurels N4 lockent les invariants clés** — présence des helpers `run_baseline_llm_isolated`/`run_baseline_llm_raw_context`/`write_jsonl`, absence de `subprocess.run` et `model_dump_json()` brut. Une régression future qui ferait sauter cellule N4 vers du `subprocess` ou de la sérialisation manuelle est attrapée immédiatement.

### Hors périmètre confirmé (à traiter ultérieurement)

- **Comparaison $C_2$/$C_3$ vs ground truth** — Sprint 10 (métriques H1, $\Delta F1 \geq 0.15$).
- **Calibration / agrégation détaillée des coûts** — la stub `df_cost` du notebook reste en `if False:` ; l'analyse coût/baseline est différée à Sprint 10.
- **Support JS/TS** — `exts` paramétrable mais défaut `(".py", ".pyi")` (cf. menace external validity protocole §3, M2 Python-only).
- **CodeQL / autres baselines** — guide §3.1 mentionne possibilité d'extensions futures (Travaux futurs §11), hors fenêtre actuelle.
- **Tests d'intégration end-to-end** sur `py_simple` avec un vrai client LLM — skipif `not has_api_key()` documenté en S9.2/S9.3 mais pas implémenté ; à activer en CI Colab dédiée si besoin.

### Métriques sprint

- **Stories livrées :** 4/4 (S9.1, S9.2, S9.3, S9.4) — 100%.
- **Tests :** 696 passants, 3 skipés à la clôture vs 624 à l'ouverture (+72).
- **LOC ajoutées :** ~470 (modules : mapping 110 + isolated 110 + raw_context 250) + ~990 (tests : mapping 280 + isolated 270 + raw_context 440) côté `v2/`. Refacto SAST runner : ~50 LOC retirées (factorisation `_walk.py`).
- **Durée :** sprint compressé en 2 jours (2026-05-06 → 2026-05-07), méthodologie story-first respectée pour chaque livrable.

### Préparation Sprint 10

Le Sprint 09 livre les baselines $C_2$ et $C_3$ exécutables et normalisées en `UniformDetection`. Le Sprint 10 attaquera le calcul des **métriques H1** (cellule N6 du notebook) :

- Chargement des 4 fichiers JSONL : `baseline_sast.jsonl` (S08), `baseline_llm_isolated.jsonl` (C₂, S09), `baseline_llm_raw_context.jsonl` (C₃, S09), `vulnchain_results.jsonl` (à produire en S10 depuis le wrapper VulnChain).
- Comparaison appariée par projet+fichier+ligne+CWE contre la ground truth (annotations CTF + littérature CVE livrées en S07).
- Calcul $\\text{Precision}$, $\\text{Recall}$, $F_1$ par méthode + bootstrap IC 95 % $F_1$ + test de McNemar appariant ($\\Delta F1$ VulnChain vs C₂).
- Critère de succès H1 : $F1_{\\text{VulnChain}} - F1_{C_2} \\geq 0{,}15$.

L'infrastructure existante (`vulnchain.eval` livrée S6.2 avec `precision_recall_f1`, `vuln_keys`) sert de base ; un module dédié `vulnchain.eval.h1` agrégera les comparaisons multi-méthodes.
