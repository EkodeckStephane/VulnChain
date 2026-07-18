# Sprint 06 — Bootstrap de l'expérimentation

- Date de début : 2026-05-06
- Date de fin cible : 2026-05-13
- Date de clôture effective : 2026-05-06
- Objectif : poser les **fondations Colab** de la phase d'expérimentation (Phase 4 du mémoire) — un premier notebook `N0_sanity_check.ipynb` qui prouve que `vulnchain scan` tourne dans Colab avec une vraie clé API, et un module `vulnchain.eval` minimal qui factorise les helpers de métriques (precision/recall/F1) que les notebooks H1/H2/H3 consommeront.

## Périmètre

À la sortie du sprint :

1. Un chercheur peut **ouvrir `N0_sanity_check.ipynb` dans Colab**, coller sa clé API, exécuter toutes les cellules dans l'ordre, et obtenir un `FinalReport` rendu en Markdown sur la fixture `tests/fixtures/py_simple`. Aucun setup local requis, juste un compte Google et une clé.
2. Le module `vulnchain.eval` expose des fonctions pures pour calculer les métriques classiques sur une liste de paires `(predicted, ground_truth)` — utilisable depuis un notebook ou un test pytest.

```python
# Exemple d'usage du module eval (testable, déterministe)
from vulnchain.eval import precision_recall_f1

metrics = precision_recall_f1(
    predicted={("file.py", 12, "CWE-89"), ...},
    truth={("file.py", 12, "CWE-89"), ...},
)
# → {"precision": 1.0, "recall": 1.0, "f1": 1.0, "tp": 1, "fp": 0, "fn": 0}
```

Hors périmètre (reportés à des sprints dédiés) :

- **N1+** — préparation des datasets PrimeVul/DiverseVul, extraction du sous-ensemble Python/JS, mapping CVE → ground truth.
- **Évaluation H1** (propagé vs isolé, McNemar `p < 0.05`) — sprint dédié quand `N1` est livré.
- **Évaluation H2** (neutralisations/amplifications) — sprint dédié.
- **Évaluation H3** (exploitabilité, kappa de Cohen) — sprint dédié, requiert un protocole d'évaluation par 2-3 évaluateurs.
- **Test inter-évaluateurs** — pas avant la story H3.
- **Mode "isolé"** dans VulnChain (analyseur seul, sans propagation) — nécessaire pour H1, mais l'API actuelle suffit (`AnalyzerAgent.analyze_file` direct).

## Conformité spec

- **§10** (Périmètre d'implémentation) — N0 fait partie des SHOULD/MUST de Phase 4.
- **§10.4** (Datasets) — N0 ne touche **pas** aux datasets externes ; uniquement la fixture interne `py_simple`.
- **P1** (déterminisme) — le module `vulnchain.eval` est purement déterministe et testable sans LLM.

## Epics

### Epic 17 — Setup Colab + sanity check
- Objectif : un notebook autoportant qui valide que `vulnchain scan` fonctionne en environnement Colab avec une vraie clé API.
- Stories :
  - [`S6.1` — Notebook `N0_sanity_check.ipynb`](stories/S6.1-notebook-n0-sanity.md) — `Reporté` (scope incorrect — remplacée par S6.3)
  - [`S6.3` — Notebook protocole complet conforme au guide](stories/S6.3-notebook-protocole-complet.md) — `Terminé`

### Epic 18 — Module d'évaluation (`vulnchain.eval`)
- Objectif : helpers de métriques réutilisables par tous les notebooks H1/H2/H3 à venir, sans logique LLM, 100 % testables hors-Colab.
- Stories :
  - [`S6.2` — Module `vulnchain.eval` (precision/recall/F1)](stories/S6.2-eval-module.md) — `Terminé`

## Bilan

### Livré

| Story | Sujet | Tests |
| --- | --- | --- |
| S6.2 | Module `vulnchain.eval` (precision/recall/F1, `vuln_keys`) | 15 |
| S6.3 | Notebook `protocole_experimental.ipynb` (9 sections N0–N8 conformes au guide) | 8 |

| Story | Sujet | Statut final |
| --- | --- | --- |
| S6.1 | Notebook `N0_sanity_check.ipynb` | `Reporté` (scope incorrect — confondait N0 setup et N5 pipeline ; remplacée par S6.3 sur décision de l'encadrement le 2026-05-06) |

**Total** : 2 stories `Terminé`, 1 `Reporté`, **23 tests ajoutés** (379 → 402), aucune régression sur les sprints 01-05.

### Pivot méthodologique majeur

Le sprint a vécu un **pivot en cours de route** suite à la directive de l'encadrement : le notebook livré dans S6.1 (sanity check + scan en un seul fichier) sortait du périmètre prescrit par `v2/doc/rapport/guide-experimentation.tex` §3, qui spécifie 9 notebooks N0–N8 à responsabilités disjointes. Nouvelle décision : **un notebook unique** `protocole_experimental.ipynb` couvrant les 9 sections, avec cellules regroupées logiquement.

S6.1 a été basculée en `Reporté` (jamais supprimée — cf. la charte du projet « On peut en ajouter, jamais supprimer ; on bascule en `Reporté` au lieu de supprimer »). La trace de la décision est dans la story elle-même (note de clôture explicite) + dans cette section bilan.

### Notebook livré (S6.3)

`v2/notebooks/protocole_experimental.ipynb` — **51 cellules** (11 markdown structurelles + 40 code), **9 sections** délimitées par marqueurs `## Section N0 —` à `## Section N8 —`, sans outputs commités, ~1 000 lignes de code Python (live + stub).

**Cellules « live »** (~10) — exécutables sans modification, démo soutenance ~5 minutes :
- N0 : métadonnées git, install paquets complet (tree-sitter, anthropic, openai, statsmodels, sklearn, scipy, pandas, numpy, matplotlib, seaborn, plotly, networkx, bandit, semgrep + `vulnchain` GitHub), config clés (Colab Secrets + fallback `getpass`).
- N2 : schéma `UniformVulnRecord` (pure dataclass).
- N5 : clone repo + `vulnchain scan` sur fixture `py_simple` + `IPython.display.JSON`.
- N6 : `precision_recall_f1` + `vuln_keys` sur le résultat fixture.
- N8 : log d'exécution (versions paquets + clés détectées).

**Cellules « stub »** (~30) — code complet et correct dans `if False:`, marqué `# === STUB : ...`, à activer en Colab après prérequis (clés API valides, datasets ~5–10 GB téléchargés, baselines pré-exécutées). Couvre N1 (CVEfixes/VUDENC/PySecDB/SecBench.JS/OSV-DB/CTF/CVE), N2 (conversions + splits stratifiés), N3 (Bandit + Semgrep + ESLint), N4 (baselines $C_2/C_3$), N5 corpus complet, N6 stats (TP/FP/FN, McNemar, Wilson, Wilcoxon, bootstrap IC, score $E$), N7 (5 blocs de figures correspondant aux 18 graphiques du guide §5).

### Décisions retenues

- **Un seul notebook au lieu de 9** — décision encadrement, justifiée dans S6.3 par la visibilité totale + relance partielle préservée via marqueurs de section.
- **`zero_division=0` dans `precision_recall_f1`** — convention sklearn, propre côté `pandas.DataFrame` (pas de `nan` qui pollue).
- **Dict en sortie de `precision_recall_f1`** — pas de `BaseModel`, pour `pd.DataFrame([metrics_a, metrics_b])` direct.
- **`vuln_keys` exclut les neutralisées par défaut** — sinon une vuln neutralisée par propagation pénaliserait artificiellement le mode propagé contre la vérité terrain (H1).
- **Pas de dépendance `numpy`/`scipy`/`sklearn` dans `vulnchain.eval`** — les 6 lignes de calcul ne valent pas une dépendance lourde dans `pyproject.toml`. Quand un sprint H1 ajoutera McNemar/Wilcoxon, on importera `statsmodels`/`scipy` à ce moment-là.
- **`if False:` pour les stubs** — bloc Python valide, parseable par `compile()`, basculable en `True` en une keystroke. Préféré aux fonctions définies-non-appelées (qui perdent l'inline du code stub).
- **Refactor `!git clone` → `subprocess.run`** dans les stubs — détecté par le test `compile()` (un `if not target.exists(): !cmd` devient un `if` vide après stripping shell).

### Reporté

- **McNemar dédié** ($H_1$, statsmodels) — l'API exacte dépendra des données réelles (matrices b/c). Sera un module `vulnchain.eval.stats` ou similaire dans le sprint H1.
- **Kappa de Cohen** ($H_3$) — dépend du protocole d'évaluation par 2-3 annotateurs.
- **Bootstrap helper** ($H_1$, B=1000 réplicats) — code stub présent dans le notebook N6, à factoriser en module quand il sera utilisé en production.

### Leçons apprises

- **Une mauvaise interprétation de spec coûte une story** — S6.1 a été perdue parce que je n'avais pas lu le guide d'expérimentation avant de coder. Pour les sprints d'expérimentation à venir, première étape obligatoire : **lecture intégrale du chapitre du guide concerné**.
- **Le test `compile()` sur les cellules code attrape des vrais bugs** — il a détecté le pattern `if cond: !shell` qui devient un `if` vide après stripping. Deux cellules réécrites suite à ça.
- **Un seul notebook bien structuré bat 9 fichiers fragmentés** dès qu'on cherche à présenter le protocole comme un tout. La fragmentation est utile en production (relance partielle), mais pour la *lecture* (jury, encadrants, futurs lecteurs de l'article), un fichier linéaire est supérieur.
- **Le module `vulnchain.eval` doit rester pur** — aucune dépendance vers `agents.scan` ou `llm.*` n'a été tirée. Le test `from vulnchain import eval; eval.precision_recall_f1(...)` valide qu'on peut importer le module sans charger tout VulnChain (utile pour les notebooks rapides en CI).
