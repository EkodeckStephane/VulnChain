# Sprint 07 — Datasets : schéma uniforme, converters, splits

- Date de début : 2026-05-06
- Date de fin cible : 2026-05-13
- Date de clôture effective : 2026-05-06
- Objectif : poser les **fondations Python testables** de l'acquisition et de la préparation des datasets (Phase 4 du mémoire), pour activer les sections N1 et N2 du notebook `protocole_experimental.ipynb`. À la sortie du sprint, le module `vulnchain.datasets` expose le schéma uniforme officiel (Annexe B du guide), au moins deux converters de référence (CVEfixes principal + VUDENC), et les utilitaires de split stratifié — tous testables en CI sans dépendance réseau ni dataset téléchargé.

## Périmètre

À la sortie du sprint :

```python
from vulnchain.datasets import UniformVulnRecord, UniformDetection
from vulnchain.datasets.converters import from_cvefixes_row, from_vudenc_entry
from vulnchain.datasets.splits import stratified_split, write_jsonl

# Conversion d'une ligne CVEfixes en record canonique
record = from_cvefixes_row(sql_row, dataset_id="CVEfixes_v1.0.8")

# Split stratifié par CWE et sérialisation
train, val, test = stratified_split(records, ratios=(0.7, 0.15, 0.15), seed=42)
for split_name, sub in (("train", train), ("val", val), ("test", test)):
    write_jsonl(out_dir / f"{split_name}.jsonl", sub)
```

Et dans le notebook `protocole_experimental.ipynb`, les sections N1 et N2 importent ces helpers au lieu de les définir inline — code plus court, testé, et la même implémentation pour la CI et le Colab.

Hors périmètre (reportés à des sprints dédiés) :

- **Téléchargement réel des datasets** (CVEfixes ~1 GB Zenodo, OSV-DB bulk, clones CTF/CVE) — c'est de l'I/O réseau lourd, pas testable hors-Colab. Les fonctions de téléchargement seront ajoutées en Sprint 08+ avec `requests_mock` ou intégration Colab dédiée.
- **Converters pour PySecDB, SecBench.JS, ReposVul, OSV-DB** — un par sprint si nécessaire ; CVEfixes (multi-langage, source principale §2.4 du guide) + VUDENC (Python natif, fiabilité élevée) couvrent déjà les deux familles principales.
- **Calcul SHA-256 sur les artefacts téléchargés** — utile pour l'inventaire `datasets_inventory.json` mais n'apporte rien tant que les téléchargements ne sont pas faits.
- **Mode `--strict` pour rejeter les datasets non-Py/JS** — option future si on étend le périmètre.

## Conformité spec

- **Guide Annexe B** (lignes 1637-1657) — schéma `UniformVulnRecord` à 15 champs implémenté à la lettre (`record_id`, `source_dataset`, `project_id`, `file_path`, `function_name`, `line_start`, `line_end`, `cwe_id`, `cwe_name`, `severity`, `label`, `cve_id`, `language`, `commit_hash`, `annotation_origin`, `notes`).
- **Guide §2.4** — CVEfixes désigné comme source principale ; converter prioritaire.
- **Guide §6.3** — `UniformVulnRecord` est l'entrée du notebook N2 ; le sprint produit la version Python testable de ce schéma.
- **P1** (déterminisme) — splits utilisent une `seed` explicite, sérialisation JSONL ordonnée par `record_id`.

## Epics

### Epic 19 — Schéma uniforme `UniformVulnRecord`
- Objectif : la classe Pydantic conforme à l'Annexe B, avec validation des 15 champs.
- Stories :
  - [`S7.1` — Schéma `UniformVulnRecord` + `UniformDetection`](stories/S7.1-uniform-schema.md) — `Terminé`

### Epic 20 — Converters de référence
- Objectif : `from_cvefixes_row(row)` et `from_vudenc_entry(entry)`, testables avec des fixtures synthétiques.
- Stories :
  - [`S7.2` — Converter CVEfixes (source principale)](stories/S7.2-converter-cvefixes.md) — `Terminé`
  - [`S7.3` — Converter VUDENC (Python natif)](stories/S7.3-converter-vudenc.md) — `Terminé`

### Epic 21 — Splits stratifiés et sérialisation
- Objectif : `stratified_split(records, ratios, seed)` et `write_jsonl(path, records)` purs et déterministes.
- Stories :
  - [`S7.4` — Splits stratifiés par CWE + sérialisation JSONL](stories/S7.4-splits-jsonl.md) — `Terminé`

### Epic 22 — Intégration notebook
- Objectif : remplacer les définitions inline du notebook N2 par des imports depuis `vulnchain.datasets` ; ajouter un test statique vérifiant ces imports.
- Stories :
  - [`S7.5` — Intégration notebook (sections N1/N2)](stories/S7.5-notebook-integration.md) — `Terminé`

## Bilan

### Livré

| Story | Sujet | LOC | Tests |
| --- | --- | --- | --- |
| S7.1 | Schéma `UniformVulnRecord` + `UniformDetection` (Annexe B, 15 champs) | ~230 | 19 |
| S7.2 | Converter CVEfixes (source principale §2.4) | ~210 | 21 |
| S7.3 | Converter VUDENC (Python natif §2.2) | ~145 | 20 |
| S7.4 | Splits stratifiés + sérialisation JSONL | ~125 | 20 |
| S7.5 | Intégration notebook (cellules N2 → `vulnchain.datasets`) | ~80 (build) | 1 |

**Total** : 5 stories `Terminé`, **81 tests ajoutés** (402 → 483), aucune régression sur les sprints 01-06.

### Module `vulnchain.datasets` livré

```python
from vulnchain.datasets import (
    # Schema (Annexe B)
    UniformVulnRecord, UniformDetection,
    SourceDataset, DatasetLanguage, AnnotationOrigin, Tool, Severity,
    record_id_v4,
    # Converters (one per dataset)
    from_cvefixes_row, from_vudenc_entry,
    # Splits + I/O
    stratified_split, class_distribution,
    write_jsonl, read_jsonl,
)
```

Tout est :
- **Pur** (aucune dépendance LLM, aucun appel réseau, pas d'I/O au-delà du fichier-système local).
- **Déterministe** (`stratified_split(seed=42)` strictement reproductible, `model_dump_json` ordonné).
- **Conforme guide** (Annexe B respectée à la lettre, 7 classes VUDENC mappées vers CWE canoniques MITRE, severity heuristique documentée).
- **Indépendant de `vulnchain.agents` / `vulnchain.llm`** — un notebook peut importer les datasets sans tirer le pipeline.

### Notebook intégré

Les 4 cellules de la section N2 du `protocole_experimental.ipynb` ont été réécrites pour importer depuis `vulnchain.datasets` au lieu de redéfinir schéma et converters inline :

- N2-1 (live) — schéma importé conforme Annexe B (vs. dataclass approximatif inline avant).
- N2-2 (stub) — `from_cvefixes_row` réel (vs. pseudo-code SQL).
- N2-3 (stub) — `from_vudenc_entry` réel + boucle parsing JSON nested (vs. `pass`).
- N2-4 (stub) — `stratified_split + write_jsonl` (3 lignes vs. 15 lignes sklearn).

Le **build script `_build.py`** a été promu de `/tmp/` (jetable) à `v2/notebooks/_build.py` (commité, durable). Le `.ipynb` reste commité (Colab badge), mais sa source canonique est désormais le script Python.

### Décisions retenues

- **Schéma Pydantic frozen avec validators** — choisi pour valider défensivement les records bruts venant de datasets externes (regex CWE/CVE/commit, label binaire, UUID v4, line range cross-field). Échec immédiat à la conversion plutôt que 3 notebooks plus loin.
- **Converter ligne-par-ligne** (CVEfixes, VUDENC) — streaming, pas de RAM 1 GB, testable avec dicts synthétiques. Pas de couplage à `sqlite3` ou au format JSON nested de VUDENC.
- **Normalisation défensive obligatoire** — CWE id (`"89"` vs `"CWE-89"` vs `"CWE-89!subtype"`), severity (string vs CVSS score), language (mapping → `OTHER`), repo URL (canonisation `owner/repo`), commit hash (regex hex 7-40 ou `None`). Documenté + testé.
- **Fallback `MEDIUM`** pour severity manquante (pre-2018 CVE n'ont pas de CVSS) — préserve les records utiles plutôt que les rejeter.
- **`label=1` figé pour CVEfixes/VUDENC** — datasets de fix-commits par construction. Les négatifs viendront d'un autre mécanisme (à concevoir en H1).
- **Stratification par `random.Random(seed)`** — pas de dépendance sklearn/numpy ajoutée. Tri par cwe_id avant shuffle → fonction commutative par rapport à l'ordre d'entrée.
- **Test set vide pour classes sous-représentées** — mathématiquement inévitable (n=1 → train=1). Documenté ; H1 filtrera < 10 records.
- **Build script commité** (`_build.py`) — décision architecturale : la spec du notebook devient un fichier Python audible, et la régénération est déterministe.
- **PySecDB / SecBench.JS converters reportés** au Sprint 08+ — CVEfixes (multi-langage) + VUDENC (Python) couvrent déjà les deux familles.

### Reporté

- **Converter PySecDB** ($H_2$ neutralisations, étiquetage humain) — utile pour H2 mais pas critique pour H1.
- **Converter SecBench.JS** (JS exploit-driven) — utile pour symétrie côté JS.
- **Converter ReposVul** (repository-level) — alternatif à CVEfixes côté repo-niveau.
- **Helper d'enrichissement MITRE** (`cwe_name` depuis le catalogue officiel) — actuellement on remplit avec `"Unspecified"` côté CVEfixes ; à raffiner si nécessaire.
- **Téléchargements réels** (CVEfixes Zenodo ~1 GB, VUDENC, OSV-DB bulk) — restent en stubs `if False:` dans la cellule N1, à activer manuellement en Colab.
- **Génération de `label=0` (négatifs)** — extraction de fichiers stables non-vulnérables des mêmes projets, à concevoir avant le sprint H1.

### Leçons apprises

- **Schéma typed avant converters, toujours** — S7.1 d'abord a évité que S7.2 et S7.3 soient écrits contre un schéma changeant ou flou. Le validator Pydantic a déjà détecté plusieurs incohérences subtiles aux tests (`label=2` rejeté, `cve_id` malformé, line range inversé).
- **Tester `if False:` cells avec `compile()`** — le test [test_notebooks_structure.py](v2/tests/test_notebooks_structure.py) a attrapé un bug réel à S6.3 (continuation shell `\` non strippée), il continue de payer en S7.5 où le code stub réel est plus dense que le pseudo-code.
- **Le build script commité simplifie tout** — au lieu de devoir re-saisir mentalement le contenu de 51 cellules en JSON, on édite un fichier Python lisible. Cette décision aurait dû être prise dès S6.3.
- **Mapping vuln_class → CWE doit citer MITRE explicitement** — un test paramétré sur les 7 classes VUDENC + comparaison stricte au nom canonique MITRE protège contre les drift à long terme (qq'un qui voudrait raccourcir `"OS Command Injection"` en `"Cmd Injection"` casserait des jointures cross-dataset).
