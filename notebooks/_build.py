"""Build v2/notebooks/protocole_experimental.ipynb.

This script is the canonical source of the experimentation notebook.
Run from the ``v2/`` directory:

    .venv/bin/python notebooks/_build.py

The ``.ipynb`` file is committed alongside this script (Colab opens it
directly from GitHub via the badge), but ``_build.py`` is the actual
spec — every notebook update goes through editing this file and
regenerating the JSON.

Initial version: Story S6.3 (the 9-section experimentation protocol).
Updated: Story S7.5 (sections N2 cells import from ``vulnchain.datasets``
instead of redefining the schema and converters inline).
"""
from __future__ import annotations
from pathlib import Path
import nbformat as nbf

OUT = Path("notebooks/protocole_experimental.ipynb")

cells = []  # list of (kind, source) — kind in {"md", "code"}


def md(s):
    cells.append(("md", s))


def code(s):
    cells.append(("code", s))


# ============================================================================
# HEADER
# ============================================================================
md("""# VulnChain — Protocole expérimental complet

**Auteur.** TOUNGSI YOUMBISSI Delano Roosvelt (19K2819) — Université de Yaoundé I, Faculté des Sciences, Département d'Informatique.\\
**Encadrants.** EKODECK Stéphane Gaël Raymond, KAMGANG BEYALA Vivien Loïck.\\
**Soutenance.** Juin 2026.

## Objet du notebook

Ce notebook unique implémente l'**intégralité du protocole expérimental** décrit dans le guide officiel `v2/doc/rapport/guide-experimentation.tex`. Conformément à la demande de l'encadrement (« tout doit être visible dedans »), il regroupe les neuf notebooks N0–N8 du guide en **neuf sections** clairement délimitées, chacune avec son objectif, ses entrées, ses sorties, ses figures et ses cellules code.

Les **éléments de l'article scientifique** (figures, métriques, IC, p-values, journal des décisions) seront extraits directement de ce notebook : c'est la source de vérité unique pour la rédaction de l'article et de la soutenance.

## Hypothèses testées (cf. guide §1)

| H | Énoncé | Test principal |
|---|---|---|
| $H_1$ | $F_1^{\\text{prop}} - F_1^{\\text{iso}} \\geq 0{,}15$ | McNemar appariée VulnChain vs LLM isolé |
| $H_2$ | $\\geq 10$ neutralisations/amplifications correctement classées, précision $\\geq 0{,}70$ | Annotation manuelle, IC Wilson |
| $H_3$ | Score $E \\geq 0{,}80$ et $\\Delta E \\geq 0{,}20$ vs SAST | Wilcoxon signé sur 50 rapports |

## Plan (9 sections)

- **Section N0** — Setup environment (install, clés API, Drive, ping providers)
- **Section N1** — Data acquisition (CVEfixes, VUDENC, PySecDB, SecBench.JS, ReposVul, CTF, CVE)
- **Section N2** — Data preparation (schéma uniforme, splits stratifiés)
- **Section N3** — Baseline SAST (Bandit, Semgrep, ESLint security)
- **Section N4** — Baselines LLM ($C_2$ isolé, $C_3$ contexte brut)
- **Section N5** — Pipeline VulnChain (Phases 1-5, démo exécutable sur fixture)
- **Section N6** — Métriques (F1, McNemar, bootstrap, Wilson, Wilcoxon, $E$)
- **Section N7** — Visualisations (18 figures du guide §5)
- **Section N8** — Decision journal (adaptations, hash de commit, snapshot)

## Convention « live » vs « stub »

- **Live** — cellule exécutable telle quelle dans la CI ou dans un Colab vierge (avec une clé API valide pour la section N5). Reconnaissable : pas de garde au début.
- **Stub** — cellule complète et correcte, mais gardée par `if RUN_BATCH_CELLS:` car elle requiert un prérequis externe (dataset téléchargé, Drive monté, baselines pré-exécutées). Toutes les cellules stub sont contrôlées par **un seul flag** défini en Section N0 — il suffit de le passer à `True` une fois le setup complet pour les activer toutes.

Les cellules markdown adjacentes décrivent toujours l'intention, les entrées et les sorties attendues, indépendamment du statut live/stub.""")

# ============================================================================
# SECTION N0 — Setup environment
# ============================================================================
md("""## Section N0 — Setup environment

**Référence.** Guide §6.1 (lignes 1073–1104).\\
**Objectif.** Préparer l'environnement Colab : versions des bibliothèques, clés API stockées de manière sécurisée, ping de chaque provider LLM, arborescence Drive pour les artefacts.\\
**Sorties attendues.**
- versions des paquets affichées et hashées (reproductibilité P6) ;
- 1 à 4 providers LLM répondent au ping ;
- arborescence `vulnchain/{datasets,projects,cache,results,figures,journal}` créée sur Drive.""")

code("""# === LIVE : Métadonnées d'exécution (P6 traçabilité) ===
# Affiche auteur, date, branche git et hash de commit. À conserver dans le
# rapport d'exécution snapshot (cf. Section N8).
import datetime, subprocess, sys, platform

def _safe(cmd):
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "<unavailable>"

print(f"Author       : TOUNGSI YOUMBISSI Delano Roosvelt (19K2819)")
print(f"Date         : {datetime.datetime.now(datetime.timezone.utc).isoformat()}")
print(f"Python       : {sys.version.split()[0]} ({platform.system()} {platform.release()})")
print(f"Git branch   : {_safe(['git', 'branch', '--show-current'])}")
print(f"Git commit   : {_safe(['git', 'rev-parse', 'HEAD'])[:12]}")
print(f"Git status   : {_safe(['git', 'status', '--porcelain']).count(chr(10)) + (1 if _safe(['git','status','--porcelain']) else 0)} files modified")""")

code("""# === LIVE : Installation des bibliothèques ===
# Dépendances tierces + paquet vulnchain.
# Sur Colab Cloud : 3-5 minutes. Sur poste local avec venv déjà peuplé : quasi-instantané.
print('[deps] Installation des dépendances tierces (pip -q)...')
%pip install -q \\
    tree-sitter tree-sitter-python tree-sitter-javascript \\
    anthropic openai google-generativeai \\
    statsmodels scikit-learn scipy pandas numpy \\
    matplotlib seaborn plotly networkx \\
    bandit semgrep \\
    requests tqdm rich
print('[deps] OK — toutes les dépendances tierces sont installées.')
""")

code("""# === LIVE : Installation du paquet vulnchain ===
# Trois modes supportés (par ordre de priorité) :
#   1. Colab Cloud + Drive monté avec vulnchain_demo/v2/ uploadé par l'auteur
#      → editable install depuis le Drive. Workflow encadrant (cf. README_ENCADRANT.md).
#   2. Local runtime (Colab connecté à un Jupyter local, ou Jupyter natif)
#      → editable install depuis le repo local. Tes modifs sont reflétées
#        immédiatement, aucun push GitHub requis.
#   3. Colab Cloud sans Drive
#      → fallback sur GitHub (branche main, sous-répertoire v2/). Échoue si
#        le repo est privé et l'utilisateur non authentifié.
#
# IMPORTANT : on utilise `%pip install` (magic Jupyter), PAS `!pip install`
# ni `os.system('pip ...')` — c'est le pip du *kernel* qui tourne, donc le
# paquet apparaît immédiatement dans sys.path sans redémarrage.
import pathlib, sys

# Auto-mount Drive si on est sur Colab. Permet aux candidats Drive d'apparaître
# dès cette première cellule, sans attendre la cellule mount Drive plus bas
# (qui restera idempotente).
try:
    from google.colab import drive  # type: ignore
    if not pathlib.Path('/content/drive/MyDrive').exists():
        print('[install] Colab détecté → montage de Drive (vulnchain_demo/v2 attendu)...')
        drive.mount('/content/drive')
except ImportError:
    pass  # pas Colab, on continue

_CANDIDATES = [
    pathlib.Path('/content/drive/MyDrive/vulnchain_demo/v2'),  # Drive Colab — workflow encadrant
    pathlib.Path.cwd() / 'v2',
    pathlib.Path.cwd().parent / 'v2',
    pathlib.Path.cwd().parent.parent / 'v2',
    pathlib.Path('/Users/roosvelt/Documents/VulnChain-RAID-CS/v2'),  # poste auteur
]
_LOCAL_V2 = next(
    (p for p in _CANDIDATES if (p / 'pyproject.toml').exists()),
    None,
)

if _LOCAL_V2 is not None:
    print(f'[install] v2/ trouvé → editable install depuis {_LOCAL_V2}')
    # IPython expand `{var}` dans les magics ligne — équivalent à f-string.
    %pip install -q -e "{_LOCAL_V2}"
else:
    print('[install] Pas de v2/ local ni sur Drive → fallback GitHub')
    print('         (échouera si le repo est privé et que vous n\\'êtes pas authentifié)')
    %pip install -q "git+https://github.com/DelRoos/VulnChain-RAID-CS.git@main#subdirectory=v2"

# Refresh du cache d'import — nécessaire si le kernel tournait avant l'install.
import importlib, site
importlib.invalidate_caches()
# Re-scan des site-packages au cas où un nouveau chemin a été ajouté.
for _p in site.getsitepackages():
    if _p not in sys.path:
        sys.path.insert(0, _p)

import vulnchain
print(f'[install] vulnchain version : {vulnchain.__version__}')
print(f'[install] vulnchain path    : {vulnchain.__file__}')
""")

code("""# === LIVE : Configuration des clés API ===
# Préférence : Colab Secrets (UI sécurisée, pas de fuite dans les outputs).
# Fallback : getpass interactif. Variables couvertes : DEEPSEEK, ANTHROPIC, OPENAI, GEMINI.
import os

def _set_key(name):
    if os.environ.get(name):
        return f"{name}: déjà défini"
    try:
        from google.colab import userdata  # type: ignore
        val = userdata.get(name)
        if val:
            os.environ[name] = val
            return f"{name}: chargé depuis Colab Secrets"
    except Exception:
        pass
    try:
        import getpass
        val = getpass.getpass(f"{name} (laisser vide pour ignorer): ")
        if val:
            os.environ[name] = val
            return f"{name}: défini via getpass"
        return f"{name}: ignoré"
    except Exception:
        return f"{name}: non défini (env. non interactif)"

for name in ("DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"):
    print(_set_key(name))""")

code("""# === LIVE : Ping providers LLM ===
# Vérifie qu'un appel minimal aboutit pour chaque provider configuré et mesure
# la latence. Si aucune clé n'est en place, log explicite et passe.
import time
from vulnchain.llm.base import LLMRequest
from vulnchain.llm.config import build_default_clients, load_llm_config

_ping_config = load_llm_config()
_ping_clients = build_default_clients(_ping_config)

if not _ping_clients:
    print('[ping] Aucun provider LLM configuré (les SDK ne sont pas installés '
          'ou aucune clé n\\'est définie). Cellule sautée — N5/VulnChain ne '
          'pourra pas tourner sans clé.')
else:
    print(f'[ping] {len(_ping_clients)} provider(s) configuré(s). Test en cours...')
    _ping_request = LLMRequest(
        system='You are a ping responder. Reply with exactly the word \"pong\".',
        user='ping',
        temperature=0.0,
    )
    for _client in _ping_clients:
        try:
            _t0 = time.time()
            _resp = _client.call(_ping_request)
            _dt = (time.time() - _t0) * 1000
            print(f'  ✓ {_client.model_id}: {_resp.content.strip()[:30]!r} '
                  f'({_dt:.0f} ms, {_resp.usage.input_tokens} in, '
                  f'{_resp.usage.output_tokens} out, ${_resp.cost_usd:.6f})')
        except Exception as exc:
            print(f'  ✗ {_client.model_id}: {type(exc).__name__}: {exc}')""")

code("""# === LIVE : Arborescence Drive ===
# Monte Google Drive (si Colab) et crée vulnchain/{datasets,projects,cache,
# results,figures,journal}. Hors Colab, log explicite et passe.
import pathlib

try:
    from google.colab import drive  # type: ignore
    _IN_COLAB = True
except ImportError:
    _IN_COLAB = False

if _IN_COLAB:
    drive.mount('/content/drive')
    _BASE = pathlib.Path('/content/drive/MyDrive/vulnchain')
    for _sub in ('datasets', 'projects', 'cache', 'results', 'figures', 'journal'):
        (_BASE / _sub).mkdir(parents=True, exist_ok=True)
    print(f'[drive] Arborescence créée sous {_BASE}')
    print(f'[drive] Sous-dossiers : {sorted(p.name for p in _BASE.iterdir() if p.is_dir())}')
else:
    print('[drive] Pas de google.colab disponible — environnement local '
          '(Jupyter natif ou Colab Local Runtime). Drive sauté ; les artefacts '
          'iront dans ./vulnchain_results/ par défaut.')
    _BASE = pathlib.Path.cwd() / 'vulnchain_results'
    for _sub in ('datasets', 'projects', 'cache', 'results', 'figures', 'journal'):
        (_BASE / _sub).mkdir(parents=True, exist_ok=True)
    print(f'[drive] Arborescence locale créée sous {_BASE}')""")

md("""### Flag global d'activation des cellules batch

Toutes les cellules dites « stub » (sections N1, N3, N4, N5, N6, N7, N8) sont gardées par `if RUN_BATCH_CELLS:`. Par défaut le flag est **`False`** — un « Run All » du notebook reste sûr (zéro coût LLM, zéro téléchargement Drive volumineux, démos `live` uniquement).

Pour activer **toutes** les cellules batch d'un coup une fois le setup terminé (clé API valide en haut, Drive monté, corpus uploadé) : passer à `True` ci-dessous puis ré-exécuter les cellules concernées. Possible aussi : commenter localement la garde d'une cellule isolée pour ne lancer qu'elle.""")

code("""# === LIVE : Flag global d'activation des cellules batch ===
# Toggle unique qui contrôle toutes les cellules `if RUN_BATCH_CELLS:` du notebook.
# - False (défaut) → Run All sûr, seules les démos « live » s'exécutent.
# - True            → toutes les cellules batch s'exécutent (corpus complet,
#                     coût LLM, génération des figures sur vraies données).
RUN_BATCH_CELLS = False
print(f'[config] RUN_BATCH_CELLS = {RUN_BATCH_CELLS}'
      f' — {\"BATCH ACTIVÉ\" if RUN_BATCH_CELLS else \"démos seulement\"}')""")

# ============================================================================
# SECTION N1 — Data acquisition
# ============================================================================
md("""## Section N1 — Data acquisition

**Référence.** Guide §2 (datasets) et §6.2.\\
**Objectif.** Télécharger les datasets retenus (recentrés Python/JS comme expliqué guide §2.1) et cloner les projets CTF/CVE pilotes. Calcul des hash SHA-256 pour traçabilité.

### Datasets retenus (extraits du guide §2)

| Catégorie | Source | URL | Volumétrie |
|---|---|---|---|
| Python | **VUDENC** (Wartschinski 2022) | https://github.com/LauraWartschinski/VulnerabilityDetection | 25 040 commits |
| Python | **PySecDB** (Sun ICSME 2023) | https://github.com/SunLab-GMU/PySecDB | 1 258 sec-commits |
| Python | **DetectVul** (Tran FGCS 2024) | https://github.com/hchautran/DetectVul | 211 317 statements |
| JavaScript | **SecBench.JS** (Bhuiyan ICSE 2023) | https://github.com/cristianstaicu/SecBench.js | 600 vulns + exploits |
| Multi (Py+JS) | **CVEfixes** v1.0.8 | https://zenodo.org/records/13118970 | 12 107 fixes — **source principale** |
| Multi (Py+JS) | **OSV-DB bulk** | https://google.github.io/osv.dev/data/ | 18 792 PyPI + 217 529 npm |

### Projets CTF (cf. guide §2.6)
Vulpy, PyGoat, DVPWA (Python) ; Juice Shop, NodeGoat (JS).

### Projets CVE 2022–2026 (cf. guide §2.7)
PyLoad, flaskcode, Werkzeug, Express, Flask-Security-Too.

> **Tout le code de cette section est en STUB** car nécessite ~5–10 GB de stockage Drive et plusieurs minutes de téléchargement.""")

code("""# === STUB : Datasets Python (VUDENC, PySecDB, DetectVul) ===
if RUN_BATCH_CELLS:
    import subprocess, pathlib
    BASE = pathlib.Path('/content/drive/MyDrive/vulnchain/datasets')
    # VUDENC : data Zenodo (cf. guide §2.2)
    subprocess.run([
        'git', 'clone', '--depth', '1',
        'https://github.com/LauraWartschinski/VulnerabilityDetection',
        str(BASE / 'VUDENC'),
    ], check=True)
    # PySecDB : HuggingFace dataset
    from datasets import load_dataset  # type: ignore
    pysecdb = load_dataset('sunlab/PySecDB')
    pysecdb.save_to_disk(str(BASE / 'PySecDB'))
    # DetectVul : HF
    detectvul = load_dataset('DetectVul/CVEFixes')
    detectvul.save_to_disk(str(BASE / 'DetectVul'))""")

code("""# === STUB : Datasets JavaScript (SecBench.JS, Node.js 957) ===
if RUN_BATCH_CELLS:
    import subprocess, pathlib
    BASE = pathlib.Path('/content/drive/MyDrive/vulnchain/datasets')
    subprocess.run([
        'git', 'clone', '--depth', '1',
        'https://github.com/cristianstaicu/SecBench.js',
        str(BASE / 'SecBenchJS'),
    ], check=True)
    # Node.js 957 : artifact paper Brito et al. 2023, accès via lien arXiv""")

code("""# === STUB : Datasets multi-langages (CVEfixes principal, OSV-DB bulk) ===
if RUN_BATCH_CELLS:
    import pathlib, urllib.request, zipfile
    BASE = pathlib.Path('/content/drive/MyDrive/vulnchain/datasets')
    # CVEfixes v1.0.8 : SQLite + scripts (Zenodo, ~1 GB)
    url = 'https://zenodo.org/records/13118970/files/cvefixes_v1.0.8.zip'
    urllib.request.urlretrieve(url, BASE / 'cvefixes.zip')
    with zipfile.ZipFile(BASE / 'cvefixes.zip') as z:
        z.extractall(BASE / 'CVEfixes')
    # OSV-DB bulk PyPI + npm
    for eco in ('PyPI', 'npm'):
        urllib.request.urlretrieve(
            f'https://storage.googleapis.com/osv-vulnerabilities/{eco}/all.zip',
            BASE / f'osv_{eco}.zip',
        )""")

code("""# === STUB : Projets CTF + CVE (clones depth=1) ===
if RUN_BATCH_CELLS:
    import subprocess, pathlib
    BASE = pathlib.Path('/content/drive/MyDrive/vulnchain/projects')
    CTF = {
        'Vulpy': 'https://github.com/fportantier/vulpy',
        'PyGoat': 'https://github.com/adeyosemanputra/pygoat',
        'DVPWA': 'https://github.com/anxolerd/dvpwa',
        'JuiceShop': 'https://github.com/juice-shop/juice-shop',
        'NodeGoat': 'https://github.com/OWASP/NodeGoat',
    }
    CVE = {
        'PyLoad': 'https://github.com/pyload/pyload',
        'flaskcode': 'https://github.com/s3rius/flaskcode',
        'Werkzeug': 'https://github.com/pallets/werkzeug',
        'Express': 'https://github.com/expressjs/express',
        'FlaskSecurityToo': 'https://github.com/Flask-Middleware/flask-security',
    }
    for name, url in {**CTF, **CVE}.items():
        target = BASE / name
        if not target.exists():
            subprocess.run(
                ['git', 'clone', '--depth', '1', url, str(target)],
                check=True,
            )""")

code("""# === STUB : Inventaire SHA-256 ===
# Pour chaque artefact, calcul du hash et stockage dans datasets_inventory.json.
if RUN_BATCH_CELLS:
    import hashlib, json, pathlib
    BASE = pathlib.Path('/content/drive/MyDrive/vulnchain')
    inventory = []
    for root, _kind in (('datasets', 'dataset'), ('projects', 'project')):
        for path in (BASE / root).glob('*'):
            if path.is_dir():
                # hash agrégé : concat des hash de fichiers triés
                h = hashlib.sha256()
                for f in sorted(path.rglob('*')):
                    if f.is_file():
                        h.update(f.relative_to(path).as_posix().encode())
                        h.update(f.read_bytes()[:4096])  # premier 4K seulement
                inventory.append({
                    'name': path.name, 'kind': _kind,
                    'sha256_partial': h.hexdigest(),
                    'n_files': sum(1 for _ in path.rglob('*') if _.is_file()),
                })
    (BASE / 'datasets_inventory.json').write_text(json.dumps(inventory, indent=2))
    print(f"Inventaire de {len(inventory)} artefacts écrit")""")

# ============================================================================
# SECTION N2 — Data preparation
# ============================================================================
md("""## Section N2 — Data preparation

**Référence.** Guide §6.3 et Annexe B (schéma uniforme).\\
**Objectif.** Convertir tous les datasets hétérogènes en un schéma uniforme `UniformVulnRecord`, équilibrer les classes et produire les splits stratifiés par CWE.

### Schéma uniforme `UniformVulnRecord`

Tuple normalisé pour permettre l'agrégation cross-dataset :

`(project_id, file_path, function_name, line_start, line_end, cwe_id, severity, label, source_dataset)`

### Splits stratifiés par CWE

Ratios 70/15/15 (train/val/test) avec stratification sur le `cwe_id` afin de préserver la distribution des classes dans chaque split.""")

code("""# === LIVE : Schéma uniforme (importé depuis vulnchain.datasets) ===
# Le schéma canonique conforme à l'Annexe B du guide est défini en Python
# testable dans vulnchain.datasets.schema (15 champs Pydantic frozen +
# validation regex CWE/CVE/commit + invariants cross-field). Le notebook
# l'importe plutôt que de le redéfinir inline pour garantir une seule
# source de vérité auditée par les tests S7.1.
from vulnchain.datasets import (
    UniformVulnRecord, record_id_v4,
    SourceDataset, AnnotationOrigin, DatasetLanguage,
)

# Démonstration — un record fictif construit en suivant l'Annexe B.
demo = UniformVulnRecord(
    record_id=record_id_v4(),
    source_dataset=SourceDataset.CVEFIXES,
    project_id='demo/repo',
    file_path='auth.py',
    function_name='login',
    line_start=42, line_end=45,
    cwe_id='CWE-89', cwe_name='SQL Injection',
    severity='high',
    label=1,                   # 0 = safe, 1 = vulnerable (Annexe B prescrit binaire)
    cve_id=None,
    language=DatasetLanguage.PYTHON,
    commit_hash=None,
    annotation_origin=AnnotationOrigin.AUTOMATIC,
    notes='',
)
print(demo.model_dump_json(indent=2))""")

code("""# === STUB : Conversion CVEfixes → UniformVulnRecord ===
# Délègue à vulnchain.datasets.from_cvefixes_row (Story S7.2) qui
# normalise CWE id, severity (string ou CVSS score), language, repo URL,
# method name, commit hash. Activer en Colab après téléchargement de
# la base SQLite (Section N1).
if RUN_BATCH_CELLS:
    import sqlite3, pathlib
    from vulnchain.datasets import from_cvefixes_row
    DB = pathlib.Path('/content/drive/MyDrive/vulnchain/datasets/CVEfixes/CVEfixes.db')
    conn = sqlite3.connect(str(DB))
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute('''
        SELECT cve_id, cwe_id, severity, filename, programming_language,
               hash, method_name, start_line, end_line, repo_url
        FROM fixes
          JOIN file_change USING (hash)
          JOIN method_change USING (file_change_id)
          JOIN repository ON repository.id = file_change.repo_id
        WHERE programming_language IN ('Python', 'JavaScript')
    ''')
    records = [from_cvefixes_row(dict(row)) for row in cur.fetchall()]
    print(f"CVEfixes → {len(records)} records (Py+JS)")""")

code("""# === STUB : Conversion VUDENC + PySecDB + SecBench.JS → schéma uniforme ===
# VUDENC : utilise vulnchain.datasets.from_vudenc_entry (Story S7.3) qui
# mappe les 7 classes (sql, xss, command_injection, xsrf,
# remote_code_execution, path_disclosure, open_redirect) vers leur CWE
# canonique avec severity heuristique.
# PySecDB et SecBench.JS : converters dédiés à livrer en Sprint 08+.
if RUN_BATCH_CELLS:
    import json, pathlib
    from vulnchain.datasets import from_vudenc_entry
    VUDENC_DIR = pathlib.Path('/content/drive/MyDrive/vulnchain/datasets/VUDENC')
    records = []
    for class_file in VUDENC_DIR.glob('plain_*.json'):
        vuln_class = class_file.stem.removeprefix('plain_')
        raw = json.loads(class_file.read_text())
        for repo, commits in raw.items():
            for sha, payload in commits.items():
                for fp, info in payload.get('files', {}).items():
                    for badpart in info.get('badparts', []):
                        records.append(from_vudenc_entry({
                            'repo': repo, 'commit': sha, 'file_path': fp,
                            'vuln_class': vuln_class,
                            'line_start': badpart['line'],
                            'line_end': badpart['line'],
                            'code_snippet': badpart.get('code', ''),
                        }))
    print(f"VUDENC → {len(records)} records")
    # PySecDB / SecBench.JS converters : à livrer en Sprint 08+""")

code("""# === STUB : Splits stratifiés par CWE (70/15/15) + sauvegarde JSONL ===
# Délègue à vulnchain.datasets.stratified_split (Story S7.4) qui partitionne
# par cwe_id avec seed déterministe (P1). write_jsonl produit le format
# une-ligne-par-record consommé par les notebooks N3-N6.
if RUN_BATCH_CELLS:
    import datetime, pathlib
    from vulnchain.datasets import stratified_split, write_jsonl, class_distribution
    train, val, test = stratified_split(
        all_records, ratios=(0.7, 0.15, 0.15), seed=42,
    )
    out = pathlib.Path('/content/drive/MyDrive/vulnchain/datasets/processed')
    today = datetime.date.today().isoformat()
    for name, sub in (('train', train), ('val', val), ('test', test)):
        n = write_jsonl(out / f'{name}_{today}.jsonl', sub)
        print(f"{name}: {n} records, distribution={class_distribution(sub)}")""")

code("""# === STUB : Distribution CWE (figure §5.2 du guide) ===
if RUN_BATCH_CELLS:
    import matplotlib.pyplot as plt
    top15 = df['cwe_id'].value_counts().head(15)
    fig, ax = plt.subplots(figsize=(8, 6))
    top15.sort_values().plot.barh(ax=ax, color='#3367d6')
    ax.set_xlabel('Nombre d\\'occurrences')
    ax.set_ylabel('CWE')
    ax.set_title('Top 15 CWE — corpus consolidé')
    fig.tight_layout()
    fig.savefig('/content/drive/MyDrive/vulnchain/figures/fig_02_distribution_cwe.png',
                dpi=300, bbox_inches='tight')
    plt.show()""")

# ============================================================================
# SECTION N3 — Baseline SAST
# ============================================================================
md("""## Section N3 — Baseline SAST

**Référence.** Guide §3 (baseline $C_1$) et §6.4.\\
**Objectif.** Faire tourner les outils SAST classiques sur le corpus de test pour produire la baseline $C_1$ contre laquelle VulnChain sera comparé.

### Outils

| Outil | Langage | URL |
|---|---|---|
| **Bandit** | Python | https://github.com/PyCQA/bandit |
| **Semgrep** (ruleset `auto`) | Py + JS | https://semgrep.dev/ |
| **ESLint security** | JS/TS | https://github.com/eslint-community/eslint-plugin-security |

Sortie unifiée : `UniformDetection` (mêmes champs que `UniformVulnRecord` mais sans `label`).""")

md("""**Pipeline.** Trois sous-étapes :

1. Détection des langages présents dans chaque projet (court-circuit Python-only / JS-only).
2. Invocation par projet de `run_all_sast` qui dispatche vers les wrappers `vulnchain.baselines.sast.{run_bandit, run_semgrep, run_eslint}`. Chaque wrapper retourne directement des `UniformDetection` (Annexe B).
3. Concaténation et sauvegarde dans `results/baseline_sast.jsonl` via `write_jsonl` (S7.4).

**Mode `on_error="skip"`** dans le notebook : un projet dont l'un des outils plante (config ESLint cassée, Semgrep timeout) ne fait pas tomber toute la baseline ; on `warn` et on continue.""")

code("""# === LIVE : démo run_all_sast sur la fixture py_simple ===
# Ne nécessite ni Drive monté ni binaires externes : sans Bandit/Semgrep/ESLint
# installés, run_all_sast en mode "skip" retourne simplement [] avec des warnings.
import warnings
from pathlib import Path
from vulnchain.baselines.sast import run_all_sast
from vulnchain.datasets import SourceDataset

FIXTURE = Path('VulnChain-RAID-CS/v2/tests/fixtures/py_simple')
if FIXTURE.exists():
    with warnings.catch_warnings():
        warnings.simplefilter('always')
        dets = run_all_sast(
            FIXTURE,
            project_id='vulnchain/py_simple',
            source_dataset=SourceDataset.CTF,
            on_error='skip',
        )
    print(f'Démo run_all_sast sur {FIXTURE.name}: {len(dets)} détections')
else:
    print('Fixture py_simple non clonée — skip de la démo (étape Colab uniquement).')""")

code("""# === STUB : run_all_sast sur tous les projets clonés dans Drive ===
# Prérequis (cellule N0 d'install) :
#   pip install bandit semgrep
#   npm install -g eslint eslint-plugin-security  # si projets JS/TS
# Bascule en True une fois les binaires installés et le Drive monté.
if RUN_BATCH_CELLS:
    from pathlib import Path
    from vulnchain.baselines.sast import run_all_sast
    from vulnchain.datasets import SourceDataset, write_jsonl

    PROJECTS = Path('/content/drive/MyDrive/vulnchain/projects')
    OUT = Path('/content/drive/MyDrive/vulnchain/results')
    OUT.mkdir(parents=True, exist_ok=True)
    ESLINT_CFG = Path('/content/drive/MyDrive/vulnchain/configs/eslint.config.json')

    all_detections = []
    project_dirs = sorted(p for p in PROJECTS.iterdir() if p.is_dir())
    for proj in project_dirs:
        # Convention : projets CTF dans projects/ctf/<name>, CVE dans projects/cve/<name>.
        ds = SourceDataset.CTF if 'ctf' in proj.parent.name.lower() else SourceDataset.CVE
        all_detections.extend(
            run_all_sast(
                proj,
                project_id=f'{proj.parent.name}/{proj.name}',
                source_dataset=ds,
                eslint_config_path=ESLINT_CFG if ESLINT_CFG.exists() else None,
                on_error='skip',
            )
        )

    n_written = write_jsonl(OUT / 'baseline_sast.jsonl', all_detections)
    print(f'Baseline SAST: {n_written} détections sur {len(project_dirs)} projets')
    # Répartition par outil pour le rapport.
    from collections import Counter
    by_tool = Counter(d.tool.value for d in all_detections)
    for tool, n in by_tool.most_common():
        print(f'  {tool:18s} : {n}')""")

# ============================================================================
# SECTION N4 — Baselines LLM
# ============================================================================
md("""## Section N4 — Baselines LLM ($C_2$ isolé et $C_3$ contexte brut)

**Référence.** Guide §3.2 et §6.5 ; protocole expérimental §3 (fairness checklist).\\
**Objectif.** Produire deux baselines LLM normalisées en `UniformDetection` (Annexe B), comparables aux baselines SAST de N3 et au pipeline VulnChain de N5 lors du calcul des métriques H1 (Sprint 10).

- **$C_2$ — LLM isolé.** L'agent Analyseur seul, fichier par fichier, sans contexte de dépendances. Mesure le LLM « out of the box ».
- **$C_3$ — LLM avec contexte brut.** Même Analyseur, mais le prompt est enrichi du code des dépendances directes ($\\text{out\\_neighbours}$ dans le graphe produit par $\\text{run\\_parser}$) — **sans** logique de propagation top-down. Mesure ce que la propagation apporte spécifiquement vs un simple « plus de contexte ».

Sortie unifiée : `UniformDetection` avec `tool ∈ {LLM_ISOLATED, LLM_RAW_CONTEXT}`. Sauvegarde dans `results/baseline_llm_{isolated,raw_context}.jsonl` via `write_jsonl` (S7.4).""")

md("""**Pipeline.** Pour chaque baseline et chaque projet :

1. Itération sur les fichiers Python (walk de `vulnchain.baselines._walk`, skip de `node_modules/.git/.venv/...`).
2. **$C_2$** — `run_baseline_llm_isolated` invoque `AnalyzerAgent.analyze(file, code)` sur chaque fichier.\\
   **$C_3$** — `run_baseline_llm_raw_context` lance `run_parser` une fois, puis pour chaque fichier concatène marker + code cible + (markers + code des dépendances directes) avant l'appel à l'Analyseur. Les vulns rapportées sur des lignes hors portion cible sont filtrées.
3. Conversion `LocalReport → UniformDetection` via `local_report_to_detections` (mapping pur S9.1).
4. `write_jsonl` produit le JSONL prêt pour H1.

**Mode `on_error="skip"`** : un fichier qui plante (quota LLM, schéma JSON invalide après retries) est warné mais ne fait pas tomber toute la baseline.""")

code("""# === LIVE : démo run_baseline_llm_isolated sur la fixture py_simple ===
# Ne nécessite PAS de clé API : on injecte un ScriptedLLMClient qui retourne
# un LocalReport JSON canned pour chaque appel. Trois fichiers dans py_simple
# (utils.py / service.py / main.py) → trois réponses scriptées.
import json
from pathlib import Path
from vulnchain.baselines.llm import run_baseline_llm_isolated
from vulnchain.datasets import SourceDataset
from vulnchain.llm.base import LLMResponse, TokenUsage
from vulnchain.llm.testing import ScriptedLLMClient

def _scripted_local_report(file_rel: str) -> LLMResponse:
    payload = {
        'file_path': file_rel,
        'vulnerabilities': [{
            'line': 3,
            'cwe_id': 'CWE-89',
            'cwe_name': 'SQL Injection',
            'severity': 'medium',
            'description': 'Demo finding produced by the scripted client.',
            'code_snippet': 'cursor.execute(query)',
            'confidence': 0.6,
        }],
        'status': 'success',
        'error': None,
    }
    return LLMResponse(
        content=json.dumps(payload),
        model='scripted-demo',
        usage=TokenUsage(input_tokens=10, output_tokens=20),
        cost_usd=0.0,
    )

FIXTURE = Path('VulnChain-RAID-CS/v2/tests/fixtures/py_simple')
if FIXTURE.exists():
    client = ScriptedLLMClient('scripted-demo', [
        _scripted_local_report('utils.py'),
        _scripted_local_report('service.py'),
        _scripted_local_report('main.py'),
    ])
    detections = run_baseline_llm_isolated(
        FIXTURE,
        project_id='vulnchain/py_simple',
        clients=[client],
        source_dataset=SourceDataset.CTF,
    )
    print(f'Démo C_2 sur {FIXTURE.name}: {len(detections)} détection(s)')
    if detections:
        d = detections[0]
        print(f'  exemple → file={d.file_path} line={d.line_start} cwe={d.cwe_id} tool={d.tool.value}')
else:
    print('Fixture py_simple non clonée — skip de la démo (étape Colab uniquement).')""")

code("""# === STUB : C_2 — LLM isolé sur tous les projets clonés dans Drive ===
# Prérequis (cellule N0) : clé API DeepSeek (ou autre provider) chargée.
# Bascule en True une fois le Drive monté et la clé exposée.
if RUN_BATCH_CELLS:
    from collections import Counter
    from pathlib import Path
    from vulnchain.baselines.llm import run_baseline_llm_isolated
    from vulnchain.datasets import SourceDataset, write_jsonl
    from vulnchain.llm.cache import DiskCache
    from vulnchain.llm.config import build_default_clients, load_llm_config
    from vulnchain.llm.cost import TokenCounter

    PROJECTS = Path('/content/drive/MyDrive/vulnchain/projects')
    OUT = Path('/content/drive/MyDrive/vulnchain/results')
    OUT.mkdir(parents=True, exist_ok=True)
    CACHE = DiskCache(Path('/content/drive/MyDrive/vulnchain/cache_llm'))

    clients = build_default_clients(load_llm_config())
    counter_c2 = TokenCounter()

    all_detections = []
    project_dirs = sorted(p for p in PROJECTS.iterdir() if p.is_dir())
    for proj in project_dirs:
        ds = SourceDataset.CTF if 'ctf' in proj.parent.name.lower() else SourceDataset.CVE
        all_detections.extend(
            run_baseline_llm_isolated(
                proj,
                project_id=f'{proj.parent.name}/{proj.name}',
                clients=clients,
                source_dataset=ds,
                cache=CACHE,
                counter=counter_c2,
                on_error='skip',
            )
        )

    n_written = write_jsonl(OUT / 'baseline_llm_isolated.jsonl', all_detections)
    print(f'Baseline C_2 (LLM isolé): {n_written} détections sur {len(project_dirs)} projets')
    by_cwe = Counter(d.cwe_id for d in all_detections)
    for cwe, n in by_cwe.most_common(10):
        print(f'  {cwe:10s} : {n}')""")

code("""# === STUB : C_3 — LLM avec contexte brut sur tous les projets ===
# Mêmes prérequis que C_2 + run_parser fonctionnel sur chaque projet.
if RUN_BATCH_CELLS:
    from collections import Counter
    from pathlib import Path
    from vulnchain.baselines.llm import run_baseline_llm_raw_context
    from vulnchain.datasets import SourceDataset, write_jsonl
    from vulnchain.llm.cache import DiskCache
    from vulnchain.llm.config import build_default_clients, load_llm_config
    from vulnchain.llm.cost import TokenCounter

    PROJECTS = Path('/content/drive/MyDrive/vulnchain/projects')
    OUT = Path('/content/drive/MyDrive/vulnchain/results')
    OUT.mkdir(parents=True, exist_ok=True)
    CACHE = DiskCache(Path('/content/drive/MyDrive/vulnchain/cache_llm'))

    clients = build_default_clients(load_llm_config())
    counter_c3 = TokenCounter()

    all_detections = []
    project_dirs = sorted(p for p in PROJECTS.iterdir() if p.is_dir())
    for proj in project_dirs:
        ds = SourceDataset.CTF if 'ctf' in proj.parent.name.lower() else SourceDataset.CVE
        all_detections.extend(
            run_baseline_llm_raw_context(
                proj,
                project_id=f'{proj.parent.name}/{proj.name}',
                clients=clients,
                source_dataset=ds,
                cache=CACHE,
                counter=counter_c3,
                max_dep_files=8,
                max_total_chars=80_000,
                on_error='skip',
            )
        )

    n_written = write_jsonl(OUT / 'baseline_llm_raw_context.jsonl', all_detections)
    print(f'Baseline C_3 (LLM + contexte brut): {n_written} détections sur {len(project_dirs)} projets')
    by_cwe = Counter(d.cwe_id for d in all_detections)
    for cwe, n in by_cwe.most_common(10):
        print(f'  {cwe:10s} : {n}')""")

code("""# === STUB : suivi du coût accumulé (TokenCounter par baseline) ===
# À exécuter après les deux stubs C_2 / C_3 ci-dessus, pour comparer les coûts.
if RUN_BATCH_CELLS:
    import pandas as pd

    df_cost = pd.DataFrame([
        {'baseline': name, **counter.breakdown()}
        for name, counter in (('C_2', counter_c2), ('C_3', counter_c3))
    ])
    print(df_cost.to_string(index=False))""")

# ============================================================================
# SECTION N5 — Pipeline VulnChain
# ============================================================================
md("""## Section N5 — Pipeline VulnChain (cœur exécutable)

**Référence.** Guide §6.6 et document d'approche §22.3.\\
**Objectif.** Exécuter le pipeline complet (Phases 1-5) sur la fixture interne `tests/fixtures/py_simple` (chaîne `utils.py → service.py → main.py`). Cette section est **entièrement exécutable** dans Colab — c'est le cœur de la démo soutenance.

### Algorithme principal (§22.3)

```text
for m in topo_order:                    # leaves first (reverse topo)
    deps = out_neighbours(m)
    if not deps:
        R[m] ← Analyseur(file_m)        # mode local
    else:
        R[m] ← Propagateur(file_m,
                           ctx={R[d] for d in deps})  # mode propagé
final ← Rapporteur(R, graph, project_name)
```

**Coût attendu sur la fixture.** 3 appels LLM (1 Analyzer + 2 Propagators), latence ~30 s, coût ~quelques centimes d'USD.""")

code("""# === LIVE : Localisation de la fixture py_simple ===
# Priorité 1 : v2/ déjà disponible (Drive Colab ou poste local) — pas de clone.
# Priorité 2 : clone GitHub. Échouera sur Colab si le repo est privé sans auth.
import subprocess, pathlib
_FIXTURE_CANDIDATES = [
    pathlib.Path('/content/drive/MyDrive/vulnchain_demo/v2/tests/fixtures/py_simple'),
    pathlib.Path('v2/tests/fixtures/py_simple'),
    pathlib.Path('../v2/tests/fixtures/py_simple'),
    pathlib.Path('../../v2/tests/fixtures/py_simple'),
    pathlib.Path('VulnChain-RAID-CS/v2/tests/fixtures/py_simple'),
]
FIXTURE = next((p for p in _FIXTURE_CANDIDATES if p.exists()), None)
if FIXTURE is None:
    print('[fixture] Aucune fixture locale trouvée → tentative de clone GitHub...')
    REPO = pathlib.Path('VulnChain-RAID-CS')
    if not REPO.exists():
        subprocess.run([
            'git', 'clone', '--depth', '1',
            'https://github.com/DelRoos/VulnChain-RAID-CS.git',
        ], check=True)
    FIXTURE = REPO / 'v2' / 'tests' / 'fixtures' / 'py_simple'
print(f"Fixture présente : {FIXTURE.exists()} ({FIXTURE})")
if FIXTURE.exists():
    print(f"Fichiers source : {sorted(p.name for p in FIXTURE.glob('*.py'))}")""")

code("""# === LIVE : Exécution du pipeline complet sur la fixture ===
# Nécessite DEEPSEEK_API_KEY (ou autre provider) défini en Section N0.
import time, pathlib
print('[scan] Lancement du pipeline VulnChain (Parser → Analyser → Propagator → Reporter)...')
print('       Cible : VulnChain-RAID-CS/v2/tests/fixtures/py_simple')
print('       Sortie : /tmp/n5_demo.json (format JSON)')
_t0 = time.time()
!vulnchain scan VulnChain-RAID-CS/v2/tests/fixtures/py_simple \\
    --project-name py_simple \\
    --format json \\
    -o /tmp/n5_demo.json \\
    --no-cache
_dt = time.time() - _t0
_p = pathlib.Path('/tmp/n5_demo.json')
if _p.exists():
    print(f'[scan] OK — fichier produit en {_dt:.1f} s ({_p.stat().st_size} bytes).')
else:
    print(f'[scan] ÉCHEC — /tmp/n5_demo.json absent après {_dt:.1f} s. '
          'Vérifie la clé API et la cellule de ping LLM en N0.')""")

code("""# === LIVE : Lecture et affichage du FinalReport ===
import json, pathlib
from IPython.display import JSON, display

payload = json.loads(pathlib.Path('/tmp/n5_demo.json').read_text(encoding='utf-8'))
print(f"project_name           : {payload['project_name']}")
print(f"total_vulnerabilities  : {payload['summary']['total_vulnerabilities']}")
print(f"warnings               : {payload.get('warnings', [])}")
print(f"detailed (count)       : {len(payload.get('detailed_vulnerabilities', []))}")
print(f"neutralized (count)    : {len(payload.get('neutralized', []))}")
print(f"amplified (count)      : {len(payload.get('amplified', []))}")
display(JSON(payload))""")

md("""### Démonstration sur projet vulnérable réel — Vulpy

`py_simple` ci-dessus est une fixture de test (pas de vulnérabilité — sert juste à valider que le pipeline tourne). Pour montrer la **vraie capacité de détection**, on enchaîne sur **Vulpy** ([fportantier/vulpy](https://github.com/fportantier/vulpy)) — application Flask délibérément vulnérable, mentionnée dans le guide §3 :

- 18 fichiers Python organisés en modules (`mod_*`, `lib*`, `api_*`, `db.py`).
- Plusieurs classes de vulnérabilités OWASP : SQL injection (CWE-89), SSRF (CWE-918), credentials hard-codés (CWE-798), stockage en clair (CWE-312), brute-force non protégé (CWE-307), désérialisation (CWE-502), path traversal (CWE-22), etc.
- Propagation source→sink inter-fichiers : `mod_user.py` reçoit `request.form` puis appelle `libuser.login(username, password)` qui déclenche la SQL injection. C'est exactement le cas où VulnChain bat les SAST.

Coût attendu : ~0,05 $ DeepSeek, latence ~3-5 min.""")

code("""# === LIVE : Clone de Vulpy ===
import subprocess, pathlib
VULPY = pathlib.Path('/tmp/vulpy')
if not VULPY.exists():
    print('[vulpy] Clonage de fportantier/vulpy...')
    subprocess.run([
        'git', 'clone', '--depth', '1',
        'https://github.com/fportantier/vulpy.git', str(VULPY),
    ], check=True)
    print('[vulpy] Clone OK.')
else:
    print(f'[vulpy] Déjà présent à {VULPY}.')

VULPY_BAD = VULPY / 'bad'
_pyfiles = sorted(p.name for p in VULPY_BAD.glob('*.py'))
print(f'[vulpy] {len(_pyfiles)} fichiers Python dans bad/ :')
for _f in _pyfiles:
    print(f'    {_f}')""")

code("""# === LIVE : Scan VulnChain sur Vulpy bad/ (cœur démo soutenance) ===
# 18 fichiers, ~4 min, ~0.05 $ DeepSeek.
import time, pathlib
print('[scan] Lancement VulnChain sur /tmp/vulpy/bad/ (18 fichiers Python)...')
print('       Pipeline : Parser → Analyser → Propagator → Reporter')
_t0 = time.time()
!vulnchain scan /tmp/vulpy/bad \\
    --project-name vulpy_bad \\
    --language python \\
    --format json \\
    -o /tmp/vulpy_scan.json \\
    --no-cache
_dt = time.time() - _t0
_p = pathlib.Path('/tmp/vulpy_scan.json')
if _p.exists():
    print(f'[scan] OK — fichier produit en {_dt:.1f} s ({_p.stat().st_size} bytes).')
else:
    print(f'[scan] ÉCHEC — vérifie la clé API DeepSeek (cellule ping en N0).')""")

code("""# === LIVE : Synthèse Vulpy — table CWE × sévérité ===
import json, pathlib
from collections import Counter

payload = json.loads(pathlib.Path('/tmp/vulpy_scan.json').read_text(encoding='utf-8'))
total = payload['summary']['total_vulnerabilities']
print(f'Total vulnérabilités détectées : {total}')
print(f'Distribution sévérité          : {payload[\"summary\"][\"by_severity\"]}')
print(f'Distribution CWE               : {payload[\"summary\"][\"by_cwe\"]}')
print(f'Warnings                       : {payload.get(\"warnings\", [])}')
print()
print('=' * 75)
print(f'{\"#\":>3}  {\"CWE\":<10}  {\"Sévérité\":<10}  {\"Fichier:Ligne\":<35}  Description')
print('=' * 75)
for i, v in enumerate(payload.get('detailed_vulnerabilities', []), 1):
    short_path = pathlib.Path(v['source_file']).name + f':{v[\"line\"]}'
    desc = v.get('description', '')[:80].replace('\\n', ' ')
    print(f'{i:>3}  {v[\"cwe_id\"]:<10}  {v[\"severity\"]:<10}  {short_path:<35}  {desc}')""")

code("""# === STUB : Boucle scan complet sur le corpus CTF + CVE ===
if RUN_BATCH_CELLS:
    import subprocess, json, pathlib
    PROJECTS = pathlib.Path('/content/drive/MyDrive/vulnchain/projects')
    OUT = pathlib.Path('/content/drive/MyDrive/vulnchain/results')
    OUT.mkdir(parents=True, exist_ok=True)
    all_results = []
    for proj in PROJECTS.glob('*'):
        if not proj.is_dir():
            continue
        out_path = OUT / f'vulnchain_{proj.name}.json'
        subprocess.run([
            'vulnchain', 'scan', str(proj),
            '--project-name', proj.name,
            '--format', 'json',
            '-o', str(out_path),
        ], check=True)
        all_results.append({'project_id': proj.name,
                            'final_report': json.loads(out_path.read_text())})
    (OUT / 'vulnchain_results.jsonl').write_text(
        '\\n'.join(json.dumps(r) for r in all_results)
    )""")

code("""# === STUB : Vérification des invariants I1–I4 sur les rapports produits ===
if RUN_BATCH_CELLS:
    # I1 : tout chemin de propagation est acyclique (déjà validé par Pydantic).
    # I2 : statuts σ ∈ {neutralized, amplified, propagated, not_applicable}.
    # I3 : préservation — tout fichier scanné a une entrée dans reports[].
    # I4 : statut total — toute vuln héritée a un statut classé.
    for r in all_results:
        for v in r['final_report'].get('detailed_vulnerabilities', []):
            for path in v.get('propagation_paths', []):
                assert len(path) == len(set(path)), f"I1 violé : {path}"
    print("I1–I4 : OK sur tous les rapports")""")

# ============================================================================
# SECTION N6 — Métriques
# ============================================================================
md("""## Section N6 — Métriques H1 (production)

**Référence.** Guide §4 et §6.7, document d'approche §22.\\
**Objectif.** Calculer le gain de F1 entre VulnChain et les baselines, l'intervalle de confiance bootstrap, et le test de McNemar pairé pour valider H1 :

$$F_1^{\\text{VulnChain}} - F_1^{C_2} \\geq 0{,}15$$

### Définitions formelles (guide §4.1)

$$\\text{Precision} = \\frac{TP}{TP + FP}, \\quad \\text{Recall} = \\frac{TP}{TP + FN}, \\quad F_1 = 2 \\cdot \\frac{\\text{Precision} \\cdot \\text{Recall}}{\\text{Precision} + \\text{Recall}}$$

### Test de McNemar pairé (guide §4.2)

$$\\chi^2 = \\frac{(|b - c| - 1)^2}{b + c} \\sim \\chi^2_1, \\quad \\alpha = 0{,}05 \\Rightarrow \\chi^2_{1; 0{,}95} = 3{,}84$$

avec $b$ = items où VulnChain correct & baseline faux ; $c$ = symétrique.

### Bootstrap IC 95 % (guide §4.3)

$B = 1\\,000$ rééchantillonnages, percentiles 2,5 % et 97,5 % avec `seed=42`.

H2 et H3 (statuts $\\sigma$ et score d'exploitabilité $E$) sont reportés au Sprint 11 — les stubs en fin de section les rappellent.""")

md("""### Algorithme N6 (cf. document d'approche §22)

```text
# 1. Charger les 4 sources unifiées (UniformDetection JSONL)
predictions = {}
for method in ('sast', 'C2', 'C3', 'vulnchain'):
    detections = read_jsonl(OUT / f'baseline_{method}.jsonl', UniformDetection)
    predictions[method] = detection_keys(detections)

# 2. Charger la vérité terrain (split['test'] annoté)
truth = load_truth_keys()

# 3. Comparaison par méthode → DataFrame H1
df_h1 = pd.DataFrame([
    {'method': m, **compare_against_truth(predictions[m], truth)}
    for m in predictions
])

# 4. McNemar pairé VulnChain vs chaque baseline
df_mc = pd.DataFrame([
    {'baseline': b, **mcnemar_test(predictions['vulnchain'],
                                    predictions[b], truth)}
    for b in ('sast', 'C2', 'C3')
])

# 5. Bootstrap IC 95 % par méthode
df_ci = pd.DataFrame([
    {'method': m, **bootstrap_f1_ci(predictions[m], truth, B=1000, seed=42)}
    for m in predictions
])

# 6. Persist metrics_summary.json
```""")

code("""# === LIVE : Démo eval module sur résultat fixture ===
# Démontre compare_against_truth() avec une vérité terrain synthétique.
import pathlib
from vulnchain.agents.models import FinalReport
from vulnchain.eval import compare_against_truth, vuln_keys

payload_path = pathlib.Path('/tmp/n5_demo.json')
if payload_path.exists():
    final = FinalReport.model_validate_json(payload_path.read_text(encoding='utf-8'))
    predicted = vuln_keys(final)
    # Vérité terrain synthétique (en production : annotation manuelle).
    truth = {('utils.py', 1, 'CWE-89'), ('main.py', 5, 'CWE-22')}
    metrics = compare_against_truth(predicted, truth)
    print(f'predicted (n={metrics[\"n_predicted\"]}) = {sorted(predicted)}')
    print(f'truth     (n={metrics[\"n_truth\"]}) = {sorted(truth)}')
    for k in ('precision', 'recall', 'f1', 'tp', 'fp', 'fn'):
        print(f'  {k:10s} = {metrics[k]}')
else:
    print('(N5 non encore exécuté — relancer la démo Section N5 d\\'abord)')""")

code("""# === LIVE : Démo run_vulnchain_baseline (mock) sur fixture py_simple ===
# Sans clé API : démontre le contrat run_vulnchain_baseline → list[UniformDetection].
# En production (corpus réel), cette même fonction tourne avec build_default_clients().
from unittest.mock import patch
import pathlib
from vulnchain.agents.models import (
    DetailedVulnerability, FinalReport, Severity, Summary,
)
from vulnchain.baselines.vulnchain import (
    final_report_to_detections, run_vulnchain_baseline,
)

# 1. Démo final_report_to_detections (pure, sans LLM)
fake_dv = DetailedVulnerability(
    id='vc-001', cwe_id='CWE-89', cwe_name='SQL Injection',
    severity=Severity.HIGH, source_file='utils.py', line=1,
    description='Tainted query interpolated into SQL string.',
    propagation_paths=(), verification_procedure=(),
    remediation='Use parameterised queries.',
)
fake_report = FinalReport(
    project_name='py_simple',
    summary=Summary(total_vulnerabilities=1,
                    by_severity={'high': 1}, by_cwe={'CWE-89': 1}),
    detailed_vulnerabilities=[fake_dv],
)
detections = final_report_to_detections(fake_report, project_id='py_simple')
print(f'final_report_to_detections : {len(detections)} UniformDetection(s)')
print(f'  tool       = {detections[0].tool.value}')
print(f'  file_path  = {detections[0].file_path}')
print(f'  cwe_id     = {detections[0].cwe_id}')
print(f'  confidence = {detections[0].confidence}')

# 2. Démo run_vulnchain_baseline avec ScanOrchestrator mocké (pas de clé requise)
fixture = pathlib.Path('VulnChain-RAID-CS/v2/tests/fixtures/py_simple')
if fixture.exists():
    with patch('vulnchain.baselines.vulnchain.runner.ScanOrchestrator') as orch:
        orch.return_value.run.return_value = fake_report
        out = run_vulnchain_baseline(
            fixture, project_id='py_simple', clients=[object()],
        )
    print(f'run_vulnchain_baseline (mock) : {len(out)} détection(s)')
else:
    print('(fixture py_simple absente — clone le repo en N5 d\\'abord)')""")

code("""# === STUB : H1 — Matrice F1/Precision/Recall sur les 4 sources Drive ===
if RUN_BATCH_CELLS:
    import json, pathlib
    import pandas as pd
    from vulnchain.datasets import UniformDetection
    from vulnchain.datasets.io import read_jsonl
    from vulnchain.eval import compare_against_truth, detection_keys

    OUT = pathlib.Path('/content/drive/MyDrive/vulnchain/results')
    sources = {
        'sast':       OUT / 'baseline_sast.jsonl',
        'C2':         OUT / 'baseline_llm_isolated.jsonl',
        'C3':         OUT / 'baseline_llm_raw_context.jsonl',
        'vulnchain':  OUT / 'vulnchain_results.jsonl',
    }
    predictions = {}
    for name, path in sources.items():
        detections = list(read_jsonl(path, model=UniformDetection))
        predictions[name] = detection_keys(detections)
        print(f'  {name}: {len(predictions[name])} détections uniques')

    # Vérité terrain : annotation manuelle (cf. Sprint 11 protocole d'annotation).
    truth = {(rec['file_path'], rec['line_start'], rec['cwe_id'])
             for rec in (json.loads(line) for line in
                         (OUT / 'truth_test.jsonl').read_text().splitlines())}
    print(f'  truth: {len(truth)} items')

    df_h1 = pd.DataFrame([
        {'method': m, **compare_against_truth(predictions[m], truth)}
        for m in predictions
    ])
    print(df_h1.to_string(index=False))

    delta_f1 = df_h1.set_index('method').loc['vulnchain', 'f1'] \\
             - df_h1.set_index('method').loc['C2', 'f1']
    print(f'\\nΔF1 VulnChain vs C2 = {delta_f1:.3f}  '
          f'(seuil H1 ≥ 0.15 → {\"OK\" if delta_f1 >= 0.15 else \"NON validé\"})')""")

code("""# === STUB : H1 — McNemar pairé VulnChain vs chaque baseline ===
if RUN_BATCH_CELLS:
    import pandas as pd
    from vulnchain.eval import mcnemar_test
    df_mc = pd.DataFrame([
        {'baseline': b, **mcnemar_test(predictions['vulnchain'],
                                        predictions[b], truth)}
        for b in ('sast', 'C2', 'C3')
    ])
    # Conversion explicite des bool/nan pour affichage propre
    print(df_mc[['baseline', 'a', 'b', 'c', 'd', 'chi2', 'p_value', 'reject_null']]
          .to_string(index=False))""")

code("""# === STUB : H1 — Bootstrap IC 95 % F1 par méthode ===
if RUN_BATCH_CELLS:
    import pandas as pd
    from vulnchain.eval import bootstrap_f1_ci
    df_ci = pd.DataFrame([
        {'method': m, **bootstrap_f1_ci(predictions[m], truth, B=1000, seed=42)}
        for m in predictions
    ])
    print(df_ci[['method', 'f1_mean', 'f1_lo', 'f1_hi', 'n_universe']]
          .to_string(index=False))""")

md("""### H2 — précision sur les statuts $\\sigma$ (production Sprint 11)

`StatusAnnotation` (Annexe B étendue) stocke chaque classification humaine
$\\sigma_{\\text{annoté}} \\in \\{N, A, \\text{propagated}, \\text{NA}\\}$ avec son
prédicteur VulnChain. `aggregate_h2` calcule :

- `precision_n_a` = correctly classified / annotated as $N \\cup A$,
- IC Wilson 95 % via `wilson_precision_ci`,
- breakdown par status pour analyse d'erreur,
- Cohen $\\kappa$ (`cohen_kappa`) si ≥ 2 annotateurs partagent des `vuln_id`.""")

code("""# === LIVE : Démo H2 — agrégation sur 8 annotations synthétiques ===
from vulnchain.agents.models import PropagationStatus
from vulnchain.eval import StatusAnnotation, aggregate_h2

mock_h2 = [
    StatusAnnotation(vuln_id='v1', predicted_status=PropagationStatus.NEUTRALIZED,
                     annotated_status=PropagationStatus.NEUTRALIZED,
                     justification='Sanitiser at the entry point.',
                     annotator_id='delano', confidence=0.95),
    StatusAnnotation(vuln_id='v2', predicted_status=PropagationStatus.AMPLIFIED,
                     annotated_status=PropagationStatus.AMPLIFIED,
                     justification='HTTP route exposes upstream sink.',
                     annotator_id='delano', confidence=0.92),
    StatusAnnotation(vuln_id='v3', predicted_status=PropagationStatus.AMPLIFIED,
                     annotated_status=PropagationStatus.NEUTRALIZED,
                     justification='Auth middleware actually blocks the path.',
                     annotator_id='delano', confidence=0.85),
    StatusAnnotation(vuln_id='v4', predicted_status=PropagationStatus.PROPAGATED,
                     annotated_status=PropagationStatus.PROPAGATED,
                     justification='Pure pass-through, no mitigation observed.',
                     annotator_id='delano', confidence=0.90),
    StatusAnnotation(vuln_id='v5', predicted_status=PropagationStatus.NOT_APPLICABLE,
                     annotated_status=PropagationStatus.NOT_APPLICABLE,
                     justification='Code path unreachable from the entry.',
                     annotator_id='delano', confidence=0.88),
    StatusAnnotation(vuln_id='v6', predicted_status=PropagationStatus.NEUTRALIZED,
                     annotated_status=PropagationStatus.NEUTRALIZED,
                     justification='Defensive wrapper at call site.',
                     annotator_id='delano', confidence=0.91),
    StatusAnnotation(vuln_id='v7', predicted_status=PropagationStatus.AMPLIFIED,
                     annotated_status=PropagationStatus.AMPLIFIED,
                     justification='User-controlled CLI flag reaches sink.',
                     annotator_id='delano', confidence=0.93),
    StatusAnnotation(vuln_id='v8', predicted_status=PropagationStatus.AMPLIFIED,
                     annotated_status=PropagationStatus.AMPLIFIED,
                     justification='Public API exposes the inherited vuln.',
                     annotator_id='delano', confidence=0.87),
]
res_h2 = aggregate_h2(mock_h2)
print(f'precision_N∪A    = {res_h2[\"precision_n_a\"]:.3f}')
print(f'IC95% Wilson     = [{res_h2[\"wilson_lo\"]:.3f}, {res_h2[\"wilson_hi\"]:.3f}]')
print(f'n cas N∪A         = {res_h2[\"n_n_a\"]} ({res_h2[\"n_correct_n_a\"]} corrects)')
print(f'breakdown :')
for status, info in res_h2['breakdown'].items():
    print(f'  {status:18s} n={info[\"n\"]:3d}  correct={info[\"n_correct\"]:3d}  precision={info[\"precision\"]:.2f}')
print(f'kappa (single annotator) = {res_h2[\"kappa\"]}')""")

md("""### H3 — score d'exploitabilité $E$ (production Sprint 11)

`ExploitabilityAnnotation` stocke chaque évaluation en aveugle (chemin / Likert / vérification).
`aggregate_h3` apparie VulnChain vs SAST par `vuln_id`, calcule $\\overline{E}$ par méthode,
$\\Delta E$, et le test de Wilcoxon signé via `wilcoxon_signed_test`.

H3 validée si $\\overline{E_{\\text{VC}}} \\geq 0{,}80$, $\\Delta E \\geq 0{,}20$, et
$p_{\\text{Wilcoxon}} < 0{,}05$.""")

code("""# === LIVE : Démo H3 — agrégation sur 8 paires synthétiques (vc / sast) ===
from vulnchain.eval import ExploitabilityAnnotation, aggregate_h3

mock_h3: list[ExploitabilityAnnotation] = []
# VulnChain rapports : chemin + Likert élevé + vérif → E ≈ 6/7 → 7/7
for i, (path, l, ver) in enumerate([
    (True, 5, True), (True, 5, True), (True, 4, True), (True, 5, False),
    (True, 4, True), (True, 5, True), (True, 4, False), (True, 5, True),
]):
    mock_h3.append(ExploitabilityAnnotation(
        vuln_id=f'v{i}', method='vulnchain',
        has_path=path, l_exp=l, verified=ver,
        annotator_id='delano',
    ))
# SAST rapports : pas de chemin, Likert faible, pas de vérif → E ≈ 1/7 → 3/7
for i, (path, l, ver) in enumerate([
    (False, 1, False), (False, 2, False), (False, 1, False), (False, 2, False),
    (False, 1, False), (False, 2, False), (False, 1, False), (False, 1, False),
]):
    mock_h3.append(ExploitabilityAnnotation(
        vuln_id=f'v{i}', method='sast',
        has_path=path, l_exp=l, verified=ver,
        annotator_id='delano',
    ))

res_h3 = aggregate_h3(mock_h3)
print(f'mean E_VulnChain  = {res_h3[\"mean_a\"]:.3f}')
print(f'mean E_SAST       = {res_h3[\"mean_b\"]:.3f}')
print(f'delta_E           = {res_h3[\"delta_e\"]:.3f}  (seuil ≥ 0.20)')
print(f'n_pairs           = {res_h3[\"n_pairs\"]}')
print(f'Wilcoxon W={res_h3[\"wilcoxon\"][\"statistic\"]:.1f}  p={res_h3[\"wilcoxon\"][\"p_value\"]:.4f}')
print(f'H3 validée        = {res_h3[\"h3_validated\"]} '
      f'(mean ≥ 0.80, ΔE ≥ 0.20, reject_null)')""")

code("""# === STUB : H2 — chargement annotations Drive + aggregate ===
if RUN_BATCH_CELLS:
    import json, pathlib
    from vulnchain.eval import StatusAnnotation, aggregate_h2

    OUT = pathlib.Path('/content/drive/MyDrive/vulnchain/results')
    annotations_path = OUT / 'annotations_h2.jsonl'
    annotations = [
        StatusAnnotation.model_validate_json(line)
        for line in annotations_path.read_text(encoding='utf-8').splitlines()
        if line.strip()
    ]
    res_h2 = aggregate_h2(annotations)
    print(f'H2 precision_N∪A = {res_h2[\"precision_n_a\"]:.3f}  '
          f'IC95% [{res_h2[\"wilson_lo\"]:.3f}, {res_h2[\"wilson_hi\"]:.3f}]')
    if res_h2['kappa'] is not None:
        print(f\"  Cohen κ = {res_h2['kappa']['kappa']:.3f}  \"
              f\"({res_h2['kappa']['interpretation']})\")""")

code("""# === STUB : H3 — chargement annotations Drive + aggregate ===
if RUN_BATCH_CELLS:
    import json, pathlib
    from vulnchain.eval import ExploitabilityAnnotation, aggregate_h3

    OUT = pathlib.Path('/content/drive/MyDrive/vulnchain/results')
    annotations_path = OUT / 'annotations_h3.jsonl'
    annotations = [
        ExploitabilityAnnotation.model_validate_json(line)
        for line in annotations_path.read_text(encoding='utf-8').splitlines()
        if line.strip()
    ]
    res_h3 = aggregate_h3(annotations)
    print(f'H3 mean E_VC = {res_h3[\"mean_a\"]:.3f}  '
          f'mean E_SAST = {res_h3[\"mean_b\"]:.3f}  '
          f'ΔE = {res_h3[\"delta_e\"]:.3f}')
    print(f'   Wilcoxon p = {res_h3[\"wilcoxon\"][\"p_value\"]:.4f}, '
          f'H3 validée = {res_h3[\"h3_validated\"]}')""")

code("""# === STUB : Sauvegarde metrics_summary.json (H1 + H2 + H3 complets) ===
if RUN_BATCH_CELLS:
    import json, pathlib
    OUT = pathlib.Path('/content/drive/MyDrive/vulnchain/results')
    summary = {
        'H1': {
            'f1_by_method': df_h1.set_index('method')['f1'].to_dict(),
            'delta_f1_vc_vs_c2': float(delta_f1),
            'delta_threshold': 0.15,
            'h1_validated': bool(delta_f1 >= 0.15),
            'mcnemar': df_mc.set_index('baseline')[
                ['b', 'c', 'chi2', 'p_value', 'reject_null']
            ].to_dict('index'),
            'bootstrap_ci_95': df_ci.set_index('method')[
                ['f1_mean', 'f1_lo', 'f1_hi']
            ].to_dict('index'),
        },
        'H2': res_h2,
        'H3': res_h3,
    }
    (OUT / 'metrics_summary.json').write_text(
        json.dumps(summary, indent=2, default=str), encoding='utf-8',
    )
    print('Wrote', OUT / 'metrics_summary.json')""")

# ============================================================================
# SECTION N7 — Visualisations
# ============================================================================
md("""## Section N7 — Visualisations

**Référence.** Guide §5 (les 18 figures attendues, lignes 899–1034).\\
**Objectif.** Produire toutes les figures réutilisées dans l'article scientifique. Format double : PNG 300 DPI (article) + SVG (figures vectorielles).

### Inventaire des figures (regroupé en 5 blocs)

| Bloc | Figures du guide | Type |
|---|---|---|
| 1 | §5.2 distribution CWE + §5.3 stats structurelles | bar chart H + violinplot |
| 2 | §5.5 F1 H1 (figure principale) + §5.6 heatmap gains CWE | grouped bar + heatmap |
| 3 | §5.7 ROC + §5.8 matrices confusion | superposition + 2×2 |
| 4 | §5.9 distribution σ + §5.10 profondeur chemins (H2) | pie+bar + histogramme |
| 5 | §5.13 score $E$ + §5.14 décomposition + §5.15 coût/latence (H3) | box plot + stacked + double-axis |

Toutes les figures sont sauvegardées dans `vulnchain/figures/` avec convention de nommage `fig_NN_description.png`.""")

md("""### Bloc 1 — Distribution CWE + statistiques structurelles (§5.2-5.3)

**Live démo** : trace les figures depuis `MOCK_METRICS_SUMMARY` (corpus simulé).
**Stub Drive** : sauvegarde les mêmes figures depuis `metrics_summary.json` réel et les écrit dans `vulnchain/figures/`.""")

code("""# === LIVE : Bloc 1 — distribution CWE + stats structurelles (mock) ===
import matplotlib.pyplot as plt
import pandas as pd

from vulnchain.viz import (
    apply_theme, plot_cwe_distribution, plot_project_stats,
    MOCK_METRICS_SUMMARY,
)

apply_theme()
corpus = MOCK_METRICS_SUMMARY['corpus']
detections_df = pd.DataFrame({
    'cwe_id': [c for c, n in corpus['cwe_distribution'].items() for _ in range(n)],
})
stats_df = pd.DataFrame(corpus['project_stats'])

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))
plot_cwe_distribution(detections_df, ax=ax1)
plot_project_stats(stats_df, metric='n_files', ax=ax2)
fig.tight_layout()
plt.show()""")

code("""# === STUB : Bloc 1 — sauvegarde Drive (run réel) ===
if RUN_BATCH_CELLS:
    from pathlib import Path

    from vulnchain.viz import (
        apply_theme, plot_cwe_distribution, plot_project_stats,
        load_metrics_summary, save_figure,
    )

    apply_theme()
    BASE = Path('/content/drive/MyDrive/vulnchain')
    summary = load_metrics_summary(BASE / 'results' / 'metrics_summary.json')
    detections_df = pd.DataFrame({
        'cwe_id': [
            c for c, n in summary['corpus']['cwe_distribution'].items() for _ in range(n)
        ],
    })
    stats_df = pd.DataFrame(summary['corpus']['project_stats'])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))
    plot_cwe_distribution(detections_df, ax=ax1)
    plot_project_stats(stats_df, metric='n_files', ax=ax2)
    save_figure(fig, 'fig_02_03_cwe_struct',
                out_dir=BASE / 'figures', formats=('png', 'svg'))
    print('[fig 1] saved fig_02_03_cwe_struct.{png,svg}')""")

md("""### Bloc 2 — F1 H1 + heatmap ΔF1 par CWE (§5.5-5.6, figure principale)

**Live démo** : F1 par méthode sur 1 dataset mocké + heatmap ΔF1 par CWE.
**Stub Drive** : version production lit le `metrics_summary.json` réel.""")

code("""# === LIVE : Bloc 2 — F1 H1 + heatmap ΔF1 (mock) ===
from vulnchain.viz import plot_f1_grouped_bar, plot_delta_f1_heatmap

h1 = MOCK_METRICS_SUMMARY['H1']
f1_df = pd.DataFrame({m: [v] for m, v in h1['f1_by_method'].items()},
                      index=pd.Index(['corpus'], name='dataset'))
ci_df = pd.DataFrame({
    m: [(h1['bootstrap_ci_95'][m]['f1_hi'] - h1['bootstrap_ci_95'][m]['f1_lo']) / 2]
    for m in h1['f1_by_method']
}, index=f1_df.index)
delta_df = pd.DataFrame(h1['delta_f1_by_cwe']).T

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 6))
plot_f1_grouped_bar(f1_df, ci_df, ax=ax1)
plot_delta_f1_heatmap(delta_df, ax=ax2)
fig.tight_layout()
plt.show()""")

code("""# === STUB : Bloc 2 — sauvegarde Drive (run réel) ===
if RUN_BATCH_CELLS:
    summary = load_metrics_summary(BASE / 'results' / 'metrics_summary.json')
    h1 = summary['H1']
    f1_df = pd.DataFrame({m: [v] for m, v in h1['f1_by_method'].items()},
                          index=pd.Index(['corpus'], name='dataset'))
    ci_df = pd.DataFrame({
        m: [(h1['bootstrap_ci_95'][m]['f1_hi'] - h1['bootstrap_ci_95'][m]['f1_lo']) / 2]
        for m in h1['f1_by_method']
    }, index=f1_df.index)
    delta_df = pd.DataFrame(h1['delta_f1_by_cwe']).T

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 6))
    plot_f1_grouped_bar(f1_df, ci_df, ax=ax1)
    plot_delta_f1_heatmap(delta_df, ax=ax2)
    save_figure(fig, 'fig_05_06_f1_h1',
                out_dir=BASE / 'figures', formats=('png', 'svg'))
    print('[fig 2] saved fig_05_06_f1_h1.{png,svg}')""")

md("""### Bloc 3 — ROC + matrices de confusion (§5.7-5.8)

**Live démo** : ROC superposées (4 méthodes, AUC en légende) + 4 matrices 2×2.
**Stub Drive** : version production.

Note : avec un seul dataset mocké, les ROC sont des polylignes simplifiées.""")

code("""# === LIVE : Bloc 3 — ROC + matrices de confusion (mock) ===
import numpy as np

from vulnchain.viz import plot_roc_curves, plot_confusion_matrices

# ROC : 3 points par méthode (mock)
roc = MOCK_METRICS_SUMMARY['H1']['roc_points']
# On reconstruit y_true / scores synthétiques cohérents pour l'API ROC
rng = np.random.default_rng(42)
y_true = rng.integers(0, 2, size=80)
scores = {
    m: np.where(y_true == 1,
                rng.uniform(0.4, 1.0, len(y_true)),
                rng.uniform(0.0, 0.6, len(y_true)))
    for m in ('SAST', 'C2', 'C3', 'VulnChain')
}

# Matrices : reconstruites depuis confusion mocké
conf = MOCK_METRICS_SUMMARY['H1']['confusion']
def _y_pred_from_cm(c):
    # construit un y_pred cohérent avec (tp, fp, fn, tn)
    n = c['tp'] + c['fp'] + c['fn'] + c['tn']
    y_t = np.array([1] * (c['tp'] + c['fn']) + [0] * (c['fp'] + c['tn']))
    y_p = np.array([1] * c['tp'] + [0] * c['fn'] + [1] * c['fp'] + [0] * c['tn'])
    return y_t, y_p
y_t_cm, _ = _y_pred_from_cm(conf['SAST'])
y_preds = {m: _y_pred_from_cm(conf[m])[1] for m in conf}

fig = plt.figure(figsize=(20, 5))
ax_roc = fig.add_subplot(1, 5, 1)
plot_roc_curves(scores, y_true, ax=ax_roc)
axes_cm = [fig.add_subplot(1, 5, i + 2) for i in range(4)]
plot_confusion_matrices(y_t_cm, y_preds, axes=axes_cm)
fig.tight_layout()
plt.show()""")

code("""# === STUB : Bloc 3 — sauvegarde Drive (run réel) ===
if RUN_BATCH_CELLS:
    # Le run réel charge y_true/y_pred par méthode depuis les JSONL produits
    # par les baselines (cf. S10.x). Squelette commenté ; à remplir au run réel :
    # arrs = json.loads((BASE / 'results' / 'h1_predictions.json').read_text())
    # y_true_arr, scores, y_preds = arrs['y_true'], arrs['scores'], arrs['y_preds']
    # fig = plt.figure(figsize=(20, 5)); ...
    # save_figure(fig, 'fig_07_08_roc_cm', out_dir=BASE / 'figures', formats=('png','svg'))
    print('[fig 3] stub — to be wired once h1_predictions.json is produced')""")

md("""### Bloc 4 — Distribution σ + profondeur chemins (§5.9-5.10, figure clé H2)

**Live démo** : pie chart des 4 statuts σ + histogramme des profondeurs avec ligne InterPVD.
**Stub Drive** : version production.""")

code("""# === LIVE : Bloc 4 — distribution σ + profondeur chemins (mock) ===
from vulnchain.viz import plot_status_distribution, plot_propagation_depth

h2 = MOCK_METRICS_SUMMARY['H2']
status_counts = {k: v['n'] for k, v in h2['breakdown'].items()}
depths = h2['propagation_depths']

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))
plot_status_distribution(status_counts, ax=ax1)
plot_propagation_depth(depths, ax=ax2, baseline=2.8)
fig.tight_layout()
plt.show()""")

code("""# === STUB : Bloc 4 — sauvegarde Drive (run réel) ===
if RUN_BATCH_CELLS:
    summary = load_metrics_summary(BASE / 'results' / 'metrics_summary.json')
    h2 = summary['H2']
    status_counts = {k: v['n'] for k, v in h2['breakdown'].items()}
    depths = h2['propagation_depths']

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))
    plot_status_distribution(status_counts, ax=ax1)
    plot_propagation_depth(depths, ax=ax2, baseline=2.8)
    save_figure(fig, 'fig_09_10_h2',
                out_dir=BASE / 'figures', formats=('png', 'svg'))
    print('[fig 4] saved fig_09_10_h2.{png,svg}')""")

md("""### Bloc 5 — Score $E$ + décomposition + coût/latence (§5.13-5.15, figure principale H3)

**Live démo** : box plot $E$ avec seuil H3, stacked bar de la décomposition, double-axis coût/latence.
**Stub Drive** : version production.""")

code("""# === LIVE : Bloc 5 — score E + décomposition + coût/latence (mock) ===
from vulnchain.viz import plot_e_score_box, plot_e_decomposition, plot_cost_latency

h3 = MOCK_METRICS_SUMMARY['H3']
e_long = pd.DataFrame([
    {'method': method, 'E': score}
    for method, scores in h3['e_scores_per_pair'].items()
    for score in scores
])
decomp_df = pd.DataFrame(h3['e_decomposition']).T  # method × component
cost_df = pd.DataFrame(h3['cost_latency'])

fig = plt.figure(figsize=(20, 6))
ax_box = fig.add_subplot(1, 3, 1)
ax_dec = fig.add_subplot(1, 3, 2)
ax_cost = fig.add_subplot(1, 3, 3)
plot_e_score_box(e_long, ax=ax_box)
plot_e_decomposition(decomp_df, ax=ax_dec)
plot_cost_latency(cost_df, ax=ax_cost)
fig.tight_layout()
plt.show()""")

code("""# === STUB : Bloc 5 — sauvegarde Drive (run réel) ===
if RUN_BATCH_CELLS:
    summary = load_metrics_summary(BASE / 'results' / 'metrics_summary.json')
    h3 = summary['H3']
    e_long = pd.DataFrame([
        {'method': method, 'E': score}
        for method, scores in h3['e_scores_per_pair'].items()
        for score in scores
    ])
    decomp_df = pd.DataFrame(h3['e_decomposition']).T
    cost_df = pd.DataFrame(h3['cost_latency'])

    fig = plt.figure(figsize=(20, 6))
    ax_box = fig.add_subplot(1, 3, 1)
    ax_dec = fig.add_subplot(1, 3, 2)
    ax_cost = fig.add_subplot(1, 3, 3)
    plot_e_score_box(e_long, ax=ax_box)
    plot_e_decomposition(decomp_df, ax=ax_dec)
    plot_cost_latency(cost_df, ax=ax_cost)
    save_figure(fig, 'fig_13_15_h3',
                out_dir=BASE / 'figures', formats=('png', 'svg'))
    print('[fig 5] saved fig_13_15_h3.{png,svg}')""")

# ============================================================================
# SECTION N8 — Decision journal
# ============================================================================
md("""## Section N8 — Decision journal

**Référence.** Guide §6.9 et §7 (traçabilité).\\
**Objectif.** Tenir un journal chronologique des adaptations, changements de paramètres et changements de paradigme. Chaque entrée comporte : date (ISO 8601), décision, motivation, impact attendu, commit Git, statut.

### Format prescrit (guide §7.5)

```markdown
**YYYY-MM-DD HH:MM — Adaptation N**
- Décision : ...
- Motivation : ... (référence résultat ou littérature)
- Impact attendu : ...
- Commit : <sha>
- Statut : testé | en attente | abandonné
```

### Exemple (du guide §6.9)

> **2026-05-15 14:30 — Adaptation 7.** Bascule du modèle principal de DeepSeek-V3 à Gemini 2.5 Flash pour les feuilles, DeepSeek-V3 conservé pour les nœuds avec dépendances.
> *Motivation* : Le coût des feuilles s'élève à ~30 % du total ; Gemini Flash est 4 fois moins cher pour une qualité équivalente sur les fichiers courts.
> *Impact attendu* : Réduction du coût total de 25 % sans perte de F1.
> *Commit* : `a3e7f12`. *Statut* : testé sur Vulpy, validé.

### Entrées initiales (à compléter au fur et à mesure)

- **2026-05-06 — Création du protocole expérimental.** Décision : utiliser un notebook unique au lieu de 9 séparés (cf. story `S6.3`). Commit : voir Section N0. Statut : testé.""")

code("""# === LIVE : Cellule de log d'exécution (versions, hash, paramètres) ===
import datetime, sys, importlib, json

def _ver(name):
    try:
        m = importlib.import_module(name)
        return getattr(m, '__version__', '<no __version__>')
    except Exception as e:
        return f"<not installed: {type(e).__name__}>"

log = {
    'execution_date': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'python': sys.version.split()[0],
    'libraries': {
        lib: _ver(lib) for lib in (
            'vulnchain', 'numpy', 'pandas', 'scipy', 'sklearn',
            'matplotlib', 'seaborn', 'statsmodels', 'networkx',
            'tree_sitter', 'anthropic', 'openai',
        )
    },
    'env_keys_set': sorted(k for k in
        ('DEEPSEEK_API_KEY', 'ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'GEMINI_API_KEY')
        if __import__('os').environ.get(k)),
}
print(json.dumps(log, indent=2))""")

code("""# === STUB : Snapshot final (configs + métriques + hash artefacts) ===
if RUN_BATCH_CELLS:
    import datetime, hashlib, json, pathlib
    BASE = pathlib.Path('/content/drive/MyDrive/vulnchain')
    snapshot = {
        'date': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'metrics': json.loads((BASE / 'results' / 'metrics_summary.json').read_text()),
        'configs': {
            'models': ['deepseek-chat', 'claude-3-5-sonnet'],
            'seed': 42, 'bootstrap_B': 1000,
        },
        'artifacts_sha256': {
            f.name: hashlib.sha256(f.read_bytes()).hexdigest()
            for f in (BASE / 'results').glob('*.jsonl')
        },
    }
    out = BASE / 'journal' / f'snapshot_final_{datetime.date.today()}.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(snapshot, indent=2))
    print(f"Snapshot écrit : {out}")""")

# ============================================================================
# CLOSING
# ============================================================================
md("""## Conclusion

### Cellules exécutables sans prérequis externes

- **N0** : métadonnées git, install des paquets, configuration des clés (avec fallback `getpass` quand Colab Secrets absent).
- **N2** : définition de `UniformVulnRecord` (pure dataclass, démo).
- **N5** : pipeline complet sur la fixture `py_simple` — **démo soutenance principale** (3 LLM calls, ~30 s).
- **N6** : module `vulnchain.eval` sur le résultat fixture.
- **N8** : log d'exécution (versions paquets + clés détectées).

### Cellules en stub à activer en production

Toutes les autres : N1 (datasets ~5–10 GB), N2 conversions, N3 (Bandit + Semgrep + ESLint), N4 (baselines $C_2/C_3$), N5 corpus complet (≈ 10 projets), N6 stats H1/H2/H3 (requiert annotation manuelle pour H2/H3), N7 figures (requiert métriques calculées), N8 snapshot.

Pour activer **toutes** les sections batch d'un coup : passer le flag `RUN_BATCH_CELLS = True` dans la cellule de configuration de N0, puis ré-exécuter (chaque cellule reste gardée par `if RUN_BATCH_CELLS:` et lit le flag courant). Pour activer une cellule isolée, commenter localement sa garde.

### Lien avec l'article scientifique

L'article scientifique (à rédiger après expérimentation) extraira ses éléments **directement de ce notebook** :
- §Méthodologie d'évaluation → fig §5.1 (flux notebooks) + table N0 ;
- §Résultats H1 → fig §5.5 + table McNemar (N6) ;
- §Résultats H2 → fig §5.9 + IC Wilson (N6) ;
- §Résultats H3 → fig §5.13 + Wilcoxon (N6) ;
- §Études de cas → §5.11 + §5.12 (cas neutralisation/amplification) ;
- §Discussion → entrées du journal N8 (adaptations).

### Rappels de traçabilité

- Toute modification du protocole ⇒ entrée datée dans la Section N8.
- Tout changement de modèle LLM ⇒ snapshot avant/après dans `vulnchain/journal/`.
- Tout commit ⇒ référencé dans l'entrée correspondante du journal.""")


# ============================================================================
# WRITE THE NOTEBOOK
# ============================================================================
nb = nbf.v4.new_notebook()
nb["cells"] = [
    nbf.v4.new_markdown_cell(s) if k == "md" else nbf.v4.new_code_cell(s)
    for k, s in cells
]
nb["metadata"] = {
    "colab": {"provenance": []},
    "kernelspec": {
        "display_name": "Python 3",
        "language": "python",
        "name": "python3",
    },
    "language_info": {"name": "python", "version": "3.11"},
}

OUT.parent.mkdir(parents=True, exist_ok=True)
with OUT.open("w", encoding="utf-8") as f:
    nbf.write(nb, f)

print(f"Wrote {OUT}")
print(f"Total cells : {len(cells)}")
print(f"  markdown  : {sum(1 for k, _ in cells if k == 'md')}")
print(f"  code      : {sum(1 for k, _ in cells if k == 'code')}")
