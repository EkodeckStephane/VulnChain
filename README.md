# VulnChain

VulnChain est un prototype de recherche qui utilise des LLM et un graphe de
dépendances de code pour détecter, suivre et expliquer des vulnérabilités dans
des applications web.

L'idée principale est simple : au lieu de demander à un modèle de langage de
lire chaque fichier isolément, VulnChain reconstruit d'abord la structure du
projet, analyse les fichiers, puis propage les informations de sécurité dans le
graphe pour produire un rapport consolidé avec chemins, statuts et remédiations.

> Mémoire de Master 2 - Université de Yaoundé I, Faculté des Sciences,
> Département d'Informatique.  
> Auteur : **TOUNGSI YOUMBISSI Delano Roosvelt**  
> Encadrants : **EKODECK Stéphane Gaël Raymond** et
> **KAMGANG BEYALA Vivien Loïck**.

## État Réel Du Projet

Ce dépôt n'est pas seulement une maquette : la majeure partie du système est
implémentée, testée et accompagnée de campagnes expérimentales.

État constaté dans cette version :

- paquet Python `vulnchain` en version `0.2.0`, statut recherche/alpha ;
- pipeline complet disponible en CLI : `parse`, `analyze`, `propagate`,
  `report`, `scan` ;
- parseur de projets Python, JavaScript/TypeScript et templates ;
- agents LLM pour analyse locale, propagation, audit local et rapport final ;
- couche LLM multi-provider : DeepSeek et Gemini ;
- corpus local `test_data/` avec applications volontairement vulnérables ;
- campagne principale de détection dans `experimentations/v13/` et étude sémantique complémentaire dans `experimentations/semantic_graph_campaign/` ;
- suite automatisée validée : 1 110 tests réussis, 4 ignorés et 0 échec ;
- hypothèses H1/H2/H3 documentées, mais résultats empiriques plus nuancés que
  l'ambition initiale.

Résumé honnête des résultats v13 :

- VulnChain bat les baselines sur le F1 global, mais le gain contre le LLM
  isolé est modéré : `+0.0486`, pas `+0.15`.
- L'amélioration vient surtout de la réduction des faux positifs, pas d'une
  augmentation massive du rappel.
- H2, c'est-à-dire la validation quantitative des statuts de propagation, reste
  partiellement ouverte faute d'annotations humaines complètes.
- H3, c'est-à-dire la qualité exploitable des rapports, est bien outillée mais
  pas encore complètement validée par notation humaine en aveugle.

Les chiffres détaillés sont dans
[`experimentations/v13/stats_summary.json`](experimentations/v13/stats_summary.json).

## Sommaire

1. [Ce Que Fait VulnChain](#ce-que-fait-vulnchain)
2. [Pourquoi Ce Projet Existe](#pourquoi-ce-projet-existe)
3. [Fondements Théoriques](#fondements-théoriques)
4. [Architecture Générale](#architecture-générale)
5. [Implémentation Réelle](#implémentation-réelle)
6. [Installation](#installation)
7. [Configuration LLM](#configuration-llm)
8. [Démarrage Rapide](#démarrage-rapide)
9. [Commandes CLI](#commandes-cli)
10. [API Python](#api-python)
11. [Données De Test](#données-de-test)
12. [Expérimentations Et Résultats](#expérimentations-et-résultats)
13. [Tests Et Qualité](#tests-et-qualité)
14. [Structure Du Dépôt](#structure-du-dépôt)
15. [Guide De Lecture Du Code](#guide-de-lecture-du-code)
16. [Documentation](#documentation)
17. [Limites Connues](#limites-connues)
18. [Prochaines Priorités](#prochaines-priorités)
19. [Sécurité Et Publication](#sécurité-et-publication)

## Lecture Rapide Selon Votre Profil

Si vous découvrez le dépôt, vous pouvez lire le README selon votre objectif.

| Profil | Sections à lire en priorité | Pourquoi |
| --- | --- | --- |
| Utilisateur qui veut lancer le projet | Installation, Configuration LLM, Démarrage rapide, Commandes CLI | Obtenir un graphe ou un rapport sans lire tout le code |
| Encadrant ou évaluateur | État réel, Fondements théoriques, Expérimentations, Limites | Comprendre la contribution et les résultats honnêtes |
| Développeur | Architecture, Implémentation réelle, Structure du dépôt, Guide de lecture du code | Savoir où modifier sans casser le pipeline |
| Relecteur scientifique | Données de test, Expérimentations, H1/H2/H3, Documentation | Vérifier le protocole et les claims |
| Personne qui publie le dépôt | Sécurité, Données de test, Limites, Prochaines priorités | Éviter de publier des secrets ou de survendre les résultats |

## Ce Que Fait VulnChain

VulnChain prend en entrée un projet source et produit un rapport de sécurité.

Le pipeline complet :

1. découvre les fichiers analysables ;
2. parse les imports et les liens de templates ;
3. construit un graphe de dépendances ;
4. contracte les cycles en super-noeuds ;
5. ordonne les fichiers en ordre topologique ;
6. analyse les vulnérabilités locales avec un LLM ;
7. transmet les vulnérabilités détectées aux fichiers dépendants ;
8. classe les vulnérabilités héritées ;
9. consolide les résultats ;
10. produit un rapport final Markdown ou JSON.

Le rapport final peut contenir :

- les vulnérabilités détectées ;
- leur CWE ;
- leur sévérité ;
- leur confiance ;
- les fichiers et lignes concernés ;
- les chemins de propagation dans le graphe ;
- les statuts hérités ;
- des procédures de vérification ;
- des remédiations adaptées.

VulnChain peut être utilisé à trois niveaux :

| Niveau | Usage | Commande ou module |
| --- | --- | --- |
| Graphe seul | Comprendre la structure d'un projet sans LLM | `vulnchain parse` |
| Analyse fichier | Tester un fichier ou une étape isolée | `vulnchain analyze`, `vulnchain propagate` |
| Pipeline complet | Produire un rapport projet | `vulnchain scan` |

Les formats de sortie sont volontairement simples :

- JSON pour les métriques, les expériences et les traitements automatiques ;
- Markdown pour un rapport lisible par un humain ;
- JSONL pour les baselines et les détections expérimentales.

## Pourquoi Ce Projet Existe

Les outils SAST classiques comme Bandit, Semgrep ou ESLint Security sont utiles,
mais ils restent souvent limités par une analyse locale ou par des règles
syntaxiques. Ils peuvent manquer des vulnérabilités qui émergent quand plusieurs
fichiers interagissent.

À l'inverse, un LLM appliqué fichier par fichier peut détecter plus de cas
sémantiques, mais il manque souvent le contexte global du projet. Il peut aussi
sur-détecter et produire beaucoup de faux positifs.

VulnChain explore une voie intermédiaire :

- garder une structure déterministe grâce au graphe de dépendances ;
- utiliser un LLM pour raisonner sur le code ;
- limiter le bruit par consolidation, déduplication et audit ;
- rendre les résultats plus explicables avec des chemins de propagation.

Ce projet est donc à la fois :

- un prototype logiciel ;
- une expérimentation scientifique ;
- un support de mémoire ;
- une base d'article de recherche.

## Fondements Théoriques

La base théorique complète se trouve dans
[`doc/rapport/approche-vulnchain.tex`](doc/rapport/approche-vulnchain.tex). Cette
section résume les idées nécessaires pour comprendre le code.

### Projet Comme Graphe

Un projet est représenté comme un graphe orienté :

```text
P = (F, D)
```

où :

- `F` est l'ensemble des fichiers analysables ;
- `D` est l'ensemble des dépendances entre fichiers ;
- une arête `A -> B` signifie que `A` dépend de `B`, par exemple via un import,
  un rendu de template ou une inclusion.

Exemple :

```text
routes.py -> services/auth.py -> db.py
routes.py -> templates/login.html
```

Dans cet exemple, une vulnérabilité détectée dans `db.py` peut être pertinente
pour `services/auth.py`, puis pour `routes.py`, selon la manière dont les données
circulent.

### Cycles Et Super-Noeuds

Les projets réels contiennent souvent des cycles :

```text
a.py -> b.py -> c.py -> a.py
```

Pour éviter une propagation infinie, le parseur contracte les composantes
fortement connexes en super-noeuds. Le graphe obtenu est un DAG, c'est-à-dire un
graphe orienté sans cycle. Cette étape permet ensuite un tri topologique.

Dans le code :

- les modèles sont dans [`src/vulnchain/parser/models.py`](src/vulnchain/parser/models.py) ;
- la construction du graphe est dans [`src/vulnchain/parser/graph.py`](src/vulnchain/parser/graph.py) ;
- l'entrée principale est [`src/vulnchain/parser/parser_agent.py`](src/vulnchain/parser/parser_agent.py).

### Ordre Topologique

VulnChain travaille en partant des dépendances vers les fichiers qui les
utilisent. Autrement dit, il faut analyser `db.py` avant `services/auth.py`, puis
`routes.py`.

Cette logique permet de fournir au Propagator les rapports déjà produits pour
les dépendances d'un fichier.

```text
db.py
  -> services/auth.py
      -> routes.py
```

Le pipeline peut alors dire :

- `db.py` contient une SQL injection ;
- `services/auth.py` appelle la fonction vulnérable ;
- `routes.py` expose cette chaîne à une route HTTP ;
- le rapport final peut afficher le chemin complet.

### Statuts De Propagation

Une vulnérabilité héritée peut recevoir quatre statuts :

| Statut | Sens |
| --- | --- |
| `PROPAGATED` | La vulnérabilité reste exploitable dans le fichier courant |
| `AMPLIFIED` | Le fichier courant rend la vulnérabilité plus grave ou plus accessible |
| `NEUTRALIZED` | Le fichier courant neutralise la vulnérabilité par validation, filtrage ou contrôle |
| `NOT_APPLICABLE` | Le lien existe dans le graphe, mais la vulnérabilité ne s'applique pas réellement |

La distinction est importante : un graphe d'import ne prouve pas à lui seul une
exploitation. Il dit seulement qu'un lien structurel existe. Le rôle du LLM est
d'évaluer si ce lien a une signification sécurité.

### Hypothèses Scientifiques

Le protocole expérimental initial formalise trois hypothèses :

| Hypothèse | Question | État actuel |
| --- | --- | --- |
| H1 | VulnChain détecte-t-il mieux que SAST, LLM isolé et LLM contexte brut ? | Oui en F1 agrégé v13, mais gain contre C2 plus faible que prévu |
| H2 | VulnChain classe-t-il correctement propagation, neutralisation et amplification ? | Mécanisme implémenté, validation humaine incomplète |
| H3 | Le rapport final est-il plus exploitable pour un analyste ? | Artefacts produits, validation humaine encore partielle |

Le README présente donc les résultats en deux niveaux :

- ce qui est réellement mesuré dans `experimentations/v13/` ;
- ce qui reste à compléter pour une validation scientifique plus forte.

## Architecture Générale

Le pipeline conceptuel est :

```mermaid
flowchart LR
    P[Parser Agent<br/>Découverte, AST, graphe] --> A[Analyzer Agent<br/>Vulnérabilités locales]
    A --> G[Propagator Agent<br/>Statuts hérités]
    G --> R[Reporter Agent<br/>Consolidation]
    P -. ProjectGraph .-> R
    R --> F[FinalReport<br/>Markdown ou JSON]
```

Les quatre blocs principaux sont :

| Bloc | Rôle | Fichiers principaux |
| --- | --- | --- |
| Parser | Découvrir les fichiers, résoudre les imports, construire le graphe | [`src/vulnchain/parser/`](src/vulnchain/parser/) |
| Analyzer | Détecter les vulnérabilités locales dans un fichier | [`src/vulnchain/agents/analyzer.py`](src/vulnchain/agents/analyzer.py) |
| Propagator | Classer les vulnérabilités héritées depuis les dépendances | [`src/vulnchain/agents/propagator.py`](src/vulnchain/agents/propagator.py) |
| Reporter | Dédupliquer, calculer les chemins, produire le rapport final | [`src/vulnchain/agents/reporter.py`](src/vulnchain/agents/reporter.py) |

L'orchestrateur complet est
[`src/vulnchain/agents/scan.py`](src/vulnchain/agents/scan.py).

### Vue Par Couches

Le code est organisé en couches relativement séparées :

| Couche | Dossier | Ce qu'elle contient |
| --- | --- | --- |
| CLI | [`src/vulnchain/cli.py`](src/vulnchain/cli.py) | Interface Click, options utilisateur, codes de sortie |
| Parser | [`src/vulnchain/parser/`](src/vulnchain/parser/) | Discovery, AST, imports, templates, graphe |
| Agents | [`src/vulnchain/agents/`](src/vulnchain/agents/) | Analyzer, Propagator, Reporter, audit local, consolidation |
| LLM | [`src/vulnchain/llm/`](src/vulnchain/llm/) | Providers, cache, retry, coût, validation |
| Prompts | [`src/vulnchain/prompts/`](src/vulnchain/prompts/) | Prompts versionnés utilisés par les agents |
| Baselines | [`src/vulnchain/baselines/`](src/vulnchain/baselines/) | C1 SAST, C2 LLM isolé, C3 contexte brut |
| Évaluation | [`src/vulnchain/eval/`](src/vulnchain/eval/) | Matching, F1, McNemar, bootstrap, H2, H3 |
| Expériences | [`src/vulnchain/experiment/`](src/vulnchain/experiment/) | Runner reprenable, logs, artefacts |
| Visualisation | [`src/vulnchain/viz/`](src/vulnchain/viz/) | Figures pour rapport/article |

Cette séparation est importante : le parseur ne dépend pas des LLM, les baselines
peuvent être exécutées séparément, et les métriques peuvent relire les artefacts
sans relancer une campagne coûteuse.

### Ce Que Le Parser Sait Faire

Le parseur couvre trois familles de fichiers :

| Famille | Exemples | Rôle |
| --- | --- | --- |
| Python | `.py`, `.pyi` | Flask, Django, FastAPI, services, scripts |
| JavaScript/TypeScript | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` | Node, Express, Next.js, Angular |
| Templates | `.html`, `.jinja`, `.j2`, `.ejs`, `.hbs`, `.vue`, `.svelte`, `.twig` | Vues, rendu HTML, XSS, inclusion |

Les fichiers trop gros, les dossiers de build, les environnements virtuels et
les dépendances vendues sont exclus par défaut ou par options de découverte.

Le parseur sait notamment détecter :

- imports Python absolus et relatifs ;
- imports JavaScript/TypeScript ;
- `require(...)` ;
- imports dynamiques quand ils sont résolubles statiquement ;
- alias `tsconfig.json` ou `jsconfig.json`, par exemple `@/lib/...` ;
- appels Flask `render_template(...)` ;
- appels Django `render(...)`, `get_template(...)`, `TemplateResponse(...)` ;
- appels Express `res.render(...)` ;
- héritage et inclusion de templates Jinja/EJS.

Les liens templates sont dans
[`src/vulnchain/parser/template_links.py`](src/vulnchain/parser/template_links.py).

### Ce Que Le Parser Ne Prouve Pas

Le graphe construit par VulnChain est un graphe structurel. Il dit :

```text
ce fichier dépend de cet autre fichier
```

Il ne prouve pas automatiquement :

- qu'une donnée utilisateur atteint réellement un sink ;
- qu'une route HTTP expose forcément une fonction ;
- qu'un middleware est appliqué dans tous les chemins ;
- qu'une donnée stockée en base ressort ensuite dans un autre contrôleur ;
- qu'un appel dynamique est résoluble sans exécuter le programme.

Cette limite est normale pour une analyse statique légère. La valeur ajoutée du
LLM est justement d'interpréter ces dépendances, mais il ne faut pas confondre
graphe de dépendances et graphe de flux de données complet.

## Implémentation Réelle

La théorie initiale décrivait un modèle simple :

- analyser les feuilles du graphe ;
- propager les vulnérabilités vers les fichiers parents ;
- classer chaque héritage en `NEUTRALIZED`, `AMPLIFIED`, `PROPAGATED` ou
  `NOT_APPLICABLE`.

L'implémentation actuelle est plus prudente.

Depuis les sprints de redesign, VulnChain fonctionne en mode
**audit-first with inheritance** :

- l'Analyzer reste l'autorité principale pour les vulnérabilités locales ;
- le Propagator contribue surtout aux vulnérabilités héritées, aux statuts et
  aux liens ;
- les vulnérabilités locales proposées par le Propagator sont ignorées par
  défaut, sauf seuil explicite via `--propagator-local-threshold` ;
- un auditeur local optionnel peut revérifier les vulnérabilités de faible
  confiance avec `--verify-low-confidence`.

Ce choix vient de résultats expérimentaux : laisser le Propagator ajouter trop
de vulnérabilités locales augmentait les faux positifs. Le système actuel gagne
donc surtout en précision et en lisibilité.

### Déroulé Exact De `scan`

La commande `scan` exécute cinq grandes étapes.

| Étape | Action | Sortie |
| --- | --- | --- |
| 1 | Découverte des fichiers | liste de fichiers analysables |
| 2 | Parsing AST et résolution des dépendances | imports, templates, liens internes |
| 3 | Construction du graphe | `ProjectGraph` |
| 4 | Analyse LLM en ordre topologique | `LocalReport` et `PropagatedReport` |
| 5 | Consolidation finale | `FinalReport` |

En mode `--mode prop`, le comportement réel est :

1. le Parser produit le graphe ;
2. les feuilles ou fichiers sans dépendance analysée passent par l'Analyzer ;
3. les fichiers non-feuilles passent par l'Analyzer et le Propagator ;
4. les vulnérabilités locales gardées viennent par défaut de l'Analyzer ;
5. les vulnérabilités héritées viennent du Propagator ;
6. les linkages du Propagator sont réindexés sur les vulnérabilités locales
   retenues ;
7. l'auditeur local optionnel peut supprimer des vulnérabilités de faible
   confiance ;
8. le Reporter consolide, déduplique et calcule les chemins.

En mode `--mode iso`, le Propagator est désactivé. Tous les fichiers sont
analysés indépendamment par l'Analyzer. Ce mode sert à produire la baseline C2.

### Pourquoi Le Propagator Ne Décide Pas Seul Des Vulnérabilités Locales

Une version antérieure du projet utilisait le Propagator de manière plus
agressive sur les fichiers non-feuilles. En pratique, cela a dégradé la
précision : le Propagator ajoutait des vulnérabilités locales plausibles, mais
souvent redondantes ou fausses.

Le compromis actuel est donc :

- Analyzer = détection locale plus stable ;
- Propagator = compréhension de l'héritage et des relations ;
- Reporter = consolidation et lisibilité finale.

Il reste possible de tester une variante plus permissive :

```bash
.venv/bin/python -m vulnchain.cli scan test_data/webapp_zeta \
  --project-name webapp_zeta \
  --propagator-local-threshold 0.9
```

Avec ce réglage, les vulnérabilités locales proposées par le Propagator peuvent
être gardées si leur confiance est au moins `0.9` et si elles ne dupliquent pas
une vulnérabilité déjà trouvée par l'Analyzer.

### Déduplication Et Consolidation

La consolidation évite que le rapport final répète la même vulnérabilité trop de
fois. Deux vulnérabilités proches peuvent être fusionnées si elles ont :

- le même CWE ;
- un fichier source compatible ;
- des lignes proches selon `--dedup-lines`.

Par défaut :

```text
--dedup-lines 2
```

Cela signifie qu'une détection à la ligne `40` et une autre à la ligne `42`
peuvent être considérées comme le même finding si le reste correspond.

Le code de consolidation est dans
[`src/vulnchain/agents/consolidation.py`](src/vulnchain/agents/consolidation.py).

### Rapports Produits

Le rapport final contient plusieurs blocs :

| Champ | Description |
| --- | --- |
| `summary` | Compteurs globaux par sévérité et CWE |
| `detailed_vulnerabilities` | Liste consolidée des vulnérabilités |
| `neutralized` | Vulnérabilités héritées neutralisées |
| `amplified` | Vulnérabilités héritées amplifiées |
| `graph_visualization` | Vue Mermaid ou structure textuelle du graphe |
| `warnings` | Avertissements éventuels du pipeline |

Chaque vulnérabilité détaillée peut contenir :

- fichier ;
- ligne ;
- CWE ;
- sévérité ;
- confiance ;
- description ;
- justification ;
- chemins de propagation ;
- procédure de vérification ;
- remédiation.

### Modèles De Données

Les modèles typés Pydantic sont dans
[`src/vulnchain/agents/models.py`](src/vulnchain/agents/models.py) et
[`src/vulnchain/parser/models.py`](src/vulnchain/parser/models.py).

Objets importants :

- `ProjectGraph` : fichiers, arêtes, cycles, ordre topologique ;
- `LocalReport` : vulnérabilités locales d'un fichier ;
- `PropagatedReport` : vulnérabilités locales plus héritées ;
- `InheritedVuln` : vulnérabilité reçue depuis une dépendance ;
- `FinalReport` : rapport consolidé final ;
- `PropagationStatus` : `NEUTRALIZED`, `AMPLIFIED`, `PROPAGATED`,
  `NOT_APPLICABLE`.

### Politique De Propagation

Toutes les vulnérabilités ne sont pas propagées de la même manière.

Une vulnérabilité locale comme un secret en dur ou `DEBUG=True` peut être réelle,
mais elle ne se propage pas forcément à travers un import comme une SQL
injection ou une XSS. Pour éviter de propager trop de bruit, VulnChain applique
une politique de propagabilité.

Cette politique se trouve dans
[`src/vulnchain/agents/propagation_policy.py`](src/vulnchain/agents/propagation_policy.py).

Exemples de vulnérabilités généralement propagables :

- SQL injection ;
- XSS ;
- SSRF ;
- command injection ;
- path traversal ;
- désérialisation dangereuse ;
- authorization bypass dans certains contextes.

Exemples souvent traités comme locaux :

- secret en dur ;
- mode debug ;
- cookie mal configuré ;
- absence de politique globale ;
- information disclosure locale ;
- mauvaise configuration isolée.

Cette séparation explique certains résultats H2 : le corpus contient beaucoup de
vulnérabilités locales ou médiées par base de données, donc toutes ne sont pas
des cas idéaux pour la propagation par graphe d'imports.

### Couche LLM

La couche LLM se trouve dans [`src/vulnchain/llm/`](src/vulnchain/llm/).

Elle fournit :

- configuration par variables d'environnement ;
- clients DeepSeek et Gemini ;
- fallback entre providers ;
- cache disque ;
- comptage de tokens ;
- validation des sorties structurées ;
- retry en cas de réponse invalide.

Les prompts sont versionnés dans [`src/vulnchain/prompts/`](src/vulnchain/prompts/).

### Baselines

Les baselines sont dans [`src/vulnchain/baselines/`](src/vulnchain/baselines/).

| Baseline | Description |
| --- | --- |
| `C1_SAST` | Bandit, Semgrep, ESLint Security quand les outils sont disponibles |
| `C2_LLM_isolated` | LLM fichier par fichier, sans contexte de graphe |
| `C3_LLM_raw_context` | LLM avec contexte brut concaténé |
| `VulnChain` | Pipeline graph-aware avec propagation et rapport final |

### Évaluation

Les métriques sont dans [`src/vulnchain/eval/`](src/vulnchain/eval/).

Le projet calcule notamment :

- précision, rappel, F1 ;
- test de McNemar ;
- bootstrap d'intervalle de confiance ;
- métriques H2 pour les statuts de propagation ;
- métriques H3 pour la qualité des rapports ;
- adaptation de la vérité terrain `test_data`.

## Installation

Prérequis :

- Python `>= 3.11` ;
- un environnement virtuel Python ;
- une clé API LLM si vous voulez lancer `analyze`, `propagate`, `report` ou
  `scan`.

Installation recommandée depuis la racine `v2/` :

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev,llm,eval,viz]"
```

Installation minimale pour utiliser seulement le parseur :

```bash
python -m pip install -e .
```

Installation avec options séparées :

```bash
python -m pip install -e ".[dev]"   # pytest, ruff, mypy
python -m pip install -e ".[llm]"   # clients DeepSeek/Gemini
python -m pip install -e ".[eval]"  # statistiques H1/H2/H3
python -m pip install -e ".[viz]"   # figures
```

## Configuration LLM

Les commandes `parse` ne nécessitent pas de LLM. Les autres commandes ont besoin
d'au moins une clé API.

Variables reconnues :

```bash
export DEEPSEEK_API_KEY="..."
export GEMINI_API_KEY="..."
export VULNCHAIN_DEFAULT_MODEL="deepseek-chat"
export VULNCHAIN_LLM_CACHE_DIR=".llm_cache"
```

Table de configuration :

| Variable | Obligatoire | Rôle |
| --- | --- | --- |
| `DEEPSEEK_API_KEY` | non, sauf modèle DeepSeek | clé API DeepSeek |
| `GEMINI_API_KEY` | non, sauf modèle Gemini | clé API Gemini |
| `VULNCHAIN_DEFAULT_MODEL` | recommandé | modèle principal à utiliser |
| `VULNCHAIN_LLM_CACHE_DIR` | optionnel | dossier de cache LLM |
| `PYTHONHASHSEED` | recommandé pour expériences | stabilise certains ordres Python |

`VULNCHAIN_DEFAULT_MODEL` sert à choisir le provider principal. Le code infère le
provider à partir du préfixe du modèle :

- `deepseek...` pour DeepSeek ;
- `gemini...` pour Gemini ;

Il est aussi possible de créer un fichier local
`src/vulnchain/.env`. Ce fichier est ignoré par Git et ne doit jamais être
publié.

Exemple de fichier local :

```bash
DEEPSEEK_API_KEY=...
VULNCHAIN_DEFAULT_MODEL=deepseek-chat
VULNCHAIN_LLM_CACHE_DIR=.llm_cache
PYTHONHASHSEED=42
```

Ne mettez jamais ce fichier dans Git. Pour vérifier qu'il est ignoré :

```bash
git check-ignore -v src/vulnchain/.env
```

Si aucune clé n'est configurée, les commandes LLM échouent avec le code de
sortie `2`. La commande `parse` continue de fonctionner, car elle est
déterministe et ne contacte aucun provider.

## Démarrage Rapide

### 1. Vérifier Le Parseur Sans LLM

```bash
.venv/bin/python -m vulnchain.cli parse tests/fixtures/py_simple --summary
```

Sortie attendue dans l'état actuel :

```text
tests/fixtures/py_simple: 3 files, 3 graph nodes, 2 edges, 0 cycles, 1 unresolved imports
```

Autres exemples utiles :

```bash
.venv/bin/python -m vulnchain.cli parse test_data/webapp_zeta --summary
.venv/bin/python -m vulnchain.cli parse test_data/webapp_delta --summary
```

Résultats observés :

```text
test_data/webapp_zeta: 55 files, 54 graph nodes, 137 edges, 1 cycles, 158 unresolved imports
test_data/webapp_delta: 421 files, 409 graph nodes, 932 edges, 1 cycles, 2115 unresolved imports
```

Un nombre d'imports non résolus n'est pas forcément une erreur : il peut
correspondre à des dépendances externes, à des imports dynamiques ou à des
conventions framework non résolues statiquement.

### 2. Lancer Un Scan Complet Avec LLM

```bash
.venv/bin/python -m vulnchain.cli scan test_data/webapp_zeta \
  --project-name webapp_zeta \
  --language python \
  --language javascript \
  --language template \
  --format json \
  --verify-low-confidence 0.9 \
  -o final_report.json
```

Le scan complet appelle le LLM. Il peut donc être coûteux et lent selon le
provider.

### 3. Lire Le Rapport

Le rapport JSON contient un `FinalReport`. Pour un rapport Markdown :

```bash
.venv/bin/python -m vulnchain.cli scan test_data/webapp_alpha \
  --project-name webapp_alpha \
  --format md \
  -o final_report.md
```

## Commandes CLI

Entrée CLI :
[`src/vulnchain/cli.py`](src/vulnchain/cli.py).

Afficher l'aide :

```bash
.venv/bin/python -m vulnchain.cli --help
```

Commandes disponibles :

| Commande | Rôle | LLM requis |
| --- | --- | --- |
| `parse` | construire le graphe du projet | non |
| `analyze` | analyser un seul fichier | oui |
| `propagate` | classer les vulnérabilités héritées d'un fichier | oui |
| `report` | consolider des rapports existants | oui |
| `scan` | lancer tout le pipeline | oui |

### `parse`

```bash
.venv/bin/python -m vulnchain.cli parse PATH --summary
.venv/bin/python -m vulnchain.cli parse PATH -o graph.json
```

Options importantes :

- `--language python|javascript|template`, répétable ;
- `--exclude-tests` ou `--include-tests` ;
- `--summary` pour une sortie courte ;
- `-o` pour écrire le graphe JSON.

### `analyze`

Analyse un fichier unique sans contexte de graphe :

```bash
.venv/bin/python -m vulnchain.cli analyze path/to/file.py --summary
.venv/bin/python -m vulnchain.cli analyze path/to/file.py -o local_report.json
```

Utilité :

- tester un prompt Analyzer ;
- comparer un fichier précis avec une baseline isolée ;
- déboguer une détection locale avant de lancer tout le scan.

Sortie : `LocalReport`.

### `propagate`

Classe les vulnérabilités héritées pour un fichier en utilisant des rapports de
contexte :

```bash
.venv/bin/python -m vulnchain.cli propagate path/to/file.py \
  --context reports/dependency_1.json \
  --context reports/dependency_2.json \
  --summary
```

Utilité :

- tester le Propagator isolément ;
- comprendre pourquoi une vulnérabilité est `PROPAGATED` ou `NOT_APPLICABLE` ;
- déboguer H2 sans relancer toute une campagne.

Sortie : `PropagatedReport`.

### `report`

Consolide des rapports par fichier avec un graphe projet :

```bash
.venv/bin/python -m vulnchain.cli report \
  --reports reports/ \
  --graph graph.json \
  --project-name my_project \
  --format md \
  -o final_report.md
```

Utilité :

- reconstruire un rapport final depuis des rapports intermédiaires ;
- tester la déduplication ;
- vérifier la génération des chemins et remédiations.

Sortie : `FinalReport`.

### `scan`

```bash
.venv/bin/python -m vulnchain.cli scan PATH \
  --project-name NOM \
  --format md \
  -o report.md
```

Options importantes :

- `--mode prop` : pipeline VulnChain par défaut ;
- `--mode iso` : baseline LLM isolée C2 ;
- `--dedup-lines N` : tolérance de déduplication par ligne ;
- `--verify-low-confidence T` : audit LLM des vulnérabilités locales de
  confiance inférieure à `T` ;
- `--propagator-local-threshold T` : autorise le Propagator à contribuer des
  vulnérabilités locales très confiantes.

## API Python

Exemple minimal :

```python
from pathlib import Path

from vulnchain.agents import ScanOrchestrator
from vulnchain.llm.cache import DiskCache
from vulnchain.llm.config import build_default_clients, load_llm_config
from vulnchain.llm.cost import TokenCounter

config = load_llm_config()
clients = build_default_clients(config)

orchestrator = ScanOrchestrator(
    clients=clients,
    cache=DiskCache(config.cache_dir),
    counter=TokenCounter(),
)

final_report = orchestrator.run(
    path=Path("test_data/webapp_alpha"),
    project_name="webapp_alpha",
    verify_low_confidence=0.9,
)

print(final_report.summary.total_vulnerabilities)
```

## Données De Test

Les données de test sont dans [`test_data/`](test_data/).

Elles contiennent des applications web volontairement vulnérables, renommées
avec des noms neutres pour éviter de donner trop d'indices aux LLM.

| Projet | Stack principale | Rôle dans l'évaluation | Vérités terrain |
| --- | --- | --- | --- |
| `webapp_alpha` | Flask, Python, SQLite | petit projet, détection locale et chaînes simples | 12 vulnérabilités |
| `webapp_beta` | Next.js, TypeScript, Prisma | application riche, API, UI, auth, supply chain | 30 vulnérabilités |
| `webapp_gamma` | Node, Express, PostgreSQL, IaC | surface backend et DevSecOps | 57 vulnérabilités |
| `webapp_delta` | TypeScript, Express, Angular | gros projet type Juice Shop | 108 vulnérabilités |
| `webapp_epsilon` | Django, Python | configuration et données personnelles | 16 vulnérabilités |
| `webapp_eta` | Python, SQLi | cas ciblé injection SQL | 7 vulnérabilités |
| `webapp_zeta` | FastAPI, Python | meilleur cas de stress pour H2 | 17 vulnérabilités |

La vérité terrain est dans
[`test_data/ground_truth/`](test_data/ground_truth/).

### Couverture H1/H2/H3 De La Vérité Terrain

Chaque vulnérabilité annotée peut être marquée comme pertinente pour H1, H2 ou
H3. Les trois hypothèses ne mesurent pas la même chose.

| Projet | Total | H1 | H2 | H3 | CWE distincts |
| --- | ---: | ---: | ---: | ---: | ---: |
| `webapp_alpha` | 12 | 12 | 6 | 4 | 13 |
| `webapp_beta` | 30 | 26 | 5 | 3 | 24 |
| `webapp_delta` | 108 | 105 | 6 | 1 | 27 |
| `webapp_epsilon` | 16 | 16 | 3 | 1 | 15 |
| `webapp_eta` | 7 | 7 | 4 | 0 | 7 |
| `webapp_gamma` | 57 | 56 | 0 | 0 | 29 |
| `webapp_zeta` | 17 | 17 | 4 | 2 | 14 |

Lecture importante :

- H1 couvre presque tout le corpus, car elle mesure la détection de
  vulnérabilités.
- H2 est beaucoup plus restreinte, car elle exige une relation de propagation
  intéressante.
- H3 est encore plus sélective, car elle vise la qualité d'explication et
  d'exploitabilité du rapport.
- `webapp_gamma` est riche pour la détection, mais presque pas pour H2/H3 dans
  l'état actuel de la vérité terrain.
- `webapp_zeta` est le meilleur projet pour lire la valeur ajoutée H2.

### Format D'Une Annotation

Une annotation de vérité terrain contient généralement :

```yaml
id: V01
name: SQL injection on login
category: injection
cwe: CWE-89
severity: high
files:
  - webapp_alpha/app/routes.py
detection_profile:
  h1: true
  h2: true
  h3: possible
chains_with:
  - V02
amplifies: []
```

Le champ `detection_profile` indique dans quelle hypothèse la vulnérabilité est
utile :

- `h1` : la vulnérabilité doit être détectée ;
- `h2` : elle participe à une relation de propagation ;
- `h3` : elle peut servir à évaluer la qualité du rapport final.

Les champs `chains_with` et `amplifies` servent à décrire les relations entre
vulnérabilités. Ils sont utiles pour H2, mais nécessitent encore une annotation
humaine complète pour une conclusion statistique forte.

### Matching H1

Le matching H1 ne se fait pas strictement à la ligne, car la vérité terrain
`test_data` ne contient pas toujours des numéros de ligne fiables et stables.

Le matching actuel considère qu'une vulnérabilité est trouvée lorsqu'une
détection tombe :

- dans un fichier de la vulnérabilité ;
- avec un CWE identique ou équivalent dans une famille contrôlée.

Exemple : certaines faiblesses d'exposition d'information peuvent être
étiquetées différemment selon les outils. Le code regroupe uniquement des
familles conservatrices pour éviter de donner du crédit à des détections trop
éloignées.

Le code exact est dans
[`src/vulnchain/eval/test_data_ground_truth.py`](src/vulnchain/eval/test_data_ground_truth.py).

Les fichiers importants :

- [`test_data/CLEANING.md`](test_data/CLEANING.md) : explique le nettoyage des
  projets ;
- [`test_data/PROJECTS.md`](test_data/PROJECTS.md) : document historique sur les
  premiers projets de test ;
- [`src/vulnchain/eval/test_data_ground_truth.py`](src/vulnchain/eval/test_data_ground_truth.py) :
  adaptateur de vérité terrain pour les métriques.

Attention : les fichiers `PROJECTS.md`, `CLEANING.md` et les fiches de vérité
terrain ne doivent pas être inclus dans les scans LLM. Ils contiennent des
informations qui peuvent révéler les vulnérabilités attendues.

## Expérimentations Et Résultats

Les expérimentations sont dans [`experimentations/`](experimentations/).

La campagne la plus récente et la plus pertinente ici est :

```text
experimentations/v13/
```

Elle utilise `deepseek-chat` et couvre six projets :

- `webapp_alpha`
- `webapp_beta`
- `webapp_delta`
- `webapp_epsilon`
- `webapp_eta`
- `webapp_zeta`

Le script de campagne est
[`experimentations/v13/run_campaign.py`](experimentations/v13/run_campaign.py).

L'analyse statistique est dans
[`experimentations/v13/stats_analysis.py`](experimentations/v13/stats_analysis.py).

### Résultats H1 Agrégés

Source :
[`experimentations/v13/stats_summary.json`](experimentations/v13/stats_summary.json).

| Méthode | TP | FP | FN | Précision | Rappel | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `C1_SAST` | 27 | 27 | 156 | 0.5000 | 0.1475 | 0.2278 |
| `C2_LLM_isolated` | 103 | 338 | 80 | 0.2336 | 0.5628 | 0.3301 |
| `C3_LLM_raw_context` | 92 | 405 | 91 | 0.1851 | 0.5027 | 0.2706 |
| `VulnChain` | 103 | 258 | 80 | 0.2853 | 0.5628 | 0.3787 |

Interprétation :

- VulnChain obtient le meilleur F1 agrégé.
- Le rappel est identique à C2 sur cette campagne.
- La différence principale est la réduction des faux positifs :
  `338` pour C2 contre `258` pour VulnChain.
- Le gain F1 contre C2 vaut environ `+0.0486`.
- Le gain F1 contre C3 vaut environ `+0.1081`.

Ces résultats sont positifs, mais ne valident pas la formulation initiale forte
`F1(VulnChain) - F1(C2) >= 0.15`.

### Résultats H1 Par Projet

| Projet | C1 SAST | C2 isolé | C3 contexte brut | VulnChain | Delta VC-C2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `webapp_alpha` | 0.4545 | 0.8333 | 0.7826 | 0.8333 | 0.0000 |
| `webapp_beta` | 0.0667 | 0.3393 | 0.3193 | 0.3918 | 0.0525 |
| `webapp_delta` | 0.2121 | 0.2544 | 0.1966 | 0.2991 | 0.0448 |
| `webapp_epsilon` | 0.2000 | 0.4000 | 0.2857 | 0.4000 | 0.0000 |
| `webapp_eta` | 0.4444 | 0.5263 | 0.4167 | 0.5556 | 0.0292 |
| `webapp_zeta` | 0.2500 | 0.6047 | 0.3797 | 0.6667 | 0.0620 |

La direction est bonne sur plusieurs projets, mais le gain reste modéré.

### Lecture Statistique De H1

La campagne v13 contient aussi des tests de significativité. Il faut les lire
avec prudence, car le nombre de projets est faible.

| Comparaison | Résultat | Interprétation |
| --- | --- | --- |
| VulnChain vs C2, McNemar poolé | `p = 1.0` | même rappel que C2 ; le gain vient des faux positifs |
| VulnChain vs C3, McNemar poolé | `p = 0.0266` | différence de rappel favorable contre C3 |
| VulnChain vs C2, sign test | 4 victoires, 0 défaite, 2 égalités, `p = 0.0625` | direction favorable, mais juste au-dessus de 0.05 |
| VulnChain vs C3, sign test | 6 victoires, 0 défaite, `p = 0.0156` | direction favorable plus nette |
| Bootstrap cluster VC-C2 | IC 95 % `[0.0193, 0.0549]`, moyenne `0.0456` | gain F1 modeste mais positif |
| Bootstrap cluster VC-C3 | IC 95 % `[0.0887, 0.2174]`, moyenne `0.1174` | gain plus marqué contre contexte brut |

Conclusion H1 actuelle :

- VulnChain est meilleur que C2 en F1 global grâce à moins de faux positifs ;
- VulnChain est plus clairement supérieur à C3 ;
- la promesse initiale `+0.15` contre C2 doit être reformulée ;
- le résultat scientifique le plus défendable est : **VulnChain structure
  l'analyse LLM et réduit le bruit sans perdre de rappel par rapport au LLM
  isolé sur v13**.

### H2 : Propagation, Neutralisation, Amplification

H2 cherche à vérifier si VulnChain classe correctement les vulnérabilités
héritées :

- `PROPAGATED` : la vulnérabilité reste exploitable plus haut ;
- `AMPLIFIED` : elle devient plus grave dans le fichier dépendant ;
- `NEUTRALIZED` : elle est bloquée ou assainie ;
- `NOT_APPLICABLE` : elle n'est pas pertinente dans ce contexte.

État actuel :

- la mécanique est implémentée ;
- les rapports contiennent des vulnérabilités héritées ;
- le filtrage est volontairement conservateur ;
- la majorité des héritages deviennent `NOT_APPLICABLE` ;
- les annotations humaines H2 ne sont pas terminées.

Dans v13, `webapp_zeta` est le cas le plus intéressant pour H2. Il contient des
chaînes de dépendances plus alignées avec le graphe d'imports. Les protocoles
d'annotation se trouvent dans :

- [`experimentations/v13/deepseek-chat/webapp_zeta/PROTOCOLE_ANNOTATION_H2_H3.md`](experimentations/v13/deepseek-chat/webapp_zeta/PROTOCOLE_ANNOTATION_H2_H3.md)
- [`experimentations/v13/deepseek-chat/webapp_zeta/annotations_h2_zeta.csv`](experimentations/v13/deepseek-chat/webapp_zeta/annotations_h2_zeta.csv)

Résumé H2 extrait des artefacts v13 :

| Projet | Relations propagables produites | Chaînes import GT | Chaînes GT trouvées |
| --- | ---: | ---: | ---: |
| `webapp_alpha` | 2 | 6 | 1 |
| `webapp_beta` | 3 | 5 | 0 |
| `webapp_delta` | 42 | 6 | 0 |
| `webapp_epsilon` | 2 | 3 | 0 |
| `webapp_eta` | 3 | 4 | 1 |
| `webapp_zeta` | 28 | 4 | 3 |

Ce tableau montre deux choses :

- `webapp_zeta` est le cas le plus favorable à VulnChain pour H2 ;
- `webapp_delta` produit beaucoup de relations propagables, mais elles ne
  correspondent pas encore bien aux chaînes attendues de la vérité terrain.

Ce n'est pas forcément une erreur de code : `webapp_delta` contient de nombreux
flux applicatifs médiés par l'état, la base de données, Angular ou des services
framework, que le graphe d'imports ne capture pas toujours.

Dans les rapports finaux v13 :

| Projet | Vulnérabilités détaillées | Neutralized | Amplified | Avec chemin |
| --- | ---: | ---: | ---: | ---: |
| `webapp_alpha` | 13 | 0 | 0 | 13 |
| `webapp_beta` | 131 | 0 | 0 | 131 |
| `webapp_delta` | 260 | 0 | 0 | 260 |
| `webapp_epsilon` | 11 | 0 | 0 | 11 |
| `webapp_eta` | 21 | 0 | 0 | 21 |
| `webapp_zeta` | 28 | 0 | 1 | 28 |

Cette distribution explique pourquoi H2 ne doit pas encore être présentée comme
pleinement validée : les statuts `NEUTRALIZED` et `AMPLIFIED` sont trop rares
dans les rapports finaux actuels.

### H3 : Qualité Du Rapport

H3 mesure l'utilité du rapport final :

- présence d'un chemin de propagation ;
- explication exploitable ;
- procédure de vérification ;
- remédiation ;
- qualité de lecture pour un analyste sécurité.

Le Reporter produit déjà ces éléments, notamment dans les `final_report.json`.
Exemple :

```text
experimentations/v13/deepseek-chat/webapp_zeta/final_report.json
```

Mais la validation H3 complète nécessite encore des notations humaines en
aveugle. Les métriques existantes sont donc plutôt structurelles que
définitivement humaines.

Métriques H3 structurelles déjà disponibles :

| Projet | Vulnérabilités | Avec chemin | Avec vérification | Avec remédiation |
| --- | ---: | ---: | ---: | ---: |
| `webapp_alpha` | 13 | 100.0 % | 69.2 % | 100.0 % |
| `webapp_epsilon` | 11 | 100.0 % | 72.7 % | 100.0 % |
| `webapp_eta` | 21 | 100.0 % | 42.9 % | 100.0 % |
| `webapp_zeta` | 28 | 100.0 % | 67.9 % | 100.0 % |

Ces chiffres montrent que le Reporter enrichit bien les findings avec des
chemins et des remédiations. En revanche, ils ne remplacent pas une notation
humaine de la qualité de l'explication.

### Coût Et Volume Des Runs v13

Les runs v13 sont journalisés par projet. Les coûts ci-dessous viennent des
`run_metadata.json` persistés dans `experimentations/v13/deepseek-chat/`.

| Projet | Modèle | Appels LLM | Coût USD approximatif |
| --- | --- | ---: | ---: |
| `webapp_alpha` | `deepseek-chat` | 31 | 0.0684 |
| `webapp_beta` | `deepseek-chat` | 763 | 2.0025 |
| `webapp_delta` | `deepseek-chat` | 1934 | 7.8167 |
| `webapp_epsilon` | `deepseek-chat` | 81 | 0.1674 |
| `webapp_eta` | `deepseek-chat` | 102 | 0.2247 |
| `webapp_zeta` | `deepseek-chat` | 191 | 0.5225 |

Le coût dépend fortement :

- du nombre de fichiers analysés ;
- du nombre de dépendances ;
- du nombre de rapports intermédiaires ;
- du niveau d'audit local ;
- du cache disponible ;
- du provider LLM.

### Artefacts Produits Par Projet

Un dossier de campagne ressemble à ceci :

```text
experimentations/v13/deepseek-chat/webapp_zeta/
  baseline_sast.jsonl
  baseline_llm_isolated.jsonl
  baseline_llm_raw_context.jsonl
  vulnchain_results.jsonl
  final_report.json
  h1_metrics.json
  h2_metrics.json
  h3_metrics.json
  run_metadata.json
  graph.json                  # souvent ignoré par Git selon .gitignore
  run_log.jsonl               # souvent ignoré par Git
  llm_calls/                  # souvent ignoré par Git
  module_reports/             # souvent ignoré par Git
```

Rôle des fichiers :

- `baseline_sast.jsonl` : détections C1 ;
- `baseline_llm_isolated.jsonl` : détections C2 ;
- `baseline_llm_raw_context.jsonl` : détections C3 ;
- `vulnchain_results.jsonl` : détections VulnChain converties au format uniforme ;
- `final_report.json` : rapport complet VulnChain ;
- `h1_metrics.json` : métriques H1 du projet ;
- `h2_metrics.json` : métriques structurelles de propagation ;
- `h3_metrics.json` : métriques structurelles de qualité du rapport ;
- `run_metadata.json` : modèle, coût, appels LLM, horodatage ;
- `llm_calls/` : prompts et réponses brutes pour audit ;
- `module_reports/` : rapports intermédiaires par fichier.

### Reproduire Une Campagne

Exemple :

```bash
PYTHONHASHSEED=42 .venv/bin/python experimentations/v13/run_campaign.py deepseek-chat webapp_zeta
```

Puis recalculer les statistiques :

```bash
.venv/bin/python experimentations/v13/stats_analysis.py
```

Une campagne complète appelle beaucoup le LLM. Le runner est donc conçu pour
être reprenable :

- `checkpoint.json` pour les étapes terminées ;
- cache LLM par modèle ;
- `run_log.jsonl` pour la timeline ;
- `llm_calls/` pour les prompts et réponses brutes ;
- `module_reports/` pour les rapports intermédiaires.

Ces artefacts volumineux sont généralement ignorés par Git.

## Tests Et Qualité

Lancer la suite :

```bash
.venv/bin/python -m pytest
```

État validé sur le périmètre complet de tests, exécuté en deux groupes (hors visualisation puis visualisation) :

```text
1110 passed
4 skipped
0 failed
```

Les tests couvrent notamment le parser, les graphes, le matching, les métriques H1/H2/H3, la consolidation, la propagation, la CLI et les visualisations. Cinq tests supplémentaires ciblent le backend sémantique, le chargement d'arêtes externes et les imports paresseux.

Tests ciblés utiles :

```bash
.venv/bin/python -m pytest tests/test_parser*.py
.venv/bin/python -m pytest tests/test_eval*.py
.venv/bin/python -m pytest tests/test_cli_scan.py
```

Outils qualité :

```bash
.venv/bin/ruff check src
.venv/bin/mypy src
```

## Structure Du Dépôt

Vue simplifiée :

```text
v2/
  README.md                         # ce document
  README_ENCADRANT.md               # guide Colab/Drive pour l'encadrant
  pyproject.toml                    # packaging, dépendances, outils qualité
  src/vulnchain/
    cli.py                          # commandes parse/analyze/propagate/report/scan
    parser/                         # découverte, AST, imports, templates, graphe
    agents/                         # Analyzer, Propagator, Reporter, ScanOrchestrator
    llm/                            # clients, config, cache, coût, validation
    prompts/                        # prompts versionnés
    baselines/                      # C1 SAST, C2 isolé, C3 contexte brut
    datasets/                       # schémas et conversions de données
    eval/                           # métriques H1/H2/H3
    experiment/                     # runner reprenable et journalisé
    viz/                            # figures et visualisations
  tests/                            # tests pytest
  test_data/                        # projets vulnérables nettoyés + ground truth
  data/                             # ressources embarquées pour certains runs Colab
  experimentations/                 # campagnes expérimentales
  doc/rapport/                      # mémoire, formalisme, guide expérimental
  doc/article/                      # article, TODO, notes de soumission
  notebooks/                        # notebook expérimental Colab
  sprints/                          # historique de développement story par story
```

Quelques fichiers à lire en priorité :

- [`src/vulnchain/agents/scan.py`](src/vulnchain/agents/scan.py) :
  orchestration réelle du pipeline ;
- [`src/vulnchain/parser/parser_agent.py`](src/vulnchain/parser/parser_agent.py) :
  entrée principale du parseur ;
- [`src/vulnchain/parser/template_links.py`](src/vulnchain/parser/template_links.py) :
  liens contrôleur-template ;
- [`src/vulnchain/agents/propagation_policy.py`](src/vulnchain/agents/propagation_policy.py) :
  politique de propagabilité ;
- [`src/vulnchain/experiment/runner.py`](src/vulnchain/experiment/runner.py) :
  runner expérimental reprenable ;
- [`src/vulnchain/eval/test_data_ground_truth.py`](src/vulnchain/eval/test_data_ground_truth.py) :
  matching H1 sur la vérité terrain.

## Guide De Lecture Du Code

Pour comprendre le projet sans se perdre, il vaut mieux suivre l'ordre suivant.

### 1. Commencer Par Le Pipeline

Lire d'abord :

- [`src/vulnchain/cli.py`](src/vulnchain/cli.py) ;
- [`src/vulnchain/agents/scan.py`](src/vulnchain/agents/scan.py).

Ces deux fichiers répondent aux questions principales :

- quelles commandes existent ;
- quels paramètres sont exposés ;
- quelles étapes sont appelées ;
- quand l'Analyzer ou le Propagator est utilisé ;
- comment le Reporter est appelé.

### 2. Lire Les Modèles

Lire ensuite :

- [`src/vulnchain/parser/models.py`](src/vulnchain/parser/models.py) ;
- [`src/vulnchain/agents/models.py`](src/vulnchain/agents/models.py).

Ces fichiers définissent le vocabulaire du projet. Si vous comprenez
`ProjectGraph`, `LocalReport`, `PropagatedReport` et `FinalReport`, le reste du
code devient beaucoup plus lisible.

### 3. Lire Le Parser

Ordre conseillé :

1. [`src/vulnchain/parser/discovery.py`](src/vulnchain/parser/discovery.py)
2. [`src/vulnchain/parser/ast_parser.py`](src/vulnchain/parser/ast_parser.py)
3. [`src/vulnchain/parser/imports.py`](src/vulnchain/parser/imports.py)
4. [`src/vulnchain/parser/template_links.py`](src/vulnchain/parser/template_links.py)
5. [`src/vulnchain/parser/graph.py`](src/vulnchain/parser/graph.py)
6. [`src/vulnchain/parser/parser_agent.py`](src/vulnchain/parser/parser_agent.py)

Le Parser est déterministe. C'est donc la partie la plus facile à tester sans
clé API.

### 4. Lire Les Agents

Ordre conseillé :

1. [`src/vulnchain/agents/analyzer.py`](src/vulnchain/agents/analyzer.py)
2. [`src/vulnchain/agents/propagator.py`](src/vulnchain/agents/propagator.py)
3. [`src/vulnchain/agents/local_auditor.py`](src/vulnchain/agents/local_auditor.py)
4. [`src/vulnchain/agents/reporter.py`](src/vulnchain/agents/reporter.py)
5. [`src/vulnchain/agents/consolidation.py`](src/vulnchain/agents/consolidation.py)
6. [`src/vulnchain/agents/remediation.py`](src/vulnchain/agents/remediation.py)

Les agents ont une logique commune :

- construire un prompt ;
- appeler le LLM via la couche commune ;
- valider une réponse structurée ;
- convertir la réponse en modèle Pydantic.

### 5. Lire La Couche LLM

Fichiers utiles :

- [`src/vulnchain/llm/config.py`](src/vulnchain/llm/config.py) ;
- [`src/vulnchain/llm/orchestrator.py`](src/vulnchain/llm/orchestrator.py) ;
- [`src/vulnchain/llm/cache.py`](src/vulnchain/llm/cache.py) ;
- [`src/vulnchain/llm/validation.py`](src/vulnchain/llm/validation.py) ;
- [`src/vulnchain/llm/cost.py`](src/vulnchain/llm/cost.py).

Cette couche est importante pour comprendre :

- pourquoi une commande échoue sans clé API ;
- comment le fallback entre providers est construit ;
- comment les appels sont cachés ;
- comment les coûts sont estimés ;
- comment les réponses JSON sont validées.

### 6. Lire Les Expériences

Pour comprendre les résultats :

- [`src/vulnchain/experiment/runner.py`](src/vulnchain/experiment/runner.py) ;
- [`experimentations/v13/run_campaign.py`](experimentations/v13/run_campaign.py) ;
- [`experimentations/v13/stats_analysis.py`](experimentations/v13/stats_analysis.py) ;
- [`experimentations/v13/stats_summary.json`](experimentations/v13/stats_summary.json).

Le runner est conçu pour être auditable : il produit les baselines, VulnChain,
les métriques, les logs, les coûts et les rapports par module.

### 7. Lire Les Tests

Les tests sont souvent le meilleur moyen de comprendre les cas limites :

- `tests/test_cli_*.py` pour l'interface ;
- `tests/test_parser*.py` pour les graphes ;
- `tests/test_eval*.py` pour les métriques ;
- `tests/test_baselines*.py` pour les comparaisons ;
- `tests/test_scan*.py` pour l'orchestration.

La suite est grande, donc il est souvent plus efficace de lancer un sous-ensemble
ciblé pendant le développement.

## Documentation

Documents principaux :

- [`doc/rapport/approche-vulnchain.tex`](doc/rapport/approche-vulnchain.tex) :
  formalisme théorique, graphe, statuts, invariants ;
- [`doc/rapport/guide-experimentation.tex`](doc/rapport/guide-experimentation.tex) :
  protocole H1/H2/H3 ;
- [`README_ENCADRANT.md`](README_ENCADRANT.md) :
  guide pour exécuter le notebook sur Google Colab ;
- [`doc/article/README.md`](doc/article/README.md) :
  état de l'article scientifique ;
- [`doc/article/TODO_soumission.md`](doc/article/TODO_soumission.md) :
  éléments restants pour soumission.

Important : certains fichiers dans `doc/article/` et `sprints/` sont des notes
historiques. Ils expliquent l'évolution du projet, mais les chiffres à citer
pour l'état actuel doivent venir de `experimentations/v13/`.

## Limites Connues

### 1. H1 Est Positive Mais Plus Modeste Que Prévu

L'hypothèse initiale visait un gain F1 de `+0.15` contre le LLM isolé. La
campagne v13 donne plutôt `+0.0486` en agrégé contre C2.

Ce résultat reste intéressant, mais il doit être présenté correctement : la
contribution principale est la réduction des faux positifs et l'explicabilité,
pas une forte hausse de rappel.

### 2. H2 Dépend Fortement Du Type De Graphe

VulnChain propage surtout le long des imports et des liens de templates. Or de
nombreuses vulnérabilités web traversent :

- la base de données ;
- l'état de session ;
- l'ORM ;
- les routes HTTP ;
- les middlewares ;
- les queues ou services externes.

Ces chaînes ne sont pas toujours visibles dans un graphe statique d'imports.

### 3. H2/H3 Nécessitent Encore Des Annotations Humaines

Les protocoles existent, mais les fichiers d'annotation ne sont pas tous
remplis. Les conclusions H2/H3 doivent donc rester prudentes.

### 4. Les Résultats Dépendent Du LLM

Même avec température basse et cache, les performances peuvent varier selon :

- le modèle ;
- le provider ;
- les quotas ;
- les prompts ;
- le coût disponible ;
- les changements d'API.

### 5. Les Données Sont Volontairement Vulnérables

Les projets dans `test_data/` ne doivent pas être déployés. Ils existent pour
tester la détection de vulnérabilités.

## Prochaines Priorités

Pour rendre le projet encore plus solide avant publication ou soutenance, les
priorités sont les suivantes.

### 1. Corriger Les Tests CLI

Les 8 tests échouants concernent `result.stderr` dans les tests Click. La
correction probable est :

- soit instancier `CliRunner(mix_stderr=False)` dans les tests concernés ;
- soit tester `result.output` quand `stdout` et `stderr` sont volontairement
  mélangés.

Cela permettrait de revenir à une suite verte sans changer le pipeline métier.

### 2. Terminer Les Annotations H2/H3

Les fichiers suivants doivent être complétés :

- [`experimentations/v13/deepseek-chat/webapp_zeta/annotations_h2_zeta.csv`](experimentations/v13/deepseek-chat/webapp_zeta/annotations_h2_zeta.csv)
- [`experimentations/v13/deepseek-chat/webapp_zeta/annotations_h3_zeta.csv`](experimentations/v13/deepseek-chat/webapp_zeta/annotations_h3_zeta.csv)

Objectif :

- confirmer ou rejeter les statuts H2 ;
- noter la qualité H3 en aveugle ;
- calculer une précision H2 et un score H3 défendables.

### 3. Recalibrer Le Discours Scientifique

Le projet doit éviter de promettre :

```text
VulnChain améliore C2 de +0.15 F1
```

La formulation plus juste est :

```text
Sur v13, VulnChain conserve le rappel de C2, réduit les faux positifs et
améliore le F1 agrégé de +0.0486 contre C2.
```

Cette formulation est moins spectaculaire, mais beaucoup plus solide.

### 4. Étendre Le Graphe Au-Delà Des Imports

Pour améliorer H2, il faudrait capturer davantage de relations applicatives :

- routes HTTP ;
- middlewares ;
- appels ORM ;
- modèles et schémas ;
- lecture/écriture base de données ;
- flux template plus riches ;
- conventions framework.

Cela rapprocherait VulnChain d'un graphe de flux applicatif plutôt que d'un
simple graphe de dépendances.

### 5. Ajouter Un Document De Reproductibilité Court

Un fichier `REPRODUCE.md` pourrait résumer :

- l'installation ;
- la configuration LLM ;
- les commandes exactes pour reproduire v13 ;
- les coûts attendus ;
- les fichiers générés ;
- les métriques à vérifier.

Le README contient déjà beaucoup de ces informations, mais un document court
serait utile pour une soumission ou un dépôt Zenodo.

## Sécurité Et Publication

Avant de publier ou partager le dépôt :

- ne jamais commiter `src/vulnchain/.env` ;
- ne jamais commiter de clé API ;
- vérifier qu'aucun `*.key`, token ou secret réel n'est présent ;
- ne pas exécuter les applications de `test_data/` en production ;
- éviter d'inclure les fichiers de vérité terrain dans le contexte donné au LLM
  pendant une évaluation ;
- garder les artefacts LLM bruts volumineux hors Git sauf besoin précis.

`.gitignore` exclut déjà :

- `.env` ;
- `src/vulnchain/.env` ;
- `.llm_cache/` ;
- les caches et artefacts lourds d'expérimentation.

## Licence Et Contact

Licence : MIT, voir [`pyproject.toml`](pyproject.toml).

Auteur : TOUNGSI YOUMBISSI Delano Roosvelt  
Email : <delanoroosvelt733@gmail.com>  
Dépôt : <https://github.com/EkodeckStephane/VulnChain>

## Backend de graphe sémantique

Le Parser propose trois backends compatibles avec la même interface :

```bash
vulnchain parse PATH --graph-backend import
vulnchain parse PATH --graph-backend hybrid
vulnchain parse PATH --graph-backend external --semantic-edges edges.jsonl
```

- `import` conserve le graphe structurel fondé sur les imports et les liens de templates ;
- `hybrid` ajoute des faits déterministes de source, sink, sanitizer, route, middleware et taint intraprocédural, ainsi que des relations de middleware conservatrices ;
- `external` permet d'injecter des arêtes file-level exportées par un moteur externe de type CPG/data-flow.

La campagne `experimentations/semantic_graph_campaign/` compare les backends sur les dépôts de test et fournit une étude structurelle H2 ainsi qu'une étude multi-modèle secondaire.

### Résultats structurels du backend hybride

L'étude `experimentations/semantic_graph_campaign/` couvre 7 dépôts et 813 fichiers. Elle extrait 565 faits sémantiques (sources, sinks, sanitizers, routes, middlewares et chemins de taint intraprocéduraux) et ajoute 14 relations de middleware. Sur les 28 chaînes H2 annotées, la connectivité faible reste 28/28 et la comparabilité directionnelle passe de 26/28 avec le backend `import` à 27/28 avec le backend `hybrid`.

Ce résultat indique que le faible taux final de chaînes H2 retrouvées (5/28 dans la campagne principale) ne s'explique pas principalement par une absence de connectivité du graphe. La qualification de propagation et la politique de CWE constituent des verrous majeurs. Les résultats détaillés sont dans `experimentations/semantic_graph_campaign/results.json` et `AUDIT_V6.md`.
