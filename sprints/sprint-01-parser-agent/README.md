# Sprint 01 — Agent Parseur

- Date de début : 2026-05-04
- Date de fin cible : 2026-05-04
- Date de clôture effective : 2026-05-04
- Objectif : livrer un Agent Parseur déterministe complet (Phases 1 à 3 du pipeline VulnChain) avec packaging, CLI et couverture de tests, conformément aux §1, §2, §3 et §6.2 de [doc/rapport/approche-vulnchain.tex](../../doc/rapport/approche-vulnchain.tex).

## Périmètre

L'Agent Parseur transforme un répertoire source (Python et/ou JavaScript) en un objet `ProjectGraph` $\mathcal{P}_G = \langle V, E, T, \mathcal{C}, \mathcal{U} \rangle$ exploitable par les agents LLM (Analyseur, Propagateur) en aval. Aucun appel LLM n'est réalisé dans ce sprint : la sortie est entièrement déterministe et reproductible.

## Epics

### Epic 1 — Pipeline Parser (Phases 1 à 3)
- Objectif : implémenter de bout en bout les phases 1 à 3 du pipeline avec vérification des invariants I1 et I2.
- Stories :
  - [`S1.1` — Discovery des fichiers sources](stories/S1.1-discovery.md) — `Terminé`
  - [`S1.2` — Parsing AST et extraction d'imports](stories/S1.2-ast-extraction.md) — `Terminé`
  - [`S1.3` — Résolution de chemin](stories/S1.3-import-resolution.md) — `Terminé`
  - [`S1.4` — Contraction Tarjan et tri topologique Kahn](stories/S1.4-graph-tarjan-kahn.md) — `Terminé`
  - [`S1.5` — Orchestration Parser et CLI](stories/S1.5-parser-orchestration-cli.md) — `Terminé`

## Bilan

### Livré
- Package Python `vulnchain` v0.1.0 ([pyproject.toml](../../pyproject.toml), build hatchling, PEP 621).
- Sept modules Python documentés (anglais, docstrings PEP 257) :
  - [src/vulnchain/parser/models.py](../../src/vulnchain/parser/models.py)
  - [src/vulnchain/parser/discovery.py](../../src/vulnchain/parser/discovery.py)
  - [src/vulnchain/parser/ast_parser.py](../../src/vulnchain/parser/ast_parser.py)
  - [src/vulnchain/parser/imports.py](../../src/vulnchain/parser/imports.py)
  - [src/vulnchain/parser/graph.py](../../src/vulnchain/parser/graph.py)
  - [src/vulnchain/parser/parser_agent.py](../../src/vulnchain/parser/parser_agent.py)
  - [src/vulnchain/cli.py](../../src/vulnchain/cli.py)
- Cinq jeux de fixtures ([tests/fixtures/](../../tests/fixtures/)) : Python simple, Python avec cycle, JS simple, JS avec cycle, projet mixte avec exclusions.
- 39 tests unitaires et d'intégration, tous passants en 0,68 s.
- Vérification CLI fonctionnelle (`vulnchain parse <path>` JSON / `--summary`).

### Reporté
- Aucun. Le périmètre du sprint a été tenu intégralement.

### Leçons apprises
- La contrainte `min_length=2` initiale sur `SuperNode.members` était trop stricte : un fichier avec une boucle réflexive (self-loop) constitue une SCC non triviale légitime. Relâché à `min_length=1` après le premier tour de pytest.
- Le choix de `pyproject.toml` + hatchling permet l'installation directe en mode éditable (`pip install -e ".[dev]"`) ainsi que l'install ultérieure dans Colab via `pip install git+https://...`. À privilégier sur `requirements.txt` pour la suite.
- Tree-sitter 0.23+ requiert un `Parser` par appel ; il est non thread-safe. Cache uniquement les `Language` (deux par projet, donc négligeable).
