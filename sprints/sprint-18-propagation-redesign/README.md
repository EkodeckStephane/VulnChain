# Sprint 18 — Refonte de la propagation (exploitabilité, pas atteignabilité)

- Date de début : 2026-05-25
- Date de fin cible : 2026-05-27
- Objectif : corriger la sur-propagation massive (790–995 arêtes pour 2 vraies
  propagations sur zeta) en remplaçant *« A importe B vulnérable ⇒ propage »* par
  *« A propage seulement si A utilise réellement le symbole vulnérable de B, avec
  preuve d'usage »*.

## Contexte (diagnostic v4)

Audit complet du pipeline (scan → propagator → consolidation → reporter). Trois
causes cumulées de sur-propagation :

1. **Propagateur biaisé** : `propagator_prompt.md` impose *« Doubt ⇒ PROPAGATED »*.
2. **Propagation transitive aveugle** : `loader.py::_flatten_context` injecte les
   vulns héritées des dépendances dans le contexte, sans vérifier l'usage réel →
   `config.py` (importé partout) atteint tous ses importeurs transitifs.
3. **Énumération combinatoire** : `consolidation.py::compute_propagation_paths`
   énumère tous les chemins simples (×50/observateur) → 293 « chemins » pour une
   seule vuln de `config.py`.

Défaut conceptuel central : **on ne teste jamais l'exploitabilité** (la fonction
vulnérable est-elle appelée ? une donnée attaquant y arrive-t-elle ?). Voir la
mémoire `project_h1_sink_vs_absence.md`.

## Exigence utilisateur (verbatim, 2026-05-25)

> « quand il y a propagation on doit mettre ce qui dans l'autre module est
> vulnérable et comment ça peut être utilisé par un autre fichier ; et quand le
> fichier est vulnérable via une dépendance on doit dire où et pourquoi c'est
> vulnérable. »

Cette exigence **EST** le mécanisme de gating : exiger le *quoi* (symbole
vulnérable de la dépendance), le *comment/où* (site d'usage dans le fichier
courant) et le *pourquoi* (justification) rend impossible la propagation d'une
propriété module (secret de `config.py` : aucun site d'usage) ou vers un simple
importeur qui n'appelle rien.

## Décisions de conception

- **Gating en deux couches** : (a) filtre **déterministe par famille de CWE**
  (sink à flux de données = propageable ; secret/config/contrôle-manquant =
  propriété locale, jamais propagée) ; (b) **gate applicatif** dans
  `PropagatorAgent` : toute vuln `propagated`/`amplified` sans preuve d'usage
  (champ `usage_explanation` vide/insuffisant) est **rétrogradée en
  `not_applicable`**. Le prompt demande, l'agent impose.
- **Champs d'explicabilité optionnels** au niveau modèle (rétro-compatibles), gate
  appliqué côté agent → pas de rupture du fallback I4 ni des rapports persistés.
- **Le parser ne porte pas les plages de fonctions** → pas de découpage AST dans ce
  sprint ; le gating fin (symbole) est délégué au LLM via les champs d'usage. Un
  raffinement AST (B) est reporté en S18.4.

## Epics & stories

### Epic 1 — Gating de la propagation
- [`S18.1` — Filtre de propageabilité par famille de CWE (A)](stories/S18.1-propagability-cwe-filter.md) — `En revue` (filtre CWE + 4 tests ; effet zeta −84/−90 %)
- [`S18.2` — Explicabilité (quoi/où/pourquoi) + gate applicatif + prompt sceptique (C + exigence)](stories/S18.2-explainability-and-gate.md) — `En revue` (champs InheritedVuln + gate agent + prompt v0.5.0 ; tests verts)

### Epic 2 — Mesure honnête
- [`S18.3` — Chemin représentatif + métrique de relations H2 (D)](stories/S18.3-h2-relation-metric.md) — `En cours` (consolidation `shortest_only` + `eval/h2_relations.py` faits ; intégration runner `h2_metrics.json` + relevé sur v5 restants)

### Epic 3 — Raffinement (reporté)
- `S18.4` — Gating au niveau symbole via AST (call-graph léger) — `Reporté` (après v5)

## Audit pré-v5 (2026-05-25) — findings critiques corrigés

Audit complet en 4 volets (S18, pipeline cœur, parser/graphe, eval/runner). Le
volet adversarial S18 a révélé **un défaut bloquant** : le gate (C) et
`shortest_only` (D) n'étaient **pas branchés dans le pipeline réel** — le
prototype 790→40 mesurait un re-filtrage que la vraie chaîne ne produisait pas.
Corrigés :
- **F1** : `consolidation.flatten_reports` ignore désormais les héritées
  `NOT_APPLICABLE` (le gate retire réellement la relation). H1 préservé (les
  détections viennent du `source_file` d'origine, cf. `mapping.py`).
- **F2** : `reporter.report` appelle `compute_propagation_paths(..., shortest_only=True)`.
- **F4** : le gate exige aussi `vulnerable_symbol` (pas seulement une ligne).
- **F3** : ajout CWE-943/1321/470/88/93/99 (sinks JS/NoSQL, pour beta/gamma/delta).
Autres findings non bloquants pour zeta (à documenter dans le mémoire) : C1 SAST
amputé d'eslint sur JS/TS ; matching H1 par basename (risque de crédit croisé
`menu/utils.py`↔`admin/utils.py`) ; famille CWE-200 large ; `gt_import_chains_found`
= borne indicative non directionnelle. Parser/graphe **fiables** sur zeta (S17.9
porte 12 arêtes indispensables, 0 fausse arête). Pipeline cœur **sûr** (parité
C2≡analyseur confirmée, isolation des erreurs par fichier).

## Bilan (en cours)
- **Prototype validé sur le cache zeta** (sans re-run) : relations de propagation
  790 → **40** (deepseek) et 995 → **34** (gemini) avec A+D ; **les vraies chaînes
  SSRF (CWE-918) et RCE (CWE-78) sont conservées**. Le résidu (~28 relations) est
  une seule vuln d'un util d'auth partagé, que le gate C (preuve d'usage) coupera
  après v5.
- Code complet pour A, C, explicabilité, D (consolidation + extracteur). 0
  régression (8 échecs CLI pré-existants = bug `click`/CliRunner stderr).
- Reste : wiring `runner._compute_h2` + campagne **v5** (cache propagateur invalidé)
  pour les chiffres définitifs avec le gate actif.
