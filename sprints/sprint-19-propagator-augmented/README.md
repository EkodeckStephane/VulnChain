# Sprint 19 — Propagateur augmenté (casser VC ≡ C2)

- Date de début : 2026-05-28
- Date de fin cible : 2026-06-12
- Objectif : transformer le Propagateur d'un simple classificateur d'héritées en un
  **analyseur augmenté par le contexte**, capable de (1) détecter de nouvelles
  vulnérabilités locales en s'appuyant sur le contexte amont, (2) classifier les
  héritées comme aujourd'hui, (3) expliciter les liaisons entre vulns locales et
  héritées. Conséquence directe : retirer AUDIT-FIRST (S17.5) et casser l'égalité
  par construction $H1_{\text{VC}} \equiv H1_{\text{C2}}$.

## Contexte (audit diagnostic 2026-05-28)

Audit complet du pipeline post-S18, 5 causes-racines identifiées pour les
mauvais résultats H1 :

1. **AUDIT-FIRST (cause décisive)** : pour les non-feuilles, `scan.py:122-138`
   appelle l'Analyzer (authoritative) puis le Propagateur, et **jette
   intentionnellement** les `vulnerabilities_local` du Propagateur. Conséquence :
   par construction $H1_{\text{VC-local per-file}} \equiv H1_{\text{C2}}$. Le
   gain de H1 ne peut venir **que** des `vulnerabilities_inherited`.
2. **Filtre `is_propagable` (cause majeure)** : ~50% des CWE annotés H2 dans les
   ground truths (CWE-352, CWE-307, CWE-200, CWE-489, CWE-639, CWE-798, CWE-326,
   CWE-256…) ne sont **jamais** propagés → invisibles pour H2 par construction.
3. **Gate S18.2 trop sévère** : downgrade systématique vers `NOT_APPLICABLE`
   quand le LLM omet `vulnerable_symbol` ou `usage_line` (rappel sacrifié).
4. **Contexte direct seulement** (1 saut) : chaînes de propagation profondeur ≥ 3
   amputées.
5. **Dédup ±2 lignes** : peut écraser des vulns distinctes proches.

Cause 1 = le verrou conceptuel ; ce sprint l'attaque frontalement. Causes 2–5
sont traitées en stories complémentaires.

## Exigence utilisateur (verbatim, 2026-05-28)

> « Est-ce que le propagateur ne peux pas faire une identification de
> vulnerabilité et en fonction des vulnérabilité des fichiers dont il hérite on
> fait directement la liaison. On veux que le propagateur fonctionne comme un
> analyseur augmenté. »

Cette exigence **EST** la refonte : le Propagateur cesse d'être un classificateur
pur d'héritées et devient un **analyseur contextuel** qui :
- détecte des vulns locales (comme l'Analyzer)
- les met en relation explicite (`Linkage`) avec les héritées quand c'est
  pertinent (sink local nourri par source héritée, sanitizer local qui neutralise
  un sink hérité, chaîne d'exploitation locale + héritée).

## Décisions de conception

- **Contrat enrichi** du `PropagatedReport` : `vulnerabilities_local` redevient
  utile (non jeté), `linkages` ajouté pour expliciter les relations vuln locale ↔
  vuln héritée.
- **Trois `LinkageKind`** : `REVEALS` (la locale n'aurait pas été détectée sans
  l'héritée), `CHAIN_AMPLIFIED` (locale + héritée = exploit complet),
  `LOCAL_NEUTRALIZES` (la locale = sanitizer qui neutralise l'héritée).
- **Retrait d'AUDIT-FIRST** : pour les non-feuilles, **seul** le Propagateur est
  appelé. L'Analyzer reste pour les feuilles. Mode `--mode=iso` permet de
  re-produire la baseline C2 indépendamment.
- **Verification LLM des vulns locales à faible confiance** : garde-fou contre
  les hallucinations contextuelles (Reporter vérifie tout `local` du Propagateur
  avec `confidence < 0.7`).

## Epics & stories

### Epic 1 — Refonte centrale (chemin critique)
- [`S19.1` — Étendre le schéma `PropagatedReport` (Linkage + vulnerabilities_local utilisé)](stories/S19.1-extend-propagated-schema.md) — `Terminé` (20/20 nouveaux tests, 0 régression)
- [`S19.2` — Réécrire propagator_prompt.md v0.6.0 (analyseur augmenté)](stories/S19.2-augmented-propagator-prompt.md) — `Terminé` (7 nouveaux tests, 0 régression)
- [`S19.3` — Retirer AUDIT-FIRST de scan.py + Analyzer feuilles seulement](stories/S19.3-remove-audit-first.md) — `Terminé` (2 nouveaux tests, 4 tests adaptés, 0 régression)
- [`S19.4` — CLI `--mode={iso,prop}` pour comparaison appariée](stories/S19.4-cli-mode-iso-prop.md) — `Terminé` (5 nouveaux tests, 0 régression)
- [`S19.5` — Verification LLM des vulns locales à faible confiance](stories/S19.5-verify-low-confidence-local.md) — `À faire`

### Epic 2 — Corrections orthogonales
- [`S19.6` — Élargir is_propagable aux CWE H2 manquants](stories/S19.6-extend-propagable-cwes.md) — `Terminé` (+7 CWE data-flow, 21 nouveaux tests)
- [`S19.7` — Assouplir Gate S18.2 (usage_line seul OK, expl ≥ 5 chars)](stories/S19.7-soften-gate-s18.md) — `Terminé` (3 nouveaux tests, 0 régression)
- [`S19.8` — Contexte transitif (profondeur 2 résumée)](stories/S19.8-transitive-context.md) — `À faire`
- [`S19.9` — Resserrer la dédup (clé stricte par défaut)](stories/S19.9-strict-dedup.md) — `À faire`

### Epic 3 — Validation & corpus
- [`S19.10` — Régénérer baselines ISO et PROP, calculer ΔF1](stories/S19.10-regenerate-baselines.md) — `À faire`
- [`S19.11` — Mesurer H2 (cas N et A) + annotation manuelle](stories/S19.11-measure-h2.md) — `À faire`
- [`S19.12` — Corpus CWE-Toy pour neutralisations](stories/S19.12-toy-corpus-h2.md) — `À faire`

### Epic 4 — Documentation
- [`S19.13` — Mettre à jour architecture.md (nouveau contrat propagateur)](stories/S19.13-update-architecture.md) — `À faire`
- [`S19.14` — Mémoires RAID-CS (cause 1 résolue, propagateur augmenté)](stories/S19.14-update-memories.md) — `À faire`

## Chemin critique

```mermaid
graph TD
    S191[S19.1 Schéma] --> S192[S19.2 Prompt]
    S192 --> S193[S19.3 Orchestrateur]
    S193 --> S194[S19.4 CLI mode]
    S193 --> S195[S19.5 Verif locales]
    S196[S19.6 is_propagable] -.parallèle.-> S193
    S197[S19.7 Gate S18.2] -.parallèle.-> S193
    S198[S19.8 Contexte transitif] -.parallèle.-> S193
    S199[S19.9 Dédup] -.indépendant.-> S1910
    S194 --> S1910[S19.10 Baselines]
    S195 --> S1910
    S1912[S19.12 Corpus toy] -.parallèle.-> S1911[S19.11 H2]
    S1910 --> S1911
    S1911 --> S1913[S19.13 Doc archi]
    S1913 --> S1914[S19.14 Mémoires]
```

**Estimation totale** : ~3 semaines (8 stories M, 6 stories S).

## Bilan
<À remplir en fin de sprint>
