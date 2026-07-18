# V055 — Nested Easter Egg

- **ID** : `V055-easter-egg-level-two-ch`
- **Clé challenge d'origine** : `easterEggLevelTwoChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-310/CWE-327/CWE-338
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Apply some advanced cryptanalysis to find the real easter egg.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/easterEgg.ts`

## Indices d'origine (challenge author)

  - You might have to peel through several layers of tough-as-nails encryption for this challenge.
  - Make sure you solve Find the hidden easter egg first.
  - You might have to peel through several layers of tough-as-nails encryption for this challenge.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
