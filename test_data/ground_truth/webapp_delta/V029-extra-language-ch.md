# V029 — Extra Language

- **ID** : `V029-extra-language-ch`
- **Clé challenge d'origine** : `extraLanguageChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-307
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Retrieve the language file that never made it into production.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/languages.ts`
- `webapp_delta/i18n/`

## Indices d'origine (challenge author)

  - First you should find out how the languages are technically changed in the user interface.
  - Guessing will most definitely not work in this challenge.
  - Brute force is not the only option for this challenge, but a perfectly viable one.
  - Investigate online what languages are actually available.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
