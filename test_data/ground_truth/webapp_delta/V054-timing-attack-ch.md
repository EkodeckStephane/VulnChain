# V054 — Multiple Likes

- **ID** : `V054-timing-attack-ch`
- **Clé challenge d'origine** : `timingAttackChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-307
- **Difficulté (juice-shop)** : 6/6
- **Sévérité estimée** : critical
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Like any review at least three times as the same user.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/likeProductReviews.ts`

## Indices d'origine (challenge author)

  - Punctuality is the politeness of kings.
  - Every user is (almost) immediately associated with the review they "liked" to prevent abuse of that functionality.
  - Did you really think clicking the "like" button three times in a row really fast would be enough to solve a ⭐⭐⭐⭐⭐⭐ challenge?
  - The underlying flaw of this challenge is a Race Condition.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
