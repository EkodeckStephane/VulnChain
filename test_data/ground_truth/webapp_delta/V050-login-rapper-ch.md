# V050 — Login MC SafeSearch

- **ID** : `V050-login-rapper-ch`
- **Clé challenge d'origine** : `loginRapperChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Log in with MC SafeSearch's original user credentials without applying SQL Injection or any other bypass.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/data/datacreator.ts`

## Indices d'origine (challenge author)

  - MC SafeSearch is a rapper who produced the song "Protect Ya' Passwordz" which explains password & sensitive data protection very nicely.
  - After watching the music video of this song, you should agree that even ⭐⭐ is a slightly exaggerated difficulty rating for this challenge.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
