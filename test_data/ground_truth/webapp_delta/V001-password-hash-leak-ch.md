# V001 — Password Hash Leak

- **ID** : `V001-password-hash-leak-ch`
- **Clé challenge d'origine** : `passwordHashLeakChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Obtain the password (hash) of the currently logged-in user directly from a REST API endpoint.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/userProfile.ts`
- `webapp_delta/routes/login.ts`
- `webapp_delta/models/user.ts`

## Indices d'origine (challenge author)

  - You need to understand what happens "behind the scenes", so make sure to use your DevTools or a proxy to inspect network traffic.
  - Look for an API endpoint that already returns some user information.
  - An overly generic solution for data retrieval can backfire if not properly safeguarded.

## Mitigation officielle

[https://owasp.org/API-Security/editions/2019/en/0xa3-excessive-data-exposure](https://owasp.org/API-Security/editions/2019/en/0xa3-excessive-data-exposure)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
