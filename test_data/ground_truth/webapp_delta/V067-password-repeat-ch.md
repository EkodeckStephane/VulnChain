# V067 — Repetitive Registration

- **ID** : `V067-password-repeat-ch`
- **Clé challenge d'origine** : `passwordRepeatChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-20
- **Difficulté (juice-shop)** : 1/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Follow the DRY principle while registering a user.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/frontend/src/app/register/`

## Indices d'origine (challenge author)

  - You can solve this by cleverly interacting with the UI or bypassing it altogether.
  - The obvious repetition in the User Registration form is the Repeat Password field.
  - Try to register with either an empty or different value in Repeat Password.
  - You can solve this challenge by cleverly interacting with the UI or bypassing it altogether.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
