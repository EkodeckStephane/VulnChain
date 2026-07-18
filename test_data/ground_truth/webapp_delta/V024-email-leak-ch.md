# V024 — Email Leak

- **ID** : `V024-email-leak-ch`
- **Clé challenge d'origine** : `emailLeakChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Perform an unwanted information disclosure by accessing data cross-domain.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/userProfile.ts`
- `webapp_delta/lib/insecurity.ts`

## Indices d'origine (challenge author)

  - Try to find and attack an endpoint that responds with user information. SQL Injection is not the solution here.
  - What ways are there to access data from a web application cross-domain?
  - This challenge uses an old way which is no longer recommended.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/XS_Leaks_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/XS_Leaks_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
