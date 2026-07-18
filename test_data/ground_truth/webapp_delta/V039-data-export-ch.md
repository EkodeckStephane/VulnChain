# V039 — GDPR Data Theft

- **ID** : `V039-data-export-ch`
- **Clé challenge d'origine** : `dataExportChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Steal someone else's personal data without using Injection.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/dataExport.ts`

## Indices d'origine (challenge author)

  - Trick the regular Data Export to give you more than actually belongs to you.
  - You should not try to steal data from a "vanilla" user who never even ordered something at the shop.
  - As everything about this data export functionality happens on the server-side, it won’t be possible to just tamper with some HTTP requests to solve this challenge.
  - Inspecting various server responses which contain user-specific data might give you a clue about the mistake the developers made.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
