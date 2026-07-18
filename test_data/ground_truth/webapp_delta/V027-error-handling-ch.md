# V027 — Error Handling

- **ID** : `V027-error-handling-ch`
- **Clé challenge d'origine** : `errorHandlingChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE** : CWE-16
- **Difficulté (juice-shop)** : 1/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Provoke an error that is neither very gracefully nor consistently handled.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/app.ts`
- `webapp_delta/routes/`

## Indices d'origine (challenge author)

  - Try to submit bad input to forms. Alternatively tamper with URL paths or parameters.
  - This challenge actually triggers from various possible error conditions.
  - You can try to submit bad input to forms to provoke an improper error handling.
  - Tampering with URL paths or parameters might also trigger an unforeseen error.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
