# V032 — Forged Feedback

- **ID** : `V032-forged-feedback-ch`
- **Clé challenge d'origine** : `forgedFeedbackChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-285/CWE-639/CWE-862
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Post some feedback in another user's name.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/feedback.ts`

## Indices d'origine (challenge author)

  - You can solve this by tampering with the user interface or by intercepting the communication with the RESTful backend.
  - To find the client-side leverage point, closely analyze the HTML form used for feedback submission.
  - The backend-side leverage point is similar to some of the XSS challenges found in OWASP Juice Shop.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
