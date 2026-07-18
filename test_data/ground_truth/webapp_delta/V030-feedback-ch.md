# V030 — Five-Star Feedback

- **ID** : `V030-feedback-ch`
- **Clé challenge d'origine** : `feedbackChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-285/CWE-639/CWE-862
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Get rid of all 5-star customer feedback.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/feedback.ts`
- `webapp_delta/models/feedback.ts`

## Indices d'origine (challenge author)

  - Once you found admin section of the application, this challenge is almost trivial.
  - Nothing happens when you try to delete feedback entries? Check the JavaScript console for errors!

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
