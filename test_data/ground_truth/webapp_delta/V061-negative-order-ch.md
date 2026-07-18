# V061 — Payback Time

- **ID** : `V061-negative-order-ch`
- **Clé challenge d'origine** : `negativeOrderChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-20
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Place an order that makes you rich.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/order.ts`
- `webapp_delta/models/basketitem.ts`

## Indices d'origine (challenge author)

  - You literally need to make the shop owe you any amount of money.
  - Investigate the shopping basket closely to understand how it prevents you from creating orders that would fulfil the challenge.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
