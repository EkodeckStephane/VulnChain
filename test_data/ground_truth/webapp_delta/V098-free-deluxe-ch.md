# V098 — Deluxe Fraud

- **ID** : `V098-free-deluxe-ch`
- **Clé challenge d'origine** : `freeDeluxeChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-20
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Obtain a Deluxe Membership without paying for it.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/deluxe.ts`

## Indices d'origine (challenge author)

  - Look closely at what happens when you attempt to upgrade your account.
  - Go to the payment page for a deluxe membership and try paying through different methods.
  - Try inspecting the requests that go out for each of these methods, using the browser’s developer tools.
  - Maybe playing around with the parameters in these requests could reveal something interesting.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
