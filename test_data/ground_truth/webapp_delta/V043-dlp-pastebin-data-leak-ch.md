# V043 — Leaked Unsafe Product

- **ID** : `V043-dlp-pastebin-data-leak-ch`
- **Clé challenge d'origine** : `dlpPastebinDataLeakChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Identify an unsafe product that was removed from the shop and <a href="/#/contact">inform the shop</a> which ingredients are dangerous.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/search.ts`

## Indices d'origine (challenge author)

  - Your own SQLi and someone else's Ctrl-V will be your accomplices in this challenge!
  - You must first identify the "unsafe product" which ist not available any more in the shop.
  - Solving the "Order the Christmas special offer of 2014" challenge might give it to you as by-catch.
  - The actual data you need to solve this challenge was leaked on the same platform that was involved in the "Dumpster dive the Internet for a leaked password and log in to the original user account it belongs to" challenge.
  - Google is a particularly good accomplice in this challenge.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
