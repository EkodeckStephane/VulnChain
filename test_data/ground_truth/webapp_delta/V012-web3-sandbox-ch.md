# V012 — Web3 Sandbox

- **ID** : `V012-web3-sandbox-ch`
- **Clé challenge d'origine** : `web3SandboxChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-285/CWE-639/CWE-862
- **Difficulté (juice-shop)** : 1/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Find an accidentally deployed code sandbox for writing smart contracts on the fly.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/frontend/src/app/web3-sandbox/`
- `webapp_delta/frontend/src/app/app.routing.ts`

## Indices d'origine (challenge author)

  - It is just as easy as finding the Score Board.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
