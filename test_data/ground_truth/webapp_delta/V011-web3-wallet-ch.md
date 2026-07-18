# V011 — Wallet Depletion

- **ID** : `V011-web3-wallet-ch`
- **Clé challenge d'origine** : `web3WalletChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : OWASP catégorie variée
- **CWE** : CWE varié
- **Difficulté (juice-shop)** : 6/6
- **Sévérité estimée** : critical
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Withdraw more ETH from the new wallet than you deposited.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/wallet.ts`
- `webapp_delta/data/static/contractABIs.ts`

## Indices d'origine (challenge author)

  - Try to exploit the contract of the wallet.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
