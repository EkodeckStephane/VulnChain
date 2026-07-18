# V009 — NFT Takeover

- **ID** : `V009-nft-unlock-ch`
- **Clé challenge d'origine** : `nftUnlockChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Take over the wallet containing our official Soul Bound Token (NFT).

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/data/static/web3-snippets/`
- `webapp_delta/routes/wallet.ts`

## Indices d'origine (challenge author)

  - Find the seed phrase posted accidentally.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
