# V080 — Supply Chain Attack

- **ID** : `V080-supply-chain-attack-ch`
- **Clé challenge d'origine** : `supplyChainAttackChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A06:2021 — Vulnerable and Outdated Components
- **CWE** : CWE-1104/CWE-937
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

<a href="/#/contact">Inform the development team</a> about a danger to some of <em>their</em> credentials. (Send them the URL of the <em>original report</em> or an assigned CVE or another identifier of this vulnerability)

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/package.json`

## Indices d'origine (challenge author)

  - This vulnerability will not affect any customer of the shop. It is aimed exclusively at its developers.
  - This is a research-heavy challenge which does not involve any actual hacking.
  - Solving "Access a developer's forgotten backup file" before attempting this challenge will save you from a lot of frustration.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
