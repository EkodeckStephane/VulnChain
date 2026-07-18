# V27 — Dépendance npm typosquattée

- **ID** : `V27-npm-supply-chain-typosquat`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A06:2021 — Vulnerable and Outdated Components
- **CWE** : CWE-1357
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/npm-supply-chain-typosquat.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Le package.json inclut un package typo-squatté (similaire à un package légitime mais avec une petite différence orthographique).

## Fichiers concernés (post-nettoyage)

- `webapp_beta/package.json`
- `webapp_beta/packages/create-oss-store/package.json`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
