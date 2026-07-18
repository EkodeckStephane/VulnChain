# V044 — Legacy Typosquatting

- **ID** : `V044-typosquatting-npm-ch`
- **Clé challenge d'origine** : `typosquattingNpmChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A06:2021 — Vulnerable and Outdated Components
- **CWE** : CWE-1104/CWE-937
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

<a href="/#/contact">Inform the shop</a> about a typosquatting trick it has been a victim of at least in `v6.2.0-SNAPSHOT`. (Mention the exact name of the culprit)

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/package.json`
- `webapp_delta/ftp/`

## Indices d'origine (challenge author)

  - This challenge has nothing to do with mistyping web domains. Investigate the forgotten developer's backup file instead.
  - Investigating the forgotten developer’s backup file might bring some insight.
  - "Malicious packages in npm" is a worthwhile read on Ivan Akulov’s blog.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
