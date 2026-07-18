# V088 — Vulnerable Library

- **ID** : `V088-known-vulnerable-component-ch`
- **Clé challenge d'origine** : `knownVulnerableComponentChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A06:2021 — Vulnerable and Outdated Components
- **CWE** : CWE-1104/CWE-937
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

<a href="/#/contact">Inform the shop</a> about a vulnerable library it is using. (Mention the exact library name and version in your comment)

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/package.json`

## Indices d'origine (challenge author)

  - Report one of two possible answers via the "Customer Feedback" form. Do not forget to submit the library's version as well.
  - Look for possible dependencies related to security in the package.json.bak you probably harvested earlier during the Access a developer’s forgotten backup file challenge.
  - Do some research on the internet for known security issues in the most suspicious application dependencies.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
