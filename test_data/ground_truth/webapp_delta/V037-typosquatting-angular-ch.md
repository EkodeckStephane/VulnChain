# V037 — Frontend Typosquatting

- **ID** : `V037-typosquatting-angular-ch`
- **Clé challenge d'origine** : `typosquattingAngularChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A06:2021 — Vulnerable and Outdated Components
- **CWE** : CWE-1104/CWE-937
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

<a href="/#/contact">Inform the shop</a> about a typosquatting imposter that dug itself deep into the frontend. (Mention the exact name of the culprit)

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/dataExport.ts`
- `webapp_delta/package.json`

## Indices d'origine (challenge author)

  - This challenge has nothing to do with mistyping web domains. There is no conveniently misplaced file helping you with this one either. Or is there?
  - This challenge has nothing to do with URLs or domains.
  - Other than for its legacy companion, combing through the package.json.bak does not help for this challenge.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
