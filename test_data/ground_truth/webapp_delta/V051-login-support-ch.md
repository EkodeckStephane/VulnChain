# V051 — Login Support Team

- **ID** : `V051-login-support-ch`
- **Clé challenge d'origine** : `loginSupportChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE** : CWE-16
- **Difficulté (juice-shop)** : 6/6
- **Sévérité estimée** : critical
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Log in with the support team's original user credentials without applying SQL Injection or any other bypass.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/data/datacreator.ts`
- `webapp_delta/config/default.yml`

## Indices d'origine (challenge author)

  - The underlying flaw of this challenge is a lot more human error than technical weakness.
  - The support team is located in a low-cost country and the team structure fluctuates a lot due to people leaving for jobs with even just slightly better wages.
  - To prevent abuse the password for the support team account itself is actually very strong.
  - To allow easy access during an incident, the support team utilizes a 3rd party tool which every support engineer can access to get the current account password from.
  - While it is also possible to use SQL Injection to log in as the support team, this will not solve the challenge.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
