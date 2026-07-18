# V003 — Access Log

- **ID** : `V003-access-log-disclosure-ch`
- **Clé challenge d'origine** : `accessLogDisclosureChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A09:2021 — Security Logging and Monitoring Failures
- **CWE** : CWE-778
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Gain access to any access log file of the server.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/logfileServer.ts`
- `webapp_delta/app.ts`

## Indices d'origine (challenge author)

  - Who would want a server access log to be accessible through a web application?
  - Normally, server log files are written to disk on server side and are not accessible from the outside.
  - One particular file found in the folder you might already have found during the "Access a confidential document" challenge might give you an idea who is interested in such a public exposure.
  - Drilling down one level into the file system might not be sufficient.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
