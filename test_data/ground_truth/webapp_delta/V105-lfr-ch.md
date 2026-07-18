# V105 — Local File Read

- **ID** : `V105-lfr-ch`
- **Clé challenge d'origine** : `lfrChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A06:2021 — Vulnerable and Outdated Components
- **CWE** : CWE-1104/CWE-937
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Gain read access to an arbitrary local file on the web server.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/dataExport.ts`

## Indices d'origine (challenge author)

  - You should read up on vulnerabilities in popular NodeJs template engines.
  - You should read up on Local File Read (LFR) vulnerabilities in popular NodeJS template engines.
  - Look for an easily forgettable endpoint in Juice Shop to test out the LFR attack.
  - 500 Internal Server Error is always an interesting status code.
  - Fuzzing can also help with this challenge.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
