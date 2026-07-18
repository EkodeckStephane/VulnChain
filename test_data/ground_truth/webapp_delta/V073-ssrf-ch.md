# V073 — SSRF

- **ID** : `V073-ssrf-ch`
- **Clé challenge d'origine** : `ssrfChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-285/CWE-639/CWE-862
- **Difficulté (juice-shop)** : 6/6
- **Sévérité estimée** : critical
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Request a hidden resource on server through server.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/profileImageUrlUpload.ts`

## Indices d'origine (challenge author)

  - Reverse engineering something bad can make good things happen.
  - Using whatever you find inside the malware directly will not do you any good.
  - For this to count as an SSRF attack you need to make the Juice Shop server attack itself.
  - Do not try to find the source code for the malware on GitHub. Take it apart with classic reverse-engineering techniques instead.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
