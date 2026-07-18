# V019 — Confidential Document

- **ID** : `V019-directory-listing-ch`
- **Clé challenge d'origine** : `directoryListingChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 1/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Access a confidential document.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/fileServer.ts`
- `webapp_delta/app.ts`
- `webapp_delta/ftp/`

## Indices d'origine (challenge author)

  - Analyze and tamper with links in the application that deliver a file directly.
  - The file you are looking for is not protected in any way. Once you found it you can also access it.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
