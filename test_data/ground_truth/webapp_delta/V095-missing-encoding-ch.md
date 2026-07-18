# V095 — Missing Encoding

- **ID** : `V095-missing-encoding-ch`
- **Clé challenge d'origine** : `missingEncodingChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-20
- **Difficulté (juice-shop)** : 1/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Retrieve the photo of Bjoern's cat in "melee combat-mode".

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/fileServer.ts`
- `webapp_delta/frontend/src/app/photo-wall/`

## Indices d'origine (challenge author)

  - Check the Photo Wall for an image that could not be loaded correctly.
  - You just have to (literally) inspect the problem to understand the basic issue.
  - It can also help to try out the Tweet-button of the entry and observe what happens.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
