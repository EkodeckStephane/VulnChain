# V072 — Retrieve Blueprint

- **ID** : `V072-retrieve-blueprint-ch`
- **Clé challenge d'origine** : `retrieveBlueprintChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Deprive the shop of earnings by downloading the blueprint for one of its products.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/fileServer.ts`
- `webapp_delta/data/static/`

## Indices d'origine (challenge author)

  - Check for products which seem like a natural fit for being based on a blueprint.
  - You might want to pay attention to the images of the identified product candidates.
  - For your inconvenience the blueprint was not misplaced into the same place like so many others forgotten files covered in this chapter.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
