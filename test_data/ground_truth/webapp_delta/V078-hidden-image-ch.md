# V078 — Steganography

- **ID** : `V078-hidden-image-ch`
- **Clé challenge d'origine** : `hiddenImageChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-656
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

<a href="/#/contact">Rat out</a> a notorious character hiding in plain sight in the shop. (Mention the exact name of the character)

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/data/static/`

## Indices d'origine (challenge author)

  - There is not the slightest chance that you can spot the hidden character with the naked eye.
  - You will need very specialized tool assistance for this challenge.
  - The effective difficulty of this challenge depends a lot on what tools you pick to tackle it.
  - This challenge cannot be solved by just reading our "Lorem Ipsum"-texts carefully.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
