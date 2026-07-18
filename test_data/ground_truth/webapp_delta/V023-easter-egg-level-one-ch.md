# V023 — Easter Egg

- **ID** : `V023-easter-egg-level-one-ch`
- **Clé challenge d'origine** : `easterEggLevelOneChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-285/CWE-639/CWE-862
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Find the hidden <a href="https://en.wikipedia.org/wiki/Easter_egg_(media)" target="_blank">easter egg</a>.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/fileServer.ts`
- `webapp_delta/ftp/`

## Indices d'origine (challenge author)

  - If you solved one of the four file access challenges, you already know where to find the easter egg.
  - Simply reuse the trick that already worked for the files above.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
