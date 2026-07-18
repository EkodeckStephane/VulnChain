# V106 — Mass Dispel

- **ID** : `V106-close-notifications-ch`
- **Clé challenge d'origine** : `closeNotificationsChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : OWASP catégorie variée
- **CWE** : CWE varié
- **Difficulté (juice-shop)** : 1/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Close multiple "Challenge solved"-notifications in one go.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/frontend/src/app/Services/`

## Indices d'origine (challenge author)

  - Either check the official documentation or inspect a notification UI element directly.
  - This challenge is most easily solvable immediately after a server restart.
  - Alternatively you can also inspect any "Challenge solved"-notification in your browser to understand its convenience feature.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : non
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
