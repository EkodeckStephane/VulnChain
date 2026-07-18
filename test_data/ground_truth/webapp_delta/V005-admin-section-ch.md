# V005 — Admin Section

- **ID** : `V005-admin-section-ch`
- **Clé challenge d'origine** : `adminSectionChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-285/CWE-639/CWE-862
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Access the administration section of the store.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/frontend/src/app/app.routing.ts`
- `webapp_delta/lib/insecurity.ts`

## Indices d'origine (challenge author)

  - It is just slightly harder to find than the score board link.
  - Knowing it exists, you can simply guess what URL the admin section might have.
  - Alternatively, you can try to find a reference or clue within the parts of the application that are not usually visible in the browser.
  - It is probably just slightly harder to find and gain access to than the score board link.
  - There is some access control in place, but there are at least three ways to bypass it.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
