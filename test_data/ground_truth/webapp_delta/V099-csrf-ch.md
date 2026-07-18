# V099 — CSRF

- **ID** : `V099-csrf-ch`
- **Clé challenge d'origine** : `csrfChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-285/CWE-639/CWE-862
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Change the name of a user by performing Cross-Site Request Forgery from <a href="http://htmledit.squarefree.com">another origin</a>.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/userProfile.ts`
- `webapp_delta/lib/insecurity.ts`

## Indices d'origine (challenge author)

  - Find a form which updates the username and then construct a malicious page in the online HTML editor. You probably need an older browser version for this.
  - Take a look at what happens when you change the username within the profile page.
  - Search for information about CSRF attacks and look out for examples that can be applied to this challenge.
  - Write the code for the CSRF attack within http://htmledit.squarefree.com and verify that it changes your username.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
