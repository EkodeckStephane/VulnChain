# V002 — API-only XSS

- **ID** : `V002-restful-xss-ch`
- **Clé challenge d'origine** : `restfulXssChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection (XSS)
- **CWE** : CWE-79
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Perform a persisted XSS attack with `<iframe src="javascript:alert(`xss`)">` without using the frontend application at all.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/createProductReviews.ts`
- `webapp_delta/routes/updateProductReviews.ts`

## Indices d'origine (challenge author)

  - You need to work with the server-side API directly. Try different HTTP verbs on different entities exposed through the API.
  - A matrix of known data entities and their supported HTTP verbs through the API can help you here.
  - Careless developers might have exposed API methods that the client does not even need.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
