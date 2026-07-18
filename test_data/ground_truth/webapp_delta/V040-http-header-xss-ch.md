# V040 — HTTP-Header XSS

- **ID** : `V040-http-header-xss-ch`
- **Clé challenge d'origine** : `httpHeaderXssChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection (XSS)
- **CWE** : CWE-79
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Perform a persisted XSS attack with `<iframe src="javascript:alert(`xss`)">` through an HTTP header.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/userProfile.ts`
- `webapp_delta/lib/insecurity.ts`

## Indices d'origine (challenge author)

  - Finding a piece of displayed information that could originate from an HTTP header is part of this challenge.
  - You might have to look into less common or even proprietary HTTP headers to find the leverage point.
  - Adding insult to injury, the HTTP header you need will never be sent by the application on its own.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
