# V066 — Reflected XSS

- **ID** : `V066-reflected-xss-ch`
- **Clé challenge d'origine** : `reflectedXssChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection (XSS)
- **CWE** : CWE-79
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Perform a reflected XSS attack with `<iframe src="javascript:alert(`xss`)">`.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/frontend/src/app/track-result/`

## Indices d'origine (challenge author)

  - Look for a url parameter where its value appears in the page it is leading to.
  - Try probing for XSS vulnerabilities by submitting text wrapped in an HTML tag which is easy to spot on screen, e.g. <h1> or <strike>.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
