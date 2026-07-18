# V020 — DOM XSS

- **ID** : `V020-local-xss-ch`
- **Clé challenge d'origine** : `localXssChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection (XSS)
- **CWE** : CWE-79
- **Difficulté (juice-shop)** : 1/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Perform a DOM XSS attack with `<iframe src="javascript:alert(`xss`)">`.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/frontend/src/app/search-result/search-result.component.ts`

## Indices d'origine (challenge author)

  - Look for an input field where its content appears in the HTML when its form is submitted.
  - This challenge is almost indistinguishable from "Perform a reflected XSS attack" if you do not look "under the hood" to find out what the application actually does with the user input.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
