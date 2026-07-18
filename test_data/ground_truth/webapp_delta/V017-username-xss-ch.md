# V017 — CSP Bypass

- **ID** : `V017-username-xss-ch`
- **Clé challenge d'origine** : `usernameXssChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection (XSS)
- **CWE** : CWE-79
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Bypass the Content Security Policy and perform an XSS attack with `<script>alert(`xss`)</script>` on a legacy page within the application.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/userProfile.ts`
- `webapp_delta/frontend/src/app/administration/`

## Indices d'origine (challenge author)

  - What is even "better" than a legacy page with a homegrown RegEx sanitizer? Having CSP injection issues on the exact same page as well!
  - Find a screen in the application that looks subtly odd and dated compared with all other screens.
  - Before trying any XSS attacks, you should understand how the page is setting its Content Security Policy.
  - For the subsequent XSS, make good use of the flaws in the homegrown sanitization based on a RegEx!

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
