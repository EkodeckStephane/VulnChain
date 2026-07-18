# V077 — Server-side XSS Protection

- **ID** : `V077-persisted-xss-feedback-ch`
- **Clé challenge d'origine** : `persistedXssFeedbackChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection (XSS)
- **CWE** : CWE-79
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Perform a persisted XSS attack with `<iframe src="javascript:alert(`xss`)">` bypassing a server-side security mechanism.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/feedback.ts`

## Indices d'origine (challenge author)

  - The "Comment" field in the "Customer Feedback" screen is where you want to put your focus on.
  - The Comment field in the Contact Us screen is where you want to put your focus on.
  - The attack payload <iframe src="javascript:alert(`xss)">` will not be rejected by any validator but stripped from the comment before persisting it.
  - Look for possible dependencies related to input processing in the package.json.bak you harvested earlier.
  - If an XSS alert shows up but the challenge does not appear as solved on the Score Board, you might not have managed to put the exact attack string <iframe src="javascript:alert(`xss)">` into the database?

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
