# V014 — CAPTCHA Bypass

- **ID** : `V014-captcha-bypass-ch`
- **Clé challenge d'origine** : `captchaBypassChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-307
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Submit 10 or more customer feedbacks within 20 seconds.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/captcha.ts`
- `webapp_delta/routes/imageCaptcha.ts`
- `webapp_delta/routes/userProfile.ts`

## Indices d'origine (challenge author)

  - After finding a CAPTCHA bypass, write a script that automates feedback submission. Or open many browser tabs and be really quick.
  - You could prepare 10 browser tabs, solving every CAPTCHA and filling out the each feedback form. Then you’d need to very quickly switch through the tabs and submit the forms in under 20 seconds total.
  - Should the Juice Shop ever decide to change the challenge into "Submit 100 or more customer feedbacks within 60 seconds" or worse, you’d probably have a hard time keeping up with any tab-switching approach.
  - Investigate closely how the CAPTCHA mechanism works and try to find either a bypass or some automated way of solving it dynamically.
  - Wrap this into a script (in whatever programming language you prefer) that repeats this 10 times.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
