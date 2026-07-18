# V086 — Video XSS

- **ID** : `V086-video-xss-ch`
- **Clé challenge d'origine** : `videoXssChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection (XSS)
- **CWE** : CWE-79
- **Difficulté (juice-shop)** : 6/6
- **Sévérité estimée** : critical
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Embed an XSS payload `</script><script>alert(`xss`)</script>` into our promo video.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/videoHandler.ts`
- `webapp_delta/data/static/`

## Indices d'origine (challenge author)

  - Without utilizing the vulnerability behind another ⭐⭐⭐⭐⭐⭐ challenge it is not possible to plant the XSS payload for this challenge.
  - The mentioned "marketing collateral" might have been publicly advertised by the Juice Shop but is not necessarily part of its sitemap yet.
  - It might help to perform some online searches for structurally similar web projects once you get stuck.
  - This challenge will always partially keep you blindfolded, no matter how hard you do research and analysis.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
