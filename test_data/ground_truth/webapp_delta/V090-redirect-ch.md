# V090 — Allowlist Bypass

- **ID** : `V090-redirect-ch`
- **Clé challenge d'origine** : `redirectChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A10:2021 — Server-Side Request Forgery (variante)
- **CWE** : CWE-601
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Enforce a redirect to a page you are not supposed to redirect to.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/redirect.ts`
- `webapp_delta/lib/insecurity.ts`

## Indices d'origine (challenge author)

  - You have to find a way to beat the allowlist of allowed redirect URLs.
  - You can find several places where redirects happen in the OWASP Juice Shop.
  - The application will only allow you to redirect to allowlisted (previously referred to as whitelisted) URLs.
  - Tampering with the redirect mechanism might give you some valuable information about how it works under to hood.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
