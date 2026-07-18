# V034 — Forged Signed JWT

- **ID** : `V034-jwt-forged-ch`
- **Clé challenge d'origine** : `jwtForgedChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A06:2021 — Vulnerable and Outdated Components
- **CWE** : CWE-1104/CWE-937
- **Difficulté (juice-shop)** : 6/6
- **Sévérité estimée** : critical
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Forge an almost properly RSA-signed JWT token that impersonates the (non-existing) user rsa_lord@juice-sh.op.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/lib/insecurity.ts`
- `webapp_delta/routes/verify.ts`

## Indices d'origine (challenge author)

  - This challenge is explicitly not about acquiring the RSA private key used for JWT signing.
  - The three generic hints from Forge an essentially unsigned JWT token also help with this challenge.
  - Instead of enforcing no encryption to be applied, try to apply a more sophisticated exploit against the JWT libraries used in the Juice Shop.
  - Getting your hands on the public RSA key the application employs for its JWTs is mandatory for this challenge.
  - Finding the corresponding private key should actually be impossible, but that obviously doesn’t make this challenge unsolvable.
  - Make sure your JWT is URL safe!

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
