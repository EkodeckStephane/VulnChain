# V089 — Weird Crypto

- **ID** : `V089-weird-crypto-ch`
- **Clé challenge d'origine** : `weirdCryptoChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-310/CWE-327/CWE-338
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

<a href="/#/contact">Inform the shop</a> about an algorithm or library it should definitely not use the way it does.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/lib/insecurity.ts`
- `webapp_delta/routes/coupon.ts`

## Indices d'origine (challenge author)

  - Report one of five possible answers via the "Customer Feedback" form.
  - Cryptographic functions only used in the "Apply some advanced cryptanalysis to find the real easter egg" challenge do not count as they are only a developer’s prank and not a serious security problem.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
