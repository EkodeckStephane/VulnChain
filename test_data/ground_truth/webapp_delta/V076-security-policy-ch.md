# V076 — Security Policy

- **ID** : `V076-security-policy-ch`
- **Clé challenge d'origine** : `securityPolicyChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : OWASP catégorie variée
- **CWE** : CWE varié
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Behave like any "white-hat" should before getting into the action.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/frontend/src/app/security-policy/`
- `webapp_delta/.well-known/`

## Indices d'origine (challenge author)

  - This challenge asks you to act like an ethical hacker.
  - Undoubtedly you want to read our security policy before conducting any research on our application.
  - As one of the good guys, would you just start attacking an application without consent of the owner?
  - You also might want to read the security policy or any bug bounty program that is in place.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : non
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
