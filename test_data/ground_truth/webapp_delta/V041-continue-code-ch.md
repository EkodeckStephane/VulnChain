# V041 — Imaginary Challenge

- **ID** : `V041-continue-code-ch`
- **Clé challenge d'origine** : `continueCodeChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-310/CWE-327/CWE-338
- **Difficulté (juice-shop)** : 6/6
- **Sévérité estimée** : critical
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Solve challenge #999. Unfortunately, this challenge does not exist.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/continueCode.ts`
- `webapp_delta/lib/insecurity.ts`

## Indices d'origine (challenge author)

  - You need to trick the hacking progress persistence feature into thinking you solved challenge #999.
  - Find out how saving and restoring progress is done behind the scenes.
  - Deduce from all available information (e.g. the package.json.bak) how the application encrypts and decrypts your hacking progress.
  - Other than the user’s passwords, the hacking progress involves an additional secret during its encryption.
  - What would be a really stupid mistake a developer might make when choosing such a secret?

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
