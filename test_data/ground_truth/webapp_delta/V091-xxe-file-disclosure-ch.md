# V091 — XXE Data Access

- **ID** : `V091-xxe-file-disclosure-ch`
- **Clé challenge d'origine** : `xxeFileDisclosureChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE** : CWE-611
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Retrieve the content of `C:\Windows\system.ini` or `/etc/passwd` from the server.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/b2bOrder.ts`
- `webapp_delta/routes/fileUpload.ts`

## Indices d'origine (challenge author)

  - The leverage point for this challenge is the deprecated B2B interface.
  - This challenge sounds a lot harder than it actually is, which amplifies how bad the underlying vulnerability is.
  - Doing some research on typical XEE attack patterns basically gives away the solution for free.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
