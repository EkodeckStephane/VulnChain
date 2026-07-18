# V036 — Forgotten Sales Backup

- **ID** : `V036-forgotten-backup-ch`
- **Clé challenge d'origine** : `forgottenBackupChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Access a salesman's forgotten backup file.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/fileServer.ts`
- `webapp_delta/ftp/`

## Indices d'origine (challenge author)

  - You need to trick a security mechanism into thinking that the file you want has a valid file type.
  - Analyze and tamper with links in the application that deliver a file directly.
  - The file is not directly accessible because a security mechanism prevents access to it.
  - You need to trick the security mechanism into thinking that the file has a valid file type.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
