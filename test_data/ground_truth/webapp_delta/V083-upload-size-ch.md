# V083 — Upload Size

- **ID** : `V083-upload-size-ch`
- **Clé challenge d'origine** : `uploadSizeChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-20
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Upload a file larger than 100 kB.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/fileUpload.ts`

## Indices d'origine (challenge author)

  - You can attach a small file to the "Complaint" form. Investigate how this upload actually works.
  - First you should try to understand how the file upload is actually handled on the client and server side.
  - With this understanding you need to find a "weak spot" in the right place and have to craft an exploit for it.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
