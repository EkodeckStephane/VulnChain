# V084 — Upload Type

- **ID** : `V084-upload-type-ch`
- **Clé challenge d'origine** : `uploadTypeChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-20
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Upload a file that has no .pdf or .zip extension.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/fileUpload.ts`

## Indices d'origine (challenge author)

  - You can attach a PDF or ZIP file to the "Complaint" form. Investigate how this upload actually works.
  - If you solved the "Upload a file larger than 100 kB" challenge, you should try to apply the same solution here

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
