# V006 — Arbitrary File Write

- **ID** : `V006-file-write-ch`
- **Clé challenge d'origine** : `fileWriteChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A06:2021 — Vulnerable and Outdated Components
- **CWE** : CWE-1104/CWE-937
- **Difficulté (juice-shop)** : 6/6
- **Sévérité estimée** : critical
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Overwrite the <a href="/ftp/legal.md">Legal Information</a> file.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/profileImageUrlUpload.ts`
- `webapp_delta/routes/fileUpload.ts`

## Indices d'origine (challenge author)

  - Look out for a tweet praising new functionality of the web shop. Then find a third party vulnerability associated with it.
  - Find all places in the application where file uploads are possible.
  - For at least one of these, the Juice Shop is depending on a library that suffers from an arbitrary file overwrite vulnerability.
  - You can find a hint toward the underlying vulnerability in the @owasp_juiceshop Twitter timeline.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
