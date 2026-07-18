# V053 — Misplaced Signature File

- **ID** : `V053-misplaced-signature-file-ch`
- **Clé challenge d'origine** : `misplacedSignatureFileChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A09:2021 — Security Logging and Monitoring Failures
- **CWE** : CWE-778
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Access a misplaced <a href="https://github.com/Neo23x0/sigma">SIEM signature</a> file.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/fileServer.ts`

## Indices d'origine (challenge author)

  - You need to trick a security mechanism into thinking that the file you want has a valid file type.
  - If you solved one of the other four file access challenges, you already know where the SIEM signature file is located.
  - Simply reuse the trick that already worked for the files above.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
