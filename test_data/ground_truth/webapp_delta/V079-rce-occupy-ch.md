# V079 — Successful RCE DoS

- **ID** : `V079-rce-occupy-ch`
- **Clé challenge d'origine** : `rceOccupyChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A08:2021 — Software and Data Integrity Failures
- **CWE** : CWE-502
- **Difficulté (juice-shop)** : 6/6
- **Sévérité estimée** : critical
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Perform a Remote Code Execution that occupies the server for a while without using infinite loops.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/b2bOrder.ts`

## Indices d'origine (challenge author)

  - Your attack payload must not trigger the protection against too many iterations and infinite loops.
  - This challenge uses the same leverage point as the "Perform a Remote Code Execution that would keep a less hardened application busy forever" challenge.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
