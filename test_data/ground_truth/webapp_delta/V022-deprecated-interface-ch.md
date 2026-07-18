# V022 — Deprecated Interface

- **ID** : `V022-deprecated-interface-ch`
- **Clé challenge d'origine** : `deprecatedInterfaceChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE** : CWE-16
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Use a deprecated B2B interface that was not properly shut down.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/fileUpload.ts`
- `webapp_delta/routes/b2bOrder.ts`

## Indices d'origine (challenge author)

  - The developers who disabled the interface think they could go invisible by just closing their eyes.
  - The old B2B interface was replaced with a more modern version recently.
  - When deprecating the old interface, not all of its parts were cleanly removed from the code base.
  - Simply using the deprecated interface suffices to solve this challenge. No attack or exploit is necessary.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Web_Service_Security_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Web_Service_Security_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
