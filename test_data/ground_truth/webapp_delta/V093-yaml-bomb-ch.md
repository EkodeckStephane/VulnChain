# V093 — Memory Bomb

- **ID** : `V093-yaml-bomb-ch`
- **Clé challenge d'origine** : `yamlBombChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A08:2021 — Software and Data Integrity Failures
- **CWE** : CWE-502
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Drop some explosive data into a vulnerable file-handling endpoint.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/b2bOrder.ts`

## Indices d'origine (challenge author)

  - This one is actually similar to the XXE DoS challenge in every way except the data format being (ab)used.
  - You can only solve this challenge by keeping the server busy for >2sec with your attack.
  - The effectiveness of attack payloads for this challenge might depend on the operating system the Juice Shop is running on.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
