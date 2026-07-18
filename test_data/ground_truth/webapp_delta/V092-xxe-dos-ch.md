# V092 — XXE DoS

- **ID** : `V092-xxe-dos-ch`
- **Clé challenge d'origine** : `xxeDosChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE** : CWE-611
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Give the server something to chew on for quite a while.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/b2bOrder.ts`
- `webapp_delta/routes/fileUpload.ts`

## Indices d'origine (challenge author)

  - It is not as easy as sending a large amount of data directly to the deprecated B2B interface.
  - The leverage point for this is obviously the same as for the XXE Data Access challenge.
  - You can only solve this challenge by keeping the server busy for >2sec with your attack.
  - The effectiveness of attack payloads for this challenge might depend on the operating system the Juice Shop is running on.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
