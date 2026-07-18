# V013 — Blocked RCE DoS

- **ID** : `V013-rce-ch`
- **Clé challenge d'origine** : `rceChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A08:2021 — Software and Data Integrity Failures
- **CWE** : CWE-502
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Perform a Remote Code Execution that would keep a less hardened application busy <em>forever</em>.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/b2bOrder.ts`

## Indices d'origine (challenge author)

  - The feature you need to exploit for this challenge is not directly advertised anywhere.
  - As the Juice Shop is written in pure Javascript, there is one data format that is most probably used for serialization.
  - You should try to make the server busy for all eternity.
  - The challenge will be solved if you manage to trigger the protection of the application against a very specific DoS attack vector.
  - Similar to the "Let the server sleep for some time" challenge (which accepted nothing but NoSQL Injection as a solution) this challenge will only accept proper RCE as a solution. It cannot be solved by simply hammering the server with requests. That would probably just kill your server instance.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
