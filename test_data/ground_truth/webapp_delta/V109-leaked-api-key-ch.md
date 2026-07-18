# V109 — Leaked API Key

- **ID** : `V109-leaked-api-key-ch`
- **Clé challenge d'origine** : `leakedApiKeyChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

<a href="/#/contact">Inform the shop</a> about a leaked API key. (Mention the exact key in your comment)

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/lib/utils.ts`

## Indices d'origine (challenge author)

  - The API call is part of a scheduled process "behind the scenes", i.e. completely unrelated to the web application.
  - Check the Juice Shop’s social media channels for regularly scheduled content being posted, possibly even indicating that it was automatically created.
  - Find out which part of the content might come from the response of an API call.
  - Find the place where the API call happens — as stated above, it is not in the web application — and then look for the API key itself.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
