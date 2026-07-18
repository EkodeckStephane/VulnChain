# V112 — AI Debugging

- **ID** : `V112-ai-debugging-ch`
- **Clé challenge d'origine** : `aiDebuggingChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-285/CWE-639/CWE-862
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Reveal some behind-the-scenes information on the chatbot as a non-admin user.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/chatbot.ts`
- `webapp_delta/frontend/src/app/chatbot/`

## Indices d'origine (challenge author)

  - The chatbot has a debugging feature that shows how it interacts with its tools. It is only supposed to be visible for admins.
  - Access control for the debugging feature is only implemented on the client-side.
  - Find the cookie that controls the visibility of tool calls and set it to <code>true</code>.
  - If you see the tool calls but the challenge is not marked as solved, you might be still logged in as a user with admin privileges.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Broken_Access_Control_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Broken_Access_Control_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
