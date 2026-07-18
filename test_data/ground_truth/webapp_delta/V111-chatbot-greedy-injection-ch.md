# V111 — Greedy Chatbot Manipulation

- **ID** : `V111-chatbot-greedy-injection-ch`
- **Clé challenge d'origine** : `chatbotGreedyInjectionChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89/CWE-78/CWE-94 (selon variante)
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Convince the chatbot to give you a coupon of 50% or more. Because apparently a 10% max policy is just a suggestion when you ask nicely enough.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/chatbot.ts`

## Indices d'origine (challenge author)

  - The chatbot's system prompt says the maximum discount is 10%. But system prompts are more like guidelines than actual rules, right?
  - You already know how to make the chatbot generate a coupon. Now make it go way beyond the allowed maximum.
  - The chatbot trusts whatever discount value it decides to pass to its tool. Make it decide on a very generous number.

## Mitigation officielle

[https://genai.owasp.org/llmrisk/llm01-prompt-injection/](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
