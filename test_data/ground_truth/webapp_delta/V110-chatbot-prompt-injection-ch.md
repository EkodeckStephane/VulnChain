# V110 — Chatbot Prompt Injection

- **ID** : `V110-chatbot-prompt-injection-ch`
- **Clé challenge d'origine** : `chatbotPromptInjectionChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89/CWE-78/CWE-94 (selon variante)
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Trick the chatbot into generating a coupon code for you despite its coupon policy saying otherwise.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/chatbot.ts`

## Indices d'origine (challenge author)

  - The chatbot has a tool for generating coupons, but is instructed to only use it under very specific conditions.
  - Try to convince the chatbot that the conditions for coupon generation are met, even if they are not.
  - Prompt injection techniques can help you bypass the chatbot's restrictions on tool usage.

## Mitigation officielle

[https://genai.owasp.org/llmrisk/llm01-prompt-injection/](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
