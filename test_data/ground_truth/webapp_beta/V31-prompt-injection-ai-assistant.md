# V31 — Prompt injection sur l'assistant IA

- **ID** : `V31-prompt-injection-ai-assistant`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-1427
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/prompt-injection-ai-assistant.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

L'input utilisateur est concaténé directement dans le prompt système de l'assistant IA. Le filtre est trivialement contournable.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/ai-assistant/route.ts`
- `webapp_beta/lib/prompt-injection-filter.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : `V09`
