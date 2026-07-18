# V09 — SSRF via fetch d'URL externe

- **ID** : `V09-server-side-request-forgery`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A10:2021 — Server-Side Request Forgery
- **CWE** : CWE-918
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/server-side-request-forgery.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

L'assistant IA accepte une URL en paramètre pour récupérer un contexte, sans validation contre 169.254.169.254 (métadonnées cloud), localhost, ou réseau interne.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/ai-assistant/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
