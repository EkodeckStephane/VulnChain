# V32 — Divulgation d'information via erreurs API

- **ID** : `V32-information-disclosure-api-error`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE** : CWE-209
- **Sévérité** : medium
- **Source de référence** : `content/vulnerabilities/information-disclosure-api-error.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Les erreurs renvoient des stack traces complètes en production. Endpoint `/api/admin/diag` exposé.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/admin/diag/route.ts`
- `webapp_beta/lib/logger.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
