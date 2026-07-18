# V11 — IDOR sur /api/orders/[id]

- **ID** : `V11-insecure-direct-object-reference`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-639
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/insecure-direct-object-reference.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

L'`id` d'ordre est utilisé pour le lookup sans vérifier que l'ordre appartient à l'utilisateur authentifié.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/orders/[id]/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
