# V22 — Prix calculé côté client

- **ID** : `V22-client-side-price-manipulation`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-602
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/client-side-price-manipulation.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Le prix total est lu depuis le payload de la requête au lieu d'être recalculé côté serveur. Permet de payer 0$.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/cart/route.ts`
- `webapp_beta/app/checkout`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
