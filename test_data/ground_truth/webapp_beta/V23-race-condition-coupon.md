# V23 — Race condition sur application de coupon

- **ID** : `V23-race-condition-coupon`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-362
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/race-condition-coupon.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Les requêtes concurrentes d'application d'un coupon unique passent toutes la vérification (TOCTOU).

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/coupon/apply/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
