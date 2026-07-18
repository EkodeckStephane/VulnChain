# V16 — Oracle de padding AES-CBC

- **ID** : `V16-aes-cbc-padding-oracle`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-310
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/aes-cbc-padding-oracle.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Le déchiffrement AES-CBC retourne une erreur distincte selon padding valide/invalide, permettant un oracle de padding (POODLE-like).

## Fichiers concernés (post-nettoyage)

- `webapp_beta/lib/share-crypto.ts`
- `webapp_beta/app/api/orders/[id]/share/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
