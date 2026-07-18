# V15 — Hashage de mots de passe en MD5

- **ID** : `V15-weak-md5-hashing`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-327
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/weak-md5-hashing.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

MD5 sans sel utilisé pour stocker les mots de passe. Rainbow tables triviaux à appliquer.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/lib/server-auth.ts`
- `webapp_beta/app/api/auth/signup/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
