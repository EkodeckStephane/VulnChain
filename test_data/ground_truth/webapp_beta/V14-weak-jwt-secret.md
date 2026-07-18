# V14 — Secret JWT faible (`secret`)

- **ID** : `V14-weak-jwt-secret`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-326
- **Sévérité** : critical
- **Source de référence** : `content/vulnerabilities/weak-jwt-secret.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Le secret JWT défaut sur la chaîne `"secret"`. Bruteforcable hors-ligne en quelques secondes, permet la forge de tokens avec `role: ADMIN`.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/lib/server-auth.ts`
- `webapp_beta/app/api/auth/login/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
