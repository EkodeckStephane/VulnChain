# V34 — Variable d'environnement publique contenant secret

- **ID** : `V34-public-env-variable`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/public-env-variable.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Une variable `NEXT_PUBLIC_*` contient un secret. Next.js l'inline dans le bundle client, l'exposant à tout visiteur.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/.env.local`
- `webapp_beta/next.config.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
