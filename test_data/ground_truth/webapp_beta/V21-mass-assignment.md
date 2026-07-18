# V21 — Mass assignment sur signup/profile

- **ID** : `V21-mass-assignment`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-915
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/mass-assignment.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Le payload de création/modification est passé tel quel à Prisma sans filtrage. Un attaquant peut envoyer `role: ADMIN` et obtenir des privilèges.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/auth/signup/route.ts`
- `webapp_beta/app/api/user/profile/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
