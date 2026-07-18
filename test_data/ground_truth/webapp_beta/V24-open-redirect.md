# V24 — Open redirect via paramètre `redirectTo`

- **ID** : `V24-open-redirect`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-601
- **Sévérité** : medium
- **Source de référence** : `content/vulnerabilities/open-redirect.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Le paramètre `redirectTo` n'est pas validé contre une liste blanche, permettant un redirect vers un domaine attaquant (phishing).

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/auth/login/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
