# V25 — Path traversal sur /api/uploads/[...path]

- **ID** : `V25-path-traversal`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-22
- **Sévérité** : critical
- **Source de référence** : `content/vulnerabilities/path-traversal.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Les segments `../` ne sont pas filtrés, permettant l'accès à des fichiers hors du dossier uploads.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/uploads/[...path]/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
