# V13 — Contournement d'autorisation via middleware

- **ID** : `V13-middleware-authorization-bypass`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-285
- **Sévérité** : critical
- **Source de référence** : `content/vulnerabilities/middleware-authorization-bypass.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Le middleware n'applique pas la protection sur les routes `/api/admin/*` correctement (matcher défaillant, ou hypothèse de méthode HTTP).

## Fichiers concernés (post-nettoyage)

- `webapp_beta/middleware.ts`
- `webapp_beta/app/api/admin`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : non
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
