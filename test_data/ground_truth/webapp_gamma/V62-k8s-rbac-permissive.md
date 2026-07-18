# V62 — RBAC Kubernetes trop permissif

- **ID** : `V62-k8s-rbac-permissive`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE / CVE** : CWE-732
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

ClusterRole avec `verbs: ["*"]` ou `resources: ["*"]`.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/kubernetes/rbac.yaml`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
