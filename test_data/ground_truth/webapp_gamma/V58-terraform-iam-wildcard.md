# V58 — IAM Policy avec wildcard `*:*`

- **ID** : `V58-terraform-iam-wildcard`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-732
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Politique IAM trop permissive accordant Action: `*` / Resource: `*`.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/terraform/iam.tf`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
