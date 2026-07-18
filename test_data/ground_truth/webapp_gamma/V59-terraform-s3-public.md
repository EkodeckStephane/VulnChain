# V59 — Bucket S3 public

- **ID** : `V59-terraform-s3-public`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-284
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

ACL `public-read` ou Block Public Access désactivé.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/terraform/s3.tf`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
