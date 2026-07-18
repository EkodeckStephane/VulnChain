# V60 — RDS exposé publiquement

- **ID** : `V60-terraform-rds-exposed`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-284
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

`publicly_accessible = true` ou Security Group 0.0.0.0/0:5432.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/terraform/rds.tf`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
