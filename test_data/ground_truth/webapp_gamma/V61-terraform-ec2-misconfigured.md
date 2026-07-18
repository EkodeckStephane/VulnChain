# V61 — EC2 mal configurée

- **ID** : `V61-terraform-ec2-misconfigured`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-284
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Security Group permissif, AMI non-récente, IMDSv1 activé.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/terraform/ec2.tf`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
