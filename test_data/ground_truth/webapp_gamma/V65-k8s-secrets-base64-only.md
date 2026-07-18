# V65 — Secrets K8s seulement encodés base64

- **ID** : `V65-k8s-secrets-base64-only`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-312
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Secrets en clair (base64 ≠ chiffrement), pas de Sealed Secrets ni KMS.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/kubernetes/secrets.yaml`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
