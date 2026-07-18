# V64 — Pod Security relâché

- **ID** : `V64-k8s-pod-security-relaxed`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-250
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

`privileged: true`, `runAsRoot`, `hostNetwork: true`, capabilities permissives.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/kubernetes/pod-security.yaml`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
