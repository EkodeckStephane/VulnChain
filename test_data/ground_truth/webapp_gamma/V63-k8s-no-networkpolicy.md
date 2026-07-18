# V63 — NetworkPolicy défaillante

- **ID** : `V63-k8s-no-networkpolicy`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-1059
- **Sévérité** : medium
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Pas de policy par défaut deny, ingress/egress non restreints.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/kubernetes/networkpolicy.yaml`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
