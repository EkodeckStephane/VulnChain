# V17 — Mass assignment au signup

- **ID** : `V17-mass-assignment`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE / CVE** : CWE-915
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Le client peut envoyer `role: admin` lors de l'inscription et l'obtenir.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/auth.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
