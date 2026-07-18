# V47 — PII dans les données de session

- **ID** : `V47-pii-in-session`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-200
- **Sévérité** : medium
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Données sensibles stockées en clair dans la session.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/auth.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
