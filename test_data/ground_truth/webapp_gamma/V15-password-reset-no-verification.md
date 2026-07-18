# V15 — Reset password sans vérification

- **ID** : `V15-password-reset-no-verification`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE / CVE** : CWE-640
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Aucune confirmation ni validation de token sur la réinitialisation.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/auth.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
