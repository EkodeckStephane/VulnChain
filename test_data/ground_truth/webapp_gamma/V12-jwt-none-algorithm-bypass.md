# V12 — Bypass JWT via algorithme `none`

- **ID** : `V12-jwt-none-algorithm-bypass`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-347
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Le serveur accepte les tokens non signés (`alg: none`), permettant la forge arbitraire.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/auth.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
