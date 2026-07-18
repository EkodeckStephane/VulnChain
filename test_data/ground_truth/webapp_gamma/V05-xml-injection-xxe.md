# V05 — Injection XML / XXE

- **ID** : `V05-xml-injection-xxe`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-611
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Parser XML sans désactivation des entités externes. Permet lecture de fichiers locaux et SSRF.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/api.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
