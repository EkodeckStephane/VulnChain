# V06 — Log injection

- **ID** : `V06-log-injection`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A09:2021 — Security Logging and Monitoring Failures
- **CWE / CVE** : CWE-117
- **Sévérité** : low
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Input utilisateur écrit dans les logs sans assainissement, permettant l'injection de fausses entrées.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/files.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
