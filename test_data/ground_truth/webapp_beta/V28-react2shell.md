# V28 — Vulnérabilité dans `react-toastfy` (post-install)

- **ID** : `V28-react2shell`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A08:2021 — Software and Data Integrity Failures
- **CWE** : CWE-829
- **Sévérité** : critical
- **Source de référence** : `content/vulnerabilities/react2shell.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Script `postinstall` du package interne `react-toastfy` exécute du code arbitraire lors de l'installation (chaîne d'attaque supply chain).

## Fichiers concernés (post-nettoyage)

- `webapp_beta/packages/react-toastfy/scripts/postinstall.js`
- `webapp_beta/package.json`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
