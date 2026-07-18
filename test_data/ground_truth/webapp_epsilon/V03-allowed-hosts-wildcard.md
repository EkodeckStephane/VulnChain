# V03 — ALLOWED_HOSTS = ['*']

- **ID** : `V03-allowed-hosts-wildcard`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE** : CWE-942
- **Sévérité** : medium
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

`ALLOWED_HOSTS = ['*']` désactive la protection contre l'injection de header Host. Permet le cache poisoning, le password-reset poisoning (si un email contient une URL absolue), et facilite les attaques SSRF inter-services.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/config/settings.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : `V02`
