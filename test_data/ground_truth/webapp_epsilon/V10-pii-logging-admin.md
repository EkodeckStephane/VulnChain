# V10 — PII (email + nom complet) loggé dans l'admin

- **ID** : `V10-pii-logging-admin`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A09:2021 — Security Logging and Monitoring Failures
- **CWE** : CWE-532
- **Sévérité** : medium
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

Dans `MusicianAdmin.save_model`, `logger.info(f"Adding Musician ({obj.email} {obj.full_name()}) to band ...")` propage l'email et le nom complet du musicien dans les logs à chaque sauvegarde.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/musicians/admin.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
