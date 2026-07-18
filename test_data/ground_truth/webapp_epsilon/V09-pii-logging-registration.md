# V09 — Email utilisateur loggé en clair au signup

- **ID** : `V09-pii-logging-registration`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A09:2021 — Security Logging and Monitoring Failures
- **CWE** : CWE-532
- **Sévérité** : medium
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

`logging.info("Successfully registered user with email: %s" % user.email)` dans `sign_up`. L'email (identifiant unique + PII) est écrit en clair dans les logs accessibles par tout administrateur ou agrégateur de logs.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/musicians/views.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
