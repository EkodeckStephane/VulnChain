# V14 — Compte superuser avec credentials par défaut

- **ID** : `V14-default-credentials-seeded`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-798 / CWE-521
- **Sévérité** : critical
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

La commande `seed_db` crée `admin@example.com` avec le mot de passe `toor` (≤ 5 caractères, root inversé). Si la commande est exécutée en production sans suppression du compte, l'attaquant connaît déjà les credentials admin.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/musicians/management/commands/seed_db.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
