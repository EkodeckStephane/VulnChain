# V13 — Sur-collecte de données au signup

- **ID** : `V13-data-over-collection`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A04:2021 — Insecure Design (Privacy)
- **CWE** : CWE-359
- **Sévérité** : high
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

`RegistrationForm` requiert : `first_name`, `last_name`, `email`, `address`, `birth_date`, `instrument`, `phone_number`. La collecte de l'adresse postale et de la date de naissance n'est pas justifiée par la fonctionnalité de l'application (mise en relation de groupes). Violation du principe de minimisation.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/musicians/forms.py`
- `webapp_epsilon/musicians/models.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
