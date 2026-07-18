# V07 — Exposition publique de données personnelles (PII)

- **ID** : `V07-pii-public-exposure`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-200 / CWE-359
- **Sévérité** : critical
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

La vue `band_detail` (route `/bands/<id>/`) est **publique** (aucun décorateur `@login_required`) et affiche pour chaque musicien : email, adresse postale, numéro de téléphone, prénom, nom, instrument. Un crawler peut aspirer toute la base d'utilisateurs sans authentification. Violation directe du RGPD/loi algérienne 18-07.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/musicians/views.py`
- `webapp_epsilon/musicians/templates/band_detail.html`
- `webapp_epsilon/musicians/urls.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : `V08`
