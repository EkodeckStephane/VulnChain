# V11 — Auto-login sans vérification d'email

- **ID** : `V11-auto-login-after-signup`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-287
- **Sévérité** : medium
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

Après `form.save()`, la vue `sign_up` appelle `login(request, user)` directement. Aucune vérification d'email, aucune confirmation : on peut s'inscrire avec n'importe quelle adresse (`admin@example.com` par exemple) et obtenir une session immédiatement.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/musicians/views.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
