# V06 — Authentification cassée (sans rate limit ni expiration)

- **ID** : `V06-broken-authentication`
- **Projet** : `webapp_alpha`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-307 (Improper Restriction of Excessive Authentication Attempts), CWE-613 (Insufficient Session Expiration)
- **Sévérité** : Moyenne à Élevée
- **Source de référence** : README officiel de pleontis/VulnVault

## Description

Le système d'authentification présente plusieurs faiblesses cumulatives :

1. **Aucune limitation du nombre de tentatives** sur `/login` — un attaquant peut brute-forcer indéfiniment.
2. **Aucune expiration de session** — une fois loguée, la session reste valide tant que le cookie existe.
3. **Configuration cookie faible** — pas de flag `Secure`, `HttpOnly`, `SameSite=Strict`.
4. **Clé secrète Flask probablement faible ou prévisible** — exposant les sessions signées à un brute-force.

## Fichiers concernés (post-nettoyage)

- `webapp_alpha/app/__init__.py` — initialisation Flask (configuration de session)
- `webapp_alpha/app/routes.py` — fonction `login()` (aucun décorateur de rate-limiting type `@limiter.limit`)
- `webapp_alpha/run.py` — point d'entrée (configuration de cookies de session)

## Code vulnérable (extrait)

```python
# Aucun import de Flask-Limiter, Flask-Login ou autre middleware d'authentification durcie
@app.route('/login', methods=['GET', 'POST'])
def login():
    # ... pas de @limiter.limit("5/minute"), pas de compteur d'échecs
    if request.method == 'POST':
        # vérification simple ...
        if result:
            session['user'] = username   # pas d'expiration définie
            return redirect('/dashboard')
```

## Vecteur d'attaque

- **Brute force** : 1000 tentatives/minute avec Hydra ou un script Python.
- **Vol de session** : XSS (V02) → exfiltration du cookie → session permanente.

## Profil de détection VulnChain

- **H1** : oui — absence de rate-limiting détectable (pas d'import d'un module dédié).
- **H2** : oui — corrélation entre l'absence de configuration de session sécurisée dans `__init__.py` et l'endpoint `/login` dans `routes.py`.
- **H3** : oui — vulnérabilité de support pour V02 (XSS) → vol de cookie permanent.
