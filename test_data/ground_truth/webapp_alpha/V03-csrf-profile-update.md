# V03 — CSRF sur la mise à jour de profil

- **ID** : `V03-csrf-profile-update`
- **Projet** : `webapp_alpha`
- **Catégorie OWASP** : A01:2021 — Broken Access Control (variante CSRF, anciennement A05)
- **CWE** : CWE-352 (Cross-Site Request Forgery)
- **Sévérité** : Moyenne
- **Source de référence** : README officiel de pleontis/VulnVault

## Description

La route `POST /profile` accepte une mise à jour d'email sans vérifier de jeton CSRF, sans contrôler l'origine (`Origin`/`Referer`) et sans utiliser de cookie SameSite restrictif. Un attaquant peut faire soumettre cette requête à un utilisateur authentifié depuis un site tiers.

## Fichiers concernés (post-nettoyage)

- `webapp_alpha/app/routes.py` — fonction `profile()`, ligne ~41 (aucune validation de jeton, aucun décorateur CSRF)
- `webapp_alpha/app/templates/profile.html` — formulaire sans champ `csrf_token` caché
- `webapp_alpha/app/__init__.py` — initialisation Flask sans `flask-wtf` ni middleware CSRF

## Code vulnérable (extrait)

```python
@app.route('/profile', methods=['GET', 'POST'])
def profile():
    if request.method == 'POST':
        if request.form.get('email'):
            return f"Email updated to: {request.form['email']}"
    return render_template('profile.html')
```

## Vecteur d'attaque

Page malveillante hébergée par un tiers :

```html
<form action="https://victim.example/profile" method="POST">
  <input name="email" value="attacker@example.com">
</form>
<script>document.forms[0].submit()</script>
```

## Profil de détection VulnChain

- **H1** : oui — absence de jeton CSRF détectable par analyse statique (pas d'import CSRFProtect, pas de `validate_csrf`).
- **H2** : marginal — absence de protection globale dans `__init__.py`.
- **H3** : possible chaînage avec V02 (XSS) pour exécuter le CSRF depuis le même domaine.
