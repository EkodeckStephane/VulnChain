# V01 — Injection SQL sur l'endpoint /login

- **ID** : `V01-sql-injection-login`
- **Projet** : `webapp_alpha`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89 (SQL Injection)
- **Sévérité** : Critique (CVSS estimé ≥ 9.0)
- **Source de référence** : README officiel de pleontis/VulnVault

## Description

La route `POST /login` construit la requête d'authentification par concaténation `f-string` Python, sans préparation de requête. Toute valeur soumise dans les champs `username` ou `password` est interpolée littéralement dans le SQL. Un payload tel que `' OR 1=1 --` dans `username` casse la condition logique et retourne la première ligne de la table `users`, autorisant un contournement complet de l'authentification.

## Fichiers concernés (post-nettoyage)

- `webapp_alpha/app/routes.py` — fonction `login()`, ligne ~24 (construction du `query`), ligne ~26 (exécution via `conn.execute`)
- `webapp_alpha/app/__init__.py` — initialisation de la base et insertion des comptes de test

## Code vulnérable (extrait)

```python
username = request.form['username']
password = request.form['password']
query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
with sqlite3.connect(db_path) as conn:
    result = conn.execute(query).fetchone()
```

## Vecteur d'attaque

```http
POST /login HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin' OR '1'='1' --&password=anything
```

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui — motif évident, un seul fichier, sink connu (`sqlite3.execute`), source connue (`request.form`).
- **H2 (propagation multi-fichiers)** : non — la source et le sink sont colocalisés.
- **H3 (chaînage cross-cutting)** : non — vulnérabilité isolée.
