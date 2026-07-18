# V07 — Mauvaise configuration : debug actif, traces visibles

- **ID** : `V07-security-misconfiguration`
- **Projet** : `webapp_alpha`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE** : CWE-489 (Active Debug Code), CWE-209 (Information Exposure Through an Error Message)
- **Sévérité** : Moyenne (vecteur de support pour d'autres exploitations)
- **Source de référence** : README officiel de pleontis/VulnVault

## Description

L'application est lancée avec `app.run(debug=True)` (ou équivalent), ce qui expose :

- les **traces de stack complètes** sur erreur (chemin du code source, versions de bibliothèques, valeurs des variables locales) ;
- le **debugger Werkzeug** avec console Python interactive si le PIN est connu ou contournable (CVE-2019-14806 historique) ;
- les **rechargements automatiques** sur changement de code, exploitables si un attaquant écrit un fichier (cf. V05).

Le Dockerfile fournit l'application en image complète sans `USER` non-privilégié, accroissant l'impact en cas de RCE.

## Fichiers concernés (post-nettoyage)

- `webapp_alpha/run.py` — point d'entrée, probablement `app.run(debug=True, host='0.0.0.0')`
- `webapp_alpha/Dockerfile` — image avec exécution root, port 5000 exposé
- `webapp_alpha/app/__init__.py` — `app.config['DEBUG'] = True` ou équivalent

## Code vulnérable (extrait attendu)

```python
# run.py
from app import app
if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
```

## Vecteur d'attaque

1. Provoquer une exception (ex : payload SQLi mal formé qui crashe l'application).
2. Lire la trace de stack retournée → exfiltration de chemins, versions, secrets de configuration.
3. Si le debugger Werkzeug est accessible et le PIN bypassable → RCE.

## Profil de détection VulnChain

- **H1** : oui — `debug=True` est un pattern littéral détectable.
- **H2** : oui — corrélation `run.py` (debug=True) + Dockerfile (port exposé) + `__init__.py` (pas de gestion d'erreur centralisée).
- **H3** : oui — facteur amplificateur pour V01 (SQLi → erreur → trace) et V05 (RCE via debugger).
