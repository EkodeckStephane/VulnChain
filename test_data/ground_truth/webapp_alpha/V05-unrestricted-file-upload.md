# V05 — Upload de fichier non restreint

- **ID** : `V05-unrestricted-file-upload`
- **Projet** : `webapp_alpha`
- **Catégorie OWASP** : A04:2021 — Insecure Design / A05:2021 — Security Misconfiguration
- **CWE** : CWE-434 (Unrestricted Upload of File with Dangerous Type)
- **Sévérité** : Critique
- **Source de référence** : README officiel de pleontis/VulnVault

## Description

La route `POST /upload` sauvegarde le fichier soumis directement sur le disque en utilisant le nom de fichier fourni par le client (`file.filename`), sans :

- valider l'extension (autorise `.py`, `.php`, `.exe`, etc.) ;
- vérifier le type MIME ;
- imposer une taille maximale ;
- assainir le nom (autorise `../` permettant un path traversal) ;
- restreindre le chemin de destination.

Combinée à une mauvaise configuration du serveur web (si le dossier est servi statiquement avec exécution de scripts), elle permet une exécution de code à distance.

## Fichiers concernés (post-nettoyage)

- `webapp_alpha/app/routes.py` — fonction `upload()`, lignes 68-73

## Code vulnérable (extrait)

```python
@app.route('/upload', methods=['POST'])
def upload():
    file = request.files['file']
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
    file.save(file_path)
    return f"Uploaded {file.filename} to {file_path}"
```

## Vecteur d'attaque

```http
POST /upload HTTP/1.1
Content-Type: multipart/form-data; boundary=---X

-----X
Content-Disposition: form-data; name="file"; filename="../../../../app/routes.py"

[contenu malveillant écrasant routes.py]
-----X--
```

## Profil de détection VulnChain

- **H1** : oui — pattern `file.save(user_controlled_path)` détectable.
- **H2** : marginal — dépend du chemin réel d'`UPLOAD_FOLDER` (lecture de la configuration nécessaire).
- **H3** : oui — chaînage potentiel : upload → exécution si web server sert avec exécution → RCE.
