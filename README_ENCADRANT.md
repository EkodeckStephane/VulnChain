# Guide encadrant — Exécuter VulnChain sur Google Colab

**Pour l'encadrant :** ce document explique comment ouvrir le notebook expérimental et lancer les démonstrations sur Google Colab. Aucun compte GitHub requis, juste votre compte Google.

**Pour l'auteur :** la seconde moitié de ce document (section *Workflow auteur*) résume la procédure d'upload sur Google Drive et de partage.

---

## Partie 1 — Encadrant : ouvrir et exécuter le notebook

### Pré-requis

- Un compte **Google** (Gmail) avec accès à Google Drive et Google Colab.
- L'**email d'invitation Drive** envoyé par l'auteur (sujet : *« Vous pouvez consulter "vulnchain_demo" »*).
- Une **clé API LLM** communiquée par l'auteur hors-bande (WhatsApp / SMS / vive voix). **Ne pas la coller dans un mail ni dans un message public.**

### Étape 1 — Ouvrir le notebook depuis le Drive partagé

1. Aller sur [drive.google.com](https://drive.google.com) (connecté avec votre compte Google).
2. Dans la barre latérale, cliquer sur **« Partagés avec moi »**.
3. Localiser le dossier **`vulnchain_demo`** → double-cliquer pour l'ouvrir.
4. Localiser le fichier **`protocole_experimental.ipynb`** (dans `vulnchain_demo/v2/notebooks/`).
5. Clic droit sur le fichier → **Ouvrir avec → Google Colaboratory**.

Colab s'ouvre dans un nouvel onglet avec le notebook chargé.

### Étape 2 — Configurer la clé LLM (une seule fois)

La clé permet au notebook d'appeler le modèle de langage (DeepSeek ou Gemini). Sans elle, la section N5 (cœur de la démonstration) ne tournera pas.

1. Dans Colab, dans la barre latérale gauche, cliquer sur l'icône **🔑** (« Secrets »).
2. Cliquer sur **« + Ajouter un nouveau secret »**.
3. Renseigner :
   - **Nom** : `DEEPSEEK_API_KEY` (par défaut) ou `GEMINI_API_KEY` — celui dont l'auteur vous a communiqué la valeur.
   - **Valeur** : coller la clé (typiquement `sk-...`).
   - **Accès au notebook** : activer le toggle.
4. Fermer le panneau Secrets. Vous n'aurez plus à refaire cette étape.

### Étape 3 — Lancer toutes les cellules

1. Menu **« Exécution » → « Tout exécuter »** (ou *Runtime → Run all*).
2. Colab demande l'autorisation de monter Google Drive → cliquer **Autoriser** et choisir votre compte Google.
3. La première exécution prend **5 à 10 minutes** (téléchargement des dépendances, mise en place de l'environnement). Les exécutions suivantes sont plus rapides (~1-2 min de setup).

### Étape 4 — Naviguer dans le notebook

Le notebook est organisé en **9 sections** (N0 → N8) :

| Section | Contenu |
|---|---|
| **N0** | Setup — Drive, clés API, dépendances. |
| **N1** | Acquisition des datasets (cellules désactivées par défaut — coûteux). |
| **N2** | Préparation des données (schéma uniforme). |
| **N3** | Baselines SAST (Bandit, Semgrep, ESLint). |
| **N4** | Baselines LLM ($C_2$ isolé, $C_3$ contexte brut). |
| **N5** | **Pipeline VulnChain — démonstration cœur** sur la fixture `py_simple` puis sur le projet réel **Vulpy**. |
| **N6** | Calcul des métriques (F1, McNemar, bootstrap, Wilcoxon). |
| **N7** | Visualisations (figures). |
| **N8** | Journal des décisions. |

**Section à regarder en priorité : N5.** Elle contient la démonstration exécutable sur le projet vulnérable réel **Vulpy** — c'est le cœur de la contribution.

### Étape 5 — Donner des retours

Pour donner un avis, vous pouvez :

- **Commenter une cellule** : clic droit sur la cellule → *« Commenter »*. L'auteur reçoit une notification.
- **Modifier le notebook en place** est possible mais déconseillé : préférer les commentaires pour garder une trace claire.
- **Mail / WhatsApp** : si vous préférez un retour structuré.

### Dépannage rapide

| Symptôme | Cause probable | Solution |
|---|---|---|
| `[install] Pas de v2/ local ni sur Drive → fallback GitHub` puis échec | Drive pas monté, ou notebook ouvert depuis Colab mais pas depuis Drive | Cliquer sur l'icône dossier 📁 dans la barre latérale Colab → bouton *« Monter Drive »*. Puis ré-exécuter la cellule d'install. |
| `[ping] Aucun provider LLM configuré` | Aucune clé API dans Colab Secrets | Refaire l'**Étape 2** ci-dessus. |
| `vulnchain: command not found` | Cellule d'install échouée | Lire le log de la cellule d'install, vérifier que `vulnchain_demo/v2/pyproject.toml` est visible sur le Drive. |
| Section N5 « Scan VulnChain sur Vulpy » prend > 10 min sans réponse | Lenteur réseau ou rate limit LLM | Patienter ; si pas de progression visible après 15 min, redémarrer le runtime (*Runtime → Restart runtime*) et ré-exécuter N5 seule. |

---

## Partie 2 — Auteur : workflow d'upload Drive et de partage

### A. Première mise en place (une fois)

1. **Créer un dossier dédié sur Google Drive.**
   - Aller sur [drive.google.com](https://drive.google.com).
   - *Nouveau → Dossier* → nommer **`vulnchain_demo`** (nom exact, c'est le chemin attendu par le notebook).

2. **Uploader le dossier `v2/`** (entier) dans `vulnchain_demo/`.
   - Glisser-déposer depuis votre Finder (macOS) ou Explorer (Windows).
   - L'upload prend ~5 minutes (le dossier fait ~10-15 MB, mais l'arborescence de tests fait beaucoup de petits fichiers).
   - Arborescence finale attendue sur le Drive :
     ```
     vulnchain_demo/
       v2/
         pyproject.toml
         src/, tests/, sprints/, scripts/, data/, notebooks/, doc/
         README_ENCADRANT.md
         notebooks/
           protocole_experimental.ipynb   ← le notebook que l'encadrant ouvrira
     ```

3. **Partager le dossier avec l'encadrant.**
   - Clic droit sur `vulnchain_demo` → *« Partager »*.
   - Ajouter l'email Google de l'encadrant (par exemple `prenom.nom@gmail.com`).
   - Permission : **Lecteur** (suffit pour ouvrir dans Colab et commenter).
   - Cliquer **Envoyer**.

4. **Communiquer la clé LLM hors-bande.**
   - Via WhatsApp, SMS, ou vive voix — pas par email Drive (le mail d'invitation est partagé avec un journal Google).
   - Format : la valeur de votre clé `DEEPSEEK_API_KEY` (recommandé car gratuit/peu cher) ou autre provider.
   - Préciser à l'encadrant : *« mettre cette clé dans Colab Secrets sous le nom `DEEPSEEK_API_KEY` »*.

### B. Mise à jour du code (à chaque modification majeure)

Le Drive n'est pas synchronisé automatiquement avec votre repo local — il faut **ré-uploader** les fichiers modifiés.

**Option simple** (recommandée pour des modifs ponctuelles) :
1. Identifier les fichiers modifiés depuis le dernier upload : `git status` puis `git diff --name-only HEAD~1`.
2. Pour chaque fichier modifié, glisser-déposer la version locale dans le bon sous-dossier du Drive (Drive demande s'il faut remplacer → confirmer).

**Option complète** (recommandée pour des modifs structurelles ou si vous avez peur d'oublier un fichier) :
1. Supprimer le dossier `v2/` côté Drive (clic droit → *Mettre à la corbeille*).
2. Ré-uploader le dossier `v2/` entier depuis votre poste.
3. Le partage est conservé tant que `vulnchain_demo/` (le parent) n'est pas supprimé.

### C. Vérifications avant chaque envoi à l'encadrant

- [ ] Les YAML ground truth dans `v2/data/ctf_projects/_ground_truth/` reflètent bien la dernière version (`diff -r` avec `../data/ctf_projects/_ground_truth/`).
- [ ] `v2/scripts/evaluate_real.py` est synchronisé avec `../scripts/evaluate_real.py` (à part la ligne `sys.path.insert` qui doit pointer vers `ROOT / "src"` ici).
- [ ] `v2/notebooks/protocole_experimental.ipynb` a été régénéré avec `python notebooks/_build.py` après chaque modification de `_build.py`.
- [ ] Aucun fichier `.env` ni `*.key` ne traîne dans `v2/` (vérifier avec `find v2/ -name "*.env" -o -name "*.key"`).

### D. Révocation post-soutenance

Après la soutenance, pour révoquer l'accès :
1. Drive → clic droit sur `vulnchain_demo/` → *Partager* → retirer l'encadrant.
2. Révoquer la clé LLM partagée (sur le portail du provider : DeepSeek, Gemini, etc.).

---

## Annexe — Pourquoi cette mise en place ?

Cette procédure (Drive partagé + Colab + Colab Secrets) a été retenue après analyse de trois alternatives lors de la Story S14.1 (cf. `sprints/sprint-14-soutenance/stories/S14.1-notebook-colab-encadrant.md`) :

1. **GitHub privé + ajout collaborateur** : impossible — l'encadrant n'a pas de compte GitHub.
2. **GitHub public temporaire** : expose le code avant soutenance.
3. **Drive partagé** ✓ — retenu : zéro friction côté encadrant, aucun token à gérer, contrôle d'accès en 1 clic.

La clé LLM **n'est pas embarquée** dans le notebook commité — c'est une règle de sécurité (GitHub secret-scanning révoque automatiquement les clés API détectées, et les collaborateurs Drive futurs y auraient accès).
