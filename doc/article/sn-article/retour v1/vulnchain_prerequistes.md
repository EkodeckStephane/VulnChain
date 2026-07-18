# PRÉREQUIS AVANT EXÉCUTION DU PROMPT DE RÉVISION — VulnChain

> Ce document liste exhaustivement tout ce qui doit être réuni, vérifié et préparé
> **avant** de lancer l'exécution du prompt `vulnchain_revision_prompt.md`.
> Chaque prérequis non satisfait bloque l'exécution d'au moins une phase.
> La colonne **Phase bloquée** indique quelle(s) phase(s) ne peuvent pas démarrer
> sans ce prérequis.

---

## 1. ACCÈS AUX FICHIERS SOURCE DU MANUSCRIT

| # | Prérequis | Détail | Phase bloquée |
|---|-----------|--------|---------------|
| 1.1 | Fichier `.tex` principal | Le source LaTeX complet du manuscrit, pas seulement le PDF | 0, 1, 2, 3, 4 |
| 1.2 | Fichier `.bib` | La bibliographie source complète | 0, 1 |
| 1.3 | Dossier des figures | Tous les fichiers image source (`.pdf`, `.png`, `.svg`, `.tikz`) | 0, 4 |
| 1.4 | Fichiers auxiliaires LaTeX | `.sty`, `.cls`, macros personnalisées, template du journal | 0, 4 |
| 1.5 | Historique des versions | Accès au dépôt Git du manuscrit (ou au moins les 2 dernières versions) pour identifier l'origine des contradictions numériques | 0 |

**Vérification :** Lance `pdflatex` sur le `.tex` et confirme qu'il compile sans erreur fatale avant de commencer.

---

## 2. ACCÈS AUX DONNÉES EXPÉRIMENTALES BRUTES

| # | Prérequis | Détail | Phase bloquée |
|---|-----------|--------|---------------|
| 2.1 | `h1_metrics.json` | Fichier de métriques de détection (TP, FP, FN, P, R, F1 par projet et par méthode) | 0, 2 |
| 2.2 | `h2_metrics.json` | Fichier de métriques de récupération des chaînes de propagation | 0, 2 |
| 2.3 | `run_metadata.json` | Métadonnées d'exécution : modèle, graine, dates, coût en tokens | 0, 3 |
| 2.4 | Sorties brutes JSON par module | Dossier `raw_outputs/` avec les rapports produits par VulnChain pour chaque projet | 2, 3 |
| 2.5 | Vérité terrain annotée | Fichiers CSV ou JSON de ground truth par projet (fichier, famille CWE, sévérité) | 2 |
| 2.6 | Journal des retries | Logs des appels LLM ayant échoué et des fallbacks `propagated` déclenchés | 3 |
| 2.7 | Sorties brutes C1, C2, C3 | Résultats des trois approches de référence dans le même format que VulnChain | 2 |
| 2.8 | Taille des contextes C3 | Nombre de tokens injectés par C3 pour chaque module de chaque projet (nécessaire pour expliquer l'anomalie delta) | 2 |

**Vérification :** Ouvre `h1_metrics.json` et recalcule manuellement le F1 pour webapp_zeta. Compare avec la Table 3. Si les chiffres ne correspondent pas, identifie la source de l'écart avant de continuer.

---

## 3. ACCÈS AU CODE SOURCE DE VULNCHAIN

| # | Prérequis | Détail | Phase bloquée |
|---|-----------|--------|---------------|
| 3.1 | Dépôt Git VulnChain | Code source complet du package `vulnchain` (parser, agents, llm) | 3 |
| 3.2 | SHA du commit évalué | Identifiant exact du commit correspondant aux résultats reportés | 3 |
| 3.3 | Fichier `requirements.txt` ou `environment.yml` | Liste des dépendances Python avec versions exactes | 3 |
| 3.4 | Prompts versionnés | Fichiers texte des prompts `analyzer_prompt_v13.txt` et `propagator_prompt_v13.txt` | 3 |
| 3.5 | Schémas JSON | Fichiers `vulnerability_schema_v13.json` et schémas associés | 3 |
| 3.6 | Scripts d'évaluation | Notebooks ou scripts ayant produit les métriques H1, H2, H3 | 3 |

**Vérification :** Exécute VulnChain sur webapp_alpha depuis le commit identifié et confirme que tu reproduis les métriques reportées dans la Table 3 (F1 = 0,83 pour C2, F1 = 0,83 pour VulnChain).

---

## 4. ACCÈS AUX PROJETS DU CORPUS

| # | Prérequis | Détail | Phase bloquée |
|---|-----------|--------|---------------|
| 4.1 | Code source des 6 projets | Commits exacts utilisés dans l'évaluation pour webapp_alpha, epsilon, zeta, eta, beta, delta | 2, 3 |
| 4.2 | Write-ups CTF officiels | Sources d'annotation pour chaque projet (liens ou fichiers) | 2 |
| 4.3 | Liste exacte des fichiers analysés | Pour chaque projet, la liste des modules effectivement traités par VulnChain | 3 |
| 4.4 | Accès Internet pour les nouveaux projets | Accès à GitHub, NVD, OSV pour sélectionner les projets d'extension du corpus | 2 |

**Vérification :** Confirme que les commits des 6 projets sont toujours accessibles (les dépôts GitHub peuvent être supprimés ou archivés).

---

## 5. ENVIRONNEMENT TECHNIQUE D'EXÉCUTION

| # | Prérequis | Détail | Phase bloquée |
|---|-----------|--------|---------------|
| 5.1 | Python ≥ 3.10 | Avec pip et virtualenv | 2, 3 |
| 5.2 | Installation de VulnChain | Package `vulnchain` installé depuis le commit de référence | 2, 3 |
| 5.3 | tree-sitter | Grammaires Python et TypeScript installées et fonctionnelles | 3 |
| 5.4 | NetworkX | Version compatible avec le code de VulnChain | 3 |
| 5.5 | Clé API DeepSeek | Clé valide avec crédit suffisant pour les nouvelles expériences | 2, 3 |
| 5.6 | Bandit | Version utilisée dans l'évaluation (`pip show bandit`) | 2 |
| 5.7 | Semgrep | Version utilisée + jeux de règles (`semgrep --version`) | 2 |
| 5.8 | ESLint | Version + `eslint-plugin-security` + `@typescript-eslint` installés | 2 |
| 5.9 | Node.js ≥ 18 | Requis pour ESLint sur les projets TypeScript | 2 |
| 5.10 | LaTeX complet | TeX Live ou MiKTeX avec tous les packages utilisés dans le manuscrit | 0, 4 |
| 5.11 | Python scientifique | `numpy`, `scipy`, `statsmodels`, `sklearn`, `matplotlib`, `pandas` | 2, 3 |

**Vérification :** Exécute le script suivant et confirme que toutes les sorties sont vertes :
```bash
python --version          # >= 3.10
bandit --version
semgrep --version
eslint --version
node --version            # >= 18
pdflatex --version
python -c "import scipy, statsmodels, sklearn, matplotlib, pandas; print('OK')"
```

---

## 6. RESSOURCES HUMAINES ET ORGANISATIONNELLES

| # | Prérequis | Détail | Phase bloquée |
|---|-----------|--------|---------------|
| 6.1 | Équipe d'annotateurs disponible | Au moins 3 personnes compétentes en sécurité logicielle pour la validation des statuts σ (Phase 2.4) | 2 |
| 6.2 | Protocole d'annotation signé | Document définissant les critères de décision pour chaque statut, la procédure d'arbitrage en cas de désaccord, et les formulaires d'annotation | 2 |
| 6.3 | Budget API estimé | Estimation du coût des nouvelles expériences (nouveaux projets × ~0,013 USD/module) approuvée | 2, 3 |
| 6.4 | Choix du journal cible | Le journal cible doit être choisi AVANT la Phase 4 pour adapter le template, la longueur, le format de bibliographie et la politique IA | 4, 5 |
| 6.5 | Compte Zenodo ou équivalent | Compte créé et prêt pour le dépôt de l'artefact de reproductibilité | 3 |
| 6.6 | Accord des co-auteurs | Tous les co-auteurs ont validé le plan de révision et sont disponibles pour relire les phases critiques | Toutes |

---

## 7. INFORMATIONS À COLLECTER AVANT DE COMMENCER

Ces informations sont nécessaires pour remplir des champs spécifiques du manuscrit révisé. Collecte-les avant de lancer la Phase 0.

| # | Information | Où la trouver | Utilisée dans |
|---|-------------|---------------|---------------|
| 7.1 | SHA exact du commit évalué | `git log --oneline` dans le dépôt VulnChain | Section 5.5, dépôt |
| 7.2 | Version précise de DeepSeek servie | Dashboard API DeepSeek ou en-têtes de réponse HTTP (`x-model-version`) | Section 5.3, 5.5 |
| 7.3 | Date exacte des expériences | run_metadata.json | Section 5.5 |
| 7.4 | Endpoint API exact utilisé | Code source de la couche LLM | Section 5.5 |
| 7.5 | Nombre de fallbacks `propagated` par projet | Journal des retries | Section 4.3, 8 |
| 7.6 | Taille moyenne des contextes C3 en tokens | Logs d'exécution de C3 | Section 5.2, 6.1 |
| 7.7 | κ de Cohen de l'équipe d'annotateurs originale | Données d'annotation internes | Section 5.1 |
| 7.8 | Identités et affiliations des 5 annotateurs | Données internes | Section 5.1 |
| 7.9 | Nom de l'outil IA utilisé pour la rédaction | Connaissance des auteurs | Section déclaration IA |
| 7.10 | Résolution des figures source | Fichiers image source | Phase 4, soumission |

---

## 8. VÉRIFICATIONS PRÉLIMINAIRES CRITIQUES

Avant de lancer la Phase 0, effectue ces 5 vérifications dans l'ordre. **Chaque échec est bloquant.**

### Vérification A — Cohérence des données brutes
```
Recalcule depuis h1_metrics.json :
  1. F1 de VulnChain sur webapp_zeta → doit donner 0,67
  2. F1 moyen de VulnChain sur 6 projets → doit donner 0,53
  3. Total des coûts dans run_metadata.json → doit donner 10,80 USD
  4. TP de VulnChain sur webapp_delta → doit donner 51

Si un chiffre ne correspond pas au manuscrit : STOP.
Identifie quelle version du manuscrit est à jour et documente l'écart.
```

### Vérification B — Compilabilité du LaTeX
```
Lance : pdflatex -interaction=nonstopmode main.tex
Vérifie :
  - 0 erreur fatale
  - Note le nombre d'avertissements (overfull hbox, undefined references, etc.)
  - Confirme que toutes les figures sont présentes et rendues

Si le PDF ne compile pas : STOP.
Résous les erreurs de compilation avant toute modification de contenu.
```

### Vérification C — Intégrité du corpus
```
Pour chacun des 6 projets du corpus :
  - Vérifie que le dépôt GitHub est toujours accessible
  - Vérifie que le commit utilisé existe toujours (git fetch + git checkout SHA)
  - Vérifie que le fichier de ground truth existe et est lisible

Si un projet est inaccessible : documente-le et planifie son remplacement.
```

### Vérification D — Fonctionnement de VulnChain
```
Exécute VulnChain v0.1.0 sur webapp_alpha (le plus petit projet, 8 modules) :
  vulnchain analyze --project webapp_alpha --model deepseek-chat --seed 42

Vérifie :
  - La commande se termine sans erreur
  - Le rapport JSON produit valide le schéma vulnerability_schema_v13.json
  - Le F1 obtenu est proche de 0,83 (tolérance ±0,05 pour la variabilité API)

Si l'exécution échoue : STOP. Résous les problèmes d'environnement.
```

### Vérification E — Disponibilité du budget API
```
Estime le coût total des nouvelles expériences :
  - Ré-exécution sur les 6 projets existants avec les nouvelles variantes d'ablation :
    5 variantes × 3 projets cibles × ~coût_moyen_par_projet ≈ [CALCULER]
  - Exécution sur les 4+ nouveaux projets : [CALCULER selon nb de modules]
  - Estimation haute : budget × 1,5 pour les retries et les tests

Confirme que le crédit API disponible couvre l'estimation haute.
Si non : réduire le nombre de variantes d'ablation ou de nouveaux projets.
```

---

## 9. ORDRE DE RÉSOLUTION DES CONTRADICTIONS AVANT PHASE 0

Avant d'ouvrir le fichier `.tex`, résous mentalement les 5 contradictions dans cet ordre :

```
1. COÛT (Contradiction 2 du prompt) :
   Source de vérité : run_metadata.json → Total = 10,80 USD
   Le texte de la discussion EST FAUX. Correction : mettre 10,80 USD dans le texte.

2. MOYENNES F1 (Contradiction 3 du prompt) :
   Source de vérité : h1_metrics.json
   Détermine si les chiffres de la Table 3 ou ceux de la Section 6.4 sont corrects.
   Documente la nature de la moyenne (macro / micro / pondérée) et harmonise.

3. PROJETS DE VALIDATION (Contradiction 4 du prompt) :
   Décision à prendre MAINTENANT (implique tous les auteurs) :
   - Confirme que eta = held-out validation, beta+delta = generalization test
   - Cette décision doit être cohérente avec la chronologie réelle du projet
     (quand les prompts ont-ils été figés ? avant ou après avoir vu beta/delta ?)

4. DÉTERMINISME (Contradiction 5 du prompt) :
   Simple correction textuelle. Supprimer "déterministe" du pipeline global.

5. ARTEFACT (Contradiction 6 du prompt) :
   Décision à prendre : créer le dépôt anonymisé MAINTENANT ou attendre l'acceptation ?
   Recommandation : créer le dépôt anonymisé sur Zenodo sandbox ou OSF avant soumission.
   La promesse "will be made available upon acceptance" reste valide pour le dépôt public,
   mais un lien anonymisé pour les reviewers est indispensable.
```

---

## 10. RÉSUMÉ — ÉTAT DE PRÉPARATION

Utilise ce tableau comme checklist d'entrée avant de lancer la Phase 0.

| Catégorie | Item | Statut | Responsable |
|---|---|---|---|
| Fichiers source | .tex principal | ☐ | |
| Fichiers source | .bib | ☐ | |
| Fichiers source | Figures source | ☐ | |
| Données | h1_metrics.json | ☐ | |
| Données | h2_metrics.json | ☐ | |
| Données | run_metadata.json | ☐ | |
| Données | Sorties brutes JSON | ☐ | |
| Données | Ground truth CSV | ☐ | |
| Code | Dépôt VulnChain (SHA) | ☐ | |
| Code | Prompts versionnés | ☐ | |
| Code | Schémas JSON | ☐ | |
| Environnement | Python + dépendances | ☐ | |
| Environnement | SAST (Bandit, Semgrep, ESLint) | ☐ | |
| Environnement | LaTeX complet | ☐ | |
| Environnement | Clé API DeepSeek | ☐ | |
| Organisation | Journal cible choisi | ☐ | |
| Organisation | Budget API approuvé | ☐ | |
| Organisation | Annotateurs disponibles | ☐ | |
| Organisation | Accord co-auteurs | ☐ | |
| Vérifications | A — Cohérence données brutes | ☐ | |
| Vérifications | B — Compilation LaTeX | ☐ | |
| Vérifications | C — Intégrité corpus | ☐ | |
| Vérifications | D — Fonctionnement VulnChain | ☐ | |
| Vérifications | E — Budget API suffisant | ☐ | |
| Contradictions | Coût total résolu | ☐ | |
| Contradictions | Moyennes F1 résolues | ☐ | |
| Contradictions | Convention validation décidée | ☐ | |
| Contradictions | Déterminisme clarifié | ☐ | |
| Contradictions | Statut artefact décidé | ☐ | |

**Règle de démarrage : toutes les cases de la colonne "Statut" doivent être cochées avant de lancer la Phase 0.**

---

*Document établi sur la base du rapport éditorial consolidé et du prompt de révision VulnChain*
*Version 1.0 — 10 juin 2026*
