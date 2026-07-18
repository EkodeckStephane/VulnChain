# Rapport de vérification et d'analyses complémentaires - VulnChain V5

**Date :** 18 juillet 2026  
**Périmètre :** archive `vulnchain-main.zip` fournie par l'utilisateur, campagne expérimentale v13 persistée, copie de travail durcie `/mnt/data/vulnchain_v5_work`.

## 1. Résumé exécutif

La campagne v13 réalisée par l'étudiant demeure la source expérimentale de référence. Les artefacts persistés ont permis de recalculer les statistiques, d'effectuer des analyses de sensibilité et de reconstruire plusieurs états intermédiaires du pipeline.

Les travaux supplémentaires ont permis de :

- rendre la suite de tests verte : **1105 réussis, 4 ignorés, 0 échec** ;
- obtenir un contrôle Ruff propre sur le code source, les scripts et les analyses v13 ciblés ;
- obtenir **0 erreur MyPy sur 90 fichiers source** avec la configuration documentée ;
- ajouter un workflow CI Python 3.11/3.12 et un fichier de verrouillage des dépendances ;
- confirmer la robustesse de l'avantage H1 de VulnChain sur C2 sous cinq politiques de matching ;
- réaliser une ablation reconstructive qui localise l'apparition de la réduction des 80 faux positifs ;
- quantifier le bruit H2 associé aux fichiers de test/specification ;
- produire une analyse H2 par CWE ;
- agréger H3 sur 73 constats ;
- profiler les fichiers, appels LLM, tokens et coûts v13.

## 2. Vérification logicielle

### 2.1 Suite de tests

Résultat final après correction des assertions CLI dépendantes du comportement de capture de Click :

- **1109 tests collectés** ;
- **1105 réussis** ;
- **4 ignorés** ;
- **0 échec**.

Les huit échecs observés lors du premier audit provenaient de lectures de `result.stderr` alors que le harnais utilisé ne capturait pas `stderr` séparément. Les assertions concernées ont été rendues portables via le flux effectivement capturé (`result.output`). Une régression temporaire provoquée par l'auto-correction d'un fixture (suppression d'un `import os` volontairement inutilisé) a été identifiée et le fixture original a été restauré.

### 2.2 Ruff et MyPy

Périmètre Ruff final :

```text
src/vulnchain
scripts
experimentations/v13/stats_analysis.py
experimentations/v13/extended_analysis_v5.py
```

Résultat : **All checks passed**.

MyPy sur `src/vulnchain` : **Success: no issues found in 90 source files**.

Des assouplissements ciblés restent configurés pour certains modules dynamiques de visualisation/expérimentation ; le résultat ne doit donc pas être interprété comme l'application uniforme du mode strict maximal à chaque fichier historique du dépôt.

### 2.3 Reproductibilité

Les modifications de durcissement comprennent :

- correction des URLs du projet dans `pyproject.toml` ;
- ajout des stubs de typage aux dépendances de développement ;
- ajout de `requirements-lock.txt` ;
- ajout de `.github/workflows/ci.yml` pour Python 3.11 et 3.12 avec Ruff, MyPy et Pytest.

Le workflow a été préparé localement mais son exécution sur l'infrastructure GitHub Actions n'est pas confirmée par cet audit local.

## 3. Recalcul statistique v13

Le script `experimentations/v13/stats_analysis.py` a été exécuté sur les artefacts JSONL persistés. Le `stats_summary.json` régénéré est identique octet pour octet au fichier livré.

SHA-256 :

```text
e170a9deb7ab25cbfeee14accd7ba5f35e3b1d7412e075cddbd4034fb4f25b3e
```

Résultats H1 principaux :

| Méthode | TP | FP | FN | Précision | Rappel | F1 |
|---|---:|---:|---:|---:|---:|---:|
| SAST C1 | 27 | 27 | 156 | 0,5000 | 0,1475 | 0,2278 |
| C2 LLM isolé | 103 | 338 | 80 | 0,2336 | 0,5628 | 0,3301 |
| C3 contexte brut | 92 | 405 | 91 | 0,1851 | 0,5027 | 0,2706 |
| VulnChain | 103 | 258 | 80 | 0,2853 | 0,5628 | 0,3787 |

Le gain absolu VulnChain-C2 est **+0,0486 F1**. Le rappel reste identique.

## 4. Analyse de sensibilité du matching H1

Cinq politiques raisonnables ont été recalculées. Le gain F1 VulnChain-C2 reste positif dans tous les cas :

| Politique | F1 C2 | F1 VC | Delta F1 | Rappel commun |
|---|---:|---:|---:|---:|
| Tous fichiers + famille CWE + basename | 0,3301 | 0,3787 | +0,0486 | 0,5628 |
| Tous fichiers + CWE exacte + basename | 0,2950 | 0,3381 | +0,0431 | 0,5191 |
| Tous fichiers + famille CWE + chemin exact | 0,2895 | 0,3373 | +0,0478 | 0,5410 |
| Fichier principal + famille CWE + chemin exact | 0,2684 | 0,3126 | +0,0442 | 0,5082 |
| Fichier principal + CWE exacte + chemin exact | 0,2561 | 0,2982 | +0,0421 | 0,4863 |

**Conclusion :** les métriques absolues dépendent de la règle de matching, mais l'avantage relatif de VulnChain sur C2 et l'égalité de rappel persistent sous les cinq variantes. La sensibilité du matching n'explique donc pas le gain principal observé.

## 5. Ablation reconstructive H1

Les fichiers `module_reports` persistés représentent les sorties locales avant l'audit de faible confiance. La reconstruction produit :

| Étape | TP | FP | FN | Précision | Rappel | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Sorties locales pré-audit | 103 | 338 | 80 | 0,2336 | 0,5628 | 0,3301 |
| + déduplication déterministe | 103 | 338 | 80 | 0,2336 | 0,5628 | 0,3301 |
| Sortie finale v13 après audit/consolidation | 103 | 258 | 80 | 0,2853 | 0,5628 | 0,3787 |

Les logs v13 indiquent un seuil `VULNCHAIN_VERIFY_LOW_CONFIDENCE=0.9`.

Réduction des FP par projet :

- Alpha : 0 ;
- Beta : 15 ;
- Delta : 60 ;
- Epsilon : 0 ;
- Eta : 1 ;
- Zeta : 4.

**Interprétation prudente :** dans la reconstruction permise par les états persistés, la déduplication déterministe seule ne modifie pas H1. La variation de 338 à 258 FP apparaît entre l'état pré-audit et la sortie finale, ce qui associe le gain au mécanisme d'audit de faible confiance dans la configuration v13. Cette analyse réduit fortement l'incertitude d'attribution, sans prétendre constituer une expérience randomisée indépendante de chaque micro-composant interne de l'auditeur.

## 6. Analyse H2 approfondie

### 6.1 Chemins et relations

- 91 chemins bruts ;
- 80 relations uniques propagables ;
- 28 chaînes GT ;
- 5 chaînes GT retrouvées.

### 6.2 Répartition par CWE

Les principales catégories sur 80 relations sont :

- CWE-79 : 20 ;
- CWE-347 : 19 ;
- CWE-22 : 10 ;
- CWE-918 : 7 ;
- CWE-89 : 5 ;
- CWE-78 : 4 ;
- CWE-639 : 3 ;
- CWE-117 : 3 ;
- autres : 9.

CWE-79 et CWE-347 représentent 48,75 % des relations ; les quatre premières CWE représentent 70 %.

### 6.3 Effet des fichiers de test/specification

24 relations sur 80 impliquent un fichier de test/specification, toutes dans `webapp_delta`.

Un filtrage post-hoc de ces relations donne :

- relations : 80 -> 56 ;
- chaînes GT retrouvées : 5/28 -> 5/28.

Pour Delta : 42 -> 18 relations, avec 0/6 chaîne GT avant et après.

**Conclusion :** le filtrage retire 30 % des relations sans dégrader le rappel H2 mesuré. Il constitue une mitigation automatisable du bruit lié aux dépendances de test. Il ne lève toutefois pas le déficit de rappel des chaînes, qui exige une représentation sémantique plus riche.

## 7. H3 agrégé

Sur quatre projets disposant de métriques H3, 73 constats sont mesurés :

- chemins : 73/73 = 100 % ;
- remédiations : 73/73 = 100 % ;
- procédures de vérification : 45/73 = 61,6 %.

Ces métriques établissent une complétude structurelle. Les baselines du protocole n'exposent pas les mêmes champs structurés. Aucune conclusion sur l'utilité humaine réelle ne doit être formulée sans étude avec analystes.

## 8. Coût, tokens et scalabilité

Totaux v13 :

- 811 fichiers analysés ;
- 3102 appels LLM ;
- 29 309 196 tokens d'entrée ;
- 2 618 056 tokens de sortie ;
- 31 927 252 tokens au total ;
- 10,80219452 USD.

Corrélations de Spearman sur les six projets :

- fichiers vs appels : rho = 1,0 ;
- fichiers vs coût : rho = 1,0 ;
- fichiers vs tokens : rho = 1,0 ;
- coût vs gain F1 : rho = 0,7537, p = 0,0835.

Avec seulement six projets, les trois premières valeurs décrivent une monotonie parfaite dans cet échantillon ; elles ne constituent pas une loi générale de scalabilité. Le lien coût-gain F1 n'atteint pas le seuil conventionnel de 0,05.

## 9. Limites restant ouvertes

### Sans intervention humaine, mais nécessitant de nouveaux développements/campagnes

- enrichissement du graphe par CPG/ICFG/data-flow/taint ;
- campagne multi-modèles et dépôts externes ;
- mesures de temps par phase et courbes qualité-coût sous plusieurs budgets ;
- exécution distante effective du workflow CI.

Ces points ne peuvent pas être déduits des seuls artefacts v13 ; ils nécessitent de nouvelles exécutions ou une extension substantielle du système.

### Nécessitant une intervention humaine

- extension et double annotation de la vérité terrain H2, notamment pour `NEUTRALIZED` et `AMPLIFIED` ;
- étude en aveugle H3 avec analystes pour mesurer exactitude, temps de tri et actionnabilité.

## 10. Rejeu en ligne distinct de la campagne originale

La campagne v13 a été exécutée par l'étudiant et ses artefacts persistés constituent les données de référence. Une tentative séparée de rejeu en ligne depuis l'environnement d'audit n'a pas atteint l'API DeepSeek en raison d'un échec de résolution DNS. Ce point concerne uniquement la reproduction indépendante de l'auditeur et ne remet pas en cause l'exécution originale documentée par les artefacts. Il n'est pas mentionné dans le mémoire, conformément au choix rédactionnel retenu.
