# VulnChain - rapport technique de validation de la branche sémantique

Date : 18 juillet 2026

## Objet

Ce rapport documente uniquement les contrôles techniques et expérimentaux de la branche de travail V6. Le mémoire scientifique doit présenter directement le protocole retenu et les résultats validés, sans raconter l'historique des versions ni les étapes de correction internes.

## Modifications techniques

- backend de graphe configurable : `import`, `hybrid`, `external` ;
- conservation du backend `import` comme comportement par défaut et baseline compatible ;
- extraction déterministe de faits sémantiques : `source`, `sink`, `sanitizer`, `route`, `middleware`, `taint_path` ;
- enrichissement conservateur du graphe par relations de middleware ;
- format d'import JSON/JSONL pour des arêtes sémantiques produites par un outil externe (Joern/CodeQL ou autre) ;
- options CLI `--graph-backend` et `--semantic-edges` ;
- propagation du choix de backend dans `ScanOrchestrator` et le runner expérimental ;
- imports de paquet rendus paresseux afin que le Parser déterministe ne charge pas inutilement la pile LLM/JSON-Schema ;
- version de paquet portée à `0.2.0` et URL du dépôt mise à jour vers `EkodeckStephane/VulnChain`.

## Tests et qualité

La suite a été exécutée en deux groupes afin d'éviter la limite de temps globale de l'environnement :

- tests hors visualisation : **1 025 réussis, 4 ignorés, 0 échec** ;
- tests de visualisation : **85 réussis, 0 échec**.

Total : **1 110 tests réussis, 4 ignorés, 0 échec**.

Contrôles complémentaires :

- `ruff check src` : **aucune erreur** ;
- `mypy src` : **aucune erreur sur 91 fichiers source** ;
- 5 nouveaux tests ciblent le backend sémantique, le chargeur d'arêtes externes et les imports paresseux.

## Étude du graphe sémantique

L'analyse porte sur sept dépôts : Alpha, Beta, Delta, Epsilon, Eta, Gamma et Zeta, soit **813 fichiers**.

Le backend structurel contient 1 524 arêtes (imports + liens de templates). Le backend hybride ajoute 14 arêtes de middleware et extrait **565 faits sémantiques** :

- 224 sources ;
- 50 sinks ;
- 28 sanitizers ;
- 182 routes ;
- 75 middlewares ;
- 6 chemins de taint intraprocéduraux déterministes.

Sur les 28 vulnérabilités H2 annotées des six dépôts de la campagne principale :

- les 28 sont déjà dans une même composante faiblement connectée avec le graphe structurel ;
- la comparabilité directionnelle paire-à-paire passe de **26/28** à **27/28** avec l'enrichissement hybride ;
- les chaînes dont toutes les paires de fichiers sont reliées directement passent de **20/28** à **21/28** ;
- le gain concerne `webapp_eta/V01-session-fixation`, pour laquelle la relation `views.py -> middlewares.py` est ajoutée par la sémantique de pile de middleware.

Ce résultat corrige une interprétation trop simple de H2 : la faible récupération finale de chaînes (5/28 dans les artefacts LLM de référence) ne peut pas être attribuée principalement à l'absence de connectivité structurelle. Le verrou se situe surtout dans la qualification de propagation, la politique de CWE et la capacité du Propagator à transformer la connectivité disponible en relation de sécurité correcte.

## Étude multi-modèle secondaire

Une étude secondaire a été recalculée sur un ensemble commun de quatre dépôts (Alpha, Epsilon, Gamma, Zeta) avec la vérité terrain actuelle, soit **101 cas H1**, à partir d'artefacts disponibles pour deux familles de modèles.

### DeepSeek

- C2 : TP=77, FP=33, FN=24, précision=0,7000, rappel=0,7624, F1=0,7299 ;
- C3 : TP=72, FP=41, FN=29, précision=0,6372, rappel=0,7129, F1=0,6729 ;
- VulnChain dans ce protocole secondaire : F1=0,7299.

### Gemini

- C2 : TP=79, FP=34, FN=22, précision=0,6991, rappel=0,7822, F1=0,7383 ;
- C3 : TP=79, FP=41, FN=22, précision=0,6583, rappel=0,7822, F1=0,7149 ;
- VulnChain dans ce protocole secondaire : F1=0,7383.

Cette étude montre que la conclusion « contexte brut supérieur au contexte contrôlé » n'est pas soutenue : C3 est inférieur à C2 pour les deux modèles sur ce pool. Elle montre également une sensibilité modérée au modèle. Elle ne mesure pas l'effet de l'audit de faible confiance de la campagne principale, qui n'était pas activé dans ces artefacts secondaires.

## Limites encore non levées automatiquement

- le backend hybride n'est pas encore un CPG complet : il extrait des faits sémantiques et accepte des arêtes externes, mais n'intègre pas localement un moteur Joern/CodeQL complet ;
- les nouveaux liens sémantiques n'ont pas fait l'objet d'une nouvelle campagne LLM complète avec réponses du Propagator recalculées ;
- la preuve d'actionnabilité H3 nécessite une étude humaine ;
- l'extension de la vérité terrain H2 avec double annotation indépendante nécessite des annotateurs humains.

## Fichiers de résultats

- `experimentations/semantic_graph_campaign/semantic_analysis.py`
- `experimentations/semantic_graph_campaign/results.json`
