# Fiche de lecture — IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities

## 1. Référence complète
- Titre : IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities
- Auteurs : Ziyang Li, Saikat Dutta, Mayur Naik
- Année : 2025
- Venue : Proceedings of the 13th International Conference on Learning Representations (ICLR)
- DOI / lien : https://openreview.net/forum?id=9LdJDU7E91
- Type de publication : Conférence
- Rang de pertinence pour VulnChain : Très forte
- Rôle dans l'état de l'art : Cet article représente l'état de l'art des approches "neuro-symboliques" qui combinent les LLMs avec l'analyse statique traditionnelle pour la détection de vulnérabilités au niveau du dépôt (repository-level).

## 2. Glossaire technique utile pour lire l'article
| Terme technique | Définition claire | Rôle dans l'article |
|---|---|---|
| **Static analysis** | Analyse du code source sans l'exécuter, souvent basée sur des règles mathématiques ou logiques pour trouver des bugs. | C'est le moteur de base (CodeQL) utilisé pour parcourir le graphe du programme. |
| **Taint analysis** | Technique qui suit la propagation d'une donnée non fiable (taint) depuis son point d'entrée jusqu'à son utilisation dangereuse. | C'est la méthode spécifique utilisée pour trouver les vulnérabilités (ex: injection SQL). |
| **Source / Sink** | La *source* est l'endroit où la donnée malveillante entre. Le *sink* est la fonction vulnérable où cette donnée est exécutée. | L'article utilise les LLMs pour deviner automatiquement quelles fonctions sont des sources ou des sinks. |
| **Dataflow** | Le chemin pris par les variables et les données à travers le code source lors de l'exécution théorique. | CodeQL calcule le dataflow pour relier une source à un sink. |
| **Inter-procedural** | Capacité d'une analyse à suivre le flux de données à travers plusieurs appels de fonctions différentes. | Indispensable pour trouver des failles réelles qui traversent plusieurs fichiers. |
| **False positive / False negative** | Faux positif : l'outil signale un bug qui n'existe pas. Faux négatif : l'outil rate un vrai bug. | L'article vise à réduire les faux négatifs (en trouvant plus de règles) et les faux positifs (en filtrant avec le LLM). |
| **Baseline** | Un modèle ou outil de référence utilisé comme point de comparaison dans les expériences. | CodeQL, Snyk et FB Infer servent de baselines pour prouver la supériorité d'IRIS. |

## 3. Problème traité
L'article cherche à résoudre le problème suivant : l'incapacité des outils d'analyse statique classiques à détecter des vulnérabilités complexes sans générer un nombre massif de faux positifs ou de faux négatifs, et l'incapacité des LLMs actuels à analyser un dépôt de code entier de manière autonome.

### Explication niveau cours
Imaginez un outil de sécurité classique comme un inspecteur très rigide. Pour qu'il trouve une faille, on doit lui donner une liste exacte de toutes les portes d'entrée dangereuses (*sources*) et de toutes les cibles critiques (*sinks*). Si une bibliothèque tierce n'est pas dans sa liste, il devient aveugle (faux négatif). À l'inverse, s'il trouve un chemin entre une porte et une cible, il va sonner l'alarme, même si le code autour rend l'attaque impossible en pratique (faux positif). 
D'un autre côté, nous avons les LLMs. Ils sont très intelligents et comprennent le contexte, mais ils ont une mémoire de travail limitée (le *context window*). On ne peut pas leur donner un million de lignes de code et leur demander "trouve la faille". Le problème est donc de faire collaborer la rigueur mathématique de l'analyse statique avec l'intelligence sémantique des LLMs.

### Pourquoi ce problème est difficile
1. **L'échelle (Repository-level) :** Les projets réels font des centaines de milliers de lignes de code. Le raisonnement *inter-procedural* à cette échelle fait exploser la complexité.
2. **Le manque de spécifications :** Les développeurs utilisent des milliers de bibliothèques externes (APIs). Écrire manuellement les règles de sécurité pour chaque fonction de chaque bibliothèque est humainement impossible.
3. **Le contexte :** Savoir si une variable est dangereuse dépend de la logique métier (ex: est-ce qu'elle a été nettoyée par un *sanitizer* personnalisé ?), ce que l'analyse statique pure ne comprend pas.

### Schéma du problème
```mermaid
flowchart TD
    A[Projet Code Source Massif] --> B{Outil de detection}
    
    B -->|Analyse Statique pure| C[Manque de regles manuelles]
    C --> D[Faux Negatifs]
    
    B -->|Analyse Statique pure| E[Manque de contexte]
    E --> F[Faux Positifs]
    
    B -->|LLM pur| G[Depassement du contexte]
    G --> H[Echec sur tout le projet]
```

## 4. Idée principale
L'idée centrale de l'article est de proposer une architecture "neuro-symbolique" (nommée IRIS) où le LLM agit comme un assistant intelligent pour configurer et vérifier le travail d'un moteur d'analyse statique (CodeQL), plutôt que d'essayer de trouver les failles tout seul.

### Intuition simple
Au lieu de demander au LLM de lire tout le code, on lui donne une tâche très ciblée : "Voici une liste de fonctions utilisées dans ce projet. Lesquelles sont dangereuses ?". Une fois que le LLM a étiqueté ces fonctions, on donne cette liste au moteur d'analyse statique. Le moteur, qui est très rapide, trace les chemins dans tout le projet. Ensuite, pour chaque chemin suspect trouvé par le moteur, on le découpe et on le donne au LLM en lui demandant : "Regarde ce chemin précis, est-ce une vraie faille ou une fausse alerte ?".

### Concepts clés à comprendre
- **Specification Inference :** L'utilisation du LLM pour déduire automatiquement le rôle d'une API (source, sink, ou inoffensive) sans intervention humaine.
- **Contextual Filtering :** L'utilisation du LLM comme un filtre final qui lit le code source d'un chemin suspect pour éliminer les faux positifs générés par l'analyse statique.
- **Neuro-symbolique :** La combinaison d'un réseau de neurones (le LLM, probabiliste) et d'un système symbolique (CodeQL, logique et déterministe).

### Schéma de l'idée
```mermaid
flowchart LR
    A[Code Source] --> B[Extraction APIs]
    B --> C[LLM: Devine les Sources/Sinks]
    C --> D[CodeQL: Trouve les chemins]
    D --> E[Chemins suspects]
    E --> F[LLM: Filtre les Faux Positifs]
    F --> G[Vraies Vulnerabilites]
```

## 5. Méthode proposée
L'approche fonctionne en plusieurs étapes :
1. **Extraction des candidats :** Extraction de toutes les APIs externes et internes utilisées dans le projet.
2. **Inférence des spécifications par LLM :** Classification de ces APIs en sources ou sinks.
3. **Analyse statique (Taint Analysis) :** Exécution de requêtes CodeQL personnalisées utilisant les spécifications générées.
4. **Analyse contextuelle (Triaging) :** Filtrage des alertes par le LLM.

### Déroulement détaillé
Dans un premier temps, IRIS compile le projet Java et utilise CodeQL pour extraire la liste de toutes les fonctions appelées. Il sépare les APIs externes (bibliothèques tierces) et les paramètres des fonctions internes publiques. 
Ensuite, IRIS regroupe ces fonctions par lots (batch) et les envoie au LLM via un prompt (prompt engineering). Le LLM répond en JSON pour dire si la fonction est une source de données non fiables ou un sink dangereux pour un type de faille précis (CWE).
Ces réponses JSON sont traduites automatiquement en requêtes Datalog (le langage de CodeQL). CodeQL calcule alors le *dataflow graph* et sort tous les chemins reliant une source à un sink.
Enfin, comme CodeQL génère beaucoup de bruit, IRIS prend chaque chemin, extrait le code source de la source, du sink, et de quelques étapes intermédiaires, et demande au LLM de valider si la vulnérabilité est exploitable.

### Pseudo-algorithme conceptuel
```text
ENTRÉE : Projet P, Type de faille CWE, Modèle LLM
1. APIs_candidates = Extraire_APIs(P)
2. Specs = LLM.Classifier_APIs(APIs_candidates, CWE)
3. Requetes_CodeQL = Traduire_en_Datalog(Specs)
4. Chemins_Suspects = CodeQL.Executer_Taint_Analysis(P, Requetes_CodeQL)
5. Alertes_Finales = []
6. POUR CHAQUE chemin DANS Chemins_Suspects:
7.     Contexte = Extraire_Code_Source(chemin)
8.     Verdict = LLM.Evaluer_Chemin(Contexte, CWE)
9.     SI Verdict == VRAI:
10.        Ajouter chemin à Alertes_Finales
SORTIE : Alertes_Finales
```

### Schéma pipeline de la méthode
```mermaid
flowchart TD
    A[Projet Java] --> B[Etape 1: Extracteur de Candidats]
    B --> C[Liste des APIs]
    C --> D[Etape 2: LLM Spec Inference]
    D --> E[Regles Source/Sink]
    E --> F[Etape 3: CodeQL Taint Analysis]
    F --> G[Chemins Dataflow bruts]
    G --> H[Etape 4: LLM Contextual Analysis]
    H --> I[Alertes Triagees]
```

## 6. Explication technique approfondie : ce qui a été fait
Cette section explique techniquement, en profondeur, ce que les auteurs ont réellement construit, entraîné, évalué ou mesuré.

### Architecture technique
Les auteurs n'ont pas entraîné ou fine-tuné de modèle. Ils ont construit un pipeline d'orchestration (probablement en Python) qui pilote l'outil CodeQL (version 2.15.3) et interagit avec des APIs de LLMs (OpenAI et HuggingFace). Le cœur technique réside dans la traduction bidirectionnelle entre le graphe de programme (Code Property Graph / Dataflow Graph de CodeQL) et le langage naturel traité par le LLM.

### Entrées, traitements et sorties
**Étape d'inférence (LLM) :**
- *Entrée :* Un prompt contenant la description d'un CWE (ex: CWE-22 Path Traversal), quelques exemples (few-shot prompting, 3 à 4 exemples), et un lot (batch) de 20 à 30 signatures de méthodes extraites du code.
- *Traitement :* Le LLM utilise ses connaissances pré-entraînées sur les bibliothèques Java pour déduire le comportement de l'API.
- *Sortie :* Un objet JSON structuré indiquant le package, la classe, la méthode, et son rôle (`source`, `sink`, `taint-propagator`, ou `none`). Pour les sinks, le LLM précise même quel argument exact est vulnérable (ex: l'argument 0 ou l'objet `this`).

**Étape d'analyse statique (CodeQL) :**
- *Entrée :* Les JSON générés par le LLM.
- *Traitement :* Les auteurs ont écrit des templates de requêtes CodeQL. Le système injecte les noms de fonctions trouvés par le LLM dans des prédicats CodeQL (ex: `isLLMDetectedSource`). CodeQL parcourt ensuite son graphe relationnel pour trouver des chemins (*Unsanitized_Paths*).
- *Sortie :* Une liste de nœuds de graphe représentant un chemin de flux de données.

**Étape de filtrage contextuel (LLM) :**
- *Entrée :* Un prompt contenant le code source de la source, du sink, et un sous-ensemble des étapes intermédiaires.
- *Traitement :* Le LLM lit le code pour vérifier si une sanitization (nettoyage de la variable) a eu lieu de manière implicite ou via une logique métier que CodeQL n'a pas comprise.
- *Sortie :* Un JSON contenant une explication textuelle et un booléen `is_vulnerable`.

### Choix d'implémentation importants
1. **Slicing du chemin pour le prompt :** Un chemin dataflow peut contenir des dizaines d'étapes. Pour ne pas exploser la fenêtre de contexte du LLM, les auteurs limitent le chemin à un hyperparamètre $S=10$ étapes intermédiaires. Si le chemin est plus long, ils le divisent en $S$ segments égaux et échantillonnent un nœud par segment (en priorisant les appels de fonctions).
2. **Fenêtre de contexte local :** Pour la source et le sink, ils extraient exactement $\pm 5$ lignes de code autour de l'instruction pour donner du contexte au LLM sans le noyer.
3. **Batching :** Pour des raisons de coût et de vitesse, les APIs sont demandées par lots de 30 au LLM.

### Ce que le système apprend ou calcule réellement
Le système ne met pas à jour de poids neuronaux. Il calcule dynamiquement une extension de la base de règles de CodeQL. L'article prouve que la connaissance latente des LLMs sur les APIs publiques (acquise durant leur pré-entraînement sur GitHub/Internet) est suffisante pour remplacer le travail manuel des ingénieurs en sécurité qui écrivent les règles d'analyse statique.

### Points techniques à retenir pour VulnChain
- **L'orchestration LLM/Graphe :** IRIS montre comment passer d'un nœud de graphe à un prompt LLM, puis d'une réponse LLM à une requête de graphe.
- **La limite de l'analyse statique :** Les auteurs notent que CodeQL échoue si le dataflow passe par des effets de bord (side-effects) ou de la réflexion. C'est une justification majeure pour l'approche de VulnChain qui pourrait utiliser des agents pour raisonner au-delà des liens stricts du graphe de dépendance.
- **Le format JSON explicatif :** Demander au LLM de générer l'explication *avant* le verdict final (Chain-of-Thought implicite dans la structure JSON) améliore les résultats du filtrage.

## 7. Données et expérimentation
- **Dataset :** CWE-Bench-Java (créé par les auteurs). 120 projets Java réels, compilables, avec des vulnérabilités validées manuellement.
- **Langages :** Java uniquement.
- **Baselines :** CodeQL (v2.15.3), Facebook Infer, SpotBugs, Snyk.
- **Métriques :** #Detected (nombre de failles trouvées), AvgFDR (Average False Discovery Rate - taux de fausses alertes), AvgF1 (Score F1 moyen).
- **Résultats principaux :** 
  - CodeQL seul : 27 failles détectées.
  - IRIS + GPT-4 : 55 failles détectées (+103.7%).
  - AvgFDR de IRIS + GPT-4 : 84.82% (contre 90.03% pour CodeQL, soit une amélioration de la précision).
  - Découverte de 4 vulnérabilités inédites (zero-days) dans des projets open-source.

### Lecture des résultats
Le chiffre le plus important est le passage de 27 à 55 failles détectées. Cela prouve que le goulot d'étranglement des outils comme CodeQL n'est pas leur moteur de parcours de graphe, mais bien leur manque de dictionnaire (spécifications) pour savoir quoi chercher. 
Le taux de fausses alertes (AvgFDR) semble très élevé (84.82%), mais les auteurs précisent que c'est une limite de la métrique : toute alerte qui ne correspond pas au CVE connu est comptée comme fausse, alors qu'une analyse manuelle a montré que près de la moitié de ces "fausses" alertes pointaient vers de vraies surfaces d'attaque potentielles (ramenant le vrai FDR estimé à environ 46%).

### Ce que les expériences prouvent
1. Les LLMs sont d'excellents extracteurs de spécifications de sécurité (haute capacité à identifier les sources et les sinks).
2. L'analyse contextuelle par LLM réduit effectivement le bruit généré par l'analyse statique.
3. Les petits modèles open-source (comme DeepSeekCoder 7B) sont étonnamment performants pour cette tâche (52 failles trouvées), ce qui rend l'approche viable localement.

### Schéma expérimental
```mermaid
flowchart LR
    A[CWE-Bench-Java] --> B[CodeQL Baseline]
    A --> C[IRIS + GPT-4]
    A --> D[IRIS + Modeles Open Source]
    
    B --> E[Comparaison Metrics]
    C --> E
    D --> E
    
    E --> F[#Detected, AvgFDR, AvgF1]
```

## 8. Contributions
1. **Le framework IRIS :** Une architecture neuro-symbolique fonctionnelle qui automatise l'inférence de spécifications et le tri des alertes pour l'analyse statique.
2. **Le dataset CWE-Bench-Java :** Un nouveau benchmark de 120 projets Java réels, compilables, spécifiquement conçu pour évaluer les outils d'analyse de sécurité au niveau du dépôt.
3. **Preuve empirique :** La démonstration que l'augmentation par LLM double l'efficacité de l'état de l'art de l'analyse statique (CodeQL) tout en réduisant la charge de tri pour les développeurs.

### Pourquoi ces contributions comptent
Elles montrent une voie pragmatique pour l'utilisation des LLMs en sécurité. Au lieu de rêver d'un LLM qui lit tout le code et trouve les bugs magiquement, IRIS utilise le LLM là où il excelle (sémantique, contexte) et garde l'outil classique là où il excelle (parcours de graphe déterministe, dataflow). Le dataset fourni est également une ressource précieuse pour de futures recherches (comme VulnChain).

## 9. Limites
1. **Dépendance stricte au moteur Dataflow :** Si CodeQL ne peut pas tracer le flux de données (à cause d'effets de bord, d'injections complexes, ou de l'utilisation de la réflexion en Java), IRIS est aveugle. Le LLM ne peut pas corriger un chemin que CodeQL n'a pas trouvé.
2. **Coût et latence :** L'approche nécessite de nombreux appels au LLM (pour classer les APIs, puis pour filtrer les chemins). Sur de très gros projets, cela peut devenir coûteux et lent.
3. **Spécificité au langage :** L'évaluation est limitée à Java. L'efficacité de l'inférence de spécifications sur des langages moins typés (comme JavaScript ou Python) reste à prouver.

### Impact des limites sur l'utilisation pratique
La première limite est la plus critique. L'article montre que pour le CWE-78 (OS Command Injection), les résultats restent faibles car ces failles impliquent souvent des chaînes de gadgets (gadget-chains) ou des écritures de fichiers intermédiaires que l'analyse statique classique perd de vue. C'est exactement ici qu'une approche par agents (VulnChain) peut faire la différence.

## 10. Lien avec VulnChain
Cet article est utile pour VulnChain parce que c'est une validation scientifique forte de l'hybridation entre les graphes de code (Code Property Graphs / Dataflow) et les LLMs. Il confirme que les LLMs sont capables de comprendre la sémantique de sécurité d'un nœud de graphe (source/sink) et d'évaluer la dangerosité d'un chemin (contextual filtering).

### Ce que VulnChain peut reprendre
- **Le dataset CWE-Bench-Java :** VulnChain pourrait utiliser ce dataset robuste pour évaluer ses propres performances.
- **Le Prompt Engineering pour le filtrage :** La technique consistant à extraire $\pm 5$ lignes autour des nœuds critiques et à échantillonner les étapes intermédiaires ($S=10$) est une excellente heuristique pour construire le contexte d'un agent LLM dans VulnChain sans exploser la limite de tokens.
- **L'identification sémantique :** L'idée d'utiliser un LLM pour qualifier la nature d'une dépendance ou d'une API avant de lancer la propagation.

### Schéma du lien avec VulnChain
```mermaid
flowchart TD
    A[IRIS: LLM aide l'Analyse Statique] --> B[Succes: LLM comprend la semantique locale]
    A --> C[Echec: Limite par le dataflow rigide de CodeQL]
    
    B --> D[VulnChain: Reutilise la comprehension semantique]
    C --> E[VulnChain: Remplace CodeQL par une propagation multi-agents]
    
    D --> F[VulnChain Architecture]
    E --> F
```

## 11. Différence avec VulnChain
VulnChain va plus loin que cet article parce que IRIS reste fondamentalement un outil *top-down* contraint par les limites de l'analyse statique traditionnelle, tandis que VulnChain propose une approche *bottom-up* orchestrée par des agents.

### Comparaison technique

| Axe | Article (IRIS) | VulnChain |
|---|---|---|
| Objectif | Trouver des failles spécifiques (CWE) via des requêtes Datalog augmentées. | Propager l'impact d'une vulnérabilité connue de bas en haut dans les dépendances. |
| Unité d'analyse | Le chemin de flux de données (Dataflow path) généré par CodeQL. | Le graphe de dépendances et le Code Property Graph (CPG). |
| Graphe / dépendances | Utilise le graphe relationnel interne de CodeQL de manière rigide. | Navigue dynamiquement dans les graphes de dépendances source-code. |
| Role des LLM | Classificateur (Source/Sink) et Filtre binaire (Vrai/Faux positif). | Agents autonomes capables de raisonner, de faire du retrieval et de propager l'impact. |
| Sortie produite | Une liste d'alertes filtrées avec une explication textuelle. | Une chaîne de propagation d'impact inter-procédurale documentée. |
| Limite restante | Aveugle si le dataflow est rompu (effets de bord, réflexion). | Doit gérer l'orchestration complexe et les hallucinations des agents lors de la propagation. |

## 12. Phrase de citation possible
> "Comme démontré par Li et al. (2025) avec le framework IRIS, l'intégration de LLMs pour l'inférence sémantique des spécifications permet de doubler l'efficacité de l'analyse statique traditionnelle ; cependant, ces approches restent limitées par la rigidité des moteurs de flux de données sous-jacents, justifiant le besoin de systèmes de propagation d'impact plus flexibles basés sur des agents."

## 13. Questions de soutenance
- **Pourquoi cet article est important ?** Il prouve empiriquement sur des projets réels à grande échelle que les LLMs ne doivent pas remplacer l'analyse statique, mais agir comme une couche neuro-symbolique pour pallier le manque de spécifications manuelles.
- **Quelle est sa limite principale ?** IRIS est totalement dépendant de la capacité de CodeQL à trouver un chemin de données continu. Si le code utilise des mécanismes complexes (réflexion, fichiers temporaires) qui cassent le graphe de CodeQL, le LLM n'est même pas sollicité.
- **Comment VulnChain le complète ?** Là où IRIS utilise le LLM de manière statique (un prompt = une réponse) pour aider un outil classique, VulnChain donne l'initiative aux LLMs via des agents capables de naviguer activement dans le graphe de dépendances pour reconstruire des chaînes d'impact que l'analyse statique pure aurait manquées.

## 14. Verdict
Pertinence : très forte.
A citer : oui.
