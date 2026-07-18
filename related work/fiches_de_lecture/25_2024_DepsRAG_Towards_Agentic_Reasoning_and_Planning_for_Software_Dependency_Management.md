Voici une fiche de lecture complète, détaillée et structurée, conçue comme un support de cours avancé pour préparer un mémoire ou un article sur VulnChain.

# Fiche de lecture — DepsRAG: Towards Agentic Reasoning and Planning for Software Dependency Management

## 1. Référence complète
- **Titre :** DepsRAG: Towards Agentic Reasoning and Planning for Software Dependency Management
- **Auteurs :** Mohannad Alhanahnah, Yazan Boshmaf
- **Année :** 2024
- **Venue :** arXiv (Preprint, Under review)
- **DOI / lien :** https://arxiv.org/abs/2405.20455
- **Type de publication :** Article de conférence/journal en prépublication (Preprint)
- **Rang de pertinence pour VulnChain :** Forte
- **Rôle dans l'état de l'art :** Cet article démontre la faisabilité de l'orchestration multi-agents (LLM agents) couplée à un graphe de connaissances (Knowledge Graph) pour interroger et raisonner sur des graphes de dépendances logicielles. Il sert de preuve de concept pour l'utilisation de l'architecture "Actor-Critic" dans la fiabilisation des réponses d'agents sur des structures de graphes.

## 2. Glossaire technique utile pour lire l'article
| Terme technique | Définition claire | Rôle dans l'article |
|---|---|---|
| **Retrieval-Augmented Generation (RAG)** | Technique permettant à un LLM d'aller chercher des informations externes (bases de données, documents) avant de générer sa réponse, pour éviter les hallucinations. | Permet aux agents d'interroger le graphe de dépendances et les bases de vulnérabilités (OSV) au lieu de se fier à la mémoire interne du LLM. |
| **Knowledge Graph (KG)** | Structure de données représentant des entités (nœuds) et leurs relations (arêtes) sous forme de triplets (sujet, prédicat, objet). | Modélise l'écosystème logiciel : les packages sont les nœuds, et la relation "depends_on" forme les arêtes. |
| **Agent Orchestration** | Mécanisme de coordination où un système central (ou un agent maître) divise une tâche complexe, la délègue à des agents spécialisés, et agrège leurs résultats. | Géré par le framework Langroid, il permet à l'agent assistant de faire dialoguer l'agent graphe et l'agent de recherche web. |
| **Actor-Critic Pattern** | Motif issu de l'apprentissage par renforcement où un "Acteur" propose une action/réponse, et un "Critique" l'évalue pour fournir un retour correctif. | Utilisé ici sous forme de feedback linguistique (prompt engineering) : le `CriticAgent` corrige les erreurs de raisonnement de l'agent principal. |
| **Cypher** | Langage de requête déclaratif utilisé spécifiquement pour interroger des bases de données orientées graphes comme Neo4j. | C'est le langage que le LLM doit générer pour extraire les chemins et les degrés des nœuds dans le graphe de dépendances. |

## 3. Problème traité
L'article cherche à résoudre le problème suivant : la gestion sécurisée et la compréhension approfondie des dépendances logicielles (directes et transitives) sont devenues trop complexes pour les développeurs utilisant des outils d'analyse statique traditionnels.

### Explication niveau cours
Aujourd'hui, un projet logiciel moderne importe des dizaines de bibliothèques, qui elles-mêmes en importent d'autres (dépendances transitives). Les outils classiques (comme `pip-audit` ou `pipdeptree`) sont rigides : ils vérifient une liste plate de vulnérabilités ou affichent un arbre visuel, mais ils ne permettent pas de poser des questions complexes de type "raisonnement". Par exemple, un développeur ne peut pas facilement demander à un outil classique : *"Quels sont les packages qui ont le plus de dépendances pointant vers eux, et quel est le risque si l'un d'eux est vulnérable ?"*

### Pourquoi ce problème est difficile
1. **La nature hiérarchique des graphes :** Les dépendances forment des graphes complexes (avec parfois des cycles). Un simple RAG textuel (qui cherche des paragraphes de texte) est incapable de naviguer dans un graphe.
2. **La fragilité des LLMs :** Si on demande à un LLM de deviner les dépendances, il va halluciner. Si on lui donne un graphe brut, il se perd dans le contexte.
3. **L'agrégation de sources multiples :** Répondre à une question de sécurité nécessite de croiser la topologie du graphe (qui dépend de qui) avec des bases de données externes dynamiques (quelles sont les CVE actuelles).

### Schéma du problème
```mermaid
flowchart TD
    Dev[Developpeur] -->|Question complexe| Outils[Outils classiques]
    Outils -->|Analyse plate| Echec[Impossible de croiser topologie et vulnerabilites]
    Dev -->|Question complexe| LLM[LLM standard]
    LLM -->|Hallucination| FauxPositifs[Reponses fausses ou inventees]
    
    Probleme[Besoin d'un systeme capable de raisonner sur un graphe et de verifier ses sources]
    Echec -.-> Probleme
    FauxPositifs -.-> Probleme
```

## 4. Idée principale
L'idée centrale de l'article est de construire **DepsRAG**, un système multi-agents qui transforme un graphe de dépendances en un Knowledge Graph interrogeable, et qui utilise une boucle de validation (Critic-Agent) pour forcer les LLMs à générer des requêtes exactes et à raisonner correctement sur les vulnérabilités.

### Intuition simple
Imaginez un chef de projet (l'Assistant) qui reçoit une question difficile. Il ne connaît pas la réponse, mais il a deux experts sous la main : un expert en cartographie (l'Agent Graphe) et un expert en sécurité (l'Agent Recherche). Le chef de projet découpe la question, demande la carte à l'expert graphe, puis demande à l'expert sécurité de vérifier les points critiques sur cette carte. Avant de donner la réponse finale au client, un superviseur (le Critique) relit le rapport et force le chef de projet à corriger ses erreurs de logique.

### Concepts clés à comprendre
- **LLM Minimization Principle :** Les auteurs ont compris que les LLMs coûtent cher et font des erreurs. Tout ce qui peut être codé de manière déterministe (comme récupérer le schéma du graphe) est fait par du code classique (des "Tools"), et le LLM n'est utilisé que pour la traduction du langage naturel vers la requête, et pour le raisonnement final.
- **Feedback Loop :** Le système ne s'arrête pas à la première réponse générée. Il itère.

### Schéma de l'idée
```mermaid
flowchart LR
    User[Utilisateur] -->|Requete| Assistant[Assistant Agent]
    Assistant -->|Delegation| GraphAgent[Dependency Graph Agent]
    Assistant -->|Delegation| SearchAgent[Search Agent]
    GraphAgent -->|Cypher| KG[(Knowledge Graph)]
    SearchAgent -->|API| OSV[(Vuln Database)]
    Assistant -->|Brouillon| Critic[Critic Agent]
    Critic -->|Correction| Assistant
    Assistant -->|Reponse finale| User
```

## 5. Méthode proposée
L'approche fonctionne en plusieurs étapes :
1. **Construction du graphe (Repository-level) :** Le système prend le nom d'un package et interroge l'API `Deps.Dev` pour récupérer toutes ses dépendances. Il construit un Knowledge Graph dans Neo4j.
2. **Orchestration et Décomposition :** L'utilisateur pose une question. L'`AssistantAgent` décompose cette question en sous-tâches.
3. **Exécution par les agents spécialisés :** Le `DependencyGraphAgent` traduit les questions topologiques en requêtes Cypher. Le `SearchAgent` cherche les vulnérabilités associées aux nœuds trouvés.
4. **Validation par le Critique :** L'`AssistantAgent` compile une réponse et l'envoie au `CriticAgent`. Si le raisonnement est faux, le Critique renvoie des instructions de correction.

### Déroulement détaillé
Lorsqu'une requête arrive, l'orchestrateur (basé sur le framework Langroid) utilise un mécanisme de passage de messages appelé "Current Pending Message" (CPM). Si la tâche nécessite de connaître la profondeur du graphe, le message est routé vers l'agent graphe. Cet agent utilise un outil (`GraphSchemaTool`) pour lire la structure de la base de données, puis génère une requête Cypher. Si la requête échoue (erreur de syntaxe), l'erreur est renvoyée au LLM pour qu'il se corrige. Une fois les données extraites, elles sont passées à l'agent de recherche qui utilise un `VulnerabilityTool` pour interroger la base OSV.

### Pseudo-algorithme conceptuel
```text
ENTREE : Package P, Requete R
1. Executer ConstructKGTool(P) -> Creer Neo4j Graph G
2. AssistantAgent analyse R et genere Sous-Taches [T1, T2]
3. POUR CHAQUE T dans Sous-Taches :
     SI T concerne la topologie :
         DependencyGraphAgent genere Cypher(T) -> Resultat_Graphe
     SI T concerne la securite :
         SearchAgent interroge OSV(Resultat_Graphe) -> Resultat_Vuln
4. AssistantAgent redige Reponse_Initiale
5. TANT QUE (CriticAgent n'approuve pas ET iterations < 10) :
     Feedback = CriticAgent.evalue(Reponse_Initiale)
     Reponse_Initiale = AssistantAgent.corrige(Feedback)
6. RETOURNER Reponse_Initiale
```

### Schéma pipeline de la méthode
```mermaid
flowchart TD
    A[Input: Nom du Package] --> B[Deps.Dev API]
    B --> C[ConstructKGTool]
    C --> D[(Neo4j Knowledge Graph)]
    
    E[Input: Question Utilisateur] --> F[Assistant Agent]
    F --> G{Routage des taches}
    
    G -->|Topologie| H[Dependency Graph Agent]
    H -->|CypherQueryTool| D
    
    G -->|Securite| I[Search Agent]
    I -->|VulnerabilityTool| J[(OSV Database)]
    
    H --> K[Agregation]
    I --> K
    K --> L[Critic Agent Validation]
    L -->|Feedback| F
    L -->|Approbation| M[Reponse Finale]
```

## 6. Explication technique approfondie : ce qui a été fait
Cette section explique techniquement, en profondeur, ce que les auteurs ont réellement construit, entraîné, évalué ou mesuré.

### Architecture technique
Les auteurs n'ont pas entraîné de nouveau modèle (pas de fine-tuning). Ils ont fait du **prompt engineering avancé** et de l'**agent orchestration** en utilisant des modèles pré-entraînés (GPT-4-Turbo et Llama-3). Le système est codé en Python en utilisant le framework **Langroid**. La base de données sous-jacente est **Neo4j**, qui stocke le graphe de connaissances.

### Entrées, traitements et sorties
- **Entrées :** Le nom d'un package (ex: `chainlit`), sa version, et son écosystème (ex: `PyPI`).
- **Traitement 1 (Extraction) :** Le système appelle l'API de Google `Deps.Dev` qui renvoie un JSON contenant l'arbre des dépendances. Le `ConstructKGTool` parse ce JSON et crée des nœuds (Entité : `Package`, Attributs : `name`, `version`) et des arêtes (Relation : `depends_on`) dans Neo4j.
- **Traitement 2 (Agentic Retrieval) :** Les agents sont équipés de "Tools" (fonctions Python que le LLM peut déclencher en générant un JSON spécifique). 
    - Le `DependencyGraphAgent` utilise le `GraphSchemaTool` pour comprendre qu'il n'y a qu'une seule relation (`depends_on`). Ensuite, il génère une requête Cypher.
    - Le `CypherQueryTool` exécute la requête sur Neo4j et renvoie le résultat brut (ex: une liste de nœuds) à l'agent.
- **Traitement 3 (Critic Loop) :** L'architecture Actor-Critic ici n'est pas du Reinforcement Learning classique (où l'on met à jour les poids d'un réseau de neurones). C'est un processus itératif in-context. Le `CriticAgent` reçoit le prompt système suivant (conceptuellement) : *"Vérifie si la réponse de l'Assistant répond exactement à la question, si les sources sont citées, et s'il n'y a pas d'hallucination"*. Si le Critique trouve une faille, il génère un texte expliquant l'erreur, et l'Assistant doit regénérer sa réponse.
- **Sorties :** Une réponse en langage naturel structurée, expliquant le raisonnement, listant les packages critiques et leurs vulnérabilités.

### Choix d'implémentation importants
1. **Séparation des préoccupations :** Au lieu d'avoir un seul LLM qui fait tout (ce qui dilue l'attention et augmente les hallucinations), les auteurs ont créé des agents aux rôles stricts.
2. **LLM Minimization :** Pour éviter de gaspiller des tokens, la récupération du schéma de la base de données ne passe pas par une question au LLM, mais par un appel de fonction déterministe.
3. **Limitation de la boucle de feedback :** Pour éviter les boucles infinies (deadlocks) où l'Assistant et le Critique n'arrivent pas à se mettre d'accord, les auteurs ont imposé un "hard stop" à 10 itérations.

### Ce que le système apprend ou calcule réellement
Le système n'apprend rien de permanent (pas de modification de poids). Il "calcule" dynamiquement des chemins dans un graphe via la traduction de requêtes en langage naturel vers le langage Cypher, et il "calcule" la pertinence de sa propre réponse via l'auto-réflexion (self-reflection) du Critique.

### Points techniques à retenir pour VulnChain
- **L'utilisation de Neo4j et Cypher :** C'est une méthode très robuste pour interroger des graphes. Demander à un LLM de générer du Cypher fonctionne très bien avec les modèles récents (comme GPT-4).
- **Le routage des tâches (Routing Tools) :** L'utilisation d'un champ `target_agent` dans le JSON généré par le LLM pour passer des messages d'un agent à l'autre est une technique d'orchestration élégante que VulnChain peut réutiliser pour faire communiquer un agent "Analyse Statique" avec un agent "Graphe de Dépendances".

## 7. Données et expérimentation
- **Dataset :** Graphe de dépendances du package `Chainlit` version 1.1.200 (écosystème PyPI). Visualisations faites sur `TensorFlow` (PyPI, NPM, Rust).
- **Langages :** Python, Cypher.
- **Baselines :** Comparaison entre GPT-4-Turbo (propriétaire) et Llama-3 70b-instruct (open-source). Comparaison d'ablation : Système AVEC `CriticAgent` vs Système SANS `CriticAgent`.
- **Métriques :** 
  - Nombre d'essais nécessaires pour générer une requête Cypher correcte.
  - Précision (Precision) : Pourcentage de réponses correctes aux questions complexes.
  - Nombre d'itérations (terminations, questions posées, réponses du critique).
- **Résultats principaux :**
  - **RQ1 (Génération Cypher) :** GPT-4-Turbo réussit à générer des requêtes Cypher correctes du premier coup (0 retry). Llama-3 a besoin de 1 à 2 retries et échoue sur les requêtes de chemins complexes (path chains).
  - **RQ2 (Ablation Critic-Agent) :** Sans le Critique, la précision de GPT-4-Turbo sur les tâches complexes est de **13.3%**. Avec le Critique, elle monte à **40%** (soit une multiplication par 3 de la précision).

### Lecture des résultats
Les résultats montrent que même le meilleur modèle du monde (GPT-4-Turbo) est très mauvais (13.3%) pour répondre du premier coup à des questions complexes impliquant le croisement de données de graphes et de vulnérabilités. La boucle de feedback est absolument indispensable pour obtenir des résultats exploitables.

### Ce que les expériences prouvent
Elles prouvent que l'orchestration multi-agents et la vérification itérative (Critic) compensent les faiblesses inhérentes des LLMs en matière de raisonnement multi-étapes sur des structures de données complexes comme les graphes.

### Schéma expérimental
```mermaid
flowchart LR
    SousTache[Taches T1, T2, T3] --> LLM1[GPT-4-Turbo]
    SousTache --> LLM2[Llama-3]
    
    LLM1 -->|Eval Cypher| Res1[Succes direct]
    LLM2 -->|Eval Cypher| Res2[Echecs / Retries]
    
    Res1 --> Exp2[Ablation Study sur GPT-4]
    Exp2 --> SansCritic[Sans Critic: 13.3% Precision]
    Exp2 --> AvecCritic[Avec Critic: 40% Precision]
```

## 8. Contributions
1. **Création de DepsRAG :** Le premier framework multi-agents conçu spécifiquement pour le raisonnement et la planification autour de la gestion des dépendances logicielles.
2. **Intégration Graphe + LLM :** La démonstration que les LLMs peuvent interroger efficacement des graphes de dépendances en générant dynamiquement des requêtes Cypher, remplaçant ainsi les requêtes pré-codées rigides.
3. **Validation de l'architecture Actor-Critic pour le code :** La preuve empirique que l'ajout d'un agent critique augmente par trois la précision des réponses sur des tâches d'ingénierie logicielle.

### Pourquoi ces contributions comptent
Elles montrent une transition dans l'état de l'art : on passe d'outils d'analyse statique purement descriptifs (qui listent des CVE) à des assistants capables de comprendre la topologie d'un projet et d'évaluer le risque réel (ex: un package très profond dans l'arbre avec un fort in-degree est plus critique qu'une dépendance de surface isolée).

## 9. Limites
1. **Risque de boucles infinies :** L'interaction entre l'Assistant et le Critique peut s'enliser si le LLM ne comprend pas comment corriger son erreur, forçant les auteurs à imposer une limite arbitraire de 10 itérations.
2. **Coût et Latence :** L'utilisation d'une architecture multi-agents avec des boucles de feedback consomme énormément de tokens (Input/Output), ce qui rend le système lent et coûteux en production.
3. **Faiblesse des modèles Open-Source :** Llama-3 (même en version 70B) a montré des difficultés majeures à suivre les instructions d'orchestration et à générer du Cypher complexe, ce qui limite l'utilisation de DepsRAG dans des environnements totalement hors-ligne ou privés.

### Impact des limites sur l'utilisation pratique
En l'état, DepsRAG est un prototype de recherche (Proof-of-Concept). Il ne peut pas être intégré dans un pipeline CI/CD en temps réel à cause de sa latence et de son coût. De plus, la précision maximale atteinte (40%) reste trop faible pour une confiance aveugle dans un contexte de cybersécurité industrielle.

## 10. Lien avec VulnChain
Cet article est extrêmement utile pour VulnChain parce qu'il valide l'architecture globale que VulnChain souhaite mettre en place : l'utilisation de **LLM agents** pour naviguer dans des **dependency graphs** via des mécanismes de **retrieval** et d'**agent orchestration**.

### Ce que VulnChain peut reprendre
- **L'orchestration Langroid / Multi-agents :** La séparation claire entre un agent qui gère le graphe (génération de requêtes) et un agent qui gère la logique métier (vulnérabilités).
- **Le pattern Actor-Critic :** VulnChain devra implémenter un agent "Critique" pour vérifier si la propagation bottom-up d'une vulnérabilité (dataflow/control flow) proposée par l'agent principal est logiquement valide.
- **L'interrogation de graphes via LLM :** L'idée de fournir le schéma du graphe (Code Property Graph pour VulnChain) au LLM pour qu'il génère ses propres requêtes d'exploration.

### Schéma du lien avec VulnChain
```mermaid
flowchart TD
    DepsRAG[DepsRAG] -->|Inspire| VulnChain[VulnChain]
    DepsRAG_Agents[Multi-Agent Orchestration] --> VulnChain_Agents[Agents specialises par tache]
    DepsRAG_Critic[Critic Feedback Loop] --> VulnChain_Verif[Verification des chemins de taint analysis]
    DepsRAG_KG[Package Dependency Graph] --> VulnChain_CPG[Source-Code Dependency Graph / CPG]
```

## 11. Différence avec VulnChain
VulnChain va beaucoup plus loin que cet article parce que DepsRAG s'arrête au niveau "macro" (les packages), tandis que VulnChain descend au niveau "micro" (le code source, les fonctions, le dataflow).

### Comparaison technique
DepsRAG fait de l'analyse de dépendances au niveau du dépôt (repository-level). Il sait que le package A dépend du package B. Si B a une CVE, il signale un risque. Mais il ne sait pas si le code spécifique de A appelle réellement la fonction vulnérable de B. 
VulnChain, en utilisant des **Code Property Graphs (CPG)** et du **raisonnement inter-procedural**, effectue une **propagation bottom-up** de l'impact. VulnChain fait de l'analyse statique (static analysis, taint analysis, slicing) pour prouver que la vulnérabilité est atteignable (reachable) via le control flow et le dataflow.

| Axe | Article (DepsRAG) | VulnChain |
|---|---|---|
| **Objectif** | Répondre à des questions sur l'architecture des dépendances. | Détecter et propager les vulnérabilités de bas en haut (bottom-up). |
| **Unité d'analyse** | Niveau Package (Macro). | Niveau Fonction / Code source (Micro). |
| **Graphe / dépendances** | Knowledge Graph simple (Nœud = Package, Arête = depends_on). | Code Property Graph (AST, Control Flow Graph, Data/Call Graph). |
| **Role des LLM** | Générer du Cypher et interroger des bases de données externes (OSV). | Raisonnement inter-procédural, analyse de code, impact propagation. |
| **Sortie produite** | Rapport textuel sur les packages à risque. | Chaîne d'exploitabilité / Chemin de vulnérabilité prouvé. |
| **Limite restante** | Ne vérifie pas si la fonction vulnérable est réellement appelée dans le code. | Doit gérer l'explosion combinatoire des chemins dans le CPG. |

## 12. Phrase de citation possible
> "Alors que des approches récentes comme DepsRAG (Alhanahnah et Boshmaf, 2024) ont démontré l'efficacité de l'orchestration multi-agents et des boucles de feedback (Actor-Critic) pour interroger des graphes de dépendances au niveau des packages, VulnChain étend ce paradigme au niveau du code source en exploitant des Code Property Graphs pour une propagation inter-procédurale précise des vulnérabilités."

## 13. Questions de soutenance
- **Pourquoi cet article est important pour votre recherche ?**
  *Réponse attendue :* Il prouve empiriquement que l'utilisation d'un agent "Critique" augmente drastiquement (x3) la précision d'un LLM lorsqu'il doit raisonner sur des structures de graphes, ce qui valide notre choix d'architecture multi-agents pour VulnChain.
- **Quelle est la limite majeure de DepsRAG en termes de sécurité logicielle ?**
  *Réponse attendue :* Il souffre du problème classique de l'analyse au niveau package : il génère des faux positifs. Il signale un package comme risqué dès qu'il a une CVE, sans faire d'analyse statique (reachability analysis) pour vérifier si le code appelant utilise réellement la partie vulnérable de la dépendance.
- **Comment VulnChain complète-t-il les travaux de DepsRAG ?**
  *Réponse attendue :* Là où DepsRAG utilise un graphe de connaissances basique (A dépend de B), VulnChain utilise des Code Property Graphs (CPG) intégrant le Call Graph et le Dataflow. VulnChain fait du raisonnement inter-procédural (bottom-up) pour prouver l'exploitabilité, dépassant ainsi la simple gestion de métadonnées.

## 14. Verdict
**Pertinence :** Très forte.
**A citer :** Oui. C'est un excellent papier de positionnement pour justifier l'utilisation de LLM agents couplés à des graphes dans le domaine du Software Engineering, tout en permettant de mettre en valeur l'innovation de VulnChain (le passage du niveau package au niveau code source).
