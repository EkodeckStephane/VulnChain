Voici une fiche de lecture complète, détaillée et structurée, rédigée avec la rigueur d'un cours de niveau master/recherche, spécialement orientée pour l'intégration dans les travaux sur VulnChain.

# Fiche de lecture — LLM-Based Multi-Agent Systems for Software Engineering: Literature Review, Vision and the Road Ahead

## 1. Référence complète
- Titre : LLM-Based Multi-Agent Systems for Software Engineering: Literature Review, Vision and the Road Ahead
- Auteurs : Junda He, Christoph Treude, David Lo
- Année : 2025
- Venue : ACM Transactions on Software Engineering and Methodology (TOSEM)
- DOI / lien : 10.1145/3712003 / https://arxiv.org/abs/2404.04834
- Type de publication : Article de revue (Literature Review, Vision Paper et Case Study)
- Rang de pertinence pour VulnChain : Forte.
- Rôle dans l'état de l'art : Cet article dresse une cartographie exhaustive (71 articles) des systèmes multi-agents basés sur les LLMs appliqués au génie logiciel. Il formalise l'architecture de ces systèmes et propose une feuille de route scientifique qui justifie exactement le besoin de systèmes dynamiques et spécialisés comme VulnChain.

## 2. Glossaire technique utile pour lire l'article
| Terme technique | Définition claire | Rôle dans l'article |
|---|---|---|
| **LLM-based Multi-Agent (LMA) System** | Un système composé de plusieurs agents autonomes, chacun propulsé par un LLM, qui collaborent pour résoudre un problème complexe. | C'est l'objet d'étude central de l'article. Les auteurs analysent comment ces systèmes sont construits et orchestrés. |
| **Agent Orchestration** | Le mécanisme central qui gère les interactions, la communication, la planification et la répartition des tâches entre les différents agents. | L'article montre que l'orchestration actuelle est souvent statique (inspirée des méthodes Agile ou Waterfall) et doit devenir dynamique. |
| **Hallucination** | La génération par un LLM d'informations fausses, inventées ou illogiques, présentées comme des faits. | L'article souligne que les systèmes LMA réduisent les hallucinations grâce au débat et à la validation croisée entre agents. |
| **Agent-Oriented Programming (AOP)** | Un paradigme de programmation où l'unité fondamentale n'est pas l'objet ou la fonction, mais l'agent autonome avec ses objectifs et ses capacités de raisonnement. | Proposé dans la feuille de route comme solution pour créer des langages de *prompting* spécifiquement conçus pour les LLMs, et non pour les humains. |
| **Dynamic Adaptation** | La capacité d'un système à modifier son architecture (nombre d'agents, rôles, ressources) à la volée en fonction de l'évolution du problème. | Identifié comme un manque critique dans l'état de l'art actuel, ce qui limite la résolution de projets complexes. |

## 3. Problème traité
L'article cherche à résoudre le problème suivant : comment structurer, évaluer et améliorer l'utilisation de multiples agents LLM collaboratifs pour automatiser les tâches complexes du cycle de vie du développement logiciel (SDLC), tout en identifiant les limites actuelles qui empêchent ces systèmes de passer à l'échelle sur des projets réels.

### Explication niveau cours
Aujourd'hui, un agent LLM unique (comme ChatGPT utilisé seul) est très performant pour écrire une petite fonction ou trouver un bug simple. Cependant, le génie logiciel réel est un processus complexe qui nécessite des expertises variées (architecture, développement, test, sécurité). Un seul agent ne peut pas tout faire, car son contexte est limité et il a tendance à halluciner sur des tâches longues. 
La solution émergente est le système LMA (LLM-based Multi-Agent), où l'on crée une "équipe" virtuelle (un agent codeur, un agent testeur, un agent manager). Le problème scientifique est que ce domaine est très récent (post-novembre 2022). Il n'y a pas de consensus sur la façon de concevoir ces systèmes, d'orchestrer les agents, ni de vision claire sur ce qu'ils peuvent réellement accomplir face à des architectures logicielles complexes.

### Pourquoi ce problème est difficile
Le problème est difficile car le développement logiciel exige un raisonnement à long terme, la gestion de dépendances complexes entre de multiples fichiers (*repository-level*), et une tolérance zéro pour les erreurs critiques. Coordonner plusieurs LLMs entraîne des défis de communication (comment éviter qu'ils ne tournent en boucle ?), de partage de contexte (comment gérer la mémoire ?) et de spécialisation (comment s'assurer qu'un agent "sécurité" a vraiment des compétences en sécurité et pas juste des connaissances générales ?).

### Schéma du problème
```mermaid
flowchart TD
    A[Tache SE Complexe] --> B(Agent LLM Unique)
    B --> C[Echec: Hallucination, Oubli de contexte]
    A --> D(Systeme Multi-Agent LMA)
    D --> E[Defi: Comment orchestrer ?]
    D --> F[Defi: Comment passer a l'echelle ?]
    D --> G[Defi: Comment specialiser les roles ?]
```

## 4. Idée principale
L'idée centrale de l'article est de synthétiser l'état de l'art des systèmes LMA en génie logiciel, de prouver empiriquement leurs limites actuelles sur des tâches de complexité croissante, et de proposer un agenda de recherche en deux phases : améliorer les capacités individuelles des agents et optimiser leur synergie (orchestration dynamique).

### Intuition simple
Imaginez que vous vouliez construire une maison. Vous n'engagez pas une seule personne pour faire les plans, couler le béton, faire la plomberie et peindre les murs. Vous engagez une équipe d'experts coordonnée par un chef de chantier. L'article fait exactement ce constat pour l'IA : il faut passer du "LLM à tout faire" à une équipe d'agents LLM spécialisés. L'article cartographie comment les chercheurs construisent ces équipes virtuelles aujourd'hui, teste une de ces équipes pour voir si elle fonctionne vraiment, et liste ce qu'il faudra inventer demain pour qu'elle puisse construire des "gratte-ciels" (des logiciels complexes) au lieu de simples "cabanes" (des scripts basiques).

### Concepts clés à comprendre
- **La formalisation de l'agent :** Un agent n'est pas juste un *prompt*. C'est un tuple mathématique comprenant un LLM, un Objectif, une Mémoire, une Perception, une Action et une capacité de Réflexion (*Rethink*).
- **L'Orchestration Platform :** C'est le moteur qui dicte si les agents coopèrent ou s'affrontent (débat), s'ils communiquent de manière centralisée ou décentralisée, et comment ils planifient leurs actions.
- **L'illusion de la compétence :** Les LLMs généralistes jouent bien le rôle de développeur basique, mais échouent à jouer des rôles très pointus (comme auditeur de sécurité) sans un *fine-tuning* ou un *prompt engineering* très spécifique.

### Schéma de l'idée
```mermaid
flowchart LR
    A[Revue de litterature] --> B[Extraction des architectures LMA]
    B --> C[Etude de cas empirique]
    C --> D[Identification des limites]
    D --> E[Agenda de recherche Phase 1: Agents]
    D --> F[Agenda de recherche Phase 2: Synergie]
```

## 5. Méthode proposée
L'approche de l'article fonctionne en trois grandes étapes méthodologiques :
1. **Systematic Literature Review (SLR) :** Une recherche rigoureuse sur DBLP pour filtrer et analyser 71 articles pertinents publiés après la sortie de ChatGPT (novembre 2022).
2. **Case Study Empirique :** L'utilisation d'un framework LMA existant (ChatDev) pour générer deux jeux vidéo (Snake et Tetris) afin de mesurer concrètement les capacités et les limites de l'état de l'art.
3. **Formulation de la Vision :** La construction d'une feuille de route scientifique basée sur les lacunes identifiées lors de la revue et de l'expérience.

### Déroulement détaillé
Pour la revue de littérature, les auteurs ont utilisé des mots-clés croisant les agents (LLM, Agent, Collaborat) et les phases du cycle de vie logiciel (Requirement, Code, Bug, Vulnerab, etc.). Ils ont classé les travaux en quatre catégories : ingénierie des exigences, génération de code, assurance qualité (incluant la détection de vulnérabilités) et maintenance.
Pour l'étude de cas, ils ont instancié ChatDev, un système LMA qui simule une entreprise logicielle avec un modèle en cascade (Waterfall). Ils ont assigné des rôles (CEO, CTO, programmeur, reviewer, testeur) propulsés par GPT-3.5-turbo. Ils ont fourni un *prompt* initial pour créer un jeu Snake, puis un autre pour un jeu Tetris, et ont observé le comportement de l'orchestration, le temps, le coût et la qualité du code généré.

### Pseudo-algorithme conceptuel
Bien qu'il s'agisse d'un article de revue, le processus d'un système LMA tel que décrit par les auteurs suit cette logique :
```text
Entrée : Exigence logicielle en langage naturel
Initialiser Orchestrator
Orchestrator décompose l'exigence en sous-tâches
Tant que le projet n'est pas terminé :
    Assigner sous-tâche à Agent_Spécialisé (ex: Programmer)
    Agent_Spécialisé génère le code (Action)
    Agent_Reviewer analyse le code (Perception)
    Si erreurs détectées :
        Agent_Reviewer renvoie un feedback
        Agent_Spécialisé corrige (Rethink & Action)
    Sinon :
        Valider le module
Sortie : Code source final
```

### Schéma pipeline de la méthode
```mermaid
flowchart TD
    A[Requete Utilisateur] --> B[Orchestrateur LMA]
    B --> C[Agent Planificateur]
    C --> D[Agent Developpeur]
    D --> E[Agent Testeur / Reviewer]
    E -- Feedback si echec --> D
    E -- Succes --> F[Code Final]
```

## 6. Explication technique approfondie : ce qui a été fait
Cette section explique techniquement, en profondeur, comment les auteurs modélisent les systèmes LMA et ce qu'ils ont mesuré lors de leur étude de cas.

### Architecture technique des systèmes LMA
Les auteurs formalisent un agent basé sur un LLM comme un tuple $\langle L, O, M, P, A, R \rangle$ :
- **L (Large Language Model) :** Le moteur cognitif (ex: GPT-4).
- **O (Objective) :** Le but assigné à l'agent (ex: "Trouver les failles XSS").
- **M (Memory) :** Le stockage de l'état actuel et de l'historique des interactions.
- **P (Perception) :** La capacité à lire l'environnement (ex: lire un *source code*, un *bug report* ou un *Code Property Graph*).
- **A (Action) :** L'exécution (ex: écrire un patch, appeler un outil d'analyse statique).
- **R (Rethink) :** Le processus de réflexion post-action basé sur les retours (ex: corriger son propre code après une erreur de compilation).

Au-dessus de ces agents se trouve la **Plateforme d'Orchestration**. Elle définit :
1. **Le modèle de coordination :** Coopératif (but partagé), compétitif (débat pour améliorer la *factuality*), ou hiérarchique (un agent maître dirige des agents esclaves).
2. **Le mécanisme de communication :** Centralisé (tout passe par un routeur) ou décentralisé (les agents se parlent directement via des messages texte, des *code snippets* ou des *vulnerability reports*).
3. **Le style de planification :** *Centralized Planning, Decentralized Execution* (CPDE) est le plus courant.

### Entrées, traitements et sorties de l'étude de cas
Dans l'expérience avec ChatDev :
- **Entrées :** Un *prompt* détaillé décrivant les règles du jeu Snake, et un autre pour Tetris.
- **Traitements :** Le système ChatDev utilise GPT-3.5-turbo avec une température de 0.2 (pour limiter l'aléatoire et favoriser la logique). Les agents (CEO, CTO, Programmeur, Testeur) échangent des messages. Le programmeur écrit le code Python, le testeur simule des vérifications.
- **Sorties :** Un dossier contenant le code source Python, les dépendances, et un manuel d'utilisation.

### Choix d'implémentation importants
Les auteurs ont choisi une température basse (0.2) pour le LLM afin de garantir une certaine reproductibilité et d'éviter les hallucinations créatives, ce qui est crucial en génie logiciel où la syntaxe et la logique doivent être exactes. Ils ont choisi ChatDev car c'est une *baseline* reconnue qui implémente un cycle de développement classique (Waterfall).

### Ce que le système apprend ou calcule réellement
L'étude de cas ne fait pas d'apprentissage (*fine-tuning*), elle évalue l'inférence *zero-shot* / *few-shot* dans un cadre multi-agent. Les auteurs mesurent la capacité du système à maintenir le contexte sur plusieurs itérations et à résoudre des problèmes de logique spatiale et temporelle (les règles des jeux).

### Points techniques à retenir pour VulnChain
1. **Limites de l'orchestration statique :** L'article montre que les workflows rigides (comme Waterfall) échouent sur des tâches complexes. Pour VulnChain, cela justifie l'utilisation d'une orchestration dynamique guidée par le graphe de dépendances (le graphe dicte l'ordre d'activation des agents, pas un processus statique).
2. **Besoin de perception structurée :** L'article mentionne des travaux (comme CodexGraph) qui utilisent des bases de données orientées graphe construites via *static analysis* pour améliorer le *retrieval*. C'est exactement l'approche de VulnChain avec les *Code Property Graphs* (CPG).
3. **Spécialisation des rôles :** L'article insiste sur le fait qu'un LLM généraliste est mauvais en sécurité. VulnChain devra donc utiliser des agents dont le *prompt* (ou le *fine-tuning*) est hyper-spécialisé dans l'analyse de *dataflow* et de *control flow*.

## 7. Données et expérimentation
- **Dataset :** 71 articles scientifiques pour la revue. Deux *prompts* de spécification pour l'étude de cas (Snake et Tetris).
- **Langages :** Python (pour le code généré par ChatDev).
- **Baselines :** Non précisé dans le PDF (l'étude de cas est une démonstration de faisabilité, pas un *benchmark* comparatif).
- **Métriques :** Temps d'exécution (secondes), Coût financier (dollars API), Taux de succès (respect des exigences fonctionnelles).
- **Résultats principaux :**
  - **Snake :** Succès à la 2ème tentative. Temps moyen : 76 secondes. Coût : 0,019 $. Le jeu respecte toutes les règles (mouvement, nourriture, collisions, score).
  - **Tetris :** Succès partiel à la 10ème tentative. Temps moyen : 70 secondes. Coût : 0,020 $. Le jeu est jouable mais **échoue à implémenter la fonctionnalité critique de suppression des lignes complètes**.

### Lecture des résultats
Les chiffres montrent que les systèmes LMA actuels sont extrêmement rapides et peu coûteux pour le prototypage rapide de logiciels de complexité modérée (Snake). Cependant, le fait qu'il faille 10 essais pour Tetris, et que la logique de base (supprimer une ligne) soit absente, prouve que les agents perdent le fil du raisonnement logique profond face à des états d'exécution complexes.

### Ce que les expériences prouvent
L'expérience prouve que l'augmentation du nombre d'agents ou l'utilisation d'un workflow d'entreprise simulé ne suffit pas à pallier les limites de raisonnement du LLM sous-jacent face à une complexité algorithmique stricte. Cela prouve le besoin de la "Phase 2" de leur agenda : une meilleure synergie et des outils externes (comme des graphes) pour guider les agents.

### Schéma expérimental
```mermaid
flowchart LR
    A[Prompt Snake/Tetris] --> B[ChatDev LMA]
    B --> C(Agent CEO/CTO)
    C --> D(Agent Coder/Tester)
    D --> E[Code Python]
    E --> F{Evaluation Humaine}
    F -- Succes --> G[Metriques: Temps, Cout]
    F -- Echec --> H[Re-run]
```

## 8. Contributions
1. **Cartographie exhaustive (SLR) :** Synthèse de 71 études primaires classées par phases du SDLC, offrant une vue claire de l'utilisation des LMA en ingénierie des exigences, génération de code, assurance qualité et maintenance.
2. **Évaluation empirique des limites :** Démonstration par l'étude de cas ChatDev que les LMA actuels gèrent bien la complexité modérée mais échouent sur des logiques métier spécifiques (Tetris), prouvant le plafond de verre des approches actuelles.
3. **Agenda de recherche structuré :** Proposition d'une feuille de route en deux axes : l'amélioration individuelle (AOP, *fine-tuning* de rôles) et l'optimisation de la synergie (adaptation dynamique, passage à l'échelle, gestion de la confidentialité).

### Pourquoi ces contributions comptent
Elles structurent un domaine de recherche naissant et chaotique. Au lieu de simplement dire "les agents c'est l'avenir", les auteurs identifient précisément *ce qui bloque* (l'orchestration statique, le manque de spécialisation) et *comment le débloquer*. C'est une justification parfaite pour des travaux de recherche appliqués comme VulnChain.

## 9. Limites
L'article identifie les limites des systèmes LMA, mais l'article lui-même possède des limites méthodologiques :
1. **Étude de cas très restreinte :** L'expérience ne teste qu'un seul framework (ChatDev), avec un seul modèle (GPT-3.5-turbo, qui n'est plus l'état de l'art), sur des projets "jouets" (Snake/Tetris) qui ne reflètent pas la complexité d'un vrai *repository* d'entreprise.
2. **Absence de métriques quantitatives sur la revue :** La revue de littérature liste les papiers mais ne fournit pas de méta-analyse statistique des performances des différents systèmes LMA existants.
3. **Manque de solutions techniques concrètes :** L'agenda de recherche pose d'excellentes questions (ex: comment faire de l'adaptation dynamique ?) mais ne propose pas d'algorithme ou d'architecture pour y répondre.

### Impact des limites sur l'utilisation pratique
Parce que l'étude de cas utilise des jeux vidéo simples, elle ne permet pas de mesurer comment un système LMA réagirait face à un graphe d'appels inter-procédural profond ou à une analyse de *taint* (propagation de souillure). Il faut donc extrapoler ces résultats pour le domaine de la sécurité.

## 10. Lien avec VulnChain
Cet article est extrêmement utile pour VulnChain car il valide scientifiquement l'hypothèse de base du projet : **les agents LLM uniques et les workflows statiques ne suffisent pas pour les tâches logicielles complexes**. L'article appelle explicitement à la création de systèmes capables de "Dynamic Adaptation" et capables de gérer des projets à grande échelle (*Scaling Up for Complex Projects*).

### Ce que VulnChain peut reprendre
- **La justification du besoin :** VulnChain peut citer cet article pour justifier pourquoi la détection de vulnérabilités au niveau du *repository* nécessite une approche multi-agent plutôt qu'un simple *prompt* sur un LLM.
- **L'intégration de graphes :** L'article mentionne l'utilisation de bases de données de graphes (via *static analysis*) pour améliorer la perception des agents (ex: CodexGraph). VulnChain pousse cette idée à son paroxysme en utilisant le graphe de dépendances non seulement pour le *retrieval*, mais comme moteur d'orchestration.
- **La spécialisation des rôles :** VulnChain peut s'inspirer de la nécessité de définir des rôles stricts (ex: Agent d'analyse locale de fonction vs Agent de propagation d'impact).

### Schéma du lien avec VulnChain
```mermaid
flowchart TD
    A[Article: Limites des LMA actuels] --> B[Manque d'adaptation dynamique]
    A --> C[Echec sur la logique complexe]
    B --> D[VulnChain: Orchestration guidee par le graphe]
    C --> E[VulnChain: Analyse inter-procedurale via CPG]
    D --> F[Solution pour la propagation de vulnerabilites]
    E --> F
```

## 11. Différence avec VulnChain
VulnChain va beaucoup plus loin que les systèmes décrits dans cet article parce qu'il abandonne l'orchestration simulant des humains (comme le modèle Waterfall de ChatDev) au profit d'une **orchestration pilotée par les données (Data-Driven Orchestration)** basée sur la topologie du code source.

### Comparaison technique

| Axe | Article (État de l'art LMA) | VulnChain |
|---|---|---|
| **Objectif** | Génération de code généraliste (jeux, scripts). | Détection et propagation de vulnérabilités (*taint analysis*). |
| **Unité d'analyse** | Fichiers isolés ou petits projets complets. | Fonctions interconnectées à travers de multiples fichiers. |
| **Graphe / dépendances** | Rarement utilisé, ou utilisé uniquement pour le *retrieval* (RAG). | Le graphe de dépendances (CPG) est le moteur central de l'orchestration (*bottom-up*). |
| **Role des LLM** | Simuler des rôles humains (CEO, Programmeur, Testeur). | Agir comme des micro-analyseurs statiques sémantiques (Source/Sink detector, Propagator). |
| **Sortie produite** | Code source exécutable. | Chaîne d'exploitation de vulnérabilité (VulnChain) documentée. |
| **Limite restante** | Incapacité à s'adapter dynamiquement à la complexité. | Résout l'adaptation dynamique en suivant les arêtes du graphe. |

## 12. Phrase de citation possible
> "Comme souligné par He et al. (2025), les systèmes multi-agents basés sur les LLMs (LMA) se heurtent à des limites de raisonnement face à des architectures logicielles complexes lorsqu'ils s'appuient sur des orchestrations statiques ; VulnChain surmonte ce défi en substituant ces workflows rigides par une orchestration dynamique pilotée par le graphe de dépendances du code source."

## 13. Questions de soutenance
- **Pourquoi cet article est important pour votre recherche ?** Il dresse l'état de l'art exhaustif des systèmes LMA en génie logiciel et prouve empiriquement que les approches actuelles (comme ChatDev) ne passent pas à l'échelle sur des logiques complexes, justifiant ainsi le besoin d'une approche guidée par les graphes comme VulnChain.
- **Quelle est la limite principale de l'étude de cas de cet article ?** L'étude de cas se limite à la génération de deux jeux vidéo simples (Snake et Tetris) avec un modèle d'ancienne génération (GPT-3.5-turbo), ce qui ne permet pas d'évaluer la capacité des agents à naviguer dans des graphes d'appels inter-procéduraux profonds, typiques de la détection de vulnérabilités.
- **Comment VulnChain complète-t-il la vision proposée par ces auteurs ?** Les auteurs appellent à la création de systèmes capables d'"adaptation dynamique". VulnChain répond exactement à cet appel : au lieu d'avoir un nombre fixe d'agents dans un processus en cascade, VulnChain instancie dynamiquement des agents au fur et à mesure qu'il remonte le graphe de dépendances (*bottom-up propagation*).

## 14. Verdict
Pertinence : **Très forte**.
A citer : **Oui** (absolument indispensable dans la section "Related Work" ou "Background" pour définir ce qu'est un système LMA et justifier ses limites actuelles).
