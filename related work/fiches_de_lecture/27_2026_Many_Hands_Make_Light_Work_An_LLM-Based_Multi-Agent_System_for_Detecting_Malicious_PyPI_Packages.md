# Fiche de lecture — Many Hands Make Light Work: An LLM-Based Multi-Agent System for Detecting Malicious PyPI Packages

## 1. Référence complète
- Titre : Many Hands Make Light Work: An LLM-Based Multi-Agent System for Detecting Malicious PyPI Packages
- Auteurs : Muhammad Umar Zeshan, Motunrayo Ibiyo, Claudio Di Sipio, Phuong T. Nguyen, Davide Di Ruscio
- Année : 2026
- Venue : Journal of Systems and Software
- DOI / lien : 10.1016/j.jss.2026.112792
- Type de publication : Article de journal
- Rang de pertinence pour VulnChain : Forte
- Rôle dans l'état de l'art : Cet article prouve empiriquement qu'une architecture multi-agents (agent orchestration) est supérieure à un LLM monolithique ou à une approche RAG pour l'analyse de code de sécurité, ce qui valide le choix architectural de base de VulnChain.

## 2. Glossaire technique utile pour lire l'article
| Terme technique | Définition claire | Rôle dans l'article |
|---|---|---|
| **Multi-Agent System (MAS)** | Un système où plusieurs entités IA (agents) collaborent, chacune ayant un rôle, un prompt et des outils spécifiques. | C'est le cœur de l'approche LAMPS, qui divise le travail en 4 agents distincts. |
| **Fine-tuning** | Le réentraînement d'un modèle pré-existant sur un jeu de données spécifique pour spécialiser ses connaissances. | Utilisé pour spécialiser le modèle CodeBERT afin qu'il reconnaisse les patterns malveillants. |
| **Retrieval-Augmented Generation (RAG)** | Technique consistant à chercher des documents externes (ex: règles YARA) pour les donner en contexte au LLM avant qu'il ne réponde. | Utilisé comme *baseline* (point de comparaison) pour montrer que chercher du contexte externe est moins efficace que d'analyser le code lui-même. |
| **Context window** | La limite de texte (en tokens) qu'un LLM peut lire et traiter en une seule fois. | C'est le problème principal des approches monolithiques : un package entier ne rentre souvent pas dans la fenêtre de contexte. |
| **Obfuscation** | L'art de rendre un code source illisible ou incompréhensible pour cacher son intention (ex: encoder une commande en base64). | C'est la technique d'attaque principale que le système cherche à détecter. |
| **False positive / False negative** | Faux positif : alerter sur un code sain. Faux négatif : rater un code malveillant. | L'article cherche à minimiser les faux négatifs via une politique d'agrégation très conservatrice. |

## 3. Problème traité
L'article cherche à résoudre le problème suivant : la détection de paquets malveillants (malicious packages) dans l'écosystème Python (PyPI), en particulier lorsque le code malveillant est caché, obfusqué ou réparti sur plusieurs fichiers, ce qui met en échec les outils d'analyse traditionnels et les LLMs utilisés de manière monolithique.

### Explication niveau cours
Imaginez PyPI comme un grand supermarché de code où les développeurs viennent se servir. N'importe qui peut y déposer un paquet. Les attaquants y cachent des scripts malveillants (par exemple dans le fichier d'installation `setup.py`). Les outils classiques (règles statiques, *static analysis*) cherchent des mots-clés précis, mais les attaquants utilisent l'*obfuscation* (comme l'encodage en base64) pour cacher ces mots-clés. 
On pourrait penser qu'il suffit de donner tout le code du paquet à un LLM comme ChatGPT en lui demandant "Ce code est-il malveillant ?". Mais cela pose un problème majeur : un paquet contient souvent des dizaines de fichiers. Si on concatène tout, on dépasse la *context window* du LLM, ou bien le LLM "noie" le petit bout de code malveillant au milieu de milliers de lignes de code sain.

### Pourquoi ce problème est difficile
1. **L'obfuscation sémantique :** Le code malveillant ressemble syntaxiquement à du code de configuration normal. Il faut comprendre l'intention (la sémantique), pas juste lire les caractères.
2. **La fragmentation :** Le code malveillant n'est pas toujours dans un seul fichier. Il peut être appelé par un fichier A mais défini dans un fichier B.
3. **La limite des LLMs monolithiques :** Un LLM à qui l'on demande de faire à la fois l'extraction, la lecture, la classification et la justification finit par halluciner, oublier des fichiers ou tronquer l'entrée.

### Schéma du problème
```mermaid
flowchart TD
    A[Attaquant] -->|Upload paquet obfusque| B(PyPI Repository)
    B -->|Telechargement| C{Outil de detection classique}
    C -->|Analyse statique| D[Echec : code obfusque non detecte]
    C -->|LLM Monolithique| E[Echec : depassement context window]
    D --> F[Developpeur infecte]
    E --> F
```

## 4. Idée principale
L'idée centrale de l'article est de remplacer le LLM unique par un système multi-agents (LAMPS) où chaque étape du pipeline de sécurité (téléchargement, filtrage, classification, décision finale) est gérée par un agent spécialisé, combinant des LLMs généralistes pour la logique et un petit modèle spécialisé (*fine-tuned*) pour la détection pure.

### Intuition simple
Au lieu de demander à un seul expert de tout faire (aller chercher le dossier, trier les feuilles, lire chaque ligne, écrire le rapport), on crée une chaîne de travail. Un agent va chercher le dossier. Un autre jette les brouillons et ne garde que les fichiers importants. Un troisième, hyper-spécialisé en sécurité, lit chaque fichier un par un. Enfin, un chef d'équipe rassemble les avis et rédige le rapport final. "Many hands make light work" (Plusieurs mains rendent le travail léger).

### Concepts clés à comprendre
- **Agent orchestration :** La coordination de plusieurs LLMs qui se passent des messages structurés (souvent en JSON).
- **File-level classification :** Au lieu de juger tout le paquet d'un coup, on juge chaque fichier `.py` individuellement. Cela résout le problème de la *context window*.
- **Conservative aggregation :** La règle de décision finale. Si *un seul* fichier est jugé malveillant, le paquet entier est déclaré malveillant. On privilégie le *recall* (ne rater aucun virus) au risque d'avoir quelques *false positives*.

### Schéma de l'idée
```mermaid
flowchart LR
    A[Paquet PyPI] --> B[Agent 1: Fetcher]
    B --> C[Agent 2: Extractor]
    C -->|Fichier 1| D[Agent 3: Classifier]
    C -->|Fichier 2| D
    C -->|Fichier N| D
    D -->|Resultats individuels| E[Agent 4: Verdict]
    E --> F[Decision Finale + Explication]
```

## 5. Méthode proposée
L'approche fonctionne en plusieurs étapes orchestrées par le framework CrewAI :
1. **Récupération (Package Retrieval) :** Le *Fetcher Agent* reçoit le nom du paquet, corrige les éventuelles fautes de frappe, trouve la dernière version stable et télécharge l'archive.
2. **Extraction et Filtrage (File Extraction) :** L'*Extractor Agent* ouvre l'archive et filtre les fichiers. Il ignore la documentation, les tests et les fichiers de configuration pour ne garder que les fichiers source `.py` pertinents.
3. **Classification au niveau fichier (File-level Classification) :** Le *Classifier Agent* analyse chaque fichier `.py` retenu et prédit s'il est bénin ou malveillant.
4. **Agrégation (Verdict Aggregation) :** Le *Verdict Agent* rassemble les prédictions. Si au moins un fichier est malveillant, il marque le paquet comme malveillant et génère une explication en langage naturel.

### Déroulement détaillé
Le système LAMPS (LLM-based Multi-Agent system for detecting Malicious PyPI packageS) utilise une approche hybride. Les agents 1, 2 et 4 sont propulsés par un LLM généraliste (LLaMA-3) car leurs tâches requièrent du raisonnement textuel, de la compréhension de consignes et du formatage JSON. En revanche, l'agent 3 (le Classifier) n'est pas un LLM conversationnel : c'est un modèle CodeBERT *fine-tuned* spécifiquement pour la classification binaire de code source. Cette séparation est brillante car elle décharge le LLM conversationnel de la tâche ardue de détection de patterns de code, la confiant à un modèle mathématiquement optimisé pour cela.

### Pseudo-algorithme conceptuel
```text
Entrée : Nom du paquet (ex: "requests")
1. archive_url = FetcherAgent.resolve_and_download("requests")
2. liste_fichiers_py = ExtractorAgent.filter(archive_url)
3. resultats = []
4. Pour chaque fichier dans liste_fichiers_py :
5.     label = ClassifierAgent(CodeBERT).predict(fichier)
6.     resultats.append({fichier: label})
7. decision_finale, explication = VerdictAgent.aggregate(resultats)
8. Retourner decision_finale, explication
```

### Schéma pipeline de la méthode
```mermaid
flowchart TD
    subgraph CrewAI Orchestration
    A[Fetcher Agent / LLaMA-3] -->|Archive| B[Extractor Agent / LLaMA-3]
    B -->|Liste de .py| C[Classifier Agent / CodeBERT]
    C -->|Labels binaires| D[Verdict Agent / LLaMA-3]
    end
    D --> E[Rapport JSON: Malicious/Benign + Rationale]
```

## 6. Explication technique approfondie : ce qui a été fait
Cette section explique techniquement, en profondeur, ce que les auteurs ont réellement construit, entraîné, évalué ou mesuré.

### Architecture technique
Le système est codé en Python et utilise **CrewAI** pour l'orchestration des agents. Les modèles sont hébergés localement via Hugging Face Transformers sur un Apple MacBook Pro M3 (backend PyTorch MPS). 
L'architecture est hétérogène :
- **LLaMA-3 (8B)** est utilisé pour le *prompt engineering* des agents Fetcher, Extractor et Verdict.
- **CodeBERT** (un modèle Transformer de type encodeur, pré-entraîné sur du code source) est utilisé pour le Classifier Agent.

### Entrées, traitements et sorties
- **Entrée système :** Une requête utilisateur en langage naturel ou le nom d'un paquet.
- **Traitement inter-agents :** Les agents communiquent strictement via des objets JSON. Par exemple, l'Extractor Agent produit un JSON avec les clés `selected_files` et `excluded_files`. Le Classifier Agent prend le texte brut du code `.py` et sort un label binaire. Le Verdict Agent prend ces labels et un prompt système pour générer la sortie finale.
- **Sortie système :** Un JSON contenant une décision (`MALICIOUS` ou `BENIGN`) et un `brief_rationale` (une justification textuelle générée par LLaMA-3 expliquant *pourquoi* le paquet est malveillant, par exemple en pointant un appel `subprocess` caché).

### Choix d'implémentation importants
1. **Le Fine-tuning de CodeBERT :** Les auteurs n'ont pas utilisé CodeBERT *out-of-the-box*. Ils l'ont entraîné (fine-tuning supervisé) sur un dataset de 6000 fichiers Python (3000 bénins, 3000 malveillants) avec une fonction de perte *binary cross-entropy*, un *learning rate* de $2 \times 10^{-5}$, des batchs de 16, sur 4 *epochs*.
2. **L'absence de RAG pour la classification :** Contrairement à la tendance actuelle, ils n'utilisent pas de base de données vectorielle pour chercher des vulnérabilités connues. Ils s'appuient entièrement sur les poids internes de CodeBERT appris durant le fine-tuning.
3. **L'agrégation conservatrice :** C'est un choix de design fort. Dans un contexte de *supply chain security*, rater un malware (false negative) est catastrophique. Donc, un seul fichier infecté condamne tout le paquet.

### Ce que le système apprend ou calcule réellement
CodeBERT apprend à projeter le code source dans un espace vectoriel où les comportements malveillants sont séparés des comportements sains. Il apprend spécifiquement à repérer des "signatures comportementales" (behavioral signatures) sans qu'on lui donne de règles explicites. Par exemple, il apprend que la combinaison d'une chaîne encodée en `base64` suivie d'un appel à `os.system` ou `subprocess.Popen` est hautement suspecte, même si les noms de variables changent.

### Points techniques à retenir pour VulnChain
- **La modularité évite la dilution du signal :** En forçant l'analyse fichier par fichier, LAMPS s'assure que le code malveillant n'est pas noyé dans le contexte. Pour VulnChain, cela confirme qu'il faut analyser les fonctions/nœuds du graphe individuellement avant de propager l'information, plutôt que de donner tout le graphe au LLM.
- **L'hétérogénéité des modèles :** Utiliser un petit modèle spécialisé (CodeBERT) pour la détection locale et un grand modèle (LLaMA) pour le raisonnement global est une architecture très efficace en termes de calcul et de précision.

## 7. Données et expérimentation
- **Dataset :** 
  - $D_1$ : 6 000 fichiers `setup.py` (3000 malveillants, 3000 bénins). Utilisé pour entraîner CodeBERT et répondre à RQ1.
  - $D_2$ : 1 296 fichiers répartis dans 507 paquets complets (274 fichiers malveillants, 1022 bénins). Dataset réaliste, déséquilibré, multi-fichiers. Utilisé pour RQ2 et RQ3.
- **Langages :** Python uniquement.
- **Baselines :** 
  - *MPHunter* (clustering non-supervisé).
  - *TF-IDF + Stacking* (machine learning supervisé classique).
  - *RAG-based* (LLaMA-3.1-8B avec RAG sur règles YARA, GitHub Advisories).
  - *Single-Agent LLM* (SA-Concat : on concatène tout ; SA-TopK : on ne garde que les 3 plus gros fichiers).
- **Métriques :** Accuracy, Precision, Recall, F1-score, Balanced Accuracy (pour $D_2$). Test statistique de McNemar.
- **Résultats principaux :**
  - Sur $D_1$ (RQ1) : LAMPS atteint **97.7%** d'Accuracy et de F1-score, battant MPHunter (95.86%) et TF-IDF (88.45%).
  - Sur $D_2$ (RQ2 vs RAG) : LAMPS atteint **99.5%** d'Accuracy et **0.988** de F1-score sur la classe malveillante, écrasant les approches RAG (qui plafonnent à 0.515 de F1-score malveillant).
  - Sur $D_2$ (RQ3 vs Single Agent) : LAMPS atteint **0.572** de F1-score global contre seulement 0.255 pour SA-Concat.

### Lecture des résultats
Les résultats montrent une chose frappante : les approches Single-Agent (SA-Concat) ont un *Recall* catastrophique (0.318). Cela signifie qu'elles ratent près de 70% des malwares parce que le code malveillant est tronqué par la *context window* ou noyé dans le prompt. LAMPS, en analysant fichier par fichier, remonte le *Recall* à 0.403 tout en gardant une *Precision* quasi parfaite (0.988).

### Ce que les expériences prouvent
Les expériences prouvent statistiquement (p-value $\ll 0.001$ au test de McNemar) que la décomposition d'une tâche d'analyse de code en un pipeline multi-agents résout le problème de la limite de contexte des LLMs et empêche la dilution du signal sémantique.

### Schéma expérimental
```mermaid
flowchart LR
    A[Dataset D1: 6000 setup.py] -->|Train/Test| B(Evaluation RQ1)
    B --> C{LAMPS vs MPHunter}
    D[Dataset D2: 507 Paquets multi-fichiers] -->|Test only| E(Evaluation RQ2 & RQ3)
    E --> F{LAMPS vs RAG}
    E --> G{LAMPS vs Single-Agent}
```

## 8. Contributions
1. **Création de LAMPS :** Un système multi-agents modulaire pour la détection de paquets malveillants, combinant l'orchestration par LLM (LLaMA-3) et la classification spécialisée (CodeBERT).
2. **Évaluation empirique rigoureuse :** Démonstration sur des datasets réalistes ($D_2$) que l'approche multi-agents surpasse les LLMs monolithiques, les approches RAG et les méthodes de clustering de l'état de l'art.
3. **Open Science :** Mise à disposition d'un *replication package* complet incluant le code source, les scripts de préparation, les prompts exacts et les environnements.

### Pourquoi ces contributions comptent
Dans le domaine de la sécurité logicielle, beaucoup de papiers proposent des LLMs comme des "boîtes noires magiques". Cette contribution compte car elle "ouvre la boîte" : elle montre comment structurer l'IA de manière déterministe, auditable (on peut voir le JSON entre chaque agent) et résistante aux limites physiques des modèles (la fenêtre de contexte).

## 9. Limites
1. **Absence d'analyse dynamique et de dépendances transitives :** Le système ne fait que lire le code source local. Il n'exécute pas le code et ne regarde pas si le paquet importe un autre paquet malveillant (transitive dependency).
2. **Dépendance aux données d'entraînement (CodeBERT) :** La capacité de détection est bornée par ce que CodeBERT a vu durant son *fine-tuning*. Il ne possède pas de taxonomie des vulnérabilités et ne peut pas analyser du code compilé (bytecode).
3. **Politique d'agrégation basique :** La règle "1 fichier malveillant = paquet malveillant" est très binaire. Sur de très gros paquets, cela pourrait générer des faux positifs si un pattern bénin ressemble à un pattern malveillant.

### Impact des limites sur l'utilisation pratique
L'absence d'analyse des dépendances transitives est la limite la plus sévère pour la sécurité de la *supply chain*. Un attaquant pourrait publier un paquet A parfaitement sain, qui déclare une dépendance vers un paquet B malveillant. LAMPS analyserait A et le déclarerait sain. C'est exactement la faille que VulnChain doit combler.

## 10. Lien avec VulnChain
Cet article est extrêmement utile pour VulnChain parce qu'il valide scientifiquement l'hypothèse de base : **l'orchestration multi-agents (MAS) est supérieure aux LLMs monolithiques pour l'analyse de sécurité du code.** 

### Ce que VulnChain peut reprendre
- **L'architecture hétérogène :** VulnChain devrait s'inspirer de l'utilisation d'un modèle spécialisé (comme CodeBERT ou un GNN) pour l'analyse locale d'un nœud (une fonction), et utiliser un LLM généraliste (comme GPT-4 ou LLaMA-3) pour l'orchestration, le routage dans le graphe et la génération du rapport final.
- **Le concept de "File-level classification" adapté au graphe :** Là où LAMPS fait de l'analyse "fichier par fichier" pour éviter la dilution du contexte, VulnChain fera de l'analyse "nœud par nœud" (ou sous-graphe par sous-graphe) sur le Code Property Graph.
- **L'auditabilité des agents :** Le passage de JSON stricts entre les agents est une excellente pratique d'ingénierie à reprendre pour VulnChain.

### Schéma du lien avec VulnChain
```mermaid
flowchart TD
    A[LAMPS: Multi-Agent System] -->|Inspire| B[VulnChain: Multi-Agent System]
    C[LAMPS: Analyse Fichier par Fichier] -->|Evolue vers| D[VulnChain: Analyse Noeud par Noeud dans le CPG]
    E[LAMPS: Agregation Binaire Simple] -->|Evolue vers| F[VulnChain: Propagation Bottom-Up inter-procedurale]
```

## 11. Différence avec VulnChain
VulnChain va beaucoup plus loin que cet article parce qu'il passe d'une vision "plate" (une liste de fichiers) à une vision "graphe" (un réseau de dépendances et d'appels de fonctions). LAMPS ignore totalement le *control flow* et le *dataflow*.

### Comparaison technique

| Axe | Article (LAMPS) | VulnChain |
|---|---|---|
| **Objectif** | Détecter des paquets malveillants (malware/obfuscation). | Détecter et propager des vulnérabilités logicielles. |
| **Unité d'analyse** | Le fichier source (`.py`). | La fonction / le nœud dans un Code Property Graph (CPG). |
| **Graphe / dépendances** | Aucun. Traite les fichiers comme une liste plate. Ignore les dépendances transitives. | Cœur du système. Utilise des *dependency graphs* et le raisonnement *inter-procedural*. |
| **Role des LLM** | Orchestration de pipeline linéaire (Fetch -> Extract -> Classify -> Aggregate). | Agents naviguant dans un graphe, propageant l'impact (*bottom-up propagation*). |
| **Sortie produite** | Label binaire (Malicious/Benign) + courte justification textuelle. | Chemin de vulnérabilité (source to sink), analyse d'impact inter-procédurale. |
| **Limite restante** | Ne comprend pas comment les fichiers interagissent entre eux en mémoire. | Doit gérer l'explosion combinatoire des chemins dans le graphe. |

## 12. Phrase de citation possible
> "Alors que des travaux récents comme LAMPS (Zeshan et al., 2026) ont démontré la supériorité des architectures multi-agents sur les LLMs monolithiques pour l'analyse de sécurité au niveau du fichier, ces approches restent aveugles aux flux de données inter-procéduraux ; VulnChain comble cette lacune en appliquant l'orchestration d'agents directement sur des graphes de propriétés de code (CPG) pour une propagation *bottom-up* des vulnérabilités."

## 13. Questions de soutenance
- **Pourquoi cet article est important ?** Il prouve empiriquement que diviser l'analyse de code en tâches spécialisées via des agents résout le problème de la fenêtre de contexte et de la dilution du signal dont souffrent les LLMs classiques.
- **Quelle est sa limite principale ?** Il traite un paquet logiciel comme un simple sac de fichiers indépendants. Il ne fait aucune analyse de flux de données (*dataflow*) ni de dépendances transitives.
- **Comment VulnChain le complète ?** VulnChain remplace la liste plate de fichiers par un graphe (CPG/Dependency graph) et remplace l'agrégation binaire basique par une véritable propagation d'impact (*bottom-up*) à travers les appels de fonctions.

## 14. Verdict
Pertinence : **Très forte** (pour la validation de l'architecture Multi-Agent en sécurité).
A citer : **Oui** (absolument, comme *baseline* architecturale pour justifier le choix des agents IA).
