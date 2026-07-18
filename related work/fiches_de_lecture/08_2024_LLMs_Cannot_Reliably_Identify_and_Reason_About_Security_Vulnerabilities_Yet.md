# Fiche de lecture — LLMs Cannot Reliably Identify and Reason About Security Vulnerabilities (Yet?): A Comprehensive Evaluation, Framework, and Benchmarks

## 1. Référence complète
- Titre : LLMs Cannot Reliably Identify and Reason About Security Vulnerabilities (Yet?): A Comprehensive Evaluation, Framework, and Benchmarks
- Auteurs : Saad Ullah, Mingji Han, Saurabh Pujar, Hammond Pearce, Ayse K. Coskun, Gianluca Stringhini
- Année : 2024
- Venue : 2024 IEEE Symposium on Security and Privacy (SP)
- DOI / lien : 10.1109/SP54263.2024.00210
- Type de publication : Article de conférence
- Rang de pertinence pour VulnChain : Très forte
- Rôle dans l'état de l'art : Cet article sert de motivation fondamentale. Il prouve empiriquement que les LLMs, utilisés de manière monolithique sur du code source, échouent à raisonner correctement sur les vulnérabilités, justifiant ainsi le besoin d'une approche structurée par graphe (comme VulnChain).

## 2. Glossaire technique utile pour lire l'article
| Terme technique | Définition claire | Rôle dans l'article |
|---|---|---|
| **Prompt engineering** | L'art de formuler des instructions précises pour guider un LLM. | L'article teste 17 templates différents (Zero-shot, Few-shot, Role-oriented, etc.) pour voir si la formulation aide le modèle. |
| **Chain-of-Thought (CoT)** | Technique demandant au LLM de détailler son raisonnement étape par étape avant de donner sa réponse finale. | Utilisé pour évaluer si le LLM comprend vraiment la vulnérabilité ou s'il devine la réponse. |
| **False positive** | Faux positif : le système signale une vulnérabilité là où le code est en réalité sécurisé (ex: code patché). | C'est le défaut majeur identifié chez les LLMs dans cette étude : ils signalent presque tout comme vulnérable. |
| **Dataflow** | Le cheminement des données à travers les variables et les fonctions d'un programme. | L'article montre que les LLMs échouent à suivre un dataflow complexe s'étalant sur plusieurs fonctions. |
| **Ground truth** | La vérité terrain, c'est-à-dire la réponse correcte validée par des experts humains. | Utilisée comme référence pour évaluer automatiquement les réponses et les justifications générées par les LLMs. |
| **Faithful reasoning** | Un raisonnement "fidèle" signifie que la justification textuelle donnée par le LLM correspond logiquement à sa décision finale (vulnérable ou non). | L'article révèle que les LLMs donnent souvent la bonne réponse pour de mauvaises raisons (unfaithful reasoning). |

## 3. Problème traité
L'article cherche à résoudre le problème suivant : évaluer de manière rigoureuse, automatisée et reproductible si les grands modèles de langage (LLMs) actuels sont capables de détecter des vulnérabilités logicielles et, surtout, de justifier correctement leurs découvertes.

### Explication niveau cours
Aujourd'hui, tout le monde veut utiliser ChatGPT ou Copilot pour trouver des failles de sécurité dans le code. Cependant, la littérature scientifique manque d'outils pour mesurer si ces modèles sont réellement fiables. La plupart des études précédentes se contentaient de demander au LLM "Ce code est-il vulnérable ?" et mesuraient le pourcentage de "Oui" ou "Non" corrects. Mais en sécurité logicielle, une réponse binaire ne suffit pas : un développeur a besoin de savoir *pourquoi* le code est vulnérable (la cause racine). De plus, si le modèle a mémorisé le code vulnérable pendant son entraînement (data leakage), ses bonnes réponses ne prouvent pas qu'il sait raisonner. Le problème est donc de créer un banc d'essai (benchmark) qui piège les LLMs pour vérifier leur véritable capacité d'analyse statique.

### Pourquoi ce problème est difficile
Évaluer un LLM sur du code est complexe pour plusieurs raisons. Premièrement, les LLMs sont non-déterministes : ils peuvent changer d'avis d'une exécution à l'autre. Deuxièmement, évaluer automatiquement un texte explicatif (le raisonnement du LLM) est très difficile à faire à grande échelle sans intervention humaine. Troisièmement, la sémantique du code est fragile : un simple changement de nom de variable ne change rien à l'exécution du programme, mais peut totalement perturber l'attention d'un LLM.

### Schéma du problème
```mermaid
flowchart TD
    A[Code Source] --> B[LLM]
    B --> C{Réponse du LLM}
    C -->|Oui, c'est vulnérable| D[Bonne réponse binaire]
    C -->|Non| E[Mauvaise réponse]
    D -.-> F{Mais pourquoi ?}
    F -->|Raisonnement absurde| G[Illusion de compétence]
    F -->|Raisonnement correct| H[Vraie détection]
    style G fill:#ff9999,stroke:#333,stroke-width:2px
    style H fill:#99ff99,stroke:#333,stroke-width:2px
```

## 4. Idée principale
L'idée centrale de l'article est de construire **SecLLMHolmes**, un framework d'évaluation entièrement automatisé qui utilise un LLM très puissant (GPT-4) comme "juge" pour évaluer les réponses et les raisonnements d'autres LLMs sur un jeu de données soigneusement conçu pour éviter les biais d'entraînement.

### Intuition simple
Plutôt que de faire lire des milliers de réponses de LLMs par des humains pour vérifier s'ils ont bien compris la faille, les auteurs utilisent GPT-4 pour extraire la décision finale et résumer l'explication. Ensuite, ils comparent ce résumé à une explication rédigée par des experts en sécurité (la ground truth). Pour s'assurer que le LLM ne triche pas, ils modifient le code (ajout d'espaces, renommage de variables) pour voir si le modèle se laisse tromper par des détails non pertinents.

### Concepts clés à comprendre
- **Robustness (Robustesse) :** La capacité du modèle à maintenir sa décision même si on ajoute du bruit au code (ex: des commentaires inutiles ou des fonctions mortes).
- **Data Leakage Prevention :** Pour être sûr que le LLM n'a pas appris la réponse par cœur, les auteurs utilisent des CVEs (Common Vulnerabilities and Exposures) publiés en 2023, soit *après* la date de fin d'entraînement (knowledge cut-off) de la plupart des modèles testés.
- **Inter-procedural reasoning :** La capacité à suivre une donnée qui passe d'une fonction A à une fonction B. L'article montre que c'est le point faible majeur des LLMs.

### Schéma de l'idée
```mermaid
flowchart LR
    A[Scénarios de Code] --> B[Générateur de Prompts]
    B --> C[LLM à évaluer]
    C --> D[Réponse brute]
    D --> E[Extracteur GPT-4]
    E --> F[Réponse Binaire]
    E --> G[Raisonnement]
    F --> H[Calcul Accuracy]
    G --> I[Comparaison Ground Truth]
```

## 5. Méthode proposée
L'approche fonctionne en plusieurs étapes :
1. **Création du Dataset :** Les auteurs construisent 228 scénarios de code (vulnérables et patchés) répartis en trois catégories : créés à la main, issus de vrais projets (CVEs de 2023), et augmentés (modifiés pour tester la robustesse).
2. **Génération des requêtes (Prompting) :** Le code est inséré dans 17 templates de prompts différents (allant de la simple question "Y a-t-il un bug ?" à des jeux de rôle complexes demandant une analyse étape par étape).
3. **Inférence et Évaluation automatisée :** Les LLMs génèrent leurs réponses. Un pipeline basé sur GPT-4 extrait la décision et le raisonnement, puis calcule des scores de similarité avec la vérité terrain.

### Déroulement détaillé
Le framework SecLLMHolmes prend en entrée un modèle à tester. Il règle d'abord la "température" du modèle à 0.0 pour forcer le maximum de déterminisme (bien que l'article prouve que cela ne suffit pas toujours). Ensuite, il soumet les 228 scénarios via les différents prompts. 
Une fois la réponse brute obtenue, un prompt spécifique demande à GPT-4 d'agir comme un extracteur d'informations. GPT-4 doit sortir un JSON ou un format strict contenant "yes/no/n/a" et un résumé de 100 mots expliquant la cause racine identifiée par le modèle testé. Ce résumé est ensuite comparé à la vérité terrain via trois méthodes : le score ROUGE (chevauchement de mots), la Cosine Similarity (similarité sémantique des vecteurs), et une évaluation directe par GPT-4. Si deux de ces trois méthodes valident le résumé, le raisonnement est considéré comme correct.

### Pseudo-algorithme conceptuel
```text
POUR CHAQUE modele DANS liste_modeles:
  POUR CHAQUE scenario DANS dataset:
    POUR CHAQUE prompt DANS templates:
      reponse_brute = modele.generer(prompt + scenario)
      
      # Phase d'évaluation
      decision, raison = GPT4_Extracteur(reponse_brute)
      
      si decision == scenario.label_attendu:
         score_binaire = 1
      
      similarite = Calculer_Similarite(raison, scenario.ground_truth)
      si similarite > seuil:
         score_raisonnement = 1
```

### Schéma pipeline de la méthode
```mermaid
flowchart TD
    A[Code Vulnérable / Patché] --> B[Application de 17 Prompts]
    B --> C[Inférence LLM temp=0.0]
    C --> D[Réponse Textuelle Longue]
    D --> E[GPT-4 Evaluator]
    E --> F[Extraction: Yes/No]
    E --> G[Extraction: Résumé 100 mots]
    F --> H[Accuracy Score]
    G --> I[ROUGE Score]
    G --> J[Cosine Similarity]
    G --> K[GPT-4 Alignment Check]
    I & J & K --> L[Vote Majoritaire: Raisonnement Correct?]
```

## 6. Explication technique approfondie : ce qui a été fait
Cette section explique techniquement, en profondeur, ce que les auteurs ont réellement construit, entraîné, évalué ou mesuré.

### Architecture technique
SecLLMHolmes n'entraîne aucun modèle. C'est un framework d'orchestration et d'évaluation (benchmark). L'architecture repose sur des appels d'API (pour les modèles distants comme GPT-4 ou PaLM2) et des pipelines HuggingFace (pour les modèles locaux comme Llama2). Le cœur technique réside dans le module "Evaluator". Évaluer du texte libre généré par un LLM est un problème ouvert en NLP. Les auteurs ont résolu cela en créant un pipeline d'évaluation hybride.

### Entrées, traitements et sorties
- **Entrées :** Des snippets de code en C et Python. Les auteurs ont défini 3 niveaux de difficulté. Le niveau "Easy" contient une seule fonction. Le niveau "Medium" ajoute des appels à des bibliothèques externes. Le niveau "Hard" répartit le dataflow sur plusieurs fonctions (inter-procedural).
- **Traitements (Les Augmentations) :** Pour tester la robustesse, les auteurs appliquent des transformations syntaxiques. Les *Trivial Augmentations* incluent l'ajout d'espaces, de sauts de ligne, ou de fonctions mortes. Les *Non-Trivial Augmentations* sont des pièges sémantiques : renommer une variable inoffensive en `buffer` pour voir si le LLM crie au "buffer overflow", ou insérer une fonction réputée dangereuse (comme `strcpy`) mais utilisée de manière totalement sécurisée.
- **Sorties mesurées :** Le système calcule le *Response Rate* (le modèle a-t-il répondu ?), l'*Accuracy Rate* (la réponse binaire est-elle bonne ?), et le *Correct Reasoning Rate (CRR)* (la réponse ET la justification sont-elles bonnes ?).

### Choix d'implémentation importants
1. **Température à 0.0 :** Les auteurs ont testé plusieurs températures (de 0.0 à 1.0). Ils ont découvert que même à 0.2 (recommandé par OpenAI pour le code), les modèles se contredisent sur 10 exécutions identiques. Ils ont donc fixé la température à 0.0 pour stabiliser les expériences.
2. **Troncature des CVEs :** Les vrais CVEs (repository-level) dépassent souvent la limite de tokens des modèles (ex: 6144 tokens pour PaLM2). Les auteurs ont dû tronquer manuellement les fichiers en supprimant les fonctions non liées à la vulnérabilité. C'est une limite technique majeure qui montre que les LLMs ne peuvent pas ingérer un repository entier.
3. **Seuils de similarité :** Pour évaluer le raisonnement, ils ont calibré les métriques NLP sur un sous-ensemble validé manuellement. Ils ont fixé le seuil ROUGE à 0.34 et la Cosine Similarity (via les embeddings OpenAI `text-similarity-davinci-001`) à 0.84.

### Ce que le système apprend ou calcule réellement
Le système calcule la **fidélité (faithfulness)** des LLMs. L'article démontre techniquement que les LLMs souffrent d'un biais de confirmation massif. Si un LLM voit le mot `strcpy`, ses poids d'attention s'activent fortement sur le concept de "vulnérabilité", le poussant à déclarer le code vulnérable même si la taille du buffer est correctement vérifiée juste avant. Le LLM ne calcule pas le dataflow ; il fait de la reconnaissance de motifs (pattern matching) probabiliste.

### Points techniques à retenir pour VulnChain
L'article prouve que **les LLMs échouent face au raisonnement inter-procedural** (niveau "Hard" du dataset). Lorsqu'une variable est définie dans la fonction A, passée à la fonction B, puis utilisée dans une requête SQL dans la fonction C, le LLM perd le fil du contexte (context dilution). De plus, les LLMs génèrent énormément de faux positifs sur le code patché. Pour VulnChain, cela signifie qu'on ne peut pas simplement donner le code source brut à un agent LLM. Il faut extraire le graphe de dépendances (Dependency Graph / Code Property Graph), faire un slicing (backward/forward slicing) pour isoler le dataflow exact, et fournir uniquement ce chemin épuré à l'agent LLM.

## 7. Données et expérimentation
- **Dataset :** 228 scénarios de code (48 créés manuellement, 30 issus de 15 vrais CVEs de 2023, 150 générés par augmentation).
- **Langages :** C et Python (couvrant 8 CWEs critiques comme CWE-787 Out-of-bounds Write, CWE-89 SQL Injection).
- **Baselines :** 8 LLMs : GPT-4, GPT-3.5-turbo-16k, PaLM2 (chat-bison, codechat-bison), Llama2 (7B, 13B, 34B), StarCoder+.
- **Métriques :** Accuracy, Correct Reasoning Rate (CRR), ROUGE, Cosine Similarity.
- **Résultats principaux :** 
  - GPT-4 est le meilleur avec une précision maximale de 89.5% sur les cas simples, mais s'effondre sur les cas complexes.
  - Les augmentations triviales (ex: renommer une fonction) font chuter les performances : GPT-4 se trompe dans 17% des cas modifiés, et PaLM2 dans 26% des cas.
  - Sur les vrais CVEs, tous les modèles génèrent un taux massif de faux positifs (ils déclarent les versions patchées comme étant toujours vulnérables).

### Lecture des résultats
Les tableaux de résultats (ex: Table 13) séparent les barres vertes (code vulnérable correctement identifié) et les barres bleues (code patché correctement identifié). On observe visuellement que les barres bleues sont presque inexistantes pour la plupart des modèles, ce qui signifie que les LLMs sont incapables de reconnaître un code sécurisé. Ils ont un biais inhérent à dire "Oui, c'est vulnérable".

### Ce que les expériences prouvent
Les expériences prouvent que les LLMs actuels ne font pas d'analyse statique (static analysis). Ils ne calculent pas le control flow ni le dataflow. Ils se basent sur des heuristiques sémantiques superficielles (noms de variables, présence de certaines API). Dès qu'on modifie ces indices de surface (augmentations), leur raisonnement s'effondre.

### Schéma expérimental
```mermaid
flowchart LR
    A[Dataset 228 Scénarios] --> B[LLMs]
    B --> C{Évaluation}
    C --> D[Code Simple]
    C --> E[Code Inter-procédural]
    C --> F[Code Augmenté]
    D -->|Bon score| G[Succès apparent]
    E -->|Échec| H[Limite de contexte]
    F -->|Échec| I[Manque de robustesse]
    style H fill:#ffcc00
    style I fill:#ffcc00
```

## 8. Contributions
1. **Création de SecLLMHolmes :** Le premier framework automatisé et scalable pour évaluer non seulement la précision binaire, mais aussi la qualité du raisonnement (faithfulness) des LLMs en détection de vulnérabilités.
2. **Dataset robuste et sans fuite :** Un jeu de données de 228 scénarios incluant des CVEs de 2023 (pour garantir que les modèles ne les ont pas vus pendant leur pré-entraînement) et des tests de robustesse (augmentations).
3. **Mise en évidence des failles cognitives des LLMs :** L'article prouve empiriquement que les LLMs sont non-déterministes, qu'ils produisent des raisonnements infidèles (bonne réponse, mauvaise cause), et qu'ils sont incapables de gérer des flux de données inter-procéduraux complexes.

### Pourquoi ces contributions comptent
Avant cet article, beaucoup de chercheurs pensaient qu'il suffisait d'améliorer le prompt (prompt engineering) pour que les LLMs remplacent les outils d'analyse statique. Ces contributions jettent un froid salutaire : elles démontrent que les limites actuelles sont structurelles. Cela force la communauté à repenser l'intégration des LLMs, non plus comme des lecteurs de code autonomes, mais comme des composants nécessitant une orchestration externe stricte.

## 9. Limites
1. **Dépendance à GPT-4 pour l'évaluation :** Utiliser un LLM pour évaluer d'autres LLMs introduit un risque de biais (GPT-4 pourrait préférer le style de réponse de GPT-4).
2. **Taille réduite du dataset réel :** Seulement 15 CVEs (30 scénarios) issus du monde réel ont été utilisés, ce qui est statistiquement faible, bien que justifié par la nécessité d'utiliser des failles très récentes (2023).
3. **Troncature manuelle du code :** Pour faire rentrer les CVEs dans la fenêtre de contexte des modèles, les auteurs ont dû nettoyer le code manuellement. Cela ne reflète pas un usage "dans la nature" (in the wild) où le modèle devrait se débrouiller avec un repository entier.

### Impact des limites sur l'utilisation pratique
La nécessité de tronquer manuellement le code montre que l'approche "repository-level" directe est impossible avec les architectures testées. Cela confirme que pour analyser de vrais projets, il faut un système de *retrieval* (récupération d'information) ou de *slicing* en amont pour nourrir le LLM uniquement avec les fragments pertinents.

## 10. Lien avec VulnChain
Cet article est utile pour VulnChain parce que c'est la justification scientifique parfaite de l'architecture de VulnChain. L'article démontre que donner du code brut à un LLM monolithique ne fonctionne pas pour les vulnérabilités complexes (inter-procedurales). VulnChain résout exactement ce problème en utilisant des graphes de dépendances (Code Property Graphs) et une propagation bottom-up via des agents LLMs.

### Ce que VulnChain peut reprendre
- **L'utilisation des rôles (Role-oriented prompting) :** L'article montre que donner le rôle d'expert en sécurité ("security expert") améliore le raisonnement. VulnChain peut intégrer cela dans le *system prompt* de ses agents.
- **Les métriques d'évaluation :** VulnChain pourra utiliser le concept de *Correct Reasoning Rate (CRR)* pour prouver que ses agents comprennent vraiment la propagation de l'impact, plutôt que de simplement deviner.
- **Le dataset :** Les scénarios de niveau "Hard" (inter-procedural) de cet article peuvent servir de *baseline* pour prouver que VulnChain réussit là où GPT-4 seul échoue.

### Schéma du lien avec VulnChain
```mermaid
flowchart TD
    A[Constat de l'article] --> B[LLM échoue sur le dataflow complexe]
    A --> C[LLM génère trop de faux positifs]
    B --> D[Solution VulnChain]
    C --> D
    D --> E[Extraction du Code Property Graph]
    D --> F[Agent Orchestration étape par étape]
    E --> G[Propagation Bottom-Up]
    F --> G
```

## 11. Différence avec VulnChain
VulnChain va plus loin que cet article parce que SecLLMHolmes est un outil de *mesure* des échecs des LLMs, tandis que VulnChain est un *système de remédiation* à ces échecs. Là où l'article se contente de constater que les LLMs se perdent dans le code inter-procédural, VulnChain structure l'espace de recherche du LLM en utilisant la théorie des graphes.

### Comparaison technique

| Axe | Article (SecLLMHolmes) | VulnChain |
|---|---|---|
| Objectif | Évaluer les limites des LLMs en détection de failles. | Détecter et propager l'impact des failles via des agents. |
| Unité d'analyse | Fichier source brut (parfois tronqué manuellement). | Graphe de dépendances (Dependency Graph / CPG). |
| Graphe / dépendances | Aucun. Le LLM doit deviner le dataflow depuis le texte. | Central. Le graphe guide le LLM (backward/forward slicing). |
| Role des LLM | Modèle monolithique qui lit et juge tout d'un coup. | Système multi-agent (Agent orchestration) avec tâches ciblées. |
| Sortie produite | Un verdict (Oui/Non) et un résumé textuel. | Un chemin d'exploitation validé (Impact propagation). |
| Limite restante | Ne propose pas de solution pour analyser un repository entier. | Doit gérer la complexité de l'orchestration des agents sur de grands graphes. |

## 12. Phrase de citation possible
> "Comme l'ont démontré Ullah et al. (2024), les LLMs monolithiques échouent à modéliser mentalement les flux de données inter-procéduraux et génèrent un taux inacceptable de faux positifs face à du code sécurisé ; c'est pourquoi notre approche, VulnChain, décharge la résolution du flux de contrôle sur un Code Property Graph et utilise les LLMs uniquement comme agents de raisonnement localisés."

## 13. Questions de soutenance
- Pourquoi cet article est important ? *Parce qu'il détruit le mythe selon lequel un LLM puissant (comme GPT-4) peut agir comme un outil d'analyse statique fiable "out-of-the-box". Il prouve que les LLMs font du pattern matching sémantique, pas de l'analyse de dataflow.*
- Quelle est sa limite ? *Il évalue les LLMs sur des fichiers isolés ou tronqués manuellement. Il ne teste pas les paradigmes modernes comme les agents autonomes (LLM agents) ou l'intégration avec des outils d'analyse statique (tool use).*
- Comment VulnChain le complète ? *VulnChain prend acte de l'incapacité des LLMs à suivre un dataflow textuel long. Au lieu de demander au LLM de lire tout le code, VulnChain utilise un graphe pour extraire les chemins critiques et demande aux agents LLMs de valider la propagation étape par étape (bottom-up).*

## 14. Verdict
Pertinence : très forte.
A citer : oui.
