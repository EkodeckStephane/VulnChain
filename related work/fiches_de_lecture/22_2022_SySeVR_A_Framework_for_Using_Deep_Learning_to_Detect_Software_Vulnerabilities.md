# Fiche de lecture — SySeVR: A Framework for Using Deep Learning to Detect Software Vulnerabilities

## 1. Référence complète
- Titre : SySeVR: A Framework for Using Deep Learning to Detect Software Vulnerabilities
- Auteurs : Zhen Li, Deqing Zou, Shouhuai Xu, Hai Jin, Yawei Zhu, Zhaoxuan Chen
- Année : 2022
- Venue : IEEE Transactions on Dependable and Secure Computing
- DOI / lien : 10.1109/TDSC.2021.3051525
- Type de publication : Article de journal
- Rang de pertinence pour VulnChain : Très forte
- Rôle dans l'état de l'art : Cet article est fondamental car il introduit la première approche systématique combinant l'analyse syntaxique (règles statiques) et sémantique (graphes de dépendances, *slicing*) pour extraire des fragments de code pertinents avant de les vectoriser pour des modèles de *Deep Learning*. Il surmonte les limites de son prédécesseur (VulDeePecker) en intégrant le *control flow* et le raisonnement *inter-procedural*.

## 2. Glossaire technique utile pour lire l'article
| Terme technique | Définition claire | Rôle dans l'article |
|---|---|---|
| **Abstract Syntax Tree (AST)** | Représentation sous forme d'arbre de la structure syntaxique du code source. | Utilisé pour identifier les éléments de code initiaux suspects (les SyVCs) en appliquant des règles statiques. |
| **Program Dependency Graph (PDG)** | Graphe modélisant à la fois les dépendances de données (*dataflow*) et de contrôle (*control flow*) entre les instructions d'un programme. | Permet de trouver toutes les lignes de code sémantiquement liées à une ligne suspecte. |
| **Program Slicing** | Technique d'analyse statique consistant à extraire un sous-ensemble de code (une "tranche" ou *slice*) qui affecte ou est affecté par une variable ou une instruction spécifique. | Utilisé pour étendre un SyVC en un SeVC en capturant son contexte sémantique. |
| **SyVC (Syntax-based Vulnerability Candidate)** | Un élément de code (ex: un appel de fonction, un pointeur) qui correspond à une règle syntaxique connue de vulnérabilité. | Sert de point de départ (ancre) pour l'analyse. C'est l'équivalent d'une "region proposal" en vision par ordinateur. |
| **SeVC (Semantics-based Vulnerability Candidate)** | L'ensemble des lignes de code obtenues après avoir appliqué le *program slicing* sur un SyVC. | Constitue l'unité d'analyse finale qui sera transformée en vecteur pour entraîner le réseau de neurones. |
| **word2vec** | Algorithme d'apprentissage permettant de transformer des mots (ou ici, des *tokens* de code) en vecteurs denses de nombres réels. | Convertit le code source du SeVC en une représentation mathématique compréhensible par le modèle. |
| **BGRU (Bidirectional Gated Recurrent Unit)** | Un type de réseau de neurones récurrent (RNN) capable de lire une séquence dans les deux sens (passé et futur). | C'est le modèle de *Deep Learning* qui obtient les meilleurs résultats dans l'article pour classifier les SeVCs. |

## 3. Problème traité
L'article cherche à résoudre le problème suivant : comment représenter des programmes C/C++ sous forme de vecteurs mathématiques capables de capturer à la fois la syntaxe et la sémantique liées aux vulnérabilités, afin de pouvoir utiliser des modèles de *Deep Learning* pour les détecter.

### Explication niveau cours
Le *Deep Learning* excelle dans le traitement d'images ou de langage naturel car ces données ont des représentations vectorielles naturelles (les pixels d'une image, par exemple). Le code source, en revanche, est une structure logique complexe. Si l'on veut qu'un réseau de neurones détecte une faille, il faut lui donner le code sous forme de nombres. 
Cependant, on ne peut pas simplement lui donner une fonction entière : c'est trop vaste, le modèle se perdrait dans le bruit (*coarse-grained*). On ne peut pas non plus lui donner une seule ligne de code : une vulnérabilité dépend souvent de variables définies plusieurs lignes au-dessus ou dans une autre fonction. Le problème est donc de trouver la "bonne taille" de code à extraire (le contexte exact) et la bonne méthode pour le transformer en vecteur.

### Pourquoi ce problème est difficile
Le problème est difficile car les vulnérabilités logicielles sont souvent dispersées. Une variable peut être déclarée dans la fonction A, modifiée dans la fonction B, et causer un *buffer overflow* dans la fonction C. Capturer ce contexte nécessite un raisonnement *inter-procedural* (qui traverse les frontières des fonctions) et la prise en compte des dépendances de données (*dataflow*) et de contrôle (*control flow*). De plus, les modèles d'apprentissage profond exigent des vecteurs de taille fixe, alors que les fragments de code ont des longueurs très variables.

### Schéma du problème
```mermaid
flowchart TD
    A[Code Source C/C++] --> B{Comment extraire le contexte ?}
    B -->|Trop large| C[Fonction entière = Trop de bruit]
    B -->|Trop restreint| D[Ligne unique = Perte de sémantique]
    B -->|Idéal| E[Fragment sémantique précis]
    E --> F{Comment vectoriser ?}
    F --> G[Vecteur de taille fixe pour Deep Learning]
```

## 4. Idée principale
L'idée centrale de l'article est de s'inspirer de la détection d'objets en vision par ordinateur (les *region proposals*) : le système identifie d'abord des "points d'intérêt" syntaxiques dans le code (les SyVCs), puis utilise l'analyse statique (*program slicing* sur un graphe de dépendances) pour regrouper toutes les lignes de code qui interagissent avec ce point d'intérêt (les SeVCs), avant de traduire ce groupe en vecteurs pour un réseau de neurones.

### Intuition simple
Imaginez que vous cherchez une erreur dans un contrat juridique. Vous n'allez pas lire chaque lettre une par une, ni lire tout le livre de droit. Vous allez chercher des mots-clés risqués comme "pénalité" ou "résiliation" (c'est le SyVC). Ensuite, vous allez surligner toutes les phrases du contrat qui font référence à cette pénalité, même si elles sont sur des pages différentes (c'est le SeVC). Enfin, vous donnez ce résumé surligné à un expert (le réseau de neurones) pour qu'il juge si la clause est abusive ou non.

### Concepts clés à comprendre
L'approche repose sur la séparation entre la **syntaxe** (ce à quoi le code ressemble) et la **sémantique** (comment les données et le contrôle circulent). 
1. La syntaxe sert de filtre initial rapide.
2. La sémantique (via le *Program Dependency Graph*) sert à construire le contexte réel de la vulnérabilité.
3. La vectorisation standardise ce contexte pour l'apprentissage automatique.

### Schéma de l'idée
```mermaid
flowchart LR
    A[Code Source] -->|Règles statiques| B[SyVC: Point d'intérêt]
    B -->|Program Slicing| C[SeVC: Contexte sémantique]
    C -->|word2vec| D[Vecteur de taille fixe]
    D -->|Classification| E[Modèle BGRU]
    E --> F[Vulnérable / Sûr]
```

## 5. Méthode proposée
L'approche fonctionne en plusieurs étapes :
1. **Extraction des SyVCs** : Génération de l'AST et application de règles statiques pour trouver des candidats.
2. **Transformation en SeVCs** : Génération du PDG et extraction des *slices* (tranches de code) inter-procédurales.
3. **Encodage en vecteurs** : Nettoyage du code, symbolisation, et transformation en vecteurs via *word2vec*.

### Déroulement détaillé
Dans la première étape, le code source est parsé en un *Abstract Syntax Tree* (AST) à l'aide de l'outil Joern. Les auteurs utilisent des règles issues d'un outil commercial (Checkmarx) pour cibler quatre types de caractéristiques syntaxiques : les appels d'API (FC), l'usage des tableaux (AU), l'usage des pointeurs (PU), et les expressions arithmétiques (AE). Chaque nœud de l'AST correspondant à l'une de ces règles devient un SyVC.

Dans la deuxième étape, le système génère un *Program Dependency Graph* (PDG) pour chaque fonction. Pour chaque SyVC, le système effectue un *backward slicing* (remonter dans le code pour voir d'où viennent les données et les conditions de contrôle) et un *forward slicing* (descendre dans le code pour voir ce que le SyVC affecte). Une subtilité importante : le *forward slicing* n'utilise que le *dataflow* (dépendance de données) et ignore le *control flow*, car inclure tout ce qui dépend d'une condition de contrôle ajouterait trop de code non pertinent. Ces *slices* traversent les appels de fonctions (*inter-procedural*). L'ensemble des lignes récoltées forme le SeVC.

Dans la troisième étape, le texte du SeVC est nettoyé (suppression des commentaires). Les noms de variables et de fonctions définis par l'utilisateur sont remplacés par des symboles génériques (ex: "V1", "F1") pour forcer le modèle à apprendre la logique et non le nommage spécifique d'un développeur. Ensuite, une analyse lexicale découpe le code en *tokens*. Chaque *token* est converti en un vecteur de dimension 30 via *word2vec*. Les vecteurs sont concaténés. Si la séquence est trop longue, elle est tronquée en gardant le SyVC au centre ; si elle est trop courte, elle est complétée par des zéros (*padding*).

### Pseudo-algorithme conceptuel
1. Pour chaque programme P :
2.   Générer l'AST.
3.   Trouver les nœuds correspondant aux règles (FC, AU, PU, AE) -> Liste de SyVCs.
4.   Générer le PDG (Data + Control dependencies).
5.   Pour chaque SyVC :
6.     Faire un backward slice (Data + Control) inter-procédural.
7.     Faire un forward slice (Data uniquement) inter-procédural.
8.     Fusionner les slices en conservant l'ordre d'exécution -> SeVC.
9.     Symboliser les variables/fonctions du SeVC.
10.    Convertir les tokens en vecteurs avec word2vec.
11.    Ajuster la taille du vecteur (padding/truncating).
12. Entraîner un modèle BGRU sur ces vecteurs.

### Schéma pipeline de la méthode
```mermaid
flowchart TD
    A[Code Source] --> B[Génération AST via Joern]
    B --> C[Filtrage par règles Checkmarx]
    C --> D[Extraction des SyVCs]
    D --> E[Génération PDG]
    E --> F[Backward Slicing Data+Control]
    E --> G[Forward Slicing Data only]
    F --> H[Fusion inter-procédurale : SeVC]
    G --> H
    H --> I[Symbolisation V1, F1...]
    I --> J[Encodage word2vec]
    J --> K[Padding / Truncating]
    K --> L[Entraînement BGRU]
```

## 6. Explication technique approfondie : ce qui a été fait
Cette section explique techniquement, en profondeur, ce que les auteurs ont réellement construit, entraîné, évalué ou mesuré.

### Architecture technique
Le framework SySeVR repose sur une combinaison d'outils d'analyse statique et de bibliothèques de *Machine Learning*. Pour l'analyse statique, les auteurs utilisent **Joern**, un outil standard de l'état de l'art capable de générer des *Code Property Graphs* (CPG) à partir desquels ils extraient les AST et les PDG. Pour la définition des règles syntaxiques, ils ont extrait manuellement les règles de l'outil commercial **Checkmarx**, ce qui leur a permis de définir 4 grandes catégories de points d'ancrage (FC, AU, PU, AE) couvrant 126 types de failles (CWE).
Pour la partie *Deep Learning*, l'architecture est implémentée en Python avec **TensorFlow**. Le modèle principal évalué est un **BGRU** (Bidirectional Gated Recurrent Unit).

### Entrées, traitements et sorties
- **Entrées** : Des fonctions C/C++ brutes issues de bases de données de vulnérabilités (NVD et SARD).
- **Traitements** : 
  1. Le code est transformé en graphe (PDG).
  2. Le graphe est parcouru pour extraire des sous-graphes (*slices*).
  3. Ces sous-graphes sont linéarisés (remis sous forme de texte ordonné).
  4. Le texte est symbolisé (ex: `int a = b;` devient `int V1 = V2;`).
  5. *word2vec* (modèle Skip-gram, dimension 30, fenêtre de 5) transforme les symboles en vecteurs.
  6. Les vecteurs sont concaténés pour atteindre une taille fixe $\theta = 15000$ (soit 500 symboles de dimension 30).
- **Sorties** : Une probabilité entre 0 et 1. Si la sortie est proche de 1, le SeVC est classifié comme vulnérable.

### Choix d'implémentation importants
Un choix technique brillant de l'article réside dans la gestion asymétrique du *control flow* lors du *slicing*. Lors du *backward slicing* (recherche des causes), les auteurs utilisent à la fois les dépendances de données et de contrôle. Mais lors du *forward slicing* (recherche des conséquences), ils n'utilisent **que** les dépendances de données. Pourquoi ? Parce que si un pointeur vulnérable se trouve dans la condition d'une boucle `while`, utiliser le *control flow* vers l'avant forcerait le système à inclure absolument toutes les instructions contenues dans la boucle, générant un SeVC massif et rempli de bruit sémantique.

Un autre choix crucial est la méthode de troncature (*truncating*). Si un SeVC contient plus de 500 symboles, il faut le couper. Au lieu de couper la fin ou le début arbitrairement, l'algorithme calcule la position du SyVC (le point d'ancrage) dans la séquence, et coupe les extrémités de manière à garder le SyVC exactement au centre du vecteur final. Cela garantit que le réseau de neurones voit toujours le contexte immédiat (avant et après) du point suspect.

### Ce que le système apprend ou calcule réellement
Le modèle BGRU n'apprend pas la sémantique profonde du code au sens humain. Il apprend des **co-occurrences statistiques de tokens dans un contexte de flux de données**. Les auteurs ont mené une *ablation study* informelle en analysant les poids d'activation du BGRU. Ils ont découvert que le modèle déclenche des alertes (faux positifs) lorsqu'il voit certains noms d'API fréquents dans les exemples vulnérables, et qu'il rate des failles (faux négatifs) lorsqu'il rencontre le token `if`, car la présence de vérifications conditionnelles est statistiquement très corrélée aux codes "sûrs" (patchés) dans le dataset d'entraînement.

### Points techniques à retenir pour VulnChain
1. **L'ancrage (SyVC)** : Commencer par un point d'intérêt précis réduit drastiquement l'espace de recherche.
2. **Le filtrage du Control Flow** : Propager l'impact vers l'avant (*forward*) via le *control flow* génère une explosion combinatoire de bruit. VulnChain devra faire très attention à la manière dont ses agents LLM naviguent dans les branches conditionnelles.
3. **Le contexte inter-procédural** : SySeVR prouve mathématiquement (amélioration de 30.4% du FNR) que suivre les dépendances à travers les appels de fonctions est indispensable pour détecter des failles complexes.

## 7. Données et expérimentation
- **Dataset** : 15 591 programmes (1 591 issus de la NVD, 14 000 issus de la SARD). 14 780 sont vulnérables. Cela a généré 420 627 SyVCs.
- **Langages** : C et C++.
- **Baselines** : Outils commerciaux et open-source (Flawfinder, RATS, Checkmarx), approches par similarité (VUDDY), et l'état de l'art précédent en Deep Learning (VulDeePecker).
- **Métriques** : False Positive Rate (FPR), False Negative Rate (FNR), Accuracy (A), Precision (P), F1-score (F1), Matthews Correlation Coefficient (MCC).
- **Résultats principaux** : Le modèle BGRU de SySeVR obtient un F1-score de 85.8% et un MCC de 83.7% sur l'ensemble des vulnérabilités. Comparé aux baselines sur un sous-ensemble, SySeVR-BGRU atteint un F1-score de 92.6% contre 36.1% pour Checkmarx et 66.6% pour VulDeePecker.

### Lecture des résultats
Les métriques montrent que les modèles bidirectionnels (BLSTM, BGRU) surpassent largement les modèles unidirectionnels (LSTM, GRU) et les CNN. Cela s'explique par le fait que le contexte d'une vulnérabilité se trouve souvent à la fois avant et après le point d'ancrage dans le *slice*. 
L'ajout du *control dependency* (comparé à VulDeePecker qui n'utilisait que le *data dependency*) permet de réduire le taux de faux négatifs (FNR) de 30.4% en moyenne. Cela prouve que beaucoup de failles dépendent de conditions logiques mal formulées qui étaient invisibles auparavant.

### Ce que les expériences prouvent
Les expériences prouvent que l'analyse statique traditionnelle (Checkmarx, Flawfinder) génère beaucoup trop de faux positifs et de faux négatifs car elle manque de flexibilité. Elles prouvent également que fournir un contexte sémantique riche (SeVC) à un réseau de neurones permet à ce dernier de surpasser les règles écrites par des humains. Enfin, l'expérience sur des logiciels réels (Libav, Seamonkey, Thunderbird, Xen) a permis de découvrir 15 vulnérabilités non reportées (dont 7 *zero-days*), prouvant l'applicabilité industrielle de la méthode.

### Schéma expérimental
```mermaid
flowchart LR
    A[Dataset: NVD + SARD] --> B[Extraction 420k SyVCs]
    B --> C[Génération SeVCs]
    C --> D[Split 80% Train / 20% Test]
    D --> E[Entraînement 8 Modèles]
    E --> F{Évaluation}
    F --> G[Comparaison Baselines]
    F --> H[Ablation: Data vs Data+Control]
    F --> I[Test in-the-wild: 4 Projets Open Source]
```

## 8. Contributions
1. **Premier framework systématique (SySeVR)** : L'article propose la première méthode générique combinant syntaxe (SyVC) et sémantique (SeVC) pour représenter des programmes C/C++ sous forme vectorielle pour le *Deep Learning*.
2. **Intégration du Control Dependency** : Contrairement aux travaux précédents, SySeVR prouve l'importance d'inclure les dépendances de contrôle dans le *backward slicing*, améliorant drastiquement la détection.
3. **Découverte de vulnérabilités réelles** : L'approche a permis de trouver 15 vulnérabilités inconnues ou silencieusement patchées dans des logiciels majeurs, validant l'efficacité pratique du système.

### Pourquoi ces contributions comptent
Avant SySeVR, l'application du *Deep Learning* au code source était soit trop basique (traiter le code comme du texte brut), soit limitée à des cas très spécifiques (uniquement les appels d'API). En formalisant le passage du code au graphe (PDG), puis du graphe au *slice*, puis du *slice* au vecteur, SySeVR a créé un standard méthodologique (*pipeline*) que de nombreux chercheurs ont ensuite réutilisé.

## 9. Limites
1. **Dépendance aux règles statiques (Checkmarx)** : Les SyVCs sont extraits en utilisant des règles définies par des humains. Si une vulnérabilité ne correspond à aucune de ces règles syntaxiques, le système est aveugle et ne l'analysera jamais.
2. **Détection au niveau du *slice* (et non de la ligne)** : Le système indique qu'un SeVC (qui peut contenir des dizaines de lignes dispersées) est vulnérable, mais il ne pointe pas la ligne exacte à corriger.
3. **Modèle unique pour failles multiples** : Les auteurs utilisent un seul modèle BGRU pour détecter 126 types de failles (CWE) très différentes, ce qui dilue potentiellement la capacité du modèle à apprendre des motifs très spécifiques.

### Impact des limites sur l'utilisation pratique
La dépendance aux règles statiques limite la capacité du système à découvrir des classes de vulnérabilités totalement nouvelles (*unknown unknowns*). De plus, pour un développeur, recevoir une alerte sur un *slice* inter-procédural de 50 lignes réparties dans 3 fichiers différents est difficile à exploiter sans une explication claire de la chaîne d'infection. C'est un problème d'explicabilité majeur.

## 10. Lien avec VulnChain
Cet article est extrêmement utile pour VulnChain car il valide scientifiquement l'hypothèse fondamentale du projet : **l'analyse de vulnérabilités nécessite un raisonnement sur des graphes de dépendances inter-procéduraux**. SySeVR démontre que le *dataflow* et le *control flow* sont les vecteurs par lesquels l'impact d'une faille se propage.

### Ce que VulnChain peut reprendre
VulnChain peut reprendre le concept de **SyVC -> SeVC**. Dans VulnChain, un agent LLM pourrait identifier un point d'intérêt local (l'équivalent du SyVC). Ensuite, au lieu d'utiliser un algorithme de *slicing* statique rigide pour générer un SeVC, VulnChain peut utiliser son moteur de requêtes sur le *dependency graph* pour faire du *retrieval* dynamique. L'agent LLM orchestre la récupération du contexte (les fonctions appelantes/appelées) pour reconstruire sémantiquement la chaîne de vulnérabilité, reproduisant l'idée du SeVC mais de manière intelligente et explicable.

### Schéma du lien avec VulnChain
```mermaid
flowchart TD
    A[Concept SySeVR] --> B[Point d'ancrage SyVC]
    A --> C[Extraction statique SeVC via PDG]
    D[Concept VulnChain] --> E[Détection locale par LLM Agent]
    D --> F[Propagation dynamique via Dependency Graph]
    B -. Inspire .-> E
    C -. Inspire .-> F
```

## 11. Différence avec VulnChain
VulnChain va plus loin que cet article parce qu'il remplace le pipeline rigide (Slicing statique + Vectorisation + RNN) par une orchestration d'agents LLM capables de raisonner sur le graphe. Là où SySeVR s'arrête à une classification binaire (0 ou 1) sur un fragment de code, VulnChain effectue une propagation *bottom-up* à l'échelle du *repository* entier et génère une explication compréhensible.

### Comparaison technique

| Axe | Article (SySeVR) | VulnChain |
|---|---|---|
| Objectif | Classifier des fragments de code comme vulnérables ou non. | Propager et valider des vulnérabilités à l'échelle du projet. |
| Unité d'analyse | Le *slice* (SeVC) de taille fixe. | Le graphe de dépendances (*repository-level*). |
| Graphe / dépendances | PDG utilisé statiquement pour extraire du texte. | *Dependency graph* utilisé dynamiquement pour le *retrieval* par les agents. |
| Role des LLM | Aucun (utilisation de word2vec et BGRU). | Cœur du système (*Agent orchestration*, raisonnement, validation). |
| Sortie produite | Probabilité binaire (0 ou 1). | Chaîne d'exploitation explicable et validée. |
| Limite restante | Dépend de règles statiques (Checkmarx) pour démarrer. | Capable de découvrir des failles sans règles strictes grâce à la sémantique des LLMs. |

## 12. Phrase de citation possible
> "Comme démontré par Li et al. dans SySeVR, la capture du contexte sémantique via les graphes de dépendances inter-procéduraux est indispensable pour la détection de vulnérabilités, une intuition que notre approche étend en remplaçant le *program slicing* statique par une exploration dynamique orchestrée par des agents LLM."

## 13. Questions de soutenance
- Pourquoi les auteurs de SySeVR ont-ils choisi d'exclure les dépendances de contrôle (*control dependency*) lors du *forward slicing*, et quelles en sont les conséquences ?
- Comment SySeVR gère-t-il le problème de la taille variable des fragments de code (*slices*) pour les faire entrer dans un réseau de neurones BGRU ?
- En quoi l'utilisation d'agents LLM dans VulnChain permet-elle de résoudre le problème d'explicabilité (la "boîte noire") inhérent à l'approche BGRU de SySeVR ?

## 14. Verdict
Pertinence : Très forte.
A citer : Oui.
