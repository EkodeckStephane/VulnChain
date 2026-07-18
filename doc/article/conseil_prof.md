Je repars uniquement de ton thème et du texte fourni : **“Système multi-agent pour la détection de vulnérabilités de code source basée sur les LLMs”**. Pour un article Springer Nature, la structure la plus sûre est une structure de type **IMRaD** : **Introduction, Methods, Results, Discussion**, souvent complétée par **Related Work**, **Conclusion**, **Declarations**, **Data/Code Availability** et **References**. Springer Nature indique que l’IMRaD est la structure standard du corps d’un manuscrit de recherche, même si les titres exacts peuvent varier selon la revue. ([springer.com][1])

---

# 1. Structure générale recommandée pour ton article

Pour ton sujet, je recommande cette structure :

```latex
Title
Abstract
Keywords

1. Introduction
2. Background and Motivation
3. Related Work
4. Problem Statement and Research Hypothesis
5. Proposed Approach: VulnChain
6. Methodology
7. Experimental Setup
8. Results
9. Discussion
10. Threats to Validity
11. Conclusion and Future Work

Declarations
Data Availability
Code Availability
References
Appendices / Supplementary Material
```

Cette structure est adaptée à un article Springer Nature en informatique/sécurité, car elle sépare clairement : le problème scientifique, les travaux existants, la contribution, la méthode, l’expérimentation, les résultats et les limites. Springer Nature insiste aussi sur la reproductibilité : les données, le code, les matériaux et les protocoles doivent être disponibles ou faire l’objet d’une déclaration claire. ([Nature][2])

---

# 2. Titre de l’article

## Objectif

Le titre doit dire clairement **ce qui est proposé**, **pour quel problème**, et **avec quelle approche**.

Pour ton thème, il ne faut pas faire un titre trop vague comme :

> “Détection de vulnérabilités avec les LLMs”

C’est trop général. Il faut faire ressortir l’originalité : **multi-agent**, **propagation**, **graphe de dépendances**, **code source**, **LLMs**.

## Proposition de titre

**VulnChain: A Multi-Agent LLM-Based Framework for Dependency-Aware Source Code Vulnerability Detection**

Ou en français pour ton travail préparatoire :

**VulnChain : un système multi-agent basé sur les LLMs pour la détection contextuelle des vulnérabilités dans le code source**

## Ce qu’il faut mettre

Le titre doit contenir :

| Élément         | Exemple dans ton cas                 |
| --------------- | ------------------------------------ |
| Nom du système  | VulnChain                            |
| Type d’approche | Multi-agent LLM-based framework      |
| Problème traité | Source code vulnerability detection  |
| Originalité     | Dependency-aware / propagation-aware |

## Ce qu’il ne faut pas faire

Éviter :

* les titres trop longs ;
* les titres promotionnels ;
* les mots comme “révolutionnaire”, “intelligent”, “très performant” ;
* les titres qui promettent plus que l’article ne démontre.

Springer Nature conseille de soigner particulièrement le titre, le résumé et les mots-clés, car ils influencent fortement la découvrabilité de l’article. ([springernature.com][3])

---

# 3. Abstract / Résumé

## Objectif

Le résumé doit permettre à un lecteur de comprendre l’article sans lire le reste. Il doit répondre à cinq questions :

1. Quel est le problème ?
2. Pourquoi ce problème est important ?
3. Quelle approche est proposée ?
4. Comment l’approche est évaluée ?
5. Quels sont les principaux résultats ?

Springer Nature précise que l’abstract doit présenter les aspects les plus importants de l’étude, avec seulement un niveau limité de détail sur le contexte, la méthode et les résultats. ([springernature.com][3])

## Structure recommandée de l’abstract

Pour ton article, tu peux structurer le résumé ainsi :

### Phrase 1 — Contexte

Expliquer que les vulnérabilités logicielles sont souvent analysées localement, fichier par fichier ou fonction par fonction.

### Phrase 2 — Limite des approches actuelles

Dire que cette vision locale ne capture pas toujours les vulnérabilités qui se propagent à travers les dépendances internes d’un projet.

### Phrase 3 — Contribution

Présenter VulnChain comme un système multi-agent basé sur les LLMs qui analyse les modules selon le graphe de dépendances du projet.

### Phrase 4 — Méthode

Dire que l’approche construit un graphe de dépendances, analyse les modules dans un ordre topologique inverse, injecte les rapports précédents comme contexte structuré, puis classe les vulnérabilités selon leur statut : locale, propagée, neutralisée ou amplifiée.

### Phrase 5 — Évaluation

Mentionner les datasets, langages, baselines et métriques utilisés.

### Phrase 6 — Résultats

Résumer les résultats chiffrés : précision, rappel, F1-score, taux de faux positifs, capacité à détecter des vulnérabilités inter-modulaires, etc.

### Phrase 7 — Impact

Conclure sur l’intérêt scientifique : meilleure prise en compte du contexte inter-modulaire et meilleure traçabilité des vulnérabilités.

## À ne pas faire dans l’abstract

Éviter :

* les citations bibliographiques dans le résumé, sauf si la revue les autorise explicitement ;
* les longues définitions ;
* les détails d’implémentation ;
* les promesses non prouvées ;
* les résultats vagues du type “les résultats sont satisfaisants”.

## Faut-il citer dans l’abstract ?

En général : **non**, sauf exigence spécifique de la revue.
L’abstract doit être autonome, court et orienté contribution.

---

# 4. Keywords / Mots-clés

## Objectif

Les mots-clés servent à indexer l’article.

## Mots-clés recommandés

```text
Large Language Models; Multi-Agent Systems; Source Code Vulnerability Detection; Static Analysis; Dependency Graph; Software Security; Program Analysis; Vulnerability Propagation
```

## Pièges à éviter

Ne pas mettre des mots-clés trop génériques comme :

```text
AI; Security; Code; Software
```

Ils sont trop larges et peu utiles.

---

# 5. Introduction

## Objectif

L’introduction doit amener progressivement le lecteur vers ton problème scientifique.

Elle doit répondre à cette logique :

1. Le problème général.
2. La limite des approches actuelles.
3. Le manque scientifique.
4. L’idée centrale de ton travail.
5. Les contributions de l’article.
6. L’organisation du papier.

## Structure détaillée

### 5.1. Contexte général

Tu expliques que la sécurité du code source est un enjeu critique. Les vulnérabilités peuvent apparaître à cause d’erreurs de validation, de flux de données dangereux, d’appels inter-procéduraux, d’imports non maîtrisés, de désérialisation, d’injection, etc.

Ici, il faut **citer** des travaux ou rapports qui montrent l’importance de la détection de vulnérabilités. Tu peux citer des articles sur SAST, deep learning pour la détection de vulnérabilités, LLMs appliqués au code et benchmarks de sécurité.

### 5.2. Limite des approches existantes

Tu montres que beaucoup d’approches raisonnent localement :

* au niveau d’une fonction ;
* au niveau d’un fichier ;
* au niveau d’un extrait de code ;
* parfois sans comprendre les dépendances internes du projet.

C’est ici que ton hypothèse devient importante : une vulnérabilité n’est pas forcément un attribut local, mais peut être un **flux de sécurité** qui traverse plusieurs modules.

Ici, il faut **citer fortement**. Chaque affirmation sur les limites des SAST, des modèles deep learning ou des LLMs doit être appuyée par une référence.

### 5.3. Gap scientifique

Le gap peut être formulé ainsi :

> Existing LLM-based vulnerability detectors often analyze code fragments in isolation and do not explicitly model how vulnerability-related information propagates across internal dependency graphs.

En français :

> Les détecteurs actuels basés sur les LLMs analysent souvent des fragments de code de manière isolée et ne modélisent pas explicitement la transformation d’une vulnérabilité lorsqu’elle traverse le graphe de dépendances internes d’un projet.

### 5.4. Hypothèse centrale

Tu peux reprendre ton hypothèse :

> Une vulnérabilité dans un projet logiciel n’est pas seulement un attribut local d’un fichier ou d’une fonction ; elle peut être comprise comme un flux d’information de sécurité qui se propage, se neutralise ou s’amplifie à travers les dépendances internes du projet.

Cette hypothèse est très forte. Elle doit apparaître dans l’introduction, mais elle doit être développée plus rigoureusement dans une section dédiée.

### 5.5. Contributions

Les contributions doivent être listées clairement. Par exemple :

```text
The main contributions of this paper are:
1. We formulate source code vulnerability detection as a dependency-aware vulnerability propagation problem.
2. We propose VulnChain, a multi-agent LLM-based framework that analyzes project modules in reverse topological order.
3. We introduce a structured vulnerability status model: local, propagated, neutralized, amplified, and not applicable.
4. We design a reproducible evaluation protocol comparing VulnChain against SAST tools and LLM-based baselines.
5. We provide a traceable reporting mechanism that associates each vulnerability with its propagation path, explanation, and verification procedure.
```

## Faut-il citer dans l’introduction ?

Oui, beaucoup.
L’introduction est l’un des endroits où les citations sont les plus importantes.

Il faut citer :

* les approches classiques ;
* les limites connues ;
* les travaux LLMs pour le code ;
* les travaux sur l’analyse statique ;
* les benchmarks ou datasets utilisés dans la communauté.

## Pièges à éviter

* Faire une introduction trop générale sur l’IA.
* Parler des LLMs comme s’ils étaient magiques.
* Dire que ton système est meilleur sans preuve.
* Mettre des détails algorithmiques trop tôt.
* Ne pas formuler clairement le gap scientifique.

---

# 6. Background and Motivation

## Objectif

Cette section sert à donner au lecteur les connaissances nécessaires avant de présenter VulnChain.

Elle est utile parce que ton sujet combine plusieurs domaines :

* sécurité logicielle ;
* analyse statique ;
* graphes de dépendances ;
* LLMs ;
* systèmes multi-agents ;
* propagation de vulnérabilités.

## Sous-sections recommandées

### 6.1. Source Code Vulnerability Detection

Expliquer ce qu’est la détection de vulnérabilités dans le code source.

Tu peux présenter :

* les vulnérabilités locales ;
* les vulnérabilités inter-procédurales ;
* les vulnérabilités liées aux flux de données ;
* les vulnérabilités liées au contrôle d’accès ;
* les vulnérabilités d’injection ;
* les vulnérabilités de désérialisation.

Il faut **citer** ici, car tu expliques un domaine scientifique.

### 6.2. Static Application Security Testing

Expliquer les SAST.

Dire ce qu’ils font bien :

* analyse rapide ;
* règles explicites ;
* intégration CI/CD ;
* détection de patterns connus.

Dire leurs limites :

* faux positifs ;
* difficulté à comprendre le contexte sémantique ;
* difficulté avec certains flux inter-modulaires ;
* dépendance aux règles.

Ici, il faut **citer**.

### 6.3. LLMs for Code Security

Expliquer comment les LLMs sont utilisés :

* classification de vulnérabilité ;
* explication de code ;
* génération de rapports ;
* détection assistée par prompt ;
* raisonnement sur des fragments de code.

Puis expliquer les limites :

* hallucination ;
* variabilité des sorties ;
* manque de reproductibilité ;
* difficulté à gérer de grands projets ;
* contexte limité ;
* dépendance au prompt.

Ici, il faut **citer**.

### 6.4. Multi-Agent Systems

Expliquer pourquoi un système multi-agent peut être utile :

* spécialisation des agents ;
* séparation des responsabilités ;
* meilleure traçabilité ;
* réduction de la complexité d’un prompt unique ;
* possibilité de validation croisée.

Dans ton cas, les agents peuvent être :

| Agent                           | Rôle                                                      |
| ------------------------------- | --------------------------------------------------------- |
| Dependency Graph Builder        | construit le graphe de dépendances                        |
| Local Vulnerability Analyzer    | analyse locale d’un module                                |
| Context Propagation Agent       | injecte les rapports des dépendances                      |
| Vulnerability Status Classifier | classe neutralized, propagated, amplified, not_applicable |
| Report Aggregator               | produit le rapport final                                  |
| Verification Agent              | propose une procédure de vérification                     |

### 6.5. Dependency Graphs and Vulnerability Propagation

C’est la sous-section la plus importante pour ton article.

Tu dois expliquer :

* ce qu’est un graphe de dépendances internes ;
* ce qu’est un nœud : module, fichier, classe, fonction selon ton choix ;
* ce qu’est une arête : import, require, call, dependency relation ;
* pourquoi l’ordre d’analyse compte ;
* pourquoi l’ordre topologique inverse permet d’avoir le contexte des dépendances avant d’analyser le dépendant.

## Images recommandées

Oui, il faut une figure ici.

### Figure recommandée

**Figure 1 — Exemple de propagation d’une vulnérabilité dans un graphe de dépendances**

Elle doit montrer :

```text
db.py  →  repository.py  →  service.py  →  controller.py
```

Puis montrer qu’une vulnérabilité détectée dans `db.py` peut être :

* propagée dans `repository.py` ;
* neutralisée dans `service.py` ;
* amplifiée dans `controller.py`.

## Faut-il citer ?

Oui.

Il faut citer :

* définitions générales ;
* limites des approches existantes ;
* travaux sur les graphes ;
* travaux sur LLMs et sécurité ;
* travaux sur inter-procedural analysis.

## Pièges à éviter

* Transformer cette section en état de l’art complet.
* Trop détailler ton système avant la section “Proposed Approach”.
* Ne pas définir clairement “module”, “dépendance”, “propagation”, “neutralisation”, “amplification”.

---

# 7. Related Work / Travaux connexes

## Objectif

Cette section montre que tu connais les travaux existants et que ton travail apporte quelque chose de nouveau.

Elle ne doit pas être une simple liste d’articles. Elle doit comparer les approches.

## Organisation recommandée

### 7.1. Rule-Based and Static Analysis Approaches

Présenter les outils SAST classiques.

Comparer selon :

* niveau d’analyse ;
* langage supporté ;
* type de vulnérabilités ;
* capacité inter-procédurale ;
* explicabilité ;
* taux de faux positifs.

### 7.2. Deep Learning-Based Vulnerability Detection

Présenter les approches basées sur :

* CNN ;
* RNN ;
* GNN ;
* Transformers ;
* code embeddings.

Montrer leurs limites :

* besoin de datasets massifs ;
* généralisation difficile ;
* faible explicabilité ;
* granularité parfois limitée.

### 7.3. LLM-Based Vulnerability Detection

Présenter les approches récentes utilisant les LLMs.

Comparer :

* prompt direct ;
* fine-tuning ;
* RAG ;
* agents ;
* analyse fichier par fichier ;
* analyse projet complet.

### 7.4. Graph-Based and Context-Aware Security Analysis

Présenter les approches qui utilisent :

* call graphs ;
* control-flow graphs ;
* data-flow graphs ;
* dependency graphs ;
* program dependence graphs.

### 7.5. Positionnement de VulnChain

Terminer par un tableau comparatif.

Exemple :

| Approach         | LLM-based | Multi-agent | Dependency-aware | Propagation status | Structured output | Reproducible |
| ---------------- | --------: | ----------: | ---------------: | -----------------: | ----------------: | -----------: |
| SAST tools       |        No |          No |          Partial |                 No |               Yes |          Yes |
| DL models        |        No |          No |           Rarely |                 No |                No |      Partial |
| Prompt-based LLM |       Yes |          No |               No |                 No |                No |          Low |
| RAG-based LLM    |       Yes |  No/Partial |          Partial |                 No |           Partial |      Partial |
| VulnChain        |       Yes |         Yes |              Yes |                Yes |               Yes |          Yes |

## Faut-il citer ?

Oui, absolument.

Chaque ligne importante du related work doit être soutenue par des références.

## Pièges à éviter

* Résumer article par article sans comparaison.
* Être injuste envers les travaux existants.
* Dire “aucun travail n’a fait cela” sans preuve.
* Citer des papiers sans expliquer leur lien avec ton travail.
* Mettre des références non vérifiées.

---

# 8. Problem Statement and Research Hypothesis

## Objectif

Cette section transforme ton intuition en problème scientifique.

Elle doit formaliser :

* le problème ;
* les entrées ;
* les sorties ;
* les hypothèses ;
* les questions de recherche.

## 8.1. Problem Statement

Tu peux formuler le problème ainsi :

> Given a software project represented as a set of internal modules and dependency relations, the goal is to detect vulnerabilities not only as local findings but also as security-relevant information flows that may propagate, be neutralized, or be amplified across the project dependency graph.

En français :

> Étant donné un projet logiciel composé de modules internes et de relations de dépendance, l’objectif est de détecter les vulnérabilités non seulement comme des observations locales, mais comme des flux d’information de sécurité susceptibles de se propager, d’être neutralisés ou d’être amplifiés dans le graphe de dépendances du projet.

## 8.2. Inputs

Définir clairement les entrées :

| Entrée                    | Description                                    |
| ------------------------- | ---------------------------------------------- |
| Project source code       | Projet Python, JavaScript ou TypeScript        |
| Internal dependency graph | Graphe construit à partir des imports/requires |
| LLM model                 | Modèle utilisé pour l’analyse                  |
| Prompt templates          | Prompts versionnés                             |
| Vulnerability taxonomy    | CWE, OWASP Top 25, ou catégories choisies      |
| Baselines                 | SAST, LLM direct, LLM sans graphe              |

## 8.3. Outputs

Définir les sorties :

| Sortie                     | Description                                        |
| -------------------------- | -------------------------------------------------- |
| Local vulnerability report | Vulnérabilités détectées localement                |
| Propagation path           | Chemin de modules traversés                        |
| Status                     | neutralized, propagated, amplified, not_applicable |
| Evidence                   | Code lines, explanation, dependency context        |
| Verification procedure     | Étapes pour vérifier la vulnérabilité              |
| Final report               | Rapport consolidé                                  |

## 8.4. Hypothèse centrale

Ton hypothèse peut être gardée, mais il faut la rendre testable.

Version scientifique :

> H1: Modeling vulnerability detection as a dependency-aware propagation problem improves the traceability and contextual precision of LLM-based source code vulnerability analysis compared with isolated file-level analysis.

Tu peux ajouter des sous-hypothèses :

| Hypothèse | Formulation                                                                         |
| --------- | ----------------------------------------------------------------------------------- |
| H1        | L’analyse avec graphe améliore la précision contextuelle                            |
| H2        | L’ordre topologique inverse réduit les erreurs de propagation                       |
| H3        | Les sorties structurées réduisent les erreurs d’interprétation                      |
| H4        | Le système multi-agent améliore la traçabilité par rapport à un prompt monolithique |

## 8.5. Research Questions

Très important pour un article scientifique.

Proposition :

```text
RQ1. How accurately does VulnChain detect source code vulnerabilities compared with SAST and LLM-based baselines?

RQ2. To what extent does dependency-aware analysis improve the detection of inter-module vulnerabilities?

RQ3. How reliable is the proposed vulnerability status classification: neutralized, propagated, amplified, and not_applicable?

RQ4. What is the impact of structured prompting and multi-agent decomposition on reproducibility and output validity?

RQ5. What are the main failure cases and limitations of VulnChain?
```

## Faut-il citer ?

Oui, mais moins que dans l’état de l’art.

Tu cites surtout :

* les travaux qui justifient le problème ;
* les limites des approches actuelles ;
* les fondements méthodologiques si tu utilises Design Science Research.

## Pièges à éviter

* Avoir une hypothèse trop philosophique mais non mesurable.
* Ne pas relier les hypothèses aux expériences.
* Ne pas définir les termes clés.
* Ne pas distinguer problème, hypothèse et contribution.

---

# 9. Proposed Approach: VulnChain

## Objectif

Présenter ton système sans encore entrer dans tous les détails expérimentaux.

Cette section répond à :

> Comment fonctionne VulnChain ?

## 9.1. Overview

Décrire l’idée générale :

1. Le projet est parsé.
2. Un graphe de dépendances internes est construit.
3. Les modules sont triés en ordre topologique inverse.
4. Chaque module est analysé avec le contexte de ses dépendances déjà analysées.
5. Un agent classe les vulnérabilités héritées.
6. Un rapport final consolide les chemins de propagation.

## Figure obligatoire

Oui, ici il faut une architecture.

### Figure 2 — Architecture globale de VulnChain

Elle doit contenir :

```text
Source Project
     ↓
Dependency Graph Builder
     ↓
Reverse Topological Scheduler
     ↓
Local Analyzer Agent
     ↓
Propagation Agent
     ↓
Status Classifier Agent
     ↓
Report Aggregator
     ↓
Final Vulnerability Report
```

## 9.2. Agent Roles

Présenter chaque agent.

| Agent                | Entrée               | Sortie                | Rôle                                               |
| -------------------- | -------------------- | --------------------- | -------------------------------------------------- |
| Graph Builder        | Code source          | Graphe de dépendances | Identifie les modules et dépendances               |
| Scheduler            | Graphe               | Ordre d’analyse       | Calcule l’ordre topologique inverse                |
| Local Analyzer       | Module               | Rapport local         | Détecte les vulnérabilités locales                 |
| Context Builder      | Rapports dépendances | Contexte structuré    | Prépare le prompt                                  |
| Propagation Analyzer | Module + contexte    | Statuts               | Détermine propagation/neutralisation/amplification |
| Validator            | JSON output          | Sortie validée        | Vérifie le schéma                                  |
| Aggregator           | Rapports validés     | Rapport final         | Produit la synthèse                                |

## 9.3. Vulnerability Status Model

Définir précisément les statuts.

| Statut         | Définition                                                                  |
| -------------- | --------------------------------------------------------------------------- |
| local          | Vulnérabilité détectée dans le module lui-même                              |
| propagated     | Vulnérabilité héritée d’une dépendance et toujours exploitable              |
| neutralized    | Vulnérabilité héritée mais neutralisée par validation, filtrage ou contrôle |
| amplified      | Vulnérabilité héritée dont l’impact augmente dans le module courant         |
| not_applicable | Vulnérabilité héritée mais non pertinente pour le module courant            |

## 9.4. Structured Output

Tu dois montrer que les LLMs ne renvoient pas du texte libre.

Exemple de schéma JSON :

```json
{
  "module": "controller.py",
  "local_vulnerabilities": [
    {
      "cwe": "CWE-89",
      "type": "SQL Injection",
      "severity": "high",
      "evidence": "user input reaches query builder",
      "line_range": [42, 51]
    }
  ],
  "inherited_vulnerabilities": [
    {
      "source_module": "repository.py",
      "status": "propagated",
      "reason": "input remains unsanitized before database query",
      "propagation_path": ["db.py", "repository.py", "controller.py"]
    }
  ]
}
```

Springer Nature ne demande pas ce schéma spécifiquement, mais sa politique de reproductibilité impose que les méthodes, données, code et protocoles soient décrits de manière permettant à d’autres chercheurs de reproduire ou de vérifier les résultats. ([Nature][2])

## Faut-il citer ?

Oui, pour :

* justifier les LLMs ;
* justifier les systèmes multi-agents ;
* justifier l’analyse statique ;
* justifier les graphes de dépendances ;
* justifier les sorties structurées si tu cites des travaux sur constrained decoding ou JSON-schema prompting.

Mais il ne faut pas citer pour expliquer ton propre pipeline, sauf si une partie vient directement d’un travail existant.

## Pièges à éviter

* Présenter VulnChain comme une boîte noire.
* Ne pas donner les entrées/sorties de chaque agent.
* Ne pas expliquer comment les agents communiquent.
* Ne pas expliquer comment les erreurs de sortie LLM sont gérées.
* Ne pas distinguer approche proposée et protocole expérimental.

---

# 10. Methodology

C’est la section la plus importante méthodologiquement. Springer recommande que la section Methods/Materials fournisse assez d’informations pour que le travail puisse être répliqué et reproduit. ([springer.com][1])

## Objectif

Expliquer exactement **comment la recherche a été conduite**.

Cette section ne doit pas seulement décrire le système. Elle doit décrire la démarche scientifique.

## Structure recommandée

### 10.1. Research Design

Dire quel type de recherche tu fais.

Pour ton thème, le meilleur cadrage est :

> Design Science Research + Experimental Evaluation

Pourquoi ?

Parce que tu construis un artefact : VulnChain.
Puis tu l’évalues expérimentalement.

Tu peux écrire :

> This study follows a design science research methodology. The artifact is VulnChain, a dependency-aware multi-agent LLM framework for source code vulnerability detection. The artifact is evaluated through controlled experiments on vulnerable code datasets and compared against static analysis and LLM-based baselines.

## 10.2. Artifact Design

Décrire ce qui est conçu :

* architecture multi-agent ;
* graphe de dépendances ;
* ordre topologique inverse ;
* prompts structurés ;
* schéma JSON ;
* agrégation des rapports.

## 10.3. Dataset Selection

Tu dois expliquer les datasets utilisés.

Exemples possibles selon disponibilité :

* projets open-source vulnérables ;
* datasets de vulnérabilités annotées ;
* CVE-linked commits ;
* Juliet Test Suite ;
* Devign ;
* Big-Vul ;
* ReVeal ;
* exemples synthétiques contrôlés ;
* projets Python/JS construits pour tester la propagation.

## Ce qu’il faut décrire

| Élément                 | À préciser                             |
| ----------------------- | -------------------------------------- |
| Nom du dataset          | Exemple : Juliet, Big-Vul              |
| Langages                | Python, JavaScript, TypeScript         |
| Taille                  | Nombre de projets, fichiers, fonctions |
| Types de vulnérabilités | CWE ciblés                             |
| Source des labels       | CVE, annotations, ground truth manuel  |
| Critères d’inclusion    | Projets avec dépendances internes      |
| Critères d’exclusion    | Projets sans structure modulaire       |
| Prétraitement           | Parsing, nettoyage, extraction         |

## Faut-il citer ?

Oui.
Chaque dataset doit être cité.
Chaque outil externe aussi.

## Pièges à éviter

* Utiliser un dataset sans expliquer pourquoi.
* Mélanger données d’entraînement et données de test.
* Ne pas dire comment les labels ont été vérifiés.
* Ne pas expliquer si les vulnérabilités sont réelles ou synthétiques.
* Ne pas préciser les langages supportés.

---

## 10.4. Dependency Graph Construction

Décrire précisément comment le graphe est construit.

### À dire

* Pour Python : extraction des `import`, `from ... import ...`.
* Pour JavaScript/TypeScript : extraction des `import`, `require`, exports.
* Les dépendances externes sont exclues ou marquées comme hors périmètre.
* Les cycles sont détectés.
* Les modules sont représentés comme des nœuds.
* Les relations internes sont représentées comme des arêtes.

### Image recommandée

**Figure 3 — Construction du graphe de dépendances**

Elle peut montrer :

```text
Source files → AST parser → Import extraction → Internal dependency graph
```

### Pseudo-code recommandé

Oui, très utile.

```text
Algorithm 1: Dependency-Aware Analysis Scheduling

Input: Project P with modules M
Output: Ordered list of modules L

1. G ← BuildDependencyGraph(P)
2. SCC ← DetectCycles(G)
3. G' ← CollapseStronglyConnectedComponents(G)
4. L ← ReverseTopologicalSort(G')
5. return L
```

## Faut-il citer ?

Tu cites si tu utilises une méthode connue, un parser, une librairie ou une théorie spécifique.
Tu n’as pas besoin de citer pour ton propre pseudo-code s’il est original.

## Pièges à éviter

* Ignorer les cycles.
* Ne pas dire ce qu’on fait avec les dépendances externes.
* Ne pas expliquer les imports dynamiques.
* Ne pas préciser la granularité : fichier, module, fonction.

---

## 10.5. LLM Configuration

Cette partie est indispensable pour la reproductibilité.

Tu dois préciser :

| Élément           | Exemple                                       |
| ----------------- | --------------------------------------------- |
| Modèle            | GPT-x, Llama, CodeLlama, DeepSeek-Coder, etc. |
| Version           | Date ou version exacte                        |
| Température       | 0                                             |
| Top-p             | 1 ou valeur fixée                             |
| Max tokens        | Valeur utilisée                               |
| Prompt version    | v1.0, v1.1                                    |
| Nombre de retries | Exemple : 3                                   |
| JSON schema       | Oui                                           |
| Seed              | Si disponible                                 |
| Date d’exécution  | Important si API externe                      |

Springer Nature insiste sur le fait que les données, le code, les protocoles et matériaux doivent être disponibles ou documentés pour permettre la vérification et la réutilisation. ([Nature][2])

## Faut-il citer ?

Pas forcément pour tes paramètres.
Mais si tu justifies le choix de température 0, JSON strict, prompts structurés ou agents, il faut citer des travaux.

## Pièges à éviter

* Ne pas donner la version du modèle.
* Ne pas dire si les résultats sont stables.
* Ne pas documenter les prompts.
* Modifier les prompts pendant l’expérience sans le signaler.
* Ne pas garder les sorties brutes.

---

## 10.6. Prompting Protocol

Tu dois présenter les prompts comme une partie de la méthode.

### À inclure

* prompt système ;
* prompt de l’agent local ;
* prompt de l’agent de propagation ;
* prompt du validateur ;
* schéma de sortie ;
* exemples de contexte injecté ;
* politique de retry.

### Exemple de description

> Each agent receives a role-specific prompt and produces a JSON object conforming to a predefined schema. If the output fails schema validation, the same input is resubmitted with an error-aware correction prompt. After three failed attempts, the module is marked as unresolved and logged for manual inspection.

## Faut-il mettre les prompts complets dans l’article ?

Pas forcément dans le corps principal si c’est trop long.

Meilleure pratique :

* dans le corps : expliquer le protocole ;
* en annexe : donner les prompts complets ;
* dans le dépôt GitHub : fournir les fichiers de prompts versionnés.

## Faut-il citer ?

Oui si tu affirmes que le structured prompting ou les sorties contraintes améliorent la stabilité.

## Pièges à éviter

* Cacher les prompts.
* Donner seulement des exemples incomplets.
* Ne pas versionner les prompts.
* Ne pas préciser comment les erreurs sont traitées.

---

## 10.7. Baselines

Tu dois comparer VulnChain avec des méthodes de référence.

### Baselines recommandées

| Baseline                | Description                                                       |
| ----------------------- | ----------------------------------------------------------------- |
| SAST baseline           | Semgrep, Bandit, ESLint security plugins, etc.                    |
| LLM direct file-level   | Chaque fichier est analysé isolément                              |
| LLM whole-project naive | Le projet est donné au LLM sans graphe structuré                  |
| LLM + RAG               | Le contexte est récupéré mais sans propagation explicite          |
| VulnChain ablated       | VulnChain sans propagation, sans agent, ou sans ordre topologique |

## Pourquoi c’est important ?

Sans baseline, tu ne peux pas prouver que VulnChain apporte quelque chose.

## Faut-il citer ?

Oui, pour les outils, méthodes et benchmarks.

## Pièges à éviter

* Comparer VulnChain seulement avec un outil faible.
* Ne pas expliquer la configuration des baselines.
* Ne pas faire d’ablation study.
* Ne pas comparer à une version simplifiée de ton propre système.

---

## 10.8. Evaluation Metrics

Tu dois choisir des métriques adaptées.

### Métriques classiques

| Métrique            | Rôle                                                       |
| ------------------- | ---------------------------------------------------------- |
| Precision           | Parmi les vulnérabilités détectées, combien sont correctes |
| Recall              | Parmi les vraies vulnérabilités, combien sont détectées    |
| F1-score            | Équilibre précision/rappel                                 |
| False Positive Rate | Taux de fausses alertes                                    |
| False Negative Rate | Vulnérabilités manquées                                    |
| Accuracy            | À utiliser avec prudence si classes déséquilibrées         |

### Métriques spécifiques à VulnChain

| Métrique                       | Rôle                                                         |
| ------------------------------ | ------------------------------------------------------------ |
| Propagation Path Accuracy      | Le chemin de propagation est-il correct ?                    |
| Status Classification Accuracy | Le statut neutralized/propagated/amplified est-il correct ?  |
| JSON Validity Rate             | Pourcentage de sorties valides                               |
| Reproducibility Rate           | Stabilité des sorties entre plusieurs runs                   |
| Context Usefulness Score       | Impact du contexte injecté                                   |
| Explanation Quality            | Qualité des explications, évaluée manuellement ou par grille |

## Faut-il citer ?

Oui pour les métriques standards si tu relies à des benchmarks.
Pour tes métriques originales, tu dois les définir toi-même très clairement.

## Pièges à éviter

* Utiliser seulement l’accuracy.
* Ne pas gérer les classes déséquilibrées.
* Ne pas séparer vulnérabilité locale et vulnérabilité propagée.
* Ne pas évaluer la qualité des chemins de propagation.
* Ne pas évaluer la validité JSON.

---

## 10.9. Experimental Procedure

Décrire étape par étape comment l’expérience est exécutée.

Exemple :

```text
1. Select vulnerable projects and ground-truth labels.
2. Build the internal dependency graph for each project.
3. Run each baseline under fixed configuration.
4. Run VulnChain with the same input projects.
5. Validate all JSON outputs.
6. Match predicted vulnerabilities against ground truth.
7. Compute detection metrics.
8. Compute propagation-specific metrics.
9. Perform ablation studies.
10. Analyze failure cases.
```

## Faut-il citer ?

Pas nécessaire pour tes propres étapes, mais il faut citer les outils et datasets utilisés.

## Pièges à éviter

* Ne pas dire combien de fois chaque expérience est répétée.
* Ne pas dire comment les résultats LLM instables sont gérés.
* Ne pas dire comment les erreurs sont comptabilisées.
* Ne pas dire comment les prédictions sont comparées au ground truth.

---

# 11. Experimental Setup

## Objectif

Cette section décrit l’environnement expérimental.

Elle est souvent séparée de la méthodologie pour plus de clarté.

## À inclure

| Élément        | Exemple                               |
| -------------- | ------------------------------------- |
| Hardware       | CPU, RAM, GPU si local                |
| Software       | Python version, Node version          |
| OS             | Ubuntu, macOS, etc.                   |
| LLM API/local  | API ou modèle local                   |
| Libraries      | tree-sitter, networkx, pydantic, etc. |
| Datasets       | Nom, version, taille                  |
| SAST tools     | Version exacte                        |
| Execution date | Important pour API LLM                |

## Image ou tableau ?

Oui, un tableau est recommandé.

### Tableau recommandé

**Table 1 — Experimental configuration**

| Component             | Configuration                                    |
| --------------------- | ------------------------------------------------ |
| Programming languages | Python, JavaScript, TypeScript                   |
| LLM                   | Nom + version                                    |
| Temperature           | 0                                                |
| Dataset               | Nom + version                                    |
| SAST baseline         | Nom + version                                    |
| Graph library         | Nom + version                                    |
| Evaluation metrics    | Precision, Recall, F1, Propagation Path Accuracy |

## Faut-il citer ?

Oui pour les datasets et outils externes.
Non pour ton environnement local.

## Pièges à éviter

* Donner des résultats sans environnement.
* Ne pas préciser les versions.
* Ne pas permettre la reproduction.

---

# 12. Results

## Objectif

Présenter ce que tu as observé, sans interprétation excessive.

Springer Nature recommande que la section Results présente simplement ce qui a été trouvé, sans discuter les implications ; les résultats doivent être organisés logiquement, souvent par importance, et il ne faut pas dupliquer les mêmes données dans les tableaux, figures et texte. ([springernature.com][4])

## Structure recommandée

### 12.1. RQ1 — Overall Vulnerability Detection Performance

Présenter un tableau :

| Approach          | Precision | Recall |  F1 | False Positives |
| ----------------- | --------: | -----: | --: | --------------: |
| SAST              |       ... |    ... | ... |             ... |
| LLM file-level    |       ... |    ... | ... |             ... |
| LLM project-level |       ... |    ... | ... |             ... |
| VulnChain         |       ... |    ... | ... |             ... |

### 12.2. RQ2 — Inter-Module Vulnerability Detection

Présenter les résultats sur les vulnérabilités qui traversent plusieurs modules.

### 12.3. RQ3 — Propagation Status Classification

Présenter une matrice de confusion :

| True / Predicted | neutralized | propagated | amplified | not_applicable |
| ---------------- | ----------: | ---------: | --------: | -------------: |
| neutralized      |         ... |        ... |       ... |            ... |
| propagated       |         ... |        ... |       ... |            ... |
| amplified        |         ... |        ... |       ... |            ... |
| not_applicable   |         ... |        ... |       ... |            ... |

### 12.4. RQ4 — Ablation Study

Comparer :

| Variant              | Description                       |
| -------------------- | --------------------------------- |
| VulnChain-full       | Tous les composants               |
| No dependency graph  | Analyse sans graphe               |
| No propagation agent | Pas de classification des statuts |
| No structured JSON   | Sortie libre                      |
| No reverse order     | Analyse dans l’ordre arbitraire   |

### 12.5. RQ5 — Failure Cases

Présenter les cas où VulnChain échoue :

* imports dynamiques ;
* dépendances circulaires ;
* code très obfusqué ;
* vulnérabilités nécessitant exécution dynamique ;
* mauvaise interprétation du contexte ;
* hallucination malgré JSON ;
* confusion entre neutralisation et propagation.

## Faut-il citer ?

Dans les résultats, on cite peu.
On cite seulement :

* les datasets ;
* les outils ;
* éventuellement les baselines.

Il ne faut pas utiliser les citations pour expliquer les résultats. L’interprétation vient dans la discussion.

## Images recommandées

Oui :

| Figure/Table                  | Utilité               |
| ----------------------------- | --------------------- |
| Table des métriques           | Comparaison globale   |
| Bar chart F1-score            | Comparaison visuelle  |
| Matrice de confusion          | Statuts               |
| Diagramme de propagation réel | Exemple qualitatif    |
| Courbe coût/temps             | Analyse efficacité    |
| Ablation chart                | Impact des composants |

## Pièges à éviter

* Interpréter trop tôt.
* Répéter toutes les valeurs du tableau dans le texte.
* Montrer seulement les bons résultats.
* Cacher les échecs.
* Ne pas relier les résultats aux RQ.

---

# 13. Discussion

## Objectif

Interpréter les résultats.

Ici, tu expliques :

* pourquoi VulnChain marche ;
* pourquoi il échoue parfois ;
* ce que les résultats signifient scientifiquement ;
* comment ils répondent aux hypothèses.

## Structure recommandée

### 13.1. Answer to Research Questions

Reprendre chaque RQ et répondre clairement.

Exemple :

```text
RQ1. VulnChain improves recall compared with file-level LLM analysis, suggesting that dependency-aware context helps detect vulnerabilities missed by local analysis.
```

### 13.2. Interpretation of Dependency-Aware Analysis

Discuter l’idée centrale :

> L’ajout du graphe de dépendances donne au LLM un contexte qu’il ne doit plus deviner.

C’est un point fondamental.

### 13.3. Interpretation of Multi-Agent Design

Expliquer pourquoi plusieurs agents peuvent aider :

* séparation des tâches ;
* meilleure contrôlabilité ;
* validation intermédiaire ;
* réduction de la complexité d’un prompt unique.

### 13.4. Practical Implications

Dire comment VulnChain pourrait être utilisé :

* audit de code ;
* CI/CD ;
* revue de sécurité ;
* priorisation des vulnérabilités ;
* génération de rapports explicables.

### 13.5. Scientific Implications

Dire ce que ton travail apporte à la recherche :

* nouvelle formulation du problème ;
* vulnérabilité comme trajectoire ;
* statut explicite de propagation ;
* pont entre analyse statique et raisonnement LLM.

## Faut-il citer ?

Oui, mais de manière ciblée.

Tu cites quand tu compares tes résultats aux travaux existants.

## Pièges à éviter

* Répéter les résultats sans interprétation.
* Surinterpréter les chiffres.
* Dire que VulnChain remplace les SAST.
* Ignorer les limites.
* Ne pas revenir aux hypothèses.

---

# 14. Threats to Validity

Cette section est très importante dans un article sérieux en informatique expérimentale.

## Objectif

Reconnaître honnêtement les limites de ton étude.

## Structure recommandée

### 14.1. Internal Validity

Questions :

* Les résultats viennent-ils vraiment de VulnChain ?
* Les prompts ont-ils favorisé ton système ?
* Les labels sont-ils fiables ?
* Les baselines sont-elles bien configurées ?

### 14.2. External Validity

Questions :

* Les résultats se généralisent-ils à d’autres langages ?
* À d’autres types de projets ?
* À d’autres LLMs ?
* À de grands projets industriels ?

### 14.3. Construct Validity

Questions :

* Les métriques mesurent-elles vraiment ce que tu veux mesurer ?
* La “propagation” est-elle correctement définie ?
* Les statuts sont-ils suffisamment objectifs ?

### 14.4. Reproducibility Threats

Questions :

* L’API LLM peut changer.
* Les résultats peuvent varier.
* Les modèles propriétaires ne sont pas toujours reproductibles.
* Les prompts doivent être archivés.

## Faut-il citer ?

Oui si tu fais référence à des problèmes connus des LLMs : variabilité, hallucination, reproductibilité, prompt sensitivity.

## Pièges à éviter

* Mettre une section trop courte.
* Minimiser les limites.
* Dire “aucune menace à la validité”.
* Ne pas expliquer comment tu réduis les risques.

---

# 15. Conclusion and Future Work

## Objectif

Conclure sans ajouter de nouveaux résultats.

## Structure recommandée

### 15.1. Rappel du problème

Rappeler que la détection de vulnérabilités reste souvent trop locale.

### 15.2. Rappel de la contribution

Dire que VulnChain propose une approche :

* multi-agent ;
* dependency-aware ;
* propagation-aware ;
* structurée ;
* traçable.

### 15.3. Résultats principaux

Résumer les résultats les plus importants, idéalement avec chiffres.

### 15.4. Limites

Mentionner brièvement les limites principales.

### 15.5. Travaux futurs

Exemples :

* prise en charge des dépendances externes ;
* extension à Java, Go, PHP ;
* intégration CI/CD ;
* génération de patchs ;
* couplage avec fuzzing ;
* validation humaine assistée ;
* benchmark public de vulnérabilités inter-modulaires.

## Faut-il citer ?

Très peu.
La conclusion ne doit pas introduire de nouveaux travaux.

## Pièges à éviter

* Ajouter une nouvelle idée non discutée avant.
* Répéter tout l’article.
* Faire une conclusion trop promotionnelle.
* Oublier les limites.

---

# 16. Declarations

Springer Nature demande généralement une section **Declarations** avant la liste des références, avec des éléments comme financement, conflits d’intérêts, approbation éthique, consentement, disponibilité des données/code et contributions des auteurs. ([Springer][5])

## Sous-sections possibles

```latex
\section*{Declarations}

\subsection*{Funding}
No funding was received for this study.

\subsection*{Competing interests}
The authors declare no competing interests.

\subsection*{Ethics approval}
Not applicable.

\subsection*{Data availability}
The datasets used in this study are publicly available at ...

\subsection*{Code availability}
The source code of VulnChain is available at ...

\subsection*{Author contributions}
Author A designed the methodology...
```

## Faut-il citer ?

Non, généralement pas.

## Pièges à éviter

* Oublier cette section.
* Dire “data available” sans lien ou sans condition d’accès.
* Ne pas déclarer les conflits d’intérêts.
* Ne pas préciser le code si l’article repose sur un artefact logiciel.

---

# 17. Data Availability et Code Availability

Springer Nature exige que les articles originaux incluent une déclaration de disponibilité des données, expliquant quelles données sont disponibles, où elles se trouvent et sous quelles conditions d’accès. ([springernature.com][6])

## Pour ton article

Tu dois prévoir :

### Data Availability

```text
The datasets used and/or analyzed during the current study are available in the following repositories: ...
```

Si certains datasets ne peuvent pas être partagés :

```text
Some datasets are not publicly available due to licensing restrictions but are available from the corresponding author upon reasonable request.
```

### Code Availability

```text
The implementation of VulnChain, including prompt templates, JSON schemas, evaluation scripts, and configuration files, is available at ...
```

## Ce qu’il faut partager idéalement

| Élément               | À partager          |
| --------------------- | ------------------- |
| Code source VulnChain | Oui                 |
| Prompts               | Oui                 |
| JSON schemas          | Oui                 |
| Scripts d’évaluation  | Oui                 |
| Configuration LLM     | Oui                 |
| Résultats bruts       | Oui                 |
| Logs anonymisés       | Si possible         |
| Dataset complet       | Si licence autorise |

## Pièges à éviter

* Partager seulement le code mais pas les prompts.
* Partager seulement les résultats finaux.
* Ne pas documenter comment reproduire les expériences.
* Oublier les versions.

---

# 18. References

## Objectif

Lister toutes les sources citées.

## Bonnes pratiques

* Utiliser le style bibliographique demandé par la revue.
* Vérifier chaque DOI.
* Ne citer que les travaux réellement lus.
* Éviter les références décoratives.
* Utiliser des références récentes, surtout pour les LLMs.
* Garder quelques références fondamentales pour l’analyse statique et la sécurité logicielle.

## Faut-il citer partout ?

Non.

Mais il faut citer chaque fois que tu :

* présentes un travail existant ;
* affirmes une limite connue ;
* utilises un dataset ;
* utilises une métrique ou protocole standard ;
* reprends une idée d’un autre auteur ;
* compares ton système à une approche existante.

Il ne faut pas citer :

* tes propres résultats ;
* tes propres définitions originales, si elles sont clairement présentées comme telles ;
* les transitions logiques ;
* les descriptions internes de ton système, sauf si elles dérivent d’un travail existant.

---

# 19. Appendices / Supplementary Material

Springer Nature accepte souvent des informations supplémentaires quand elles sont utiles mais trop longues pour le corps principal. Pour certains journaux Nature, les figures et tableaux doivent être présents avec légendes dans le fichier de l’article lors du premier examen, et chaque élément doit être discuté dans le texte principal. ([Nature][7])

## À mettre en annexe

Pour VulnChain, tu peux mettre :

* prompts complets ;
* schémas JSON complets ;
* exemples de rapports ;
* détails des datasets ;
* paramètres complets ;
* résultats supplémentaires ;
* cas d’échec ;
* extraits de code vulnérable ;
* instructions de reproduction.

## Pièges à éviter

* Mettre en annexe des éléments indispensables à la compréhension.
* Ne pas référencer les annexes dans le texte.
* Mettre des résultats importants uniquement en supplément.

---

# 20. Plan détaillé final adapté à ton article

Voici un plan directement exploitable.

```latex
\title{VulnChain: A Multi-Agent LLM-Based Framework for Dependency-Aware Source Code Vulnerability Detection}

\begin{abstract}
Contexte, problème, gap, approche proposée, méthode d’évaluation, résultats principaux, impact.
\end{abstract}

\keywords{Large Language Models, Multi-Agent Systems, Source Code Vulnerability Detection, Static Analysis, Dependency Graph, Software Security}

\section{Introduction}
\subsection{Context and Motivation}
Présenter l’importance de la détection de vulnérabilités dans le code source.

\subsection{Limitations of Existing Approaches}
Montrer que les approches locales ne capturent pas toujours les vulnérabilités inter-modulaires.

\subsection{Research Gap}
Formuler le manque : absence d’un modèle explicite de propagation de vulnérabilités dans les graphes de dépendances internes.

\subsection{Proposed Solution}
Introduire VulnChain.

\subsection{Contributions}
Lister 4 à 5 contributions.

\subsection{Paper Organization}
Présenter l’organisation de l’article.

\section{Background and Motivation}
\subsection{Source Code Vulnerability Detection}
Définir les vulnérabilités logicielles et les familles CWE ciblées.

\subsection{Static Analysis and Its Limits}
Présenter SAST et ses limites.

\subsection{LLMs for Code Security}
Présenter l’apport et les limites des LLMs.

\subsection{Dependency Graphs}
Définir module, dépendance, graphe, propagation.

\subsection{Multi-Agent Reasoning}
Expliquer pourquoi une architecture multi-agent est pertinente.

\section{Related Work}
\subsection{Rule-Based Static Analysis}
Comparer les outils classiques.

\subsection{Deep Learning-Based Vulnerability Detection}
Présenter les approches DL.

\subsection{LLM-Based Vulnerability Detection}
Présenter les approches LLM.

\subsection{Graph-Based Program Security Analysis}
Présenter les approches graph-based.

\subsection{Positioning of VulnChain}
Tableau comparatif.

\section{Problem Statement and Research Hypotheses}
\subsection{Problem Definition}
Définir formellement le problème.

\subsection{Central Hypothesis}
Présenter l’hypothèse centrale.

\subsection{Research Questions}
RQ1 à RQ5.

\subsection{Scope and Exclusions}
Dire ce que VulnChain fait et ne fait pas.

\section{Proposed Approach: VulnChain}
\subsection{Overview}
Vue générale du pipeline.

\subsection{Dependency Graph Construction}
Construction du graphe.

\subsection{Reverse Topological Analysis}
Justification de l’ordre d’analyse.

\subsection{Multi-Agent Architecture}
Décrire les agents.

\subsection{Structured Vulnerability Reports}
Présenter le format JSON.

\subsection{Propagation Status Model}
Définir local, propagated, neutralized, amplified, not_applicable.

\subsection{Final Report Generation}
Expliquer le rapport final.

\section{Methodology}
\subsection{Research Design}
Design Science Research + évaluation expérimentale.

\subsection{Datasets}
Décrire les datasets.

\subsection{Baselines}
Décrire SAST, LLM file-level, LLM project-level, ablations.

\subsection{LLM Configuration}
Modèle, version, température, prompts, retries.

\subsection{Prompting Protocol}
Décrire les prompts et la validation JSON.

\subsection{Evaluation Metrics}
Precision, Recall, F1, Path Accuracy, Status Accuracy, JSON Validity Rate.

\subsection{Experimental Procedure}
Décrire les étapes expérimentales.

\section{Experimental Setup}
\subsection{Implementation Details}
Langages, librairies, environnement.

\subsection{Hardware and Software Configuration}
Tableau de configuration.

\subsection{Reproducibility Package}
Code, prompts, données, scripts.

\section{Results}
\subsection{RQ1: Vulnerability Detection Performance}
Résultats globaux.

\subsection{RQ2: Inter-Module Vulnerability Detection}
Résultats sur vulnérabilités propagées.

\subsection{RQ3: Propagation Status Classification}
Matrice de confusion.

\subsection{RQ4: Ablation Study}
Impact des composants.

\subsection{RQ5: Failure Case Analysis}
Analyse des échecs.

\section{Discussion}
\subsection{Interpretation of Findings}
Interpréter les résultats.

\subsection{Impact of Dependency-Aware Context}
Discuter le rôle du graphe.

\subsection{Impact of Multi-Agent Decomposition}
Discuter le rôle des agents.

\subsection{Practical Implications}
Utilisation en audit, CI/CD, revue de code.

\subsection{Comparison with Existing Work}
Comparer aux travaux existants.

\section{Threats to Validity}
\subsection{Internal Validity}
Biais expérimentaux.

\subsection{External Validity}
Généralisation.

\subsection{Construct Validity}
Validité des métriques.

\subsection{Reproducibility Threats}
Instabilité LLM, versions, prompts.

\section{Conclusion and Future Work}
Résumé, résultats, limites, extensions futures.

\section*{Declarations}
Funding, competing interests, ethics approval, author contributions.

\section*{Data Availability}
Disponibilité des datasets.

\section*{Code Availability}
Disponibilité du code, prompts, scripts.

\bibliography{references}
```

---

# 21. Les figures et tableaux à prévoir

| Élément                               | Section             | Obligatoire ? | Rôle                                                     |
| ------------------------------------- | ------------------- | ------------: | -------------------------------------------------------- |
| Figure 1 : motivation                 | Background          |           Oui | Montrer une vulnérabilité qui traverse plusieurs modules |
| Figure 2 : architecture VulnChain     | Proposed Approach   |           Oui | Expliquer le pipeline                                    |
| Figure 3 : graphe de dépendances      | Proposed Approach   |           Oui | Montrer l’analyse bottom-up                              |
| Algorithm 1 : scheduling              | Methodology         |    Recommandé | Formaliser l’ordre topologique inverse                   |
| Table 1 : comparaison related work    | Related Work        |           Oui | Positionner VulnChain                                    |
| Table 2 : agents                      | Proposed Approach   |           Oui | Clarifier les responsabilités                            |
| Table 3 : configuration expérimentale | Experimental Setup  |           Oui | Reproductibilité                                         |
| Table 4 : résultats globaux           | Results             |           Oui | Comparaison principale                                   |
| Figure 4 : F1-score par méthode       | Results             |    Recommandé | Visualisation                                            |
| Figure 5 : matrice de confusion       | Results             |    Recommandé | Évaluer les statuts                                      |
| Table 5 : ablation study              | Results             |           Oui | Prouver l’impact des composants                          |
| Table 6 : menaces à la validité       | Threats to Validity |    Recommandé | Montrer la rigueur                                       |

---

# 22. Erreurs majeures à éviter

Les plus grands pièges pour ton étudiant sont :

1. **Confondre description technique et méthodologie scientifique.**
   Décrire VulnChain ne suffit pas. Il faut expliquer comment l’hypothèse est testée.

2. **Ne pas avoir de baseline.**
   Sans comparaison, il n’y a pas de preuve scientifique.

3. **Ne pas avoir de métriques spécifiques à la propagation.**
   Si ton originalité est la propagation, tu dois l’évaluer directement.

4. **Utiliser les LLMs sans protocole reproductible.**
   Il faut versionner prompts, paramètres, modèles et sorties.

5. **Ne pas formaliser les statuts.**
   “Neutralized”, “propagated” et “amplified” doivent avoir des définitions non ambiguës.

6. **Trop citer dans la partie système et pas assez dans l’introduction/related work.**
   Les citations servent surtout à situer ton travail et justifier les choix.

7. **Faire une conclusion trop ambitieuse.**
   Il faut dire ce qui est démontré, pas ce qu’on espère.

8. **Oublier Data Availability et Code Availability.**
   Pour Springer Nature, la transparence des données, du code et des protocoles est un point central. ([Nature][2])

---

# 23. Recommandation finale

Pour ton thème, le cœur scientifique de l’article doit être :

> **La vulnérabilité n’est pas seulement détectée localement ; elle est suivie comme une trajectoire dans le graphe de dépendances internes du projet.**

Donc l’article doit constamment revenir à cette idée :

* dans l’introduction : c’est le problème ;
* dans l’hypothèse : c’est la proposition scientifique ;
* dans VulnChain : c’est l’architecture ;
* dans la méthodologie : c’est ce qu’on teste ;
* dans les résultats : c’est ce qu’on mesure ;
* dans la discussion : c’est ce qu’on interprète ;
* dans la conclusion : c’est la contribution principale.

[1]: https://www.springer.com/de/authors-editors/authorandreviewertutorials/writing-a-journal-manuscript/author-academy/10534936?srsltid=AfmBOor5iLJTy6KwJPzImP8bYsZUmwaLg0F47EcX6B24HhPzPmLXbc2A&utm_source=chatgpt.com "Structuring your manuscript | Springer — International Publisher"
[2]: https://www.nature.com/nature-portfolio/editorial-policies/reporting-standards?utm_source=chatgpt.com "Reporting standards and availability of data, materials ..."
[3]: https://www.springernature.com/gp/authors/campaigns/writing-a-manuscript/titles-abstracts-keywords?utm_source=chatgpt.com "Titles, Abstracts & Keywords | Publish your research"
[4]: https://www.springernature.com/gp/authors/campaigns/writing-a-manuscript/results?utm_source=chatgpt.com "Results | Publish your research | Springer Nature"
[5]: https://link.springer.com/brands/springer/journal-policies?utm_source=chatgpt.com "Journal policies - Springer Nature"
[6]: https://www.springernature.com/gp/authors/research-data-policy?utm_source=chatgpt.com "Research data policy | Publish your research - Springer Nature"
[7]: https://www.nature.com/sdata/submission-guidelines?utm_source=chatgpt.com "Submission Guidelines | Scientific Data"
