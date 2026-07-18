# Index cartographique des articles — VulnChain

Ce fichier sert de carte de navigation pour les 28 articles du dossier `related work`.
Les articles sont classés du plus pertinent au moins pertinent pour VulnChain.

Fichiers principaux :
- Bibliographie BibTeX : [related_work.bib](related_work.bib)
- PDF : [papers/](papers/)
- Fiches de lecture : [fiches_de_lecture/](fiches_de_lecture/)

## Lecture rapide

| Groupe | Articles | Rôle pour VulnChain |
|---|---:|---|
| Noyau direct de VulnChain | 01, 02, 03, 04, 05, 06, 09, 10, 11, 18 | Graphes de code, inter-procedural reasoning, repository-level evaluation, impact propagation, LLM agents. |
| Fiabilité et limites des détecteurs | 07, 08, 12, 14, 15, 16, 21 | Justifie pourquoi une simple détection function-level ou un simple appel LLM ne suffit pas. |
| Datasets et baselines historiques | 13, 19, 20, 22, 23 | Donne le contexte expérimental : GNN, slices, line-level prediction, datasets classiques. |
| Multi-agent et dependency reasoning | 17, 24, 25, 26, 27 | Positionne VulnChain dans les architectures agentiques et les graphes de dépendances. |
| Référence secondaire | 28 | Utile pour prompt engineering, mais moins centrale pour le raisonnement par graphe et propagation. |

## Axes scientifiques

| Axe | Articles clés | Ce que l'axe apporte |
|---|---|---|
| Code graphs, CPG et graph-guided LLM | 01, 06, 11, 13 | Montre comment représenter le code par graphes et extraire du contexte utile avant l'analyse LLM. |
| Static analysis augmentée par LLM | 02, 10, 21, 26 | Positionne les LLM comme orchestrateurs ou compléments d'outils déterministes. |
| Inter-procedural et repository-level vulnerability detection | 03, 04, 05, 09 | Justifie l'analyse au-delà de la fonction isolée. |
| Benchmarks, datasets et robustesse | 07, 08, 12, 14, 15, 19, 20, 22, 23 | Sert à construire l'état de l'art expérimental et les limites des modèles existants. |
| Multi-agent systems | 10, 17, 24, 25, 26, 27 | Sert à justifier l'orchestration d'agents spécialisés dans VulnChain. |
| Propagation d'impact | 18, 25 | Sert à connecter VulnChain à la logique d'impact propagation sur graphes de dépendances. |

## Carte conceptuelle

```mermaid
flowchart TD
    VC[VulnChain]

    VC --> A[Graph-guided code analysis]
    VC --> B[Repository-level reasoning]
    VC --> C[LLM multi-agent orchestration]
    VC --> D[Bottom-up impact propagation]
    VC --> E[Evaluation and reliability]

    A --> A1[CPG and slicing: 01, 06]
    A --> A2[Dataflow analysis: 11]
    A --> A3[Graph neural baselines: 13]

    B --> B1[Inter-procedural limits: 03]
    B --> B2[Repository datasets: 05]
    B --> B3[Repository benchmarks: 04, 09]

    C --> C1[Multi-agent static analysis: 10]
    C --> C2[Multi-agent surveys: 24]
    C --> C3[Retrieval agents: 17, 25]

    D --> D1[Supply-chain propagation: 18]
    D --> D2[Dependency reasoning: 25]

    E --> E1[LLM reliability: 08]
    E --> E2[Code model benchmarks: 07]
    E --> E3[ML limits: 12, 14, 15]
```

## Cartographie détaillée

| Rang | Clé BibTeX | Année | Article | Venue / statut | Axe principal | Pertinence | Utilité pour VulnChain | PDF | Fiche |
|---:|---|---:|---|---|---|---|---|---|---|
| 01 | `lekssays2025llmxcpg` | 2025 | LLMxCPG: Context-Aware Vulnerability Detection Through Code Property Graph-Guided Large Language Models | USENIX Security 25 | CPG-guided LLM, slicing, vulnerability detection | Très forte | Référence directe pour combiner Code Property Graph, extraction de contexte et LLM. | [PDF](papers/01_2025_LLMxCPG_Context-Aware_Vulnerability_Detection_Through_Code_Property_Graph-Guided_Large_Language_Models.pdf) | [Fiche](fiches_de_lecture/01_2025_LLMxCPG_Context-Aware_Vulnerability_Detection_Through_Code_Property_Graph-Guided_Large_Language_Models.md) |
| 02 | `li2025iris` | 2025 | LLM-Assisted Static Analysis for Detecting Security Vulnerabilities | ICLR 2025 | LLM-assisted static analysis | Très forte | Montre comment un LLM peut produire des spécifications exploitables par une analyse statique. | [PDF](papers/02_2025_LLM-Assisted_Static_Analysis_for_Detecting_Security_Vulnerabilities.pdf) | [Fiche](fiches_de_lecture/02_2025_LLM-Assisted_Static_Analysis_for_Detecting_Security_Vulnerabilities.md) |
| 03 | `li2024interpvd` | 2024 | On the Effectiveness of Function-Level Vulnerability Detectors for Inter-Procedural Vulnerabilities | ICSE 2024 | Inter-procedural vulnerability detection | Très forte | Justifie le besoin central de VulnChain : dépasser l'analyse function-level. | [PDF](papers/03_2024_On_the_Effectiveness_of_Function-Level_Vulnerability_Detectors_for_Inter-Procedural_Vulnerabilities.pdf) | [Fiche](fiches_de_lecture/03_2024_On_the_Effectiveness_of_Function-Level_Vulnerability_Detectors_for_Inter-Procedural_Vulnerabilities.md) |
| 04 | `yildiz2025jitvul` | 2025 | Benchmarking LLMs and LLM-Based Agents in Practical Vulnerability Detection for Code Repositories | ACL 2025 | LLM agents, repository-level benchmark | Très forte | Référence directe pour évaluer des LLM agents sur des repositories réels. | [PDF](papers/04_2025_Benchmarking_LLMs_and_LLM-Based_Agents_in_Practical_Vulnerability_Detection_for_Code_Repositories.pdf) | [Fiche](fiches_de_lecture/04_2025_Benchmarking_LLMs_and_LLM-Based_Agents_in_Practical_Vulnerability_Detection_for_Code_Repositories.md) |
| 05 | `wang2024reposvul` | 2024 | ReposVul: A Repository-Level High-Quality Vulnerability Dataset | ICSE Companion 2024 | Repository-level dataset | Très forte | Donne un cadre dataset pour tester des détecteurs à granularité repository-level. | [PDF](papers/05_2024_ReposVul_A_Repository-Level_High-Quality_Vulnerability_Dataset.pdf) | [Fiche](fiches_de_lecture/05_2024_ReposVul_A_Repository-Level_High-Quality_Vulnerability_Dataset.md) |
| 06 | `lu2024grace` | 2024 | GRACE: Empowering LLM-Based Software Vulnerability Detection with Graph Structure and In-Context Learning | Journal of Systems and Software | Graph structure + LLM | Très forte | Montre que les graphes améliorent le contexte fourni aux LLM pour la détection. | [PDF](papers/06_2024_GRACE_Empowering_LLM-Based_Software_Vulnerability_Detection_with_Graph_Structure_and_In-Context_Learning.pdf) | [Fiche](fiches_de_lecture/06_2024_GRACE_Empowering_LLM-Based_Software_Vulnerability_Detection_with_Graph_Structure_and_In-Context_Learning.md) |
| 07 | `ding2025primevul` | 2025 | Vulnerability Detection with Code Language Models: How Far Are We? | ICSE 2025 | Code LLM benchmark, PrimeVul | Très forte | Sert à expliquer les limites des benchmarks antérieurs et la nécessité d'une évaluation plus stricte. | [PDF](papers/07_2025_Vulnerability_Detection_with_Code_Language_Models_How_Far_Are_We.pdf) | [Fiche](fiches_de_lecture/07_2025_Vulnerability_Detection_with_Code_Language_Models_How_Far_Are_We.md) |
| 08 | `ullah2024secllmholmes` | 2024 | LLMs Cannot Reliably Identify and Reason About Security Vulnerabilities (Yet?) | IEEE Symposium on Security and Privacy 2024 | Reliability limits of LLMs | Très forte | Justifie pourquoi VulnChain doit structurer le raisonnement au lieu de faire un simple prompt LLM. | [PDF](papers/08_2024_LLMs_Cannot_Reliably_Identify_and_Reason_About_Security_Vulnerabilities_Yet.pdf) | [Fiche](fiches_de_lecture/08_2024_LLMs_Cannot_Reliably_Identify_and_Reason_About_Security_Vulnerabilities_Yet.md) |
| 09 | `wen2024vuleval` | 2024 | VulEval: Towards Repository-Level Evaluation of Software Vulnerability Detection | arXiv preprint | Repository-level evaluation | Très forte | Donne une logique d'évaluation intra-procedural et inter-procedural au niveau repository. | [PDF](papers/09_2024_VulEval_Towards_Repository-Level_Evaluation_of_Software_Vulnerability_Detection.pdf) | [Fiche](fiches_de_lecture/09_2024_VulEval_Towards_Repository-Level_Evaluation_of_Software_Vulnerability_Detection.md) |
| 10 | `liang2026argus` | 2026 | Argus: Reorchestrating Static Analysis via a Multi-Agent Ensemble for Full-Chain Security Vulnerability Detection | arXiv preprint | Multi-agent static analysis, full-chain detection | Très forte | Très proche de VulnChain pour l'idée d'orchestration multi-agent et full-chain reasoning. | [PDF](papers/10_2026_Argus_Reorchestrating_Static_Analysis_via_a_Multi-Agent_Ensemble_for_Full-Chain_Security_Vulnerability_Detection.pdf) | [Fiche](fiches_de_lecture/10_2026_Argus_Reorchestrating_Static_Analysis_via_a_Multi-Agent_Ensemble_for_Full-Chain_Security_Vulnerability_Detection.md) |
| 11 | `wang2024llmdfa` | 2024 | LLMDFA: Analyzing Dataflow in Code with Large Language Models | NeurIPS 2024 | Dataflow analysis with LLMs | Très forte | Utile pour l'agent qui raisonne sur dataflow, source/sink et propagation locale. | [PDF](papers/11_2024_LLMDFA_Analyzing_Dataflow_in_Code_with_Large_Language_Models.pdf) | [Fiche](fiches_de_lecture/11_2024_LLMDFA_Analyzing_Dataflow_in_Code_with_Large_Language_Models.md) |
| 12 | `risse2024limits` | 2024 | Uncovering the Limits of Machine Learning for Automatic Vulnerability Detection | USENIX Security 24 | Limits of ML vulnerability detection | Très forte | Sert à appuyer l'argument que beaucoup de vulnérabilités exigent du contexte d'appel. | [PDF](papers/12_2024_Uncovering_the_Limits_of_Machine_Learning_for_Automatic_Vulnerability_Detection.pdf) | [Fiche](fiches_de_lecture/12_2024_Uncovering_the_Limits_of_Machine_Learning_for_Automatic_Vulnerability_Detection.md) |
| 13 | `zhou2019devign` | 2019 | Devign: Effective Vulnerability Identification by Learning Comprehensive Program Semantics via Graph Neural Networks | NeurIPS 2019 | GNN, program graphs | Forte | Référence historique pour la représentation graph-based du code. | [PDF](papers/13_2019_Devign_Effective_Vulnerability_Identification_by_Learning_Comprehensive_Program_Semantics_via_Graph_Neural_Networks.pdf) | [Fiche](fiches_de_lecture/13_2019_Devign_Effective_Vulnerability_Identification_by_Learning_Comprehensive_Program_Semantics_via_Graph_Neural_Networks.md) |
| 14 | `chakraborty2022deep` | 2022 | Deep Learning Based Vulnerability Detection: Are We There Yet? | IEEE Transactions on Software Engineering | DL vulnerability detection evaluation | Forte | Donne les limites de généralisation des modèles deep learning classiques. | [PDF](papers/14_2022_Deep_Learning_Based_Vulnerability_Detection_Are_We_There_Yet.pdf) | [Fiche](fiches_de_lecture/14_2022_Deep_Learning_Based_Vulnerability_Detection_Are_We_There_Yet.md) |
| 15 | `steenhoek2023empirical` | 2023 | An Empirical Study of Deep Learning Models for Vulnerability Detection | ICSE 2023 | Empirical DL evaluation | Forte | Sert à discuter robustesse, reproduction et instabilité des détecteurs DL. | [PDF](papers/15_2023_An_Empirical_Study_of_Deep_Learning_Models_for_Vulnerability_Detection.pdf) | [Fiche](fiches_de_lecture/15_2023_An_Empirical_Study_of_Deep_Learning_Models_for_Vulnerability_Detection.md) |
| 16 | `sheng2025survey` | 2025 | LLMs in Software Security: A Survey of Vulnerability Detection Techniques and Insights | ACM Computing Surveys | Survey LLM + software security | Forte | Fournit la taxonomie générale et les open challenges autour des LLM en sécurité logicielle. | [PDF](papers/16_2025_LLMs_in_Software_Security_A_Survey_of_Vulnerability_Detection_Techniques_and_Insights.pdf) | [Fiche](fiches_de_lecture/16_2025_LLMs_in_Software_Security_A_Survey_of_Vulnerability_Detection_Techniques_and_Insights.md) |
| 17 | `wu2026mulvul` | 2026 | MulVul: Retrieval-Augmented Multi-Agent Code Vulnerability Detection via Cross-Model Prompt Evolution | arXiv preprint | Retrieval-augmented multi-agent detection | Forte | Utile pour comparer VulnChain à une approche multi-agent orientée retrieval et prompt evolution. | [PDF](papers/17_2026_MulVul_Retrieval-Augmented_Multi-Agent_Code_Vulnerability_Detection_via_Cross-Model_Prompt_Evolution.pdf) | [Fiche](fiches_de_lecture/17_2026_MulVul_Retrieval-Augmented_Multi-Agent_Code_Vulnerability_Detection_via_Cross-Model_Prompt_Evolution.md) |
| 18 | `ruan2025propagation` | 2025 | Propagation-Based Vulnerability Impact Assessment for Software Supply Chains | arXiv preprint | Impact propagation, supply chain | Forte | Référence clé pour l'idée de propagation d'impact, même si le graphe est supply-chain plutôt que source-code. | [PDF](papers/18_2025_Propagation-Based_Vulnerability_Impact_Assessment_for_Software_Supply_Chains.pdf) | [Fiche](fiches_de_lecture/18_2025_Propagation-Based_Vulnerability_Impact_Assessment_for_Software_Supply_Chains.md) |
| 19 | `chen2023diversevul` | 2023 | DiverseVul: A New Vulnerable Source Code Dataset for Deep Learning Based Vulnerability Detection | RAID 2023 | Vulnerability dataset | Forte | Dataset important pour situer les benchmarks de vulnérabilités modernes. | [PDF](papers/19_2023_DiverseVul_A_New_Vulnerable_Source_Code_Dataset_for_Deep_Learning_Based_Vulnerability_Detection.pdf) | [Fiche](fiches_de_lecture/19_2023_DiverseVul_A_New_Vulnerable_Source_Code_Dataset_for_Deep_Learning_Based_Vulnerability_Detection.md) |
| 20 | `fan2020bigvul` | 2020 | A C/C++ Code Vulnerability Dataset with Code Changes and CVE Summaries | MSR 2020 | Big-Vul dataset | Moyenne à forte | Baseline dataset classique pour discuter les limites des datasets function-level. | [PDF](papers/20_2020_A_C-Cpp_Code_Vulnerability_Dataset_with_Code_Changes_and_CVE_Summaries.pdf) | [Fiche](fiches_de_lecture/20_2020_A_C-Cpp_Code_Vulnerability_Dataset_with_Code_Changes_and_CVE_Summaries.md) |
| 21 | `lipp2022static` | 2022 | An Empirical Study on the Effectiveness of Static C/C++ Analyzers for Vulnerability Detection | ISSTA 2022 | Static analyzers baseline | Moyenne à forte | Sert à comparer VulnChain aux limites des static analyzers traditionnels. | [PDF](papers/21_2022_An_Empirical_Study_on_the_Effectiveness_of_Static_C-Cpp_Analyzers_for_Vulnerability_Detection.pdf) | [Fiche](fiches_de_lecture/21_2022_An_Empirical_Study_on_the_Effectiveness_of_Static_C-Cpp_Analyzers_for_Vulnerability_Detection.md) |
| 22 | `li2022sysevr` | 2022 | SySeVR: A Framework for Using Deep Learning to Detect Software Vulnerabilities | IEEE TDSC | Slice-based DL detection | Moyenne à forte | Référence utile pour expliquer les slices avant les approches LLM graph-guided. | [PDF](papers/22_2022_SySeVR_A_Framework_for_Using_Deep_Learning_to_Detect_Software_Vulnerabilities.pdf) | [Fiche](fiches_de_lecture/22_2022_SySeVR_A_Framework_for_Using_Deep_Learning_to_Detect_Software_Vulnerabilities.md) |
| 23 | `fu2022linevul` | 2022 | LineVul: A Transformer-Based Line-Level Vulnerability Prediction | MSR 2022 | Line-level transformer detection | Moyenne | Utile pour comparer line-level localization et propagation inter-procedural. | [PDF](papers/23_2022_LineVul_A_Transformer-Based_Line-Level_Vulnerability_Prediction.pdf) | [Fiche](fiches_de_lecture/23_2022_LineVul_A_Transformer-Based_Line-Level_Vulnerability_Prediction.md) |
| 24 | `he2025multiagent` | 2025 | LLM-Based Multi-Agent Systems for Software Engineering: Literature Review, Vision and the Road Ahead | ACM TOSEM | Multi-agent SE survey | Moyenne à forte | Donne la taxonomie des architectures multi-agent pour software engineering. | [PDF](papers/24_2025_LLM-Based_Multi-Agent_Systems_for_Software_Engineering_Literature_Review_Vision_and_the_Road_Ahead.pdf) | [Fiche](fiches_de_lecture/24_2025_LLM-Based_Multi-Agent_Systems_for_Software_Engineering_Literature_Review_Vision_and_the_Road_Ahead.md) |
| 25 | `alhanahnah2024depsrag` | 2024 | DepsRAG: Towards Agentic Reasoning and Planning for Software Dependency Management | arXiv preprint | Dependency graph, RAG, planning | Moyenne à forte | Utile pour l'aspect retrieval et reasoning sur dépendances logicielles. | [PDF](papers/25_2024_DepsRAG_Towards_Agentic_Reasoning_and_Planning_for_Software_Dependency_Management.pdf) | [Fiche](fiches_de_lecture/25_2024_DepsRAG_Towards_Agentic_Reasoning_and_Planning_for_Software_Dependency_Management.md) |
| 26 | `nunez2024autosafecoder` | 2024 | AutoSafeCoder: A Multi-Agent Framework for Securing LLM Code Generation Through Static Analysis and Fuzz Testing | arXiv / NeurIPS workshop | Multi-agent secure code generation | Moyenne | Référence secondaire pour pipelines multi-agent combinant LLM, static analysis et fuzzing. | [PDF](papers/26_2024_AutoSafeCoder_A_Multi-Agent_Framework_for_Securing_LLM_Code_Generation_Through_Static_Analysis_and_Fuzz_Testing.pdf) | [Fiche](fiches_de_lecture/26_2024_AutoSafeCoder_A_Multi-Agent_Framework_for_Securing_LLM_Code_Generation_Through_Static_Analysis_and_Fuzz_Testing.md) |
| 27 | `zeshan2026manyhands` | 2026 | Many Hands Make Light Work: An LLM-Based Multi-Agent System for Detecting Malicious PyPI Packages | Journal of Systems and Software | Multi-agent supply-chain malware detection | Moyenne | Sert à appuyer l'intérêt de la spécialisation d'agents, mais sur PyPI malware plutôt que source-code vulnerability propagation. | [PDF](papers/27_2026_Many_Hands_Make_Light_Work_An_LLM-Based_Multi-Agent_System_for_Detecting_Malicious_PyPI_Packages.pdf) | [Fiche](fiches_de_lecture/27_2026_Many_Hands_Make_Light_Work_An_LLM-Based_Multi-Agent_System_for_Detecting_Malicious_PyPI_Packages.md) |
| 28 | `bae2024gpt4o` | 2024 | Enhancing Software Code Vulnerability Detection Using GPT-4o and Claude-3.5 Sonnet | Electronics | Prompt engineering LLM | Faible à moyenne | Référence de support pour prompt engineering, mais moins centrale pour graphes, agents et propagation. | [PDF](papers/28_2024_Enhancing_Software_Code_Vulnerability_Detection_Using_GPT-4o_and_Claude-3-5_Sonnet.pdf) | [Fiche](fiches_de_lecture/28_2024_Enhancing_Software_Code_Vulnerability_Detection_Using_GPT-4o_and_Claude-3-5_Sonnet.md) |

## Articles à citer en priorité

Pour défendre le cœur scientifique de VulnChain, les références les plus importantes sont :

1. `lekssays2025llmxcpg` : Code Property Graph + LLM + slicing.
2. `li2025iris` : LLM-assisted static analysis.
3. `li2024interpvd` : limites des détecteurs function-level pour les vulnérabilités inter-procedural.
4. `yildiz2025jitvul` : benchmark d'agents LLM sur repositories.
5. `wang2024reposvul` et `wen2024vuleval` : datasets et évaluation repository-level.
6. `ullah2024secllmholmes`, `ding2025primevul`, `risse2024limits` : limites de fiabilité des LLM et modèles ML.
7. `liang2026argus`, `wu2026mulvul`, `he2025multiagent` : positionnement multi-agent.
8. `ruan2025propagation` : logique de propagation d'impact.

## Statut de publication

| Statut | Articles |
|---|---|
| Conférences ou symposiums majeurs | 01, 02, 03, 04, 05, 07, 08, 11, 12, 13, 15, 19, 20, 21, 23 |
| Journaux | 06, 14, 16, 22, 24, 27, 28 |
| Preprints / travaux récents à citer avec prudence | 09, 10, 17, 18, 25, 26 |

## Positionnement synthétique de VulnChain

VulnChain se positionne à l'intersection de quatre lignes de recherche :

1. **Graph-guided vulnerability analysis** : extraction de contexte à partir de graphes de code, CPG, call graph, dataflow et dependency graph.
2. **Repository-level vulnerability detection** : analyse au-delà d'une fonction isolée, avec prise en compte du contexte inter-procedural.
3. **LLM-based multi-agent reasoning** : orchestration d'agents spécialisés pour détecter, expliquer et propager une vulnérabilité.
4. **Bottom-up vulnerability propagation** : propagation de l'impact depuis les fonctions vulnérables vers les composants dépendants.

La différence centrale à mettre en avant est la suivante : beaucoup d'articles détectent une vulnérabilité locale, ou évaluent un modèle sur un niveau donné. VulnChain vise à expliquer comment une vulnérabilité locale se propage dans un graphe de dépendances de code source, en orchestrant plusieurs agents LLM spécialisés.
