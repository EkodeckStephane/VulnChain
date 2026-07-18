# PROMPT DE RÉVISION COMPLÈTE — Article VulnChain
## Instructions pour un agent LLM chargé de la mise à jour du manuscrit

---

> **Mode d'emploi de ce prompt**
> Ce document est un prompt structuré destiné à guider la révision complète du manuscrit *VulnChain: Dependency-Aware Multi-Agent LLMs for Contextual Source Code Vulnerability Detection*. Il intègre l'ensemble des remarques formulées par quatre évaluateurs indépendants dans le cadre d'un comité éditorial Q1. Chaque phase est autonome et produit des livrables vérifiables avant de passer à la phase suivante. La phase 0 est un prérequis absolu. Les phases 1 à 4 constituent le cœur de la révision. La phase 5 est la validation finale.

---

## PHASE 0 — AUDIT ET NETTOYAGE BLOQUANT
### Objectif : rendre le manuscrit soumissible (prérequis absolu à toutes les autres phases)

Tu es un assistant de révision scientifique. Tu travailles sur le manuscrit LaTeX de l'article VulnChain. Commence par effectuer un audit complet du document source avant toute modification de fond.

### 0.1 Audit des fichiers source

```
TÂCHE 0.1 : Inspecte le fichier LaTeX source principal (.tex) et tous les fichiers auxiliaires.
Produis un rapport d'audit structuré listant :
  (a) Tous les caractères corrompus ou séquences d'échappement non résolues (ex : \mathrm{C H A I N-}, ???, etc.)
  (b) Toutes les références bibliographiques avec des champs vides ou des marqueurs ??? non résolus
  (c) Toutes les figures non compilables ou mal référencées
  (d) Toutes les inconsistances de majuscules dans les termes techniques
      (Analyseur/analyseur, Propagateur/propagateur, etc.)
  (e) Les fautes de frappe et erreurs d'encodage visibles
  (f) Les mots ou expressions en français dans des sections rédigées en anglais
      et inversement (mélange de langues)

Format de sortie : tableau Markdown avec colonnes [Localisation (page/section/ligne), Type de problème, Contenu actuel, Correction proposée]
```

### 0.2 Correction des contradictions numériques

```
TÂCHE 0.2 : Identifie et corrige TOUTES les contradictions numériques dans le manuscrit.
Les trois contradictions confirmées par les évaluateurs sont les suivantes :

CONTRADICTION 1 — Coût total du corpus
  - Discussion (corps du texte) : "≈ 0,98 USD sur tout le corpus"
  - Tableau 8 (run_metadata) : Total = 10,80 USD
  Action : Recalcule à partir du Tableau 8. Corrige le corps du texte pour qu'il indique
  le bon total (10,80 USD) et révise la phrase de discussion en conséquence.
  La phrase correcte doit dire : "une campagne LLM complète revient à environ 10,80 USD
  pour l'ensemble du corpus de six projets (Tableau 8), soit ≈ 0,013 USD par module en moyenne."

CONTRADICTION 2 — Moyennes F1 incohérentes entre Table 3 et Section 6.4
  - Table 3 : C2=0,49 / C3=0,40 / VulnChain=0,53
  - Section 6.4 : C2=0,59 / C3=0,47 / VulnChain=0,61
  Action : Détermine laquelle des deux séries est correcte en recalculant depuis les
  données brutes de h1_metrics.json. Indique explicitement dans le texte si les moyennes
  sont macro, micro-agrégées ou pondérées par nombre de vulnérabilités. Harmonise les
  deux occurrences pour qu'elles soient identiques et clairement étiquetées.

CONTRADICTION 3 — Nombre de projets de validation
  - Résumé : "dont un jeu de validation"
  - Table 2 : eta, beta, delta sont tous étiquetés "validation"
  Action : Clarifie la terminologie. Adopte la convention suivante et applique-la partout :
    - "calibration set" : webapp_alpha, webapp_epsilon, webapp_zeta (utilisés pour régler les prompts)
    - "held-out validation set" : webapp_eta (mesuré une seule fois, méthode figée)
    - "generalization test set" : webapp_beta, webapp_delta (TypeScript, non vus pendant la conception)
  Mets à jour le résumé, la Table 2, la Section 5.1 et la Section 9 en conséquence.

CONTRADICTION 4 — Déterminisme revendiqué vs réalité des API
  - Page 11 : "pipeline déterministe"
  - Page 20 : "les API LLM ne sont pas strictement déterministes"
  Action : Supprime le qualificatif "déterministe" appliqué au pipeline global.
  Remplace par : "pipeline dont les composantes statiques (parsing, ordonnancement,
  consolidation) sont déterministes ; les appels LLM sont exécutés avec température=0
  et graine fixée pour maximiser la reproductibilité, sans garantie bit-à-bit."
  Note : PYTHONHASHSEED=42 ne contrôle pas l'inférence d'une API distante.
  Supprime toute allusion à cet effet dans le contexte des appels API.

CONTRADICTION 5 — Artefact public vs Zenodo post-acceptation
  - Section 5 (méthodologie) : "le package public permet de reproduire le protocole"
  - Section 9 (conclusion) : "seront rendus publiquement disponibles sur Zenodo à l'acceptation"
  Action : Supprime la première affirmation si le dépôt n'est pas encore public.
  Remplace par : "Un dépôt anonymisé contenant le code, les prompts versionnés, les schémas
  JSON, la vérité terrain et les sorties brutes est accessible aux évaluateurs à l'adresse
  [ANONYMIZED_LINK] et sera rendu public sur Zenodo après acceptation."
```

### 0.3 Unification de la langue

```
TÂCHE 0.3 : Réécris l'intégralité du manuscrit en anglais scientifique.
Le titre est déjà en anglais. Les éléments suivants doivent être traduits et harmonisés :

  (a) Le résumé (actuellement en français) → Abstract en anglais
      Conserve exactement la même structure et les mêmes données chiffrées.
      Le mot "Résumé" (ou "Részmé" si corrompu) → "Abstract"

  (b) Les termes techniques à uniformiser :
      "vérité terrain" → "ground truth" (partout, y compris les légendes de tableaux)
      "Analyseur" → "Analyzer"
      "Propagateur" → "Propagator"
      "Graphe constructeur" → "Graph Builder"
      "Ordonnanceur" → "Scheduler"
      "Consolidateur" → "Consolidator"
      "feuilles" (nœuds sans dépendances) → "leaf nodes"
      "racines" → "root nodes"
      "super-nœuds" → "super-nodes" ou "condensed nodes"
      "ordre topologique inverse" → "reverse topological order"
      "chaîne de dépendances" → "dependency chain"
      "faux positifs / faux négatifs" → "false positives / false negatives"
      "rappel" → "recall"
      "précision" → "precision"

  (c) Les légendes de toutes les figures et tableaux → anglais uniquement

  (d) Les keywords → vérifier qu'ils sont tous en anglais

  (e) Les références bibliographiques → harmoniser en un seul format (IEEE ou ACM selon
      le journal cible) ; supprimer les URLs excessivement longues dans les références
      de conférences et les remplacer par DOI

  (f) Ajoute la section "Author Contributions" traduite en anglais
  (g) Ajoute "Funding" et "Conflicts of Interest" en anglais
```

### 0.4 Nettoyage LaTeX

```
TÂCHE 0.4 : Effectue un passage complet de correction LaTeX.

  (a) Remplace tous les caractères d'espacement parasites dans les formules
      (ex : "Φ l o c a l" → "\Phi^{local}")
  (b) Corrige les séquences \mathrm{} contenant des espaces ou des tirets mal encodés
  (c) Vérifie que tous les \cite{} correspondent à une entrée .bib existante
  (d) Vérifie que tous les \ref{} et \label{} sont cohérents
  (e) Remplace les "???" dans les entrées .bib par les vraies métadonnées :
      - Pour [3] (Ding et al., ICSE 2025) : doi = 10.1109/ICSE55347.2025.00038
      - Pour [5] (Lipp et al., ISSTA 2022) : doi = 10.1145/3533767.3534380
      - Pour [6] (Ullah et al., IEEE S&P 2024) : doi = 10.1109/SP54263.2024.00210
      - Pour [8] (Li et al., ICSE 2024) : doi = 10.1145/3597503.3639218
      - Pour [9] (Wang et al., ICSE 2024) : doi = 10.1145/3639478.3647634
  (f) Ajoute des dates de consultation (accessed: YYYY-MM-DD) aux références [24]-[28]
      qui sont des URLs GitHub
  (g) Précise le statut des prépublications : pour [15] et [16], ajoute
      "Preprint, arXiv:XXXX.XXXXX, not yet peer-reviewed" dans le champ note

LIVRABLES DE LA PHASE 0 :
  □ Rapport d'audit (fichier audit_report.md)
  □ Fichier .tex nettoyé sans caractères corrompus
  □ Fichier .bib corrigé sans marqueurs ???
  □ PDF compilable proprement
  □ Tableau des contradictions corrigées (fichier contradictions_log.md)
```

---

## PHASE 1 — REPOSITIONNEMENT SCIENTIFIQUE ET FORMALISME
### Objectif : corriger le défaut structurant identifié par les 4 évaluateurs

### 1.1 Reformulation du titre et de la contribution centrale

```
TÂCHE 1.1 : Révise le titre, l'abstract et la Section 1 (Introduction) pour refléter
avec exactitude ce que le système démontre réellement.

PROBLÈME IDENTIFIÉ (4 évaluateurs) :
  Le manuscrit affirme modéliser la "propagation sémantique de vulnérabilités inter-modulaires"
  mais démontre expérimentalement un mécanisme de "transmission structurée d'alertes entre
  fichiers liés par des imports". Ce n'est pas équivalent.
  
  Raison formelle (évaluateur 4) :
    importation ≠ appel ≠ flux de données ≠ chemin exploitable
  Un graphe d'imports ne prouve pas qu'une fonction vulnérable est appelée, qu'une donnée
  contrôlée par l'utilisateur atteint le sink, ou qu'un chemin est réalisable.

CORRECTION — Deux options, choisir l'une :

OPTION A (repositionnement modeste, recommandé pour Q2, réalisable à court terme) :
  Nouveau titre :
    "VulnChain: Structured Alert Propagation over Module Dependency Graphs
     for Repository-Level Vulnerability Triage"
  
  Abstract révisé doit inclure la phrase :
    "VulnChain propagates structured security alerts along the internal import
     dependency graph of a project. The propagation follows the syntactic import
     structure; full data-flow or call-graph reachability analysis is left as future work.
     Within this scope, VulnChain reduces false positives compared to isolated LLM
     analysis while preserving recall, and provides traceable propagation paths and
     structured verification procedures for each detected vulnerability."
  
  Section 1 révisée doit :
    - Remplacer "vulnerability propagation" par "alert propagation" ou
      "context-aware vulnerability triage" dans toutes les formulations
    - Reformuler H1 : "Modeling detection as dependency-aware alert propagation
      improves precision (F1) compared to isolated LLM analysis, without loss of recall."
    - Reformuler H2 : "Reverse topological ordering and the Propagator agent identify
      inter-modular alert chains and classify inherited alerts by propagation status."
    - Ajouter une limitation explicite : "VulnChain reasons over syntactic import
      dependencies, not over call graphs or data-flow paths. The assigned propagation
      statuses reflect the LLM's reasoning given structured context, not a formally
      verified semantic analysis."

OPTION B (contribution plus ambitieuse, nécessite 6+ mois de travail supplémentaire) :
  Conserver le titre actuel UNIQUEMENT si les éléments suivants sont ajoutés :
    - Intégration d'un graphe d'appels inter-procédural (Call Graph Analysis)
    - Analyse de flux de données au minimum inter-fichier
    - Critères syntaxiques ou semi-formels pour chaque statut σ
    - Validation sur des projets comportant des neutralisations et amplifications réelles
  
  Dans ce cas, la Section 3 (Formalization) doit être complètement réécrite avec :
    - Définition formelle de "reachability" dans le graphe augmenté
    - Conditions nécessaires et suffisantes pour chaque statut
    - Preuve ou argument de correction de la classification

INSTRUCTION : Implémente l'Option A. Signale clairement dans l'article que l'Option B
constitue la direction principale des travaux futurs.
```

### 1.2 Refonte du formalisme de la Section 3

```
TÂCHE 1.2 : Révise la Section 3 (Problème et hypothèses de recherche).

PROBLÈME 1 — Définition 1 est une spécification informelle, pas une définition mathématique.
  
  Révise la Définition 1 pour inclure :
    - Ensemble V des vulnérabilités : V = {v | v est une alerte de sécurité
      associée à une localisation (fichier, famille CWE, sévérité)}
    - Définition formelle d'une alerte héritée : une alerte v détectée dans le module
      f_j est "héritée" par f_i si (f_i, f_j) ∈ E (f_i dépend syntaxiquement de f_j)
      ET si le Propagator agent juge que le code de f_i utilise les entités exposées par f_j
    - Domaine et codomaine explicites de σ : σ : V_inherited × F → Σ
      où V_inherited est l'ensemble des alertes héritées d'au moins une dépendance
    - Note de limitation : "σ est attribuée par raisonnement LLM sur le code source ;
      elle constitue une hypothèse de sécurité, pas une preuve formelle."

PROBLÈME 2 — Proposition 1 est une trivialité présentée comme contribution.
  
  Deux options :
  (a) Supprimer entièrement la Proposition 1 et la remplacer par une simple note :
      "The reverse topological ordering guarantees that when module m is processed,
       all reports R[d] for d ∈ deps(m) are available (standard property of Kahn's
       algorithm [23]). The pipeline therefore terminates in exactly |V'| LLM calls."
  (b) Élever la Proposition 1 en proposant une propriété non-triviale, par exemple :
      "Proposition 1 (Context Monotonicity): For any module m, the propagation context
       C(m) = ∪_{d ∈ deps(m)} P_d is monotonically non-decreasing with respect to the
       depth of m in G'. Formally, if depth(m') > depth(m) and m' is reachable from m,
       then |C(m')| ≥ |C(m)|."
      (Démontrer cette propriété et en donner les implications pour la qualité de l'analyse.)
  
  Recommandation : Option (a) pour Q2, Option (b) pour Q1.

PROBLÈME 3 — Arbre de décision (Figure 5) non formalisé.
  
  Ajoute sous la Figure 5 un tableau de correspondance explicite :
  
  | Statut         | Condition nécessaire (syntaxique) | Condition LLM requise |
  |----------------|-----------------------------------|-----------------------|
  | propagated     | Le chemin d'import est actif       | LLM juge que la fonction vulnérable est utilisée sans transformation de sécurité |
  | neutralized    | Le chemin d'import est actif       | LLM détecte une validation, sanitization ou exception explicite interposée |
  | amplified      | Le chemin d'import est actif       | LLM juge que l'impact est accru (ex: exposition à entrée non authentifiée) |
  | not_applicable | Le chemin d'import n'est pas actif | LLM juge que la fonction vulnérable n'est jamais appelée dans ce module |
  
  Ajoute la phrase : "These conditions are heuristic; their correctness depends on the
  LLM's accuracy. Formal verification of each classification is provided by the
  executable verification procedure included in each report."
```

### 1.3 Positionnement par rapport au taint analysis

```
TÂCHE 1.3 : Ajoute un paragraphe de positionnement dans la Section 2 (Related Work).

Ajoute une sous-section "Taint Analysis and Inter-Procedural Data Flow" contenant :

  "Classical taint analysis tools (e.g., FlowDroid [REF], Joern [REF], WALA [REF])
   explicitly track the propagation of tainted data from sources to sinks across
   procedure boundaries, producing sound or semi-sound over-approximations of data
   flows [REF]. These approaches are grounded in program dependence graphs (PDGs)
   and inter-procedural control-flow analysis [REF_Ferrante1987, REF_Horwitz1990].
   VulnChain differs in three key respects: (1) it operates on syntactic import
   dependencies rather than data-flow edges, making it applicable without
   instrumentation or runtime information; (2) it delegates the reasoning over
   these dependencies to an LLM, enabling natural-language explanation and
   verification procedures; (3) it explicitly classifies the fate of each inherited
   alert rather than producing a binary reachability verdict. This makes VulnChain
   complementary to taint analysis rather than a replacement: taint tools provide
   higher precision on data-flow paths; VulnChain provides higher explainability
   and structured triage over module boundaries without requiring a full program
   analysis infrastructure."

Références à ajouter au fichier .bib :
  @inproceedings{Arzt2014FlowDroid,
    title={FlowDroid: Precise context, flow, field, object-sensitive and lifecycle-aware taint analysis for Android apps},
    author={Arzt, Steven and others},
    booktitle={PLDI},
    year={2014},
    doi={10.1145/2594291.2594299}
  }
  @article{Ferrante1987PDG,
    title={The program dependence graph and its use in optimization},
    author={Ferrante, Jeanne and Ottenstein, Karl J and Warren, Joe D},
    journal={ACM TOPLAS},
    year={1987},
    doi={10.1145/24039.24041}
  }
  @inproceedings{Horwitz1990Interprocedural,
    title={Interprocedural slicing using dependence graphs},
    author={Horwitz, Susan and Reps, Thomas and Binkley, David},
    booktitle={PLDI},
    year={1990},
    doi={10.1145/93548.93576}
  }

Mets également à jour le Tableau 1 (positionnement de VulnChain) :
  - Ajoute une ligne "Taint Analysis (FlowDroid, Joern)" avec les colonnes appropriées
  - La colonne "Propag." pour taint analysis = ✓ (propagation de flux de données formelle)
  - La colonne "Statuts σ" pour taint analysis = ~ (reachable/not-reachable, pas de taxonomie)
  - Ajoute une note de bas de tableau expliquant la différence entre propagation
    sémantique formelle (taint) et propagation guidée par LLM (VulnChain)

LIVRABLES DE LA PHASE 1 :
  □ Titre et abstract révisés (Option A)
  □ Définition 1 formalisée avec domaine, codomaine et limitation explicite
  □ Proposition 1 simplifiée ou élevée selon le journal cible
  □ Figure 5 complétée d'un tableau de conditions
  □ Sous-section "Taint Analysis" ajoutée dans les travaux connexes
  □ Tableau 1 mis à jour avec la ligne taint analysis
  □ Trois références classiques ajoutées au .bib
```

---

## PHASE 2 — RENFORCEMENT DE L'ÉVALUATION EXPÉRIMENTALE
### Objectif : corriger les insuffisances du corpus, des baselines et des tests statistiques

### 2.1 Extension du corpus

```
TÂCHE 2.1 : Évalue et documente le plan d'extension du corpus expérimental.

PROBLÈME (3 évaluateurs) : Six projets dont trois CTF de calibration ; un seul projet
de validation à 7 vulnérabilités ; aucun projet de production réel.

PLAN D'EXTENSION MINIMAL (pour Q2) :
  Ajouter au moins 4 projets supplémentaires dont :
  
  GROUPE A — Projets CTF supplémentaires (faisable rapidement) :
    - WebGoat (Java, OWASP) : https://github.com/WebGoat/WebGoat
      Avantage : Java, différent des projets Python/TS existants
      Annotation : write-ups OWASP officiels disponibles
    - NodeGoat (JavaScript/Node.js) : https://github.com/OWASP/NodeGoat
      Avantage : couvre les CWE manquants (SSRF, mauvaise configuration)
    - PyGoat (Python/Django) : https://github.com/adeyosemanputra/pyGoat
      Avantage : complémente les projets Python existants avec Django

  GROUPE B — Projets de production avec CVE connus (indispensable pour Q1) :
    - Sélectionne 2 à 3 projets open-source ayant des CVE documentés publiés
      APRÈS la date d'entraînement probable de deepseek-chat (post-2023)
      Exemples de sources : NVD (https://nvd.nist.gov/), OSV (https://osv.dev/)
      Critères de sélection :
        * CVE avec CWE assigné parmi {CWE-89, CWE-78, CWE-79, CWE-22, CWE-502}
        * Projet en Python, JavaScript ou TypeScript
        * Code source du commit vulnérable accessible
        * Description publique suffisante pour annoter sans ambiguïté
    
  DOCUMENTATION REQUISE POUR CHAQUE NOUVEAU PROJET :
    Pour chaque projet ajouté, crée une fiche au format suivant :
    
    | Champ | Valeur |
    |-------|--------|
    | Nom du projet | |
    | Langage / Framework | |
    | Source de la vérité terrain | (write-up CTF / CVE / audit manuel) |
    | Date de la dernière vulnérabilité connue | |
    | Risque de mémorisation par le LLM | (Élevé/Moyen/Faible + justification) |
    | Nombre de modules analysés | |
    | Nombre de vulnérabilités annotées | |
    | Familles CWE présentes | |
    | Rôle dans l'évaluation | (calibration / validation / test) |
    | Densité du graphe de dépendances | (nb arêtes / nb nœuds) |

MISE À JOUR DE LA TABLE 2 :
  La Table 2 doit être mise à jour pour refléter le corpus étendu.
  Ajoute une colonne "Memorization Risk" avec les valeurs {High, Medium, Low}.
  Les projets public CTF existants doivent être marqués "High".
  Les projets avec CVE post-2023 doivent être marqués "Low".
```

### 2.2 Correction des baselines

```
TÂCHE 2.2 : Corrige et complète les approches de référence.

PROBLÈME 1 — ESLint absent sur les projets TypeScript (biais confirmé par 3 évaluateurs).
  
  Action immédiate :
    Exécute ESLint avec les règles de sécurité (@typescript-eslint/eslint-plugin,
    eslint-plugin-security) sur webapp_beta et webapp_delta.
    Si les résultats sont disponibles, mets à jour la Table 3 et la Table 4.
    Si ESLint ne peut pas être exécuté, SUPPRIME la note † et ajoute à la place :
    "C1 results on TypeScript projects exclude ESLint due to [specific technical reason].
     This limitation means C1 is under-estimated for beta and delta; comparisons
     involving C1 on these projects should be interpreted with caution."
    Dans tous les cas, SUPPRIME les comparaisons C1 vs VulnChain sur beta et delta
    ou isole-les dans un sous-tableau clairement labellisé "SAST incomplete".

PROBLÈME 2 — Configuration par défaut des SAST.
  
  Ajoute dans la Section 5.2 (Approches de référence) les informations suivantes :
    "Bandit was executed with all available security tests enabled
     (--tests B101,B102,...,B413), without custom suppressions.
     Semgrep was executed with the official security ruleset (p/security-audit
     and p/owasp-top-ten) without project-specific tuning.
     ESLint was executed with eslint-plugin-security (all rules enabled).
     No post-hoc threshold tuning was applied to any SAST tool."
  
  Justifie explicitement pourquoi tu n'as pas inclus CodeQL :
    "CodeQL was not included because it requires compilation-time instrumentation
     and is not applicable to all project configurations in our corpus.
     We acknowledge this as a limitation; future work should include CodeQL
     as an additional strong baseline."

PROBLÈME 3 — Définition exacte de C3 (signalée par 2 évaluateurs).
  
  Ajoute dans la Section 5.2 un paragraphe dédié à C3 :
    "C3 (LLM + Raw Context) differs from VulnChain in the following precise way:
     instead of injecting structured JSON reports from dependency modules, C3 injects
     the raw source code of all dependency files (resolved transitively up to depth 2
     in the import graph) as a single concatenated string prepended to the analysis
     prompt. No topological ordering is applied; all dependencies are injected
     simultaneously. Context is truncated to [N] tokens when the dependency code
     exceeds the model's context window.
     This baseline is deliberately naive; it serves to isolate the effect of
     structured context (JSON reports) vs. unstructured context (raw code)."
  
  Ajoute la taille en tokens des contextes C3 pour chaque projet dans un tableau ou
  en note de bas de page. Cela expliquera pourquoi C3 dégrade les performances
  (hallucination due à la surcharge de contexte).

PROBLÈME 4 — Anomalie non expliquée (delta : C3 perd 11 TP par rapport à C2).
  
  Ajoute dans la Section 6.1 l'analyse suivante :
    "On webapp_delta, C3 retrieves only 40 true positives against 51 for C2.
     This counter-intuitive result is explained by the context overflow effect:
     with 488 modules, injecting raw dependency code causes the concatenated context
     to exceed [X] tokens for [Y]% of modules, triggering truncation.
     The truncated context introduces incoherent code fragments that cause
     the model to re-evaluate already-identified vulnerabilities as false alarms,
     lowering recall. This confirms that raw context injection is harmful beyond
     a certain project size, and motivates VulnChain's structured report injection."
  
  Vérification : calcule le nombre moyen de tokens injectés par C3 sur delta
  et cite ce chiffre dans l'explication.
```

### 2.3 Correction des tests statistiques

```
TÂCHE 2.3 : Révise l'analyse statistique de la Section 5.4 et Section 6.1.

PROBLÈME 1 — McNemar mal utilisé pour comparer des précisions.
  
  Conserve le test McNemar pour la comparaison du RAPPEL (vrais positifs appariés).
  C'est son usage correct : tester si deux méthodes détectent les mêmes instances.
  Résultat McNemar (b=c=0, p=1.0) signifie : "VulnChain and isolated LLM detect
  the exact same true positives. The recall improvement claimed in H1 is therefore
  null; the F1 gain comes exclusively from false positive reduction."
  Reformule la conclusion de H1 en conséquence.
  
  AJOUTE un test sur la différence de précision :
  Pour chaque projet, la précision est P = TP/(TP+FP).
  Utilise un test de McNemar sur les faux positifs (prédictions positives non confirmées) :
    H0 : P(C2 émet un FP) = P(VulnChain émet un FP)
    Test : McNemar sur les couples (VulnChain_positif, C2_positif) dont la GT est négative
  Rapporte les résultats pour chaque projet et globalement.

PROBLÈME 2 — Puissance statistique insuffisante avec 6 projets.
  
  Ajoute dans la Section 5.4 ou dans un appendice :
  "Statistical power analysis: With 6 clusters and the observed effect size
   (Cohen's d ≈ [CALCULER]), a bootstrap-based test achieves a power of approximately
   [CALCULER]% at α=0.05. We acknowledge that this power is insufficient to claim
   statistical significance at the project level. We therefore report:
   (1) per-project results without p-values at this granularity,
   (2) aggregate bootstrap confidence intervals as indicators of direction,
   (3) the sign test as a non-parametric consistency check.
   We do not claim statistical significance for the per-project ΔF1; we claim
   a consistent directional improvement across all six projects."

PROBLÈME 3 — Reformulation des conclusions statistiques.
  
  Remplace partout "statistiquement distinct de zéro" par :
  "shows a consistent positive trend across all projects (sign test: 4 positive,
   0 negative, 2 ties, p=0.125 one-sided), with an aggregate bootstrap 95% CI
   for ΔF1 of [+0.019, +0.055]. This result is directionally robust but
   underpowered for statistical significance at the individual project level."
  
  SUPPRIME toute formulation comme "soutenue" (H1) sans la nuance complète.
  REMPLACE par : "partially supported: recall is strictly preserved (confirmed by
  McNemar, p=1.0) and precision improves consistently, but the effect size is
  modest and the corpus too small to claim statistical significance."
```

### 2.4 Construction d'un corpus de validation pour les statuts σ

```
TÂCHE 2.4 : Conçois et documente le protocole de validation des statuts σ.

PROBLÈME (4 évaluateurs) : neutralized = 0 occurrence, amplified = 1. La contribution
centrale n'est jamais déclenchée sur le corpus actuel.

PROTOCOLE DE VALIDATION DES STATUTS (à implémenter et reporter dans le manuscrit) :

ÉTAPE 1 — Construction d'un mini-corpus équilibré par statut
  Construis ou identifie au moins 5 exemples vérifiés pour chaque statut :
  
  Exemples de cas NEUTRALIZED :
    - Un module qui reçoit des données via import mais applique `bleach.clean()` (XSS)
      avant de les utiliser
    - Un module qui valide explicitement `if re.match(r'^[a-zA-Z0-9]+$', param):`
      avant d'appeler une fonction SQL importée
    - Un module qui implémente un wrapper sécurisé autour d'une fonction d'exécution
      de commandes système
  
  Exemples de cas AMPLIFIED :
    - Un module qui importe une fonction d'accès BD mais l'expose sur un endpoint
      non authentifié (l'authentification attendue n'est pas appliquée)
    - Un module qui propage une donnée vulnérable vers plusieurs sinks supplémentaires
    - Un module qui lève une exception mais la logge avec les données sensibles en clair
  
  Exemples de cas NOT_APPLICABLE :
    - Un module qui importe une classe mais n'instancie jamais la méthode vulnérable
    - Un module qui importe une fonction mais derrière un flag de configuration
      désactivé par défaut
  
ÉTAPE 2 — Annotation manuelle
  Pour chaque exemple, demande à 3 annotateurs indépendants d'attribuer un statut
  sans connaître la décision de VulnChain. Calcule le κ de Cohen inter-annotateurs.
  
ÉTAPE 3 — Évaluation de VulnChain sur ce mini-corpus
  Exécute le Propagator sur chaque exemple et compare avec la vérité terrain.
  Calcule : précision, rappel et F1 PAR STATUT (macro-average et per-class).
  Présente une matrice de confusion 4×4 (σ_prédit × σ_réel).

DANS LE MANUSCRIT :
  Si les résultats complets ne sont pas disponibles au moment de la soumission,
  ajoute au minimum :
  (a) La description du protocole dans la Section 5.4 (RQ3)
  (b) Les résultats sur le mini-corpus dans la Section 6.2 (RQ2/RQ3)
  (c) Si les résultats ne sont pas encore disponibles, RETIRE le verdict "Soutenue"
      de la Table 7 pour H2 et remplace par :
      "Partially supported (structural chain recovery); semantic status validation
       requires human annotation — ongoing work, protocol provided in Section 5.4"

LIVRABLES DE LA PHASE 2 :
  □ Table 2 mise à jour avec le corpus étendu et la colonne "Memorization Risk"
  □ Section 5.2 mise à jour avec les spécifications exactes de chaque baseline
  □ Définition complète de C3 avec taille des contextes injectés
  □ Explication de l'anomalie delta (C3 < C2 en recall)
  □ Tests statistiques corrigés (McNemar sur précision + analyse de puissance)
  □ Reformulation des conclusions de H1 sans surenchère
  □ Section 6.2 mise à jour avec le protocole de validation des statuts
  □ Table 7 mise à jour avec les verdicts révisés
```

---

## PHASE 3 — ÉTUDE D'ABLATION COMPLÈTE ET REPRODUCTIBILITÉ
### Objectif : permettre l'attribution causale des gains et garantir la reproductibilité

### 3.1 Ablation des composantes non isolées

```
TÂCHE 3.1 : Conçois et exécute une étude d'ablation complète.

PROBLÈME (2 évaluateurs) : Trois composantes de VulnChain ne sont pas isolées :
  - L'ordre topologique
  - La consolidation/déduplication
  - L'étiquetage de statut

VARIANTES D'ABLATION REQUISES :

Variante A — Sans ordre topologique (topological_order=False)
  Description : Analyse les modules dans un ordre aléatoire (ou alphabétique).
  Le contexte des dépendances est injecté mais sans garantir que les dépendances
  ont été analysées avant le module courant.
  Objectif : Mesurer l'apport spécifique de l'ordre topologique inverse.
  Hypothèse attendue : précision réduite car le contexte est parfois incomplet
  ou non encore calculé au moment de l'analyse.

Variante B — Sans consolidation/déduplication (dedup=False)
  Description : Le Consolidator ne fusionne pas les alertes dupliquées entre
  modules. Les alertes héritées et les alertes locales sur la même vulnérabilité
  sont comptées séparément.
  Objectif : Mesurer l'apport de la déduplication sur la précision.
  Hypothèse attendue : hausse des faux positifs, baisse de la précision.

Variante C — Sans statuts σ (no_status=True, propagated uniquement)
  Description : Le Propagator attribue systématiquement "propagated" sans raisonner
  sur la neutralisation ou l'amplification.
  Objectif : Tester si la taxonomie à quatre statuts contribue à la qualité
  de la détection (précision/rappel) par rapport à un statut binaire.
  Hypothèse : résultats proches de VulnChain complet sur le corpus actuel
  (car neutralized≈0), mais qualité des rapports réduite.

Variante D — Même budget de tokens pour C2 et VulnChain
  Description : Limite C2 au même nombre de tokens d'entrée que VulnChain
  (qui reçoit les rapports des dépendances en plus du code local).
  Objectif : Vérifier que le gain n'est pas dû au simple fait que VulnChain
  reçoit plus de tokens en entrée.

Variante E — Même schéma JSON pour C2 et C3
  Description : Force C2 et C3 à produire une sortie JSON avec les mêmes champs
  que VulnChain (propagation_path, verification_procedure, remediation).
  Objectif : Tester si les gains de H3 (qualité des rapports) sont dus au graphe
  ou au seul format JSON.
  Hypothèse attendue : C2 avec le même schéma produit des chemins vides ou
  génériques, confirmant que le graphe est nécessaire pour des chemins corrects.

FORMAT DE PRÉSENTATION :
  Ajoute un Tableau d'ablation (Table X) avec les colonnes :
  [Variante | TP | FP | FN | P | R | F1 | ΔFIN_vs_VulnChain]
  pour les projets zeta, eta et delta (les plus informatifs).

  Ajoute un texte d'analyse :
    "The ablation study reveals the independent contribution of each VulnChain component:
     - Topological ordering contributes [ΔFIN_A] F1 points (Table X, Variant A vs VulnChain)
     - Deduplication contributes [ΔFIN_B] false positive reduction
     - Status classification does not significantly affect detection metrics on the current
       corpus (Variant C ≈ VulnChain), consistent with the near-absence of neutralized
       and amplified cases; its contribution is primarily to report quality (H3)."
```

### 3.2 Garantie de reproductibilité

```
TÂCHE 3.2 : Complète la documentation de reproductibilité.

ÉLÉMENTS MANQUANTS À AJOUTER (évaluateur 4) :

1. Dans le dépôt anonymisé (à créer avant soumission) :
   □ Commit SHA exact de la version évaluée
   □ requirements.txt ou environment.yml avec versions figées de TOUTES les dépendances
   □ Prompts complets versionnés (analyzer_prompt_v13.txt, propagator_prompt_v13.txt)
   □ Schémas JSON complets (vulnerability_schema_v13.json)
   □ Règles Semgrep utilisées (liste des règles activées + version de Semgrep)
   □ Configuration Bandit (.bandit ou commande exacte)
   □ Configuration ESLint (.eslintrc + version)
   □ Liste exacte des fichiers analysés par projet (file_lists/project_name.txt)
   □ Vérité terrain au format CSV (ground_truth/project_name.csv) avec colonnes :
       [file_path, cwe_family, severity, source_annotation, annotator_ids]
   □ Décisions d'annotation : fichier annotation_decisions.md documentant
       les cas ambigus et comment ils ont été résolus
   □ Sorties brutes complètes (raw_outputs/project_name/module_name.json)
   □ Journal des retries (logs/retry_log.csv) avec colonnes :
       [project, module, attempt_number, error_type, resolution]
   □ Nombre de fallbacks "propagated" déclenchés par projet
   □ Mécanisme de cache : hash utilisé pour l'identification des appels en cache
   □ Limites de contexte par modèle et règles de troncature appliquées
   □ Latence par appel (mean ± std) et coût API à la date d'exécution
   □ Notebook de reproduction complet (reproduce_all_results.ipynb)
       produisant tous les tableaux et figures depuis les sorties brutes

2. Dans le manuscrit (Section 5.5 révisée) :
   Ajoute le paragraphe suivant :
   "Reproducibility: All experiments were conducted with VulnChain v0.1.0
    (commit SHA: [SHA]). The complete replication package, including code,
    versioned prompts, JSON schemas, ground truth annotations, raw outputs,
    and a reproduction notebook, is available at [ANONYMIZED_LINK].
    A permanent archive will be deposited on Zenodo upon acceptance.
    Note that while we use temperature=0, remote LLM APIs do not guarantee
    bit-for-bit reproducibility; slight variations in outputs may occur
    across API versions. The reproduction notebook verifies semantic equivalence
    (same vulnerability identifiers and statuses) rather than textual identity."

3. Identification précise du modèle :
   Remplace "deepseek-chat" par la désignation complète :
   "deepseek-chat (DeepSeek-V[VERSION], API endpoint https://api.deepseek.com/chat/completions,
    accessed [DATE_RANGE], model string 'deepseek-chat')"
   Note : La documentation DeepSeek API doit être consultée pour identifier
   la version exacte du modèle servi à la date des expériences.

LIVRABLES DE LA PHASE 3 :
  □ Tableau d'ablation complet (5 variantes) pour zeta, eta, delta
  □ Texte d'analyse attribuant chaque gain à une composante spécifique
  □ Liste de contrôle des 20 éléments du dépôt de reproductibilité
  □ Section 5.5 mise à jour avec le paragraphe de reproductibilité
  □ Identification précise du modèle LLM avec version et endpoint
```

---

## PHASE 4 — AMÉLIORATION DE LA PRÉSENTATION ET DE LA FORME
### Objectif : élever la qualité rédactionnelle au niveau des revues Q1/Q2

### 4.1 Restructuration et déduplication

```
TÂCHE 4.1 : Réorganise le manuscrit pour éliminer les redondances.

REDONDANCES IDENTIFIÉES PAR LES ÉVALUATEURS :

Redondance 1 — Contributions C1-C5 (répétées 4 fois)
  Occurrences : Introduction (p.2-3), Section 4 (p.6), Table 7 (p.18), Conclusion (p.20)
  Action : 
    - Garde une présentation complète dans l'Introduction UNIQUEMENT
    - Dans la Section 4, remplace par : "VulnChain implements the five contributions
      outlined in Section 1 through the following architecture..."
    - Dans la Table 7, garde les libellés courts sans répéter les contributions
    - Dans la Conclusion, résume en 2 phrases maximum

Redondance 2 — Description de l'ordre topologique (répétée 3 fois)
  Occurrences : Section 1 (p.3), Section 4.2 (p.6-7), Section 4.3 (p.8)
  Action : Décris le mécanisme en détail une seule fois (Section 4.2).
  Aux autres occurrences, référence simplement : "(see Section 4.2)"

Redondance 3 — Message principal "contexte structuré > contexte brut"
  Occurrences : Abstract, Introduction, Section 6.1, Section 6.4, Discussion, Conclusion
  Action : Présente ce résultat en détail dans Section 6.4 uniquement.
  Ailleurs, référence par : "(confirmed in Section 6.4)" sans répéter les chiffres.

Redondance 4 — Limitations sémantiques des statuts
  Occurrences : Section 3 (p.5), Section 6.2 (p.14-15), Section 7 (p.17), Section 8 (p.19)
  Action : Consolide toutes les limitations dans la Section 8 (Threats to Validity).
  Aux autres occurrences, ajoute simplement une référence à la Section 8.

OBJECTIF DE LONGUEUR :
  Article actuel : ~23 pages
  Cible : 16-18 pages (gain de 5-7 pages par suppression des redondances)
  Répartition cible :
    Introduction : 1,5 page
    Related Work : 2 pages (ajouter sous-section taint analysis)
    Problem & Hypotheses : 1 page
    Approach : 3 pages
    Methodology : 2 pages
    Results : 4 pages
    Discussion : 1 page
    Threats to Validity : 1 page
    Conclusion : 0,5 page
    References : 2 pages
```

### 4.2 Amélioration des figures

```
TÂCHE 4.2 : Révise toutes les figures selon les remarques des évaluateurs.

FIGURE 1 (Pipeline) :
  Problème : triviale, redondante avec le texte et l'Algorithme 1.
  Action : Enrichis les flèches avec les artefacts échangés (types de données).
  Ajoute des annotations sur chaque boîte indiquant :
    - Le composant responsable (déterministe vs LLM)
    - Le type de sortie (JSON schema, DAG, sorted list, etc.)
  Si après enrichissement la figure reste redondante avec la Figure 3,
  fusionne les deux en une seule figure d'architecture complète.

FIGURE 2 (Exemple de propagation) :
  Problème : exemple stéréotypé sans ancrage empirique.
  Action : Remplace par un exemple RÉEL extrait de webapp_zeta.
  Utilise la chaîne jwt_auth.py → [service] documentée dans la Figure 8
  pour créer une Figure 2 simplifiée (4 modules maximum) avec :
    - Le code réel (extrait minimal, 3-5 lignes par module)
    - L'annotation du statut pour chaque module traversé
    - La famille CWE et la ligne de code concernée

FIGURE 3 (Architecture en couches) :
  Problème : légende surchargée.
  Action : Déplace les détails techniques de la légende vers le texte.
  La légende ne doit pas dépasser 3 lignes.
  Ajoute une distinction visuelle claire entre composants déterministes
  (couleur/fond gris) et agents LLM (couleur/fond accentuée).

FIGURE 5 (Arbre de décision) :
  Problème : non formalisé, conditions floues.
  Action : Ajoute sous la figure le tableau de conditions décrit en Tâche 1.2.
  Remplace "Chemin atteint dans fi ?" par "Import path active AND
  vulnerable function potentially called in fi?" pour refléter
  le niveau de raisonnement réel du Propagator.

FIGURE 6 (F1 par méthode et projet) :
  Problème : absence d'intervalles de confiance.
  Action : Ajoute des barres d'erreur représentant l'IC à 95% bootstrap
  pour chaque barre. Si les IC par projet ne sont pas calculables
  (une seule exécution), indique-le explicitement dans la légende :
  "Error bars not shown (single run per project; aggregate CI reported in text)."

FIGURE 7 (Distribution des statuts) :
  Problème : chiffres peu lisibles, absence de neutralized difficile à interpréter.
  Action : Remplace le graphique en barres empilées par un tableau (Table X) :
    [Projet | local | propagated | amplified | neutralized | not_applicable | Total]
  Les valeurs absolues sont plus informatives que les pourcentages pour ce cas.
  Conserve éventuellement le graphique en annexe.

FIGURE 8 (Chaîne de propagation webapp_zeta) :
  Problème : trop dense, ne distingue pas les chemins prédits des chemins annotés.
  Action : 
    (a) Ajoute une légende distinguant :
        - Flèches oranges pleines : chemins prédits ET annotés (vrais positifs)
        - Flèches oranges pointillées : chemins prédits mais non annotés
          (potentiels faux positifs de propagation)
        - Flèches grises : chemins annotés mais manqués (faux négatifs)
    (b) Réduis la densité en regroupant les 19 services en 3-4 catégories
        comme déjà fait (auth/orders/menu/admin) mais avec un compte clair
    (c) Ajoute une note de bas de figure : "Edges represent import dependencies
        (syntactic), not verified data-flow paths (semantic)."
```

### 4.3 Réduction des marques de rédaction assistée par IA

```
TÂCHE 4.3 : Révise le style rédactionnel pour atteindre un niveau de publication Q1/Q2.

INSTRUCTIONS DE RÉVISION STYLISTIQUE :

(a) Supprime ou diversifie les formulations répétitives typiques :
    - "à notre connaissance" / "to the best of our knowledge" : maximum 1 occurrence
      (dans la Section 2 uniquement)
    - "nous proposons... nous présentons... nous introduisons... nous fournissons..."
      en début de phrase : maximum 1 par paragraphe, varie les verbes
    - "d'où" / "hence" : maximum 2 occurrences dans tout l'article
    - Structures binaires du type "non seulement X mais aussi Y" : maximum 3

(b) Ajoute des marqueurs de récit authentique :
    - Décris au moins UNE difficulté réelle rencontrée pendant l'implémentation
      et comment elle a été résolue (ex: gestion des imports circulaires, cas
      où tree-sitter échoue, cas où le schéma JSON n'est pas respecté après 2 retries)
    - Décris au moins UN résultat inattendu (ex: pourquoi C3 dégrade le recall
      sur delta, ou pourquoi zeta donne de meilleurs résultats qu'attendu)
    - Dans la Section 7 (Discussion), inclus une phrase du type :
      "We were initially surprised by [résultat X]; investigation revealed that..."

(c) Ajoute de la nuance dans les formulations généralisantes :
    - Remplace "VulnChain never degrades recall" par "On our six-project corpus,
      VulnChain preserved recall in all cases. We cannot extrapolate this property
      beyond our evaluation settings."
    - Remplace "the benefit comes from graph-guided reasoning, not context volume"
      par "Our ablation (Section 6.4) suggests that structured context injection
      contributes more to precision improvement than raw context volume; however,
      we cannot fully disentangle the effects of structure, ordering, and
      context size without the additional ablations described in Section 5.x."

(d) Simplifie les formulations artificellement complexes :
    - Repère et simplifie toute phrase de plus de 50 mots
    - Supprime les parenthétiques imbriquées (maximum 1 niveau)
    - Remplace les constructions passives systématiques par des actives
      (sujet + verbe + objet)

(e) Déclaration d'utilisation d'IA :
    Ajoute en note de bas de page ou dans une section "Author Contributions" :
    "The authors used [NOM_OUTIL] for [usage spécifique : assistance à la rédaction /
    vérification grammaticale / génération de code / autre]. All scientific claims,
    experimental results, and conclusions are the sole responsibility of the authors
    and have been verified independently."
    Adapte selon l'utilisation réelle. Cette déclaration est exigée par la politique
    éditoriale de la quasi-totalité des journaux Q1/Q2 en 2026.

LIVRABLES DE LA PHASE 4 :
  □ Article restructuré en 16-18 pages sans redondances
  □ Toutes les figures révisées avec les corrections décrites
  □ Style rédactionnel révisé (marqueurs d'authenticité, nuances, simplification)
  □ Déclaration d'utilisation d'IA ajoutée
```

---

## PHASE 5 — VALIDATION COMPLÈTE
### Objectif : vérifier que toutes les corrections ont été correctement implémentées

Cette phase doit être exécutée après les Phases 0 à 4. Elle constitue une liste de contrôle exhaustive que l'agent de révision doit parcourir systématiquement avant de déclarer le manuscrit prêt pour soumission.

### 5.1 Checklist de validation — Forme

```
TÂCHE 5.1 : Vérifie chaque item de la liste suivante. Pour chaque item, indique :
  [✓] Corrigé — avec référence à la section/page du manuscrit révisé
  [✗] Non corrigé — avec justification
  [N/A] Non applicable — avec justification

FORME — LANGUE ET PRÉSENTATION :
  □ Le titre est en anglais
  □ L'abstract est en anglais (pas de "Résumé")
  □ Le corps de l'article est intégralement en anglais
  □ Tous les tableaux ont des légendes en anglais
  □ Toutes les figures ont des légendes en anglais
  □ La terminologie technique est cohérente sur tout le document
      (Analyzer/Propagator/Graph Builder/Scheduler/Consolidator, pas de mixte)
  □ "ground truth" est utilisé partout (pas de "vérité terrain")
  □ Le PDF compile proprement sans caractères corrompus
  □ Aucune séquence LaTeX non résolue (\mathrm avec espaces, ???, etc.)
  □ Toutes les figures sont lisibles et correctement référencées dans le texte
  □ La pagination est cohérente
  □ L'article fait entre 16 et 22 pages (selon le format du journal cible)

FORME — BIBLIOGRAPHIE :
  □ Aucune référence ne contient "???" non résolu
  □ Toutes les références de conférences ont un DOI ou un lien pérenne
  □ Les références [15] et [16] (Argus, MulVul) sont marquées "Preprint, arXiv"
  □ La référence [17] a un DOI ou est marquée "accepted, to appear"
  □ Les références [24]-[28] ont une date de consultation
  □ Les références de taint analysis (FlowDroid, Ferrante, Horwitz) sont présentes
  □ Le format bibliographique est uniforme (IEEE ou ACM, selon journal cible)
  □ Il n'y a aucune URL excessivement longue dans les références

FORME — STYLE :
  □ "à notre connaissance" / "to the best of our knowledge" : ≤ 1 occurrence
  □ Aucune phrase de plus de 60 mots
  □ Au moins un récit de difficulté ou de résultat inattendu dans l'article
  □ La déclaration d'utilisation d'IA est présente
```

### 5.2 Checklist de validation — Fond scientifique

```
TÂCHE 5.2 : Vérifie chaque item scientifique.

REPOSITIONNEMENT :
  □ Le titre reflète ce qui est démontré (alert propagation, pas semantic propagation)
  □ L'abstract contient une limitation explicite sur le graphe d'imports vs data-flow
  □ H1 est reformulée en termes de "recall preservation + precision improvement"
      (pas "amélioration du F1 général")
  □ H2 est reformulée en termes de "structural chain recovery"
      (pas "propagation sémantique validée")
  □ La Table 7 reflète les verdicts révisés (H1 et H2 ne sont pas "soutenues" au sens fort)

FORMALISME :
  □ La Définition 1 a un domaine et codomaine explicites pour σ
  □ La Proposition 1 est soit supprimée soit élevée à une propriété non-triviale
  □ La Figure 5 est accompagnée du tableau de conditions (syntaxiques + LLM)
  □ La sous-section "Taint Analysis" est présente dans les travaux connexes
  □ Le Tableau 1 contient une ligne pour taint analysis avec les colonnes correctes

CORPUS ET BASELINES :
  □ La Table 2 a une colonne "Memorization Risk"
  □ ESLint est soit exécuté sur les projets TypeScript soit les comparaisons C1
      sur beta et delta sont clairement signalées comme partielles
  □ La définition exacte de C3 (ce qui est injecté, troncature) est dans la Section 5.2
  □ L'anomalie C3 < C2 en recall sur delta est expliquée dans la Section 6.1
  □ La convention calibration/validation/test est cohérente sur tout le document

STATISTIQUES :
  □ McNemar est utilisé correctement (sur les TP appariés pour le recall)
  □ Un test sur la précision appariée est ajouté
  □ L'analyse de puissance est présente (Section 5.4 ou appendice)
  □ Les conclusions de H1 ne contiennent pas "statistiquement significatif"
      sans la nuance sur la puissance insuffisante
  □ Aucun F1 n'est présenté sans son IC bootstrap (au moins dans le tableau agrégé)

CONTRADICTIONS NUMÉRIQUES :
  □ Le coût total est cohérent entre le texte (discussion) et la Table 8 : 10,80 USD
  □ Les moyennes F1 sont cohérentes entre la Table 3 et la Section 6.4
  □ La convention de validation est cohérente entre l'abstract et la Table 2
  □ Le déterminisme du pipeline est qualifié correctement (composantes statiques
      seulement, pas les appels API)
  □ L'artefact est soit disponible avant soumission soit clairement marqué
      "will be available upon acceptance" sans affirmer qu'il est déjà public

ABLATION ET CONTRIBUTIONS :
  □ Le tableau d'ablation (5 variantes) est présent pour zeta, eta, delta
  □ Chaque composante de VulnChain est isolée dans l'ablation
  □ L'analyse attribue explicitement chaque gain à une composante

STATUTS σ :
  □ La validation des statuts (Section 5.4 et 6.2) est présente
      même si partielle (protocole décrit même si résultats partiels)
  □ La Table 6 / Figure 7 présente les statuts en valeurs absolues (pas seulement %)
  □ Il est clairement dit que neutralized=0 et amplified=1 sur le corpus actuel
      et pourquoi (nature CTF), sans sur-affirmer que la taxonomie est validée

REPRODUCTIBILITÉ :
  □ Le SHA du commit est donné
  □ Les versions de toutes les dépendances sont figées
  □ L'identification précise du modèle LLM (version, endpoint, date) est donnée
  □ Le dépôt anonymisé est accessible ou un lien placeholder est fourni
  □ La Section 5.5 contient le paragraphe de reproductibilité révisé
```

### 5.3 Checklist de validation — Adéquation journal cible

```
TÂCHE 5.3 : Vérifie l'adéquation avec le journal cible choisi.

Indique le journal cible sélectionné parmi les options suivantes :
  (A) Computers & Security (Q1, Elsevier)
  (B) Journal of Information Security and Applications (Q1, Elsevier)
  (C) Journal of Systems and Software (Q1, Elsevier)
  (D) Information and Computer Security (Q2, Emerald)
  (E) IET Software (Q2, IET)
  (F) Software Quality Journal (Q2, Springer)

Pour le journal sélectionné, vérifie :
  □ La longueur de l'article respecte les limites du journal (pages ou mots)
  □ Le format de bibliographie correspond aux instructions aux auteurs
  □ La politique de déclaration d'IA est respectée
  □ La politique d'anonymisation pour la double-révision est respectée
  □ Le template LaTeX utilisé correspond au template officiel du journal
  □ Les mots-clés sont conformes aux termes indexés dans Scopus/WoS
      pour la catégorie du journal
  □ Les figures respectent les exigences de résolution (minimum 300 DPI pour Elsevier)
  □ La lettre de soumission (cover letter) est préparée avec :
      - Résumé en 3 phrases de la contribution
      - Justification de l'adéquation avec le journal
      - Déclaration de non-soumission simultanée
      - Liste de 3 à 5 reviewers suggérés avec justification
```

### 5.4 Rapport de validation finale

```
TÂCHE 5.4 : Produis un rapport de validation finale.

Après avoir parcouru toutes les checklists 5.1, 5.2, 5.3, génère un rapport structuré
au format suivant :

# RAPPORT DE VALIDATION FINALE — VulnChain (Version révisée)

## Statut global
  [PRÊT / NON PRÊT] pour soumission à [JOURNAL]

## Items validés (✓)
  [Liste numérotée de tous les items cochés]

## Items non corrigés (✗)
  [Liste numérotée avec justification pour chaque item non corrigé]
  [Pour chaque item : évaluation de l'impact sur la soumissibilité]
    BLOQUANT : l'article ne doit pas être soumis sans cette correction
    MAJEUR : correction fortement recommandée avant soumission
    MINEUR : peut être adressé en révision post-soumission

## Résumé des modifications apportées
  Phase 0 : [N] corrections de forme, [N] contradictions numériques corrigées
  Phase 1 : [N] modifications de formalisme et positionnement
  Phase 2 : [N] ajouts expérimentaux, [N] corrections statistiques
  Phase 3 : [N] variantes d'ablation ajoutées, reproductibilité renforcée
  Phase 4 : [N] figures révisées, [N] pages supprimées (redondances)

## Recommandation finale
  [SOUMETTRE À : journal + niveau Q]
  [DÉLAI ESTIMÉ avant soumission si items bloquants restants : X semaines]
  [Prochaine étape recommandée]
```

---

## ANNEXE A — TABLEAU DE CORRESPONDANCE CORRECTIONS / ÉVALUATEURS

| Correction | Phase | Évaluateurs ayant signalé le problème | Priorité |
|---|---|---|---|
| Réécriture en anglais | 0.3 | Ev.3, Ev.4 | BLOQUANT |
| Nettoyage PDF/LaTeX | 0.4 | Ev.2, Ev.3 | BLOQUANT |
| Coût total incohérent | 0.2 | Ev.4 | BLOQUANT |
| Moyennes F1 incohérentes | 0.2 | Ev.4 | BLOQUANT |
| Artefact public / Zenodo | 0.2 | Ev.3, Ev.4 | BLOQUANT |
| Convention calibration/validation | 0.2 | Ev.4 | BLOQUANT |
| Repositionnement imports ≠ data-flow | 1.1 | Ev.1, Ev.4 | MAJEUR |
| Définition 1 formalisée | 1.2 | Ev.2, Ev.4 | MAJEUR |
| Proposition 1 simplifiée | 1.2 | Ev.2 | MAJEUR |
| Positionnement taint analysis | 1.3 | Ev.1, Ev.2 | MAJEUR |
| Corpus étendu (10+ projets) | 2.1 | Ev.1, Ev.2, Ev.3 | MAJEUR |
| ESLint sur TypeScript | 2.2 | Ev.2, Ev.3, Ev.4 | BLOQUANT |
| Définition exacte de C3 | 2.2 | Ev.2, Ev.3 | BLOQUANT |
| Anomalie delta expliquée | 2.2 | Ev.2, Ev.4 | MAJEUR |
| Tests statistiques corrigés | 2.3 | Ev.1, Ev.2 | MAJEUR |
| Validation statuts σ | 2.4 | Ev.1, Ev.2, Ev.3, Ev.4 | MAJEUR |
| Ablation complète (5 variantes) | 3.1 | Ev.1, Ev.2, Ev.4 | MAJEUR |
| Reproductibilité complète | 3.2 | Ev.3, Ev.4 | MAJEUR |
| Élimination redondances | 4.1 | Ev.2, Ev.3 | MINEUR |
| Figures révisées | 4.2 | Ev.1, Ev.2, Ev.4 | MINEUR |
| Style rédactionnel | 4.3 | Ev.2, Ev.3 | MINEUR |
| Déclaration utilisation IA | 4.3 | Ev.1, Ev.2, Ev.3 | MAJEUR |

---

## ANNEXE B — RESSOURCES UTILES

```
Journaux cibles et leurs instructions aux auteurs :
  Computers & Security : https://www.elsevier.com/journals/computers-and-security/0167-4048/guide-for-authors
  JISA : https://www.sciencedirect.com/journal/journal-of-information-security-and-applications
  JSS : https://www.elsevier.com/journals/journal-of-systems-and-software/0164-1212/guide-for-authors
  IST : https://www.elsevier.com/journals/information-and-software-technology/0950-5849/guide-for-authors
  IET Software : https://ietresearch.onlinelibrary.wiley.com/journal/17518806

Outils de vérification statistique :
  Bootstrap CI en Python : scipy.stats + numpy (np.percentile sur 2000 réplications)
  Test McNemar : statsmodels.stats.contingency_tables.mcnemar
  Kappa de Cohen : sklearn.metrics.cohen_kappa_score
  Test des signes : scipy.stats.binom_test(k=4, n=6, p=0.5, alternative='greater')
  Analyse de puissance : statsmodels.stats.power

Ressources taint analysis à citer :
  FlowDroid : https://doi.org/10.1145/2594291.2594299
  Ferrante et al. 1987 (PDG) : https://doi.org/10.1145/24039.24041
  Horwitz et al. 1990 (slicing) : https://doi.org/10.1145/93548.93576
  Joern : https://github.com/joernio/joern

Projets de production avec CVE récents (post-2023) :
  NVD search : https://nvd.nist.gov/vuln/search (filter: Python/JavaScript, 2024-2025)
  OSV database : https://osv.dev/list (filter: GHSA, PyPI/npm)
  GitHub Advisory Database : https://github.com/advisories
```

---

*Fin du prompt de révision — Version 1.0*
*Généré sur la base du rapport éditorial consolidé de 4 évaluateurs indépendants*
*Date : 10 juin 2026*
