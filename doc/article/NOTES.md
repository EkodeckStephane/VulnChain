# Notices, alertes et valeurs à confirmer — article VulnChain

Ce fichier centralise toutes les **notices**, **alertes** et **valeurs cibles**
qui figuraient auparavant dans `article-vulnchain.tex` (macros `\note{}` et
commentaires d'alerte). Le `.tex` a été nettoyé de ces marques pour rester
lisible ; ce document reste la **référence de vérité** tant que l'évaluation
complète n'est pas finalisée.

> ✅ **MISE À JOUR 2026-05-23 (Sprint 16) — le `.tex` est désormais FACTUEL.**
> Les sections Résultats, Discussion, Conclusion et le résumé ont été réécrites
> sous cadrage **« préliminaire honnête »** : seuls les chiffres réels de §1
> ci-dessous figurent dans le `.tex`. Les valeurs cibles fabriquées (§2) ont été
> **retirées** ; la matrice de confusion H2 et la table de qualité H3 ont été
> **supprimées** (aucune donnée). H2/H3 sont présentés comme « campagne en cours ».
> La section §2 ci-dessous est conservée comme **archive** de ce qui a été retiré.
>
> ⚠️ **Historique — scénario « résultats souhaités » (RETIRÉ du `.tex`).**
> Avant le Sprint 16, les sections Résultats/Discussion étaient rédigées sous
> l'hypothèse de résultats souhaités. Ces cibles ne doivent **jamais** revenir
> dans le `.tex` sans avoir été réellement mesurées.

> 🔄 **MISE À JOUR 2026-05-30 (Sprint 24) — le `.tex` est REFRAMÉ sur la campagne v13.**
> Décision utilisateur : reframer la contribution + viser une revue Springer.
> Le `.tex` ne repose **plus** sur la campagne pygoat/dvpwa/gamma (§1 ci-dessous,
> désormais **ARCHIVE**) mais sur la campagne **v13** (`deepseek-chat`, 4 projets :
> alpha, epsilon, zeta, eta dont **eta = hold-out**). Voir
> `sprints/sprint-24-article-springer-reframe/`.
>
> **Nouveau récit (remplace le seuil binaire ΔF1 ≥ 0,15) :**
> 1. VC ≥ C2 partout, **rappel préservé** ; gain de **précision** sur projets denses
>    (zeta FP 13→9, eta 7→6).
> 2. **C3 (contexte brut) est NUISIBLE** (zeta P=0,24, 47 FP) ; la propagation
>    **structurée** fait l'inverse → le bénéfice vient de la structure, pas du volume.
> 3. **H2 mesuré au niveau structurel** : zeta 3/4 chaînes GT, 28 relations / 6 CWE.
>    La précision *sémantique* des statuts σ reste à annoter (priorité).
>
> **Chiffres v13 de référence (vérifiés) :**
>
> | Projet | C1 | C2 | C3 | VC | Δ(VC−C2) | Δ(VC−C3) |
> |---|---|---|---|---|---|---|
> | alpha | 0,45 | 0,83 | 0,78 | 0,83 | 0,00 | +0,05 |
> | epsilon | 0,20 | 0,40 | 0,29 | 0,40 | 0,00 | +0,11 |
> | zeta | 0,25 | 0,60 | 0,38 | **0,67** | +0,06 | +0,29 |
> | eta (hold-out) | 0,44 | 0,53 | 0,42 | **0,56** | +0,03 | +0,14 |
> | Moyenne | 0,34 | 0,59 | 0,47 | **0,61** | +0,02 | +0,15 |
>
> Source : `experimentations/v13/deepseek-chat/<projet>/{h1,h2}_metrics.json`.
> Figures : `experimentations/v13/article_figures/` (copiées dans `overleaf/figures/`).
> **Reste pour soumission : conversion sn-jnl (S24.2), annotation sémantique H2/H3, DOI.**

---

## 1. Valeurs RÉELLES mesurées (H1 — `h1_metrics.json`) — NE PAS PERDRE

Mesures réelles à ce jour (référence factuelle). VulnChain ne dépasse réellement
le seuil $\Delta F1 \geq 0{,}15$ que sur **2 projets sur 5** (pygoat, webapp_gamma).

| Projet | C₁ SAST | C₂ LLM iso. | C₃ LLM+ctx | VulnChain | ΔF1 | H1 |
|---|---|---|---|---|---|---|
| pygoat | 0,063 | 0,051 | 0,047 | **0,348** | +0,297 | ✓ |
| webapp_gamma | 0,000 | 0,000 | 0,000 | **0,247** | +0,247 | ✓ |
| webapp_epsilon | 0,000 | 0,258 | 0,333 | 0,345 | +0,087 | ✗ |
| webapp_alpha | 0,000 | 0,200 | 0,286 | 0,200 | +0,000 | ✗ |
| dvpwa | 0,000 | 0,000 | 0,000 | 0,000 | +0,000 | ✗ |

**Détail pygoat (réel, solide)** : P = 0,229 ; R = 0,727 ; F1 = 0,348 (TP=8, FP=27,
FN=3, n_truth=11). McNemar χ² = 49,6 ; p = 1,9×10⁻¹². Bootstrap 95 % :
VulnChain [0,20 ; 0,47] vs C₂ [0,00 ; 0,08] (disjoints).

---

## 2. Valeurs CIBLES (fabriquées, scénario souhaité) — à remplacer

Ces valeurs n'ont **pas** été mesurées ; elles illustrent le scénario cible.

- **Résumé** : ΔF1 = 0,18 (0,15 → 0,33) ; 82 % chemins/statuts.
- **§7 RQ1 — Table H1** : version « tout-vert » (7 projets, tous ✓, F1 moyen
  0,16 → 0,34, ΔF1 +0,18). La vraie table est en §1 ci-dessus.
- **§7 RQ2 — H2 propagation** : 82 % exactitude des chemins (Wilson [0,74 ; 0,88]) ;
  80 % exactitude statut ; κ de Cohen = 0,74 ; matrice de confusion (Table 9).
  → **Réalité : annotations H2 non remplies** (`annotations_h2.*.jsonl` vides).
- **§7 RQ2 — Étude de cas 2 (neutralisation)** : exemple représentatif à confirmer
  sur webapp_gamma/epsilon.
- **§7 RQ3 — H3 qualité** : grille en aveugle (has_path 95 %, has_verification
  91 %, Likert 4,1 vs SAST 8 %/0 %/2,1) ; Wilcoxon p < 0,01.
  → **Réalité : templates H3 générés mais non remplis.**
- **§7 RQ4 — Ablation** : C₂→C₃ = +0,06 ; C₃→VulnChain = +0,13 (dérivés de la
  table cible).
- **§8 Discussion** : interprétations bâties sur les valeurs cibles ci-dessus.

---

## 3. Notices factuelles (anciennes `\note{RÉALITÉ …}`)

- **§5.2 Jeux de données** : 5 projets web systématiques (Sprint 15) + 2
  applications de référence (Sprint 14) ; 5 projets disposent de métriques
  complètes ; **webapp_beta** et **webapp_delta** non finalisés (comptes truth
  inconnus → marqués « — » dans la table).
- **§5.3 Baselines** : trois baselines réellement exécutées (C₁ SAST, C₂ LLM
  isolé, C₃ LLM + contexte) + VulnChain.
- **§5.4 Configuration LLM** : deux modèles selon le lot — `deepseek-chat`
  (Sprint 14) et `gemini-3-flash-preview` (Sprint 15).

---

## 4. Travaux restants (`\todo` encore dans le `.tex`)

- §9 Menaces à la validité (4 sous-sections).
- §10 Conclusion et travaux futurs.
- Déclarations (financement, contributions des auteurs).
- Disponibilité des données / du code (URLs à fournir).
- Annexes A (prompts complets), B (schémas JSON), C (résultats supplémentaires).
- Table §5.2 : compléter les comptes `truth` de webapp_beta / webapp_delta.

---

## 5. Avant soumission — liste de contrôle

1. Remplacer toutes les **valeurs cibles** (§2) par les mesures finales, ou
   revenir au reporting factuel (§1) et ajuster le discours. — ✅ **fait (Sprint 16)** :
   le `.tex` est revenu au reporting factuel.
2. Remplir les annotations H2/H3 pour quantifier réellement RQ2/RQ3.
3. Finaliser webapp_beta / webapp_delta (ou les exclure explicitement). — ✅ exclus
   explicitement des analyses quantitatives.
4. Aligner le **résumé** sur les chiffres finaux. — ✅ **fait (Sprint 16)**.
5. Mettre à jour la liste des auteurs / déclarations / URLs de disponibilité. —
   ✅ déclarations ajoutées ; ⏳ URL/DOI de disponibilité à insérer.

---

## 6. Après validation encadreur — mise en conformité complète

Feuille de route consolidée à partir des trois audits (interne + deux enseignants).
À traiter une fois l'encadreur ayant validé l'approche et la structure. Ordre par
impact.

### 6.1 Compléter les données (BLOQUANT pour des résultats publiables)

> **DIAGNOSTIC (2026-05-23) — le « 100 % propagated » est un proxy de figure, pas
> le comportement du propagateur.** Cellule 22 de `notebooks/nb_pygoat.ipynb` :
> sans annotation H2, `status_counts` est calculé par soustraction
> `propagated = len(final.detailed_vulnerabilities) − len(final.neutralized) − len(final.amplified)`
> = 35 − 0 − 0 = 35. La figure range donc TOUTES les vulns détectées
> (majoritairement locales, sans statut σ) dans « propagated ». Elle ne mesure
> pas le propagateur. Le vrai fait : `final.neutralized = []` et
> `final.amplified = []` dans `final_report.json`. Le prompt du propagateur
> (`src/vulnchain/prompts/propagator_prompt.md`) est correct ; la consolidation
> (`agents/consolidation.py`) route correctement `inherited.status`. **Le maillon
> non vérifiable est en amont** : les rapports par module (LocalReport /
> PropagatedReport.vulnerabilities_inherited) ne sont PAS persistés.

- [ ] **Persister les rapports par module** lors d'un run (dump des
      `PropagatedReport` avant consolidation) pour savoir si
      `vulnerabilities_inherited` est non vide et quels statuts sont émis.
- [ ] **Selon le constat :**
      - si `vulnerabilities_inherited` est quasi vide → le LLM ne re-signale pas
        les vulns amont comme héritées : revoir comment le contexte amont est
        injecté et la consigne de re-classification.
      - si des héritées existent mais toujours `propagated` → revoir prompt /
        parsing des statuts NEUTRALIZED/AMPLIFIED.
- [ ] **Corriger le proxy de figure** (cellule 22) : ne plus compter les vulns
      locales comme `propagated`. La distribution σ ne doit porter que sur les
      vulnérabilités *héritées* réellement classées (ou afficher « non évalué »
      tant que H2 n'est pas annoté).
- [ ] **Finaliser l'annotation H2** une fois le point ci-dessus réglé.
- [ ] **Finaliser l'annotation H2** (chemins + statuts de référence) sur au moins
      pygoat, gamma, epsilon. Fichiers `annotations_h2.*.jsonl` actuellement vides.
- [ ] **Finaliser l'annotation H3** (grille has_path / has_verification / Likert)
      avec un protocole explicite (cf. 6.3).
- [ ] **Finaliser webapp_beta / webapp_delta** pour passer de 5 à 7 projets H1.
- [ ] Une fois fait : **régénérer** Table H1, figures H2/H3, et **réinjecter** les
      vrais chiffres dans le `.tex`.

### 6.2 Source unique de vérité (cause racine des contradictions passées)
- [ ] Générer **toutes** les tables et figures de résultats **automatiquement**
      depuis les `*_metrics.json` (un script `build_results.py` + macros LaTeX
      `\input{}`). Interdire toute recopie manuelle de chiffre dans le `.tex`.

### 6.3 Durcir la méthodologie
- [ ] **Protocole d'annotation** : ≥ 2 annotateurs, arbitrage par un tiers, κ
      inter-annotateurs réel (et non prédiction-vs-vérité), commit SHA du code
      annoté. (NB : le `.tex` mentionne déjà ce protocole comme « prévu ».)
- [x] **Expérience de contrôle mono-modèle** : ✅ **fait (Sprint 24)** — la campagne
      v13 utilise un **modèle unique** (`deepseek-chat`) pour toutes les méthodes et
      tous les projets ; la moyenne globale est désormais légitime.
- [ ] **Documenter la config SAST** (jeux de règles Bandit/Semgrep/ESLint, mapping
      CWE) pour que les F1 bas des baselines soient crédibles.
- [x] **Justifier le seuil** $\Delta F1 \geq 0{,}15$ : ✅ **retiré (Sprint 24)** au
      profit de la décomposition précision/rappel (gain de précision à rappel
      constant) et du contraste avec C3.

### 6.4 Renforcer le fond (critiques de relecteurs experts)
- [ ] **Import ≠ flux de données.** Reconnaître que le graphe d'imports ne *prouve*
      pas une propagation ; ajouter au moins une couche appel/data-flow, ou
      expliciter franchement cette limite (graphe multicouche : import / call /
      data-flow / route).
- [ ] **Travaux connexes manquants** : taint analysis, IFDS/IDE, CodeQL, Joern/CPG.
- [ ] **Sous-section « Différence précise avec les plus proches »** (LLMxCPG /
      Argus / MulVul) après le tableau de positionnement.

### 6.5 Conformité Springer (finale)
- [ ] Basculer `\documentclass{article}` → template **`sn-jnl`** ;
      style biblio **`sn-mathphys-num`** (au lieu de `unsrt`).
- [ ] Résumé ≤ 250 mots (vérifier après réécriture finale), 4–6 mots-clés.
- [ ] Compléter les **déclarations** : URL/DOI de disponibilité (Zenodo), financement
      réel, ORCID des auteurs.
- [ ] **DOI** des références ; distinguer publiés / acceptés / arXiv.

### 6.6 Figures (qualité éditoriale)
- [ ] Exporter en **vectoriel** (PDF/SVG) les figures contenant du texte/graphes
      (5, 9, 10, 11, 12) ; 300 dpi minimum sinon.
- [ ] **Légendes auto-suffisantes** (code couleur TP/FP/FN, n, source, modèle).
- [ ] Accessibilité N&B (formes + couleurs).
- [ ] Remplacer la figure F1 mono-projet (pygoat) par un **graphe multi-projets**
      (barres groupées ou forest plot avec IC95 %).
- [ ] Vérifier la lisibilité du graphe réel pygoat (Fig. `code_graph`) ; sinon
      sous-graphe explicatif.

### 6.7 Langue / style
- [ ] Uniformiser la terminologie ; statuts en anglais (clés JSON) avec une phrase
      d'explication.
- [ ] Réduire les formulations « mémoire » restantes ; resserrer l'Approche (longue)
      au profit des Résultats.
