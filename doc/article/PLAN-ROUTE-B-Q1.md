# Plan Route B — Reconstruction scientifique de VulnChain pour une ACCEPTATION Q1

> **Objectif : article ACCEPTÉ en revue de rang Q1** (pas seulement soumis).
> Ce niveau d'exigence a trois conséquences par rapport à une simple soumission :
>
> 1. **Aucun lot ne peut être sacrifié.** Les reviewers d'une nouvelle soumission
>    vérifieront les 17 défauts critiques+majeurs. Il n'y a pas de « repli ».
> 2. **Le résultat doit être fort, pas seulement rigoureux.** Le gain actuel
>    (+0,03 de F1 macro) ne suffit pas à porter un Q1. La contribution qui doit
>    **réussir** est la **validation de la propagation et des statuts** (WP2/WP3).
> 3. **Le calendrier inclut le cycle de review** (6–18 mois, souvent une révision
>    majeure). Acceptation avant soutenance ⇒ soutenance éloignée **ou** revue Q1 à
>    cycle rapide.
>
> **⚠️ Décision bloquante à confirmer avec l'encadreur :** l'école exige-t-elle un
> article **soumis** ou **accepté** avant soutenance ? Les deux règles diffèrent d'environ
> un an de calendrier. Ce plan suppose **accepté** (l'exigence la plus haute).

---

## 0. Résumé exécutif

| Élément | Valeur |
| --- | --- |
| Objectif | Article **accepté** en Q1 — chaque revendication prouvée, résultat robuste **et fort** |
| Défauts couverts | D1–D17 (critiques + majeurs) **intégralement**, D18–D20 (mineurs) |
| Lots de travail | 11 (WP1–WP11), tous obligatoires |
| Effort reconstruction | **28 à 40 semaines-personne** (≈ 5 à 7 mois calendaires avec parallélisation) |
| **+ Cycle de review Q1** | **+ 6 à 18 mois** (soumission → révision majeure → décision) |
| **Horizon acceptation réaliste** | **≈ 12 à 24 mois** à partir du lancement |
| Contribution qui doit réussir | **WP2/WP3** — propagation et statuts validés sémantiquement |
| Risque n°1 d'acceptation | Effet trop modeste / statuts non fiables → pas d'article Q1 |
| Ressources indispensables | 2ᵉ annotateur expert, budget API multi-modèle, machine Joern/CodeQL, corpus anti-contamination |

**Message clé.** L'acceptation Q1 ne récompense pas « avoir répondu aux reviewers » ;
elle récompense **une contribution nouvelle, correcte et empiriquement convaincante**.
La Route B ne se contente donc pas de corriger les défauts : elle doit faire de la
propagation sémantique un **résultat positif, robuste et significatif**. Si ce résultat
n'émerge pas, il faut le savoir tôt (jalon Go/No-Go, §5).

---

## 1. Ce que l'acceptation exige EN PLUS d'une soumission

| Exigence | Soumission | **Acceptation Q1** |
| --- | --- | --- |
| Défauts critiques D1–D3 traités | Oui | Oui |
| Défauts majeurs D4–D17 traités | Partiellement tolérable | **Intégralement** |
| Résultat positif et **fort** | Non requis | **Requis** (un gain modeste ou un résultat nul est rejeté) |
| Robustesse (multi-modèle, répétitions) | Souhaitable | **Requise et convaincante** |
| Comparaison SOTA gagnante ou à parité argumentée | Optionnelle | **Requise** |
| Cycle de révision majeure anticipé | Non | **Oui — prévoir 1 à 2 rounds** |
| Artefact reproductible | Recommandé | **Vérifié par les reviewers** |

**Conséquence stratégique.** Le cœur scientifique n'est plus le +0,03 de F1 (H1), mais
la **validation de $\Sigma$ = {propagated, neutralized, amplified, not_applicable}** sur
une vérité terrain de propagation. C'est là que se joue l'acceptation.

---

## 2. Cartographie défauts → lots de travail

| Défaut(s) du rapport | Gravité | Lot |
| --- | --- | --- |
| D1 — import ≠ propagation sémantique | Critique | **WP1** |
| D2 — 5/28 chaînes, H2 non soutenue | Critique | **WP2, WP3** |
| D3 — statuts non validés | Critique | **WP2, WP3** |
| D4 — ablation confondue | Majeure | **WP6** |
| D5 — baseline SAST TypeScript incomplète | Majeure | **WP4** |
| D6 — absence de baselines SOTA | Majeure | **WP4** |
| D7 — split calibration/validation contradictoire | Majeure | **WP10** |
| D8 — vérité terrain sous-documentée | Majeure | **WP2** |
| D9 — H3 mesure la présence de champs | Majeure | **WP7** |
| D10 — une seule campagne, un seul modèle | Majeure | **WP5** |
| D11 — contamination sous-estimée | Majeure | **WP8** |
| D12 — artefacts non accessibles | Majeure | **WP9** |
| D13 — contradictions numériques | Majeure | **WP9, WP11** |
| D14 — coût/scalabilité non analysés | Majeure | **WP8** |
| D15 — pas de robustesse aux entrées adverses | Majeure | **WP8** |
| D16 — fallback ne garantit pas les détections locales | Majeure | **WP1** |
| D17 — état de l'art incomplet | Majeure | **WP11** |
| D18–D20 — RQ, Figure 7, références | Mineure | **WP11** |

---

## 3. Les 11 lots de travail (tous obligatoires)

Chaque lot : objectif, défaut ciblé, tâches, outillage, livrables,
**critère d'acceptation Q1** (plus haut que « corrigé »), effort, risque.

### WP1 — Représentation sémantique du programme
- **Défauts** : D1 (critique), D16.
- **Objectif** : remplacer le graphe d'imports par un graphe d'appels/flux, arêtes
  **typées** (`import-seul` / `appel-résolu` / `flux-de-données`).
- **Outillage** : **Joern** (CPG Python + JS/TS, slicing) en colonne vertébrale ;
  **Pysa** (Python) / **CodeQL** (Python+JS) pour le taint ; **PyCG**/**Jelly** en repli
  graphe d'appels.
- **Tâches** : générer le CPG ; typer les arêtes ; **séparer analyse locale et
  classification héritée** (corrige D16) ; vérité terrain de graphe + **P/R du graphe**.
- **Critère Q1 (acceptation)** : le graphe est **validé quantitativement** (P/R publiés)
  et la propagation est définie sur appel/flux — pas seulement « la limite est reconnue ».
- **Effort** : 4–6 sem. — **Risque : élevé** (appels dynamiques, TypeScript).

### WP2 — Vérité terrain de propagation *(contribution centrale)*
- **Défauts** : D2, D3, D8.
- **Objectif** : jeu annoté **riche et équilibré**, ≥ 2 experts indépendants.
- **Schéma par chaîne** : `{ source, sink, chemin(fichiers+lignes), sanitizer,
  statut_attendu }`.
- **Équilibre imposé (§7.3)** : propagations réelles, neutralisations **valides** et
  **incorrectes**, amplifications définies objectivement, chemins **non atteignables**,
  chemins **mixtes**.
- **Protocole** : grille de codage publiée, annotation indépendante, adjudication,
  **κ de Cohen**, décisions publiées.
- **Critère Q1 (acceptation)** : les 4 statuts sont **testés et discriminés** sur des
  cas réels avec accord inter-évaluateurs acceptable ; c'est la base sur laquelle
  VulnChain doit **démontrer** une classification correcte.
- **Effort** : 4–6 sem. calendaires — **Risque : élevé, bloquant** WP3/WP7.

### WP3 — Métriques de propagation *(preuve de la contribution)*
- **Défauts** : D2, D3.
- **Métriques** : P/R/F1 **arête** et **chemin** ; taux de chemins exacts ; distance
  d'édition ; erreurs source/sink ; **matrice de confusion des statuts** sur $\Sigma$.
- **Reporting** : agrégé **et** par jeu de validation (aucune mise en avant de zeta).
- **Critère Q1 (acceptation)** : VulnChain **surpasse** les baselines sur la
  classification des statuts de façon statistiquement défendable. **Jalon Go/No-Go** :
  si les statuts ne sont pas fiables, réorienter la contribution (§5).
- **Effort** : 1–2 sem. — **Risque : moyen** (dépend WP1+WP2).

### WP4 — Baselines fortes et équitables
- **Défauts** : D5, D6.
- **Tâches** : SAST complets (**ESLint** sur beta/delta, versions documentées) ;
  **CodeQL** interprocédural ; **≥ 1 méthode LLM graphe-guidée** (IRIS ou LLMxCPG,
  artefacts publiés) ; budgets de tokens comparables.
- **Critère Q1 (acceptation)** : VulnChain se situe **favorablement** face à ≥ 1
  baseline interprocédurale et ≥ 1 méthode LLM graphe-guidée récente.
- **Effort** : 3–5 sem. — **Risque : élevé** (artefacts tiers, CodeQL).

### WP5 — Campagne multi-modèle et répétitions
- **Défauts** : D10.
- **Tâches** : **≥ 3 familles de modèles** à version figée (un modèle **ouvert
  auto-hébergé** pour l'anti-contamination) ; **plusieurs graines** par modèle×projet ;
  **analyse hiérarchique** (projet, exécution), **IC appariés**, espace négatif défini ;
  prédictions individuelles publiées.
- **Critère Q1 (acceptation)** : les gains **tiennent** sur ≥ 3 modèles et plusieurs
  exécutions (stabilité démontrée, pas seulement mesurée).
- **Effort** : 2–3 sem. + coût API — **Risque : moyen** (budget/quotas).

### WP6 — Ablations à facteur unique
- **Défauts** : D4.
- **Ablations** : ± ordre topologique ; ± étiquettes de statut ; **même budget de
  tokens** C3 vs VC ; même prompt/format ; ± consolidation ; imports vs appels/CPG ;
  ordre aléatoire vs causal ; résumés indépendants vs propagés. Budgets/appels par méthode.
- **Critère Q1 (acceptation)** : la causalité « gain = raisonnement guidé par le graphe »
  est **isolée** et confirmée.
- **Effort** : 2–3 sem. — **Risque : moyen**.

### WP7 — Évaluation de l'exploitabilité réelle
- **Défauts** : D9.
- **Tâches** : **vérification aveugle** par experts ; baselines produisant les **mêmes
  champs** ; **exécution des procédures** en environnement isolé (taux de reproduction) ;
  **séparer chemins triviaux et intermodulaires** ; mesurer exactitude, complétude,
  temps, confiance.
- **Critère Q1 (acceptation)** : supériorité d'exploitabilité **démontrée** (exécution/
  experts), pas conformité de schéma.
- **Effort** : 3–4 sem. — **Risque : élevé** (mobilise des experts).

### WP8 — Contamination, robustesse, scalabilité
- **Défauts** : D11, D14, D15.
- **Contamination** : projets **privés/postérieurs à la coupure**, variantes renommées,
  paires vulnérable/corrigée, mutations sémantiques.
- **Scalabilité** : temps mur, tokens totaux, contexte max, duplication, retries, coût
  par méthode (distinguer nombre d'appels et coût en tokens).
- **Robustesse** : **modèle de menace de l'analyseur**, tests de **prompt injection**
  depuis le code, séparation données/instructions, bornage tokens/expansions.
- **Critère Q1 (acceptation)** : gains **confirmés hors données publiques** ; coûts
  bornés ; robustesse testée — indispensable si l'on revendique le CI/CD.
- **Effort** : 2–3 sem. — **Risque : moyen/élevé** (obtenir des projets privés).

### WP9 — Reproductibilité et artefacts
- **Défauts** : D12, D13.
- **Tâches** : **source unique de vérité** (un script régénère toutes les valeurs du
  manuscrit → supprime D13) ; **archive anonyme** pour reviewers (code, prompts, schémas,
  vérité terrain, sorties brutes, scripts stats, env verrouillé, commits, modèle immuable) ;
  **DOI Zenodo**.
- **Critère Q1 (acceptation)** : les reviewers peuvent **ré-exécuter** ; zéro contradiction.
- **Effort** : 1–2 sem. — **Risque : faible**.

### WP10 — Protocole expérimental propre
- **Défauts** : D7.
- **Tâches** : séparation développement/calibration/validation/**test final gelé** ;
  **chronologie vérifiable des prompts + commits** ; **extension du corpus** (6 projets
  jugés insuffisants).
- **Critère Q1 (acceptation)** : test final gelé, prouvé non utilisé pour le réglage.
- **Effort** : 0,5–1 sem. — **Risque : faible**.

### WP11 — Réécriture du manuscrit
- **Défauts** : D13, D17, D18–D20, overclaims.
- **Tâches** : état de l'art complété (**SemTaint, VulWeaver, MAVUL, VulAgent, Argus,
  SastBench, JitVul, SecVulEval**) ; **calibrage des revendications** (titre/abstract/
  conclusion = seulement le démontré) ; Figure 7 (`local` hors $\Sigma$), numérotation
  RQ, BibTeX nettoyé.
- **Critère Q1 (acceptation)** : cohérence promesses–preuves–conclusion totale (table §15
  du rapport soldée) ; **nouveauté clairement positionnée** face au SOTA.
- **Effort** : 3–4 sem. — **Risque : faible/moyen**.

---

## 4. Séquencement en sprints

```mermaid
flowchart TD
    S25["Sprint 25 — Fondations sémantiques<br/>WP1 (CPG/appels) + WP10 (protocole)"]
    S26["Sprint 26 — Vérité terrain propagation<br/>WP2 (annotation, démarre en //)"]
    S27["Sprint 27 — Métriques + Jalon Go/No-Go<br/>WP3 + réévaluation VulnChain"]
    S28["Sprint 28 — Baselines fortes<br/>WP4 (SAST complet, CodeQL, IRIS/LLMxCPG)"]
    S29["Sprint 29 — Multi-modèle + répétitions<br/>WP5"]
    S30["Sprint 30 — Ablations à facteur unique<br/>WP6"]
    S31["Sprint 31 — Exploitabilité + robustesse<br/>WP7 + WP8"]
    S32["Sprint 32 — Reproductibilité + artefacts<br/>WP9"]
    S33["Sprint 33 — Réécriture + soumission<br/>WP11"]
    REV["Cycle de review Q1<br/>révision majeure → décision (6–18 mois)"]

    S25 --> S27
    S26 --> S27
    S25 --> S28
    S27 --> S29
    S28 --> S29
    S29 --> S30
    S26 --> S31
    S30 --> S31
    S31 --> S32
    S32 --> S33
    S33 --> REV
```

| Sprint | Lots | Effort (sem.-pers.) | Dépendances |
| --- | --- | --- | --- |
| 25 | WP1, WP10 | 5–7 | — |
| 26 | WP2 | 4–6 (calendaire, //) | annotateur externe |
| 27 | WP3 + **Go/No-Go** | 1–2 | WP1, WP2 |
| 28 | WP4 | 3–5 | WP1 |
| 29 | WP5 | 2–3 | WP3, WP4 |
| 30 | WP6 | 2–3 | WP5 |
| 31 | WP7, WP8 | 5–7 | WP2, WP6 |
| 32 | WP9 | 1–2 | WP7, WP8 |
| 33 | WP11 | 3–4 | WP9 |
| — | **Review Q1** | **6–18 mois** | S33 |

---

## 5. Jalon Go/No-Go (spécifique à l'acceptation)

À la fin du **Sprint 27**, avant d'investir dans les baselines/multi-modèle :

- **GO** si VulnChain **classe correctement les statuts** au-dessus des baselines sur la
  vérité terrain WP2, avec un effet non trivial → poursuivre la Route B complète.
- **NO-GO** si les statuts ne sont pas fiables → **réorienter la contribution** avant
  d'avoir tout dépensé : soit recentrer l'article sur le résultat robuste (précision
  sans perte de rappel + C3 nuisible) en visant une revue Q1 **plus tolérante aux
  contributions outil/empiriques**, soit changer d'angle. Mieux vaut pivoter au sprint 27
  que se faire rejeter après 18 mois de review.

> Ce jalon est le principal garde-fou d'acceptation : il empêche d'aller au bout d'un
> plan coûteux si la contribution centrale ne « prend » pas.

---

## 6. Pourquoi il n'y a pas de raccourci vers l'acceptation

Pour une **soumission**, on peut renvoyer certains lots aux « travaux futurs ». Pour une
**acceptation**, les reviewers exigent la couverture complète des critiques + majeurs, et
surtout un **résultat convaincant**. Les deux leviers réels d'acceptation :

1. **La force de la contribution** — la propagation/les statuts doivent constituer un
   résultat positif et robuste (WP2/WP3/WP5). Un gain marginal ne passe pas.
2. **Le positionnement** — la nouveauté doit être établie face à SemTaint, VulWeaver,
   MAVUL, VulAgent, Argus (WP4/WP11). Sinon « incrémental » = rejet.

---

## 7. Ressources et décisions requises (avant Sprint 25)

1. **Règle de l'école : soumis ou accepté ?** — écart ≈ 1 an. **Bloquant.**
2. **Date de soutenance** confirmée → compatibilité avec un cycle de review Q1.
3. **Revue Q1 cible précise** et **son délai moyen de décision** (viser une revue à
   cycle rapide si acceptation avant soutenance).
4. **Second annotateur expert** (WP2) — qui, disponibilité ?
5. **Budget API** multi-modèle (WP5).
6. **Machine** pour Joern/CodeQL (WP1, WP4).
7. **Corpus anti-contamination** (WP8) — accès à des projets privés/récents ?

---

## 8. Prochaines actions immédiates

1. **Réunion encadreur** avec ce document → trancher les 7 points du §7, en priorité
   **soumis vs accepté** et la **revue cible + son délai**.
2. **Dé-risquer WP1 dès la semaine 1** : prototyper Joern sur alpha (Python) et beta (TS).
3. **Lancer WP2 en parallèle** : grille de codage + recrutement du 2ᵉ annotateur (maillon
   le plus long).
4. **Créer le Sprint 25** (`v2/sprints/sprint-25-semantic-graph/`) selon le gabarit projet.
5. **Préparer le Jalon Go/No-Go** (§5) comme critère explicite de fin de Sprint 27.

> **Note méthodologie.** Aucune ligne de code sans story préalable (règle du projet).
> Ce plan est le cadre ; chaque WP se décline en stories atomiques dans son sprint, avec
> section « À lire avant de modifier » et critères d'acceptation.
