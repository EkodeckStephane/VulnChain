# Sprint 24 — Reframing de l'article et cible Springer Nature

- Date de début : 2026-05-30
- Date de fin cible : 2026-06-15
- Objectif : réaligner l'article sur les données réelles v13 et reframer la contribution
  pour une soumission à une revue Springer Nature, en abandonnant le seuil binaire
  $\Delta F1 \geq 0{,}15$ au profit d'un récit empirique défendable (gain de précision
  sans coût en rappel + supériorité sur le contexte naïf + traçabilité).

## Contexte

L'article ([article-vulnchain.tex](../../doc/article/overleaf/article-vulnchain.tex)) rapportait
une campagne **périmée** (pygoat, dvpwa, webapp_gamma) dont le résultat phare (`+0,30` sur
pygoat) ne correspond à **aucune** des expériences réelles définitives (v13). La campagne v13
(`deepseek-chat`, projets alpha/epsilon/zeta/eta) donne des deltas bien plus faibles, mais
soutient un récit **plus solide et honnête** que le seuil 0,15 jamais atteint :

- VulnChain ne dégrade jamais le rappel par rapport à l'analyse LLM isolée (C2) ;
- il améliore la précision sur les projets à forte interdépendance (zeta, eta) par élagage
  des détections non-propageables le long du graphe ;
- l'injection **naïve** du contexte (C3) est nuisible (chute de précision, explosion des FP),
  alors que la propagation **structurée** produit l'effet inverse ;
- la campagne v13 retrouve de **vraies chaînes de propagation inter-modulaires** (zeta : 3/4
  chaînes de la vérité terrain, 28 relations sur 6 familles CWE), contrairement à l'ancienne
  exécution pygoat (« 100 % propagated, aucune mesure »).

Décision utilisateur (2026-05-30) : **reframer la contribution** + viser une **revue Springer
à court terme**. Voir [[project_vulnchain_state]].

## Epics

### Epic 1 — Reframing du contenu de l'article
- Objectif : aligner abstract, corpus, résultats, discussion, conclusion sur v13.
- Stories :
  - [`S24.1` — Reframing v13 + cible Springer](stories/S24.1-reframing-springer.md) — `En revue`

### Epic 2 — Conformité Springer (à venir)
- Objectif : conversion vers le template `sn-jnl.cls`, résumé ≤ 250 mots, déclarations
  complètes, DOI/URL de disponibilité.
- Stories :
  - [`S24.2` — Conversion sn-jnl](stories/S24.2-conversion-sn-jnl.md) — `En revue`

## Bilan
<À remplir en fin de sprint.>
