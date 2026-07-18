# Sprint 16 — Article : version préliminaire honnête pour validation encadreur

- Date de début : 2026-05-23
- Date de fin cible : 2026-05-23
- Objectif : rendre `doc/article/overleaf/article-vulnchain.tex` soumissible pour
  validation par l'encadreur, en corrigeant les incohérences internes et en
  alignant strictement les chiffres sur les données réelles de
  `experimentations/`, sans aucune fabrication de résultats.

## Contexte

Trois audits (un interne + deux enseignants) ont relevé des incohérences
rédhibitoires : contradiction beta/delta, chiffre central instable, et surtout
des figures réelles contredisant les tableaux. La vérification des données brutes
(`experimentations/*/h1_metrics.json`, `*_metrics_summary.json`) confirme que :

- **H1** : VulnChain ne franchit le seuil ΔF1 ≥ 0,15 que sur 2 projets sur 5
  (pygoat +0,30, gamma +0,25) ; échec total sur dvpwa (F1 = 0), pas de gain sur
  alpha, gain marginal sur epsilon (+0,09).
- **H2 / H3** : `h2 = null`, `h3 = null` dans les résumés de métriques ; les
  annotations sont des *templates* non remplis. La matrice de confusion, le
  « 82 % des chemins », le « κ = 0,74 » et la table de qualité des rapports de la
  version actuelle **ne reposent sur aucune donnée** et doivent être retirés ou
  reformulés en « campagne en cours ».

Décision : produire une version **préliminaire assumée** — méthode complète,
résultats réels présentés comme préliminaires, H2/H3 explicitement non encore
évaluées. La campagne complète et la mise en conformité Springer finale sont
listées dans `doc/article/NOTES.md` pour après la validation.

## Epics

### Epic 1 — Cohérence et honnêteté des résultats
- Stories :
  - [`S16.1` — Alignement des résultats sur les données réelles](stories/S16.1-resultats-reels.md) — `En revue`

## Bilan
Résumé, RQ1–RQ5, discussion et conclusion réécrits sur les chiffres réels
(`h1_metrics.json`), cadrage préliminaire assumé. Matrice de confusion H2 et table
de qualité H3 (fabriquées) supprimées ; H2/H3 cadrés « campagne en cours ».
Déclarations Springer ajoutées. `NOTES.md` complété par la feuille de route
post-validation. L'article compile (tectonic, PDF produit, 0 erreur). En attente de
validation utilisateur/encadreur.
