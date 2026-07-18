# Protocole d'annotation H3 — exploitabilité perçue des rapports (webapp_zeta)

## Objectif
Noter en aveugle l'**exploitabilité perçue** de chaque rapport de vulnérabilité
produit par VulnChain, pour compléter la complétude structurelle déjà mesurée
(has_path = 100 %, has_verification = 68 % sur zeta).

## Jury
5 annotateurs (la même équipe que la vérité terrain). Notation **indépendante**,
sans concertation, puis calcul de l'accord inter-juges (kappa de Cohen, double codage).

## Échelle de Likert (exploitabilité)
1 = inexploitable en l'état ; 2 = indices insuffisants ; 3 = exploitable avec effort ;
4 = exploitable, étapes claires ; 5 = directement reproductible (copier-coller).

## Anonymisation
Les rapports sont présentés sans mention de la méthode. Les sorties des baselines
(SAST, LLM isolé, LLM+contexte), qui ne contiennent ni chemin ni procédure, reçoivent
mécaniquement la note 1 (pas de matériel d'exploitation) — à inclure comme témoin.

## Procédure
1. Ouvrir `annotations_h3_zeta.csv`.
2. Pour chaque `report_id`, lire le rapport correspondant dans `module_reports/` ou
   `final_report.json` (champs description, propagation_paths, verification_procedure).
3. Renseigner `exploitability_jugeN` (1–5) pour chaque juge.
4. Laisser un commentaire bref en cas de désaccord prévisible.

## Sorties attendues
- Moyenne et écart-type d'exploitabilité par méthode.
- Test des rangs signés de Wilcoxon (VulnChain vs baseline témoin).
- kappa de Cohen inter-juges.
