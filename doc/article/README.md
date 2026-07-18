# Article VulnChain — dossier de rédaction

Article scientifique destiné à une revue **Springer Nature** (informatique /
sécurité logicielle), dérivé du mémoire M2 et **ancré sur ce qui a été réellement
réalisé** (et non sur les seuls conseils génériques).

## Fichiers

| Fichier | Rôle |
| --- | --- |
| `article-vulnchain.tex` | Squelette LaTeX autonome (français), structure IMRaD étendue. |
| `conseil_prof.md` | Conseils de structuration de l'encadrant (référence, pas vérité). |
| `README.md` | Ce fichier. |

## État du squelette

- Classe `article` **autonome** (compilable sans fichier externe). Bascule prévue
  vers le template officiel **`sn-jnl.cls`** (Springer Nature) une fois la revue
  cible et le style bibliographique arrêtés.
- Langue : **français d'abord** (validation encadrants), traduction anglaise pour
  la soumission ensuite.
- Les blocs `\todo{...}` (en orange) marquent le contenu à rédiger ; les `\note{...}`
  (en bleu) signalent les contraintes de réalité.
- **Aucun moteur LaTeX local** : compiler sur Overleaf ou une distribution TeX
  complète (les PDF du `doc/rapport/` ont été produits ainsi).

## Décisions de cadrage actées

1. **Gabarit** : squelette autonome maintenant → `sn-jnl` plus tard.
2. **Scope H2/H3** (non annotés quantitativement) : approche **hybride** —
   H1 quantitatif, H2/H3 descriptifs + études de cas maintenant, sous-sections
   quantitatives à compléter après remplissage des templates d'annotation.
3. **Langue** : français d'abord.

## Mapping données → sections (sources réelles)

| Section | Source de données | Statut |
| --- | --- | --- |
| §5 Approche (formalisme, statuts) | `doc/rapport/approche-vulnchain.tex` (chap. 2, 3, propagation) | réutilisable |
| §6 Config LLM | `experimentations/<projet>/run_metadata.json` | prêt |
| §8.1 RQ1 (H1, F1/P/R, stats) | `experimentations/{pygoat,dvpwa,webapp_alpha,webapp_gamma,webapp_epsilon}/h1_metrics.json` | **prêt (chiffres réels dans la table H1)** |
| §8.2 RQ2 (H2 propagation) | `final_report.json` (chemins, statuts) + `figures/{propagation_graph,h2_status_distribution}.png` | descriptif + cas prêts ; **quantitatif bloqué** (annotations `annotations_h2.*.jsonl` non remplies) |
| §8.3 RQ3 (H3 rapports) | `final_report.json` (verification_procedure) ; templates `annotations_h3.*.jsonl` | qualitatif prêt ; **quantitatif bloqué** |
| §8.4 RQ4 (ablation) | table H1 lue C₂→C₃→VulnChain | prêt |
| Figures §8 | `experimentations/<projet>/figures/*.{png,svg}` | prêtes (≈14 figures) |
| Références | `references/references.bib` (24 entrées) | prêt (activer le style) |

## Chiffres clés réels (déjà dans le `.tex`)

- **pygoat** (cas le plus probant) : VulnChain F1 = 0,348 vs C₂ = 0,051,
  ΔF1 = 0,297, McNemar χ² = 49,6 (p < 0,001), bootstrap CI95 disjoints.
- **webapp_gamma** : VulnChain F1 = 0,247, baselines à 0 (PASS H1).
- H1 validée sur **2 projets / 5** ; effet dépendant du domaine et du modèle —
  à reporter **honnêtement**.

## Reste à faire pour passer du squelette à l'article

1. Produire/insérer les figures (motivation, architecture) — réutiliser les PNG/SVG des `figures/`.
2. Rédiger les `\todo{...}` (Introduction, Background, Related Work, Discussion, Threats).
3. **(Optionnel mais fort)** Remplir `annotations_h2.jsonl` / `annotations_h3.jsonl`
   pour quantifier H2/H3 → upgrade des études de cas en métriques.
4. Brancher la bibliographie et choisir le style Springer.
5. Basculer vers `sn-jnl.cls`, traduire en anglais pour soumission.
