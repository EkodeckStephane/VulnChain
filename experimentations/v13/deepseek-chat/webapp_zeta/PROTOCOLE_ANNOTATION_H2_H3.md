# Protocole d'annotation H2 / H3 — webapp_zeta (v13)

Objectif : transformer la **récupération structurelle** des chaînes (déjà mesurée :
3/4 chaînes GT, 28 relations) en une **précision sémantique** des statuts (H2) et une
**qualité de rapport** (H3) réellement mesurées. ~1–2 h.

> ⚠️ Honnêteté : ne remplir que ce qui est jugé en lisant le code réel. Ne pas inventer.
> Pour un κ de Cohen crédible, faire annoter par **2 personnes indépendantes** puis
> arbitrer les désaccords.

## H2 — précision sémantique des statuts de propagation

Fichier : [`annotations_h2_zeta.csv`](annotations_h2_zeta.csv) — 28 relations pré-remplies
avec le **statut assigné** par le propagateur et sa **justification**.

Pour chaque ligne, ouvrir `consumer_file` (et `source_file`) dans le code de
`test_data/webapp_zeta/`, puis remplir :
- **statut_correct?(O/N)** : le statut assigné (`propagated`/`neutralized`/`amplified`/`not_applicable`)
  décrit-il correctement ce que le module consommateur fait du défaut hérité ?
- **statut_attendu(si N)** : si non, le statut correct.
- **annotateur** : vos initiales.
- **notes** : justification courte du verdict.

Métrique à calculer ensuite :
`Précision_σ = (# statuts corrects) / 28`, avec intervalle de Wilson 95 %.
Cible H2 : ≥ 0,70. Si 2 annotateurs : reporter κ de Cohen.

## H3 — qualité / exploitabilité des rapports (notation en aveugle)

Comparer, sur un échantillon de vulnérabilités, le rapport **VulnChain**
(`final_report.json`) au rapport **SAST** (`baseline_sast.jsonl`), en aveugle
(anonymiser la méthode). Pour chaque rapport noter :
- `has_path` (0/1) : un chemin de propagation est-il présent ?
- `has_verification` (0/1) : une procédure de vérification est-elle présente ?
- `L_exp` (Likert 1–5) : exploitabilité perçue / clarté.

Score : `E = (has_path + L_exp + has_verification) / 7`.
Cible H3 : `E_VulnChain ≥ 0,80` et `ΔE (VC − SAST) ≥ 0,20` (test de Wilcoxon apparié).

> Astuce : un échantillon de 15–20 vulnérabilités (mélangé VC/SAST) suffit pour un
> premier signal ; viser ≥ 2 juges pour l'accord inter-juges.
