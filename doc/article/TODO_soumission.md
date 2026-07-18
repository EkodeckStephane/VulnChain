# Checklist de soumission Springer — à compléter (données externes requises)

Ces éléments exigent des **identifiants réels** que je ne peux ni récupérer (réseau)
ni inventer (règle anti-fabrication du projet). À renseigner manuellement.

## 1. ORCID des auteurs
À insérer dans `article-vulnchain-sn.tex`, bloc auteurs (un par auteur) :
```latex
\author*[1]{\fnm{Delano Roosvelt} \sur{Toungsi Youmbissi}}\email{...}
% \orcid{0000-0000-0000-0000}   % <- ajouter l'ORCID réel
```
- [ ] ORCID Delano Roosvelt Toungsi Youmbissi
- [ ] ORCID Stéphane Gaël Raymond Ekodeck
- [ ] ORCID Vivien Loïck Kamgang Beyala

## 2. Dépôt Zenodo (disponibilité du code/données)
- [ ] Déposer le package de repro (code, prompts, schémas, vérité terrain, sorties v13) sur Zenodo.
- [ ] Récupérer le DOI Zenodo et remplacer le placeholder dans le `\bmhead{Disponibilité...}`.

## 3. DOI manquants dans `related_work.bib` (14 / 32)
Vérifier sur doi.org / la page de l'éditeur, puis ajouter `doi = {...},`.
**Susceptibles d'avoir un DOI (publiés) :**
- [ ] `li2025iris` (ICLR 2025)
- [ ] `wen2024vuleval`
- [ ] `zhou2019devign` (NeurIPS 2019)
- [ ] `ruan2025propagation` (ASE 2025)
- [ ] `nunez2024autosafecoder`
- [ ] `tarjan1972scc` (SIAM J. Comput., 10.1137/0201010)
- [ ] `kahn1962topological` (CACM, 10.1145/368996.369025)
- [ ] `hevner2004dsr` (MIS Quarterly, 10.2307/25148625)
- [ ] `peffers2007dsr` (J. MIS, 10.2753/MIS0742-1222240302)

**Probablement arXiv-only (pas de DOI éditeur — utiliser le DOI arXiv `10.48550/arXiv.XXXX`) :**
- [ ] `lekssays2025llmxcpg`
- [ ] `liang2026argus`
- [ ] `risse2024limits` (publié USENIX Sec. 2024 — vérifier DOI)
- [ ] `wu2026mulvul`
- [ ] `alhanahnah2024depsrag`

> Note : pour les 9 DOIs « fondamentaux » ci-dessus j'ai indiqué la valeur connue ;
> **à vérifier** avant insertion (ne pas copier sans contrôle).

## 4. Reste (rappel)
- [ ] Annotation sémantique H2 : remplir `experimentations/v13/deepseek-chat/webapp_zeta/annotations_h2_zeta.csv`
      (protocole : `PROTOCOLE_ANNOTATION_H2_H3.md`), idéalement 2 annotateurs → κ.
- [ ] Annotation H3 (qualité rapports) selon le même protocole.
- [ ] Compiler `article-vulnchain-sn.tex` sur le template Springer Nature d'Overleaf.
