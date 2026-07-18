# Audit — formulation mathématique & figures de l'article VulnChain

Audit honnête de l'état actuel de `article-vulnchain.tex`, avec ce qui peut être
**ajouté/refait par moi** (TikZ, portage du formalisme, réutilisation de PNG réels)
et ce qui **dépend de code ou de données** (donc à refaire côté implémentation).

Référence riche disponible : `doc/rapport/approche-vulnchain.tex` (2925 lignes)
contient déjà une grande partie du formalisme et des schémas — sous-exploités
dans l'article.

---

## 1. Formulation mathématique — CONSTAT : insuffisante

### Présent actuellement (mince)
- §3.1 : $P=(F,D)$, $G=(V,E)$, $\Sigma$ (4 statuts), une `Définition`.
- §4 : 2 algorithmes (ordonnancement, boucle bottom-up), complexité $O(|V|+|E|)$.

### Manquant (existe pourtant dans approche-vulnchain.tex — à porter)
| Élément | Statut | Source |
|---|---|---|
| Opérations comme fonctions $\Phi_{\text{graphe}}, \Phi_{\text{tarjan}}, \Phi_{\text{kahn}}, \Phi_{\text{LLM}}, \Phi_{\text{final}}$ | **absent** | approche §2.3 |
| **Équation centrale de propagation** (forme récursive par cas $P_i$) | **absent (critique)** | approche (éq. encadrée) |
| Définition formelle de la contraction SCC ($E'$, projection $\pi$) | absent | approche §2.3.2 |
| Propriété du tri topologique inverse ($\forall (t_i,t_j)\in E', i<j$) | absent | approche §2.3.3 |
| **Invariants I1–I4** (unicité, ordre causal, préservation locale, statut explicite) | **absent (important)** | approche §2.5 |
| Règle de décision du statut $\sigma$ (critères neutralized/amplified/...) | partiel | approche chap. propagation |
| Définition de l'appariement (métrique) $(\text{fichier}, \text{CWE}, \text{ligne})$, tolérance | en prose seulement | — |

➡️ **Verdict** : l'article « raconte » le formalisme au lieu de l'écrire. Pour un
article d'informatique théorique/sécurité, il faut les équations. **Je peux porter
ce formalisme depuis approche-vulnchain.tex** (il est déjà rédigé et cohérent avec
le code) en §3 et §4.

---

## 2. Figures d'architecture — CONSTAT : trop schématiques

### Figure 2 (architecture, TikZ actuel)
- Boîtes empilées verticales très simples. **Pas au standard d'un schéma
  d'architecture logicielle** : pas de distinction artefacts/agents, pas de flux
  de données nommés, pas d'entrées/sorties par composant, pas de couche LLM.
- ➡️ **À refaire** en diagramme de flux de données + composants : répertoire →
  `FileNode`s → AST (tree-sitter) → graphe $G$ → DAG $G'$ → ordre $T$ → {Analyseur,
  Propagateur} ⇄ couche LLM (retry/cache) → Consolidateur → rapport $R$, avec les
  artefacts (JSON) sur les arêtes. **Je peux le faire en TikZ.**

### Manque aussi (diagrammes conceptuels standards)
- **Diagramme du modèle conceptuel** (entités $P,G,G',T,L_i,P_i,R$ + opérations) —
  existe dans approche (`fig:concept_model`). **Je peux le porter.**
- **Arbre de décision du statut $\sigma$** (neutralized/amplified/propagated/n-a) —
  existe dans approche (`fig:decision_tree`). **Je peux le porter.**
- **Diagramme de séquence inter-agents** (injection du contexte des dépendances) —
  à créer. **Je peux le faire en TikZ.**

---

## 3. Figures manquantes (attendu d'un article CS) — inventaire

| # | Figure attendue | Je peux la faire ? | Comment |
|---|---|---|---|
| F-a | Graphe de dépendances **réel** d'un projet | ✅ oui | wire `pygoat/figures/code_graph.png` (existe) |
| F-b | **Overlay** vérité terrain vs détections | ✅ oui | wire `overlay_graph.png` (existe) |
| F-c | Distribution **CWE** par projet | ✅ oui | wire `cwe_distribution.png` (existe) |
| F-d | Arbre de décision du statut $\sigma$ | ✅ oui | TikZ (porté d'approche) |
| F-e | Modèle conceptuel (entités/opérations) | ✅ oui | TikZ (porté d'approche) |
| F-f | Séquence inter-agents | ✅ oui | TikZ |
| F-g | Architecture refaite (dataflow) | ✅ oui | TikZ (remplace Fig 2) |
| F-h | **Bar chart F1 multi-projets** (les 7) | ⚠️ à refaire | notebook de synthèse (code) — `nb_synthesis_article` ne génère rien à ce jour |
| F-i | **Matrice de confusion** des statuts (heatmap réelle) | ⚠️ à refaire | nécessite annotations H2 (données manquantes) |
| F-j | Snippet de **code vulnérable réel** + chemin de propagation | ✅/⚠️ | je peux extraire d'un projet réel ; à valider |

---

## 4. À REFAIRE côté code / données (pas seulement rédaction)

1. **Notebook de synthèse** (`experimentations/nb_synthesis_article.ipynb`) :
   actuellement ne produit ni tables ni figures cross-projets → à implémenter
   (story requise) pour générer le bar chart F1 multi-projets (F-h) et les tables
   agrégées.
2. **Figures `code_graph.png` des gros projets** (ex. webapp_delta, 714 fichiers) :
   illisibles telles quelles → relayout / filtrage (viz, code).
3. **Annotations H2/H3** non remplies → bloquent la vraie matrice de confusion
   (F-i) et les vraies métriques de propagation. (cf. NOTES.md)
4. **F1 par méthode pour webapp_*** : seul `pygoat/f1_comparison.png` est câblé ;
   vérifier/régénérer pour les autres projets.

---

## 5. Plan d'action proposé (par priorité)

**Lot A — je fais maintenant (rédaction + TikZ + PNG existants), sans dépendance :**
1. Enrichir le formalisme §3/§4 (équation de propagation, invariants I1–I4,
   opérations $\Phi$, contraction SCC, propriété de Kahn).
2. Refaire la Figure 2 (architecture dataflow).
3. Ajouter : modèle conceptuel (F-e), arbre de décision $\sigma$ (F-d),
   séquence inter-agents (F-f).
4. Câbler les figures réelles existantes : code_graph (F-a), overlay (F-b),
   cwe_distribution (F-c).

**Lot B — nécessite du code/des données (stories) :**
5. Implémenter le notebook de synthèse → bar chart F1 multi-projets (F-h).
6. Relayout des graphes de gros projets.
7. (Si annotations H2/H3 faites) vraie matrice de confusion (F-i).

---

## 6. Recommandation

Commencer par le **Lot A** (gros gain de crédibilité « article CS », 100 %
faisable maintenant) : d'abord le **formalisme mathématique** (le plus gros
manque), puis la **refonte de l'architecture** + les 3 schémas TikZ, enfin le
**câblage des PNG réels**. Le Lot B suivra avec les stories code/données.
