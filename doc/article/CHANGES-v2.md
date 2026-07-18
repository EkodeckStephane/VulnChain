# Changements v2 à intégrer dans l'article (Sprint 16–17)

> Document de suivi : tout ce qui change et qui est **pertinent pour l'article**.
> À relire avant de rédiger les sections Méthodologie / Cadre expérimental / Menaces.

## 1. Jeu de données et protocole

- **Corpus = `test_data/` uniquement** (5 applications web réelles) : `webapp_alpha`
  (Flask/Python), `webapp_beta` (Next.js/TS), `webapp_gamma` (Node/Express),
  `webapp_delta` (gros, **traité plus tard**), `webapp_epsilon` (Django/Python).
  Les anciens projets v1 (pygoat, dvpwa…) sont archivés dans `experimentations/v1/`.
- **Deux modèles exécutés séparément**, chacun dans son dossier :
  `deepseek-v4-flash` et `gemini-3.5-flash`. Sorties dans
  `experimentations/v2/<modèle>/<projet>/`.
- **Vérité terrain enrichie** : schéma `test_data/ground_truth/<p>/<p>.yaml` avec
  `detection_profile{h1,h2,h3}`, `chains_with`, `amplifies` (utile pour H2).
- **Tarification réelle ajoutée** : `deepseek-v4-flash` (in 0,14 / out 0,28 $/M,
  tarif cache-miss) ; `gemini-3.5-flash` (0,35 / 1,05 $/M).

## 2. Décisions de mesure (à mentionner dans Méthodologie / Menaces)

- **Appariement sur `(fichier, CWE)`** et non `(fichier, CWE, ligne)` : la vérité
  terrain `test_data` **ne contient pas de numéros de ligne**. Conséquence : la
  tolérance ±2 lignes de la v1 ne s'applique plus ; le matching est au fichier.
- **Clé H1 = (fichier primaire, CWE)** : fichier primaire = premier de `files` ;
  une vuln multi-CWE produit une clé par CWE. Choix documenté, réversible.
- **Chemins du GT préfixés** par le nom de projet (`webapp_alpha/...`) : l'adaptateur
  retire ce préfixe pour matcher les détections (relatives à la racine du projet).
- **`commit_sha` absent** du GT → placeholder ; n'affecte pas le matching.

## 3. Périmètre d'analyse — TEMPLATES / VUES (changement majeur)

- **Les templates/vues sont désormais analysés** (`.html, .jinja, .j2, .ejs, .hbs,
  .vue, .svelte, .twig`…) par toutes les méthodes LLM et **figurent comme nœuds du
  graphe de dépendances** (donc dans les diagrammes). Motivation : XSS, secrets en
  dur et logique non sûre vivent souvent dans les vues.
- Impact mesuré (préliminaire, alpha/deepseek) : VulnChain passe de F1 0,29 → 0,38,
  ΔF1 −0,11 → **+0,04** une fois les templates pris en compte.
- **À écrire dans l'article** : l'unité d'analyse inclut les vues ; justifier (les
  vulns de présentation sont réelles et inter-reliées au contrôleur).

## 4. Liage des éléments — LIMITES IDENTIFIÉES ET CORRIGÉES (Sprint 17)

> Constat : « les vues sont seules comme si jamais utilisées » et « des projets sans
> aucune liaison alors qu'il y en a ». Diagnostic par framework :

| Projet | Framework | Liaison manquée | Cause |
|---|---|---|---|
| alpha | Flask/Jinja | `render_template('x.html')` → template | rendu non capté |
| epsilon | Django | `render(request,'x.html')`, `{% extends %}` | rendu/héritage non captés |
| gamma | Express | `res.render('x')` | rendu non capté |
| beta | Next.js/TS | `@/lib/...` (alias `@/*`→`./*`) | **alias tsconfig** traité comme externe |

- **Correction A — alias de modules [FAIT]** : `ImportResolver` lit
  `tsconfig.json`/`jsconfig.json` (`baseUrl`, `compilerOptions.paths`, parseur
  JSONC conscient des chaînes) et résout `@/...` comme **interne**.
  *Impact mesuré : beta passe de 132 → **384 arêtes** internes (external 495→243).*
- **Correction B — arêtes vue↔contrôleur [FAIT]** : module `template_links.py`
  détecte les rendus (`render_template`, Django `render`/`get_template`/
  `render_to_string`/`TemplateResponse`, Express `res.render`) → arête
  `code → template`, et l'héritage (`{% extends %}`, `{% include %}`, EJS
  `include()`) → `template → template`. *Impact : alpha 2→7 arêtes (5 vers
  templates, 0 isolé) ; epsilon 6→22 (héritage Django capté, 0 isolé).*
- **Génération de figures incrémentale [FAIT]** : `code_graph` après le graphe,
  overlay/propagation/statuts/CWE après VulnChain, F1 après H1 — plus à la fin.
- **Conséquence article** : sans ces corrections, le graphe de dépendances
  sous-représente la réalité (vues orphelines, projets faussement « plats »), ce qui
  fausse la propagation H2 et la lisibilité des diagrammes. **À présenter comme un
  raffinement du modèle de graphe**, pas comme un simple détail d'implémentation.

## 5. Harnais expérimental (reproductibilité — à mentionner)

- **Reprenable** : checkpoints par étape (`checkpoint.json`) + cache LLM par modèle.
- **Tout est loggé** : `run_log.jsonl` (timeline), `module_reports/` (1 rapport par
  module, statuts hérités inclus), `llm_calls/` (prompt, réponse, tokens, coût).
- **Notebook par modèle** (`experimentations/v2/nb_experiment.ipynb`) : traces +
  tableaux H1 + 6 figures (graphe, overlay, propagation, CWE, F1, statuts σ).

## 5bis. Détection des « contrôles manquants » + appariement (Sprint 17, alpha)

- **Appariement niveau-vulnérabilité** (`TestDataGroundTruth.match_h1`) : une vuln
  est trouvée si **une** détection tombe dans **un de ses fichiers** (primaire ou
  secondaire, p.\,ex. le template) avec un **CWE équivalent** (famille curatée :
  489≈209, 639≈862/863, 798≈312… ; pas de fusion de types distincts : XSS≠SQLi,
  traversée≠IDOR). Supprime deux artefacts (sink dans template, relabel).
- **Prompts enrichis « contrôle manquant »** (analyseur **et propagateur**) :
  CSRF sur route POST, IDOR, upload non validé, rate-limit/expiration session,
  debug/erreurs, secrets en dur.
- **Enseignement architectural important** : améliorer le seul prompt **analyseur**
  a boosté C2/C3 mais **pas** VulnChain — car ses fichiers non-feuilles
  (contrôleurs) passent par le **propagateur**. Il a fallu enrichir **les deux**
  prompts. *À écrire dans l'article : la qualité de détection de VulnChain dépend
  du prompt du propagateur autant que de l'analyseur.*
- **Annotation complétée** : `CWE-798` (secret\_key='dev' + mot de passe admin en
  dur dans `__init__.py`) ajoutée à `alpha.yaml` (vuln réelle, vérifiée).
- **Résultat alpha/deepseek (n=8)** : SAST 0,47 ; C2 0,74 ; C3 0,78 ;
  **VulnChain 0,75 (précision 0,75, la meilleure)**. VulnChain trouve 6/8
  (SQLi, XSS, CSRF, upload, debug, creds) ; rate IDOR et auth (contrôles
  manquants les plus durs). VulnChain est passé de 0,40 → 0,75 par ces
  améliorations **honnêtes** (pas de trucage d'appariement).

## 5ter. Audit du corpus + périmètre d'évaluation (Sprint 17, S17.4)

**Audit `test_data` (2026-05-23).** Fidélité vérifiée : tous les fichiers cités
en vérité terrain existent (alpha/gamma/epsilon/beta) et les vulns phares pointent
vers du vrai code vulnérable (SQLi f-string, `secret_key='dev'`, `DEBUG=True`,
`ALLOWED_HOSTS=['*']`, `band_detail` sans `login_required`…). **delta** a en
revanche **23 références de fichiers mortes** (supprimées au nettoyage : `ftp/`,
`chatbot.ts`, `feedback.ts`, `securityAnswer.ts`…) → à corriger avant de lancer
delta.

**Couverture vs approche.** Une partie des vulns vit dans des fichiers que le
parser de dépendances ne traite pas (IaC : `.tf`, k8s `.yaml`, `Dockerfile`,
`.env`, `package.json`). Vulns dont **aucun** fichier n'est dans le graphe :
alpha 0/8, gamma **18/65**, epsilon 1/16, beta 2/34.

**Décision (utilisateur) — périmètre = fichiers analysés par VulnChain.**
L'évaluation H1 (dénominateur **et** détections des 4 méthodes) est restreinte aux
fichiers réellement analysés par notre approche (nœuds du graphe). Une vuln n'est
comptée que si ≥1 de ses fichiers est dans le périmètre ; les détections
hors-périmètre des autres méthodes ne comptent ni en TP ni en FP. Comparaison à
univers identique — pas un trucage, un raffinement de validité de mesure.
Implémenté dans `match_h1(analyzed_files=…)` + `runner._compute_h1` (charge
`graph.json`). `h1_metrics.json` documente `n_truth_h1_total`,
`n_truth_h1_in_scope`, `n_out_of_scope`.

**Effet sur les chiffres (H1, F1, n = vulns dans le périmètre) :**

| Modèle | Projet | n | SAST | C2 | C3 | VulnChain | ΔVC−C2 |
|---|---|---|---|---|---|---|---|
| deepseek | alpha | 8 (−0) | 0,50 | 0,78 | 0,78 | 0,62 | −0,15 |
| deepseek | gamma | 46 (−18) | 0,51 | 0,74 | 0,77 | 0,72 | −0,02 |
| deepseek | epsilon | 15 (−1) | 0,21 | 0,45 | 0,52 | **0,61** | **+0,15** |
| deepseek | beta | 28 (−1) | 0,06 | 0,41 | 0,31 | 0,32 | −0,09 |
| gemini | alpha | 8 (−0) | 0,50 | 0,82 | 0,82 | 0,82 | +0,00 |
| gemini | gamma | 46 (−18) | 0,51 | 0,75 | 0,71 | 0,72 | −0,04 |
| gemini | epsilon | 15 (−1) | 0,21 | 0,50 | 0,50 | 0,43 | −0,07 |
| gemini | beta | — | (run en cours, à recalculer) | | | | |

> Recadrer gamma à 46 vulns analysables remonte tous les F1 (~+0,11) et rend la
> comparaison interprétable ; VulnChain gagne nettement sur **epsilon/deepseek**.

**Limites honnêtes à écrire dans Menaces à la validité :**
- Corpus **dominé par des vulns mono-fichier** (alpha 3/8, gamma 49/65,
  epsilon 12/16) → H2/H3 ne sont réellement exerçables que sur **beta** (et delta).
  La « victoire » sur epsilon relève de la qualité de détection, pas de la
  propagation.
- Le **graphe d'imports** ne capte pas les chaînes médiées par la **base de
  données** (second-order SQLi `signup→orders`, mass-assignment…) : pas d'arête,
  donc propagation invisible à VulnChain. Limite structurelle de l'approche.

## 5quater. Audit-first + audit sécurité du corpus (Sprint 17, S17.5/S17.6) — MAJEUR

**Correctif d'architecture « audit d'abord » (S17.5).** Diagnostic : sur H1,
VulnChain perdait contre le LLM isolé (C2) car les fichiers **non-feuilles**
(routes/contrôleurs, les plus vulnérables) passaient *uniquement* par le
propagateur, qui sous-détecte le local (cas extrême : `routes/api.js` gamma =
**0** vuln locale vs 6 pour C2). De plus l'orchestrateur passait un chemin
**absolu** à l'analyseur (≠ chemin relatif de C2 → cache/prompt différents).
Correctif : l'**analyseur tourne sur TOUS les fichiers** (chemin relatif = cache
hit de C2), le **propagateur ne classe plus que l'hérité**. Résultat : **H1
 VulnChain ≡ C2 par construction** (ΔF1 = 0,000 sur gamma/alpha/epsilon). La
contribution de VulnChain se démontre donc sur **H2** (propagation), pas sur H1.
*À écrire dans l'article : H1 mesure la détection par fichier ; la propagation
n'y ajoute rien — c'est attendu et honnête. Ne pas survendre H1.*

**Audit sécurité du corpus + correction (S17.6).** 4 agents ont audité chaque
vuln contre le code. Corrections appliquées :

| Projet | Avant | Après | Fantômes | Hors-scope retirées | Manquantes ajoutées |
|---|---|---|---|---|---|
| alpha | 8 | 12 | 0 | 0 | +4 |
| epsilon | 16 | 16 | 0 | 1 (docker) | +1 |
| gamma | 65 | 57 | 0 | 18 (IaC/deps) | +10 |
| beta | 34 | 30 | 6 | 1 (dep) | +3 |
| delta | 112 | 108 | 2 | 5 (deps/assets) | +3 |

- **beta — 6 vulnérabilités FANTÔMES retirées** (annotées mais inexistantes :
  oracle de padding absent, pas d'open-redirect serveur, traversée déjà mitigée,
  post-install vidé, aucun fichier de règles AI, aucune fuite de stack trace).
- **52 fichiers non analysés supprimés** (IaC, Docker, assets, `schema.prisma`…),
  en gardant `tsconfig`/`package.json` (résolution). Imports intacts.
- **`files` corrigés** (beta ×11), **CWE** (V26→CWE-22, gamma V06→CWE-22), profils
  h2/h3 réalignés (epsilon ×6 misconfigs sans propagation).
- **Manquantes ajoutées** (vulns réelles in-scope absentes du GT).
- **Vérifié** : 0 fichier GT manquant, 0 hors-graphe sur les 4 projets.
- **delta audité aussi** : 9 références cassées résolues (5 routes inexistantes →
  `server.ts`/`verify.ts`/`chat.ts`/`coupon.ts`/`order.ts` ; `securityAnswer.ts` →
  `resetPassword.ts`), import orphelin `models/index.ts:58` confirmé, SuperNodes
  gérés dans le périmètre.
- **Limites** : propagation médiée par la BD (beta, delta) invisible au graphe
  d'imports (à écrire dans Menaces) ; fiches `.md` à régénérer (YAML fait foi).

**Conséquence** : les résultats v2 sont **périmés** (ancienne GT + ancien code) →
campagne **v3** à relancer sur le corpus corrigé avec le code audit-first.

## 5quinquies. Alignement corpus / mécanisme + re-scope H2 (S17.7) — CRITIQUE

Mesure d'alignement : VulnChain propage le long du **graphe d'imports** (atteignabilité
orientée : la vuln de F propage vers X si X importe F). Sur les 223 vulns du corpus
corrigé :

| Propagation | Compte | Capturable par VulnChain ? |
|---|---|---|
| `import` | 28 (13 %) | **Oui** — propagation par import (graphe) |
| `db_mediated` | 39 (17 %) | Non — flux via la base/HTTP, invisible au graphe d'imports |
| `local` | 156 (70 %) | Sans objet — mono-fichier |

**Jeu d'évaluation H2 honnête** (`h2=true` ⟺ annotée propageante ET propagation par
import) = **20 vulns** : alpha 6, epsilon 3, gamma **0**, beta 5, delta 6.

**À écrire dans le mémoire (honnêteté + Menaces) :**
- **H1** : VulnChain ≡ C2 (non-régression, v3 le confirme exactement).
- **H2** : le cœur « propagation par graphe » n'est exercé que par **13 %** du
  corpus. Cas nets = alpha + epsilon (Python, rendu/héritage de templates). gamma
  est purement un benchmark H1 (0 propagation par import).
- **Limite majeure assumée** : dans les applis web réelles, le chaînage dominant
  passe par **l'état (base de données)**, pas par les imports → un graphe d'imports
  statique ne le capte pas. C'est LA limite de l'approche (travaux futurs : arêtes
  de flux de données / taint via ORM). Ne pas survendre H2 ; le démontrer sur le
  sous-ensemble import et déclarer le reste hors périmètre.

## 5sexies. Projet en couches pour H2 (webapp_zeta, S17.8) + gap résolveur

Pour exercer réellement la propagation par import (manquante dans le corpus),
ajout d'un projet **réel à architecture en couches** : `webapp_zeta` =
Damn-Vulnerable-RESTaurant-API (FastAPI, `apis/<feature>/service → services/* →
db/models, utils`). 54 nœuds, **125 arêtes**, profondeur d'import 10. GT = 6 vulns
dont **2 à propagation par import** : SSRF (sink `menu/utils.py` → service) et RCE
(sink `admin/utils.py` → service), avec une chaîne SSRF→RCE (h3).

**Gap résolveur Python (S17.9) — CORRIGÉ.** Le RCE (`from apis.admin.utils import
get_disk_usage`, import direct) était capturé ; le SSRF (`from apis.menu import
utils`, **sous-module via package**) ne l'était PAS — le résolveur résolvait le
package (`__init__.py`) et ignorait les noms importés sous-modules. Correctif
additif : `RawImport.names` + `ImportResolver.resolve_submodule_targets` →
`from PKG import Ni` crée une arête vers `PKG/Ni.py`. **SSRF de zeta désormais
capturée** (137 arêtes vs 125), 39 tests verts. Le corpus existant (alpha/gamma/
epsilon plats, beta/delta TS) n'utilise pas ce motif → graphes inchangés.

**Campagne v4** (`experimentations/v4/`) lancée : résolveur corrigé + corpus
corrigé + audit-first + **zeta**. Remplace v3 pour les chiffres finaux H1/H2.

## 6. Résultats / honnêteté (rappel)

- Résultats **préliminaires** ; H2/H3 non encore évalués (annotation en cours).
- **Statut de propagation** : sur alpha, le propagateur émet bien des vulns
  héritées mais les classe toutes `propagated` (repli fail-safe) — à diagnostiquer
  (cf. `NOTES.md §6.1`). La distribution σ est désormais calculée sur les vrais
  statuts des rapports par module (plus le proxy v1).

## 7. À faire avant rédaction finale

- [ ] Relancer la campagne **après** corrections de liage (A + B).
- [ ] Vérifier que les diagrammes montrent vues reliées + arêtes internes beta.
- [ ] Mettre à jour les chiffres H1 de l'article depuis `experimentations/v2/`.
- [ ] Décrire le modèle de graphe enrichi (imports + alias + rendu de vues).

---

## §6 — Refonte de la propagation : exploitabilité, pas atteignabilité (Sprint 18)

**Problème identifié (diagnostic v4).** La propagation reposait sur
l'*atteignabilité du graphe d'import* : « `A` importe (transitivement) un fichier
contenant une vulnérabilité ⇒ la vulnérabilité se propage à `A` ». Sur `webapp_zeta`,
cela produisait **790 (deepseek) / 995 (gemini) arêtes de propagation pour 2 vraies
propagations** (SSRF, RCE). Cause racine : on ne testait jamais l'*exploitabilité*
(la fonction vulnérable est-elle appelée ? une donnée attaquant l'atteint-elle ?).
`config.py` (importé partout) propageait son secret en dur à ~293 chemins.

**Trois corrections (implémentées, testées, 0 régression).**

1. **Filtre de propageabilité par famille de CWE.** Seules les vulnérabilités de
   type *sink à flux de données* (injection, SSRF, désérialisation, traversée…)
   peuvent se propager. Les *propriétés de module* (secret en dur CWE-798, PRNG
   faible CWE-338, contrôle absent CWE-306/307, en-têtes/cookies…) restent des
   détections locales et n'entrent jamais dans le contexte du propagateur.
2. **Explicabilité comme garde-fou.** Chaque propagation doit désormais énoncer :
   *quoi* est vulnérable dans la dépendance (`vulnerable_symbol`), *où/comment* le
   fichier courant l'utilise (`usage_line`, `usage_explanation`) et *pourquoi* il
   devient vulnérable (`justification`). Le prompt du propagateur passe d'un défaut
   « en cas de doute, PROPAGER » à « en cas de doute, NON-APPLICABLE ». Un garde
   applicatif rétrograde en `not_applicable` toute propagation sans preuve d'usage.
3. **Mesure en relations, pas en chemins.** La métrique H2 compte les *relations*
   de propagation (source → observateur) et non l'énumération combinatoire des
   chemins. Un chemin représentatif (le plus court) documente chaque relation.

**Effet mesuré (prototype sur les données v4, sans relance).** Relations de
propagation : **790 → 40** (deepseek), **995 → 34** (gemini). Les deux chaînes
réelles du *ground truth* (SSRF `CWE-918`, RCE `CWE-78`) sont **conservées**
(rappel des chaînes d'import = 2/2). Le résidu provient d'un unique utilitaire
d'authentification partagé ; le garde d'usage (actif après relance) l'élimine.

**À faire.** Campagne **v5** (le cache du propagateur est invalidé par la refonte
du prompt et du schéma) pour les chiffres définitifs avec le garde actif, puis
report dans le chapitre Résultats et dans Menaces à la validité (H1 =
non-régression ≡ C2 ; H2 = contribution, sur un sous-ensemble import volontairement
restreint).
