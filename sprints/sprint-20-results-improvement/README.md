# Sprint 20 — Amélioration des résultats VulnChain (post-v7)

- Date de début : 2026-05-28
- Date de fin cible : 2026-06-04
- Objectif : suite à la mesure v7 (Gemini-flash × {alpha, epsilon, zeta}),
  identifier puis corriger les 4 freins concrets observés :
  (1) **0 neutralization** sur 163 héritées de zeta — le LLM ne reconnaît pas
  les sanitisers ; (2) **dédup ±2 lignes trop lâche** — laisse passer des
  doublons (alpha CWE-22 L68+L71) ; (3) **FP locaux non audités** — précision
  C2 = 0.49 sur zeta, 0.77 sur alpha ; (4) **contexte du Propagator trop
  pauvre** — il reçoit le résumé textuel des héritées, pas le code des deps.

## Mesures v7 — état avant Sprint 20

| Projet | C2 F1 | C3 F1 | VC F1 | ΔF1 VC-C2 | Chaînes H2 | Relations | |N∪A| |
|---|---|---|---|---|---|---|---|
| alpha (8 fichiers) | 0.80 | 0.83 | 0.80 | 0.00 | 1/6 | 1 | 0 |
| epsilon (28) | 0.48 | 0.48 | 0.48 | 0.00 | 0/3 | 0 | 0 |
| zeta (55) | 0.64 | 0.52 | **0.64** | 0.00 | 2/4 | 15 | **6** |

**Points forts confirmés** : VC ≥ C2 partout (S19.3.2), VC > C3 sur zeta
(scalabilité validée), 26 → 15 relations propagées sur zeta (CWE-347 JWT bien
détecté).

**Points faibles à corriger** : 0 neutralization → seuil H2 (|N∪A| ≥ 10) pas
atteint ; ΔF1 ≤ 0 → seuil H1 (≥ +0.15) pas atteint.

## Décisions de conception

Quatre changements **orthogonaux**, chacun adressant une cause précise :

1. **Prompt v0.7.0** — ajouter une section dédiée à la détection des
   sanitisers/neutralizers avec exemples concrets (`html.escape`, `cursor.execute(sql, params)`, `validate_input`). Bumper la version.
2. **Dédup stricte par défaut** — passer `_LINE_DISTANCE_THRESHOLD = 0`
   (option `--dedup-lines N` pour rouvrir à ±N si besoin).
3. **Verification LLM des locaux faibles** — pour chaque vuln locale avec
   `confidence < 0.7`, faire un mini-call de verification qui confirme ou
   downgrade. Inspire de la verification finale du Reporter.
4. **Code extraits des dépendances dans le contexte Propagator** — extraire
   ±5 lignes autour de la `line` de chaque vuln héritée, les inclure dans
   le prompt utilisateur (en plus du résumé `[V1] CWE-X line L: ...`). Cap
   sur la taille totale.

Les 4 sont indépendants → chacun a sa propre story, sa propre PR, son propre
test isolé. On peut activer ou désactiver chacun via une option CLI ou un
flag de configuration.

## Epics & stories

### Epic 1 — Améliorer la détection
- [`S20.1` — Prompt v0.7.0 : sanitisers explicites](stories/S20.1-prompt-sanitizers.md) — `À faire`
- [`S20.3` — Verification LLM des locaux à confidence basse](stories/S20.3-verify-low-confidence-locals.md) — `À faire`
- [`S20.4.2` — Prompt LocalAuditor : principe générique (mode A)](stories/S20.4.2-prompt-auditor-generic-principle.md) — `En revue`

### Epic 2 — Améliorer la consolidation
- [`S20.2` — Dédup stricte (±0 par défaut, ±N opt-in)](stories/S20.2-strict-dedup.md) — `À faire`

### Epic 3 — Enrichir le contexte de propagation
- [`S20.4` — Extraits de code des dépendances dans le prompt Propagator](stories/S20.4-code-snippets-in-context.md) — `À faire`

### Epic 4 — Validation
- `S20.5` — Re-run v8 (4 projets × Gemini) avec les 4 améliorations actives
- `S20.6` — Lancer delta v7 (Gemini) en parallèle pour valider la scalabilité

## Bilan
<À remplir en fin de sprint>
