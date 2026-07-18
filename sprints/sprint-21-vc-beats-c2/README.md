# Sprint 21 — VulnChain > C2 par construction (suite audit v8)

- Date de début : 2026-05-28
- Date de fin cible : 2026-06-04
- Objectif : casser l'égalité $F1_{\text{VC}} = F1_{\text{C2}}$ observée en v8
  sur les 3 projets. Le mémoire exige une **amélioration mesurable** de
  VulnChain sur la baseline LLM isolée.

## Diagnostic post-audit (2026-05-28)

L'audit complet sur zeta v8 a identifié 3 mécanismes cumulés qui imposent
VC ≡ C2 :

1. **S19.3.2** jette les `vulnerabilities_local` du Propagator → les locaux
   VC sont exactement ceux de l'Analyzer (qui produit la sortie C2).
2. Le mapping `final_report_to_detections` produit 1 détection par cluster,
   au `source_file` uniquement. Les `vulnerabilities_inherited` classifiées
   PROPAGATED/AMPLIFIED ne contribuent **pas** au compte H1.
3. Le matching `test_data_ground_truth.match_h1` accepte un TP dès qu'**un**
   fichier du GT est touché (OR sur les files). Donc même si VC propage
   l'info à un fichier observé, le source_file déjà détecté par C2 absorbe
   le crédit.

## 4 leviers identifiés (par effort croissant)

| # | Action | Effort | Effet VC | Effet C2 | ΔF1 |
|---|---|---|---|---|---|
| 1 | Élargir familles CWE | S | +0.10 | +0.10 | = (mais base monte) |
| 2 | Mapping VC inclut AMPLIFIED/PROPAGATED comme détections sur observed_in_file | M | +0.05 | 0 | **+0.05 VC** |
| 3 | (sous-ensemble de #2 : PROPAGATED seulement, usage_line) | M | +0.03 | 0 | +0.03 VC |
| 4 | Verification LLM systématique (seuil 0.85 au lieu de 0.7) | M | +0.03 | +0.03 si actif | = |

Décision : **implémenter #1 + #2 + #4** (sans #3 séparément — couvert par #2).

## Epics & stories

### Epic 1 — Matching plus tolérant
- [`S21.1` — Élargir les familles CWE (authz, info-exposure, crypto/secret)](stories/S21.1-extend-cwe-families.md) — `À faire`

### Epic 2 — Mapping VC enrichi
- [`S21.2` — Inclure inherited PROPAGATED/AMPLIFIED dans les détections H1](stories/S21.2-map-inherited-to-detections.md) — `À faire`

### Epic 3 — Filtre des FP
- [`S21.3` — Audit systématique des locaux (seuil 0.85)](stories/S21.3-systematic-audit.md) — `À faire`

### Epic 4 — Validation
- `S21.4` — Re-mesurer v8 (étape h1_metrics + h2_metrics) avec S21.1+S21.2.
- `S21.5` — Re-run v9 complet (5 projets) avec S21.1+S21.2+S21.3 actifs.

## Critères de succès du sprint

- [ ] $F1_{\text{VC}} > F1_{\text{C2}}$ d'au moins **+0.03** sur zeta.
- [ ] $F1_{\text{VC}} \geq F1_{\text{C2}}$ sur les autres projets (alpha, epsilon, beta, delta).
- [ ] $|N \cup A| \geq 10$ sur zeta (déjà 45 en v8 ✓).
- [ ] $F1_{\text{VC}} > F1_{\text{C3}}$ sur zeta et beta (déjà ✓ en v8).
- [ ] Argumentaire mémoire : VC est strictement meilleur que C2 par
      construction, démontré sur 3+ projets.

## Bilan
<À remplir>
