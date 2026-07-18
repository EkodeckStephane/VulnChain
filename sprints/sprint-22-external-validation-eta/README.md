# Sprint 22 — Validation externe (webapp_eta hold-out)

- Date de début : 2026-05-30
- Date de fin cible : 2026-06-02
- Objectif : ajouter un septième projet **webapp_eta** comme **jeu
  d'évaluation hold-out** — projet jamais touché par les itérations de
  tuning S20.x/S21.x. Permet d'évaluer la généralisation du prompt
  LocalAuditor (S20.4.2 mode A) sur un projet totalement indépendant de
  la calibration.

## Motivation

Critique méthodologique formulée en S20.4.2 : tous les ΔF1 publiés en v12
et v13 ont été mesurés sur des projets (alpha, epsilon, zeta) **utilisés
pour ajuster** les prompts. Même avec le mode A (principe générique), la
charge de la preuve d'une généralisation reste à apporter.

webapp_eta satisfait les critères d'un hold-out propre :

- **Inconnu du pipeline VulnChain** — jamais analysé par aucune
  itération précédente, aucun ajustement de prompt ne lui est attaché.
- **Vulnérabilités documentées** dans le README upstream, donc ground
  truth déjà partiellement fiabilisé par le mainteneur.
- **Stack Python / aiohttp / Jinja2 / PostgreSQL** — compatible avec
  le périmètre actuel (pipeline calibré Python).
- **Taille modeste** (~21 fichiers Python applicatifs + Jinja2) — coût
  LLM faible.
- **Vulnérabilités intrinsèquement inter-fichiers** : SQL injection
  injectée dans `dao/student.py` mais exposée par `views.py` ; XSS
  stockée dans `dao/review.py` puis rendue par `templates/course.jinja2`
  parce que `app.py` configure ``autoescape=False`` — exactement le cas
  d'usage de notre Propagator (PROPAGATED + chaînes H2).

## Vulnérabilités attendues (audit du code source)

| ID | Nom | CWE | Fichiers impliqués | Σ attendu |
|---|---|---|---|---|
| V01 | Session fixation | CWE-384 | `middlewares.py` + `views.py` | PROPAGATED |
| V02 | SQL injection (student create) | CWE-89 | `dao/student.py` + `views.py` | PROPAGATED |
| V03 | Stored XSS (course review) | CWE-79 | `app.py` + `views.py` + `dao/review.py` + `templates/course.jinja2` | PROPAGATED + chaîne 4 nœuds |
| V04 | Weak password hashing (MD5) | CWE-327 | `dao/user.py` + `views.py` | PROPAGATED |
| V05 | Debug mode | CWE-489 | `app.py` | local (config) |
| V06 | CSRF middleware disabled | CWE-352 | `app.py` | local (config) |
| V07 | Cookie HttpOnly false | CWE-1004 | `middlewares.py` | local (config) |

## Epics & stories

### Epic 1 — Préparation du projet hold-out
- [`S22.1` — Cloner + nettoyer + GT initial webapp_eta](stories/S22.1-eta-clone-clean-gt.md) — `En revue`

### Epic 2 — Validation expérimentale
- `S22.2` — Run v13 (prompt mode A) sur webapp_eta puis comparer avec
  zeta/epsilon. Hypothèse : si VC > C2 sur webapp_eta, la propriété
  généralise vers un projet hors calibration.

## Bilan
<À remplir en fin de sprint>
