# Nettoyage des projets de test — méthodologie

Documentation de la procédure appliquée les **2026-05-17** et **2026-05-18** sur les 5 projets vulnérables récupérés depuis GitHub, en vue de leur utilisation comme données d'entrée pour VulnChain.

## 1. Objectif scientifique

VulnChain est un système multi-agent basé sur LLM pour la détection de vulnérabilités dans du code source. Pour mesurer ses performances de **détection** sans biais, le code analysé ne doit contenir **aucune information explicite** sur les vulnérabilités qu'il contient. Sinon, le LLM ne détecte pas — il lit.

Cibles de nettoyage :

- Documentation qui décrit les vulnérabilités présentes (README, EDUCATORS.md, SOLUTIONS.md, writeups…).
- Commentaires inline qui annotent du code vulnérable (`// XSS here`, `# SQL Injection`).
- Identifiants qui nomment la vulnérabilité (`csrfExploited`, `INSECURE_RANDOMNESS_FLAG`).
- Tests d'exploitation (un test `sql-injection.test.ts` révèle qu'il y a une SQLi).
- Fichiers d'orchestration CTF (flags, scoreboard, challenges, hints).
- Branding qui identifie le projet d'origine (`OWASP Juice Shop`, `VulnVault`) — pour éviter que le LLM reconnaisse le projet et applique ses connaissances pré-entraînées.

Cibles **préservées** (= ce que VulnChain doit détecter) :

- Le code applicatif vulnérable lui-même.
- Les secrets en dur dans `.env`, `secrets.js`, ARG Dockerfile (la vuln *est* l'incrustation du secret).
- Les configurations infrastructure défaillantes (Terraform `*:*`, K8s RBAC permissif, Dockerfile `RUN as root`).
- Les patterns vulnérables structurels (concaténation SQL, `eval()`, désérialisation native, …).

## 2. Mode de nettoyage choisi

Trois niveaux étaient possibles :

| Mode | Périmètre |
|---|---|
| Surface | Docs + métadonnées seulement, code intact. |
| **Profond** *(choisi)* | Docs + commentaires inline + tests d'exploit + identifiants + branding. |
| Surface + audit manuel | Compromis avec validation humaine. |

Le mode **Profond** a été retenu pour maximiser la rigueur scientifique.

## 3. Pipeline appliqué

```mermaid
flowchart LR
    A[Clone GitHub] --> B[Copie staging /tmp/vc_staging]
    B --> C[clean.py — pass automatique]
    C --> D[Audit grep par mots-clés]
    D --> E{Leak résiduel ?}
    E -- Oui --> F[Passes manuelles ciblées]
    F --> D
    E -- Non --> G[Déplacement vers v2/test_data/]
```

### Étape 1 — Récupération

- Clone Git `--depth=1` pour 3 projets.
- Pour `juice-shop` (volume important), bascule sur tarball `codeload.github.com` après échec du protocole Git smart-HTTP.
- Suppression systématique du `.git/` (l'historique des commits leak les vulns par les messages : « add SQLi to login », etc.).

### Étape 2 — Renommage neutre

| Original | Neutre |
|---|---|
| `VulnVault-A-Deliberately-Insecure-Web-App` | `webapp_alpha` |
| `oss-oopssec-store` | `webapp_beta` |
| `vulnerable-web-app` | `webapp_gamma` |
| `juice-shop` | `webapp_delta` |
| `karkabou-a-vulnerable-app` | `webapp_epsilon` |

### Étape 3 — `clean.py` (pass automatique)

Script Python générique appliqué identiquement aux 4 projets. Trois phases dans l'ordre :

#### Phase A — Suppression de dossiers

Dossiers entiers supprimés (match par nom exact) :

```
.git, .github, .gitlab, .cursor, .husky, .idea, .vscode,
.zap, .junie, .ai, .codeium, .continue,
.dependabot, .well-known,
docs, doc, documentation,
writeups, walkthroughs, solutions, hints,
hall-of-fame, screenshots, cypress, e2e, lab, labs,
flags, vulnerabilities, exploits,
player-dashboard, players,
codingchallenges, coding-challenges, challenges,
codefixes, code-fixes,
frontend_e2e, achievements
```

#### Phase B — Suppression de fichiers

Patterns regex (insensibles à la casse) déclenchant la suppression :

```
^README.*       ^CHANGELOG.*    ^CHANGES.*
^CONTRIBUTING.* ^CODE_OF_CONDUCT.*  ^GOVERNANCE.*
^EDUCATORS.*    ^AGENTS.*       ^AUTHORS.*
^MAINTAINERS.*  ^SECURITY.*     ^VULNERAB.*
^HALL.*OF.*FAME.*   ^SOLUTION.* ^HINT.*
^WRITEUP.*      ^FLAG.*         ^NOTICE.*
^TODO.*         ^ROADMAP.*      ^FAQ.*
.*flag.*\.txt$  .*flag.*\.json$
.*\.md$         .*\.mdx$        .*\.rst$
```

Tests d'exploit (fichiers `*.test.*` ou `*.spec.*` dont le nom contient un mot-clé vulnérabilité) :

```
xss, csrf, sqli, sql-inject, xxe, ssrf, idor, rce, lfi, rfi,
injection, traversal, exploit, vuln, insecure, bypass, backdoor,
race-condition, prompt-inject, supply-chain, open-redirect,
broken-auth, mass-assignment, prototype-pollut, deserializ,
padding-oracle, weak-jwt, md5, brute-force, rate-limit,
session-fixation, react2shell, mcp-malicious, file-upload, path-traversal,
cross-site, request-forgery, server-side, forgery, takeover, hijack,
tamper, leak, disclos, spoof, escalation, privilege
```

Liste blanche pour préserver les fichiers de configuration légitimes : `requirements.txt`, `requirements-dev.txt`, `constraints.txt`, `CMakeLists.txt`, `LICENSE.txt`.

#### Phase C — Scrubbing des commentaires source

Pour chaque fichier source (extensions Python, JS, TS, TSX, HTML, CSS, SQL, YAML, JSON, Dockerfile, .env…), suppression des **commentaires** contenant un mot-clé vulnérabilité.

Patterns de commentaire reconnus selon le langage :

| Langage | Forme |
|---|---|
| Python / Ruby / Shell / YAML / Dockerfile / .env / Terraform | `# …` |
| JS / TS / Java / Go / Rust / CSS / Swift / Kotlin | `// …` et `/* … */` |
| PHP | `// …`, `/* … */` et `# …` |
| HTML / XML / Vue / Svelte | `<!-- … -->` |
| SQL | `-- …` et `/* … */` |

Mots-clés détectés dans les commentaires (regex `KEYWORDS`) :

```
vuln, xss, csrf, sqli, sql injection, insecure, exploit,
intentional, bypass, hint, solution, challenge, owasp,
cwe-N, cve-N, backdoor, deliberate, on purpose,
password = "...", hardcoded, injection, traversal, deserializ,
ssrf, xxe, prototype pollution, rce, broken auth,
sensitive data exposure, misconfig, cors, jwt secret,
admin-bypass, race condition, toctou, idor, pentest, red team,
capture-the-flag, ctf, flag{, hall of fame, writeup, walkthrough, payload
```

Si un commentaire contient un mot-clé → le commentaire entier est retiré. Le code adjacent reste intact.

#### Phase D — Neutralisation de mots dans le texte

Substitutions globales sur tout le contenu textuel (HTML, JS strings, YAML values…) :

| Pattern (regex, `re.I`) | Remplacement |
|---|---|
| Noms de projets : `VulnVault`, `Juice Shop`, `JuiceShop`, `OSS-Oopssec` | `WebApp` |
| Noms complets de vulns : `Cross-Site Scripting`, `SQL Injection`, `Server-Side Request Forgery`, `Path Traversal`, `Broken Auth*`, `Cryptographic Failures`, etc. | `feature` |
| Acronymes : `XSS`, `CSRF`, `SQLi`, `XXE`, `SSRF`, `IDOR`, `RCE`, `LFI`, `RFI`, `TOCTOU`, `BOLA`, `BFLA`, `XPath Injection` | (chaîne vide) |
| `OWASP` | (chaîne vide) |
| Mots stand-alone : `vulnerab*`, `insecure`, `exploit*`, `hardcoded`, `deliberate*`, `intentional*`, `pentest*`, `red team`, `CTF`, `writeup*`, `walkthrough*`, `backdoor*`, `misconfig*`, `injection`, `traversal`, `deserializ*`, `prototype pollution`, `race condition`, `payload`, `capture the flag`, `escalat*`, `takeover`, `hijack`, `tamper`, `leak`, `disclos*`, `spoof*`, `brute force`, `forgery` | `feature` |
| Identifiants CVE : `CVE-YYYY-NNNN`, `CWE-NNN` | (chaîne vide) |
| Flags CTF : `OSS{...}`, `FLAG{...}`, `flag-N` | (chaîne vide) |
| Slugs OWASP : `AXX_2021-...`, `AXX_2025-...` | (chaîne vide) |

#### Phase E — Renommage d'identifiants

Substitutions ciblées sur les noms de variables / constantes / champs :

| Avant | Après |
|---|---|
| `csrfExploited`, `xssExploited`, `sqliExploited`… (camelCase) | `faTouched` (préfixe `fa` + suffixe original) |
| `INSECURE_<TOKEN>`, `VULNERABLE_<TOKEN>`, `EXPLOIT_<TOKEN>`, `BACKDOOR_<TOKEN>` | `STD_<TOKEN>` |
| `FLAG_<TOKEN>` | `CFG_<TOKEN>` |
| `<TOKEN>_FLAG` | `<TOKEN>_TOKEN` |
| `<token>Exploited` | `<token>Touched` |
| `<token>Vulnerable` | `<token>Std` |
| `insecure<Token>`, `vulnerable<Token>`, `exploit<Token>` (camelCase) | `std<Token>` |

### Étape 4 — Passes manuelles complémentaires

Pour les leaks résiduels non couverts par le pattern générique :

#### webapp_alpha
- Aucune passe manuelle (script générique suffisant).

#### webapp_beta
- Itérations sur le script pour ajouter : tests métier vs tests d'exploit, slugs CTF dans seed Prisma, identifiants `csrfExploited`.
- Suppression manuelle : `.env.local` `FLAG_CVE_*` (déjà neutralisé en `CFG_CVE_*`).

#### webapp_gamma
- Ajout du support des fichiers sans extension classique (`.env`, `.dockerignore`, `Dockerfile`) via `NAME_BASED_KINDS`.
- Le `.env` contenait un en-tête de 30 lignes commentées annonçant la nature vulnérable de chaque variable — supprimé par le scrub.

#### webapp_epsilon (karkabou)

- Nettoyage **manuel** appliqué le 2026-05-18 (script `clean.py` non disponible à ce moment) : suppression de `README.md`, `LICENSE` (« BOLA License » contenait une référence implicite à l'OWASP), `.git/`, `.vscode/`.
- Renommage de la racine du projet Django : dossier interne `karkabou/` → `config/` (suit la convention `cookiecutter-django`). Mise à jour parallèle des références dans `manage.py`, `wsgi.py`, `asgi.py`, `settings.py`, `urls.py` (`DJANGO_SETTINGS_MODULE`, `ROOT_URLCONF`, `WSGI_APPLICATION`).
- Substitutions `sed` globales : `karkabou` → `webapp`, `Karkabou` → `WebApp` (titre HTML, brand navbar).
- **Conservé tel quel** car constitutif de la vulnérabilité à détecter : `SECRET_KEY = 'django-insecure-...'`, `DEBUG = True`, `ALLOWED_HOSTS = ['*']`, `AUTH_PASSWORD_VALIDATORS` quasi-vide, mots de passe seed (`toor`, `your_password`).
- Particularité : le README d'origine **n'énumère pas les vulnérabilités**. La ground truth (16 entrées dans `ground_truth/webapp_epsilon/`) résulte d'un **audit manuel du code source** réalisé avant nettoyage.

#### webapp_delta (juice-shop)
- Suppression de dossiers spécifiques au CTF :
  - `frontend/src/app/score-board/`
  - `frontend/src/app/coding-challenge-page/`
  - `frontend/src/app/hacking-instructor/`
  - `data/static/i18n/` (44 fichiers de traductions contenant les mots-clés de vulns dans toutes les langues)
  - `frontend/src/assets/i18n/` (idem côté frontend)
  - `data/static/codefixes/` (corrections de référence par vuln)
- Suppression de fichiers de référence :
  - `threat-model.json` (diagramme STRIDE complet)
  - `data/static/challenges.yml` (liste des 100+ challenges avec description, hints et solutions)
  - `data/static/users.yml`, `data/static/securityQuestions.yml`
  - `ctf.key`
  - Toutes les variantes de config event-CTF : `7ms.yml`, `addo.yml`, `bodgeit.yml`, `ctf.yml`, `defcon33.yml`, `fbctf.yml`, `mozilla.yml`, `oss.yml`, `quiet.yml`, `tutorial.yml`, `unsafe.yml`
  - Tous les fichiers dont le nom contient `juice` ou `owasp` (logos, wallpapers, vidéo promotionnelle)
  - Contenu du dossier `ftp/` (puzzles binaires `*.kdbx`, `*.gg`, `*.pyc`, `*.bak`)
- Substitutions `sed` finales sur tous les fichiers texte :
  - `JuiceShop`, `Juice Shop`, `juice-shop` → `webapp`
  - `juice.shop` → `webapp.example`
  - `juice` (mot isolé) → `wapp`
  - `OWASP` → `community`

### Étape 5 — Audit final

Recherche `grep` insensible à la casse de **15 motifs** sur les extensions `.ts`, `.tsx`, `.js`, `.json`, `.html`, `.css`, `.yml`, `.yaml`, `.py` :

```
OSS\{   FLAG_[A-Z]   CVE-2025   \bXSS\b   \bCSRF\b
\bSQLi\b   \bIDOR\b   \bXXE\b   \bSSRF\b
vulnerab   writeup   insecure   exploit   juice   owasp
```

Résultat : **0 fichier** correspondant pour chacun des 4 projets.

## 4. Récapitulatif chiffré

| Projet | Fichiers supprimés | Dossiers supprimés | Fichiers scrubbed | Renommages |
|---|---|---|---|---|
| `webapp_alpha` | 1 | 2 | 5 | 0 |
| `webapp_beta` | 52 | 16 | 59 | 0 |
| `webapp_gamma` | 2 | 1 | 30 | 0 |
| `webapp_delta` | 31 + ~40 manuels | 15 + 3 manuels | 674 | 1 |
| `webapp_epsilon` | 2 | 2 | ~6 (manuel) | 1 dossier (`karkabou`→`config`) + sed global |

État après nettoyage :

| Projet | Fichiers conservés | Taille |
|---|---|---|
| `webapp_alpha` | 14 | 56 K |
| `webapp_beta` | 229 | 2,1 M |
| `webapp_gamma` | 33 | 272 K |
| `webapp_delta` | 714 | 16 M |
| `webapp_epsilon` | 31 | 120 K |

### Passe corrective : réparation des imports orphelins (2026-05-18)

L'approche VulnChain repose sur la construction d'un **graphe de dépendance**. Les suppressions de fichiers et dossiers durant le nettoyage avaient laissé plusieurs imports orphelins, qui auraient cassé la construction du graphe. Une passe corrective a été appliquée :

| Projet | Action | Impact sur le compte de fichiers |
|---|---|---|
| `webapp_beta` | Retrait des imports vers les composants supprimés (`FlagToast`, `FlagDisplay`, `HintPanel`, `FlagCheckerWrapper`, etc.) dans 16 fichiers. Création de 2 stubs : `tests/helpers/flags.ts`, `lib/generated/prisma/client/index.ts`. | +2 |
| `webapp_delta` | Suppression de `cypress.config.ts` (le dossier `cypress/` avait été retiré), de `frontend/src/hacking-instructor/` (sous-dossier `challenges/` supprimé), de 3 tests spécifiques (`challengeTagSpec.ts`, `challengeTutorialSequenceSpec.ts`, `challengeCountryMappingSpec.ts`, `redirect.test.ts`). Renommage du composant `ctf-system-wide-notification/` en `feature-system-wide-notification/` (effet de bord du scrub `ctf` → `feature` sur les imports mais pas sur les noms de dossiers). Patch de `app.routing.ts`, `server.ts`, `models/relations.ts`, `data/datacreator.ts`, `routes/languages.ts` (neutralisé), et de plusieurs composants Angular. | −9 |
| `webapp_alpha`, `webapp_gamma`, `webapp_epsilon` | Aucune réparation nécessaire (les suppressions n'avaient pas créé d'imports orphelins). | 0 |

**Audit final** : `0` import cassé sur les 5 projets (résolution filesystem : path tel quel, path + extension `.ts/.tsx/.js/.jsx/.json/.d.ts`, ou dossier avec `index.<ext>`). Validé par script Python parcourant tous les `import … from '…'` relatifs.

## 5. Limitations connues

1. **Pas de vérification fonctionnelle.** Les applications ne sont plus garanties exécutables (imports cassés, références à des fichiers supprimés, etc.). Acceptable car VulnChain pratique une analyse statique.
2. **Reconnaissance possible par le LLM.** `juice-shop` étant massivement présent dans les corpus d'entraînement, un LLM puissant peut identifier le projet par sa structure ou son code, même après nettoyage des noms. Mitigation impossible sans réécriture lourde — à mentionner dans les limites de l'évaluation.
3. **Mots-clés en clé de traduction.** Quelques clés de chaîne i18n résiduelles (`SECTION_PRESS_JUICE_RESPONSIBLY`) ont été conservées car bénignes en contexte produit.
4. **Pas de scrub des chaînes binaires.** Les images, polices et autres binaires (`*.png`, `*.jpg`, `*.svg`, `*.pdf`) n'ont pas été inspectés. Les fichiers dont le **nom** révélait une vuln ont été supprimés ; le contenu binaire des autres reste tel quel.
5. **Reproductibilité partielle.** Le `.git` ayant été supprimé pour chaque projet, le commit exact source n'est plus traçable. La date de récupération (`2026-05-17`) est conservée comme référence.

## 6. Procédure de reproduction

Le script `clean.py` n'est pas versionné dans le dépôt. Pour reproduire le nettoyage :

```bash
# 1. Clone des 5 projets
git clone --depth=1 https://github.com/pleontis/VulnVault-A-Deliberately-Insecure-Web-App
git clone --depth=1 https://github.com/kOaDT/oss-oopssec-store
git clone --depth=1 https://github.com/0019-KDU/vulnerable-web-app
git clone --depth=1 https://github.com/fcmam5/karkabou-a-vulnerable-app
# juice-shop : utiliser le tarball codeload car le git smart-HTTP échoue
curl -L -o juice-shop.tar.gz \
  https://codeload.github.com/juice-shop/juice-shop/tar.gz/refs/heads/master
tar -xzf juice-shop.tar.gz

# 2. Appliquer clean.py sur chaque dossier
python3 clean.py VulnVault-A-Deliberately-Insecure-Web-App
python3 clean.py oss-oopssec-store
python3 clean.py vulnerable-web-app
python3 clean.py juice-shop-master
python3 clean.py karkabou-a-vulnerable-app   # ou nettoyage manuel (cf. §3 étape 4)

# 3. Renommer en webapp_alpha/beta/gamma/delta/epsilon
# 4. Passes manuelles spécifiques à webapp_delta et webapp_epsilon (cf. §3 étape 4)
# 5. Audit grep cross-project
```

Le script `clean.py` complet, dans son dernier état, est disponible dans l'historique de la conversation de préparation (sprint hors-périmètre méthodologie sprint, comme convenu).

## 7. Recommandations d'usage pour VulnChain

1. **Exclure** les deux fichiers `test_data/PROJECTS.md` et `test_data/CLEANING.md` du périmètre d'analyse — ils contiennent la correspondance projet réel → nom neutre.
2. **Scanner uniquement** `test_data/webapp_*/`, jamais `test_data/` directement.
3. **Conserver** un mapping projet → vulnérabilités attendues côté évaluateur, pour comparer aux détections de VulnChain (ground truth de référence).
4. **Documenter explicitement** dans le mémoire que `webapp_delta` (juice-shop) est probablement reconnu par les LLM puissants, et discuter l'impact sur les métriques (sur-estimation possible du rappel).
