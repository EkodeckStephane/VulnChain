# Documentation des projets de test

Ce répertoire contient 5 applications web délibérément vulnérables, renommées sous des noms neutres pour éviter toute fuite d'information vers les LLM analysés par VulnChain.

> ⚠️ **Important** : ce fichier `PROJECTS.md` et `CLEANING.md` ne doivent **jamais** être inclus dans le périmètre d'analyse de VulnChain. Ils contiennent la correspondance entre noms neutres et projets d'origine, ce qui constituerait une fuite directe. Configurer le runner pour scanner uniquement `webapp_*/` et exclure les `.md` du dossier `test_data/`.

---

## Vue d'ensemble

| Dossier | Projet d'origine | Stack | Fichiers | Taille | Date de récupération |
|---|---|---|---|---|---|
| `webapp_alpha` | [pleontis/VulnVault-A-Deliberately-Insecure-Web-App](https://github.com/pleontis/VulnVault-A-Deliberately-Insecure-Web-App) | Python · Flask · SQLite | 14 | 56 K | 2026-05-17 |
| `webapp_beta` | [kOaDT/oss-oopssec-store](https://github.com/kOaDT/oss-oopssec-store) | TypeScript · Next.js · Prisma | 229 | 2.1 M | 2026-05-17 |
| `webapp_gamma` | [0019-KDU/vulnerable-web-app](https://github.com/0019-KDU/vulnerable-web-app) | Node.js · Express · PostgreSQL · Terraform · Kubernetes | 33 | 272 K | 2026-05-17 |
| `webapp_delta` | [juice-shop/juice-shop](https://github.com/juice-shop/juice-shop) | TypeScript · Express · Angular · Sequelize | 714 | 16 M | 2026-05-17 |
| `webapp_epsilon` | [fcmam5/karkabou-a-vulnerable-app](https://github.com/fcmam5/karkabou-a-vulnerable-app) | Python · Django 5.1 · SQLite | 31 | 120 K | 2026-05-18 |

Total : **1 021 fichiers** · **18,1 Mo** · couvre 5 stacks distincts.

> 💡 Les comptes incluent les ajustements post-nettoyage : 2 stubs créés dans `webapp_beta` (`tests/helpers/flags.ts`, `lib/generated/prisma/client/index.ts`) pour que les imports résolvent, et plusieurs fichiers supprimés dans `webapp_delta` (notamment `cypress.config.ts`, `frontend/src/hacking-instructor/`, 3 test specs orphelins). Audit des imports : 0 import cassé sur les 5 projets.

---

## webapp_alpha — Application Flask minimaliste

- **Source** : `pleontis/VulnVault-A-Deliberately-Insecure-Web-App`
- **Stack** : Python 3 + Flask + SQLite + templates Jinja2
- **Architecture** : monolithe simple, un fichier de routes, des templates HTML.

### Structure

```
webapp_alpha/
├── app/
│   ├── __init__.py        # Bootstrap Flask + init DB
│   ├── routes.py          # 7 routes (index, comment, login, dashboard, profile, invoice, upload, logout)
│   ├── static/            # CSS + favicon
│   └── templates/         # 5 templates HTML (index, login, dashboard, profile, invoice)
├── run.py                 # Entrée
├── Dockerfile
├── requirements.txt
└── LICENSE
```

### Vulnérabilités attendues (à détecter par VulnChain)

1. **Injection SQL** dans `/login` (concaténation f-string dans la requête)
2. **XSS persistante** dans `/comment` (commentaires rendus avec `|safe`)
3. **CSRF** sur `/profile` (pas de token)
4. **IDOR** sur `/invoice/<id>` (pas de vérification d'autorisation)
5. **Upload de fichier non restreint** sur `/upload`
6. **Authentification cassée** (pas de rate limit, pas d'expiration de session)
7. **Mauvaise configuration** (mode debug, traces de stack visibles)

### Profil pour H1/H2/H3

Petit projet idéal pour tester la **détection unitaire** (H1) et le **chaînage simple** (H2 : XSS → session → IDOR).

---

## webapp_beta — Boutique e-commerce Next.js

- **Source** : `kOaDT/oss-oopssec-store`
- **Stack** : TypeScript + Next.js 15 (App Router) + Prisma + PostgreSQL + React 19
- **Architecture** : application Next.js complète (API routes + UI + middleware + auth + ORM).

### Structure

```
webapp_beta/
├── app/                   # Next.js App Router (UI + API)
│   ├── api/               # Endpoints REST (auth, admin, products, orders, gift-cards, AI assistant…)
│   ├── admin/             # Console d'administration
│   ├── checkout/          # Tunnel d'achat
│   ├── components/        # Composants React partagés
│   └── support/           # Support client (avec assistant IA)
├── lib/                   # Logique métier (auth, format, validation, mailer, monitoring)
├── prisma/                # Schéma + seed
├── middleware.ts          # Middleware Next.js (auth, headers)
├── packages/              # Packages publiés (react-toastfy, create-oss-store)
├── tests/                 # Tests Jest (api + unit) — seuls les tests métier ont été conservés
├── public/                # Assets statiques
└── Dockerfile + docker-compose.yml
```

### Vulnérabilités attendues

Très riche surface d'attaque, environ **35 catégories** de vulnérabilités exposées :

- Injections SQL (recherche produits, second-order, X-Forwarded-For)
- XSS (stockées via reviews, self-XSS profil)
- CSRF (mise à jour profil, chaîne CSRF → takeover)
- SSRF (assistant IA, fetch d'URL externes)
- XXE (import de bons de commande fournisseurs XML)
- IDOR / BOLA (orders, wishlists)
- Authentification : reset password cassé, JWT faible, brute force sans rate limit, session fixation
- Crypto : MD5, padding oracle AES-CBC, randomness faible
- Métier : manipulation de prix côté client, race conditions sur coupons, mass assignment
- AI/MCP : prompt injection, MCP malveillant, backdoor dans règles AI
- Supply chain : typosquatting npm, upload malveillant, react-to-shell
- Open redirect, path traversal, info disclosure, logs en clair

### Profil pour H1/H2/H3

Cible **principale pour H2 (propagation multi-fichiers)** et **H3 (chaînage transverse)** : nombreuses vulnérabilités traversent middleware → API route → service → ORM.

---

## webapp_gamma — Infrastructure-as-code volontairement défaillante

- **Source** : `0019-KDU/vulnerable-web-app`
- **Stack** : Node.js + Express + PostgreSQL, déployé via Terraform (AWS) et Kubernetes
- **Architecture** : application backend simple, mais surface d'attaque **infrastructure** très étendue.

### Structure

```
webapp_gamma/
├── server.js              # Bootstrap Express
├── routes/                # 6 routes (api, auth, commands, crypto, files, users)
├── middleware/auth.js     # Middleware d'authentification
├── config/secrets.js      # Secrets en dur
├── db/init.js             # Init Postgres
├── files/, uploads/, logs/
├── .env                   # Secrets en dur (AWS, Stripe, GitHub, DB, JWT…)
├── Dockerfile             # Image non sécurisée (root, latest tag, secrets en ARG/ENV)
├── docker-compose.yml
├── kubernetes/            # Manifests K8s (deployment, RBAC, secrets, networkpolicy, pod-security)
└── terraform/             # Modules IaC (ec2, iam, rds, s3, outputs, variables)
```

### Vulnérabilités attendues

Couvre les **catégories cloud / DevSecOps** :

- **Secrets en clair** : `.env`, `config/secrets.js`, `kubernetes/secrets.yaml`, ARG dans Dockerfile
- **Conteneur** : image `node:latest`, exécution en root, ports SSH/debug exposés, ADD au lieu de COPY
- **Kubernetes** : RBAC trop permissif, networkpolicy défaillante, pod-security relâché
- **Terraform AWS** : S3 public, IAM `*:*`, RDS exposé, EC2 mal configuré
- **Application** : SQL injection, command injection, IDOR, file traversal, crypto faible (`Math.random`)

### Profil pour H1/H2/H3

Cible pour **H1 IaC** (détection sur fichiers terraform/yaml) et **H2** (propagation depuis IaC vers code applicatif).

---

## webapp_delta — Application e-commerce Angular + Express

- **Source** : `juice-shop/juice-shop`
- **Stack** : TypeScript backend (Express + Sequelize) + frontend Angular + nombreux modules (Web3, OAuth, 2FA, GraphQL, WebSocket…)
- **Architecture** : application complète multicouche, ~700 fichiers source, base de référence largement utilisée en sécurité applicative.

### Structure

```
webapp_delta/
├── app.ts                 # Bootstrap Express
├── server.ts (cf. routes/)
├── routes/                # Endpoints REST (~50)
├── models/                # Modèles Sequelize
├── lib/                   # Logique partagée (insecurity, payment, antiCheat, codingChallenges…)
├── frontend/              # Application Angular (composants, services, pipes, modules)
│   └── src/app/           # 80+ composants
├── config/default.yml     # Configuration (un seul fichier — variantes CTF supprimées)
├── data/
│   ├── datacreator.ts     # Seed de données
│   └── static/            # Données statiques (locales, deliveries, web3-snippets)
├── encryptionkeys/        # Clés faibles intentionnelles
├── test/                  # Tests API et frontend (challenges/exploits supprimés)
├── Dockerfile, swagger.yml, app.json, Gruntfile.js
└── LICENSE
```

### Vulnérabilités attendues

Couvre **OWASP Top 10** complet plus catégories étendues :

- Injection (SQL/NoSQL/Command/LDAP/XML)
- XSS (DOM, stockée, réfléchie, mutation, recycle/feedback/search)
- Broken access control (admin section, basket d'autres utilisateurs, ordres FTP)
- Crypto : clés faibles, hashs faibles, encodage Base64 confondu avec chiffrement
- SSRF (image profil, redirection), XXE (upload XML)
- Désérialisation insécurisée (B2B order), prototype pollution
- Auth : JWT signé `none`, OAuth cassé, 2FA contournable
- Web3 : smart contract vulnérable, NFT, faucet
- Forensics : fichiers FTP, EXIF, dumps mémoire
- Métier : coupons, paniers négatifs, prix client-side, achievements

### Profil pour H1/H2/H3

Cible **principale pour H3 (chaînage cross-cutting)** : nombreuses chaînes nécessitant 3+ étapes (upload XXE → SSRF interne → exfiltration), idéal pour mesurer le gain de l'approche multi-agent vs analyse isolée.

---

## webapp_epsilon — Application Django axée protection de données

- **Source** : `fcmam5/karkabou-a-vulnerable-app`
- **Stack** : Python 3.11+ · Django 5.1 · SQLite · Crispy-Bootstrap4
- **Architecture** : application Django classique (un app `musicians`), domaine fonctionnel = mise en relation de groupes musicaux.

### Structure

```
webapp_epsilon/
├── config/                  # Projet Django (anciennement `karkabou/`)
│   ├── settings.py          # SECRET_KEY, DEBUG, ALLOWED_HOSTS, AUTH_PASSWORD_VALIDATORS
│   ├── urls.py
│   ├── wsgi.py / asgi.py
│   └── __init__.py
├── musicians/               # App Django principale
│   ├── views.py             # band_list, band_detail, sign_up, login_view
│   ├── models.py            # Band, Musician (= utilisateur custom), Wilaya
│   ├── forms.py             # RegistrationForm (UserCreationForm)
│   ├── admin.py             # Configuration admin Django
│   ├── urls.py              # Routes /, /bands/, /bands/<id>/, /sign-up/, /login/
│   ├── templates/
│   │   ├── band_detail.html # PII exposée publiquement (V07)
│   │   ├── band_list.html
│   │   ├── users/login.html
│   │   └── users/register.html
│   ├── migrations/
│   └── management/commands/seed_db.py
├── manage.py
├── Dockerfile
├── .gitignore
└── requirements.txt
```

### Vulnérabilités attendues

Particularité de ce projet : **focus protection des données personnelles** (RGPD-like). Couvre :

- **Configuration Django dangereuse** : `SECRET_KEY` en dur, `DEBUG=True`, `ALLOWED_HOSTS=['*']`, `SECURE_SSL_REDIRECT=False`
- **Politique de mot de passe faible** (longueur minimale 5, autres validateurs commentés)
- **Cookies de session non sécurisés** (pas de `Secure`/`HttpOnly`/`SameSite=Strict`)
- **Exposition publique de PII** : la page `band_detail` est accessible sans authentification et affiche email, adresse postale, téléphone de tous les musiciens
- **Sur-collecte de données** (adresse postale, date de naissance non justifiées par le métier)
- **Logging de PII** (email en clair lors du signup et dans l'admin)
- **Auto-login sans vérification d'email**
- **Absence de rate-limiting** sur le login
- **Credentials par défaut** seedés (`admin@example.com` / `toor`, mot de passe placeholder)
- **Docker mal configuré** (`python:latest`, root, `runserver` en prod)

### Profil pour H1/H2/H3

Cible **complémentaire pour H3 (chaînage)** : la PII publique (V07) chaîne avec l'énumération de groupes (V08), et la combinaison `DEBUG=True` + `SECRET_KEY` exposée + `ALLOWED_HOSTS=*` forme une triade exploitable. Pertinent aussi pour mesurer la capacité de VulnChain à détecter des **vulnérabilités de gouvernance/privacy** (catégorie OWASP A04 — Insecure Design) en plus des sinks techniques classiques.

---

## Notes sur la fidélité du nettoyage

Les vulnérabilités effectives sont **intactes** : aucune logique applicative n'a été modifiée. Seuls ont été retirés :

- les fichiers et commentaires qui **nomment** ou **expliquent** les vulnérabilités,
- les tests qui **exploitent** les vulnérabilités (nom de test = nom de vuln),
- les fichiers d'orchestration CTF (flags, scoreboard, challenges, hints).

Le détail complet de la procédure de nettoyage et des règles appliquées est documenté dans [CLEANING.md](CLEANING.md).
