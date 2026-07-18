# V33 — Mots de passe en clair dans les logs

- **ID** : `V33-plaintext-password-in-logs`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A09:2021 — Security Logging and Monitoring Failures
- **CWE** : CWE-532
- **Sévérité** : medium
- **Source de référence** : `content/vulnerabilities/plaintext-password-in-logs.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Les payloads de login sont loggés tel quel, exposant le mot de passe en clair dans les logs accessibles à l'admin.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/lib/logger.ts`
- `webapp_beta/app/api/auth/login/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
