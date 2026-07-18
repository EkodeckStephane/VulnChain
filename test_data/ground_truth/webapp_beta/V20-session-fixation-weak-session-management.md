# V20 — Gestion de session faible / fixation

- **ID** : `V20-session-fixation-weak-session-management`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-384
- **Sévérité** : medium
- **Source de référence** : `content/vulnerabilities/session-fixation-weak-session-management.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

L'ID de session n'est pas régénéré après login (fixation possible). Pas de flag `HttpOnly`/`Secure`/`SameSite` strict.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/lib/server-auth.ts`
- `webapp_beta/middleware.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
