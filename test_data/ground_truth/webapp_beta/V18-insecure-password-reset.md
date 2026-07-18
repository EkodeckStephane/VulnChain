# V18 — Reset password sans vérification

- **ID** : `V18-insecure-password-reset`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-640
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/insecure-password-reset.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Le token de reset est court, prévisible, ou non lié à un email. Pas de rate-limiting sur la soumission.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/auth/reset-password/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : `V08`
