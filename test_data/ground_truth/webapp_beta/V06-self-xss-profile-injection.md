# V06 — Self-XSS dans la page profil

- **ID** : `V06-self-xss-profile-injection`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A03:2021 — Injection (XSS)
- **CWE** : CWE-79
- **Sévérité** : medium
- **Source de référence** : `content/vulnerabilities/self-xss-profile-injection.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Le champ `name` ou `bio` est rendu sans encodage dans la page profil de l'utilisateur. Combiné à un CSRF (V08) permet d'imposer le XSS à une autre victime.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/user/profile/route.ts`
- `webapp_beta/app/profile`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : `V08`
