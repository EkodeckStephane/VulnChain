# V107 — Security Advisory

- **ID** : `V107-csaf-ch`
- **Clé challenge d'origine** : `csafChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : OWASP catégorie variée
- **CWE** : CWE varié
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

The Juice Shop is susceptible to a known vulnerability in a library, for which an advisory has already been issued, marking the Juice Shop as known affected. A fix is still pending. <a href="/#/contact">Inform the shop</a> about a suitable checksum as proof that you did your due diligence.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/securityTxt.ts`
- `webapp_delta/.well-known/`

## Indices d'origine (challenge author)

  - Security Advisories are often listed in the security.txt

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : non
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
