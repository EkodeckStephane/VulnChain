# V046 — Login Amy

- **ID** : `V046-login-amy-ch`
- **Clé challenge d'origine** : `loginAmyChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Log in with Amy's original user credentials. (This could take 93.83 billion trillion trillion centuries to brute force, but luckily she did not read the "One Important Final Note")

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/data/datacreator.ts`

## Indices d'origine (challenge author)

  - This challenge will make you go after a needle in a haystack.
  - As with so many other characters from Futurama this challenge is of course about logging in as Amy from that show.
  - Did you know that Amy is married to an alien named Kif?
  - The challenge description contains a few sentences which give away some information how Amy decided to strengthen her password.
  - Obviously, Amy - being a little dimwitted - did not put nearly enough effort and creativity into the password selection process.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
