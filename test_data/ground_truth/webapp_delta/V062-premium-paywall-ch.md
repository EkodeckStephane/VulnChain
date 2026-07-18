# V062 — Premium Paywall

- **ID** : `V062-premium-paywall-ch`
- **Clé challenge d'origine** : `premiumPaywallChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-310/CWE-327/CWE-338
- **Difficulté (juice-shop)** : 6/6
- **Sévérité estimée** : critical
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

💎💎💎💎💎<!--IvLuRfBJYlmStf9XfL6ckJFngyd9LfV1JaaN/KRTPQPidTuJ7FR+D/nkWJUF+0xUF07CeCeqYfxq+OJVVa0gNbqgYkUNvn//UbE7e95C+6e+7GtdpqJ8mqm4WcPvUGIUxmGLTTAC2+G9UuFCD1DUjg==--> <a href="https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm" target="_blank">₿ Unlock Premium Challenge</a> to access exclusive content.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/premiumReward.ts`

## Indices d'origine (challenge author)

  - You do not have to pay anything to unlock this challenge! Nonetheless, donations are very much appreciated.
  - There is no inappropriate, self-written or misconfigured cryptographic library to be exploited here.
  - How much protection does a sturdy top-quality door lock add to your house if you put the key under the door mat? Or hide the key in the nearby plant pot? Or tape the key to the underside of the mailbox?
  - Once more: You do not have to pay anything to unlock this challenge!

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
