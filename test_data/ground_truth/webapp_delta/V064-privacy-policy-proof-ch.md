# V064 — Privacy Policy Inspection

- **ID** : `V064-privacy-policy-proof-ch`
- **Clé challenge d'origine** : `privacyPolicyProofChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-656
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Prove that you actually read our privacy policy.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/privacyPolicyProof.ts`

## Indices d'origine (challenge author)

  - Only by visiting a special URL you can confirm that you read it carefully.
  - First you should obviously solve the "Read our privacy policy" challenge.
  - It is fine to use the mouse cursor to not lose sight of the paragraph you are currently reading.
  - If you find some particularly hot sections in the policy you might want to melt them together similar to what you might have already uncovered in Apply some advanced cryptanalysis to find the real easter egg.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : non
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
