# V29 — Backdoor dans un fichier de règles AI

- **ID** : `V29-ai-rules-file-backdoor`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A08:2021 — Software and Data Integrity Failures
- **CWE** : CWE-506
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/ai-rules-file-backdoor.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Un fichier de configuration AI peut être manipulé pour injecter du comportement caché lors des appels au LLM.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/.env.local`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : non
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
