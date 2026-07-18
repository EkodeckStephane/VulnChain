# V26 — Upload de fichier malveillant

- **ID** : `V26-malicious-file-upload`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-434
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/malicious-file-upload.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Aucune validation MIME/extension/contenu. Permet l'upload d'un `.html` ou `.svg` avec JS exécuté en contexte same-origin.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/files/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
