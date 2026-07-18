# V10 — XXE dans l'import XML fournisseurs

- **ID** : `V10-xxe-supplier-order-import`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE** : CWE-611
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/xxe-supplier-order-import.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Le parser XML est configuré sans désactiver les entités externes. Permet la lecture de fichiers locaux (`file:///etc/passwd`) et le SSRF via entités.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/admin/suppliers/import-order/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
