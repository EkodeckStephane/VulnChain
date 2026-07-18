# V30 — Serveur MCP malveillant

- **ID** : `V30-mcp-malicious-server`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A08:2021 — Software and Data Integrity Failures
- **CWE** : CWE-829
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/mcp-malicious-server.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

L'application fait confiance aveuglément à un serveur MCP externe (Model Context Protocol), exécutant les outils retournés sans validation.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/mcp/route.ts`
- `webapp_beta/lib/mcp-constants.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
