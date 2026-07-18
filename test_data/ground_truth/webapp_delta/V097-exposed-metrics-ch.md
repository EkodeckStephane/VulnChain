# V097 — Exposed Metrics

- **ID** : `V097-exposed-metrics-ch`
- **Clé challenge d'origine** : `exposedMetricsChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A09:2021 — Security Logging and Monitoring Failures
- **CWE** : CWE-778
- **Difficulté (juice-shop)** : 1/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Find the endpoint that serves usage data to be scraped by a <a href="https://github.com/prometheus/prometheus">popular monitoring system</a>.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/metrics.ts`
- `webapp_delta/app.ts`

## Indices d'origine (challenge author)

  - Try to guess what URL the endpoint might have.
  - The Juice Shop serves its metrics on the default path expected by Prometheus
  - Guessing the path is probably just as quick as taking the RTFM route via https://prometheus.io/docs/introduction/first_steps

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
