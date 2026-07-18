# CTF / Learning Platform Projects

Curated vulnerable Python projects used as evaluation corpora for VulnChain
(hypotheses H1, H2, H3). The clones themselves are NOT versioned in this
repo (they live under gitignored folders populated by
`scripts/fetch_ctf_projects.py`), but the companion ground-truth YAML files
in `_ground_truth/` ARE versioned — they encode community-reported
vulnerabilities at the file level.

## Populating

```bash
python scripts/fetch_ctf_projects.py
# → data/ctf_projects/pygoat/, dvpwa/, dsvw/ (cloned + ground_truth.yaml copied)
```

## Projects

| Name | Upstream | Language | Actual size (Python files) |
|------|----------|----------|-----------|
| **pygoat** | [adeyosemanputra/pygoat](https://github.com/adeyosemanputra/pygoat) | Django | 21 |
| **dvpwa** | [anxolerd/dvpwa](https://github.com/anxolerd/dvpwa) | asyncio | 27 |
| **dsvw** | [stamparm/DSVW](https://github.com/stamparm/DSVW) | stdlib (single-file) | 1 |
| **vulpy** | [fportantier/vulpy](https://github.com/fportantier/vulpy) | Flask (bad/good split) | 66 |

## Licenses and attribution

- **pygoat**: MIT License — https://github.com/adeyosemanputra/pygoat
- **DVPWA**: MIT License — https://github.com/anxolerd/dvpwa
- **DSVW**: GPL-3.0 — https://github.com/stamparm/DSVW
- **vulpy**: MIT License — https://github.com/fportantier/vulpy

These projects are imported for academic evaluation purposes only, with
full attribution to their original authors. The ground-truth YAML files
summarize publicly documented vulnerabilities and should be treated as
research annotations, not authoritative security reports.

## Ground-truth format

See `_ground_truth/<project>.yaml`. Shared schema with the curated
mini-projects under `data/curated/`:

```yaml
project: <name>
source_url: <git URL>
commit_sha: <pinned>
license_note: <short attribution>
description: <purpose of this corpus>
vulnerabilities:
  - file: <path relative to project root>
    line: <int | null>         # null when not yet line-verified
    cwe_id: CWE-<NN>
    cwe_name: <str>
    severity: critical | high | medium | low
    description: <one-liner>
    expected_in_baseline: <bool>
    expected_in_propagated: <bool>
    expected_propagation_status: NEUTRALIZED | AMPLIFIED | PROPAGATED | NOT_APPLICABLE | null
    propagation_notes: <str>
    source: <community writeup URL>
    _needs_line_verification: <bool>   # true = re-verify after clone
```
