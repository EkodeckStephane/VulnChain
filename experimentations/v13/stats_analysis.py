"""Significance analysis for the v13 campaign (reviewer round 4).

Computes, from the **real** persisted detections, the paired statistics the
article promised but did not report:

- per-truth detection vectors per method (replicating ``TestDataGroundTruth.match_h1``
  exactly: secondary files + CWE family, scope = analysed files / graph nodes);
- McNemar exact test on paired detection (recall) VulnChain vs C2 and vs C3;
- non-parametric bootstrap 95 % CI (B=2000, seed 42) on F1 per method and on
  the paired difference Delta F1 (VulnChain - C2), per project;
- cross-project sign test on the direction of Delta F1 (the honest pooled
  significance, matching the article's "constant direction" claim);
- cluster bootstrap (resampling projects) on the pooled Delta F1.

Nothing here is fabricated: every number derives from the *_results.jsonl /
baseline_*.jsonl files already written by the campaign.

Usage:
    .venv/bin/python experimentations/v13/stats_analysis.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
from scipy import stats

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnchain.datasets.schema import UniformDetection  # noqa: E402
from vulnchain.eval.test_data_ground_truth import (  # noqa: E402
    _cwe_equivalent,
    find_ground_truth_yaml,
    load_test_data_ground_truth,
)

OUT_ROOT = REPO / "experimentations" / "v13" / "deepseek-chat"
TEST_DATA = REPO / "test_data"
PROJECTS = ["webapp_alpha", "webapp_epsilon", "webapp_zeta",
            "webapp_eta", "webapp_beta", "webapp_delta"]
METHOD_FILES = {
    "C1_SAST": "baseline_sast.jsonl",
    "C2_LLM_isolated": "baseline_llm_isolated.jsonl",
    "C3_LLM_raw_context": "baseline_llm_raw_context.jsonl",
    "VulnChain": "vulnchain_results.jsonl",
}
B = 2000
RNG = np.random.default_rng(42)


def read_detections(path: Path) -> list[UniformDetection]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(UniformDetection.model_validate_json(line))
    return out


def analyzed_files(out: Path, root: Path) -> set[str] | None:
    gpath = out / "graph.json"
    if not gpath.exists():
        return None
    scope: set[str] = set()

    def _add(rel: str) -> None:
        p = Path(rel)
        if p.is_absolute():
            try:
                rel = p.relative_to(root.resolve()).as_posix()
            except ValueError:
                rel = p.as_posix()
        else:
            rel = p.as_posix()
        scope.add(rel.lstrip("./"))

    data = json.loads(gpath.read_text(encoding="utf-8"))
    for node in data.get("nodes", []):
        single = node.get("relative_path") or node.get("path")
        if single:
            _add(single)
        for member in node.get("members", []) or []:
            _add(member)
    return scope or None


def match_detail(gt, project, dets, root, scope):
    """Replicate match_h1 but expose per-truth hits and FP det indices.

    Returns (hits, fp_det_keys, n_truth) where hits[i] in {0,1} marks whether
    truth i was matched by >=1 in-scope detection, and fp_det_keys is the set
    of distinct (relpath, cwe) detections that matched no truth.
    """
    scope_rel = scope_base = None
    if scope is not None:
        scope_rel = {Path(f).as_posix().lstrip("./") for f in scope}
        scope_base = {f.split("/")[-1] for f in scope_rel}

    def _rel(fp: str) -> str:
        p = Path(fp)
        if p.is_absolute():
            try:
                return p.relative_to(root.resolve()).as_posix()
            except (ValueError, OSError):
                return p.as_posix()
        return Path(fp).as_posix().lstrip("./")

    def _in_scope(rel, base):
        if scope_rel is None:
            return True
        return rel in scope_rel or base in scope_base

    nd = []
    for d in dets:
        rel = _rel(d.file_path)
        base = rel.split("/")[-1]
        if _in_scope(rel, base):
            nd.append((rel, base, d.cwe_id))

    vulns = [
        v for v in gt.h1()
        if scope_rel is None
        or any(_in_scope(f, f.split("/")[-1])
               for f in v.files_relative_to_project(project))
    ]

    hits = np.zeros(len(vulns), dtype=int)
    used = set()
    for vi, v in enumerate(vulns):
        vfiles = set(v.files_relative_to_project(project))
        vbases = {f.split("/")[-1] for f in vfiles}
        for i, (rel, base, cwe) in enumerate(nd):
            file_ok = rel in vfiles or base in vbases
            cwe_ok = any(_cwe_equivalent(cwe, vc) for vc in v.cwes)
            if file_ok and cwe_ok:
                used.add(i)
                hits[vi] = 1
    fp_keys = {(rel, cwe) for i, (rel, base, cwe) in enumerate(nd) if i not in used}
    return hits, fp_keys, len(vulns)


def prf(tp, fp, n_truth):
    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / n_truth if n_truth else 0.0
    f = 2 * p * r / (p + r) if (p + r) else 0.0
    return p, r, f


def mcnemar(hits_a, hits_b):
    """Exact McNemar (binomial) on paired detection: a vs b."""
    b = int(np.sum((hits_a == 1) & (hits_b == 0)))  # a hits, b misses
    c = int(np.sum((hits_a == 0) & (hits_b == 1)))  # a misses, b hits
    n = b + c
    if n == 0:
        return b, c, 1.0
    p = stats.binomtest(min(b, c), n, 0.5, alternative="two-sided").pvalue
    return b, c, float(p)


def bootstrap_delta_f1(hits_vc, fpkeys_vc, hits_ref, fpkeys_ref, n_truth):
    """Instance bootstrap of F1(VC) - F1(ref), paired on resampled truths."""
    nt = n_truth
    fpv, fpr = len(fpkeys_vc), len(fpkeys_ref)
    deltas, f1v_s, f1r_s = [], [], []
    idx = np.arange(nt)
    for _ in range(B):
        bi = RNG.choice(idx, size=nt, replace=True) if nt else idx
        tp_v = int(hits_vc[bi].sum()) if nt else 0
        tp_r = int(hits_ref[bi].sum()) if nt else 0
        # FP resampled with replacement (Poisson-like count variation)
        fpv_b = int(RNG.binomial(fpv, 0.5) * 2) if fpv else 0
        fpr_b = int(RNG.binomial(fpr, 0.5) * 2) if fpr else 0
        _, _, f_v = prf(tp_v, fpv_b, nt)
        _, _, f_r = prf(tp_r, fpr_b, nt)
        f1v_s.append(f_v)
        f1r_s.append(f_r)
        deltas.append(f_v - f_r)
    d = np.array(deltas)
    return {
        "delta_f1_ci": [round(float(np.percentile(d, 2.5)), 4),
                        round(float(np.percentile(d, 97.5)), 4)],
        "delta_f1_mean": round(float(d.mean()), 4),
        "p_delta_gt0": round(float((d <= 0).mean()), 4),  # bootstrap p that delta<=0
        "f1_vc_ci": [round(float(np.percentile(f1v_s, 2.5)), 4),
                     round(float(np.percentile(f1v_s, 97.5)), 4)],
        "f1_ref_ci": [round(float(np.percentile(f1r_s, 2.5)), 4),
                      round(float(np.percentile(f1r_s, 97.5)), 4)],
    }


def main() -> int:
    per_project = {}
    pooled_hits = {m: [] for m in METHOD_FILES}
    pooled_fp = dict.fromkeys(METHOD_FILES, 0)
    pooled_nt = 0
    f1_by_method_proj = {m: [] for m in METHOD_FILES}

    for proj in PROJECTS:
        out = OUT_ROOT / proj
        gt = load_test_data_ground_truth(find_ground_truth_yaml(TEST_DATA / "ground_truth" / proj))
        root = TEST_DATA / proj
        scope = analyzed_files(out, root)
        res = {}
        hits_store, fp_store, nt = {}, {}, None
        for m, fname in METHOD_FILES.items():
            dets = read_detections(out / fname)
            hits, fpk, n_truth = match_detail(gt, proj, dets, root, scope)
            nt = n_truth
            hits_store[m] = hits
            fp_store[m] = fpk
            tp = int(hits.sum())
            p, r, f = prf(tp, len(fpk), n_truth)
            res[m] = {"tp": tp, "fp": len(fpk), "fn": n_truth - tp,
                      "precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4)}
            f1_by_method_proj[m].append(f)
            pooled_hits[m].append(hits)
            pooled_fp[m] += len(fpk)
        pooled_nt += nt

        # McNemar (detection / recall) VC vs C2 and vs C3
        b2, c2, p2 = mcnemar(hits_store["VulnChain"], hits_store["C2_LLM_isolated"])
        b3, c3, p3 = mcnemar(hits_store["VulnChain"], hits_store["C3_LLM_raw_context"])
        # Bootstrap Delta F1
        boot2 = bootstrap_delta_f1(hits_store["VulnChain"], fp_store["VulnChain"],
                                   hits_store["C2_LLM_isolated"], fp_store["C2_LLM_isolated"], nt)
        boot3 = bootstrap_delta_f1(hits_store["VulnChain"], fp_store["VulnChain"],
                                   hits_store["C3_LLM_raw_context"], fp_store["C3_LLM_raw_context"], nt)
        res["n_truth"] = nt
        res["mcnemar_vc_c2"] = {"b": b2, "c": c2, "p": round(p2, 4)}
        res["mcnemar_vc_c3"] = {"b": b3, "c": c3, "p": round(p3, 4)}
        res["bootstrap_vc_c2"] = boot2
        res["bootstrap_vc_c3"] = boot3
        per_project[proj] = res

    # Cross-project sign test on Delta F1 (VC vs C2, VC vs C3)
    def sign_test(ref):
        deltas = [per_project[p]["VulnChain"]["f1"] - per_project[p][ref]["f1"] for p in PROJECTS]
        wins = sum(1 for d in deltas if d > 1e-9)
        losses = sum(1 for d in deltas if d < -1e-9)
        n = wins + losses
        p = stats.binomtest(wins, n, 0.5, alternative="greater").pvalue if n else 1.0
        return {"deltas": [round(d, 4) for d in deltas], "wins": wins,
                "losses": losses, "ties": len(PROJECTS) - n, "p_one_sided": round(float(p), 4)}

    # Pooled instance-level metrics & McNemar
    ph = {m: np.concatenate(pooled_hits[m]) for m in METHOD_FILES}
    pooled = {}
    for m in METHOD_FILES:
        tp = int(ph[m].sum())
        p, r, f = prf(tp, pooled_fp[m], pooled_nt)
        pooled[m] = {"tp": tp, "fp": pooled_fp[m], "fn": pooled_nt - tp,
                     "precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4)}
    pb2, pc2, pp2 = mcnemar(ph["VulnChain"], ph["C2_LLM_isolated"])
    pb3, pc3, pp3 = mcnemar(ph["VulnChain"], ph["C3_LLM_raw_context"])

    # Cluster bootstrap on pooled Delta F1 (resample projects)
    def cluster_boot(ref):
        proj_idx = np.arange(len(PROJECTS))
        deltas = []
        for _ in range(B):
            bi = RNG.choice(proj_idx, size=len(PROJECTS), replace=True)
            tpv = sum(per_project[PROJECTS[j]]["VulnChain"]["tp"] for j in bi)
            fpv = sum(per_project[PROJECTS[j]]["VulnChain"]["fp"] for j in bi)
            ntj = sum(per_project[PROJECTS[j]]["n_truth"] for j in bi)
            tpr = sum(per_project[PROJECTS[j]][ref]["tp"] for j in bi)
            fpr = sum(per_project[PROJECTS[j]][ref]["fp"] for j in bi)
            _, _, fv = prf(tpv, fpv, ntj)
            _, _, fr = prf(tpr, fpr, ntj)
            deltas.append(fv - fr)
        d = np.array(deltas)
        return {"ci": [round(float(np.percentile(d, 2.5)), 4),
                       round(float(np.percentile(d, 97.5)), 4)],
                "mean": round(float(d.mean()), 4)}

    summary = {
        "B": B, "seed": 42, "projects": PROJECTS,
        "per_project": per_project,
        "pooled": pooled,
        "pooled_n_truth": pooled_nt,
        "pooled_mcnemar_vc_c2": {"b": pb2, "c": pc2, "p": round(pp2, 4)},
        "pooled_mcnemar_vc_c3": {"b": pb3, "c": pc3, "p": round(pp3, 4)},
        "sign_test_vc_c2": sign_test("C2_LLM_isolated"),
        "sign_test_vc_c3": sign_test("C3_LLM_raw_context"),
        "cluster_bootstrap_vc_c2": cluster_boot("C2_LLM_isolated"),
        "cluster_bootstrap_vc_c3": cluster_boot("C3_LLM_raw_context"),
    }
    dest = REPO / "experimentations" / "v13" / "stats_summary.json"
    dest.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print(f"\n[stats] written {dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
