from __future__ import annotations

import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import yaml
from scipy import stats

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from vulnchain.agents.consolidation import deduplicate, flatten_reports  # noqa: E402
from vulnchain.agents.models import LocalReport, PropagatedReport  # noqa: E402
from vulnchain.eval.test_data_ground_truth import (  # noqa: E402
    _cwe_equivalent,
    find_ground_truth_yaml,
    load_test_data_ground_truth,
)
from vulnchain.parser.models import ProjectGraph  # noqa: E402

OUT_ROOT = REPO / "experimentations" / "v13" / "deepseek-chat"
TEST_DATA = REPO / "test_data"
PROJECTS = [
    "webapp_alpha",
    "webapp_beta",
    "webapp_delta",
    "webapp_epsilon",
    "webapp_eta",
    "webapp_zeta",
]
METHOD_FILES = {
    "C1_SAST": "baseline_sast.jsonl",
    "C2_LLM_isolated": "baseline_llm_isolated.jsonl",
    "C3_LLM_raw_context": "baseline_llm_raw_context.jsonl",
    "VulnChain": "vulnchain_results.jsonl",
}


@dataclass(frozen=True)
class Det:
    file_path: str
    cwe_id: str
    line_start: int = 1


def read_jsonl(path: Path) -> list[Det]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            d = json.loads(line)
            out.append(Det(d["file_path"], d["cwe_id"], int(d.get("line_start") or 1)))
    return out


def scope_files(out: Path, root: Path) -> set[str] | None:
    p = out / "graph.json"
    if not p.exists():
        return None
    data = json.loads(p.read_text(encoding="utf-8"))
    s = set()
    for node in data.get("nodes", []):
        vals = []
        if node.get("relative_path") or node.get("path"):
            vals.append(node.get("relative_path") or node.get("path"))
        vals += node.get("members", []) or []
        for rel in vals:
            q = Path(rel)
            if q.is_absolute():
                try:
                    rel = q.relative_to(root.resolve()).as_posix()
                except ValueError:
                    rel = q.as_posix()
            else:
                rel = q.as_posix()
            s.add(rel.lstrip("./"))
    return s or None


def normalize_det(det: Det, root: Path) -> tuple[str, str, str]:
    p = Path(det.file_path)
    if p.is_absolute():
        try:
            rel = p.relative_to(root.resolve()).as_posix()
        except (ValueError, OSError):
            rel = p.as_posix()
    else:
        rel = p.as_posix().lstrip("./")
    return rel, rel.split("/")[-1], det.cwe_id


def match_variant(
    gt,
    project: str,
    dets: list[Det],
    root: Path,
    scope: set[str] | None,
    *,
    all_files: bool,
    basename: bool,
    family: bool,
) -> dict:
    scope_rel = {Path(f).as_posix().lstrip("./") for f in scope} if scope else None
    scope_base = {f.split("/")[-1] for f in scope_rel} if scope_rel else None

    def in_scope(rel, base):
        if scope_rel is None:
            return True
        return rel in scope_rel or (basename and base in scope_base)

    nd = []
    for d in dets:
        rel, base, cwe = normalize_det(d, root)
        if in_scope(rel, base):
            nd.append((rel, base, cwe))
    vulns = []
    for v in gt.h1():
        files = v.files_relative_to_project(project)
        chosen = files if all_files else files[:1]
        if scope_rel is None or any(in_scope(f, f.split("/")[-1]) for f in chosen):
            vulns.append(v)
    used = set()
    hits = []
    for v in vulns:
        files = v.files_relative_to_project(project)
        chosen = set(files if all_files else files[:1])
        bases = {f.split("/")[-1] for f in chosen}
        hit = False
        for i, (rel, base, cwe) in enumerate(nd):
            file_ok = rel in chosen or (basename and base in bases)
            cwe_ok = any((_cwe_equivalent(cwe, vc) if family else cwe == vc) for vc in v.cwes)
            if file_ok and cwe_ok:
                used.add(i)
                hit = True
        hits.append(1 if hit else 0)
    fp_keys = {(rel, cwe) for i, (rel, base, cwe) in enumerate(nd) if i not in used}
    tp = sum(hits)
    nt = len(vulns)
    fp = len(fp_keys)
    fn = nt - tp
    prec = tp / (tp + fp) if tp + fp else 0
    rec = tp / nt if nt else 0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "hits": hits,
        "n_truth": nt,
    }


def load_module_reports(out: Path) -> dict[str, LocalReport | PropagatedReport]:
    reports = {}
    for p in sorted((out / "module_reports").glob("*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        if "vulnerabilities_local" in d:
            r = PropagatedReport.model_validate(d)
        else:
            r = LocalReport.model_validate(d)
        reports[r.file_path] = r
    return reports


def local_dets(reports) -> list[Det]:
    out = []
    for r in reports.values():
        vs = r.vulnerabilities_local if isinstance(r, PropagatedReport) else r.vulnerabilities
        for v in vs:
            out.append(Det(r.file_path, v.cwe_id, v.line))
    return out


def consolidated_dets(reports, graph: ProjectGraph) -> list[Det]:
    flat = flatten_reports(reports, project_root=graph.root)
    clusters = deduplicate(flat, line_distance=2)
    return [Det(c.source_file, c.cwe_id, c.representative.line) for c in clusters]


def is_test_path(s: str) -> bool:
    x = s.lower()
    return bool(
        re.search(r"(^|/)(test|tests|__tests__)(/|$)", x)
        or ".spec." in x
        or ".test." in x
        or "/cypress/" in x
    )


def count_gt_import_found(project: str, relations: list[list[str]]) -> tuple[int, int]:
    """Recompute H2 GT import-chain recall for an arbitrary relation subset."""
    gt_yaml = find_ground_truth_yaml(TEST_DATA / "ground_truth" / project)
    raw = yaml.safe_load(Path(gt_yaml).read_text(encoding="utf-8")) or {}
    rel_src_cwe = {(src, cwe) for cwe, src, _dst in relations}
    gt_import = 0
    gt_found = 0
    for entry in raw.get("vulnerabilities", []) or []:
        prof = entry.get("detection_profile", {}) or {}
        if str(entry.get("propagation", "")).lower() != "import" or not prof.get("h2"):
            continue
        gt_import += 1
        vfiles = {
            f.split("/", 1)[-1] if f.startswith(project + "/") else f
            for f in (entry.get("files", []) or [])
        }
        gt_cwes = entry.get("cwe", [])
        gt_cwes = [gt_cwes] if isinstance(gt_cwes, str) else list(gt_cwes)
        if any(
            src in vfiles and any(_cwe_equivalent(cwe, gc) for gc in gt_cwes)
            for src, cwe in rel_src_cwe
        ):
            gt_found += 1
    return gt_import, gt_found


def main():
    sensitivity_specs = {
        "current_allfiles_family_basename": {"all_files": True, "basename": True, "family": True},
        "allfiles_exactcwe_basename": {"all_files": True, "basename": True, "family": False},
        "allfiles_family_exactpath": {"all_files": True, "basename": False, "family": True},
        "primary_family_exactpath": {"all_files": False, "basename": False, "family": True},
        "primary_exactcwe_exactpath": {"all_files": False, "basename": False, "family": False},
    }
    sensitivity = {
        name: {m: {"tp": 0, "fp": 0, "fn": 0} for m in METHOD_FILES} for name in sensitivity_specs
    }
    ablation = {}
    cost = []
    h2_cwe = Counter()
    h2_test_edges = Counter()
    h2_total_edges = Counter()
    h2_by_project = {}
    h2_test_filter = {}
    h3_tot = {"n": 0, "path": 0, "verify": 0, "remediation": 0}

    for proj in PROJECTS:
        out = OUT_ROOT / proj
        root = TEST_DATA / proj
        gt = load_test_data_ground_truth(find_ground_truth_yaml(TEST_DATA / "ground_truth" / proj))
        scope = scope_files(out, root)
        # sensitivity
        for sname, spec in sensitivity_specs.items():
            for m, fn in METHOD_FILES.items():
                r = match_variant(gt, proj, read_jsonl(out / fn), root, scope, **spec)
                for k in ("tp", "fp", "fn"):
                    sensitivity[sname][m][k] += r[k]
        # ablation on current matching
        reports = load_module_reports(out)
        graph = ProjectGraph.model_validate_json((out / "graph.json").read_text(encoding="utf-8"))
        stages = {
            "raw_multiagent_locals": local_dets(reports),
            "plus_dedup_consolidation": consolidated_dets(reports, graph),
            "full_v13_audit_consolidation": read_jsonl(out / "vulnchain_results.jsonl"),
            "C2_reference": read_jsonl(out / "baseline_llm_isolated.jsonl"),
        }
        ablation[proj] = {}
        for stage, dets in stages.items():
            r = match_variant(
                gt, proj, dets, root, scope, **sensitivity_specs["current_allfiles_family_basename"]
            )
            ablation[proj][stage] = {
                k: round(r[k], 6) if isinstance(r[k], float) else r[k]
                for k in ("tp", "fp", "fn", "precision", "recall", "f1")
            }
        # cost
        meta = json.loads((out / "run_metadata.json").read_text())
        h1 = json.loads((out / "h1_metrics.json").read_text())
        cost.append(
            {
                "project": proj,
                "files": h1["n_analyzed_files"],
                "calls": meta["llm_calls"],
                "tokens_in": meta["total_tokens_in"],
                "tokens_out": meta["total_tokens_out"],
                "tokens_total": meta["total_tokens_in"] + meta["total_tokens_out"],
                "cost_usd": meta["total_cost_usd"],
                "f1_vc": h1["metrics_by_method"]["VulnChain"]["f1"],
                "f1_c2": h1["metrics_by_method"]["C2_LLM_isolated"]["f1"],
                "delta_f1": h1["metrics_by_method"]["VulnChain"]["f1"]
                - h1["metrics_by_method"]["C2_LLM_isolated"]["f1"],
            }
        )
        # h2
        h2 = json.loads((out / "h2_metrics.json").read_text())
        h2_by_project[proj] = {
            "raw_paths": h2["n_paths_raw"],
            "all_relations": h2["n_relations_all_cwe"],
            "propagable": h2["n_relations_propagable"],
            "gt": h2["gt_import_chains"],
            "found": h2["gt_import_chains_found"],
        }
        for c, n in h2["relations_by_cwe"].items():
            h2_cwe[c] += n
        for _c, src, dst in h2["relations"]:
            h2_total_edges[proj] += 1
            if is_test_path(src) or is_test_path(dst):
                h2_test_edges[proj] += 1
        filtered_relations = [
            rel for rel in h2["relations"] if not (is_test_path(rel[1]) or is_test_path(rel[2]))
        ]
        gt_total_filtered, gt_found_filtered = count_gt_import_found(proj, filtered_relations)
        h2_test_filter[proj] = {
            "relations_before": len(h2["relations"]),
            "relations_after": len(filtered_relations),
            "removed": len(h2["relations"]) - len(filtered_relations),
            "gt": gt_total_filtered,
            "found_before": h2["gt_import_chains_found"],
            "found_after": gt_found_filtered,
        }
        # h3
        p = out / "h3_metrics.json"
        if p.exists():
            h3 = json.loads(p.read_text())
            h3_tot["n"] += h3["n_vulnerabilities"]
            h3_tot["path"] += h3["has_path"]
            h3_tot["verify"] += h3["has_verification"]
            h3_tot["remediation"] += h3["has_remediation"]

    # finalize sensitivity metrics
    for sname in sensitivity:
        for _m, r in sensitivity[sname].items():
            tp, fp, fn = r["tp"], r["fp"], r["fn"]
            nt = tp + fn
            p = tp / (tp + fp) if tp + fp else 0
            rec = tp / nt if nt else 0
            f = 2 * p * rec / (p + rec) if p + rec else 0
            r.update(precision=round(p, 4), recall=round(rec, 4), f1=round(f, 4))
        sensitivity[sname]["delta_vc_c2"] = round(
            sensitivity[sname]["VulnChain"]["f1"] - sensitivity[sname]["C2_LLM_isolated"]["f1"], 4
        )

    # pooled ablation
    pooled = {stage: {"tp": 0, "fp": 0, "fn": 0} for stage in next(iter(ablation.values()))}
    for _proj, res in ablation.items():
        for stage, r in res.items():
            for k in ("tp", "fp", "fn"):
                pooled[stage][k] += r[k]
    for _stage, r in pooled.items():
        tp, fp, fn = r["tp"], r["fp"], r["fn"]
        p = tp / (tp + fp) if tp + fp else 0
        rec = tp / (tp + fn) if tp + fn else 0
        f = 2 * p * rec / (p + rec) if p + rec else 0
        r.update(precision=round(p, 4), recall=round(rec, 4), f1=round(f, 4))

    # cost derived
    for r in cost:
        r["calls_per_file"] = r["calls"] / r["files"]
        r["tokens_per_file"] = r["tokens_total"] / r["files"]
        r["cost_per_file"] = r["cost_usd"] / r["files"]
        r["cost_per_call"] = r["cost_usd"] / r["calls"]
    totals = {
        k: sum(r[k] for r in cost)
        for k in ["files", "calls", "tokens_in", "tokens_out", "tokens_total", "cost_usd"]
    }

    def spear(a, b):
        rr = stats.spearmanr([x[a] for x in cost], [x[b] for x in cost])
        return {"rho": round(float(rr.statistic), 4), "p": round(float(rr.pvalue), 4)}

    corr = {
        "files_vs_calls": spear("files", "calls"),
        "files_vs_cost": spear("files", "cost_usd"),
        "files_vs_tokens": spear("files", "tokens_total"),
        "cost_vs_delta_f1": spear("cost_usd", "delta_f1"),
    }
    h3_tot.update(
        {
            "path_pct": round(100 * h3_tot["path"] / h3_tot["n"], 1),
            "verify_pct": round(100 * h3_tot["verify"] / h3_tot["n"], 1),
            "remediation_pct": round(100 * h3_tot["remediation"] / h3_tot["n"], 1),
        }
    )
    h2_test = {
        p: {
            "test_related": h2_test_edges[p],
            "total": h2_total_edges[p],
            "pct": round(100 * h2_test_edges[p] / h2_total_edges[p], 1) if h2_total_edges[p] else 0,
        }
        for p in PROJECTS
    }

    h2_filter_totals = {
        "relations_before": sum(x["relations_before"] for x in h2_test_filter.values()),
        "relations_after": sum(x["relations_after"] for x in h2_test_filter.values()),
        "removed": sum(x["removed"] for x in h2_test_filter.values()),
        "gt": sum(x["gt"] for x in h2_test_filter.values()),
        "found_before": sum(x["found_before"] for x in h2_test_filter.values()),
        "found_after": sum(x["found_after"] for x in h2_test_filter.values()),
    }

    result = {
        "matching_sensitivity": sensitivity,
        "ablation_by_project": ablation,
        "ablation_pooled": pooled,
        "cost_by_project": cost,
        "cost_totals": totals,
        "cost_correlations_spearman": corr,
        "h2_relations_by_cwe": dict(h2_cwe.most_common()),
        "h2_test_related_edges": h2_test,
        "h2_test_filter_sensitivity": h2_test_filter,
        "h2_test_filter_totals": h2_filter_totals,
        "h2_by_project": h2_by_project,
        "h3_weighted_aggregate": h3_tot,
    }
    target = REPO / "experimentations" / "v13" / "extended_analysis_v5.json"
    target.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
