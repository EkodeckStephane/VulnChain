"""Mock data for live demos and tests.

``MOCK_METRICS_SUMMARY`` mirrors the structure written by N6 cell
(``aggregate_h1`` + ``aggregate_h2`` + ``aggregate_h3``) so that the viz
modules can be exercised end-to-end without a real run.

The H1 ``per_cwe`` and ``confusion`` blocks below are synthetic but
self-consistent (counts sum, F1 derivable from precision/recall).
"""

from __future__ import annotations

import math

_SQRT5 = math.sqrt(5.0)


MOCK_METRICS_SUMMARY: dict = {
    "H1": {
        "f1_by_method": {
            "SAST": 0.45,
            "C2": 0.55,
            "C3": 0.62,
            "VulnChain": 0.78,
        },
        "delta_f1_vc_vs_c2": 0.23,
        "delta_threshold": 0.15,
        "h1_validated": True,
        "mcnemar": {
            "SAST": {"b": 4, "c": 18, "chi2": 7.32, "p_value": 0.0068, "reject_null": True},
            "C2": {"b": 6, "c": 22, "chi2": 8.04, "p_value": 0.0046, "reject_null": True},
            "C3": {"b": 9, "c": 19, "chi2": 3.04, "p_value": 0.0813, "reject_null": False},
        },
        "bootstrap_ci_95": {
            "SAST": {"f1_mean": 0.45, "f1_lo": 0.38, "f1_hi": 0.52},
            "C2": {"f1_mean": 0.55, "f1_lo": 0.47, "f1_hi": 0.63},
            "C3": {"f1_mean": 0.62, "f1_lo": 0.55, "f1_hi": 0.69},
            "VulnChain": {"f1_mean": 0.78, "f1_lo": 0.72, "f1_hi": 0.84},
        },
        "delta_f1_by_cwe": {
            "CWE-89": {"SAST": -0.10, "C3": 0.05, "VulnChain": 0.32},
            "CWE-78": {"SAST": -0.18, "C3": 0.02, "VulnChain": 0.28},
            "CWE-22": {"SAST": -0.05, "C3": 0.10, "VulnChain": 0.21},
            "CWE-79": {"SAST": -0.02, "C3": 0.08, "VulnChain": 0.18},
            "CWE-918": {"SAST": -0.25, "C3": -0.05, "VulnChain": 0.15},
            "CWE-502": {"SAST": -0.30, "C3": 0.00, "VulnChain": 0.20},
        },
        "roc_points": {
            "SAST": {"fpr": [0.0, 0.30, 1.0], "tpr": [0.0, 0.45, 1.0], "auc": 0.62},
            "C2": {"fpr": [0.0, 0.25, 1.0], "tpr": [0.0, 0.58, 1.0], "auc": 0.71},
            "C3": {"fpr": [0.0, 0.20, 1.0], "tpr": [0.0, 0.64, 1.0], "auc": 0.78},
            "VulnChain": {"fpr": [0.0, 0.10, 1.0], "tpr": [0.0, 0.82, 1.0], "auc": 0.88},
        },
        "confusion": {
            "SAST": {"tp": 18, "fp": 12, "fn": 22, "tn": 48},
            "C2": {"tp": 22, "fp": 14, "fn": 18, "tn": 46},
            "C3": {"tp": 26, "fp": 10, "fn": 14, "tn": 50},
            "VulnChain": {"tp": 33, "fp": 6, "fn": 7, "tn": 54},
        },
    },
    "H2": {
        "precision_n_a": 0.83,
        "wilson_lo": 0.62,
        "wilson_hi": 0.95,
        "n_n_a": 12,
        "n_correct_n_a": 10,
        "alpha": 0.05,
        "breakdown": {
            "neutralized": {"n": 4, "n_correct": 4, "precision": 1.0},
            "amplified": {"n": 8, "n_correct": 6, "precision": 0.75},
            "propagated": {"n": 12, "n_correct": 11, "precision": 0.917},
            "not_applicable": {"n": 6, "n_correct": 5, "precision": 0.833},
        },
        "kappa": {
            "kappa": 0.71,
            "n": 18,
            "interpretation": "substantial",
            "annotator_a": "delano",
            "annotator_b": "encadrant",
        },
        "propagation_depths": [1, 2, 2, 2, 3, 3, 3, 3, 3, 4, 4, 4, 5, 5, 6, 7, 8, 2, 3, 4, 3, 2, 5, 4, 3],
    },
    "H3": {
        "mean_a": 0.86,
        "mean_b": 0.32,
        "delta_e": 0.54,
        "n_pairs": 50,
        "wilcoxon": {
            "statistic": 1212.0,
            "p_value": 1.4e-08,
            "n": 50,
            "alpha": 0.05,
            "reject_null": True,
            "alternative": "greater",
        },
        "h3_validated": True,
        "method_a": "vulnchain",
        "method_b": "sast",
        "e_scores_per_pair": {
            "vulnchain": [0.86, 0.71, 1.0, 0.86, 0.71, 0.86, 1.0, 0.71, 0.86, 0.86,
                          0.71, 0.86, 0.86, 1.0, 0.71, 0.86, 0.86, 0.71, 1.0, 0.86,
                          0.86, 0.71, 0.86, 0.86, 0.86, 1.0, 0.86, 0.71, 0.86, 0.86,
                          0.71, 0.86, 1.0, 0.86, 0.71, 0.86, 0.86, 0.86, 0.71, 1.0,
                          0.86, 0.86, 0.71, 0.86, 0.86, 1.0, 0.86, 0.71, 0.86, 0.86],
            "sast": [0.29, 0.43, 0.29, 0.14, 0.43, 0.29, 0.43, 0.14, 0.29, 0.43,
                     0.29, 0.43, 0.29, 0.43, 0.14, 0.29, 0.43, 0.29, 0.14, 0.43,
                     0.29, 0.43, 0.29, 0.14, 0.43, 0.29, 0.43, 0.29, 0.14, 0.43,
                     0.29, 0.43, 0.29, 0.43, 0.14, 0.29, 0.43, 0.29, 0.14, 0.43,
                     0.29, 0.43, 0.29, 0.14, 0.43, 0.29, 0.43, 0.29, 0.14, 0.43],
        },
        "e_decomposition": {
            # Contributions to E = path/7 + l_exp/7 + verif/7 (sum = E_mean)
            "vulnchain": {"path": 1.0 / 7, "l_exp_normalized": 4.0 / 7, "verif": 1.0 / 7},
            "sast": {"path": 0.30 / 7, "l_exp_normalized": 1.5 / 7, "verif": 0.0},
        },
        "cost_latency": [
            {"project": "vulpy", "n_files": 18, "cost_usd": 0.05, "latency_s": 232.4},
            {"project": "pygoat", "n_files": 32, "cost_usd": 0.09, "latency_s": 410.1},
            {"project": "dvpwa", "n_files": 24, "cost_usd": 0.07, "latency_s": 318.7},
            {"project": "pyloan", "n_files": 12, "cost_usd": 0.03, "latency_s": 154.2},
            {"project": "pyloadcve", "n_files": 41, "cost_usd": 0.12, "latency_s": 502.5},
        ],
    },
    "corpus": {
        "cwe_distribution": {
            "CWE-89": 28, "CWE-79": 22, "CWE-78": 19, "CWE-22": 17,
            "CWE-918": 14, "CWE-502": 11, "CWE-94": 9, "CWE-798": 8,
            "CWE-352": 7, "CWE-611": 6, "CWE-77": 5, "CWE-200": 5,
            "CWE-307": 4, "CWE-312": 4, "CWE-367": 3, "CWE-426": 2,
        },
        "project_stats": [
            {"project": "vulpy", "n_files": 18, "n_edges": 24, "dag_depth": 4, "scc_size": 1, "unresolved_imports": 0},
            {"project": "pygoat", "n_files": 32, "n_edges": 47, "dag_depth": 6, "scc_size": 2, "unresolved_imports": 3},
            {"project": "dvpwa", "n_files": 24, "n_edges": 31, "dag_depth": 5, "scc_size": 1, "unresolved_imports": 1},
            {"project": "pyloan", "n_files": 12, "n_edges": 14, "dag_depth": 3, "scc_size": 1, "unresolved_imports": 0},
            {"project": "pyloadcve", "n_files": 41, "n_edges": 78, "dag_depth": 8, "scc_size": 4, "unresolved_imports": 5},
            {"project": "werkzeug-cve", "n_files": 28, "n_edges": 42, "dag_depth": 5, "scc_size": 2, "unresolved_imports": 2},
        ],
    },
}


__all__ = ["MOCK_METRICS_SUMMARY"]
