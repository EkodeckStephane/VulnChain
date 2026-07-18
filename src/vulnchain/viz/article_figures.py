"""Article figures — 8 visualisations agrégées cross-projets (Story S23.1).

Ces fonctions produisent les figures destinées à l'article et au mémoire.
Contrairement aux figures `code_graph` / `overlay_graph` / etc. qui sont
générées **par projet** par le runner, celles-ci agrègent les artefacts
de plusieurs runs (typiquement les 4 projets Python v13) et ajoutent
des visuels conceptuels (pipeline architecture, distribution GT).

Conventions :
- Chaque fonction retourne une matplotlib Axes (pour faciliter les tests).
- Les couleurs et l'ordre des méthodes suivent `_theme` (palette `colorblind`,
  `METHOD_ORDER`).
- Le module ne sauve pas les fichiers : utiliser `save_figure` du module
  ``_io`` après l'appel.

Helpers d'agrégation :
- ``load_run_artifacts(run_root, project)`` charge h1/h2 metrics, final
  report, graph et GT pour un projet donné.
- ``aggregate_status_counts(final_reports)`` somme les statuts Σ
  (PROPAGATED/NEUTRALIZED/AMPLIFIED/NOT_APPLICABLE) cross-projets.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import networkx as nx
import numpy as np
from matplotlib.axes import Axes

from ..agents.models import FinalReport
from ..eval.test_data_ground_truth import (
    TestDataGroundTruth,
    load_test_data_ground_truth,
)
from ..parser.models import ProjectGraph
from ._theme import apply_theme

# Ordre stable des méthodes pour les figures comparatives.
_METHOD_KEYS = ("C1_SAST", "C2_LLM_isolated", "C3_LLM_raw_context", "VulnChain")
_METHOD_LABELS = ("SAST", "C2 LLM iso", "C3 LLM ctx", "VulnChain")
_METHOD_PALETTE = {
    "SAST": "#7f7f7f",
    "C2 LLM iso": "#1f77b4",
    "C3 LLM ctx": "#9467bd",
    "VulnChain": "#d62728",
}


# ---------------------------------------------------------------------------
# Helpers — chargement et agrégation
# ---------------------------------------------------------------------------


@dataclass
class RunArtifacts:
    """Tous les artefacts utiles pour un projet (run terminé)."""

    project: str
    h1_metrics: dict
    h2_metrics: dict
    final_report: FinalReport
    graph: ProjectGraph
    gt: TestDataGroundTruth
    run_metadata: dict


def load_run_artifacts(
    run_root: Path,
    project: str,
    *,
    test_data_root: Path | None = None,
) -> RunArtifacts:
    """Charge h1/h2 metrics, final report, graph et GT pour un projet.

    Parameters
    ----------
    run_root:
        Dossier de la campagne (par exemple
        ``experimentations/v13/deepseek-chat``).
    project:
        Nom du projet (ex. ``webapp_zeta``).
    test_data_root:
        Racine où trouver les YAML de GT. Par défaut, déduit de ``run_root``.
    """
    pdir = Path(run_root) / project
    h1 = json.loads((pdir / "h1_metrics.json").read_text(encoding="utf-8"))
    h2 = json.loads((pdir / "h2_metrics.json").read_text(encoding="utf-8"))
    metadata = json.loads(
        (pdir / "run_metadata.json").read_text(encoding="utf-8")
    )
    final = FinalReport.model_validate_json(
        (pdir / "final_report.json").read_text(encoding="utf-8")
    )
    graph = ProjectGraph.model_validate_json(
        (pdir / "graph.json").read_text(encoding="utf-8")
    )
    if test_data_root is None:
        # par convention : run_root = <repo>/experimentations/<v>/<model>
        test_data_root = Path(run_root).parents[2] / "test_data"
    gt_path = test_data_root / "ground_truth" / project / f"{project[7:]}.yaml"
    gt = load_test_data_ground_truth(gt_path)
    return RunArtifacts(
        project=project,
        h1_metrics=h1,
        h2_metrics=h2,
        final_report=final,
        graph=graph,
        gt=gt,
        run_metadata=metadata,
    )


def aggregate_status_counts(
    final_reports: Iterable[FinalReport],
) -> dict[str, int]:
    """Compte les vulnérabilités héritées par statut Σ cross-projets."""
    counts: Counter[str] = Counter()
    for fr in final_reports:
        # final.neutralized est une liste séparée
        counts["neutralized"] += len(getattr(fr, "neutralized", []))
        # Le rapport final ne ré-expose pas systématiquement amplified vs
        # propagated par construction ; on les lit dans le résumé.
        if hasattr(fr, "summary") and fr.summary is not None:
            by_status = getattr(fr.summary, "by_status", {}) or {}
            for status, n in by_status.items():
                counts[str(status).lower()] += int(n)
    return dict(counts)


# ---------------------------------------------------------------------------
# F1 — Distribution taille de chaîne dans le GT
# ---------------------------------------------------------------------------


def plot_chain_size_distribution(
    ground_truths: Sequence[TestDataGroundTruth],
    *,
    ax: Axes | None = None,
) -> Axes:
    """Histogramme empilé : nombre de vulnérabilités GT par taille de chaîne.

    Bins : 1 fichier (local), 2, 3, 4+ fichiers. Empilé par statut h2
    (false = local, true = inter-fichiers).

    Parameters
    ----------
    ground_truths:
        Itérable de TestDataGroundTruth (un par projet).
    ax:
        Axes pré-existant. Si ``None``, un nouveau est créé.
    """
    apply_theme()
    if ax is None:
        _, ax = plt.subplots(figsize=(8, 5))

    bins = ["1", "2", "3", "4+"]
    counts_local = dict.fromkeys(bins, 0)
    counts_chain = dict.fromkeys(bins, 0)
    for gt in ground_truths:
        for v in gt.vulns:
            if not v.h1:
                continue
            n_files = len(v.files)
            bin_key = "1" if n_files == 1 else "2" if n_files == 2 else "3" if n_files == 3 else "4+"
            if v.h2:
                counts_chain[bin_key] += 1
            else:
                counts_local[bin_key] += 1

    x = np.arange(len(bins))
    width = 0.6
    local_vals = [counts_local[b] for b in bins]
    chain_vals = [counts_chain[b] for b in bins]
    ax.bar(x, local_vals, width, label="h2 = false (vulnérabilités locales)",
           color="#bdc7d4", edgecolor="#0a1a2a")
    ax.bar(x, chain_vals, width, bottom=local_vals,
           label="h2 = true (chaînes inter-fichiers)",
           color="#d62728", edgecolor="#0a1a2a")

    for i, (lo, ch) in enumerate(zip(local_vals, chain_vals, strict=False)):
        total = lo + ch
        if total > 0:
            ax.text(i, total + 0.3, str(total), ha="center", va="bottom",
                    fontsize=10, fontweight="bold")

    ax.set_xticks(x)
    ax.set_xticklabels(bins)
    ax.set_xlabel("Nombre de fichiers impliqués dans la vulnérabilité")
    ax.set_ylabel("Nombre de vulnérabilités (ground truth)")
    ax.set_title(
        "Distribution des vulnérabilités du ground truth\n"
        "par taille de chaîne (tous projets Python confondus)"
    )
    ax.legend(loc="upper right")
    ax.grid(axis="y", alpha=0.3)
    return ax


# ---------------------------------------------------------------------------
# F2 — Architecture pipeline VulnChain
# ---------------------------------------------------------------------------


def plot_pipeline_architecture(
    *,
    ax: Axes | None = None,
) -> Axes:
    """Diagramme du pipeline 4-agents avec leurs artefacts d'entrée/sortie.

    Layout : ligne du haut = artefacts (entrées/sorties), ligne du milieu =
    agents (4 cercles bleus). Le tout est lisible sans recouvrement.
    """
    apply_theme()
    if ax is None:
        _, ax = plt.subplots(figsize=(13, 6.5))

    # Nœuds : agents (cercles bleus) sur la ligne du milieu (y=2.0)
    # et artefacts (rectangles gris) en haut (y=3.5).
    agents = {
        "Parser": (3.0, 2.0),
        "Analyzer": (6.5, 2.0),
        "Propagator": (10.0, 2.0),
        "Reporter": (13.5, 2.0),
    }
    artifacts = {
        "Code source": (0.8, 2.0),
        "Code graph": (4.75, 3.6),
        "Local reports": (8.25, 3.6),
        "Propagated\nreports + Σ\n+ Linkages": (11.75, 3.6),
        "Final report": (15.7, 2.0),
    }

    ax.set_xlim(-0.6, 16.8)
    ax.set_ylim(0.0, 4.6)
    ax.set_axis_off()

    # Dessin des artefacts (rectangles)
    for label, (x, y) in artifacts.items():
        h = 1.15 if "\n" in label else 0.75
        w = 2.05
        rect = mpatches.FancyBboxPatch(
            (x - w / 2, y - h / 2),
            w, h,
            boxstyle="round,pad=0.03",
            facecolor="#eef2f7",
            edgecolor="#0a1a2a",
            linewidth=1.2,
        )
        ax.add_patch(rect)
        ax.text(x, y, label, ha="center", va="center", fontsize=9.5)

    # Dessin des agents (cercles)
    for label, (x, y) in agents.items():
        circle = mpatches.Circle(
            (x, y), 0.75,
            facecolor="#1f77b4",
            edgecolor="#0a1a2a",
            linewidth=1.5,
        )
        ax.add_patch(circle)
        ax.text(x, y, label, ha="center", va="center", fontsize=10,
                fontweight="bold", color="white")

    # Flèches : artefact → agent → artefact
    arrow_kw = {"arrowstyle": "-|>", "color": "#0a1a2a", "lw": 1.4, "shrinkA": 18,
                    "shrinkB": 18, "mutation_scale": 14}
    flow = [
        ("Code source", "Parser"),
        ("Parser", "Code graph"),
        ("Code graph", "Analyzer"),
        ("Analyzer", "Local reports"),
        ("Local reports", "Propagator"),
        ("Code graph", "Propagator"),
        ("Propagator", "Propagated\nreports + Σ\n+ Linkages"),
        ("Propagated\nreports + Σ\n+ Linkages", "Reporter"),
        ("Local reports", "Reporter"),
        ("Reporter", "Final report"),
    ]
    all_pos = {**agents, **artifacts}
    for src, dst in flow:
        x0, y0 = all_pos[src]
        x1, y1 = all_pos[dst]
        ax.annotate("", xy=(x1, y1), xytext=(x0, y0), arrowprops=arrow_kw)

    ax.set_title(
        "Architecture du pipeline VulnChain — 4 agents séquentiels",
        fontsize=12, pad=20,
    )
    return ax


# ---------------------------------------------------------------------------
# F3 — Chaîne canonique par projet
# ---------------------------------------------------------------------------


def _pick_canonical_chain(gt: TestDataGroundTruth) -> str | None:
    """Sélectionne la vuln h2=true avec la chaîne la plus longue."""
    candidates = [v for v in gt.vulns if v.h1 and v.h2 and len(v.files) >= 2]
    if not candidates:
        return None
    sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    candidates.sort(
        key=lambda v: (len(v.files), sev_order.get(str(v.severity).lower(), 0)),
        reverse=True,
    )
    return candidates[0].id


def plot_canonical_chain(
    graph: ProjectGraph,
    gt: TestDataGroundTruth,
    vuln_id: str | None = None,
    *,
    ax: Axes | None = None,
    figsize: tuple[float, float] = (12.0, 8.0),
) -> Axes:
    """Met en évidence UNE chaîne du GT sur le graphe d'architecture.

    À la différence de :func:`plot_code_graph_with_ground_truth` qui affiche
    toutes les vulns, ce graphe en met une seule en valeur — utile pour
    une figure illustrative dans l'article.

    Parameters
    ----------
    graph: ProjectGraph
    gt: TestDataGroundTruth
    vuln_id: id de la vuln à mettre en valeur. Si ``None``, sélection
        automatique (chaîne la plus longue, tie-break sur la sévérité).
    """
    apply_theme()
    if ax is None:
        _, ax = plt.subplots(figsize=figsize)
    ax.set_axis_off()

    if vuln_id is None:
        vuln_id = _pick_canonical_chain(gt)
    chain_vuln = next((v for v in gt.vulns if v.id == vuln_id), None)
    chain_files: list[str] = []
    if chain_vuln is not None:
        chain_files = list(
            chain_vuln.files_relative_to_project(gt.project)
        )

    nx_graph = nx.DiGraph()
    for n in graph.nodes:
        nx_graph.add_node(n.node_id)
    for e in graph.edges:
        nx_graph.add_edge(e.source, e.target)

    pos = nx.spring_layout(nx_graph, seed=42, k=0.9)

    # Dessin des arêtes d'import en gris pâle
    nx.draw_networkx_edges(
        nx_graph, pos, ax=ax,
        edge_color="#aab4be", width=0.4, alpha=0.4, arrows=False,
    )

    chain_set = set(chain_files)
    node_colors = ["#d62728" if nid in chain_set else "#eef2f7"
                   for nid in nx_graph.nodes()]
    node_sizes = [600 if nid in chain_set else 180 for nid in nx_graph.nodes()]
    nx.draw_networkx_nodes(
        nx_graph, pos, ax=ax,
        node_color=node_colors, node_size=node_sizes,
        edgecolors="#0a1a2a", linewidths=1.0,
    )

    # Arêtes de la chaîne en rouge épais
    for i in range(len(chain_files) - 1):
        src = chain_files[i]
        dst = chain_files[i + 1]
        if src in pos and dst in pos:
            x0, y0 = pos[src]
            x1, y1 = pos[dst]
            ax.annotate(
                "", xy=(x1, y1), xytext=(x0, y0),
                arrowprops={
                    "arrowstyle": "-|>", "color": "#d62728", "lw": 2.5,
                    "connectionstyle": "arc3,rad=0.18", "alpha": 0.85,
                },
                zorder=3,
            )

    # Labels uniquement pour les nœuds de la chaîne
    chain_labels = {nid: nid.split("/")[-1] for nid in chain_set if nid in pos}
    nx.draw_networkx_labels(
        nx_graph, pos, labels=chain_labels, ax=ax,
        font_size=9, font_weight="bold",
    )

    title = f"Chaîne canonique — projet {gt.project}"
    if chain_vuln is not None:
        title += (
            f"\n{chain_vuln.id} : {chain_vuln.name[:90]}"
            f" ({len(chain_files)} fichiers, {chain_vuln.cwes[0]})"
        )
    ax.set_title(title, fontsize=11)
    return ax


# ---------------------------------------------------------------------------
# F4 — Comparaison F1 cross-projet (HEADLINE)
# ---------------------------------------------------------------------------


def plot_f1_cross_project(
    metrics_by_project: dict[str, dict],
    *,
    holdout_projects: Sequence[str] = ("webapp_eta",),
    ax: Axes | None = None,
) -> Axes:
    """Bar group : F1 par méthode pour chaque projet, hold-out en surbrillance.

    Parameters
    ----------
    metrics_by_project:
        Dictionnaire ``{project_name: h1_metrics.json content}``.
    holdout_projects:
        Projets hors calibration. Encadrement rouge + annotation
        "hold-out" sur leur cluster.
    """
    apply_theme()
    if ax is None:
        _, ax = plt.subplots(figsize=(11, 5.5))

    projects = list(metrics_by_project.keys())
    n_methods = len(_METHOD_KEYS)
    n_projects = len(projects)
    width = 0.18

    x = np.arange(n_projects)
    for j, (key, label) in enumerate(zip(_METHOD_KEYS, _METHOD_LABELS, strict=False)):
        f1s = [
            metrics_by_project[p]["metrics_by_method"][key]["f1"]
            for p in projects
        ]
        offset = (j - (n_methods - 1) / 2) * width
        bars = ax.bar(x + offset, f1s, width, label=label,
                      color=_METHOD_PALETTE[label],
                      edgecolor="#0a1a2a", linewidth=0.6)
        for b, v in zip(bars, f1s, strict=False):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.012,
                    f"{v:.2f}", ha="center", va="bottom", fontsize=7,
                    rotation=0)

    # Encadrement hold-out
    for i, p in enumerate(projects):
        if p in holdout_projects:
            ax.axvspan(i - 0.5, i + 0.5,
                       color="#ffe0e0", alpha=0.5, zorder=0)
            ax.text(i, 1.04, "hold-out",
                    ha="center", va="bottom", fontsize=10,
                    color="#a00000", fontweight="bold")

    # Ligne F1 = 0.5
    ax.axhline(0.5, color="#7f7f7f", linestyle="--", linewidth=0.8, alpha=0.7)

    ax.set_xticks(x)
    ax.set_xticklabels([p.replace("webapp_", "") for p in projects])
    ax.set_ylabel("F1-score")
    ax.set_xlabel("Projet")
    ax.set_ylim(0.0, 1.10)
    ax.set_title(
        "Comparaison F1 par méthode et par projet — campagne v13 (prompt mode A)\n"
        "Hold-out : webapp_eta (jamais utilisé pour la calibration)"
    )
    ax.legend(title="Méthode", loc="upper right", ncol=2)
    ax.grid(axis="y", alpha=0.3)
    return ax


# ---------------------------------------------------------------------------
# F5 — ΔF1 (VC−C2) et (VC−C3) par projet
# ---------------------------------------------------------------------------


def plot_delta_f1_summary(
    metrics_by_project: dict[str, dict],
    *,
    ax: Axes | None = None,
) -> Axes:
    """Bar horizontal : ΔF1 vs C2 (bleu) et vs C3 (violet) par projet."""
    apply_theme()
    if ax is None:
        _, ax = plt.subplots(figsize=(9, 5))

    projects = list(metrics_by_project.keys())
    y = np.arange(len(projects))
    height = 0.36

    delta_c2 = []
    delta_c3 = []
    for p in projects:
        m = metrics_by_project[p]["metrics_by_method"]
        vc = m["VulnChain"]["f1"]
        delta_c2.append(vc - m["C2_LLM_isolated"]["f1"])
        delta_c3.append(vc - m["C3_LLM_raw_context"]["f1"])

    bars_c2 = ax.barh(y - height / 2, delta_c2, height,
                      color="#1f77b4", label="ΔF1 (VC − C2)",
                      edgecolor="#0a1a2a", linewidth=0.6)
    bars_c3 = ax.barh(y + height / 2, delta_c3, height,
                      color="#9467bd", label="ΔF1 (VC − C3)",
                      edgecolor="#0a1a2a", linewidth=0.6)

    for bars, vals in [(bars_c2, delta_c2), (bars_c3, delta_c3)]:
        for b, v in zip(bars, vals, strict=False):
            sign = "+" if v >= 0 else ""
            ax.text(v + 0.005 * (1 if v >= 0 else -1),
                    b.get_y() + b.get_height() / 2,
                    f"{sign}{v:.3f}", va="center",
                    ha="left" if v >= 0 else "right", fontsize=9)

    ax.axvline(0, color="#0a1a2a", linewidth=1.0)
    # Seuil H1 originel
    ax.axvline(0.15, color="#d62728", linestyle="--", linewidth=0.8, alpha=0.7,
               label="Seuil H1 originel (+0.15)")

    ax.set_yticks(y)
    ax.set_yticklabels([p.replace("webapp_", "") for p in projects])
    ax.set_xlabel("ΔF1")
    ax.set_title(
        "Gain F1 de VulnChain par rapport aux baselines LLM\n"
        "(positif = VulnChain mieux ; négatif = baseline mieux)"
    )
    ax.legend(loc="lower right")
    ax.grid(axis="x", alpha=0.3)
    return ax


# ---------------------------------------------------------------------------
# F6 — Distribution Σ agrégée
# ---------------------------------------------------------------------------


def plot_status_distribution_aggregated(
    final_reports_by_project: dict[str, FinalReport],
    *,
    ax: Axes | None = None,
) -> Axes:
    """Stacked bar : statuts de propagation des vulnérabilités, par projet.

    Reconstruction des statuts Σ depuis le ``FinalReport`` :

    - **PROPAGATED** : vulnérabilité avec au moins un chemin de propagation
      de longueur ≥ 2 (transmise à au moins un fichier consommateur).
    - **LOCAL** : vulnérabilité dont tous les chemins sont de longueur 1
      (uniquement détectée au fichier source — pas de propagation).
    - **NEUTRALIZED** : éléments du champ ``final.neutralized``.
    - **AMPLIFIED** : éléments du champ ``final.amplified``.
    """
    apply_theme()
    if ax is None:
        _, ax = plt.subplots(figsize=(10, 5.5))

    projects = list(final_reports_by_project.keys())
    statuses = ["propagated", "local", "amplified", "neutralized"]
    color_map = {
        "propagated": "#ff7f0e",
        "local": "#7f7f7f",
        "amplified": "#d62728",
        "neutralized": "#2ca02c",
    }

    data = {s: [] for s in statuses}
    totals: list[int] = []
    for p in projects:
        fr = final_reports_by_project[p]
        propagated = 0
        local_only = 0
        for dv in fr.detailed_vulnerabilities:
            paths = getattr(dv, "propagation_paths", None) or ()
            if any(len(path) >= 2 for path in paths):
                propagated += 1
            else:
                local_only += 1
        counts = {
            "propagated": propagated,
            "local": local_only,
            "amplified": len(getattr(fr, "amplified", []) or []),
            "neutralized": len(getattr(fr, "neutralized", []) or []),
        }
        totals.append(sum(counts.values()))
        for s in statuses:
            data[s].append(counts[s])

    # On ajoute une colonne « total »
    projects_disp = [p.replace("webapp_", "") for p in projects] + ["TOTAL"]
    for s in statuses:
        data[s].append(sum(data[s]))
    totals.append(sum(totals))

    x = np.arange(len(projects_disp))
    bottom = np.zeros(len(projects_disp), dtype=float)
    width = 0.55
    totals_arr = np.array(totals, dtype=float)
    safe_totals = np.where(totals_arr > 0, totals_arr, 1.0)
    for s in statuses:
        vals = np.array(data[s], dtype=float)
        pct = np.where(totals_arr > 0, vals / safe_totals * 100, 0.0)
        ax.bar(x, pct, width, bottom=bottom, color=color_map[s],
               label=s.replace("_", " ").title(), edgecolor="#0a1a2a",
               linewidth=0.6)
        for i, p_val in enumerate(pct):
            if p_val >= 4:
                ax.text(i, bottom[i] + p_val / 2, f"{p_val:.0f}%",
                        ha="center", va="center", fontsize=8,
                        color="white", fontweight="bold")
        bottom += pct

    # Totaux en abscisse
    for i, t in enumerate(totals):
        ax.text(i, -5, f"n={t}", ha="center", va="top", fontsize=8,
                color="#0a1a2a")

    ax.set_xticks(x)
    ax.set_xticklabels(projects_disp)
    ax.set_ylabel("Part des vulnérabilités détectées (%)")
    ax.set_xlabel("Projet")
    ax.set_ylim(-10, 105)
    ax.set_title(
        "Statuts de propagation des vulnérabilités détectées par VulnChain\n"
        "(propagated = au moins un chemin de longueur ≥ 2 ; local = restée au fichier source)"
    )
    ax.legend(title="Statut Σ", loc="center left", bbox_to_anchor=(1.02, 0.5))
    ax.grid(axis="y", alpha=0.3)
    return ax


# ---------------------------------------------------------------------------
# F7 — Désaccords VC vs C2
# ---------------------------------------------------------------------------


def plot_disagreement_matrix(
    metrics_by_project: dict[str, dict],
    *,
    ax: Axes | None = None,
) -> Axes:
    """Décomposition des décisions par méthode (TP / FP / FN) cross-projets.

    Pour chaque méthode (C2 / VC), on agrège TP, FP et FN sur les 4 projets.
    Le gain de VC sur C2 se lit comme la **différence de FP** (VC filtre)
    sans perte de TP.
    """
    apply_theme()
    if ax is None:
        _, ax = plt.subplots(figsize=(9, 5.5))

    # Agrégation TP / FP / FN par méthode
    methods = [("C2 LLM iso", "C2_LLM_isolated"),
               ("VulnChain", "VulnChain")]
    agg = {label: {"tp": 0, "fp": 0, "fn": 0} for label, _ in methods}
    for _, h in metrics_by_project.items():
        m = h["metrics_by_method"]
        for label, key in methods:
            v = m[key]
            agg[label]["tp"] += v["tp"]
            agg[label]["fp"] += v["fp"]
            agg[label]["fn"] += v["fn"]

    categories = ["TP (vrai positif)", "FP (faux positif)", "FN (faux négatif)"]
    x = np.arange(len(categories))
    width = 0.36
    colors_method = {
        "C2 LLM iso": "#1f77b4",
        "VulnChain": "#d62728",
    }
    for i, (label, _) in enumerate(methods):
        vals = [agg[label]["tp"], agg[label]["fp"], agg[label]["fn"]]
        offset = (i - 0.5) * width
        bars = ax.bar(x + offset, vals, width, label=label,
                      color=colors_method[label],
                      edgecolor="#0a1a2a", linewidth=0.6)
        for b, v in zip(bars, vals, strict=False):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.4,
                    str(v), ha="center", va="bottom", fontsize=10,
                    fontweight="bold")

    # Annotation : différence FP en faveur de VC, placée à droite hors graphique
    fp_diff = agg["C2 LLM iso"]["fp"] - agg["VulnChain"]["fp"]
    if fp_diff != 0:
        sign = "−" if fp_diff > 0 else "+"
        ax.annotate(
            f"FP : {sign}{abs(fp_diff)} pour VulnChain\n(filtrage du LocalAuditor)",
            xy=(1 + width / 2, agg["VulnChain"]["fp"]),
            xytext=(2.3, agg["C2 LLM iso"]["fp"] + 3),
            ha="left", va="center",
            fontsize=10, color="#0a1a2a",
            arrowprops={"arrowstyle": "->", "color": "#0a1a2a", "lw": 0.8,
                            "connectionstyle": "arc3,rad=-0.2"},
            bbox={"boxstyle": "round,pad=0.4", "facecolor": "#fff4e0",
                      "edgecolor": "#0a1a2a", "linewidth": 0.6},
        )

    ax.set_xticks(x)
    ax.set_xticklabels(categories)
    ax.set_ylabel("Nombre de décisions (agrégé sur 4 projets)")
    ax.set_title(
        "Décomposition des décisions : C2 vs VulnChain (4 projets v13)\n"
        "Le gain de VulnChain provient principalement du filtrage des FP par "
        "l'auditeur (S20.3 + S20.4.2)"
    )
    ax.legend(title="Méthode", loc="upper right")
    ax.grid(axis="y", alpha=0.3)
    return ax


# ---------------------------------------------------------------------------
# F8 — Coût LLM vs F1
# ---------------------------------------------------------------------------


def plot_cost_vs_quality(
    artifacts_by_project: dict[str, RunArtifacts],
    *,
    ax: Axes | None = None,
) -> Axes:
    """Scalabilité : F1 par méthode en fonction de la taille du projet.

    On trace F1 vs nombre de fichiers analysés (échelle log) pour les 4
    méthodes. Permet de voir si certaines méthodes (C3 notamment)
    dégradent leur performance avec la taille — argument de scalabilité.

    Le coût total du run est annoté en marge pour donner l'ordre de
    grandeur économique sans biaiser la lecture (le run_metadata ne
    sépare pas le coût par méthode).
    """
    apply_theme()
    if ax is None:
        _, ax = plt.subplots(figsize=(10, 6))

    methods = [
        ("SAST", "C1_SAST"),
        ("C2 LLM iso", "C2_LLM_isolated"),
        ("C3 LLM ctx", "C3_LLM_raw_context"),
        ("VulnChain", "VulnChain"),
    ]
    # On trace une ligne par méthode reliant les 4 projets, triés par taille.
    sorted_projects = sorted(
        artifacts_by_project.items(),
        key=lambda kv: kv[1].h1_metrics.get("n_analyzed_files", 0),
    )
    project_names = [p.replace("webapp_", "") for p, _ in sorted_projects]
    sizes = [
        art.h1_metrics.get("n_analyzed_files", 1) for _, art in sorted_projects
    ]
    costs = [
        float(art.run_metadata.get("total_cost_usd", 0.0))
        for _, art in sorted_projects
    ]

    # Axe X catégoriel (uniformément espacé) — évite la collision sur l'échelle log.
    x_pos = list(range(len(sorted_projects)))
    for label, key in methods:
        f1s = [
            art.h1_metrics["metrics_by_method"][key]["f1"]
            for _, art in sorted_projects
        ]
        ax.plot(x_pos, f1s, marker="o", markersize=10, linewidth=1.8,
                color=_METHOD_PALETTE[label], label=label,
                markeredgecolor="#0a1a2a", markeredgewidth=0.6,
                alpha=0.85)

    tick_labels = [
        f"{name}\n({size} fichiers)\n${cost:.2f}"
        for name, size, cost in zip(project_names, sizes, costs, strict=False)
    ]
    ax.set_xticks(x_pos)
    ax.set_xticklabels(tick_labels, fontsize=9)
    ax.set_xlim(-0.4, len(x_pos) - 0.6)
    ax.set_ylim(0.0, 1.0)
    ax.set_xlabel("Projets ordonnés par taille (fichiers, coût LLM total du run)")
    ax.set_ylabel("F1-score")
    ax.set_title(
        "Scalabilité — F1 par méthode en fonction de la taille du projet\n"
        "VulnChain se maintient ; C3 (raw context) se dégrade avec la taille"
    )
    ax.legend(title="Méthode", loc="lower left")
    ax.grid(alpha=0.3)
    return ax


__all__ = [
    "RunArtifacts",
    "load_run_artifacts",
    "aggregate_status_counts",
    "plot_chain_size_distribution",
    "plot_pipeline_architecture",
    "plot_canonical_chain",
    "plot_f1_cross_project",
    "plot_delta_f1_summary",
    "plot_status_distribution_aggregated",
    "plot_disagreement_matrix",
    "plot_cost_vs_quality",
]
