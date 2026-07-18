"""Combined figure: code graph (top) + propagation graph (bottom).

Story S14.6 — requested by the encadreur on 2026-05-17. The two views
delegate to :func:`vulnchain.viz.plot_project_graph` and
:func:`vulnchain.viz.plot_propagation_graph` respectively; this module
only manages the parent figure, the grid spec, the suptitle and the
adaptive sizing.
"""

from __future__ import annotations

import matplotlib.pyplot as plt
from matplotlib.figure import Figure
from matplotlib.gridspec import GridSpec

from ..agents.models import FinalReport
from ..parser.models import ProjectGraph
from ._theme import apply_theme
from .code_graph import plot_project_graph
from .propagation_graph import plot_propagation_graph


def plot_combined_graph(
    graph: ProjectGraph,
    final_report: FinalReport,
    *,
    project_name: str | None = None,
    figsize: tuple[float, float] | None = None,
    height_ratios: tuple[float, float] = (1.1, 1.0),
) -> Figure:
    """Render code-graph (top) and propagation-graph (bottom) on one figure.

    Parameters
    ----------
    graph:
        ``ProjectGraph`` produced by ``vulnchain.parser.run_parser``.
    final_report:
        Consolidated ``FinalReport`` from the Reporter agent.
    project_name:
        Optional name shown in the suptitle. Falls back to
        ``final_report.project_name`` when ``None``.
    figsize:
        Override the automatic ``(width, height)``. Default sizes the
        figure for a vertical A4 landscape layout: ~16 in wide, the
        height summed from the two views (clamped to ≤ 24 in).
    height_ratios:
        Top / bottom row height ratio. Default ``(1.1, 1.0)`` because
        the code graph usually has more nodes than the propagation view
        and benefits from slightly more room.

    Returns
    -------
    Figure
        The matplotlib :class:`~matplotlib.figure.Figure` ready to be
        saved via :func:`vulnchain.viz.save_figure`.
    """
    apply_theme()

    if figsize is None:
        width = 16.0
        height = min(24.0, 8.0 + 7.0)  # 15 inches by default — fits A4 vertical
        figsize = (width, height)

    fig = plt.figure(figsize=figsize, facecolor="#f7f9fc")
    gs = GridSpec(
        2, 1,
        figure=fig,
        height_ratios=list(height_ratios),
        hspace=0.18,
        left=0.04, right=0.78,    # right margin keeps room for the legends
        top=0.93, bottom=0.04,
    )
    ax_top = fig.add_subplot(gs[0, 0])
    ax_bottom = fig.add_subplot(gs[1, 0])

    ax_top.set_facecolor("#f7f9fc")
    ax_bottom.set_facecolor("#f7f9fc")

    plot_project_graph(graph, ax=ax_top)
    plot_propagation_graph(final_report, graph, ax=ax_bottom)

    name = project_name or final_report.project_name or "projet"
    fig.suptitle(
        f"{name} — architecture du code (haut) et propagation observée (bas)",
        fontsize=15,
        y=0.985,
        x=0.41,  # centred over the plot area (legends sit in the right margin)
        weight="bold",
    )

    return fig


__all__ = ["plot_combined_graph"]
