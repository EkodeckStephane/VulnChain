"""I/O helpers: figure saving + metrics_summary loading."""

from __future__ import annotations

import json
from pathlib import Path

from matplotlib.figure import Figure


def save_figure(
    fig: Figure,
    name: str,
    *,
    out_dir: Path | str,
    formats: tuple[str, ...] = ("png",),
    dpi: int = 300,
) -> list[Path]:
    """Save ``fig`` under ``out_dir/name.<ext>`` for each requested format.

    Parameters
    ----------
    fig:
        Matplotlib figure to save.
    name:
        Base filename without extension. Convention: ``fig_NN_description``.
    out_dir:
        Directory (created if missing).
    formats:
        File extensions, e.g. ``("png", "svg")``.
    dpi:
        Resolution applied to raster outputs.

    Returns
    -------
    list[Path]
        Paths of the files written, in the order of ``formats``.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for ext in formats:
        path = out / f"{name}.{ext}"
        fig.savefig(path, dpi=dpi, format=ext)
        written.append(path)
    return written


def load_metrics_summary(path: Path | str) -> dict:
    """Read ``metrics_summary.json`` produced by notebook section N6.

    Raises ``FileNotFoundError`` with the absolute path if the file is missing,
    so the caller gets an actionable error message in notebooks.
    """
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"metrics_summary.json not found: {p.resolve()}")
    return json.loads(p.read_text(encoding="utf-8"))
