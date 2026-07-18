"""Tests for Story S12.1 — viz foundation (theme + io + fixtures)."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
import matplotlib.pyplot as plt
import pytest

from vulnchain.viz import (
    MOCK_METRICS_SUMMARY,
    apply_theme,
    load_metrics_summary,
    save_figure,
)


def test_apply_theme_idempotent() -> None:
    apply_theme()
    snapshot = dict(plt.rcParams)
    apply_theme()
    apply_theme()
    for key in ("savefig.dpi", "axes.titlesize", "legend.frameon"):
        assert plt.rcParams[key] == snapshot[key]


def test_apply_theme_uses_agg_backend() -> None:
    apply_theme()
    assert matplotlib.get_backend().lower() == "agg"


def test_save_figure_creates_png_and_svg(tmp_path: Path) -> None:
    apply_theme()
    fig, ax = plt.subplots()
    ax.plot([0, 1], [0, 1])
    paths = save_figure(fig, "fig_demo", out_dir=tmp_path, formats=("png", "svg"))
    plt.close(fig)
    assert len(paths) == 2
    assert paths[0].name == "fig_demo.png"
    assert paths[1].name == "fig_demo.svg"
    assert paths[0].stat().st_size > 0
    assert paths[1].stat().st_size > 0


def test_save_figure_default_format(tmp_path: Path) -> None:
    apply_theme()
    fig, _ = plt.subplots()
    paths = save_figure(fig, "default_fmt", out_dir=tmp_path)
    plt.close(fig)
    assert len(paths) == 1
    assert paths[0].suffix == ".png"


def test_save_figure_creates_missing_directory(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "figures"
    fig, _ = plt.subplots()
    paths = save_figure(fig, "fig_nested", out_dir=target)
    plt.close(fig)
    assert target.is_dir()
    assert paths[0].exists()


def test_load_metrics_summary_roundtrip(tmp_path: Path) -> None:
    payload = {"H1": {"f1": 0.78}, "H2": {"precision_n_a": 0.83}}
    p = tmp_path / "metrics_summary.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    loaded = load_metrics_summary(p)
    assert loaded == payload


def test_load_metrics_summary_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="metrics_summary.json not found"):
        load_metrics_summary(tmp_path / "does_not_exist.json")


def test_mock_metrics_summary_json_roundtrip() -> None:
    s = json.dumps(MOCK_METRICS_SUMMARY)
    assert json.loads(s) == MOCK_METRICS_SUMMARY


def test_mock_metrics_summary_has_h1_h2_h3() -> None:
    for key in ("H1", "H2", "H3", "corpus"):
        assert key in MOCK_METRICS_SUMMARY


def test_mock_metrics_summary_h1_keys() -> None:
    h1 = MOCK_METRICS_SUMMARY["H1"]
    for key in ("f1_by_method", "delta_f1_vc_vs_c2", "h1_validated", "mcnemar", "bootstrap_ci_95"):
        assert key in h1


def test_mock_metrics_summary_h2_keys() -> None:
    h2 = MOCK_METRICS_SUMMARY["H2"]
    for key in ("precision_n_a", "wilson_lo", "wilson_hi", "breakdown", "kappa"):
        assert key in h2


def test_mock_metrics_summary_h3_keys() -> None:
    h3 = MOCK_METRICS_SUMMARY["H3"]
    for key in ("mean_a", "mean_b", "delta_e", "wilcoxon", "h3_validated"):
        assert key in h3
