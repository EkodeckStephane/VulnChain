"""Tests for Story S12.4 — viz.roc_cm (figures §5.7-5.8)."""

from __future__ import annotations

import re

import matplotlib.pyplot as plt
import numpy as np
import pytest

from vulnchain.viz import (
    apply_theme,
    plot_confusion_matrices,
    plot_roc_curves,
)


@pytest.fixture(autouse=True)
def _theme():
    apply_theme()
    yield
    plt.close("all")


def _binary_data(n: int = 60, seed: int = 42):
    rng = np.random.default_rng(seed)
    y = rng.integers(0, 2, size=n)
    scores = {
        "SAST": rng.uniform(size=n),
        "C2": np.where(y == 1, rng.uniform(0.3, 1.0, n), rng.uniform(0.0, 0.7, n)),
        "C3": np.where(y == 1, rng.uniform(0.4, 1.0, n), rng.uniform(0.0, 0.6, n)),
    }
    return y, scores


def test_roc_curves_returns_axes() -> None:
    y, s = _binary_data()
    ax = plot_roc_curves(s, y)
    assert ax is not None


def test_roc_curves_n_lines_matches_methods() -> None:
    y, s = _binary_data()
    ax = plot_roc_curves(s, y)
    # 3 methods + diagonal reference = 4 lines
    assert len(ax.lines) == 4


def test_roc_curves_auc_in_legend() -> None:
    y, s = _binary_data()
    ax = plot_roc_curves(s, y)
    pattern = re.compile(r"AUC=\d\.\d{2}")
    method_labels = [
        line.get_label()
        for line in ax.lines
        if "référence" not in line.get_label()
    ]
    for lbl in method_labels:
        assert pattern.search(lbl), lbl


def test_roc_curves_mono_class_y_true() -> None:
    y = np.zeros(20, dtype=int)
    s = {"SAST": np.random.RandomState(0).uniform(size=20)}
    with pytest.warns(UserWarning, match="degenerate"):
        ax = plot_roc_curves(s, y)
    assert ax is not None


def test_confusion_matrices_returns_list_axes() -> None:
    y, _ = _binary_data()
    rng = np.random.default_rng(0)
    preds = {"SAST": rng.integers(0, 2, len(y)), "VulnChain": rng.integers(0, 2, len(y))}
    out = plot_confusion_matrices(y, preds)
    assert isinstance(out, list)
    assert all(hasattr(a, "set_title") for a in out)


def test_confusion_matrices_one_axes_per_method() -> None:
    y, _ = _binary_data()
    rng = np.random.default_rng(0)
    preds = {m: rng.integers(0, 2, len(y)) for m in ("SAST", "C2", "C3", "VulnChain")}
    out = plot_confusion_matrices(y, preds)
    assert len(out) == 4


def test_confusion_matrices_provided_axes() -> None:
    y, _ = _binary_data()
    rng = np.random.default_rng(0)
    preds = {"SAST": rng.integers(0, 2, len(y)), "VulnChain": rng.integers(0, 2, len(y))}
    fig, axes = plt.subplots(1, 2)
    out = plot_confusion_matrices(y, preds, axes=list(axes))
    assert out[0] is axes[0]
    assert out[1] is axes[1]


def test_confusion_matrices_axes_length_mismatch() -> None:
    y, _ = _binary_data()
    rng = np.random.default_rng(0)
    preds = {"SAST": rng.integers(0, 2, len(y)), "VulnChain": rng.integers(0, 2, len(y))}
    fig, axes = plt.subplots(1, 3)
    with pytest.raises(ValueError, match="length"):
        plot_confusion_matrices(y, preds, axes=list(axes))


def test_confusion_matrices_empty_y_true() -> None:
    with pytest.warns(UserWarning, match="empty"):
        out = plot_confusion_matrices([], {"SAST": [], "VulnChain": []})
    assert len(out) == 2
