"""Phase 2e — view/template edges (Sprint 17).

The import graph alone leaves rendered views/templates **isolated**: a Flask
controller calling ``render_template('index.html')`` has a real *internal*
dependency on that template, yet no ``import`` connects them. This module
recovers those edges so the dependency graph (and its diagrams + propagation)
reflects how the project is actually wired.

Strictly **internal**: a reference is only turned into an edge when it resolves
to a file already in the project's file set ``F``. No external package is added.

Patterns recognised (best-effort, regex-based — templates have no AST grammar):

- Python / Flask / Django render calls:
  ``render_template('x')``, ``render(request, 'x')``, ``get_template('x')``,
  ``render_to_string('x')``, ``TemplateResponse(request, 'x')``.
- JS / Express: ``res.render('x')`` / ``.render('x', ...)``.
- Template inheritance: ``{% extends 'x' %}``, ``{% include 'x' %}`` (Jinja/
  Django) and EJS ``include('x')``.

Edge direction follows the dependency convention ``A -> B`` ("A depends on B"):
the controller depends on the view it renders; a child template depends on the
base it extends. The view is thus a leaf, analysed first, and its report is
available as context when the controller is analysed.
"""

from __future__ import annotations

import re
from pathlib import Path

from .models import FileNode, Language

# Reference extractors -------------------------------------------------------

_CODE_RENDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Flask / Django / generic render helpers, name is the FIRST or SECOND arg.
    re.compile(r"""render_template(?:_string)?\s*\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""\brender\s*\(\s*[^,]+,\s*['"]([^'"]+\.[A-Za-z0-9]+)['"]"""),
    re.compile(r"""get_template\s*\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""render_to_string\s*\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""TemplateResponse\s*\(\s*[^,]+,\s*['"]([^'"]+)['"]"""),
    # Express res.render('view') — extension often omitted.
    re.compile(r"""\.render\s*\(\s*['"]([^'"]+)['"]"""),
)

_TEMPLATE_INHERIT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""\{%\s*extends\s*['"]([^'"]+)['"]"""),
    re.compile(r"""\{%\s*include\s*['"]([^'"]+)['"]"""),
    re.compile(r"""include\s*\(\s*['"]([^'"]+)['"]\s*\)"""),  # EJS
)

_TEMPLATE_EXTS = (".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs",
                  ".hbs", ".handlebars", ".mustache", ".twig")


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _build_template_index(files: list[FileNode]) -> dict[str, str]:
    """Map lookup keys → template relative path.

    Keys: full relative path, basename, and the path tail after a
    ``templates/`` or ``views/`` directory. First writer wins (files are
    processed in sorted order for determinism).
    """
    index: dict[str, str] = {}

    def _put(key: str, rel: str) -> None:
        if key and key not in index:
            index[key] = rel

    for f in sorted(files, key=lambda x: x.relative_path):
        if f.language is not Language.TEMPLATE:
            continue
        rel = f.relative_path
        _put(rel, rel)
        _put(rel.split("/")[-1], rel)  # basename
        for marker in ("templates/", "views/"):
            idx = rel.find(marker)
            if idx != -1:
                _put(rel[idx + len(marker):], rel)
    return index


def _resolve_name(name: str, index: dict[str, str]) -> str | None:
    """Resolve a referenced template name to a project file, or ``None``."""
    name = name.lstrip("./")
    if name in index:
        return index[name]
    base = name.split("/")[-1]
    if base in index:
        return index[base]
    # Express often omits the extension: try each template extension.
    for ext in _TEMPLATE_EXTS:
        if name + ext in index:
            return index[name + ext]
        if base + ext in index:
            return index[base + ext]
    return None


def extract_template_edges(files: list[FileNode], root: Path) -> list[tuple[str, str]]:
    """Return internal ``(source, target)`` edges from render/inheritance refs.

    Only edges whose target resolves to a file in ``files`` are returned;
    self-loops are dropped. Deterministic (sorted inputs, ordered output).
    """
    index = _build_template_index(files)
    if not index:
        return []

    edges: set[tuple[str, str]] = set()
    for f in sorted(files, key=lambda x: x.relative_path):
        text = _read(root / f.relative_path)
        if not text:
            continue
        if f.language is Language.TEMPLATE:
            patterns = _TEMPLATE_INHERIT_PATTERNS
        else:
            patterns = _CODE_RENDER_PATTERNS
        for pat in patterns:
            for name in pat.findall(text):
                target = _resolve_name(name, index)
                if target is not None and target != f.relative_path:
                    edges.add((f.relative_path, target))
    return sorted(edges)


__all__ = ["extract_template_edges"]
