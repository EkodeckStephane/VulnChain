"""Tests for Phase 2b/2c — import extraction and path resolution."""

from __future__ import annotations

from pathlib import Path

from vulnchain.parser.ast_parser import parse_source
from vulnchain.parser.discovery import discover_files
from vulnchain.parser.imports import (
    ImportResolver,
    RawImport,
    extract_imports,
)
from vulnchain.parser.models import (
    FileNode,
    Language,
    UnresolvedImport,
    UnresolvedReason,
)

FIXTURES = Path(__file__).parent / "fixtures"


# --- Extraction (Python) --------------------------------------------------


def _extract_py(code: str) -> list[RawImport]:
    src = code.encode("utf-8")
    tree = parse_source(src, Language.PYTHON)
    return extract_imports(tree.root_node, src, Language.PYTHON)


def test_python_simple_import() -> None:
    imps = _extract_py("import os\nimport sys")
    assert [i.module for i in imps] == ["os", "sys"]
    assert all(not i.is_relative for i in imps)


def test_python_dotted_import() -> None:
    imps = _extract_py("import a.b.c")
    assert imps == [RawImport(module="a.b.c", is_relative=False)]


def test_python_from_import() -> None:
    imps = _extract_py("from foo.bar import baz")
    assert imps == [RawImport(module="foo.bar", is_relative=False, names=("baz",))]


def test_python_relative_from_import() -> None:
    imps = _extract_py("from .sibling import x")
    assert imps == [RawImport(module="sibling", is_relative=True, relative_level=1, names=("x",))]


def test_python_relative_dots_only() -> None:
    imps = _extract_py("from .. import thing")
    assert imps == [RawImport(module="", is_relative=True, relative_level=2, names=("thing",))]


def test_python_aliased_import() -> None:
    imps = _extract_py("import numpy as np")
    assert imps == [RawImport(module="numpy", is_relative=False)]


# --- Extraction (JavaScript) ----------------------------------------------


def _extract_js(code: str) -> list[RawImport]:
    src = code.encode("utf-8")
    tree = parse_source(src, Language.JAVASCRIPT)
    return extract_imports(tree.root_node, src, Language.JAVASCRIPT)


def test_js_es_import() -> None:
    imps = _extract_js('import { x } from "./util";')
    assert imps == [RawImport(module="./util", is_relative=True)]


def test_js_default_import() -> None:
    imps = _extract_js('import fs from "fs";')
    assert imps == [RawImport(module="fs", is_relative=False)]


def test_js_namespace_import() -> None:
    imps = _extract_js('import * as ns from "./mod";')
    assert imps == [RawImport(module="./mod", is_relative=True)]


def test_js_require() -> None:
    imps = _extract_js('const x = require("./util");')
    assert imps == [RawImport(module="./util", is_relative=True)]


def test_js_dynamic_import_literal() -> None:
    imps = _extract_js('import("./mod").then(m => m.x);')
    assert imps == [RawImport(module="./mod", is_relative=True)]


def test_js_dynamic_import_non_literal() -> None:
    imps = _extract_js("const name = 'x'; import(name);")
    assert any(i.is_dynamic for i in imps)


# --- Resolution -----------------------------------------------------------


def test_resolve_python_simple() -> None:
    files = discover_files(FIXTURES / "py_simple")
    resolver = ImportResolver(files, FIXTURES / "py_simple")
    by_rel = {f.relative_path: f for f in files}

    # service.py imports utils -> utils.py
    res = resolver.resolve(RawImport(module="utils", is_relative=False), by_rel["service.py"])
    assert res == "utils.py"

    # service.py imports os -> external (unresolved)
    res = resolver.resolve(RawImport(module="os", is_relative=False), by_rel["service.py"])
    assert isinstance(res, UnresolvedImport)
    assert res.reason is UnresolvedReason.EXTERNAL


def test_resolve_javascript_simple() -> None:
    files = discover_files(FIXTURES / "js_simple")
    resolver = ImportResolver(files, FIXTURES / "js_simple")
    by_rel = {f.relative_path: f for f in files}

    res = resolver.resolve(
        RawImport(module="./utils", is_relative=True), by_rel["service.js"]
    )
    assert res == "utils.js"

    res = resolver.resolve(RawImport(module="fs", is_relative=False), by_rel["service.js"])
    assert isinstance(res, UnresolvedImport)
    assert res.reason is UnresolvedReason.EXTERNAL


def test_resolve_dynamic_import() -> None:
    files = discover_files(FIXTURES / "js_simple")
    resolver = ImportResolver(files, FIXTURES / "js_simple")
    by_rel = {f.relative_path: f for f in files}

    res = resolver.resolve(
        RawImport(module="<dynamic>", is_relative=False, is_dynamic=True),
        by_rel["service.js"],
    )
    assert isinstance(res, UnresolvedImport)
    assert res.reason is UnresolvedReason.DYNAMIC


def test_resolve_invalid_relative(tmp_path: Path) -> None:
    f = FileNode(
        path=tmp_path / "x.py",
        relative_path="x.py",
        language=Language.PYTHON,
        size_bytes=0,
        sha256="0" * 64,
    )
    resolver = ImportResolver([f], tmp_path)
    res = resolver.resolve(
        RawImport(module="oops", is_relative=True, relative_level=5), f
    )
    assert isinstance(res, UnresolvedImport)
    assert res.reason is UnresolvedReason.INVALID_RELATIVE
