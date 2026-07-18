"""Phase 2b + 2c — import extraction and path resolution (spec §2b, §2c).

Two responsibilities:

- Walk the AST of a single file and collect every import statement as a
  :class:`RawImport` (Phase 2b).
- Resolve each :class:`RawImport` against the set of discovered project
  files, producing either a target relative path or an unresolved record
  with a documented cause (Phase 2c).

The grammar of the import patterns we recognise is given verbatim in the
thesis (§2b): ``import M``, ``from M import N`` for Python, plus
``import x from M``, ``require(M)``, dynamic ``import(M_d)`` for JavaScript.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tree_sitter import Node

from .ast_parser import node_text
from .models import (
    FileNode,
    Language,
    UnresolvedImport,
    UnresolvedReason,
)


@dataclass(frozen=True)
class RawImport:
    """An import statement as extracted from the AST, before resolution.

    Attributes
    ----------
    module:
        The module string as written. Dotted for Python (``a.b.c``),
        path-like for JS (``./util``, ``lib/x``).
    is_relative:
        True iff the import is relative — Python imports starting with one
        or more dots, or JS imports starting with ``.`` or ``..``.
    relative_level:
        Python only: number of leading dots (0 for absolute, 1 for ``.``,
        2 for ``..``, etc.). For JS this is always 0; relativity is encoded
        in the path prefix instead.
    is_dynamic:
        JS-only: ``True`` for ``import(expr)`` calls whose argument is not
        a string literal — these cannot be resolved statically.
    """

    module: str
    is_relative: bool
    relative_level: int = 0
    is_dynamic: bool = False
    # Names imported via ``from M import N1, N2`` (first dotted component of
    # each). A name may denote a *submodule* (``M/Ni.py``) rather than a symbol;
    # the resolver uses this to emit the precise submodule edge (Story S17.9).
    names: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Phase 2b — extraction
# ---------------------------------------------------------------------------


def extract_imports(root: Node, source: bytes, language: Language) -> list[RawImport]:
    """Return every :class:`RawImport` reachable from ``root``.

    ``root`` is typically the AST root of a parsed file. The traversal is
    iterative (explicit stack) to keep the call stack bounded on large files.
    """
    if language is Language.PYTHON:
        return _extract_python(root, source)
    if language is Language.JAVASCRIPT:
        return _extract_javascript(root, source)
    raise ValueError(f"Unsupported language: {language}")


# --- Python ----------------------------------------------------------------

_PY_IMPORT_TYPES: Final[frozenset[str]] = frozenset({
    "import_statement",
    "import_from_statement",
})


def _extract_python(root: Node, source: bytes) -> list[RawImport]:
    """Walk the Python AST and emit one :class:`RawImport` per import.

    Two top-level node types matter (tree-sitter-python grammar):

    - ``import_statement`` — ``import a, b.c as d`` ; one or more
      ``dotted_name`` / ``aliased_import`` children.
    - ``import_from_statement`` — ``from .pkg.mod import x, y`` ; the
      ``module_name`` field carries the source module (with dot prefix
      for relative imports).
    """
    out: list[RawImport] = []
    stack: list[Node] = [root]
    while stack:
        node = stack.pop()
        if node.type in _PY_IMPORT_TYPES:
            out.extend(_parse_python_import(node, source))
            # Imports cannot contain nested imports — no need to recurse.
            continue
        stack.extend(reversed(node.children))
    return out


def _parse_python_import(node: Node, source: bytes) -> list[RawImport]:
    """Decode a single Python import node into one or more :class:`RawImport`."""
    if node.type == "import_statement":
        # Each "name" child is either a dotted_name or aliased_import.
        modules: list[str] = []
        for child in node.children:
            if child.type == "dotted_name":
                modules.append(node_text(child, source))
            elif child.type == "aliased_import":
                inner = child.child_by_field_name("name")
                if inner is not None:
                    modules.append(node_text(inner, source))
        return [RawImport(module=m, is_relative=False) for m in modules]

    # import_from_statement — read the module_name field, which includes
    # leading dots for relative imports.
    module_node = node.child_by_field_name("module_name")
    names = _from_import_names(node, source, module_node)
    if module_node is None:
        # ``from . import x`` — module_name absent, dots present as siblings.
        dots = sum(1 for c in node.children if c.type == ".")
        if dots == 0:
            return []
        return [RawImport(module="", is_relative=True, relative_level=dots, names=names)]

    raw = node_text(module_node, source)
    leading_dots = len(raw) - len(raw.lstrip("."))
    module = raw[leading_dots:]
    if leading_dots > 0:
        return [RawImport(module=module, is_relative=True, relative_level=leading_dots, names=names)]
    return [RawImport(module=module, is_relative=False, names=names)]


def _from_import_names(node: Node, source: bytes, module_node: Node | None) -> tuple[str, ...]:
    """Collect the imported names of a ``from M import N1, N2`` statement.

    Returns the first dotted component of each imported name (``N`` for ``N`` or
    ``N as A``). ``import *`` yields no names. The ``module_name`` node is
    skipped. Robust to grammars that wrap names in an ``import_list``.
    """
    names: list[str] = []
    # tree-sitter may hand back distinct Python wrappers for the same node, so
    # identify the module_name node by its byte range rather than ``is``.
    mod_range = (module_node.start_byte, module_node.end_byte) if module_node is not None else None

    def _take(n: Node) -> None:
        if mod_range is not None and (n.start_byte, n.end_byte) == mod_range:
            return
        if n.type == "dotted_name":
            names.append(node_text(n, source).split(".")[0])
        elif n.type == "aliased_import":
            inner = n.child_by_field_name("name")
            if inner is not None:
                names.append(node_text(inner, source).split(".")[0])

    for child in node.children:
        if child.type == "import_list":
            for gc in child.children:
                _take(gc)
        else:
            _take(child)
    return tuple(dict.fromkeys(names))  # de-dup, order-preserving


# --- JavaScript / TypeScript -----------------------------------------------

_JS_IMPORT_TYPES: Final[frozenset[str]] = frozenset({
    "import_statement",
    "call_expression",  # require(...) or dynamic import(...)
})


def _extract_javascript(root: Node, source: bytes) -> list[RawImport]:
    """Walk the JS/TS AST and emit one :class:`RawImport` per import.

    Three syntactic forms are recognised (tree-sitter-javascript grammar):

    - ``import_statement`` — ES module imports, with ``source`` field.
    - ``call_expression`` to ``require`` — CommonJS.
    - ``call_expression`` to the ``import`` keyword — dynamic import.
    """
    out: list[RawImport] = []
    stack: list[Node] = [root]
    while stack:
        node = stack.pop()
        if node.type == "import_statement":
            imp = _parse_js_import_statement(node, source)
            if imp is not None:
                out.append(imp)
            continue
        if node.type == "call_expression":
            imp = _parse_js_call_import(node, source)
            if imp is not None:
                out.append(imp)
                continue
        stack.extend(reversed(node.children))
    return out


def _parse_js_import_statement(node: Node, source: bytes) -> RawImport | None:
    """Handle ES ``import ... from "M"`` — including bare ``import "M"``."""
    src = node.child_by_field_name("source")
    if src is None:
        return None
    return _string_literal_to_import(src, source)


def _parse_js_call_import(node: Node, source: bytes) -> RawImport | None:
    """Handle ``require("M")`` and dynamic ``import(...)`` calls."""
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or args is None:
        return None

    fn_text = node_text(fn, source)

    # Both forms expect a single argument: the module name as a string literal.
    arg_nodes = list(args.named_children)
    if not arg_nodes:
        return None
    first_arg = arg_nodes[0]

    if fn_text == "require":
        return _string_literal_to_import(first_arg, source)

    if fn_text == "import":
        # Dynamic import(): only resolvable when the arg is a literal string.
        imp = _string_literal_to_import(first_arg, source)
        if imp is None:
            # Non-literal argument — flag as dynamic so the resolver can mark it.
            return RawImport(module="<dynamic>", is_relative=False, is_dynamic=True)
        return imp

    return None


def _string_literal_to_import(node: Node, source: bytes) -> RawImport | None:
    """Convert a ``"..."``/``'...'`` string node into a :class:`RawImport`.

    Returns ``None`` if the node is not a plain string literal — template
    literals and expressions cannot be statically resolved.
    """
    if node.type != "string":
        return None
    raw = node_text(node, source)
    if len(raw) < 2:
        return None
    inner = raw[1:-1]  # Drop surrounding quotes.
    is_relative = inner.startswith("./") or inner.startswith("../") or inner == "."
    return RawImport(module=inner, is_relative=is_relative)


# ---------------------------------------------------------------------------
# Phase 2c — resolution
# ---------------------------------------------------------------------------


# JS extension search order when resolving bare module specifiers.
_JS_EXT_TRY_ORDER: Final[tuple[str, ...]] = (
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
)
# JS index file order when the resolved target is a directory.
_JS_INDEX_TRY_ORDER: Final[tuple[str, ...]] = (
    "index.js", "index.jsx", "index.mjs", "index.cjs", "index.ts", "index.tsx",
)


class ImportResolver:
    """Resolve :class:`RawImport` instances against the project file set.

    The resolver pre-indexes ``files`` by relative path so that lookups are
    O(1). It is stateless beyond the index and is safe to reuse across many
    files in the same project.
    """

    def __init__(self, files: list[FileNode], root: Path) -> None:
        self._root = root.resolve()
        # Index by POSIX relative path for direct lookup.
        self._by_rel: dict[str, FileNode] = {f.relative_path: f for f in files}
        # JS/TS path aliases (tsconfig/jsconfig) — these resolve to *internal*
        # project files, so an aliased specifier like ``@/lib/config`` is an
        # internal dependency, not an external package. baseUrl supports the
        # bare-specifier form ``import x from "lib/config"``.
        self._js_base_url, self._js_aliases = _load_js_path_aliases(self._root)
        # Module index for Python: dotted name -> relative path.
        # For example "pkg/sub/mod.py" -> "pkg.sub.mod" and "pkg/sub/__init__.py" -> "pkg.sub".
        self._py_module_index: dict[str, str] = {}
        for f in files:
            if f.language is not Language.PYTHON:
                continue
            stem = f.relative_path[:-3]  # strip ".py"
            if stem.endswith("/__init__"):
                module = stem[: -len("/__init__")].replace("/", ".")
            else:
                module = stem.replace("/", ".")
            if module:
                self._py_module_index[module] = f.relative_path

    def resolve(
        self,
        imp: RawImport,
        from_file: FileNode,
    ) -> str | UnresolvedImport:
        """Return the relative path of the imported file, or an unresolved record.

        The decision tree follows spec §2c verbatim. The result is either:

        - ``str`` — a key into the project's file set (relative path, POSIX).
        - :class:`UnresolvedImport` — the import could not be matched and is
          recorded with a cause (``EXTERNAL`` / ``DYNAMIC`` / etc.).
        """
        if imp.is_dynamic:
            return UnresolvedImport(
                source_file=from_file.relative_path,
                raw_module=imp.module,
                reason=UnresolvedReason.DYNAMIC,
            )

        if from_file.language is Language.PYTHON:
            return self._resolve_python(imp, from_file)
        return self._resolve_javascript(imp, from_file)

    # -- Python ------------------------------------------------------------

    def _resolve_python(self, imp: RawImport, from_file: FileNode) -> str | UnresolvedImport:
        """Apply the Python resolution rules from spec §2c."""
        if imp.is_relative:
            # Walk up `relative_level` directories from the importer's package.
            from_parts = from_file.relative_path.split("/")
            # The importing file's directory (= its package) is from_parts[:-1].
            # Going up one level from "pkg/mod.py" with "from . import x" lands in pkg/.
            up_steps = imp.relative_level - 1
            base_parts = from_parts[: len(from_parts) - 1 - up_steps]
            if up_steps > 0 and len(from_parts) - 1 - up_steps < 0:
                return UnresolvedImport(
                    source_file=from_file.relative_path,
                    raw_module=imp.module,
                    reason=UnresolvedReason.INVALID_RELATIVE,
                )
            target_parts = list(base_parts)
            if imp.module:
                target_parts.extend(imp.module.split("."))
            return self._resolve_python_module_parts(target_parts, imp, from_file)

        # Absolute import: try the module index first.
        if imp.module in self._py_module_index:
            return self._py_module_index[imp.module]
        # Then try shorter prefixes — `from a.b.c import name` may mean
        # ``a/b/c.py`` (a module exporting ``name``) **or** ``a/b.py`` whose
        # symbol ``c`` is a submodule attribute. We accept either if found.
        parts = imp.module.split(".")
        while parts:
            candidate = ".".join(parts)
            if candidate in self._py_module_index:
                return self._py_module_index[candidate]
            parts.pop()
        return UnresolvedImport(
            source_file=from_file.relative_path,
            raw_module=imp.module,
            reason=UnresolvedReason.EXTERNAL,
        )

    def _resolve_python_module_parts(
        self,
        parts: list[str],
        imp: RawImport,
        from_file: FileNode,
    ) -> str | UnresolvedImport:
        """Try a Python relative import as a slash-joined path.

        Spec §2c rule 3: when the candidate path is a directory, look for an
        ``__init__.py`` inside it before giving up.
        """
        if not parts:
            return UnresolvedImport(
                source_file=from_file.relative_path,
                raw_module=imp.module,
                reason=UnresolvedReason.INVALID_RELATIVE,
            )
        joined = "/".join(parts)
        # Try as a module: <joined>.py
        candidate = f"{joined}.py"
        if candidate in self._by_rel:
            return candidate
        # Try as a package: <joined>/__init__.py
        candidate = f"{joined}/__init__.py"
        if candidate in self._by_rel:
            return candidate
        # Drop the last name and try the parent package: a leaf could be a symbol.
        parent_parts = parts[:-1]
        if parent_parts:
            return self._resolve_python_module_parts(parent_parts, imp, from_file)
        return UnresolvedImport(
            source_file=from_file.relative_path,
            raw_module=imp.module,
            reason=UnresolvedReason.NOT_FOUND,
        )

    def resolve_submodule_targets(self, imp: RawImport, from_file: FileNode) -> list[str]:
        """Extra edges for ``from PKG import N1, N2`` when ``Ni`` is a submodule.

        The primary :meth:`resolve` resolves ``imp.module`` (the package, often
        ``PKG/__init__.py``). But Python's ``from PKG import sub`` also imports
        the submodule file ``PKG/sub.py`` — a real dependency the import graph
        must carry for propagation (Story S17.9). Returns the relative paths of
        every imported name that maps to an existing module file (``.py`` or
        package ``__init__.py``). Python only; never raises.
        """
        if from_file.language is not Language.PYTHON or imp.is_dynamic or not imp.names:
            return []
        if imp.is_relative:
            from_parts = from_file.relative_path.split("/")
            up = imp.relative_level - 1
            keep = len(from_parts) - 1 - up
            if keep < 0:
                return []
            base = from_parts[:keep] + (imp.module.split(".") if imp.module else [])
        else:
            base = imp.module.split(".") if imp.module else []
        out: list[str] = []
        for name in imp.names:
            joined = "/".join([*base, name])
            for cand in (f"{joined}.py", f"{joined}/__init__.py"):
                if cand in self._by_rel:
                    out.append(cand)
                    break
        return out

    # -- JavaScript --------------------------------------------------------

    def _resolve_javascript(self, imp: RawImport, from_file: FileNode) -> str | UnresolvedImport:
        """Apply the JS resolution rules from spec §2c, plus tsconfig aliases.

        Relative specifiers resolve as before. Bare specifiers are tried
        against the project's path aliases (``@/*``) and ``baseUrl`` first —
        these point to *internal* files — and only declared EXTERNAL (npm
        package, out of scope) when no internal target matches.
        """
        if imp.is_relative:
            from_dir = "/".join(from_file.relative_path.split("/")[:-1])
            joined = _normalise_relative(from_dir, imp.module)
            if joined is None:
                return UnresolvedImport(
                    source_file=from_file.relative_path,
                    raw_module=imp.module,
                    reason=UnresolvedReason.INVALID_RELATIVE,
                )
            hit = self._try_resolve_js_target(joined)
            if hit is not None:
                return hit
            return UnresolvedImport(
                source_file=from_file.relative_path,
                raw_module=imp.module,
                reason=UnresolvedReason.NOT_FOUND,
            )

        # Bare specifier: try internal path aliases / baseUrl before external.
        for candidate_path in self._expand_js_aliases(imp.module):
            hit = self._try_resolve_js_target(candidate_path)
            if hit is not None:
                return hit
        return UnresolvedImport(
            source_file=from_file.relative_path,
            raw_module=imp.module,
            reason=UnresolvedReason.EXTERNAL,
        )

    def _try_resolve_js_target(self, joined: str) -> str | None:
        """Resolve a root-relative JS/TS path to a file, or ``None``.

        Tries: direct hit, then each known extension, then index files for a
        directory. Shared by relative, alias and baseUrl resolution.
        """
        if joined in self._by_rel:
            return joined
        for ext in _JS_EXT_TRY_ORDER:
            candidate = f"{joined}{ext}"
            if candidate in self._by_rel:
                return candidate
        for index_name in _JS_INDEX_TRY_ORDER:
            candidate = f"{joined}/{index_name}" if joined else index_name
            if candidate in self._by_rel:
                return candidate
        return None

    def _expand_js_aliases(self, module: str) -> list[str]:
        """Candidate root-relative paths for a bare specifier via aliases/baseUrl.

        For ``"@/*": ["./*"]`` with ``baseUrl="."``, ``@/lib/config`` →
        ``lib/config``. Specifiers that match no alias are also tried under
        ``baseUrl`` (TS allows ``import x from "lib/config"``).
        """
        candidates: list[str] = []
        for alias_prefix, target_prefix in self._js_aliases:
            if module == alias_prefix.rstrip("/") or module.startswith(alias_prefix):
                remainder = module[len(alias_prefix):] if module.startswith(alias_prefix) else ""
                joined = "/".join(p for p in (self._js_base_url, target_prefix, remainder) if p)
                candidates.append(_collapse_slashes(joined))
        # baseUrl fallback for non-aliased bare specifiers.
        base = "/".join(p for p in (self._js_base_url, module) if p)
        candidates.append(_collapse_slashes(base))
        # De-duplicate, preserve order.
        seen: set[str] = set()
        out: list[str] = []
        for c in candidates:
            if c and c not in seen:
                seen.add(c)
                out.append(c)
        return out


def _normalise_relative(from_dir: str, module: str) -> str | None:
    """Compose a relative JS import with the importer's directory.

    Returns the POSIX-normalised path (no ``./`` or ``..``) or ``None`` if
    the result escapes the project root (more ``..`` than directories).
    """
    parts: list[str] = [p for p in from_dir.split("/") if p] if from_dir else []
    for segment in module.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(segment)
    return "/".join(parts)


def _collapse_slashes(path: str) -> str:
    """Normalise ``a//b/./c`` into ``a/b/c`` (POSIX, root-relative)."""
    parts = [p for p in path.split("/") if p and p != "."]
    return "/".join(parts)


def _strip_jsonc(text: str) -> str:
    """Strip ``//`` and ``/* */`` comments + trailing commas from JSONC.

    String-aware: comment markers *inside* string literals (e.g. the ``/*``
    and ``*/`` in a path pattern like ``"@/*": ["./*"]``) are preserved. The
    stdlib ``json`` parser is strict, so tsconfig.json (which allows comments)
    must be sanitised first.
    """
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    quote = ""
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                in_str = False
            i += 1
            continue
        if c in "\"'":
            in_str = True
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(c)
        i += 1
    cleaned = "".join(out)
    cleaned = re.sub(r",(\s*[}\]])", r"\1", cleaned)
    return cleaned


def _load_js_path_aliases(root: Path) -> tuple[str, list[tuple[str, str]]]:
    """Read ``tsconfig.json``/``jsconfig.json`` path aliases at ``root``.

    Returns ``(base_url, aliases)`` where ``base_url`` is the POSIX baseUrl
    relative to ``root`` (``""`` for project root) and ``aliases`` is a list
    of ``(alias_prefix, target_prefix)`` with the trailing ``*`` stripped, e.g.
    ``("@/", "")`` for ``"@/*": ["./*"]``. Returns ``("", [])`` when no config
    or no ``paths`` is present (default behaviour unchanged).
    """
    for name in ("tsconfig.json", "jsconfig.json"):
        cfg_path = root / name
        if not cfg_path.exists():
            continue
        try:
            data = json.loads(_strip_jsonc(cfg_path.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, OSError):
            return "", []
        opts = data.get("compilerOptions", {}) if isinstance(data, dict) else {}
        base_url = str(opts.get("baseUrl", "") or "").strip().lstrip("./").rstrip("/")
        aliases: list[tuple[str, str]] = []
        paths = opts.get("paths", {}) or {}
        if isinstance(paths, dict):
            for alias, targets in paths.items():
                if not isinstance(targets, list) or not targets:
                    continue
                alias_prefix = alias[:-1] if alias.endswith("*") else alias
                target = str(targets[0])
                target_prefix = target[:-1] if target.endswith("*") else target
                target_prefix = target_prefix.lstrip("./").rstrip("/")
                aliases.append((alias_prefix, target_prefix))
        return base_url, aliases
    return "", []


__all__ = [
    "ImportResolver",
    "RawImport",
    "extract_imports",
]
