"""V6 deterministic semantic enrichment for the project graph.

The module deliberately separates two concerns:

* lightweight, dependency-free semantic evidence extracted directly from
  Python/JavaScript source (sources, sinks, sanitizers, routes, middleware,
  and simple intra-procedural taint paths);
* file-level semantic edges that can enrich the V5 import/template graph.

It is not a replacement for a full Code Property Graph.  Instead it provides
an auditable hybrid backend and a stable interchange format for importing
external Joern/CodeQL edges when those tools are available.
"""

from __future__ import annotations

import ast
import json
import re
from collections import defaultdict, deque
from collections.abc import Iterable
from pathlib import Path

from .models import Edge, EdgeKind, FileNode, Language, SemanticFact, SemanticFactKind

_PY_SOURCE_MARKERS = (
    "request.args",
    "request.form",
    "request.json",
    "request.values",
    "request.match_info",
    "request.query",
    "request.post",
    "request.body",
)
_PY_SINK_NAMES = {
    "eval",
    "exec",
    "system",
    "popen",
    "run",
    "call",
    "check_output",
    "execute",
    "executemany",
    "render_template_string",
}
_PY_SANITIZER_NAMES = {
    "escape",
    "clean",
    "quote",
    "quote_plus",
    "html_escape",
    "sanitize",
}

_JS_SOURCE_RE = re.compile(
    r"\b(?:req|request)\.(?:body|query|params|cookies)|"
    r"\bdocument\.cookie\b|\blocation\.(?:search|hash)\b"
)
_JS_SINK_RE = re.compile(
    r"\beval\s*\(|\.innerHTML\s*=|\b(?:exec|execSync)\s*\(|"
    r"\b(?:query|execute)\s*\(|\bchild_process\.exec\s*\("
)
_JS_SANITIZER_RE = re.compile(
    r"\b(?:sanitize|escape|encodeURIComponent|DOMPurify\.sanitize)\s*\("
)
_JS_ROUTE_RE = re.compile(r"\b(?:app|router)\.(?:get|post|put|patch|delete|all)\s*\(")
_JS_MIDDLEWARE_RE = re.compile(r"\b(?:app|router)\.use\s*\(")


def extract_semantic_facts(files: Iterable[FileNode]) -> list[SemanticFact]:
    """Extract deterministic semantic facts from supported source files."""
    out: list[SemanticFact] = []
    for file in files:
        try:
            source = file.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if file.language is Language.PYTHON:
            out.extend(_python_facts(file.relative_path, source))
        elif file.language is Language.JAVASCRIPT:
            out.extend(_javascript_facts(file.relative_path, source))
    return _dedupe_facts(out)


def enrich_hybrid_edges(
    files: Iterable[FileNode],
    base_edges: Iterable[Edge],
    facts: Iterable[SemanticFact],
) -> list[Edge]:
    """Add conservative semantic file edges to the V5 dependency graph.

    V6.0 currently adds middleware-application edges.  If an application
    bootstrap file registers middleware and imports a route tree, every file
    in that route dependency subtree is considered to execute under the
    registered middleware.  The direction remains ``consumer -> provider`` so
    the existing bottom-up orchestrator can consume the enriched graph.
    """
    files_by_path = {f.relative_path: f for f in files}
    base = list(base_edges)
    adjacency: dict[str, set[str]] = defaultdict(set)
    for edge in base:
        adjacency[edge.source].add(edge.target)

    facts_by_file: dict[str, list[SemanticFact]] = defaultdict(list)
    for fact in facts:
        facts_by_file[fact.file].append(fact)

    additions: list[Edge] = []
    for bootstrap, bootstrap_facts in facts_by_file.items():
        registers_stack = any(
            fact.kind is SemanticFactKind.MIDDLEWARE
            and fact.symbol == "application_middleware_stack"
            for fact in bootstrap_facts
        )
        if not registers_stack:
            continue

        direct_deps = sorted(adjacency.get(bootstrap, ()))
        middleware_deps = [
            dep
            for dep in direct_deps
            if "middleware" in dep.lower()
            or any(f.kind is SemanticFactKind.MIDDLEWARE for f in facts_by_file.get(dep, ()))
        ]
        route_roots = [dep for dep in direct_deps if dep not in middleware_deps]
        if not middleware_deps or not route_roots:
            continue

        covered: set[str] = set()
        queue: deque[tuple[str, int]] = deque((root, 0) for root in route_roots)
        while queue:
            node, depth = queue.popleft()
            if node in covered or depth > 6:
                continue
            covered.add(node)
            for nxt in adjacency.get(node, ()):
                queue.append((nxt, depth + 1))

        for consumer in sorted(covered):
            if consumer not in files_by_path:
                continue
            for provider in middleware_deps:
                if provider not in files_by_path or consumer == provider:
                    continue
                additions.append(
                    Edge(
                        source=consumer,
                        target=provider,
                        kinds=(EdgeKind.MIDDLEWARE,),
                        evidence=(f"middleware-stack:{bootstrap}",),
                    )
                )

    return _merge_file_edges([*base, *additions])


def load_external_semantic_edges(path: Path) -> list[Edge]:
    """Load file-level semantic edges exported by Joern/CodeQL tooling.

    Accepted format is either a JSON array or JSON Lines.  Each item must have
    ``source`` and ``target`` and may specify ``kind`` and ``evidence``.
    """
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("["):
        items = json.loads(text)
    else:
        items = [json.loads(line) for line in text.splitlines() if line.strip()]

    edges: list[Edge] = []
    for item in items:
        raw_kind = str(item.get("kind", "external"))
        try:
            kind = EdgeKind(raw_kind)
        except ValueError:
            kind = EdgeKind.EXTERNAL
        evidence = item.get("evidence", ())
        if isinstance(evidence, str):
            evidence = (evidence,)
        edges.append(
            Edge(
                source=str(item["source"]),
                target=str(item["target"]),
                kinds=(kind,),
                evidence=tuple(str(x) for x in evidence),
            )
        )
    return _merge_file_edges(edges)


def _python_facts(relpath: str, source: str) -> list[SemanticFact]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    facts: list[SemanticFact] = []
    lines = source.splitlines()

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for deco in node.decorator_list:
                name = _call_name(deco)
                if name.endswith(".middleware") or name == "middleware":
                    facts.append(_fact(relpath, SemanticFactKind.MIDDLEWARE, node.lineno, node.name, lines))
                if name.split(".")[-1] in {"route", "get", "post", "put", "patch", "delete"}:
                    facts.append(_fact(relpath, SemanticFactKind.ROUTE, node.lineno, node.name, lines))

        if isinstance(node, ast.Call):
            name = _call_name(node.func)
            short = name.split(".")[-1]
            rendered = _safe_unparse(node)
            if any(marker in rendered for marker in _PY_SOURCE_MARKERS):
                facts.append(_fact(relpath, SemanticFactKind.SOURCE, node.lineno, name or "request", lines))
            if short in _PY_SINK_NAMES:
                facts.append(_fact(relpath, SemanticFactKind.SINK, node.lineno, name, lines))
            if short in _PY_SANITIZER_NAMES:
                facts.append(_fact(relpath, SemanticFactKind.SANITIZER, node.lineno, name, lines))

    # Aiohttp/Starlette-style application middleware stack registration.
    for lineno, line in enumerate(lines, start=1):
        compact = line.replace(" ", "")
        if "middlewares=[" in compact or "middleware=[" in compact:
            facts.append(
                SemanticFact(
                    file=relpath,
                    kind=SemanticFactKind.MIDDLEWARE,
                    line=lineno,
                    symbol="application_middleware_stack",
                    evidence=line.strip()[:240],
                )
            )

    facts.extend(_python_taint_paths(relpath, tree, lines))
    return facts


def _python_taint_paths(relpath: str, tree: ast.AST, lines: list[str]) -> list[SemanticFact]:
    facts: list[SemanticFact] = []
    for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
        tainted: set[str] = set()
        source_line: dict[str, int] = {}
        for node in ast.walk(fn):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                rendered = _safe_unparse(value)
                rhs_names = {n.id for n in ast.walk(value) if isinstance(n, ast.Name)} if value else set()
                is_source = any(marker in rendered for marker in _PY_SOURCE_MARKERS)
                inherited = bool(rhs_names & tainted)
                sanitized = any(name in rendered for name in _PY_SANITIZER_NAMES)
                if (is_source or inherited) and not sanitized:
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        for name_node in ast.walk(target):
                            if isinstance(name_node, ast.Name):
                                tainted.add(name_node.id)
                                source_line[name_node.id] = getattr(node, "lineno", fn.lineno)
            elif isinstance(node, ast.Call):
                sink = _call_name(node.func)
                if sink.split(".")[-1] not in _PY_SINK_NAMES:
                    continue
                used = {n.id for arg in node.args for n in ast.walk(arg) if isinstance(n, ast.Name)}
                hit = sorted(used & tainted)
                if hit:
                    src = min(source_line.get(name, fn.lineno) for name in hit)
                    facts.append(
                        SemanticFact(
                            file=relpath,
                            kind=SemanticFactKind.TAINT_PATH,
                            line=getattr(node, "lineno", fn.lineno),
                            symbol=f"{fn.name}:{','.join(hit)}->{sink}",
                            evidence=f"source_line={src}; sink_line={getattr(node, 'lineno', fn.lineno)}",
                        )
                    )
    return facts


def _javascript_facts(relpath: str, source: str) -> list[SemanticFact]:
    facts: list[SemanticFact] = []
    tainted_vars: set[str] = set()
    source_lines: dict[str, int] = {}
    assignment_re = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+)")

    for lineno, line in enumerate(source.splitlines(), start=1):
        stripped = line.strip()
        if _JS_SOURCE_RE.search(line):
            facts.append(SemanticFact(file=relpath, kind=SemanticFactKind.SOURCE, line=lineno, symbol="request-input", evidence=stripped[:240]))
        if _JS_SINK_RE.search(line):
            facts.append(SemanticFact(file=relpath, kind=SemanticFactKind.SINK, line=lineno, symbol="dynamic-sensitive-sink", evidence=stripped[:240]))
        if _JS_SANITIZER_RE.search(line):
            facts.append(SemanticFact(file=relpath, kind=SemanticFactKind.SANITIZER, line=lineno, symbol="sanitizer", evidence=stripped[:240]))
        if _JS_ROUTE_RE.search(line):
            facts.append(SemanticFact(file=relpath, kind=SemanticFactKind.ROUTE, line=lineno, symbol="http-route", evidence=stripped[:240]))
        if _JS_MIDDLEWARE_RE.search(line):
            facts.append(SemanticFact(file=relpath, kind=SemanticFactKind.MIDDLEWARE, line=lineno, symbol="application_middleware_stack", evidence=stripped[:240]))

        match = assignment_re.search(line)
        if match:
            var, rhs = match.groups()
            if (
                _JS_SOURCE_RE.search(rhs)
                or any(re.search(rf"\b{re.escape(v)}\b", rhs) for v in tainted_vars)
            ) and not _JS_SANITIZER_RE.search(rhs):
                tainted_vars.add(var)
                source_lines[var] = lineno
        if _JS_SINK_RE.search(line):
            hits = sorted(v for v in tainted_vars if re.search(rf"\b{re.escape(v)}\b", line))
            if hits:
                facts.append(
                    SemanticFact(
                        file=relpath,
                        kind=SemanticFactKind.TAINT_PATH,
                        line=lineno,
                        symbol=f"{','.join(hits)}->sink",
                        evidence=f"source_line={min(source_lines[v] for v in hits)}; sink_line={lineno}",
                    )
                )
    return facts


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        return _call_name(node.func)
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _safe_unparse(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _fact(relpath: str, kind: SemanticFactKind, lineno: int, symbol: str, lines: list[str]) -> SemanticFact:
    evidence = lines[lineno - 1].strip()[:240] if 0 < lineno <= len(lines) else symbol
    return SemanticFact(file=relpath, kind=kind, line=max(1, lineno), symbol=symbol, evidence=evidence)


def _dedupe_facts(facts: Iterable[SemanticFact]) -> list[SemanticFact]:
    seen: set[tuple[str, str, int, str, str]] = set()
    out: list[SemanticFact] = []
    for fact in facts:
        key = (fact.file, fact.kind.value, fact.line, fact.symbol, fact.evidence)
        if key not in seen:
            seen.add(key)
            out.append(fact)
    return sorted(out, key=lambda f: (f.file, f.line, f.kind.value, f.symbol))


def _merge_file_edges(edges: Iterable[Edge]) -> list[Edge]:
    merged: dict[tuple[str, str], tuple[set[EdgeKind], set[str]]] = {}
    for edge in edges:
        kinds, evidence = merged.setdefault((edge.source, edge.target), (set(), set()))
        kinds.update(edge.kinds)
        evidence.update(edge.evidence)
    return [
        Edge(
            source=source,
            target=target,
            kinds=tuple(sorted(kinds, key=str)),
            evidence=tuple(sorted(evidence)),
        )
        for (source, target), (kinds, evidence) in sorted(merged.items())
    ]


__all__ = [
    "enrich_hybrid_edges",
    "extract_semantic_facts",
    "load_external_semantic_edges",
]
