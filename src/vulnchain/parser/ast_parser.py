"""Phase 2a — tree-sitter wrappers (spec §2a).

Tree-sitter is chosen over Python's ``ast`` module / a JS parser written in
Python because it gives us a single, fast, language-agnostic API with
identical guarantees on both Python and JavaScript:

- linear-time parsing (~1 ms per file on average code),
- robust error recovery (parsing continues past syntax errors),
- exposable node types via S-expression queries,
- maintained official grammars for both languages.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import tree_sitter_javascript as ts_javascript
import tree_sitter_python as ts_python
from tree_sitter import Language as TSLanguage
from tree_sitter import Node, Parser, Tree

from .models import Language


@lru_cache(maxsize=2)
def _ts_language(language: Language) -> TSLanguage:
    """Return the cached tree-sitter Language object for ``language``."""
    if language is Language.PYTHON:
        return TSLanguage(ts_python.language())
    if language is Language.JAVASCRIPT:
        return TSLanguage(ts_javascript.language())
    raise ValueError(f"Unsupported language: {language}")


def _parser_for(language: Language) -> Parser:
    """Build a tree-sitter Parser bound to ``language``.

    A new ``Parser`` is cheap to construct, and tree-sitter parsers are not
    thread-safe, so we do not cache them — the ``Language`` is what matters.
    """
    return Parser(_ts_language(language))


def parse_source(source: bytes, language: Language) -> Tree:
    """Parse ``source`` bytes into a tree-sitter ``Tree``.

    The bytes (not str) interface is intentional: tree-sitter operates on raw
    bytes, and using bytes directly avoids one round of utf-8 encoding.
    """
    return _parser_for(language).parse(source)


def parse_file(path: Path | str, language: Language) -> tuple[bytes, Tree]:
    """Read ``path`` and parse it; return both the bytes and the tree.

    The bytes are returned because callers that read text spans from AST
    nodes need them — node ranges are byte offsets.
    """
    with open(path, "rb") as fh:
        source = fh.read()
    return source, parse_source(source, language)


def node_text(node: Node, source: bytes) -> str:
    """Decode the source span covered by ``node`` to a UTF-8 string."""
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


__all__ = [
    "node_text",
    "parse_file",
    "parse_source",
]
