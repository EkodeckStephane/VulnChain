"""Tests S14.4 — compute_propagation_paths tolère les chemins absolus.

Régression : avant S14.4, le Propagator agent émettait des chemins absolus
dans ``inherited.source_file`` et ``propagation_path``. Or
``compute_propagation_paths`` cherche dans ``project_graph.projection`` qui
indexe les chemins **relatifs**. La condition ``f_src not in projection``
était systématiquement vraie → fallback length-1 → toute propagation
inter-fichiers invisible.

Ces tests verrouillent le comportement souhaité après normalisation.
"""

from __future__ import annotations

from pathlib import Path

from vulnchain.agents.consolidation import (
    FlatVuln,
    VulnCluster,
    _normalize_path,
    compute_propagation_paths,
)
from vulnchain.agents.models import Severity, Vulnerability
from vulnchain.parser.models import (
    Edge,
    FileNode,
    Language,
    ProjectGraph,
)


def _file_node(rel: str) -> FileNode:
    return FileNode(
        path=Path("/abs/root") / rel,
        relative_path=rel,
        language=Language.PYTHON,
        size_bytes=10,
        sha256="a" * 64,
    )


def _vuln(line: int = 10, cwe: str = "CWE-89") -> Vulnerability:
    return Vulnerability(
        cwe_id=cwe,
        cwe_name="SQLi",
        severity=Severity.HIGH,
        line=line,
        description="x" * 30,
        code_snippet="snippet",
        confidence=0.9,
    )


def test_normalize_path_returns_relative_when_inside_root(tmp_path):
    p = tmp_path / "src" / "module.py"
    p.parent.mkdir(parents=True)
    p.write_text("x")
    assert _normalize_path(str(p), tmp_path) == "src/module.py"


def test_normalize_path_keeps_relative_input(tmp_path):
    assert _normalize_path("src/module.py", tmp_path) == "src/module.py"


def test_normalize_path_returns_input_when_outside_root(tmp_path):
    # An absolute path outside the project root is returned verbatim — we
    # do not invent a relative path.
    assert _normalize_path("/elsewhere/file.py", tmp_path) == "/elsewhere/file.py"


def test_compute_paths_with_absolute_source_finds_propagation():
    """Bug pré-S14.4 : cluster.source_file = absolu → fallback length-1 garanti.
    Après S14.4 : la fonction doit normaliser et trouver le chemin réel.
    """
    api = _file_node("api.py")
    db = _file_node("db.py")
    project_root = Path("/abs/root")
    graph = ProjectGraph(
        root=project_root,
        files=[api, db],
        nodes=[api, db],
        edges=[Edge(source="api.py", target="db.py")],  # api imports db
        topo_order=["db.py", "api.py"],
        cycles=[],
        unresolved=[],
        projection={"api.py": "api.py", "db.py": "db.py"},
    )

    # Cluster avec source_file ABSOLU (cas reproduit par le Propagator)
    fv = FlatVuln(
        vulnerability=_vuln(),
        source_file="/abs/root/db.py",
        observed_in_file="/abs/root/api.py",
        status=None,
    )
    cluster = VulnCluster(
        representative=_vuln(),
        source_file="/abs/root/db.py",  # ← chemin absolu, comme en prod
        cwe_id="CWE-89",
        members=(fv,),
        observed_in_files=frozenset({"/abs/root/db.py", "/abs/root/api.py"}),
        statuses=frozenset(),
    )

    paths = compute_propagation_paths(cluster, graph)
    # Avant S14.4 : (("db.py",),) = fallback length-1 même si propagation réelle.
    # Après S14.4 : au moins un chemin de longueur ≥ 2.
    assert any(len(p) >= 2 for p in paths), (
        f"Aucun chemin de propagation inter-fichiers trouvé : {paths}. "
        "Le bug S14.4 (normalisation des chemins absolus) n'est pas corrigé."
    )
    # Vérifier que les éléments sont relatifs.
    for path in paths:
        for step in path:
            assert not step.startswith("/abs/root"), (
                f"Chemin contient encore un préfixe absolu : {step}"
            )


def test_compute_paths_with_relative_source_unchanged():
    """Le cas où la source est déjà relative doit continuer à marcher."""
    api = _file_node("api.py")
    db = _file_node("db.py")
    graph = ProjectGraph(
        root=Path("/abs/root"),
        files=[api, db],
        nodes=[api, db],
        edges=[Edge(source="api.py", target="db.py")],
        topo_order=["db.py", "api.py"],
        cycles=[],
        unresolved=[],
        projection={"api.py": "api.py", "db.py": "db.py"},
    )
    fv = FlatVuln(
        vulnerability=_vuln(),
        source_file="db.py",
        observed_in_file="api.py",
        status=None,
    )
    cluster = VulnCluster(
        representative=_vuln(),
        source_file="db.py",
        cwe_id="CWE-89",
        members=(fv,),
        observed_in_files=frozenset({"db.py", "api.py"}),
        statuses=frozenset(),
    )
    paths = compute_propagation_paths(cluster, graph)
    assert any(len(p) >= 2 for p in paths)
