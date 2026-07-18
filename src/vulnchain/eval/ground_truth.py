"""Loader pour les YAML ground truth annotés (Story S13.2).

Lit les fichiers ``data/ctf_projects/_ground_truth/<name>.yaml`` produits par
S13.1/S13.3 et expose des fonctions de matching d'une détection
:class:`UniformDetection` vers son entrée de ground truth, avec tolérance
sur la dérive de ligne et support des annotations sans ligne précise
(``line: null`` pour les patterns structurels).

Schéma YAML attendu :

.. code-block:: yaml

    project: vulpy
    source_url: https://github.com/fportantier/vulpy
    commit_sha: 5249cc8b05a1c37f6b2f757b1cf16a509c327122
    license_note: "..."
    description: "..."
    vulnerabilities:
      - file: bad/mod_user.py
        line: 42                       # ou null pour pattern structurel
        cwe_id: CWE-89
        cwe_name: "SQL Injection"
        severity: critical
        description: "..."
        expected_in_baseline: true
        expected_in_propagated: true
        expected_propagation_status: PROPAGATED  # ou null
        propagation_notes: "..."
        source: "https://..."

Le module est volontairement pur (aucun I/O en dehors de la lecture YAML),
afin de pouvoir être testé sans clone réel via des YAML inline.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..datasets.schema import UniformDetection

_CWE_PATTERN = re.compile(r"^CWE-(?:\d+|NONE)$")
_SHA_PATTERN = re.compile(r"^[0-9a-f]{7,40}$")


class VulnerabilityAnnotation(BaseModel):
    """Une vulnérabilité ground truth annotée manuellement."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    file: str = Field(min_length=1)
    line: int | None = Field(default=None, ge=1)
    cwe_id: str
    cwe_name: str = Field(min_length=1)
    severity: Literal["critical", "high", "medium", "low"]
    description: str = Field(default="")
    expected_in_baseline: bool = True
    expected_in_propagated: bool = True
    expected_propagation_status: (
        Literal["PROPAGATED", "NEUTRALIZED", "AMPLIFIED"] | None
    ) = None
    propagation_notes: str = Field(default="")
    source: str | None = None

    @field_validator("cwe_id")
    @classmethod
    def _check_cwe_id(cls, v: str) -> str:
        if not _CWE_PATTERN.match(v):
            raise ValueError(f"cwe_id must match '^CWE-(\\d+|NONE)$'; got {v!r}")
        return v


class ProjectGroundTruth(BaseModel):
    """Ground truth d'un projet entier (mappé sur un YAML)."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    project: str = Field(min_length=1)
    source_url: str = Field(min_length=1)
    commit_sha: str
    license_note: str = Field(default="")
    description: str = Field(default="")
    vulnerabilities: list[VulnerabilityAnnotation] = Field(min_length=1)

    @field_validator("commit_sha")
    @classmethod
    def _check_sha(cls, v: str) -> str:
        if not _SHA_PATTERN.match(v):
            raise ValueError(
                f"commit_sha must be 7-40 lowercase hex chars; got {v!r}"
            )
        return v


# ---------------------------------------------------------------------------
# Loaders
# ---------------------------------------------------------------------------


def load_project_ground_truth(yaml_path: Path | str) -> ProjectGroundTruth:
    """Charge un YAML ground truth en :class:`ProjectGroundTruth`.

    Lève ``FileNotFoundError`` si absent et ``ValidationError`` si le schéma
    n'est pas respecté.
    """
    path = Path(yaml_path)
    if not path.exists():
        raise FileNotFoundError(f"ground truth YAML not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        raise ValueError(f"empty YAML: {path}")
    return ProjectGroundTruth.model_validate(raw)


def load_all_ground_truths(
    dir_path: Path | str = Path("data/ctf_projects/_ground_truth"),
) -> dict[str, ProjectGroundTruth]:
    """Charge tous les ``*.yaml`` d'un dossier en dict indexé par ``project``.

    Les fichiers commençant par ``_`` ou nommés ``README.*`` sont ignorés.
    """
    dir_p = Path(dir_path)
    out: dict[str, ProjectGroundTruth] = {}
    for yaml_file in sorted(dir_p.glob("*.yaml")):
        if yaml_file.name.startswith("_") or yaml_file.stem.lower() == "readme":
            continue
        gt = load_project_ground_truth(yaml_file)
        out[gt.project] = gt
    return out


# ---------------------------------------------------------------------------
# Matching (le cœur du module)
# ---------------------------------------------------------------------------


_TruthKey = tuple[str, int | None, str]


def truth_keys(gt: ProjectGroundTruth) -> set[_TruthKey]:
    """Ensemble des clés de truth : ``(file, line, cwe_id)`` (line peut être None)."""
    return {(v.file, v.line, v.cwe_id) for v in gt.vulnerabilities}


def _normalize_file_path(file_path: str, project_root: Path | str | None) -> str:
    """Convertit un chemin de détection en chemin relatif au project_root.

    Les baselines (Bandit, Semgrep, ESLint, LLM, VulnChain) émettent
    ``file_path`` comme le chemin que voit le subprocess — souvent absolu ou
    relatif au CWD du script appelant. Les YAML ground truth, eux, sont
    relatifs à la racine du projet (ex : ``dsvw.py``, ``bad/mod_user.py``).
    Cette fonction harmonise les deux côtés.

    Si ``project_root`` est ``None``, le chemin est retourné inchangé.
    """
    if project_root is None:
        return file_path
    root = Path(project_root).resolve()
    try:
        p = Path(file_path).resolve()
        if p.is_relative_to(root):
            return str(p.relative_to(root))
    except (OSError, ValueError):
        pass
    return file_path


def match_detection(
    det: UniformDetection,
    gt: ProjectGroundTruth,
    *,
    project_root: Path | str | None = None,
    tolerate_line_drift: int = 5,
    code_lines_by_file: dict[str, int] | None = None,
    big_file_threshold: int = 200,
) -> VulnerabilityAnnotation | None:
    """Tente d'apparier une détection à une entrée de ground truth.

    Règles :
    - Le ``det.file_path`` (normalisé via ``project_root`` si fourni) doit
      correspondre exactement à ``v.file``.
    - Le ``det.cwe_id`` doit correspondre exactement à ``v.cwe_id``.
    - Si ``v.line is None``, la ligne du detection est ignorée (pattern
      structurel).
    - Sinon, ``|det.line_start - v.line| ≤ tolerate_line_drift``.

    ``project_root`` permet de normaliser un ``file_path`` absolu ou
    relatif-au-CWD en chemin relatif à la racine du projet (convention des
    YAML). Si ``None`` (défaut), aucune normalisation : utile quand les
    détections sont déjà alignées.

    Politique S14.9 (fallback file+CWE pour gros fichiers) — si :

    1. La passe stricte ci-dessus n'a rien matché, ET
    2. ``code_lines_by_file`` est fourni avec un mapping pour ``det_file``, ET
    3. Le fichier compte plus de ``big_file_threshold`` lignes, ET
    4. ``det.line_start <= 1`` (le LLM a probablement défauté faute de pouvoir
       pointer la ligne exacte),

    alors on accepte un match (file, CWE) sans contrainte de ligne. Ce
    fallback s'applique uniformément à toutes les méthodes (C1, C2, C3,
    VulnChain) : il reflète une limite générique des LLM face aux fichiers
    longs, pas une faveur faite à un système. Documenté dans la story
    S14.9.
    """
    det_file = _normalize_file_path(det.file_path, project_root)
    for v in gt.vulnerabilities:
        if v.file != det_file:
            continue
        if v.cwe_id != det.cwe_id:
            continue
        if v.line is None:
            return v
        if abs(v.line - det.line_start) <= tolerate_line_drift:
            return v

    if (
        code_lines_by_file is not None
        and det.line_start <= 1
        and code_lines_by_file.get(det_file, 0) > big_file_threshold
    ):
        for v in gt.vulnerabilities:
            if v.file == det_file and v.cwe_id == det.cwe_id:
                return v
    return None


def predicted_keys_against_gt(
    detections: Iterable[UniformDetection],
    gt: ProjectGroundTruth,
    *,
    project_root: Path | str | None = None,
    tolerate_line_drift: int = 5,
    code_lines_by_file: dict[str, int] | None = None,
    big_file_threshold: int = 200,
) -> set[_TruthKey]:
    """Construit les clés de prédiction normalisées sur l'espace de truth.

    Pour chaque détection :
    - Si elle matche une entrée de truth, sa clé devient la clé de cette
      entrée — toutes les détections qui matchent la même entrée collapsent
      donc sur une seule clé (sémantique d'ensemble).
    - Sinon, la clé est ``(file_normalisé, line_start, cwe_id)`` brute — par
      construction disjointe de ``truth_keys(gt)``, donc un FP.

    ``project_root`` permet de normaliser les chemins (voir
    :func:`match_detection`). L'ensemble retourné peut être directement
    intersecté avec ``truth_keys(gt)`` pour calculer TP, ou différencié pour
    les FP.
    """
    keys: set[_TruthKey] = set()
    for det in detections:
        matched = match_detection(
            det,
            gt,
            project_root=project_root,
            tolerate_line_drift=tolerate_line_drift,
            code_lines_by_file=code_lines_by_file,
            big_file_threshold=big_file_threshold,
        )
        if matched is not None:
            keys.add((matched.file, matched.line, matched.cwe_id))
        else:
            det_file = _normalize_file_path(det.file_path, project_root)
            keys.add((det_file, det.line_start, det.cwe_id))
    return keys


__all__ = [
    "ProjectGroundTruth",
    "VulnerabilityAnnotation",
    "load_all_ground_truths",
    "load_project_ground_truth",
    "match_detection",
    "predicted_keys_against_gt",
    "truth_keys",
]
