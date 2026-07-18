"""Aide à la vérification manuelle des numéros de ligne dans les YAML ground truth.

Pour chaque entrée d'un YAML `_ground_truth/<name>.yaml`, ouvre le fichier
source cloné correspondant et imprime les lignes correspondant à des
heuristiques (patterns de CWE) afin que l'auteur puisse valider manuellement
le champ `line:`.

Usage :
    python scripts/verify_ground_truth_lines.py --project dsvw
    python scripts/verify_ground_truth_lines.py --project pygoat \\
        --clone-dir data/ctf_projects/cloned

Hypothèses :
- Les projets ont été clonés via ``scripts/fetch_ctf_projects.py``
- Les YAML vivent sous ``data/ctf_projects/_ground_truth/<name>.yaml``
- Les fichiers source sont accessibles via ``<clone_dir>/<name>/<entry.file>``

Le script ne modifie PAS les YAML — il imprime des suggestions à reporter
manuellement (les heuristiques ne sont pas fiables à 100 %).
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# Heuristiques par CWE — listes de motifs regex à essayer dans le fichier source.
CWE_PATTERNS: dict[str, list[str]] = {
    "CWE-22": [r"\bopen\s*\([^)]*params\[", r"os\.path\.abspath\s*\([^)]*params\[", r"os\.path\.join\s*\([^)]*request\."],
    "CWE-78": [r"subprocess\.(Popen|run|call|check_output)\s*\([^)]*shell\s*=\s*True", r"os\.(popen|system)\s*\("],
    "CWE-79": [r"render_to_string\(", r"\|safe\b", r"mark_safe\s*\(", r"HttpResponse\s*\([^)]*request\."],
    "CWE-89": [r"cursor\.execute\s*\([^)]*\+", r"cursor\.execute\s*\(\s*['\"][^'\"]*%", r"\.objects\.raw\s*\(", r"\.extra\s*\("],
    "CWE-94": [r"\beval\s*\(", r"\bexec\s*\("],
    "CWE-284": [r"\.objects\.(get|filter)\s*\([^)]*id\s*=\s*request\."],
    "CWE-307": [r"def login", r"@ratelimit"],
    "CWE-326": [r"hashlib\.(md5|sha1)\b", r"\bmd5\s*\(", r"\bsha1\s*\("],
    "CWE-327": [r"hashlib\.(md5|sha1)\b", r"\bmd5\s*\(", r"\bsha1\s*\(", r"DES|RC4"],
    "CWE-352": [r"csrf_exempt", r"CSRF_TRUSTED"],
    "CWE-434": [r"request\.FILES", r"upload"],
    "CWE-489": [r"^DEBUG\s*=\s*True"],
    "CWE-502": [r"pickle\.loads", r"yaml\.load\s*\([^)]*Loader\s*=\s*yaml\.Loader", r"marshal\.loads"],
    "CWE-522": [r"hashlib\.(md5|sha1)\b", r"password.*=.*plain"],
    "CWE-601": [r"redirect\s*\([^)]*request\.", r"HttpResponseRedirect\s*\([^)]*request\."],
    "CWE-611": [r"XMLParser\s*\(", r"fromstring\s*\(", r"parseString\s*\(", r"lxml\.etree"],
    "CWE-639": [r"\.objects\.(get|filter)\s*\([^)]*id\s*=\s*request\."],
    "CWE-778": [r"logger\.|logging\.", r"def process_request"],
    "CWE-798": [r"^SECRET_KEY\s*=\s*['\"][^'\"]+['\"]", r"API_KEY\s*=\s*['\"]"],
    "CWE-918": [r"requests\.(get|post)\s*\([^)]*request\.", r"urllib\.request\.urlopen"],
}


def parse_yaml_entries(yaml_path: Path) -> list[dict]:
    """Parse minimal d'un YAML ground truth (sans dépendance pyyaml).

    Retourne une liste de dicts {file, line, cwe_id}. Suffisant pour la
    vérification ; les autres champs ne sont pas utilisés ici.
    """
    text = yaml_path.read_text(encoding="utf-8")
    entries: list[dict] = []
    current: dict = {}
    for line in text.splitlines():
        # Début d'une nouvelle entrée
        m_file = re.match(r"^\s*-\s*file:\s*(.+?)\s*$", line)
        if m_file:
            if current:
                entries.append(current)
            current = {"file": m_file.group(1)}
            continue
        m_line = re.match(r"^\s*line:\s*(\S+)\s*$", line)
        if m_line and current:
            v = m_line.group(1)
            current["line"] = None if v == "null" else int(v)
        m_cwe = re.match(r"^\s*cwe_id:\s*(\S+)\s*$", line)
        if m_cwe and current:
            current["cwe_id"] = m_cwe.group(1)
    if current and current.get("file") and current.get("cwe_id"):
        entries.append(current)
    return entries


def suggest_lines(source: Path, cwe_id: str) -> list[tuple[int, str]]:
    """Cherche dans `source` les lignes matchant les heuristiques de `cwe_id`."""
    patterns = CWE_PATTERNS.get(cwe_id, [])
    if not patterns or not source.exists():
        return []
    suggestions: list[tuple[int, str]] = []
    for ln, line in enumerate(source.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        for pat in patterns:
            if re.search(pat, line):
                suggestions.append((ln, line.strip()[:120]))
                break
    return suggestions


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="verify_ground_truth_lines")
    parser.add_argument(
        "--project",
        required=True,
        help="Nom du projet (dsvw, pygoat, dvpwa, vulpy, ...).",
    )
    parser.add_argument(
        "--clone-dir",
        type=Path,
        default=Path("data/ctf_projects/cloned"),
        help="Dossier des clones (défaut: data/ctf_projects/cloned).",
    )
    parser.add_argument(
        "--yaml-dir",
        type=Path,
        default=Path("data/ctf_projects/_ground_truth"),
    )
    args = parser.parse_args(argv)

    yaml_path = args.yaml_dir / f"{args.project}.yaml"
    clone_root = args.clone_dir / args.project
    if not yaml_path.exists():
        print(f"ERROR: {yaml_path} introuvable", file=sys.stderr)
        return 1
    if not clone_root.exists():
        print(
            f"ERROR: clone {clone_root} introuvable. Exécutez "
            "scripts/fetch_ctf_projects.py au préalable.",
            file=sys.stderr,
        )
        return 1

    entries = parse_yaml_entries(yaml_path)
    print(f"# Vérification ground truth : {args.project} ({len(entries)} entrées)")
    print(f"# Clone : {clone_root}\n")

    for i, entry in enumerate(entries, start=1):
        file_rel = entry.get("file", "?")
        cwe = entry.get("cwe_id", "?")
        current_line = entry.get("line")
        source = clone_root / file_rel
        print(f"## [{i:2d}] {file_rel} | {cwe} | line actuelle: {current_line}")
        if not source.exists():
            print(f"   ⚠️  fichier source absent : {source}")
            print()
            continue
        suggestions = suggest_lines(source, cwe)
        if not suggestions:
            print(f"   (aucun motif heuristique trouvé pour {cwe})")
        else:
            for ln, txt in suggestions[:5]:
                marker = " 👉" if ln == current_line else "   "
                print(f"   {marker} L{ln}: {txt}")
        print()

    return 0


if __name__ == "__main__":
    sys.exit(main())
