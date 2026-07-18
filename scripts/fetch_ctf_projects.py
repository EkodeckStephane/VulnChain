"""
Fetch curated vulnerable projects from CTF / learning platforms.

Each project is cloned at a pinned commit SHA for reproducibility, with a
sibling `ground_truth.yaml` already bundled in the repo under
`data/ctf_projects/_ground_truth/<name>.yaml` (the fetch script copies it
into the clone).

Reference: architecture.md §2 ("projets open-source avec CVEs connues"),
§10.3 datasets, §10.7 Sprint 4.

Usage:
    python scripts/fetch_ctf_projects.py
    python scripts/fetch_ctf_projects.py --projects pygoat dvpwa
    python scripts/fetch_ctf_projects.py --dry-run
"""
from __future__ import annotations

import argparse
import json
import logging
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger("fetch_ctf_projects")


@dataclass
class CtfProject:
    """One curated CTF / learning-platform project."""

    name: str
    url: str
    commit_sha: str
    language: str
    description: str


# Projects pinned by commit SHA for reproducibility. Commits are selected
# for being stable snapshots with community writeups already available.
CTF_PROJECTS: list[CtfProject] = [
    CtfProject(
        name="pygoat",
        url="https://github.com/adeyosemanputra/pygoat.git",
        commit_sha="19d17cc8874861142b330636d068bbde54e86b85",
        language="python",
        description="Django-based OWASP Top 10 teaching platform (multi-app).",
    ),
    CtfProject(
        name="dvpwa",
        url="https://github.com/anxolerd/dvpwa.git",
        commit_sha="a1d8f89fac2e57093189853c6527c2b01fc1d9c1",
        language="python",
        description="Damn Vulnerable Python Web Application (asyncio, multi-module).",
    ),
    CtfProject(
        name="dsvw",
        url="https://github.com/stamparm/DSVW.git",
        commit_sha="7d40f4b7939c901610ed9b85724552d60e7d63fa",
        language="python",
        description="Damn Small Vulnerable Web — single-file Python with many CWEs.",
    ),
    CtfProject(
        name="vulpy",
        url="https://github.com/fportantier/vulpy.git",
        commit_sha="5249cc8b05a1c37f6b2f757b1cf16a509c327122",
        language="python",
        description="Vulpy — Flask-based teaching app with paired bad/good endpoints per CWE.",
    ),
]


def run_git(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    """Run a git subprocess, raising on failure with its stderr."""
    result = subprocess.run(
        ["git", *cmd],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(cmd)} failed ({result.returncode}):\n{result.stderr}"
        )
    return result


def current_sha(repo: Path) -> str:
    """Return the full SHA currently checked out in `repo`."""
    r = run_git(["rev-parse", "HEAD"], cwd=repo)
    return r.stdout.strip()


def clone_project(
    project: CtfProject,
    output_root: Path,
    dry_run: bool = False,
) -> dict:
    """Clone or update one project; return a stats dict."""
    dest = output_root / project.name
    stats = {
        "name": project.name,
        "url": project.url,
        "commit_sha": project.commit_sha,
        "destination": str(dest),
        "status": "pending",
    }

    if dry_run:
        stats["status"] = "dry_run"
        return stats

    if dest.exists() and (dest / ".git").exists():
        logger.info("[%s] already cloned, fetching latest...", project.name)
        try:
            run_git(["fetch", "--tags", "--depth", "1"], cwd=dest)
            # Try to checkout the pinned sha/branch/tag.
            run_git(["checkout", project.commit_sha], cwd=dest)
            stats["status"] = "updated"
            stats["resolved_sha"] = current_sha(dest)
            return stats
        except RuntimeError as exc:
            logger.warning("[%s] update failed: %s. Recloning.", project.name, exc)
            shutil.rmtree(dest)

    output_root.mkdir(parents=True, exist_ok=True)
    logger.info("[%s] cloning %s ...", project.name, project.url)
    # Full clone so the pinned sha is reachable.
    run_git(["clone", project.url, str(dest)])
    try:
        run_git(["checkout", project.commit_sha], cwd=dest)
    except RuntimeError as exc:
        logger.warning(
            "[%s] checkout %s failed: %s. Staying on default branch.",
            project.name, project.commit_sha, exc,
        )

    stats["status"] = "cloned"
    stats["resolved_sha"] = current_sha(dest)
    return stats


def copy_ground_truth(
    project: CtfProject,
    output_root: Path,
    repo_root: Path,
) -> Path | None:
    """Copy the project's ground_truth.yaml from the repo to the clone.

    The ground truth files live under `data/ctf_projects/_ground_truth/<name>.yaml`
    in the VulnChain repo (versioned) and are copied next to the clone as
    `<clone>/ground_truth.yaml` for self-contained consumption by eval scripts.
    """
    source = repo_root / "data/ctf_projects/_ground_truth" / f"{project.name}.yaml"
    if not source.exists():
        logger.warning(
            "[%s] no ground_truth.yaml found at %s — skipping.",
            project.name, source,
        )
        return None

    dest = output_root / project.name / "ground_truth.yaml"
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, dest)
    logger.info("[%s] copied ground truth to %s", project.name, dest)
    return dest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fetch_ctf_projects",
        description="Clone curated CTF/learning vulnerable projects with pinned commits.",
    )
    parser.add_argument(
        "--output",
        "--clone-dir",
        dest="output",
        type=Path,
        default=Path("data/ctf_projects/cloned"),
        help="Directory under which to clone each project (default: data/ctf_projects/cloned/).",
    )
    parser.add_argument(
        "--projects",
        nargs="+",
        default=None,
        help="Subset of project names to fetch (default: all).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).parent.parent,
        help="Root of the VulnChain repo (used to locate bundled ground_truth).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    args = build_parser().parse_args(argv)

    selected_names = set(args.projects) if args.projects else None
    results: list[dict] = []

    for project in CTF_PROJECTS:
        if selected_names and project.name not in selected_names:
            continue
        try:
            stats = clone_project(project, args.output, dry_run=args.dry_run)
            if not args.dry_run:
                copy_ground_truth(project, args.output, args.repo_root)
            results.append(stats)
        except RuntimeError as exc:
            logger.error("[%s] FAILED: %s", project.name, exc)
            results.append({
                "name": project.name,
                "status": "error",
                "error": str(exc),
            })

    print(json.dumps({"projects": results, "dry_run": args.dry_run}, indent=2))
    return 0 if all(r.get("status") != "error" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
