"""Higiene del repositorio: artefactos locales ignorados y badge de CI real."""

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CI_BADGE = (
    "[![CI](https://github.com/juaanmgg/AI-SOC-log-analyzer/actions/workflows/ci.yml/badge.svg)]"
    "(https://github.com/juaanmgg/AI-SOC-log-analyzer/actions/workflows/ci.yml)"
)


@pytest.mark.parametrize(
    "path",
    [
        "threat_intel.db",
        "threat_intel.db-wal",
        "threat_intel.db-shm",
        "data/threat_intel.db",
        "whitelist.txt",
        ".env",
        "venv/bin/python",
        ".venv/bin/python",
    ],
)
def test_local_artifacts_are_git_ignored(path: str) -> None:
    result = subprocess.run(
        ["git", "check-ignore", "--no-index", "-q", path],
        cwd=ROOT,
        check=False,
        shell=False,
    )
    assert result.returncode == 0, f"{path} no está ignorado por .gitignore"


def test_example_whitelist_is_not_ignored() -> None:
    result = subprocess.run(
        ["git", "check-ignore", "--no-index", "-q", "whitelist.example.txt"],
        cwd=ROOT,
        check=False,
        shell=False,
    )
    assert result.returncode == 1


def test_readme_uses_real_ci_badge() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert CI_BADGE in readme
    assert "badge/build-passing" not in readme


def test_no_tracked_file_matches_gitignore() -> None:
    result = subprocess.run(
        ["git", "ls-files", "--cached", "--ignored", "--exclude-standard"],
        cwd=ROOT,
        check=True,
        shell=False,
        capture_output=True,
        text=True,
    )
    assert result.stdout.splitlines() == []
