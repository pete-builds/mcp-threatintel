"""The release check must catch the drift that shipped: a Compose tag left behind."""

import runpy
import shutil
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "ghcr.io/pete-builds/mcp-threatintel"
mismatches = runpy.run_path(str(ROOT / ".github/check_release_version.py"))["mismatches"]


@pytest.fixture
def repo(tmp_path):
    for name in ("pyproject.toml", "docker-compose.yml", "CHANGELOG.md"):
        shutil.copy(ROOT / name, tmp_path)
    (tmp_path / "docker-compose.yml").write_text(
        f"services:\n  a:\n    image: {IMAGE}:9.9.9\n  b:\n    image: {IMAGE}:9.9.9\n"
    )
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "9.9.9"\n')
    (tmp_path / "CHANGELOG.md").write_text("## 9.9.9 (2026-12-24)\n")
    return tmp_path


def test_matching_versions_pass(repo):
    assert mismatches("9.9.9", IMAGE, repo) == []


@pytest.mark.parametrize(
    "name,old,new",
    [
        ("docker-compose.yml", ":9.9.9\n  b", ":9.9.8\n  b"),
        ("docker-compose.yml", "image:", "# image:"),
        ("pyproject.toml", "9.9.9", "9.9.8"),
        ("CHANGELOG.md", "2026-12-24", "unreleased"),
    ],
)
def test_any_drift_fails(repo, name, old, new):
    path = repo / name
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new))
    assert len(mismatches("9.9.9", IMAGE, repo)) == 1


def test_the_real_files_can_be_read():
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    assert not [p for p in mismatches(version, IMAGE) if "no image" in p]
