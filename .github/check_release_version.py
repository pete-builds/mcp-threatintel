"""Fail unless the manifest, Compose file and changelog all carry this version.

Usage: check_release_version.py <version> <image>
"""

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def mismatches(version: str, image: str, root: Path = ROOT) -> list[str]:
    problems = []
    manifest = tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"]
    if manifest != version:
        problems.append(f"pyproject.toml has {manifest}")
    compose = (root / "docker-compose.yml").read_text()
    # Keys only: a comment can name an image too.
    tags = re.findall(rf"^\s+image: {re.escape(image)}:(\S+)$", compose, re.M)
    if not tags or set(tags) != {version}:
        problems.append(f"docker-compose.yml has {tags or 'no image'}")
    headings = re.findall(r"^## (\S+) \((\S+)\)", (root / "CHANGELOG.md").read_text(), re.M)
    if not any(v == version and re.fullmatch(r"\d{4}-\d\d-\d\d", d) for v, d in headings):
        problems.append("CHANGELOG.md has no dated entry")
    return problems


if __name__ == "__main__":
    found = mismatches(sys.argv[1], sys.argv[2])
    for problem in found:
        print(f"::error::Releasing {sys.argv[1]}, but {problem}")
    sys.exit(bool(found))
