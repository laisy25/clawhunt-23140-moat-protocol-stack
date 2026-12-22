"""Write SHA256SUMS and evidence/MANIFEST.sha256 for the Moat task package.

Usage (from the repository root):
    python scripts/make_sha256sums.py
"""

from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IGNORE_DIRS = {".git", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache", ".venv", "venv"}
IGNORE_SUFFIXES = (".pyc", ".pyo")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def iter_files() -> list[Path]:
    files: list[Path] = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in IGNORE_DIRS for part in rel.parts):
            continue
        if path.suffix in IGNORE_SUFFIXES:
            continue
        if rel.as_posix() in {"SHA256SUMS", "evidence/MANIFEST.sha256"}:
            continue
        files.append(path)
    return files


def main() -> None:
    files = iter_files()
    lines: list[str] = []
    evidence_lines: list[str] = []
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        digest = sha256_file(path)
        lines.append(f"{digest}  {rel}")
        if rel.startswith("evidence/"):
            evidence_lines.append(f"{digest}  {rel}")
    (ROOT / "SHA256SUMS").write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    (ROOT / "evidence" / "MANIFEST.sha256").write_bytes(("\n".join(evidence_lines) + "\n").encode("utf-8"))
    print(f"wrote SHA256SUMS ({len(lines)} files) and evidence/MANIFEST.sha256 ({len(evidence_lines)} files)")


if __name__ == "__main__":
    raise SystemExit(main())
