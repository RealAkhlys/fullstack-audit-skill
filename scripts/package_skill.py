#!/usr/bin/env python3
"""Build ``dist/fullstack-audit.skill`` from the ``fullstack-audit/`` folder.

The .skill file is a zip of the skill folder with ``evals/``,
``__pycache__/`` and OS junk files left out. Entries are sorted and
stamped with a fixed timestamp, so building twice from the same
source produces the same bytes.

Run from the repo root: ``python scripts/package_skill.py``
Optionally pass an output path: ``python scripts/package_skill.py out.skill``
"""

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = ROOT / "fullstack-audit"
DEFAULT_OUT = ROOT / "dist" / "fullstack-audit.skill"

# Zip entries cannot predate 1980; a fixed stamp keeps builds reproducible.
FIXED_DATE = (1980, 1, 1, 0, 0, 0)
JUNK_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}
JUNK_SUFFIXES = {".pyc", ".pyo"}


def is_junk(rel):
    """True for paths that should never ship in the package."""
    if rel.parts[0] == "evals" or "__pycache__" in rel.parts:
        return True
    if rel.name in JUNK_NAMES or rel.name.startswith("._"):
        return True
    return rel.suffix in JUNK_SUFFIXES


def collect_files(skill_dir=SKILL_DIR):
    """Sorted (archive name, path) pairs for everything that ships."""
    files = []
    # Sort by the POSIX relative path: sorting Path objects is
    # case-insensitive on Windows, which would order entries
    # differently there than on Linux.
    paths = [path for path in skill_dir.rglob("*") if path.is_file()]
    for path in sorted(paths, key=lambda p: p.relative_to(skill_dir).as_posix()):
        rel = path.relative_to(skill_dir)
        if is_junk(rel):
            continue
        files.append((f"{skill_dir.name}/{rel.as_posix()}", path))
    return files


def build(skill_dir=SKILL_DIR, out=DEFAULT_OUT):
    """Write the .skill zip to ``out`` and return the entry names."""
    out = Path(out)
    if not (skill_dir / "SKILL.md").is_file():
        raise SystemExit(f"no SKILL.md in {skill_dir}, nothing to package")
    # Writing the package inside the skill folder would pack a truncated
    # copy of itself (the zip is opened before entries are read).
    if out.resolve().is_relative_to(Path(skill_dir).resolve()):
        raise SystemExit(f"output {out} is inside {skill_dir}, pick a path outside it")
    if out.is_dir():
        raise SystemExit(f"output {out} is a directory, pick a file path")
    files = collect_files(skill_dir)
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for arcname, path in files:
            info = zipfile.ZipInfo(arcname, date_time=FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            # Scripts keep their exec bit; by extension, not filesystem
            # mode, so Windows and Linux builds stay byte-identical.
            mode = 0o755 if Path(arcname).suffix in {".py", ".sh", ".mjs"} else 0o644
            info.external_attr = mode << 16
            archive.writestr(info, path.read_bytes())
    return [arcname for arcname, _ in files]


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) > 1:
        print("usage: python scripts/package_skill.py [out.skill]", file=sys.stderr)
        return 2
    out = Path(argv[0]) if argv else DEFAULT_OUT
    names = build(out=out)
    print(f"wrote {out} ({len(names)} files)")
    for name in names:
        print(f"  {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
