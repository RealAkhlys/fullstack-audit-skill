"""Tests for scripts/package_skill.py."""

import importlib.util
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "package_skill", ROOT / "scripts" / "package_skill.py"
)
package_skill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package_skill)


def make_skill(tmp_path):
    skill_dir = tmp_path / "fullstack-audit"
    (skill_dir / "scripts").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        '---\nname: fullstack-audit\ndescription: "Audits."\n---\n',
        encoding="utf-8",
    )
    (skill_dir / "scripts" / "recon.py").write_text("print(1)\n", encoding="utf-8")
    # Things that must not ship.
    evals = skill_dir / "evals" / "case" / "files" / "app"
    evals.mkdir(parents=True)
    (evals / "server.js").write_text("console.log(1);\n", encoding="utf-8")
    cache = skill_dir / "scripts" / "__pycache__"
    cache.mkdir()
    (cache / "recon.cpython-312.pyc").write_bytes(b"\x00\x01")
    (skill_dir / ".DS_Store").write_bytes(b"\x00")
    (skill_dir / "Thumbs.db").write_bytes(b"\x00")
    return skill_dir


def test_build_packages_only_the_skill(tmp_path):
    skill_dir = make_skill(tmp_path)
    out = tmp_path / "dist" / "fullstack-audit.skill"
    names = package_skill.build(skill_dir, out)
    assert names == [
        "fullstack-audit/SKILL.md",
        "fullstack-audit/scripts/recon.py",
    ]
    with zipfile.ZipFile(out) as archive:
        assert archive.namelist() == names
        assert archive.read("fullstack-audit/scripts/recon.py") == b"print(1)\n"


def test_build_is_reproducible(tmp_path):
    skill_dir = make_skill(tmp_path)
    first = tmp_path / "one.skill"
    second = tmp_path / "two.skill"
    package_skill.build(skill_dir, first)
    package_skill.build(skill_dir, second)
    assert first.read_bytes() == second.read_bytes()


def test_build_refuses_a_folder_without_skill_md(tmp_path):
    empty = tmp_path / "fullstack-audit"
    empty.mkdir()
    try:
        package_skill.build(empty, tmp_path / "out.skill")
    except SystemExit:
        pass
    else:
        raise AssertionError("expected SystemExit for a missing SKILL.md")


def test_scripts_are_executable_in_the_package(tmp_path):
    skill_dir = make_skill(tmp_path)
    out = tmp_path / "out.skill"
    package_skill.build(skill_dir, out)
    with zipfile.ZipFile(out) as archive:
        modes = {i.filename: i.external_attr >> 16 for i in archive.infolist()}
    assert modes["fullstack-audit/scripts/recon.py"] == 0o755
    assert modes["fullstack-audit/SKILL.md"] == 0o644


def test_build_refuses_output_inside_the_skill_folder(tmp_path):
    skill_dir = make_skill(tmp_path)
    try:
        package_skill.build(skill_dir, skill_dir / "out.skill")
    except SystemExit:
        pass
    else:
        raise AssertionError("expected SystemExit for output inside the skill")


def test_main_rejects_extra_arguments(capsys):
    assert package_skill.main(["one.skill", "two.skill"]) == 2
    assert "usage:" in capsys.readouterr().err


def test_build_refuses_existing_directory_as_output(tmp_path):
    skill_dir = make_skill(tmp_path)
    out_dir = tmp_path / "existing.skill"
    out_dir.mkdir()
    sentinel = out_dir / "keep.txt"
    sentinel.write_text("sentinel", encoding="utf-8")

    with pytest.raises(SystemExit) as exc_info:
        package_skill.build(skill_dir, out_dir)

    message = str(exc_info.value).lower()
    assert "directory" in message or str(out_dir).lower() in message
    assert out_dir.is_dir()
    assert sentinel.read_text(encoding="utf-8") == "sentinel"
