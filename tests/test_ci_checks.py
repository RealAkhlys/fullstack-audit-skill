"""Tests for scripts/ci_checks.py (frontmatter and .skill sync)."""

import importlib.util
import json
import subprocess
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "ci_checks", ROOT / "scripts" / "ci_checks.py"
)
ci_checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci_checks)

spec2 = importlib.util.spec_from_file_location(
    "package_skill", ROOT / "scripts" / "package_skill.py"
)
package_skill = importlib.util.module_from_spec(spec2)
spec2.loader.exec_module(package_skill)


def make_skill(tmp_path, name="fullstack-audit", description="Audits web apps."):
    skill_dir = tmp_path / "fullstack-audit"
    (skill_dir / "references").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        f'---\nname: {name}\ndescription: "{description}"\n---\n\n# Skill\n',
        encoding="utf-8",
    )
    (skill_dir / "references" / "notes.md").write_text("notes\n", encoding="utf-8")
    evals = skill_dir / "evals" / "case" / "files" / "app"
    evals.mkdir(parents=True)
    (evals / "server.js").write_text("console.log(1);\n", encoding="utf-8")
    return skill_dir


def pack(skill_dir, skill_file, mutate=None):
    files = ci_checks.source_files(skill_dir)
    if mutate:
        files = mutate(files)
    with zipfile.ZipFile(skill_file, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return skill_file


def test_frontmatter_ok(tmp_path):
    assert ci_checks.check_frontmatter(make_skill(tmp_path)) == []


def test_frontmatter_name_must_match_folder(tmp_path):
    problems = ci_checks.check_frontmatter(make_skill(tmp_path, name="other"))
    assert any("does not match folder" in p for p in problems)


def test_frontmatter_description_length(tmp_path):
    skill_dir = make_skill(tmp_path, description="x" * 1024)
    problems = ci_checks.check_frontmatter(skill_dir)
    assert any("under 1024" in p for p in problems)


def test_frontmatter_missing(tmp_path):
    skill_dir = tmp_path / "fullstack-audit"
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text("# no frontmatter\n", encoding="utf-8")
    problems = ci_checks.check_frontmatter(skill_dir)
    assert any("no name" in p for p in problems)
    assert any("no description" in p for p in problems)


def test_skill_sync_ok_and_evals_excluded(tmp_path):
    skill_dir = make_skill(tmp_path)
    skill_file = pack(skill_dir, tmp_path / "fullstack-audit.skill")
    assert ci_checks.check_skill_sync(skill_dir, skill_file) == []
    with zipfile.ZipFile(skill_file) as archive:
        assert not any("evals" in name for name in archive.namelist())


def test_skill_sync_catches_unrepackaged_edit(tmp_path):
    skill_dir = make_skill(tmp_path)
    skill_file = pack(skill_dir, tmp_path / "fullstack-audit.skill")
    (skill_dir / "SKILL.md").write_text(
        '---\nname: fullstack-audit\ndescription: "Changed."\n---\n',
        encoding="utf-8",
    )
    problems = ci_checks.check_skill_sync(skill_dir, skill_file)
    assert any("SKILL.md differs" in p for p in problems)


def test_skill_sync_catches_missing_and_extra_files(tmp_path):
    skill_dir = make_skill(tmp_path)

    def mutate(files):
        files.pop("fullstack-audit/references/notes.md")
        files["fullstack-audit/stale.md"] = b"old\n"
        return files

    skill_file = pack(skill_dir, tmp_path / "fullstack-audit.skill", mutate)
    problems = ci_checks.check_skill_sync(skill_dir, skill_file)
    assert any("notes.md is in" in p for p in problems)
    assert any("stale.md is in the .skill" in p for p in problems)


def test_eval_apps_found(tmp_path):
    skill_dir = make_skill(tmp_path)
    assert [p.name for p in ci_checks.eval_apps(skill_dir)] == ["app"]


def test_skill_sync_ignores_os_junk(tmp_path):
    skill_dir = make_skill(tmp_path)
    skill_file = pack(skill_dir, tmp_path / "fullstack-audit.skill")
    (skill_dir / ".DS_Store").write_bytes(b"\x00")
    (skill_dir / "Thumbs.db").write_bytes(b"\x00")
    (skill_dir / "references" / "notes.pyc").write_bytes(b"\x00")
    assert ci_checks.check_skill_sync(skill_dir, skill_file) == []


def test_skill_sync_catches_duplicate_entries(tmp_path):
    skill_dir = make_skill(tmp_path)
    skill_file = tmp_path / "fullstack-audit.skill"
    files = ci_checks.source_files(skill_dir)
    with zipfile.ZipFile(skill_file, "w") as archive:
        # Stale copy first, fresh copy second: a plain dict read would
        # only see the fresh one and pass.
        archive.writestr("fullstack-audit/SKILL.md", b"stale\n")
        for name, data in files.items():
            archive.writestr(name, data)
    problems = ci_checks.check_skill_sync(skill_dir, skill_file)
    assert any("more than once" in p for p in problems)


def test_smoke_recon_reports_timeout_instead_of_crashing(tmp_path, monkeypatch):
    skill_dir = make_skill(tmp_path)

    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=kwargs.get("timeout"))

    monkeypatch.setattr(ci_checks.subprocess, "run", hang)
    problems = ci_checks.smoke_recon(skill_dir)
    assert any("timed out" in p for p in problems)


def _make_custom_skill_dir(tmp_path, skill_md_text):
    """Create a minimal skill directory with custom SKILL.md text."""
    skill_dir = tmp_path / "fullstack-audit"
    (skill_dir / "references").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(skill_md_text, encoding="utf-8")
    (skill_dir / "references" / "notes.md").write_text("notes\n", encoding="utf-8")
    return skill_dir


def test_parse_frontmatter_folded_scalar_gt():
    """Folded block scalar '>' should fold lines with spaces and omit '>'."""
    text = (
        "---\n"
        "name: fullstack-audit\n"
        "description: >\n"
        "  This is a folded\n"
        "  multiline description\n"
        "---\n"
    )
    result = ci_checks.parse_frontmatter(text)
    desc = result.get("description", "")
    assert ">" not in desc
    assert desc == "This is a folded multiline description"


def test_parse_frontmatter_literal_scalar_pipe():
    """Literal block scalar '|' should preserve newlines and omit '|'."""
    text = (
        "---\n"
        "name: fullstack-audit\n"
        "description: |\n"
        "  line one\n"
        "  line two\n"
        "---\n"
    )
    result = ci_checks.parse_frontmatter(text)
    desc = result.get("description", "")
    assert "|" not in desc
    assert desc == "line one\nline two"


def test_parse_frontmatter_escaped_double_quotes():
    """Escaped double quotes inside a quoted description should be decoded."""
    text = r'---\nname: fullstack-audit\ndescription: "Find \"real\" bugs"\n---'
    text = text.replace(r"\n", "\n")
    assert '\\"' in text
    result = ci_checks.parse_frontmatter(text)
    assert result.get("description") == 'Find "real" bugs'


def test_parse_frontmatter_description_with_colons():
    """Description containing colons should be parsed intact."""
    text = '---\nname: fullstack-audit\ndescription: "Service: API endpoint; port 8080"\n---\n'
    result = ci_checks.parse_frontmatter(text)
    assert result.get("description") == "Service: API endpoint; port 8080"


def test_parse_frontmatter_subsequent_top_level_fields():
    """Top-level fields after a multiline description should still be parsed."""
    text = (
        "---\n"
        "name: fullstack-audit\n"
        "description: |\n"
        "  multiline content\n"
        "  second line\n"
        "author: Jane Doe\n"
        "version: 1.0\n"
        "---\n"
    )
    result = ci_checks.parse_frontmatter(text)
    assert result == {
        "name": "fullstack-audit",
        "description": "multiline content\nsecond line",
        "author": "Jane Doe",
        "version": "1.0",
    }


def test_parse_frontmatter_empty_description():
    """Empty description should parse as an empty string."""
    text = "---\nname: fullstack-audit\ndescription:\n---\n"
    result = ci_checks.parse_frontmatter(text)
    assert result.get("description") == ""


def test_parse_frontmatter_unterminated_returns_empty_dict():
    """Unterminated frontmatter must return an empty dictionary."""
    text = '---\nname: fullstack-audit\ndescription: "value"\nno closing delimiter\n'
    assert ci_checks.parse_frontmatter(text) == {}


def test_parse_frontmatter_compatible_single_line():
    """Plain single-line descriptions remain compatible."""
    text = "---\nname: fullstack-audit\ndescription: Simple single line\n---\n"
    assert ci_checks.parse_frontmatter(text) == {
        "name": "fullstack-audit",
        "description": "Simple single line",
    }


@pytest.mark.parametrize(
    ("indicator", "expected_desc"),
    [
        ("|", "First paragraph\n---\nSecond paragraph"),
        (">", "First paragraph --- Second paragraph"),
    ],
)
def test_parse_frontmatter_indented_separator_in_block_scalar(
    indicator, expected_desc
):
    """Indented '---' inside a block scalar must not terminate frontmatter."""
    text = (
        "---\n"
        "name: fullstack-audit\n"
        f"description: {indicator}\n"
        "  First paragraph\n"
        "  ---\n"
        "  Second paragraph\n"
        "author: Jane Doe\n"
        "---\n"
    )
    assert ci_checks.parse_frontmatter(text) == {
        "name": "fullstack-audit",
        "description": expected_desc,
        "author": "Jane Doe",
    }


@pytest.mark.parametrize(
    ("length", "should_pass"),
    [
        (1023, True),
        (1024, False),
    ],
)
def test_check_frontmatter_description_length_boundary(tmp_path, length, should_pass):
    """Single-line description length: 1023 passes, 1024 fails."""
    skill_dir = make_skill(tmp_path, description="x" * length)
    problems = ci_checks.check_frontmatter(skill_dir)
    if should_pass:
        assert problems == []
    else:
        assert any("1024" in p for p in problems)


@pytest.mark.parametrize(
    ("indicator", "length", "should_pass"),
    [
        (">", 1023, True),
        (">", 1024, False),
        ("|", 1023, True),
        ("|", 1024, False),
    ],
)
def test_check_frontmatter_multiline_length_boundary(
    tmp_path, indicator, length, should_pass
):
    """Multiline descriptions: 1023 parsed chars pass, 1024 fail."""
    line1 = "a" * 500
    line2 = "b" * (length - 501)
    skill_dir = _make_custom_skill_dir(
        tmp_path,
        f"---\nname: fullstack-audit\ndescription: {indicator}\n  {line1}\n  {line2}\n---\n",
    )
    problems = ci_checks.check_frontmatter(skill_dir)
    if should_pass:
        assert problems == []
    else:
        assert any("1024" in p for p in problems)


def test_source_files_agrees_with_collect_files_and_ordering(tmp_path):
    """source_files() and collect_files() agree on inclusions, exclusions, contents, and POSIX order."""
    skill_dir = tmp_path / "fullstack-audit"
    (skill_dir / "references" / "a").mkdir(parents=True)
    (skill_dir / "scripts" / "__pycache__").mkdir(parents=True)
    (skill_dir / "evals" / "case" / "files" / "app").mkdir(parents=True)

    # 'a-b.md' vs 'a/b.md' distinguishes POSIX string sort ('-' < '/') from Path tuple sort.
    (skill_dir / "SKILL.md").write_text("---\nname: fullstack-audit\n---\n", encoding="utf-8")
    (skill_dir / "references" / "a-b.md").write_text("dash\n", encoding="utf-8")
    (skill_dir / "references" / "a" / "b.md").write_text("slash\n", encoding="utf-8")
    (skill_dir / "scripts" / "recon.py").write_text("print(1)\n", encoding="utf-8")

    # Excluded files
    (skill_dir / "evals" / "case" / "files" / "app" / "server.js").write_text("x\n", encoding="utf-8")
    (skill_dir / "scripts" / "__pycache__" / "recon.cpython-312.pyc").write_bytes(b"\x00\x01")
    (skill_dir / ".DS_Store").write_bytes(b"\x00")
    (skill_dir / "Thumbs.db").write_bytes(b"\x00")
    (skill_dir / "desktop.ini").write_bytes(b"\x00")
    (skill_dir / "._SKILL.md").write_bytes(b"\x00")
    (skill_dir / "references" / "notes.pyc").write_bytes(b"\x00")
    (skill_dir / "references" / "notes.pyo").write_bytes(b"\x00")

    source = ci_checks.source_files(skill_dir)
    collected = package_skill.collect_files(skill_dir)

    expected_keys = [
        "fullstack-audit/SKILL.md",
        "fullstack-audit/references/a-b.md",
        "fullstack-audit/references/a/b.md",
        "fullstack-audit/scripts/recon.py",
    ]
    assert list(source.keys()) == expected_keys
    assert [name for name, _ in collected] == expected_keys
    assert list(source.values()) == [path.read_bytes() for _, path in collected]


def _mock_recon(monkeypatch, sarif_content, json_content=None, returncode=0, stderr=""):
    seen_cmds = []
    if json_content is None:
        json_content = json.dumps({"inventory": {"total": 2}})

    def fake_run(cmd, *args, **kwargs):
        seen_cmds.append(list(cmd))
        if "--json" in cmd:
            json_path = Path(cmd[cmd.index("--json") + 1])
            json_path.write_text(json_content, encoding="utf-8")
        if "--sarif" in cmd and sarif_content is not None:
            sarif_path = Path(cmd[cmd.index("--sarif") + 1])
            sarif_path.write_text(sarif_content, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, returncode, stdout="", stderr=stderr)

    monkeypatch.setattr(ci_checks.subprocess, "run", fake_run)
    return seen_cmds


def test_smoke_recon_valid_sarif_and_json(tmp_path, monkeypatch):
    """smoke_recon() requests SARIF 2.1.0 output and accepts a valid report."""
    skill_dir = make_skill(tmp_path)
    seen_cmds = _mock_recon(
        monkeypatch,
        sarif_content=json.dumps({"version": "2.1.0", "runs": []}),
    )
    problems = ci_checks.smoke_recon(skill_dir)
    assert problems == []
    assert any("--sarif" in cmd for cmd in seen_cmds)


@pytest.mark.parametrize(
    "sarif_content",
    [
        json.dumps({"version": "2.0.0", "runs": []}),
        json.dumps({"version": "2.1.0"}),
        json.dumps({"version": "2.1.0", "runs": {}}),
        "{not valid json",
        None,
    ],
    ids=[
        "wrong-version",
        "missing-runs",
        "invalid-runs-type",
        "malformed-json",
        "missing-file",
    ],
)
def test_smoke_recon_rejects_invalid_sarif(tmp_path, monkeypatch, sarif_content):
    """smoke_recon() flags invalid, malformed, or missing SARIF output."""
    skill_dir = make_skill(tmp_path)
    _mock_recon(monkeypatch, sarif_content=sarif_content)
    problems = ci_checks.smoke_recon(skill_dir)
    assert any("sarif" in p.lower() for p in problems)


def test_smoke_recon_preserves_json_and_failure_checks(tmp_path, monkeypatch):
    """Existing JSON inventory and subprocess failure checks still work."""
    skill_dir = make_skill(tmp_path)
    _mock_recon(
        monkeypatch,
        sarif_content=json.dumps({"version": "2.1.0", "runs": []}),
        json_content=json.dumps({"inventory": {"total": 0}}),
    )
    assert any("0 files" in p for p in ci_checks.smoke_recon(skill_dir))

    _mock_recon(
        monkeypatch,
        sarif_content=json.dumps({"version": "2.1.0", "runs": []}),
        returncode=1,
        stderr="boom",
    )
    assert any("failed" in p for p in ci_checks.smoke_recon(skill_dir))


def test_check_skill_links_valid_and_external_urls(tmp_path):
    """Valid local references, scripts, repeats, and external URLs pass."""
    skill_dir = tmp_path / "fullstack-audit"
    (skill_dir / "references" / "stacks").mkdir(parents=True)
    (skill_dir / "scripts").mkdir(parents=True)
    (skill_dir / "references" / "example.md").write_text("# Ex\n", encoding="utf-8")
    (skill_dir / "references" / "stacks" / "example.md").write_text("# Stack\n", encoding="utf-8")
    (skill_dir / "scripts" / "example.py").write_text("print(1)\n", encoding="utf-8")
    (skill_dir / "SKILL.md").write_text(
        "---\nname: fullstack-audit\ndescription: \"Ok.\"\n---\n\n"
        "Read `references/example.md` and `references/stacks/example.md`.\n"
        "Also see [example](references/example.md) and [stack](references/stacks/example.md).\n"
        "Run `python <skill-dir>/scripts/example.py` or [script](scripts/example.py).\n"
        "Ignore https://example.com/references/missing.md and http://localhost:3000/scripts/nope.py.\n",
        encoding="utf-8",
    )
    assert ci_checks.check_skill_links(skill_dir) == []


@pytest.mark.parametrize(
    ("body", "expected_missing"),
    [
        ("Read `references/missing.md`.\n", "references/missing.md"),
        ("See [stack](references/stacks/missing.md).\n", "references/stacks/missing.md"),
        ("Run `python <skill-dir>/scripts/missing.py`.\n", "scripts/missing.py"),
        (
            "Read `references/dup.md` and `references/dup.md`.\n",
            "references/dup.md",
        ),
    ],
)
def test_check_skill_links_missing_local_targets(tmp_path, body, expected_missing):
    """Missing reference or script targets are reported (deduplicated)."""
    skill_dir = tmp_path / "fullstack-audit"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        f"---\nname: fullstack-audit\ndescription: \"Ok.\"\n---\n\n{body}",
        encoding="utf-8",
    )
    problems = ci_checks.check_skill_links(skill_dir)
    assert len(problems) == 1
    assert expected_missing in problems[0]


def test_check_skill_links_missing_skill_md(tmp_path):
    """Missing SKILL.md is reported cleanly."""
    skill_dir = tmp_path / "fullstack-audit"
    skill_dir.mkdir(parents=True)
    problems = ci_checks.check_skill_links(skill_dir)
    assert any("SKILL.md" in p for p in problems)


def test_check_skill_links_ignores_placeholders_wildcards_and_dirs(tmp_path):
    """Placeholders, wildcards, directory paths, and anchors do not false-positive."""
    skill_dir = tmp_path / "fullstack-audit"
    (skill_dir / "references" / "stacks").mkdir(parents=True)
    (skill_dir / "scripts").mkdir(parents=True)
    (skill_dir / "references" / "example.md").write_text("# Ex\n", encoding="utf-8")
    (skill_dir / "SKILL.md").write_text(
        "---\nname: fullstack-audit\ndescription: \"Ok.\"\n---\n\n"
        "Create `references/stacks/<name>.md` or run `scripts/*.py`.\n"
        "Browse `references/stacks/` or [section](references/example.md#sec).\n",
        encoding="utf-8",
    )
    assert ci_checks.check_skill_links(skill_dir) == []
