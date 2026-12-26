"""Tests for recon.py --baseline diff scanning and --fail-on-new (#82)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

RECON = Path(__file__).resolve().parent.parent / "fullstack-audit" / "scripts" / "recon.py"


def _run_recon(root: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(RECON), str(root), *extra],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def test_baseline_diff_handles_unchanged_shifted_duplicate_new_and_resolved(tmp_path: Path):
    repo = tmp_path / "app"
    repo.mkdir()
    src = repo / "app.js"
    src.write_text(
        "const a = eval(userInput);\n"
        "document.body.innerHTML = oldVal;\n",
        encoding="utf-8",
    )
    base_json = tmp_path / "base.json"
    res_base = _run_recon(repo, "--out", str(tmp_path / "base.md"), "--json", str(base_json))
    assert res_base.returncode == 0, res_base.stderr

    # Shift eval down 3 lines, duplicate eval once, remove innerHTML (resolved).
    src.write_text(
        "\n\n\n"
        "const a = eval(userInput);\n"
        "const a = eval(userInput);\n",
        encoding="utf-8",
    )
    diff_json = tmp_path / "diff.json"
    diff_md = tmp_path / "diff.md"
    diff_sarif = tmp_path / "diff.sarif"
    res_diff = _run_recon(
        repo,
        "--baseline", str(base_json),
        "--out", str(diff_md),
        "--json", str(diff_json),
        "--sarif", str(diff_sarif),
        "--fail-on-new",
    )
    assert res_diff.returncode == 1, f"expected exit 1, got {res_diff.returncode}: {res_diff.stderr}"

    data = json.loads(diff_json.read_text(encoding="utf-8"))
    summary = data["baseline"]
    assert summary["unchanged"] == 1
    assert summary["new"] == 1
    assert summary["new_non_test"] == 1
    assert summary["resolved"] == 1
    assert "## Baseline diff" in diff_md.read_text(encoding="utf-8")

    sarif = json.loads(diff_sarif.read_text(encoding="utf-8"))
    assert len(sarif["runs"][0]["results"]) == 1


def test_fail_on_new_exits_zero_when_only_shifted_existing_lead(tmp_path: Path):
    repo = tmp_path / "app"
    repo.mkdir()
    src = repo / "app.js"
    src.write_text("const a = eval(userInput);\n", encoding="utf-8")
    base_json = tmp_path / "base.json"
    assert _run_recon(repo, "--out", str(tmp_path / "b.md"), "--json", str(base_json)).returncode == 0

    src.write_text("\n\n\n\nconst a = eval(userInput);\n", encoding="utf-8")
    out_json = tmp_path / "out.json"
    res = _run_recon(
        repo,
        "--baseline", str(base_json),
        "--out", str(tmp_path / "o.md"),
        "--json", str(out_json),
        "--fail-on-new",
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["baseline"]["new"] == 0
    assert data["baseline"]["unchanged"] == 1
    assert data["hotspots"] == {}


def test_baseline_diff_tracks_rls_gap_shift_and_new_gap(tmp_path: Path):
    repo = tmp_path / "dbapp"
    repo.mkdir()
    sql = repo / "schema.sql"
    sql.write_text("create table public.orders (id int);\n", encoding="utf-8")
    base_json = tmp_path / "base.json"
    assert _run_recon(repo, "--out", str(tmp_path / "b.md"), "--json", str(base_json)).returncode == 0

    sql.write_text(
        "\n\ncreate table public.orders (id int);\n"
        "create table public.invoices (id int);\n",
        encoding="utf-8",
    )
    diff_json = tmp_path / "diff.json"
    res = _run_recon(
        repo,
        "--baseline", str(base_json),
        "--out", str(tmp_path / "d.md"),
        "--json", str(diff_json),
        "--fail-on-new",
    )
    assert res.returncode == 1, res.stderr
    data = json.loads(diff_json.read_text(encoding="utf-8"))
    assert data["baseline"]["unchanged"] == 1
    assert data["baseline"]["new"] == 1
    assert len(data["rls_gaps"]) == 1
    assert "invoices" in data["rls_gaps"][0]


def test_invalid_baseline_and_missing_flag_exit_two(tmp_path: Path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "index.js").write_text("console.log('ok');\n", encoding="utf-8")

    # --fail-on-new without --baseline
    assert _run_recon(repo, "--fail-on-new").returncode == 2

    # Missing file
    assert _run_recon(repo, "--baseline", str(tmp_path / "missing.json")).returncode == 2

    # Incompatible schema_version
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema_version": "9.9", "hotspots": {}}), encoding="utf-8")
    res = _run_recon(repo, "--baseline", str(bad))
    assert res.returncode == 2
    assert "incompatible" in res.stderr.lower()


def test_without_baseline_json_omits_baseline_key(tmp_path: Path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "index.js").write_text("console.log('ok');\n", encoding="utf-8")
    out_json = tmp_path / "out.json"
    assert _run_recon(repo, "--out", str(tmp_path / "o.md"), "--json", str(out_json)).returncode == 0
    assert "baseline" not in json.loads(out_json.read_text(encoding="utf-8"))
