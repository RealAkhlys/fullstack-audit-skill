"""Each file-level recon rule must report the line that triggered it.

FILE_RULES used to share one locator regex, so a hit pointed at the first line that matched
a token of *any* rule: a fetch( above an uncleaned listener, or <html above a <head that
lacks a viewport tag, produced the wrong line number and the wrong snippet.
"""

import json
import subprocess
import sys
from pathlib import Path

RECON = Path(__file__).resolve().parents[1] / "fullstack-audit" / "scripts" / "recon.py"


def scan(tmp_path: Path, name: str, source: str, newline: str = "\n") -> dict:
    """Write one file, run recon on it and return {rule id: (line number, snippet)}."""
    (tmp_path / name).write_bytes(source.replace("\n", newline).encode("utf-8"))
    report_path = tmp_path / "report.json"
    proc = subprocess.run(
        [sys.executable, str(RECON), str(tmp_path), "--json", str(report_path)],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    hotspots = json.loads(report_path.read_text(encoding="utf-8"))["hotspots"]
    found = {}
    for rule_id, rule in hotspots.items():
        if rule_id.startswith("fe-"):
            assert len(rule["hits"]) == 1, (rule_id, rule["hits"])
            hit = rule["hits"][0]
            filename, lineno = hit["loc"].rsplit(":", 1)
            assert filename == name
            found[rule_id] = (int(lineno), hit["line"])
    return found


def test_listener_is_reported_at_addeventlistener_not_at_an_earlier_fetch(tmp_path):
    found = scan(tmp_path, "App.jsx", (
        "const data = fetch('/api/items');\n"
        "import { useEffect } from 'react';\n"
        "export default function App() {\n"
        "  useEffect(() => {\n"
        "    window.addEventListener('resize', onResize);\n"
        "  }, []);\n"
        "}\n"
    ))
    assert found["fe-listener-no-cleanup"] == (5, "window.addEventListener('resize', onResize);")
    assert found["fe-fetch-no-error-handling"] == (1, "const data = fetch('/api/items');")


def test_listener_is_reported_at_addeventlistener_not_at_an_earlier_axios_call(tmp_path):
    found = scan(tmp_path, "Widget.tsx", (
        "axios.get('/api/widgets');\n"
        "onMounted(() => {\n"
        "  document.addEventListener('keydown', onKey);\n"
        "});\n"
    ))
    assert found["fe-listener-no-cleanup"] == (3, "document.addEventListener('keydown', onKey);")
    assert found["fe-fetch-no-error-handling"] == (1, "axios.get('/api/widgets');")


def test_listener_in_the_lifecycle_hook_wins_over_one_outside_it(tmp_path):
    found = scan(tmp_path, "Panel.jsx", (
        "window.addEventListener('online', sync);\n"
        "export default function Panel() {\n"
        "  useEffect(() => {\n"
        "    window.addEventListener('resize', onResize);\n"
        "  }, []);\n"
        "}\n"
    ))
    assert found["fe-listener-no-cleanup"] == (4, "window.addEventListener('resize', onResize);")


def test_interval_is_reported_at_setinterval_not_at_an_earlier_fetch(tmp_path):
    found = scan(tmp_path, "Clock.jsx", (
        "const first = fetch('/api/time');\n"
        "export default function Clock() {\n"
        "  useEffect(() => {\n"
        "    setInterval(tick, 1000);\n"
        "  }, []);\n"
        "}\n"
    ))
    assert found["fe-interval-no-clear"] == (4, "setInterval(tick, 1000);")
    assert found["fe-fetch-no-error-handling"] == (1, "const first = fetch('/api/time');")


def test_fetch_is_reported_at_fetch_not_at_an_earlier_listener(tmp_path):
    found = scan(tmp_path, "load.js", (
        "document.addEventListener('click', go);\n"
        "\n"
        "const response = await fetch('/api/data');\n"
    ))
    assert found == {"fe-fetch-no-error-handling": (3, "const response = await fetch('/api/data');")}


def test_missing_viewport_is_reported_at_head_not_at_an_earlier_html_tag(tmp_path):
    found = scan(tmp_path, "page.html", (
        "<!doctype html>\n"
        "<html lang='en'>\n"
        "<head>\n"
        "  <title>Home</title>\n"
        "</head>\n"
        "<body></body>\n"
        "</html>\n"
    ))
    assert found == {"fe-no-viewport-meta": (3, "<head>")}


def test_missing_lang_and_viewport_each_point_at_their_own_tag(tmp_path):
    found = scan(tmp_path, "index.html", (
        "<!doctype html>\n"
        "<HTML>\n"
        "<HEAD>\n"
        "  <title>Home</title>\n"
        "</HEAD>\n"
        "</HTML>\n"
    ))
    assert found == {
        "fe-no-lang": (2, "<HTML>"),
        "fe-no-viewport-meta": (3, "<HEAD>"),
    }


def test_line_numbers_are_right_in_files_with_windows_line_endings(tmp_path):
    found = scan(tmp_path, "crlf.html", (
        "<!doctype html>\n"
        "<html>\n"
        "<head>\n"
        "</head>\n"
        "</html>\n"
    ), newline="\r\n")
    assert found == {"fe-no-lang": (2, "<html>"), "fe-no-viewport-meta": (3, "<head>")}


def test_line_number_and_snippet_agree_when_a_form_feed_splits_a_line(tmp_path):
    # str.splitlines() (which supplies the snippet) breaks on a form feed too, so counting
    # only "\n" would report line 2 here and show an empty snippet.
    found = scan(tmp_path, "legacy.js", "// header\x0c\nconst r = fetch('/api');\n")
    assert found == {"fe-fetch-no-error-handling": (3, "const r = fetch('/api');")}
