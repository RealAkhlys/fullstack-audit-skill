"""Monorepo discovery, Supabase layout, and exclusion normalization tests for recon.py.

Runs under both pytest and unittest:
    python -m pytest tests/
    python -m unittest discover -s tests
"""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
RECON_PATH = ROOT / "fullstack-audit" / "scripts" / "recon.py"

spec = importlib.util.spec_from_file_location("recon", RECON_PATH)
recon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recon)


def _write(base: Path, rel: str, content: str) -> Path:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class MonorepoDiscoveryTests(unittest.TestCase):
    def test_monorepo_stack_routes_and_nested_skips_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "apps/web/package.json", '{"dependencies": {"next": "14.2.0"}}')
            _write(root, "apps/web/src/pages/about.tsx", "export default function About() { return null; }\n")
            _write(root, "apps/web/src/pages/api/users.ts", "export default function handler(req, res) {}\n")
            _write(root, "apps/web/src/app/api/ping/route.ts", "export async function GET() { return new Response('ok'); }\n")
            _write(root, "apps/marketing/pages/index.tsx", "export default function Home() { return null; }\n")
            _write(root, "apps/marketing/pages/pricing.tsx", "export default function Pricing() { return null; }\n")
            _write(root, "apps/web/node_modules/pkg/index.js", "eval('should_never_be_scanned');\n")

            _write(root, "packages/api/package.json", '{"dependencies": {"express": "4.19.2"}}')
            _write(
                root,
                "packages/api/src/index.mjs",
                (
                    "const sqlite = await import('node:sqlite');\n"
                    "app.get('/health', (req, res) => res.json({ ok: true }));\n"
                ),
            )
            _write(root, "packages/api/.next/server.js", "eval('skipped_next_build');\n")

            _write(root, "packages/db/supabase/config.toml", "[api]\nenabled = true\n")
            _write(root, "packages/db/supabase/migrations/001_init.sql", "create table items (id int);\n")
            _write(
                root,
                "packages/db/supabase/functions/hello/index.ts",
                "Deno.serve(() => new Response('hello'));\n",
            )
            _write(root, "packages/db/supabase/functions/_shared/cors.ts", "export const corsHeaders = {};\n")

            out_md = root / "recon.md"
            out_json = root / "recon.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(RECON_PATH),
                    str(root),
                    "--out",
                    str(out_md),
                    "--json",
                    str(out_json),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

            report_md = out_md.read_text(encoding="utf-8")
            report = json.loads(out_json.read_text(encoding="utf-8"))

            techs = report["stack"]["technologies"]
            self.assertIn("Next.js", techs)
            self.assertIn("apps/web/package.json", techs["Next.js"])
            self.assertIn("Express", techs)
            self.assertIn("SQLite (node:sqlite)", techs)
            self.assertIn("packages/api/src/index.mjs", techs["SQLite (node:sqlite)"])
            self.assertIn("Supabase project config", techs)
            self.assertIn("packages/db/supabase/config.toml", techs["Supabase project config"])
            self.assertIn("Supabase migrations", techs)
            self.assertIn("packages/db/supabase/migrations/", techs["Supabase migrations"])

            pages = {(item["route"], item["file"]) for item in report["routes"]["pages"]}
            self.assertIn(("/about", "apps/web/src/pages/about.tsx"), pages)
            self.assertIn(("/", "apps/marketing/pages/index.tsx"), pages)
            self.assertIn(("/pricing", "apps/marketing/pages/pricing.tsx"), pages)
            self.assertFalse(any("pages/api" in item["file"] for item in report["routes"]["pages"]))

            backend = {(item["kind"], item["route"], item["file"].split(":")[0]) for item in report["routes"]["backend"]}
            self.assertIn(("next pages api", "/api/users", "apps/web/src/pages/api/users.ts"), backend)
            self.assertIn(("next route handler", "/api/ping", "apps/web/src/app/api/ping/route.ts"), backend)
            self.assertIn(("express/hono/koa", "/health", "packages/api/src/index.mjs"), backend)
            self.assertIn(("supabase edge function", "/functions/v1/hello", "packages/db/supabase/functions/hello/index.ts"), backend)
            self.assertFalse(any("_shared" in item["file"] for item in report["routes"]["backend"]))

            self.assertIn("node_modules", report_md)
            self.assertIn(".next", report_md)
            self.assertNotIn("skipped folders: none", report_md)
            self.assertNotIn("should_never_be_scanned", report_md)
            self.assertNotIn("skipped_next_build", report_md)

    def test_empty_nested_supabase_migrations_dir_detected_with_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "packages/svc/supabase/config.toml", "[api]\n")
            (root / "packages" / "svc" / "supabase" / "migrations").mkdir(parents=True)

            files = list(recon.walk(root))
            texts = {p: recon.read_text(p) for p in files}
            stack = recon.detect_stack(root, files, texts)
            techs = stack["technologies"]
            self.assertIn("Supabase project config", techs)
            self.assertIn("packages/svc/supabase/migrations/", techs.get("Supabase migrations", []))

    def test_detect_stack_reuses_preloaded_texts_without_rereading(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "apps/api/package.json", '{"dependencies": {"fastify": "4.26.0"}}')
            _write(root, "apps/api/index.mjs", "const http = await import('node:http');\n")

            files = list(recon.walk(root))
            texts = {p: p.read_text(encoding="utf-8") for p in files}
            with patch.object(recon, "read_text", side_effect=AssertionError("unexpected disk read")):
                stack = recon.detect_stack(root, files, texts)

            self.assertIn("Fastify", stack["technologies"])
            self.assertIn("Node http server (no framework)", stack["technologies"])

    def test_load_exclusions_normalizes_windows_backslashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, ".auditignore", "packages\\web\\migrations\\\n./apps\\web\\*.gen.ts\n")
            _write(root, "packages/web/migrations/001.sql", "create table a (id int);\n")
            _write(root, "apps/web/schema.gen.ts", "export const x = 1;\n")
            _write(root, "apps/web/app.ts", "export const y = 2;\n")
            _write(root, "packages/api/dist/bundle.js", "console.log(1);\n")

            patterns = recon.load_exclusions(root, ["packages\\api\\dist\\"])
            self.assertEqual(
                patterns,
                ["packages/web/migrations", "apps/web/*.gen.ts", "packages/api/dist"],
            )

            rels = sorted(p.relative_to(root).as_posix() for p in recon.walk(root, patterns))
            self.assertEqual(rels, ["apps/web/app.ts"])
