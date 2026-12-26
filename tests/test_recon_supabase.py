"""Supabase leads: verify_jwt off, SECURITY DEFINER without search_path, public buckets."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("recon", ROOT / "fullstack-audit" / "scripts" / "recon.py")
recon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recon)

JWT = "supabase-verify-jwt-off"
DEFINER = "supabase-definer-no-search-path"
BUCKET = "supabase-public-bucket"


def scan(tmp_path, sources, max_per_rule=50):
    texts = {}
    for name, text in sources.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        texts[path] = text
    return recon.scan_hotspots(tmp_path, list(texts), texts, max_per_rule)


def locs(tmp_path, sources, rule):
    return [h["loc"] for h in scan(tmp_path, sources)["hits"].get(rule, [])]


def lines(tmp_path, text, rule, name="m.sql"):
    return [int(loc.rsplit(":", 1)[1]) for loc in locs(tmp_path, {name: text}, rule)]


# --- verify_jwt = false ----------------------------------------------------------

@pytest.mark.parametrize("line", [
    "verify_jwt = false",
    "verify_jwt=false # webhook",
    '"verify_jwt" = false',
    "functions.hook = { verify_jwt = false }",
])
def test_verify_jwt_off_is_flagged(tmp_path, line):
    text = f"[functions.hook]\n{line}\n"
    assert lines(tmp_path, text, JWT, "supabase/config.toml") == [2]


@pytest.mark.parametrize("line", ["verify_jwt = true", "# verify_jwt = false", "x = 1 # verify_jwt = false"])
def test_verify_jwt_on_or_commented_is_not_flagged(tmp_path, line):
    assert lines(tmp_path, line + "\n", JWT, "supabase/config.toml") == []


def test_walked_config_toml_reaches_the_scan(tmp_path):
    scan(tmp_path, {"supabase/config.toml": "verify_jwt = false\n"})
    files = list(recon.walk(tmp_path))
    hits = recon.scan_hotspots(tmp_path, files, {p: recon.read_text(p) for p in files}, 50)["hits"]
    assert [h["loc"] for h in hits[JWT]] == ["supabase/config.toml:1"]


def test_verify_jwt_only_applies_to_config_toml(tmp_path):
    assert lines(tmp_path, "verify_jwt = false\n", JWT, "netlify.toml") == []


# --- SECURITY DEFINER without search_path ----------------------------------------

def fn(options="", body="select 1", name="public.f(a uuid)", after=""):
    return f"create or replace function {name}\nreturns int language sql {options}\nas $$ {body} $$ {after};\n"


@pytest.mark.parametrize("text", [
    fn("security definer"),
    fn(after="security definer"),
    fn("security definer", body="set search_path = ''"),
    fn("security definer -- set search_path = ''"),
    fn("security definer /* set search_path = '' */"),
    "create procedure p() language sql security definer as 'set search_path = x';\n",
    "create procedure p() language sql security definer as E'a\\'; set search_path = x';\n",
    'CREATE FUNCTION "public"."foo"("a" "uuid") RETURNS void\n    LANGUAGE "sql" SECURITY DEFINER\n    AS $_$ select 1; $_$;\n',
])
def test_definer_without_search_path_is_flagged(tmp_path, text):
    assert lines(tmp_path, text, DEFINER) == [1]


@pytest.mark.parametrize("text", [
    fn("security definer set search_path = ''"),
    fn("security definer set search_path to public"),
    fn("security definer set search_path from current"),
    fn("security definer", after="set search_path = ''"),
    fn('SECURITY DEFINER SET "search_path" TO \'\''),
    fn("security invoker"),
    fn("-- security definer"),
    fn(body="security definer"),
    "/*\n" + fn("security definer") + "*/\n",
])
def test_safe_or_commented_function_is_not_flagged(tmp_path, text):
    assert lines(tmp_path, text, DEFINER) == []


@pytest.mark.parametrize("fix", [
    fn("security definer set search_path = ''", name='"public"."F"("a" "uuid")'),
    fn(name="f(a uuid)"),
    "alter function public.f(uuid) set search_path = '';\n",
    'ALTER PROCEDURE "public"."f"() SET "search_path" TO \'\';\n',
])
def test_later_migration_fixes_the_function(tmp_path, fix):
    sources = {"mig/002.sql": fix, "mig/001.sql": fn("security definer")}
    assert locs(tmp_path, sources, DEFINER) == []


def test_order_overload_and_directory_scope(tmp_path):
    bad, good = fn("security definer"), fn("security definer set search_path = ''")
    assert locs(tmp_path, {"a/001.sql": good, "a/002.sql": bad}, DEFINER) == ["a/002.sql:1"]
    other = fn("security definer set search_path = ''", name="public.f(a text)")
    assert locs(tmp_path, {"b/001.sql": bad, "b/002.sql": other}, DEFINER) == ["b/001.sql:1"]
    assert locs(tmp_path, {"c/001.sql": bad, "d/002.sql": good}, DEFINER) == ["c/001.sql:1"]
    alter = "alter function f(uuid) set search_path = '';\n"
    assert lines(tmp_path, alter + bad, DEFINER) == [2]
    assert lines(tmp_path, bad + alter, DEFINER) == []


def test_bundled_eval_fixture_has_no_definer_lead():
    app = ROOT / "fullstack-audit" / "evals" / "supabase-rls-audit" / "files" / "invoice-app"
    files = list(recon.walk(app))
    hits = recon.scan_hotspots(app, files, {p: recon.read_text(p) for p in files}, 50)["hits"]
    assert DEFINER not in hits


GOOD = fn("security definer set search_path = ''")


@pytest.mark.parametrize("first, later", [
    (GOOD, "alter function f(uuid) reset search_path;"),
    (GOOD, "alter function f(uuid) reset all;"),
    (fn("security invoker"), "alter function public.f(uuid) security definer;"),
])
def test_alter_can_reintroduce_the_lead(tmp_path, first, later):
    assert locs(tmp_path, {"m/1.sql": first, "m/2.sql": later}, DEFINER) == ["m/1.sql:1"]


@pytest.mark.parametrize("later", [
    "alter function f(uuid) security invoker;",
    "drop function f(uuid);",
    'DROP FUNCTION IF EXISTS "public"."f"("a" "uuid") CASCADE;',
    "drop routine if exists g(numeric(10, 2)), public.f;",
])
def test_invoker_or_drop_removes_the_lead(tmp_path, later):
    assert locs(tmp_path, {"m/1.sql": fn("security definer"), "m/2.sql": later}, DEFINER) == []


def definers(*signatures):
    return "".join(f"create function {s} returns int language sql security definer as $$ select 1 $$;\n" for s in signatures)


@pytest.mark.parametrize("sql, expected", [
    (definers("f(a int)", "f(a text)") + "drop function f(int);", [2]),
    (definers("f(a int)", "f(a text)") + "drop function f;", []),
    (definers("f(a integer, b text default 'x', out c int)") + "drop function f(int, text);", []),
    (definers("f(int, int)") + "drop function if exists f(int);", [1]),
    (definers("f()", "f(a int)") + "drop function f(), g(int);", [2]),
    (definers("f(a numeric(10, 2))") + "drop function f(numeric(10, 2));", []),
])
def test_drop_removes_only_the_matching_overload(tmp_path, sql, expected):
    assert lines(tmp_path, sql, DEFINER) == expected


def test_changing_a_default_still_replaces_the_function(tmp_path):
    sql = definers("f(a int)") + fn("security definer set search_path = ''", name="f(in a int default 1)")
    assert lines(tmp_path, sql, DEFINER) == []


def test_recreate_after_alter_replaces_the_state(tmp_path):
    text = fn("security definer") + "alter function f set search_path = '';\n" + fn("security definer")
    assert lines(tmp_path, text, DEFINER) == [5]


@pytest.mark.parametrize("opening", ["do $$", "do /* c */ $$", "do -- " + "c" * 200 + "\n$$"])
def test_function_created_inside_do_is_seen(tmp_path, opening):
    text = opening + " begin\ncreate function f() returns int language sql security definer as $f$ select 1 $f$;\nend $$;\n"
    assert len(lines(tmp_path, text, DEFINER)) == 1


# --- public storage buckets ------------------------------------------------------

@pytest.mark.parametrize("value", ["true", "TRUE", "'true'", "true::boolean"])
def test_public_bucket_is_flagged(tmp_path, value):
    text = f"insert into storage.buckets (id, name, public)\nvalues ('a', 'a', {value});\n"
    assert lines(tmp_path, text, BUCKET) == [2]


def test_mixed_rows_report_each_public_row(tmp_path):
    text = """\
INSERT INTO "storage"."buckets" ("id", "allowed_mime_types", "public", "name") VALUES
  ('a,(', array['x', 'y'], true, 'it''s)'), -- true
  ('b', null, false, 'true'),
  ('c', '{a,b}', /* false, */ true, 'c')
ON CONFLICT (id) DO NOTHING;
"""
    assert lines(tmp_path, text, BUCKET) == [2, 4]


@pytest.mark.parametrize("text", [
    "insert into storage.buckets (id, name, public) select 'a', 'a', true;",
    "insert into storage.buckets (id, name, public) select 'a', 'a', true where not exists (select 1);",
    "insert into storage.buckets (id, name, public) select 'a', 'a', true from x;",
    "do $$ begin insert into storage.buckets (id, public) values ('a', true); end $$;",
    "DO LANGUAGE 'plpgsql' $$ begin insert into storage.buckets (id, public) values ('a', true); end $$;",
    "DO LANGUAGE plpgsql $do$ begin insert into storage.buckets (id, public) values ('a', true); end $do$;",
])
def test_select_and_do_block_forms_are_flagged(tmp_path, text):
    assert lines(tmp_path, text, BUCKET) == [1]


@pytest.mark.parametrize("text, expected", [
    ("insert into storage.buckets (id, public) select 'a', true as public;", [1]),
    ('insert into storage.buckets (id, public) select \'a\', true "public" from x;', [1]),
    ("insert into storage.buckets (id, public)\nselect 'a', false\nunion all\nselect 'b', true;", [4]),
    ("insert into storage.buckets (id, public)\nselect 'a', true from x where (y)\nunion\nselect 'b', true;", [2, 4]),
    ("insert into storage.buckets (id, public) select 'a', false; select 1 union select 'b', true;", []),
])
def test_select_alias_and_union_branches(tmp_path, text, expected):
    assert lines(tmp_path, text, BUCKET) == expected


@pytest.mark.parametrize("text", [
    "insert into storage.buckets (id, name, public) values ('a', 'a', false);",
    "insert into storage.buckets (id, public, avif_autodetection) values ('a', false, true);",
    "insert into storage.buckets (id, public) select 'a', false where true;",
    "insert into storage.buckets values ('a', 'a', true);",
    "-- insert into storage.buckets (id, public) values ('a', true);",
    "/* insert into storage.buckets (id, public) values ('a', true); */",
    "select 'insert into storage.buckets (id, public) values (1, true)';",
    "insert into other.buckets (id, public) values ('a', true);",
    "update storage.buckets set public = true;",
])
def test_private_or_out_of_scope_bucket_is_not_flagged(tmp_path, text):
    assert lines(tmp_path, text, BUCKET) == []


@pytest.mark.parametrize("data", ["it's\n", "", "insert into storage.buckets (public) values (true);\n"])
def test_pg_dump_copy_data_is_skipped(tmp_path, data):
    copy = f"COPY public.t (n) FROM stdin;\n{data}\\.\n"
    start = copy.count("\n") + 1
    text = copy + "insert into storage.buckets (public) values (true);\n" + fn("security definer")
    assert lines(tmp_path, text, BUCKET) == [start]
    assert lines(tmp_path, text, DEFINER) == [start + 1]


# --- shared behaviour ------------------------------------------------------------

def test_limit_test_flag_and_sarif(tmp_path):
    sources = {
        "supabase/config.toml": "verify_jwt = false\n",
        "tests/m.sql": fn("security definer") + "insert into storage.buckets (public) values (true), (true);\n",
    }
    hs = scan(tmp_path, sources, max_per_rule=1)
    assert hs["counts"][BUCKET] == 2 and len(hs["hits"][BUCKET]) == 1
    assert hs["hits"][DEFINER][0]["test"] is True
    assert hs["hits"][DEFINER][0]["line"].startswith("create or replace function")
    results = recon.build_sarif(hs, [], [])["runs"][0]["results"]
    assert {JWT, DEFINER, BUCKET} <= {r["ruleId"] for r in results}
