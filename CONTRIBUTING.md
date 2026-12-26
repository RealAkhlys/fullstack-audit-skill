# Contributing to fullstack-audit

Thanks for helping! This project participates in Winter of Code Social (WOCS) 2026.

## Contribution workflow: Star → Issue → PR → Merge

1. **Star** this repository. We require starring before merging PRs across our repos.
2. **Issue:** either
   - claim an existing open issue by commenting `/assign` (max 1 open assigned
     issue at a time), or
   - open a new issue describing your change.
3. **PR:** fork the repo, create a branch from `main`, make your change, and open
   a PR against `main` that references the issue with `Closes #<issue-number>`.
4. **Merge:** a maintainer reviews and merges. Each contributor can have at most
   2 merged PRs per day.

For WOCS 2026, register at https://woc.codesocial.tech and see the full rules in
[MERGING_RULES.md](MERGING_RULES.md) and the
[WOCS Guidelines](https://woc.codesocial.tech/guidelines).

### WOCS 2026 Labels & Points

Every eligible PR must carry **`wocs`** and **exactly one** lowercase level label
**before it is merged** (the leaderboard reads labels at the exact moment of merge,
and levels are final once merged):

| Exact Label | Difficulty | Points | Scope |
|---|---|---|---|
| `wocs` | Required | — | Identifies a Winter of Code Social 2026 contribution |
| `level 1` | Beginner | 2 pts | Docs, typo fixes, small fixes |
| `level 2` | Intermediate | 5 pts | Bug fixes, tests, small features |
| `level 3` | Advanced | 11 pts | Major features, refactors, architecture work |

Variants like `WOCS`, `Wocs`, `LEVEL 1`, `level1`, `Level-2`, `L3`, or extra spaces
are **not** counted.

### AI Policy (Allowed With Restrictions)

- **Permitted:** using AI tools to explore the codebase, understand errors, draft docs, write tests, or assist with small boilerplate.
- **Required disclosure:** mention significant AI assistance in your pull request description.
- **Understand and verify:** you must manually review, run locally, and understand every line you submit so you can explain how it works during review.
- **Prohibited:** bulk, auto-generated, or unreviewed copy-pasted PRs — these may be closed without review and reported for a WOCS point reset.

To create your branch:

    git checkout -b my-change

## Requirements

- Python 3.9+ (for `recon.py`)
- Node 18+ with Playwright and Chromium (for `browser_check.mjs`)

Install Playwright and Chromium:

    npm i -g playwright
    npx playwright install chromium

## Run the scripts locally

### recon.py

    python fullstack-audit/scripts/recon.py path/to/repo --out recon.md

Writes a Markdown report with the detected stack, an inventory of routes and
handlers, and a list of hotspots (risky code patterns). Hotspots are leads to
investigate, not confirmed findings.

Try it on a bundled test app:

    python fullstack-audit/scripts/recon.py fullstack-audit/evals/full-audit-shop-app/files --out recon.md

### browser_check.mjs

    node fullstack-audit/scripts/browser_check.mjs http://localhost:3000 --routes /,/login,/dashboard --out ./audit-browser

Runs Playwright smoke checks against a running site at desktop and mobile
sizes (errors, overflow, accessibility, headers, screenshots). Start the app
you want to test first and pass its URL.

### Browser check regression tests

Run the local mock-server suite from the repository root (Node 22 recommended):

    node --test tests/browser_check.test.mjs

The argument-validation test always runs. The browser test skips only if Playwright or its Chromium binary is missing; with both installed it exercises the real CLI on clean, blank and broken pages in desktop and mobile viewports. It uses a temporary directory and loopback fixtures, with no external service or credentials. Set `REQUIRE_CHROMIUM=1` to make missing browser dependencies fail the test, as in CI.

## Pull request rules

- Open your PR against `main` and link the issue with `Closes #<issue-number>`.
- Keep each PR small and focused on one issue.
- Fill in the PR template checklist.
- If you change anything in `fullstack-audit/`, repackage `fullstack-audit.skill`
  (see below).

## Add a new stack reference

1. Create `fullstack-audit/references/stacks/<stack-name>.md`. Existing examples:
   `nextjs-react.md`, `node-express.md`, `php-laravel-wordpress.md`,
   `python-web.md`, `supabase-firebase.md`, `sveltekit-nuxt-remix.md`.
2. Cover framework-specific traps and common false positives.
3. Register the new reference in `fullstack-audit/SKILL.md` under the stack-reference list so the audit can select it based on the detected stack.
4. Add the stack to the README if it lists supported stacks.
5. Add or update tests to verify the reference exists and is linked in `SKILL.md`.
6. Repackage the skill.

## Repackage `fullstack-audit.skill`

From the repository root, use LF line endings so CI sync checks match:

```bash
python scripts/package_skill.py fullstack-audit.skill
python scripts/ci_checks.py
```

The packaging script creates `fullstack-audit.skill` from the `fullstack-audit/` directory.

## Run local checks

From the repository root, run:

```bash
python -m pytest -q
ruff check .
python scripts/ci_checks.py
```

These commands run the test suite, check Python code quality, and run the repository's CI checks.


## Test fixtures

The apps under `fullstack-audit/evals/*/files/` are deliberately vulnerable.
Don't deploy them and never put a real secret anywhere in this repo.
