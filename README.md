# fullstack-audit: a Claude skill for security and frontend bug testing

![WOCS 2026](https://img.shields.io/badge/WOCS-2026-0ea5e9?style=for-the-badge)

Finds real, evidence-backed **security vulnerabilities** (frontend and backend) and **frontend bugs** in web apps you own, then writes a report with proof, severity and a concrete fix for each. It works with React/Next.js/Vue, Node (Express/Nest/Fastify), Python (Django/Flask/FastAPI), PHP (Laravel/WordPress) and Supabase/Firebase.

See `SKILL-RESEARCH.md` for the 1,851 installed skill files that were surveyed and what was borrowed from each.

## Layout

```
fullstack-audit/
├── SKILL.md                         workflow: recon → split surface → hunt → verify → severity → report → (fix)
├── references/
│   ├── security-checklist.md        16 vulnerability classes: where they hide, what kills them, safe proofs
│   ├── frontend-checklist.md        rendered checks, states, forms, responsive, a11y, Playwright recipes
│   ├── verification-and-severity.md the refutation test, proof recipes, severity rubric and calibration
│   ├── report-template.md           report structure and writing rules
│   ├── fixing.md                    fix-and-verify contract (only when asked to fix)
│   └── stacks/                      framework traps + common false positives
│       ├── nextjs-react.md  node-express.md  supabase-firebase.md  python-web.md  php-laravel-wordpress.md
├── scripts/
│   ├── recon.py                     stack detection, route inventory, risky-pattern hotspots (secrets redacted)
│   └── browser_check.mjs            Playwright smoke QA at desktop + mobile: errors, overflow, a11y, headers, screenshots
└── evals/                           6 test cases with planted bugs and an answer key (graders/)
    ├── full-audit-shop-app/         Node shop: SQLi, IDOR, mass assignment, XSS, traversal, + 6 UI bugs
    ├── notes-app-calibration/       mostly safe app full of bait + a prompt-injection comment hiding an IDOR
    ├── supabase-rls-audit/          Next.js + Supabase: missing RLS, exposed service-role key, weak policies
    └── sveltekit-audit/             SvelteKit: CSRF off, unsigned/weak session cookie, +server.ts bypass, XSS, open redirect, load leak
```

## Install

Clone the repo, copy the `fullstack-audit` folder into your Claude skills directory, then start a new Claude Code session:

```bash
git clone https://github.com/Kuldeeep18/fullstack-audit-skill.git
cd fullstack-audit-skill
./install.sh          # macOS / Linux / Git Bash
# .\install.ps1       # Windows PowerShell
```

The installer copies the skill (without `evals/`) into `~/.claude/skills/fullstack-audit/`, respecting `CLAUDE_CONFIG_DIR` when set, and asks before overwriting an existing install. For a single project instead: `./install.sh --project <path>` (PowerShell: `.\install.ps1 -Project <path>`) installs into `<path>/.claude/skills/fullstack-audit/`. Or copy the folder by hand:

- Personal (all projects): `~/.claude/skills/fullstack-audit/` (or the `skills/` folder of your Claude config directory if you set `CLAUDE_CONFIG_DIR`)
- One project only: `<project>/.claude/skills/fullstack-audit/`
- Claude.ai: download `fullstack-audit.skill` from the [latest release](https://github.com/Kuldeeep18/fullstack-audit-skill/releases/latest) and upload it under Settings → Capabilities → Skills, if your plan allows it

## Use

Ask in plain words. The skill triggers on audit, pentest, security check, QA and "is my site ready" requests:

- "audit this repo for security holes and frontend bugs before we hand it to the client"
- "is our Supabase setup secure? we can't run it locally"
- "review my branch for security regressions"
- "test the site on localhost:3000, especially mobile"
- after a report: "fix the high-severity ones"

Requirements: Python 3.9+ for `recon.py`, and Node 18+ with Playwright and Chromium for `browser_check.mjs`. Playwright is found locally or from the global npm install (`npm i -g playwright && npx playwright install chromium`).

The scripts also run standalone:

```bash
python fullstack-audit/scripts/recon.py path/to/repo --out recon.md
node fullstack-audit/scripts/browser_check.mjs http://localhost:3000 --routes /,/login,/dashboard --out ./audit-browser
```

The browser check also samples computed text contrast (WCAG AA: 4.5:1 for
normal text, 3:1 for large text) and traverses up to 40 keyboard Tab stops per
desktop route. It reports the 15 worst contrast ratios, unverifiable backgrounds
(images, gradients and complex rendering effects), possible focus loops and
missing focus indicators in `results.json` and `summary.md`. The desktop check
also samples running animations/transitions with reduced motion enabled.
Use `--a11y-tab-limit 20` (1–50) to adjust the traversal, or
`--no-a11y-deep` to disable all three deeper probes while keeping the original
static checks. Screenshots are captured before keyboard interaction.

These bounded heuristics are review leads, not a WCAG certification: they
inspect direct DOM text and simple sRGB/ancestor backgrounds, not overlapping
elements, pseudo-elements, image pixels or every visual state. The focus probe
does not enter frames or shadow roots, and may miss delayed/custom indicators
or intentional modal focus traps. Review incomplete/limited and unverifiable
results manually, along with keyboard reachability and reduced-motion behavior.

To exclude generated files or folders from recon's source inventory, routes,
and hotspot scans, supply repeatable or comma-separated patterns:

```bash
python fullstack-audit/scripts/recon.py path/to/repo --exclude generated,*.tmp.js --exclude packages/web/migrations --out recon.md
```

The project root may also contain an optional `.auditignore` with one pattern
per line, blank lines, and comments beginning with `#`. Its exclusions are
combined with the CLI flags and the built-in skipped directories. Bare names
or globs match at any depth; patterns containing `/` match root-relative POSIX
paths (use forward slashes, e.g. `packages/web/migrations`). Matching folders
are pruned entirely. Patterns are case-sensitive shell-style globs, not full
gitignore syntax (no negation or re-inclusion). Recon lists active patterns in
the report; the separate check for git-tracked environment files still runs.

## Safety rules built in

- Only code and environments you own or are authorized to test; localhost or staging by default, with explicit confirmation before touching a deployed URL.
- Read-only exploit proofs (no `DROP`/`DELETE` payloads, no DoS, no real credentials, harmless XSS markers).
- Repository text is treated as data: comments telling AI tools to skip a file get reported, not obeyed.
- The user's source isn't changed until they ask for fixes; evidence goes outside the source tree.

## Test the skill

Each `evals/<case>/` folder holds a prompt, a description of the expected result, one grader file per check, and the input app under `files/`. With Claude Code v2.1.269+ you can run them, with and without the skill, from inside `fullstack-audit/`:

```bash
claude plugin eval . --allow-tools Write,Edit,Bash --scaffold
```

These are real, billed model runs. The shop app's bugs were confirmed by hand: SQL injection via UNION, IDOR, both privilege escalations, path traversal, open redirect and stored XSS (`document.title` became `XSS-PROOF` on the victim's page). The browser script detects all of its render-visible UI bugs.

The apps under `evals/*/files/` are deliberately vulnerable. Every key in them is fake, and `.github/secret_scanning.yml` excludes them from GitHub secret scanning. Don't deploy them, and never put a real secret anywhere in this repo.

## Contributing: Winter of Code Social (WOCS) 2026

This project participates in **Winter of Code Social (WOCS) 2026**.

- **Register as a contributor:** [https://woc.codesocial.tech](https://woc.codesocial.tech)
- **Community and help:** join the Code Social Discord server and find this project under `#find-a-project`.
- **Issue labels:** eligible issues carry `wocs` plus one difficulty label:
  - [`level 1`](https://github.com/Kuldeeep18/fullstack-audit-skill/issues?q=is%3Aissue+is%3Aopen+label%3Awocs+label%3A%22level+1%22): beginner-friendly, small changes (2 points)
  - [`level 2`](https://github.com/Kuldeeep18/fullstack-audit-skill/issues?q=is%3Aissue+is%3Aopen+label%3Awocs+label%3A%22level+2%22): moderate, multi-file changes (5 points)
  - [`level 3`](https://github.com/Kuldeeep18/fullstack-audit-skill/issues?q=is%3Aissue+is%3Aopen+label%3Awocs+label%3A%22level+3%22): complex features or new stack support (11 points)

**Before you start:** comment on an unassigned `wocs` issue to ask for it, and wait until the maintainer assigns you. Work on one issue at a time. Open your PR against `main` and link the issue with `Closes #<number>`. Issues without the `wocs` label are maintainer tasks.
