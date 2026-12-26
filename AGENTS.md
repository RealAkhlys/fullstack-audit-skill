# fullstack-audit-skill Agent Instructions

Read [MERGING_RULES.md](MERGING_RULES.md) before triaging issues, reviewing PRs, or merging.

## Repository Settings
- **Repository:** `Kuldeeep18/fullstack-audit-skill`
- **Target branch:** `main`
- **Required CI checks:** `pytest`, `checks (3.10, 18)`, `checks (3.10, 20)`, `checks (3.12, 18)`, `checks (3.12, 20)`, and `WOCS Pre-Merge Label Check`
- **Automation:** Manual maintainer review and merge only (no auto-merge bot; never enable auto-merge).

## Key Rules
- **Stargazer gate:** Always check live paginated stargazers (`gh api --paginate repos/Kuldeeep18/fullstack-audit-skill/stargazers --jq ".[].login"`), case-insensitively. Approve pending `action_required` CI runs on starred non-draft PRs.
- **Pre-merge WOCS labels:** Apply exact lowercase `wocs` + **exactly one** of `level 1`, `level 2`, or `level 3` **before** merging (never inflate difficulty).
- **Package sync requirement:** Any PR modifying files under `fullstack-audit/` (outside `evals/`) **must** rebuild `fullstack-audit.skill` using `python scripts/package_skill.py fullstack-audit.skill` and pass `python scripts/ci_checks.py`.
- **Issue-first & holds:** 1 open assigned issue per contributor at a time; release overdue holds (>24h with no open linked PR) and assign waiting eligible starred contributors.
- **Daily cap:** Maximum **2 merged PRs per contributor per UTC day** in this repository.
- **Code review checks:** Verify tests pass (`python -m pytest tests/`) with no test filename collisions, check regex false positives/redaction safety, and verify linked issues close after merge.
- **Project Admin Guide rules (public-safe):**
  - Follow [WOCS Guidelines](https://woc.codesocial.tech/guidelines): human review only (never auto-merge), never inflate difficulty levels, and never review/merge PRs from close friends, family, or team members without a second reviewer.
  - Only approved WOCS repositories count; even on dual-program repositories, PRs still require exact `wocs` + single `level 1`/`level 2`/`level 3` **before merge**.
  - Starting December 26, if any WOCS PR is ever merged without required labels, escalate to Team Code Social within **7 days** of the merge with the PR link(s).
  - Keep discussions public on GitHub and the WOCS Discord project forum (`#find-a-project`), keep issues clear and meaningful, and guide beginners without doing the work for them.
  - Repository webhook must stay configured **privately** in GitHub Settings → Webhooks (`application/json`, SSL verification enabled, `Pull requests` events only, active).
- **Safety:** Never commit, print, or post secrets, tokens, private admin guides, or webhook URLs.
