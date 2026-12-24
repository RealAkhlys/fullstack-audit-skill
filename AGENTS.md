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
- **Safety:** Never commit, print, or post secrets, tokens, or webhook URLs.
