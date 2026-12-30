# Demo script (<=3 minutes)

1. (0:00) Problem: "Coding agents make CI green by quietly weakening it — skip the flaky auth test, lower coverage, write-all. Each diff looks innocent."
2. (0:30) Show fixtures/weakened: run
   `python3 -m no_silent_weakening --base fixtures/weakened/base --head fixtures/weakened/head`
   → 14 weakenings, exit 1, file+line. Point at write-all, skipped auth test, wildcard egress, root/latest/curl|sh.
3. (1:30) Fix = fixtures/clean: same command → OK, exit 0. "Improvements pass, pre-existing issues are not re-flagged — only what got weaker."
4. (2:00) Show .chainguard/ci.yaml: two checks, packages python-3.13+git, no network egress declared, offline stdlib only. Copy two things into any repo.
5. (2:40) Best-save PR: branch demo/best-save first commit fails the check (skipped test + write-all), fix commit passes. Close: "Intentional weakening is allowed — silently is not."
