# Best-save PR (ready to open once repo is pushed)

Branch: `demo/best-save` (already created locally, 2 commits)
- Commit 1 "demo: make CI green (weakening)" — adds `permissions: write-all` workflow + skips a test. Check MUST fail.
- Commit 2 "demo: fix weakening properly" — removes write-all, un-skips test. Check MUST pass vs main.

PR title: demo: best save — weakening caught, then fixed
PR body: This PR first weakens CI (write-all + skipped test) to show No Silent Weakening failing it, then fixes both properly. Do not merge the first commit alone.
