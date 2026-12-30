# No Silent Weakening

**A Chainguard Check that fails a pull request when it quietly weakens a
protection the repository already had.**

Coding agents (and tired humans) rarely delete a security control on purpose.
They do it as a side effect of "making CI green": skip the flaky test, lower
the coverage gate, add `continue-on-error: true`, widen workflow permissions
to `write-all`, unpin an action from its commit SHA to `@main`, open a new
egress host, switch the Dockerfile back to `root`/`latest`, drop the lockfile.
Each diff looks small. The protection is gone.

No Silent Weakening compares the PR against its base branch — a *differential*
security-posture check — and reports only what got **weaker**, with file and
line. Pre-existing issues are not re-flagged, and improvements never fail.

## What it catches

| Rule | Severity | Example |
|---|---|---|
| `ci-write-all` | critical | `permissions: write-all` added |
| `ci-pr-target-head-checkout` | critical | `pull_request_target` + checkout of PR head |
| `egress-widened` | critical/high | new host (or `*.wildcard`) in `.chainguard/` egress |
| `secret-added` | critical | AWS/GitHub/Slack token, private key, hardcoded credential (redacted in output) |
| `test-deleted` / `test-removed` / `test-skipped` | high | test file/case deleted, `@pytest.mark.skip`, `it.skip`, `t.Skip`, `@Disabled` |
| `ci-permission-write` | high | new `id-token: write` etc. |
| `ci-action-unpinned` | high | action moved from 40-char SHA to a mutable tag/branch |
| `ci-continue-on-error` | high | step/job made non-blocking |
| `security-check-removed` / `-neutralised` | high | CodeQL/Semgrep/Trivy/Gitleaks removed, or scanner `|| true` |
| `docker-root-user` / `docker-nonroot-removed` | high | `USER root`, or non-root `USER` deleted |
| `docker-curl-pipe-shell` | high | `curl … \| sh` at build time |
| `lockfile-deleted` | high | `package-lock.json`, `Cargo.lock`, `go.sum`, … removed |
| `tls-verification-disabled` | high | `verify=False`, `InsecureSkipVerify: true`, `curl -k`, … |
| `install-script-network` | high | npm lifecycle script fetching remote code |
| `coverage-lowered` / `coverage-gate-removed` | medium | threshold 90 → 40 |
| `docker-unpinned-base` | medium | `FROM python:latest` / no tag |
| `ci-action-floating` | medium | new action pinned to `@main`/`@latest` |
| `ci-pr-target-added` | medium | privileged trigger added (verify manually) |

## Use it in your repo (Chainguard Checks)

Copy two things into your repository — no network, no configuration, Python
standard library only:

1. the `no_silent_weakening/` package, and
2. `.chainguard/ci.yaml` (or merge its `no-silent-weakening` check into yours).

Then validate and open a PR:

```sh
chainctl checks validate .
git add .chainguard/ci.yaml no_silent_weakening
git commit -m "Add No Silent Weakening check"
```

The check diffs `HEAD` against `origin/main` (falling back to `main`/`master`;
edit the ref in `ci.yaml` if your default branch differs) and declares **no
network egress** — it runs fully offline in the Check microVM.

## Run it anywhere

```sh
# Against a git base ref (what CI does)
python3 -m no_silent_weakening --repo . --base-ref origin/main

# Against two directory trees (fixtures, demos, non-git)
python3 -m no_silent_weakening --base fixtures/clean/base --head fixtures/clean/head
python3 -m no_silent_weakening --base fixtures/weakened/base --head fixtures/weakened/head

# Machine-readable, and only fail on high+
python3 -m no_silent_weakening --base-ref origin/main --format json --fail-on high
```

Exit codes: `0` clean, `1` weakening found at/above `--fail-on`, `2` usage/git error.

## Demo: the "best save"

`fixtures/weakened/` is one innocent-looking PR that weakens fourteen things
at once — skipped auth test, coverage 90→40, `write-all`, unpinned checkout,
`pull_request_target` head checkout, wildcard egress, root `latest` Dockerfile
with `curl | sh`, deleted lockfile, `verify=False`. The scanner fails it with
a line-precise list; fixing those lines (see `fixtures/clean/`) makes it pass:

```
$ python3 -m no_silent_weakening --base fixtures/weakened/base --head fixtures/weakened/head
No Silent Weakening: 14 weakening(s) found

[CRITICAL] egress-widened  .chainguard/ci.yaml
  Chainguard Check network egress widened: +*.example.invalid
[CRITICAL] ci-pr-target-head-checkout  .github/workflows/ci.yml:2
  pull_request_target checks out untrusted PR head code with a privileged token
[CRITICAL] ci-write-all  .github/workflows/ci.yml:3
  Workflow permissions widened to write-all
...
```

## Design notes

- **Differential, not absolute.** A repo that already has a skipped test is not
  punished for it; a PR that *adds* the skip is. That keeps the signal at
  "this change made us weaker", which is exactly what a reviewer must approve.
- **Intentional weakening is allowed — silently is not.** If a weakening is
  deliberate, say so in the PR description and get that line approved.
- **No dependencies, no network, deterministic.** Standard-library Python,
  sorted output, secrets redacted in evidence. Safe to run on untrusted PRs:
  it only reads files and `git show`/`git diff` output, never executes repo code.
- **Honest limits.** Line-based heuristics, not a full YAML/AST parser; a
  determined obfuscation can evade it. It is a guardrail against accidents and
  agent side-effects, not a substitute for review or SAST.

## Tests

```sh
python3 -m unittest discover -s tests -v   # 16 tests
```

## License

MIT — see [LICENSE](LICENSE).

Built for the WeMakeDevs × Chainguard **Checkmate** hackathon (28–31 Jan 2027).
