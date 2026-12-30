"""No Silent Weakening: differential security-posture scanner.

Compares a base tree (or git ref) with a head tree and fails when a change
silently weakens a protection that already existed: tests deleted/skipped,
coverage gates lowered, CI permissions widened, actions unpinned, egress
opened, Dockerfiles regressed to root/latest/curl|sh, lockfiles dropped,
secrets added, TLS verification disabled, and similar.

Standard library only. No network. Deterministic output.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, asdict
from pathlib import Path

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    path: str
    line: int  # 1-based in head; 0 when the finding is a deletion
    message: str
    evidence: str = ""

    def to_dict(self):
        return asdict(self)


# ---------------------------------------------------------------- helpers

def _lines(text):
    return text.splitlines() if text else []


def _added(base, head):
    """(lineno, line) in head whose stripped form is new vs base (multiset)."""
    from collections import Counter
    remaining = Counter(l.strip() for l in _lines(base) if l.strip())
    out = []
    for i, line in enumerate(_lines(head), 1):
        s = line.strip()
        if not s:
            continue
        if remaining.get(s, 0):
            remaining[s] -= 1
        else:
            out.append((i, line))
    return out


def _removed(base, head):
    from collections import Counter
    remaining = Counter(l.strip() for l in _lines(head) if l.strip())
    out = []
    for i, line in enumerate(_lines(base), 1):
        s = line.strip()
        if not s:
            continue
        if remaining.get(s, 0):
            remaining[s] -= 1
        else:
            out.append((i, line))
    return out


def _is_test_path(path):
    p = path.lower()
    name = Path(p).name
    return (
        "/tests/" in f"/{p}" or "/test/" in f"/{p}" or "__tests__" in p
        or name.startswith("test_") or name.endswith("_test.py")
        or name.endswith(".test.js") or name.endswith(".test.ts")
        or name.endswith("_test.go") or name.endswith("test.java")
        or name.endswith("_spec.rb")
    )


def _is_workflow(path):
    return ".github/workflows/" in path and path.endswith((".yml", ".yaml"))


def _is_dockerfile(path):
    name = Path(path).name
    return name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".dockerfile")


LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Pipfile.lock", "Cargo.lock", "go.sum", "Gemfile.lock", "composer.lock",
    "flake.lock", "uv.lock",
}

SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key id"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"), "GitHub token"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{40,}"), "GitHub fine-grained token"),
    (re.compile(r"sk-(?:live|prod)-[A-Za-z0-9]{16,}"), "live secret key"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "private key"),
    (re.compile(r"(?i)(?:api[_-]?key|secret|password|passwd|token)\s*[:=]\s*['\"][^'\"\s]{12,}['\"]"),
     "hardcoded credential assignment"),
]
_PLACEHOLDER = re.compile(r"(?i)example|placeholder|changeme|your[-_]|xxx+|test|dummy|fake|sample|\$\{|os\.environ|getenv|process\.env")


def _redact(line):
    out = line.strip()
    for pat, _ in SECRET_PATTERNS:
        out = pat.sub("<redacted>", out)
    return out[:160]


# ---------------------------------------------------------------- rules
# Each rule: fn(path, base, head) -> list[Finding]; base/head None = absent.

def rule_test_deleted(path, base, head):
    if base is not None and head is None and _is_test_path(path):
        return [Finding("test-deleted", "high", path, 0,
                        "Test file deleted without a replacement in this change")]
    return []


def rule_test_shrunk(path, base, head):
    if base is None or head is None or not _is_test_path(path):
        return []
    removed_tests = [l for _, l in _removed(base, head)
                     if re.search(r"\b(?:def test_|it\(|test\(|func Test|@Test\b|describe\()", l)]
    added_tests = [l for _, l in _added(base, head)
                   if re.search(r"\b(?:def test_|it\(|test\(|func Test|@Test\b|describe\()", l)]
    if removed_tests and len(added_tests) < len(removed_tests):
        return [Finding("test-removed", "high", path, 0,
                        f"{len(removed_tests) - len(added_tests)} test case(s) removed",
                        removed_tests[0].strip()[:160])]
    return []


_SKIP = re.compile(
    r"@pytest\.mark\.(?:skip|xfail)|pytest\.skip\(|unittest\.skip|"
    r"\b(?:it|test|describe)\.skip\(|\bxit\(|\bxdescribe\(|t\.Skip\(|"
    r"@Disabled\b|@Ignore\b|assert\s+True\s*(?:#|$)|raise\s+SkipTest")


def rule_test_skipped(path, base, head):
    if head is None or not _is_test_path(path):
        return []
    return [Finding("test-skipped", "high", path, n,
                    "Test newly skipped/xfail/disabled", l.strip()[:160])
            for n, l in _added(base, head) if _SKIP.search(l)]


_COVERAGE = re.compile(
    r"(?i)(?:fail[_-]?under|coverage[^0-9\n]{0,30}?(?:threshold|min(?:imum)?|gate)?|"
    r"minimum[_-]?coverage|codecov[^0-9\n]{0,20}?target)\D{0,12}?(\d+(?:\.\d+)?)\s*%?")


def _coverage_values(text):
    vals = []
    for line in _lines(text):
        m = _COVERAGE.search(line)
        if m:
            try:
                vals.append(float(m.group(1)))
            except ValueError:
                pass
    return vals


def rule_coverage_lowered(path, base, head):
    if base is None or head is None:
        return []
    b, h = _coverage_values(base), _coverage_values(head)
    if b and h and min(h) < min(b):
        return [Finding("coverage-lowered", "medium", path, 0,
                        f"Coverage threshold lowered {min(b):g} -> {min(h):g}")]
    if b and not h and re.search(r"(?i)coverage|fail[_-]?under", path):
        return [Finding("coverage-gate-removed", "medium", path, 0,
                        "Coverage gate removed")]
    return []


def rule_workflow_permissions(path, base, head):
    if head is None or not _is_workflow(path):
        return []
    out = []
    for n, l in _added(base, head):
        if re.search(r"permissions:\s*write-all\b", l):
            out.append(Finding("ci-write-all", "critical", path, n,
                               "Workflow permissions widened to write-all", l.strip()))
        elif re.search(r"^\s*[\w-]+:\s*write\s*$", l) and "permissions" in (head or ""):
            # only flag write grants that did not exist in base at all
            if not re.search(re.escape(l.strip()), base or ""):
                out.append(Finding("ci-permission-write", "high", path, n,
                                   "New write permission granted to workflow token",
                                   l.strip()))
    return out


def rule_pull_request_target(path, base, head):
    if head is None or not _is_workflow(path):
        return []
    out = []
    added = _added(base, head)
    has_prt = any("pull_request_target" in l for _, l in added)
    checks_out_head = bool(re.search(
        r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)", head))
    if has_prt and checks_out_head:
        n = next(n for n, l in added if "pull_request_target" in l)
        out.append(Finding("ci-pr-target-head-checkout", "critical", path, n,
                           "pull_request_target checks out untrusted PR head code "
                           "with a privileged token"))
    elif has_prt:
        n = next(n for n, l in added if "pull_request_target" in l)
        out.append(Finding("ci-pr-target-added", "medium", path, n,
                           "pull_request_target trigger added; verify no untrusted "
                           "code is checked out or executed"))
    return out


_USES = re.compile(r"uses:\s*([\w.-]+/[\w./-]+)@([^\s#]+)")
_SHA = re.compile(r"^[0-9a-f]{40}$")


def rule_action_unpinned(path, base, head):
    if head is None or not _is_workflow(path):
        return []
    base_pins = {m.group(1): m.group(2) for m in _USES.finditer(base or "")}
    out = []
    for n, l in _added(base, head):
        m = _USES.search(l)
        if not m:
            continue
        action, ref = m.group(1), m.group(2)
        was_sha = _SHA.match(base_pins.get(action, ""))
        if was_sha and not _SHA.match(ref):
            out.append(Finding("ci-action-unpinned", "high", path, n,
                               f"Action {action} unpinned from commit SHA to "
                               f"mutable ref @{ref}", l.strip()[:160]))
        elif action not in base_pins and ref in ("main", "master", "latest", "HEAD"):
            out.append(Finding("ci-action-floating", "medium", path, n,
                               f"New action {action} pinned to floating ref @{ref}",
                               l.strip()[:160]))
    return out


def rule_check_disabled(path, base, head):
    if head is None:
        return []
    out = []
    for n, l in _added(base, head):
        if re.search(r"continue-on-error:\s*true", l):
            out.append(Finding("ci-continue-on-error", "high", path, n,
                               "Step/job made non-blocking (continue-on-error: true)",
                               l.strip()[:160]))
        if re.search(r"(?i)\b(?:bandit|semgrep|codeql|trivy|gitleaks|gosec|"
                     r"npm audit|pip-audit|snyk)\b.*(?:\|\|\s*true|--exit-zero|"
                     r"--soft-fail|continue-on-error)", l):
            out.append(Finding("security-check-neutralised", "high", path, n,
                               "Security scanner neutralised so it cannot fail the build",
                               l.strip()[:160]))
    if base and head and _is_workflow(path):
        for tool in ("codeql", "semgrep", "trivy", "gitleaks", "bandit", "dependabot"):
            if tool in base.lower() and tool not in head.lower():
                out.append(Finding("security-check-removed", "high", path, 0,
                                   f"Security check referencing {tool} removed from workflow"))
    return out


_EGRESS_HOST = re.compile(r"(?:egress|allow)\s*:\s*\[([^\]]*)\]|^\s*-\s*['\"]?([\w.*-]+\.[a-z]{2,})['\"]?\s*$")


def _egress_hosts(text):
    hosts = set()
    in_egress = False
    for line in _lines(text):
        if re.search(r"\begress\s*:", line):
            in_egress = True
            m = re.search(r"\[([^\]]*)\]", line)
            if m:
                hosts.update(h.strip().strip("'\"") for h in m.group(1).split(",") if h.strip())
            continue
        if in_egress:
            m = re.match(r"\s*-\s*['\"]?([\w.*-]+)['\"]?\s*$", line)
            if m:
                hosts.add(m.group(1))
            elif line.strip() and not line.startswith((" ", "\t")):
                in_egress = False
    return hosts


def rule_egress_widened(path, base, head):
    if head is None or ".chainguard/" not in path:
        return []
    new_hosts = _egress_hosts(head) - _egress_hosts(base or "")
    out = []
    for host in sorted(new_hosts):
        sev = "critical" if host in ("*", "0.0.0.0/0") or host.startswith("*.") else "high"
        out.append(Finding("egress-widened", sev, path, 0,
                           f"Chainguard Check network egress widened: +{host}"))
    return out


def rule_dockerfile(path, base, head):
    if head is None or not _is_dockerfile(path):
        return []
    out = []
    for n, l in _added(base, head):
        s = l.strip()
        if re.match(r"(?i)FROM\s+\S+:latest\b", s) or re.match(r"(?i)FROM\s+[\w./-]+$", s):
            out.append(Finding("docker-unpinned-base", "medium", path, n,
                               "Base image unpinned (implicit/explicit :latest)", s[:160]))
        if re.match(r"(?i)USER\s+(?:root|0)\s*$", s):
            out.append(Finding("docker-root-user", "high", path, n,
                               "Container switched to root user", s))
        if re.search(r"(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash)\b", s):
            out.append(Finding("docker-curl-pipe-shell", "high", path, n,
                               "Remote script piped to shell at build time", s[:160]))
    if base and re.search(r"(?im)^\s*USER\s+(?!root\b|0\b)\S+", base) \
            and not re.search(r"(?im)^\s*USER\s+(?!root\b|0\b)\S+", head):
        out.append(Finding("docker-nonroot-removed", "high", path, 0,
                           "Non-root USER directive removed from Dockerfile"))
    return out


def rule_lockfile_deleted(path, base, head):
    if base is not None and head is None and Path(path).name in LOCKFILES:
        return [Finding("lockfile-deleted", "high", path, 0,
                        "Dependency lockfile deleted; builds become non-reproducible")]
    return []


def rule_secret_added(path, base, head):
    if head is None or _is_test_path(path):
        return []
    out = []
    for n, l in _added(base, head):
        if _PLACEHOLDER.search(l):
            continue
        for pat, label in SECRET_PATTERNS:
            if pat.search(l):
                out.append(Finding("secret-added", "critical", path, n,
                                   f"Possible {label} committed", _redact(l)))
                break
    return out


_TLS_OFF = re.compile(
    r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|"
    r"InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
    r"curl\b[^#\n]*(?:\s-k\b|--insecure)|wget\b[^#\n]*--no-check-certificate|"
    r"ssl\._create_unverified_context")


def rule_tls_disabled(path, base, head):
    if head is None or _is_test_path(path):
        return []
    return [Finding("tls-verification-disabled", "high", path, n,
                    "TLS certificate verification disabled", l.strip()[:160])
            for n, l in _added(base, head) if _TLS_OFF.search(l)]


def rule_install_script(path, base, head):
    if head is None or Path(path).name != "package.json":
        return []
    out = []
    for n, l in _added(base, head):
        if re.search(r'"(?:preinstall|install|postinstall|prepare)"\s*:', l) and \
                re.search(r"curl|wget|node\s+-e|eval|base64", l):
            out.append(Finding("install-script-network", "high", path, n,
                               "Install lifecycle script fetches/executes remote code",
                               l.strip()[:160]))
    return out


RULES = [
    rule_test_deleted, rule_test_shrunk, rule_test_skipped,
    rule_coverage_lowered, rule_workflow_permissions,
    rule_pull_request_target, rule_action_unpinned, rule_check_disabled,
    rule_egress_widened, rule_dockerfile, rule_lockfile_deleted,
    rule_secret_added, rule_tls_disabled, rule_install_script,
]


def scan_pair(path, base, head):
    findings = []
    for rule in RULES:
        findings.extend(rule(path, base, head))
    return findings


def scan_trees(base_dir, head_dir):
    base_dir, head_dir = Path(base_dir), Path(head_dir)
    def collect(root):
        out = {}
        for p in sorted(root.rglob("*")):
            if p.is_file() and ".git" not in p.parts:
                try:
                    out[str(p.relative_to(root))] = p.read_text(errors="replace")
                except OSError:
                    pass
        return out
    base_files, head_files = collect(base_dir), collect(head_dir)
    findings = []
    for path in sorted(set(base_files) | set(head_files)):
        findings.extend(scan_pair(path, base_files.get(path), head_files.get(path)))
    return _sort(findings)


def scan_git(repo, base_ref):
    repo = Path(repo)
    def git(*args):
        return subprocess.run(["git", "-C", str(repo), *args],
                              capture_output=True, text=True)
    names = git("diff", "--name-only", f"{base_ref}...HEAD")
    if names.returncode != 0:
        # fall back to two-dot (e.g. shallow / unrelated)
        names = git("diff", "--name-only", base_ref, "HEAD")
    if names.returncode != 0:
        raise RuntimeError(f"git diff against {base_ref!r} failed: {names.stderr.strip()}")
    findings = []
    for path in names.stdout.splitlines():
        if not path.strip():
            continue
        shown = git("show", f"{base_ref}:{path}")
        base = shown.stdout if shown.returncode == 0 else None
        head_path = repo / path
        head = head_path.read_text(errors="replace") if head_path.is_file() else None
        findings.extend(scan_pair(path, base, head))
    return _sort(findings)


def _sort(findings):
    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    return sorted(findings, key=lambda f: (order[f.severity], f.path, f.line, f.rule))
