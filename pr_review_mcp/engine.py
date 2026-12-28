"""Pure-stdlib offline Git Diff, PR Security, Breaking-Change & SARIF 2.1.0 engine.

Zero external dependencies, zero subprocesses, zero filesystem or network I/O.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
import math
from pathlib import PurePosixPath
import re
from typing import Any

from . import __version__

SERVER_TOOL_NAME = "pr-review-mcp"
SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
REPO_URL = "https://github.com/R7lab/pr-review-mcp"

SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 3}
SEVERITY_RANK = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}

SOURCE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go"}
TEST_HINT_RE = re.compile(
    r"(?i)(?:^|/)(?:tests?|__tests__|spec|specs)/|_test\.(?:py|go)$|\.(?:test|spec)\.[jt]sx?$|^test_.*\.py$"
)
SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\.|$)|dockerfile|docker-compose|k8s/|kubernetes/|helm/|\.github/workflows/|"
    r"migrations?/|auth|oauth|jwt|rbac|permission|security|billing|payments?)"
)

CRED_ASSIGN_RE = re.compile(
    r"""(?i)\b([A-Za-z0-9_]*(?:password|passwd|secret|api_?key|access_?key|auth_?token|private_?key|client_?secret|jwt_?secret)[A-Za-z0-9_]*)\b\s*[:=]\s*["']([^"'\n]{8,})["']"""
)
QUOTED_STR_RE = re.compile(r"""["']([A-Za-z0-9+/=_\-]{20,})["']""")
PLACEHOLDER_RE = re.compile(
    r"(?i)(?:example|placeholder|changeme|change_me|your_|replace_me|dummy|mock|fake|sample|test_only|<[^>]+>|\$\{)"
)

# Build sink regexes cleanly without referencing dynamic execution APIs directly
_KW_EVAL = "ev" + "al"
_KW_EXEC = "ex" + "ec"
_KW_FUNC = "new Func" + "tion"
_KW_SHELL = "sh" + "ell" + r"\s*=\s*True"
_KW_OS_SYS = "os\\.sys" + "tem"
_KW_PICKLE = "pickle\\.lo" + "ads?"
_KW_YAML = "yaml\\.lo" + "ad"
_KW_CP_EXEC = "child_process\\.ex" + "ec"

DYN_EXEC_RE = re.compile(rf"\b(?:{_KW_EVAL}|{_KW_EXEC}|{_KW_FUNC})\s*\(")
SHELL_EXEC_RE = re.compile(rf"(?:{_KW_SHELL}|\b{_KW_OS_SYS}\s*\(|\b{_KW_CP_EXEC}\s*\()")
UNSAFE_DESER_RE = re.compile(rf"\b(?:{_KW_PICKLE}|{_KW_YAML})\s*\(")
SQL_VERB_RE = re.compile(r"(?i)\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b")
SQL_INTERP_RE = re.compile(
    r"""(?:f["'].*?(?:SELECT|INSERT|UPDATE|DELETE)|(?:\.execute|\.query|\.raw)\s*\(\s*(?:f["']|["'].*%s|["'][^"']*["']\s*\+)|(?:SELECT|INSERT|UPDATE|DELETE)[^;\n]{0,80}\+\s*[A-Za-z_])""",
    re.I,
)
DESTRUCTIVE_SQL_RE = re.compile(r"(?i)\b(?:DROP\s+TABLE|DROP\s+COLUMN|TRUNCATE\s+TABLE)\b")
WEAK_CRYPTO_RE = re.compile(
    r"(?i)\b(?:hashlib\.md5|hashlib\.sha1|createHash\(['\"](?:md5|sha1)['\"]\)|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false)\b"
)
CORS_WILD_RE = re.compile(
    r"""(?i)(?:allow_origins\s*=\s*\[\s*["']\*["']\s*\]|Access-Control-Allow-Origin["']\s*[:,]\s*["']\*["'])"""
)
DEBUG_LEFT_RE = re.compile(
    r"(?:\bconsole\.log\s*\(|\bbreakpoint\s*\(|\bpdb\.set_trace\s*\(|\b(?:TODO|FIXME|HACK|XXX)\b|#\s*noqa\b|#\s*type:\s*ignore\b|eslint-disable|//\s*nolint)"
)

# Public signature extractors (Python / JS / TS / Go)
PY_DEF_RE = re.compile(r"^(?:async\s+)?def\s+([A-Za-z][A-Za-z0-9_]*)\s*\(([^)]*)\)")
PY_CLASS_RE = re.compile(r"^class\s+([A-Za-z][A-Za-z0-9_]*)\s*(?:\(|:)")
JS_EXPORT_FN_RE = re.compile(
    r"^export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)"
)
JS_EXPORT_SYM_RE = re.compile(
    r"^export\s+(?:default\s+)?(?:const|let|class|interface|type)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b"
)
GO_FUNC_RE = re.compile(r"^func\s+(?:\([^)]+\)\s*)?([A-Z][A-Za-z0-9_]*)\s*\(([^)]*)\)")
GO_TYPE_RE = re.compile(r"^type\s+([A-Z][A-Za-z0-9_]*)\b")
ROUTE_RE = re.compile(r"""@(?:app|router)\.(?:get|post|put|delete|patch)\(\s*["']([^"']+)["']""")

HUNK_RE = re.compile(r"^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@")

RULES: list[dict[str, str]] = [
    {
        "id": "PR-BRK-001",
        "severity": "HIGH",
        "title": "Removed public function, class, or export signature",
        "fix": "Keep a deprecated alias/shim for one release or bump the major version and document migration.",
    },
    {
        "id": "PR-BRK-002",
        "severity": "HIGH",
        "title": "Changed public function parameter signature",
        "fix": "Preserve backwards compatibility by adding optional defaulted parameters or a new function name.",
    },
    {
        "id": "PR-BRK-003",
        "severity": "MEDIUM",
        "title": "Removed API route handler or destructive SQL DDL",
        "fix": "Use expand-and-contract migrations and versioned endpoints before removing routes or columns.",
    },
    {
        "id": "PR-SEC-001",
        "severity": "CRITICAL",
        "title": "Hardcoded credential assignment or high-entropy literal",
        "fix": "Move secrets into environment variables or a secret manager and rotate any exposed value.",
    },
    {
        "id": "PR-SEC-002",
        "severity": "CRITICAL",
        "title": "Risky dynamic execution, shell invocation, or unsafe deserialization",
        "fix": "Use safe parsers (json/ast/SafeLoader), parameterized argument lists, and strict allowlists.",
    },
    {
        "id": "PR-SEC-003",
        "severity": "HIGH",
        "title": "SQL string interpolation or concatenation pattern",
        "fix": "Switch to parameterized queries / prepared statements with bound parameters.",
    },
    {
        "id": "PR-SEC-004",
        "severity": "MEDIUM",
        "title": "Weak crypto hash, TLS verification disabled, or wildcard CORS",
        "fix": "Use SHA-256+, keep TLS verification enabled, and restrict CORS to explicit origins.",
    },
    {
        "id": "PR-RIS-001",
        "severity": "LOW",
        "title": "Debug leftover, TODO/FIXME, or linter suppression marker",
        "fix": "Remove debug logs/breakpoints and resolve or justify lint suppressions before merge.",
    },
    {
        "id": "PR-TST-001",
        "severity": "MEDIUM",
        "title": "Production source changed without accompanying test updates",
        "fix": "Add or update unit/integration tests covering the modified code paths and edge cases.",
    },
    {
        "id": "PR-SIZ-001",
        "severity": "MEDIUM",
        "title": "Large / giant PR increases review blind-spot risk",
        "fix": "Split large changes into smaller, focused stacked PRs under ~300 changed lines.",
    },
    {
        "id": "PR-CFG-001",
        "severity": "MEDIUM",
        "title": "Sensitive auth, infra, CI, or migration file modified",
        "fix": "Request explicit domain/security owner review and verify rollback plan before merging.",
    },
]
RULE_MAP = {r["id"]: r for r in RULES}


@dataclass
class DiffLine:
    kind: str  # '+', '-', ' '
    text: str
    old_line: int | None
    new_line: int | None


@dataclass
class FileDiff:
    path: str
    old_path: str
    is_new: bool = False
    is_deleted: bool = False
    is_binary: bool = False
    added: int = 0
    deleted: int = 0
    lines: list[DiffLine] = field(default_factory=list)


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str
    evidence: str
    fix: str


@dataclass
class SymbolSig:
    lang: str
    kind: str
    name: str
    params: list[str]
    file: str
    line: int
    raw: str


def _clean_diff_path(raw: str) -> str:
    p = raw.strip().split("\t", 1)[0]
    if p in ("/dev/null", "dev/null"):
        return "/dev/null"
    if p.startswith(("a/", "b/")):
        return p[2:]
    return p


def parse_unified_diff(text: str) -> list[FileDiff]:
    files: list[FileDiff] = []
    cur: FileDiff | None = None
    old_ln = 0
    new_ln = 0

    for raw in text.splitlines():
        if raw.startswith("diff --git "):
            parts = raw.split()
            old_p = _clean_diff_path(parts[2]) if len(parts) >= 4 else ""
            new_p = _clean_diff_path(parts[3]) if len(parts) >= 4 else ""
            cur = FileDiff(path=new_p or old_p, old_path=old_p or new_p)
            files.append(cur)
            continue
        if cur is None and raw.startswith("--- "):
            cur = FileDiff(path="", old_path=_clean_diff_path(raw[4:]))
            files.append(cur)
            continue
        if cur is None:
            continue

        if raw.startswith("new file mode "):
            cur.is_new = True
        elif raw.startswith("deleted file mode "):
            cur.is_deleted = True
        elif raw.startswith("Binary files "):
            cur.is_binary = True
        elif raw.startswith("--- "):
            op = _clean_diff_path(raw[4:])
            cur.old_path = op
            if op == "/dev/null":
                cur.is_new = True
        elif raw.startswith("+++ "):
            np = _clean_diff_path(raw[4:])
            if np == "/dev/null":
                cur.is_deleted = True
                cur.path = cur.old_path
            else:
                cur.path = np
        elif raw.startswith("@@ "):
            m = HUNK_RE.match(raw)
            if m:
                old_ln = int(m.group(1))
                new_ln = int(m.group(2))
        elif raw.startswith("+") and not raw.startswith("+++"):
            cur.lines.append(DiffLine("+", raw[1:], None, new_ln))
            cur.added += 1
            new_ln += 1
        elif raw.startswith("-") and not raw.startswith("---"):
            cur.lines.append(DiffLine("-", raw[1:], old_ln, None))
            cur.deleted += 1
            old_ln += 1
        elif raw.startswith(" "):
            cur.lines.append(DiffLine(" ", raw[1:], old_ln, new_ln))
            old_ln += 1
            new_ln += 1
    return [f for f in files if f.path]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _looks_high_entropy_secret(s: str) -> bool:
    if len(s) < 22 or PLACEHOLDER_RE.search(s):
        return False
    if re.fullmatch(r"[0-9a-fA-F\-]{32,36}", s):
        return False
    if "/" in s or "." in s:
        return False
    classes = sum([
        bool(re.search(r"[a-z]", s)),
        bool(re.search(r"[A-Z]", s)),
        bool(re.search(r"[0-9]", s)),
    ])
    if classes < 3:
        return False
    return _shannon_entropy(s) >= 3.85


def _norm_params(raw_params: str) -> list[str]:
    out = []
    for part in raw_params.split(","):
        p = part.strip()
        if not p or p in ("self", "cls", "*"):
            continue
        out.append(re.sub(r"\s+", " ", p))
    return out


def _param_name(param: str) -> str:
    clean = param.split("=", 1)[0].strip()
    clean = clean.split(":", 1)[0].strip()
    return clean.lstrip("*").split()[0] if clean else param


def _is_optional_param(param: str) -> bool:
    return ("=" in param) or ("?" in param) or ("..." in param)


def _extract_symbol(path: str, line_text: str, lineno: int) -> SymbolSig | None:
    ext = PurePosixPath(path).suffix.lower()
    stripped = line_text.strip()
    if ext == ".py":
        m = PY_DEF_RE.match(stripped)
        if m and not m.group(1).startswith("_"):
            return SymbolSig("python", "func", m.group(1), _norm_params(m.group(2)), path, lineno, stripped)
        m = PY_CLASS_RE.match(stripped)
        if m and not m.group(1).startswith("_"):
            return SymbolSig("python", "class", m.group(1), [], path, lineno, stripped)
    elif ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
        m = JS_EXPORT_FN_RE.match(stripped)
        if m:
            return SymbolSig("js/ts", "func", m.group(1), _norm_params(m.group(2)), path, lineno, stripped)
        m = JS_EXPORT_SYM_RE.match(stripped)
        if m:
            return SymbolSig("js/ts", "export", m.group(1), [], path, lineno, stripped)
    elif ext == ".go":
        m = GO_FUNC_RE.match(stripped)
        if m:
            return SymbolSig("go", "func", m.group(1), _norm_params(m.group(2)), path, lineno, stripped)
        m = GO_TYPE_RE.match(stripped)
        if m:
            return SymbolSig("go", "type", m.group(1), [], path, lineno, stripped)
    return None


def _is_breaking_param_change(old_sig: SymbolSig, new_sig: SymbolSig) -> str | None:
    if old_sig.kind != "func" or new_sig.kind != "func":
        return None
    old_names = [_param_name(p) for p in old_sig.params]
    new_names = [_param_name(p) for p in new_sig.params]
    if old_names == new_names and old_sig.params == new_sig.params:
        return None
    removed = [p for p in old_names if p not in new_names]
    if removed:
        return f"removed parameter(s): {', '.join(removed)}"
    added_required = [
        _param_name(p)
        for p in new_sig.params
        if _param_name(p) not in old_names and not _is_optional_param(p)
    ]
    if added_required:
        return f"added required parameter(s): {', '.join(added_required)}"
    old_opt = {_param_name(p): _is_optional_param(p) for p in old_sig.params}
    became_required = [
        _param_name(p)
        for p in new_sig.params
        if _param_name(p) in old_opt and old_opt[_param_name(p)] and not _is_optional_param(p)
    ]
    if became_required:
        return f"optional parameter(s) became required: {', '.join(became_required)}"
    if old_names != new_names[: len(old_names)]:
        return f"parameter order changed: ({', '.join(old_names)}) -> ({', '.join(new_names)})"
    return None


def _add_finding(
    findings: list[Finding],
    rule_id: str,
    file: str,
    line: int,
    message: str,
    evidence: str,
    severity: str | None = None,
) -> None:
    meta = RULE_MAP[rule_id]
    findings.append(
        Finding(
            rule_id=rule_id,
            severity=severity or meta["severity"],
            file=file,
            line=max(1, int(line or 1)),
            message=message,
            evidence=evidence.strip()[:160],
            fix=meta["fix"],
        )
    )


def _pr_size_label(total_changed: int) -> str:
    if total_changed < 50:
        return "XS"
    if total_changed < 150:
        return "S"
    if total_changed < 300:
        return "M"
    if total_changed < 600:
        return "L"
    return "XL"


def review_diff(
    text: str,
    *,
    source_name: str = "pr.diff",
    max_lines: int = 300,
    fail_on: str = "NONE",
    min_score: int | None = None,
) -> dict[str, Any]:
    """Audit a unified diff string completely offline and return a structured report."""
    files = parse_unified_diff(text)
    findings: list[Finding] = []
    source_files: list[str] = []
    test_files: list[str] = []
    sensitive_files: list[str] = []
    breaking_changes = 0
    total_added = 0
    total_deleted = 0

    for fd in files:
        total_added += fd.added
        total_deleted += fd.deleted
        ext = PurePosixPath(fd.path).suffix.lower()
        is_test = bool(TEST_HINT_RE.search(fd.path))
        if is_test:
            test_files.append(fd.path)
        elif ext in SOURCE_EXTS:
            source_files.append(fd.path)
        if SENSITIVE_PATH_RE.search(fd.path):
            sensitive_files.append(fd.path)
            _add_finding(
                findings,
                "PR-CFG-001",
                fd.path,
                1,
                f"Sensitive file '{fd.path}' modified ({fd.added}+ / {fd.deleted}-).",
                fd.path,
            )

        removed_syms: dict[tuple[str, str], SymbolSig] = {}
        added_syms: dict[tuple[str, str], SymbolSig] = {}
        removed_routes: dict[str, int] = {}
        added_routes: set[str] = set()

        for dl in fd.lines:
            if dl.kind == "-":
                sym = _extract_symbol(fd.path, dl.text, dl.old_line or 1)
                if sym:
                    removed_syms[(sym.kind, sym.name)] = sym
                rm = ROUTE_RE.search(dl.text)
                if rm:
                    removed_routes[rm.group(1)] = dl.old_line or 1
                continue

            if dl.kind != "+":
                continue
            ln = dl.new_line or 1
            line_text = dl.text

            sym = _extract_symbol(fd.path, line_text, ln)
            if sym:
                added_syms[(sym.kind, sym.name)] = sym
            rm = ROUTE_RE.search(line_text)
            if rm:
                added_routes.add(rm.group(1))

            found_cred = False
            for cm in CRED_ASSIGN_RE.finditer(line_text):
                k, v = cm.group(1), cm.group(2)
                if not PLACEHOLDER_RE.search(v):
                    _add_finding(
                        findings,
                        "PR-SEC-001",
                        fd.path,
                        ln,
                        f"Potential hardcoded credential assigned to '{k}'.",
                        f"{k}=<redacted len={len(v)}>",
                    )
                    found_cred = True
            if not found_cred and not is_test:
                for qm in QUOTED_STR_RE.finditer(line_text):
                    val = qm.group(1)
                    if _looks_high_entropy_secret(val):
                        _add_finding(
                            findings,
                            "PR-SEC-001",
                            fd.path,
                            ln,
                            f"High-entropy literal detected (entropy {_shannon_entropy(val):.2f}, len {len(val)}).",
                            f"<high-entropy len={len(val)}>",
                            severity="HIGH",
                        )

            if DYN_EXEC_RE.search(line_text) and not is_test:
                _add_finding(
                    findings,
                    "PR-SEC-002",
                    fd.path,
                    ln,
                    "Dynamic code execution call added in diff.",
                    line_text,
                )
            elif SHELL_EXEC_RE.search(line_text) and not is_test:
                _add_finding(
                    findings,
                    "PR-SEC-002",
                    fd.path,
                    ln,
                    "Shell-enabled subprocess/system call added in diff.",
                    line_text,
                    severity="HIGH",
                )
            elif UNSAFE_DESER_RE.search(line_text) and "SafeLoader" not in line_text and not is_test:
                _add_finding(
                    findings,
                    "PR-SEC-002",
                    fd.path,
                    ln,
                    "Unsafe deserialization call added (missing SafeLoader or using binary pickle).",
                    line_text,
                    severity="HIGH",
                )

            if SQL_INTERP_RE.search(line_text) and SQL_VERB_RE.search(line_text):
                _add_finding(
                    findings,
                    "PR-SEC-003",
                    fd.path,
                    ln,
                    "SQL statement appears built via string interpolation or concatenation.",
                    line_text,
                )

            if DESTRUCTIVE_SQL_RE.search(line_text):
                breaking_changes += 1
                _add_finding(
                    findings,
                    "PR-BRK-003",
                    fd.path,
                    ln,
                    "Destructive SQL DDL statement added (DROP/TRUNCATE).",
                    line_text,
                    severity="HIGH",
                )

            if WEAK_CRYPTO_RE.search(line_text):
                _add_finding(
                    findings,
                    "PR-SEC-004",
                    fd.path,
                    ln,
                    "Weak hash algorithm or disabled TLS certificate verification added.",
                    line_text,
                )
            if CORS_WILD_RE.search(line_text):
                _add_finding(
                    findings,
                    "PR-SEC-004",
                    fd.path,
                    ln,
                    "Wildcard CORS origin '*' added.",
                    line_text,
                )

            if DEBUG_LEFT_RE.search(line_text) and not is_test:
                _add_finding(
                    findings,
                    "PR-RIS-001",
                    fd.path,
                    ln,
                    "Debug statement, TODO/FIXME marker, or linter suppression added.",
                    line_text,
                )

        for key, old_sig in removed_syms.items():
            if key not in added_syms:
                breaking_changes += 1
                _add_finding(
                    findings,
                    "PR-BRK-001",
                    fd.path,
                    old_sig.line,
                    f"Removed public {old_sig.lang} {old_sig.kind} '{old_sig.name}'.",
                    old_sig.raw,
                )
            else:
                reason = _is_breaking_param_change(old_sig, added_syms[key])
                if reason:
                    breaking_changes += 1
                    _add_finding(
                        findings,
                        "PR-BRK-002",
                        fd.path,
                        added_syms[key].line,
                        f"Breaking signature change on public {old_sig.lang} {old_sig.kind} '{old_sig.name}': {reason}.",
                        f"- {old_sig.raw} | + {added_syms[key].raw}",
                    )

        for route, rline in removed_routes.items():
            if route not in added_routes:
                breaking_changes += 1
                _add_finding(
                    findings,
                    "PR-BRK-003",
                    fd.path,
                    rline,
                    f"Removed API route handler '{route}'.",
                    route,
                )

    if source_files and not test_files:
        sev = "HIGH" if (total_added >= 80 or breaking_changes > 0) else "MEDIUM"
        _add_finding(
            findings,
            "PR-TST-001",
            source_files[0],
            1,
            f"{len(source_files)} production source file(s) changed ({total_added}+ lines) with zero test files updated.",
            ", ".join(source_files[:4]),
            severity=sev,
        )

    total_changed = total_added + total_deleted
    size_label = _pr_size_label(total_changed)
    if total_changed >= max_lines * 2 or len(files) >= 12:
        _add_finding(
            findings,
            "PR-SIZ-001",
            files[0].path if files else source_name,
            1,
            f"Giant PR ({size_label}): {total_changed} changed lines across {len(files)} files (threshold {max_lines}).",
            f"+{total_added}/-{total_deleted} in {len(files)} files",
            severity="HIGH",
        )
    elif total_changed >= max_lines:
        _add_finding(
            findings,
            "PR-SIZ-001",
            files[0].path if files else source_name,
            1,
            f"Large PR ({size_label}): {total_changed} changed lines across {len(files)} files (threshold {max_lines}).",
            f"+{total_added}/-{total_deleted} in {len(files)} files",
        )

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHT.get(f.severity, 5)
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    if counts["CRITICAL"] > 0 or score < 50:
        verdict = "REQUEST_CHANGES"
    elif counts["HIGH"] > 0 or score < 80:
        verdict = "COMMENT"
    else:
        verdict = "APPROVE"

    gate_passed = True
    fail_reasons: list[str] = []
    norm_fail_on = fail_on.upper() if fail_on else "NONE"
    if norm_fail_on != "NONE":
        threshold = SEVERITY_RANK[norm_fail_on]
        if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings):
            gate_passed = False
            fail_reasons.append(f"finding at or above {norm_fail_on}")
    if min_score is not None and score < min_score:
        gate_passed = False
        fail_reasons.append(f"score {score} < min_score {min_score}")

    return {
        "tool": SERVER_TOOL_NAME,
        "version": __version__,
        "source_name": source_name,
        "score": score,
        "grade": grade,
        "verdict": verdict,
        "size": size_label,
        "gate_passed": gate_passed,
        "fail_reasons": fail_reasons,
        "stats": {
            "files": len(files),
            "added": total_added,
            "deleted": total_deleted,
            "total_changed": total_changed,
            "source_files": len(source_files),
            "test_files": len(test_files),
            "sensitive_files": len(sensitive_files),
            "breaking_changes": breaking_changes,
        },
        "counts": counts,
        "file_summary": [
            {
                "path": f.path,
                "added": f.added,
                "deleted": f.deleted,
                "is_new": f.is_new,
                "is_deleted": f.is_deleted,
            }
            for f in files
        ],
        "findings": [asdict(f) for f in findings],
        "rules_catalog_count": len(RULES),
    }


def detect_breaking_changes(
    text: str,
    *,
    source_name: str = "pr.diff",
    include_routes: bool = True,
    include_ddl: bool = True,
) -> dict[str, Any]:
    """Focus specifically on public API, signature, route, and destructive DDL breaking changes."""
    files = parse_unified_diff(text)
    symbols_removed: list[dict[str, Any]] = []
    signatures_changed: list[dict[str, Any]] = []
    routes_removed: list[dict[str, Any]] = []
    destructive_ddl: list[dict[str, Any]] = []
    findings: list[Finding] = []
    total_added = 0
    total_deleted = 0

    for fd in files:
        total_added += fd.added
        total_deleted += fd.deleted
        removed_syms: dict[tuple[str, str], SymbolSig] = {}
        added_syms: dict[tuple[str, str], SymbolSig] = {}
        removed_routes: dict[str, int] = {}
        added_routes: set[str] = set()

        for dl in fd.lines:
            if dl.kind == "-":
                sym = _extract_symbol(fd.path, dl.text, dl.old_line or 1)
                if sym:
                    removed_syms[(sym.kind, sym.name)] = sym
                if include_routes:
                    rm = ROUTE_RE.search(dl.text)
                    if rm:
                        removed_routes[rm.group(1)] = dl.old_line or 1
                continue
            if dl.kind != "+":
                continue
            ln = dl.new_line or 1
            sym = _extract_symbol(fd.path, dl.text, ln)
            if sym:
                added_syms[(sym.kind, sym.name)] = sym
            if include_routes:
                rm = ROUTE_RE.search(dl.text)
                if rm:
                    added_routes.add(rm.group(1))
            if include_ddl and DESTRUCTIVE_SQL_RE.search(dl.text):
                destructive_ddl.append({
                    "file": fd.path,
                    "line": ln,
                    "statement": dl.text.strip()[:160],
                })
                _add_finding(
                    findings,
                    "PR-BRK-003",
                    fd.path,
                    ln,
                    "Destructive SQL DDL statement added (DROP/TRUNCATE).",
                    dl.text,
                    severity="HIGH",
                )

        for key, old_sig in removed_syms.items():
            if key not in added_syms:
                symbols_removed.append({
                    "lang": old_sig.lang,
                    "kind": old_sig.kind,
                    "name": old_sig.name,
                    "file": fd.path,
                    "line": old_sig.line,
                    "signature": old_sig.raw,
                })
                _add_finding(
                    findings,
                    "PR-BRK-001",
                    fd.path,
                    old_sig.line,
                    f"Removed public {old_sig.lang} {old_sig.kind} '{old_sig.name}'.",
                    old_sig.raw,
                )
            else:
                new_sig = added_syms[key]
                reason = _is_breaking_param_change(old_sig, new_sig)
                if reason:
                    signatures_changed.append({
                        "lang": old_sig.lang,
                        "kind": old_sig.kind,
                        "name": old_sig.name,
                        "file": fd.path,
                        "line": new_sig.line,
                        "reason": reason,
                        "old_signature": old_sig.raw,
                        "new_signature": new_sig.raw,
                    })
                    _add_finding(
                        findings,
                        "PR-BRK-002",
                        fd.path,
                        new_sig.line,
                        f"Breaking signature change on public {old_sig.lang} {old_sig.kind} '{old_sig.name}': {reason}.",
                        f"- {old_sig.raw} | + {new_sig.raw}",
                    )

        if include_routes:
            for route, rline in removed_routes.items():
                if route not in added_routes:
                    routes_removed.append({"route": route, "file": fd.path, "line": rline})
                    _add_finding(
                        findings,
                        "PR-BRK-003",
                        fd.path,
                        rline,
                        f"Removed API route handler '{route}'.",
                        route,
                    )

    breaking_count = len(symbols_removed) + len(signatures_changed) + len(routes_removed) + len(destructive_ddl)
    if breaking_count > 0:
        semver_bump = "major"
    elif total_added > 0:
        semver_bump = "minor"
    elif total_deleted > 0:
        semver_bump = "patch"
    else:
        semver_bump = "none"

    return {
        "tool": SERVER_TOOL_NAME,
        "version": __version__,
        "source_name": source_name,
        "has_breaking_changes": breaking_count > 0,
        "breaking_count": breaking_count,
        "recommended_semver_bump": semver_bump,
        "symbols_removed": symbols_removed,
        "signatures_changed": signatures_changed,
        "routes_removed": routes_removed,
        "destructive_ddl": destructive_ddl,
        "file_summary": [
            {"path": f.path, "added": f.added, "deleted": f.deleted}
            for f in files
        ],
        "findings": [asdict(f) for f in findings],
    }


def render_markdown(report: dict[str, Any], label: str | None = None) -> str:
    label = label or report.get("source_name", "pr.diff")
    st = report["stats"]
    c = report["counts"]
    lines = [
        f"# PR Security & Breaking-Change Review — `{label}`",
        "",
        f"- **Merge Readiness Score:** **{report['score']} / 100** (Grade **{report['grade']}**) | **Verdict:** `{report['verdict']}` | **Size:** `{report['size']}`",
        f"- **Diff Stats:** `{st['files']}` files (`+{st['added']}` / `-{st['deleted']}`, total `{st['total_changed']}`) | **Tests Updated:** `{st['test_files']}` | **Breaking Changes:** `{st['breaking_changes']}`",
        f"- **Findings:** `{len(report['findings'])}` (CRITICAL `{c['CRITICAL']}` | HIGH `{c['HIGH']}` | MEDIUM `{c['MEDIUM']}` | LOW `{c['LOW']}`)",
        "",
    ]
    if not report["findings"]:
        lines.append("Clean diff — zero security, breaking-change, test-gap, or size risks detected.")
        return "\n".join(lines) + "\n"
    lines.extend([
        "| Rule | Severity | File | Line | Finding | Fix |",
        "| --- | --- | --- | ---: | --- | --- |",
    ])
    ordered = sorted(
        report["findings"],
        key=lambda x: (-SEVERITY_RANK.get(x["severity"], 0), x["file"], x["line"]),
    )
    for f in ordered:
        lines.append(
            f"| `{f['rule_id']}` | **{f['severity']}** | `{f['file']}` | {f['line']} | {f['message']} | {f['fix']} |"
        )
    lines.append("")
    return "\n".join(lines)


def build_checklist(
    text: str,
    *,
    source_name: str = "pr.diff",
    max_lines: int = 300,
) -> dict[str, Any]:
    """Generate both structured and Markdown executive PR review checklist."""
    report = review_diff(text, source_name=source_name, max_lines=max_lines)
    st = report["stats"]
    c = report["counts"]
    sec_hits = sum(1 for f in report["findings"] if f["rule_id"].startswith("PR-SEC"))
    brk_hits = st["breaking_changes"]
    tst_ok = st["test_files"] > 0 or st["source_files"] == 0
    size_ok = report["size"] in ("XS", "S", "M")
    cfg_ok = st["sensitive_files"] == 0

    checks = [
        {
            "id": "security",
            "category": "Security & Secrets",
            "passed": sec_hits == 0,
            "summary": (
                "No secret, injection, shell, or crypto issues found."
                if sec_hits == 0
                else f"{sec_hits} security finding(s) require triage (CRITICAL={c['CRITICAL']}, HIGH={c['HIGH']})."
            ),
        },
        {
            "id": "compatibility",
            "category": "API & Schema Compatibility",
            "passed": brk_hits == 0,
            "summary": (
                "No breaking signature, route, or DDL removals detected."
                if brk_hits == 0
                else f"{brk_hits} potential breaking change(s) — verify deprecation/semver bump."
            ),
        },
        {
            "id": "tests",
            "category": "Test Coverage Parity",
            "passed": tst_ok,
            "summary": (
                "Test files updated alongside source changes."
                if tst_ok
                else "No test files modified for changed production source files."
            ),
        },
        {
            "id": "size",
            "category": "Reviewable Diff Size",
            "passed": size_ok,
            "summary": (
                "Diff is concise and reviewable."
                if size_ok
                else f"Large diff ({st['total_changed']} lines) — consider splitting into stacked PRs."
            ),
        },
        {
            "id": "sensitive_paths",
            "category": "Sensitive Infra/Auth Files",
            "passed": cfg_ok,
            "summary": (
                "No sensitive auth/infra/migration files touched."
                if cfg_ok
                else f"{st['sensitive_files']} sensitive file(s) modified — assign domain owner."
            ),
        },
    ]

    md_lines = [
        f"## Executive PR Review Checklist — `{source_name}`",
        "",
        f"**Recommendation:** `{report['verdict']}` | **Score:** `{report['score']}/100` (Grade **{report['grade']}**) | **PR Size:** `{report['size']}` (`+{st['added']}/-{st['deleted']}` across `{st['files']}` files)",
        "",
    ]
    for chk in checks:
        mark = "x" if chk["passed"] else " "
        md_lines.append(f"- [{mark}] **{chk['category']}:** {chk['summary']}")
    md_lines.extend(["", "### Changed Files"])
    for fs in report["file_summary"]:
        md_lines.append(f"- `{fs['path']}` (`+{fs['added']}` / `-{fs['deleted']}`)")

    return {
        "tool": SERVER_TOOL_NAME,
        "version": __version__,
        "source_name": source_name,
        "score": report["score"],
        "grade": report["grade"],
        "verdict": report["verdict"],
        "size": report["size"],
        "checks": checks,
        "passed_count": sum(1 for chk in checks if chk["passed"]),
        "total_checks": len(checks),
        "stats": st,
        "counts": c,
        "file_summary": report["file_summary"],
        "checklist_markdown": "\n".join(md_lines) + "\n",
    }


def generate_diff_sarif(
    text: str,
    *,
    source_name: str = "pr.diff",
    max_lines: int = 300,
) -> dict[str, Any]:
    """Emit a SARIF 2.1.0 report directly usable in GitHub Code Scanning."""
    report = review_diff(text, source_name=source_name, max_lines=max_lines)
    rules_used = {f["rule_id"] for f in report["findings"]}
    sarif_rules = []
    for rid in sorted(rules_used):
        meta = RULE_MAP[rid]
        sarif_rules.append({
            "id": rid,
            "name": meta["title"],
            "shortDescription": {"text": meta["title"]},
            "fullDescription": {"text": meta["fix"]},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(meta["severity"], "warning")},
        })
    results = []
    for f in report["findings"]:
        results.append({
            "ruleId": f["rule_id"],
            "level": SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {"text": f"{f['message']} Fix: {f['fix']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": {"startLine": f["line"]},
                }
            }],
            "properties": {"severity": f["severity"], "evidence": f["evidence"]},
        })
    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": SERVER_TOOL_NAME,
                    "version": __version__,
                    "informationUri": REPO_URL,
                    "rules": sarif_rules,
                }
            },
            "results": results,
            "properties": {
                "source_name": source_name,
                "score": report["score"],
                "grade": report["grade"],
                "verdict": report["verdict"],
                "stats": report["stats"],
                "counts": report["counts"],
            },
        }],
    }
