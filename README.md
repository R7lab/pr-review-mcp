# PR Review MCP (`pr-review-mcp`)

Zero-dependency, 100% offline, open-source **Model Context Protocol (MCP `2025-03-26`)** server for **Git Diff Security Auditing, Breaking-Change Detection, Executive PR Checklists, and SARIF 2.1.0 Reporting**.

- **Zero runtime dependencies** — pure Python `>=3.10` standard library only.
- **Zero API keys / zero network calls** — every tool runs locally with `openWorldHint: false`.
- **Dual transport** — `stdio` (default, Claude Desktop / Cursor / Windsurf / Cline) and Streamable HTTP (`--http --port 8080`, with `/healthz`, `GET /mcp -> 405`, `DELETE /mcp -> 204`, and `Mcp-Session-Id`).
- **Multi-arch GHCR OCI image** — `ghcr.io/r7lab/pr-review-mcp:1.0.0` (`linux/amd64`, `linux/arm64`, non-root UID `10001`).
- **MIT licensed** — free for local dev, CI gates, and internal engineering teams.

## Tools

| Tool | Purpose |
| --- | --- |
| `review_unified_diff` | Full offline audit of a unified/git diff: redacted hardcoded credentials, high-entropy literals, dynamic execution, shell invocation, unsafe deserialization, SQL interpolation, weak crypto/TLS, wildcard CORS, breaking signatures, missing test parity, sensitive paths, giant-PR risk, merge readiness score (`0–100`), grade (`A–F`), and verdict (`APPROVE` / `COMMENT` / `REQUEST_CHANGES`). |
| `detect_breaking_changes` | Focused backwards-compatibility scan across Python, JS/TS, and Go for removed public functions/classes/exports/types, removed/reordered/newly-required parameters, optional params turned required, removed `@app`/`@router` routes, and destructive SQL DDL (`DROP`/`TRUNCATE`), plus recommended semver bump (`major`/`minor`/`patch`/`none`). |
| `generate_pr_checklist` | Structured JSON and ready-to-paste Markdown executive PR review checklist across 5 merge gates (Security & Secrets, API/Schema Compatibility, Test Parity, Diff Size, Sensitive Infra/Auth Paths). |
| `generate_diff_sarif` | Emits valid **SARIF 2.1.0** JSON with rule metadata, severities, file/line locations, and fix guidance for GitHub Code Scanning and CI pipelines. |

All 4 tools advertise `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false`.

## Quick Start

### 1. Run via Docker / GHCR (zero Python setup)

```json
{
  "mcpServers": {
    "pr-review": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/r7lab/pr-review-mcp:1.0.0"]
    }
  }
}
```

### 2. Run locally from source (pure Python stdlib `>=3.10`)

```bash
git clone https://github.com/R7lab/pr-review-mcp.git
cd pr-review-mcp
python3 -m pr_review_mcp --stdio
```

Or install the console script editable:

```bash
pip install --no-deps -e .
pr-review-mcp --stdio
```

### 3. Streamable HTTP mode

```bash
python3 -m pr_review_mcp --http --host 127.0.0.1 --port 8080
# Endpoints:
#   POST   /mcp     (JSON-RPC 2.0, returns Mcp-Session-Id on initialize)
#   DELETE /mcp     (204, terminates session)
#   GET    /mcp     (405 Method Not Allowed)
#   GET    /healthz (200 JSON health status)
```

## Example `review_unified_diff` Rules (11 Checks)

| Rule ID | Severity | Check |
| --- | --- | --- |
| `PR-SEC-001` | `CRITICAL` / `HIGH` | Hardcoded credential assignment (always redacted) or high-entropy literal |
| `PR-SEC-002` | `CRITICAL` / `HIGH` | Dynamic execution, shell invocation, or unsafe deserialization |
| `PR-SEC-003` | `HIGH` | SQL string interpolation or concatenation |
| `PR-SEC-004` | `MEDIUM` | Weak hash (`md5`/`sha1`), disabled TLS verification, or wildcard CORS |
| `PR-BRK-001` | `HIGH` | Removed public Python/JS/TS/Go function, class, type, or export |
| `PR-BRK-002` | `HIGH` | Breaking public parameter change (removed, reordered, newly required, or lost default) |
| `PR-BRK-003` | `MEDIUM` / `HIGH` | Removed API route handler or destructive SQL DDL (`DROP`/`TRUNCATE`) |
| `PR-TST-001` | `MEDIUM` / `HIGH` | Production source modified without test updates |
| `PR-SIZ-001` | `MEDIUM` / `HIGH` | Large / giant PR exceeding configurable `max_lines` |
| `PR-CFG-001` | `MEDIUM` | Sensitive auth, infra, CI, or migration file modified |
| `PR-RIS-001` | `LOW` | Debug leftover, `TODO`/`FIXME`, or linter suppression marker |

## Verification

```bash
python3 -m compileall -q pr_review_mcp tests
python3 -m unittest discover -s tests -v
mcp-publisher validate server.json
```

## Related R7lab Tools

- **Git Diff, PR Security & Breaking-Change Review CLI Pro (`$7`)**: Standalone zero-dep Python unified-diff & local git-diff reviewer CLI with breaking-signature detection, redacted secret scanning, executive PR checklists, and SARIF 2.1.0 CI export — **[git-diff-pr-security-breaking-change-review-cli-pro](https://www.agensi.io/skills/git-diff-pr-security-breaking-change-review-cli-pro)**.
- **OpenAPI Security Pro (`$9`)**: Combine PR diff review with full OpenAPI spec + live OWASP API security & latency grading — **[openapi-spec-owasp-api-security-latency-auditor-pro](https://www.agensi.io/skills/openapi-spec-owasp-api-security-latency-auditor-pro)**.
- **Agent Security Pro (`$9`)**: Static prompt-injection & AI agent skill security scanner with SARIF export — **[ai-agent-skill-prompt-injection-security-auditor-pro](https://www.agensi.io/skills/ai-agent-skill-prompt-injection-security-auditor-pro)**.
- **Hosted Remote MCP Hub**: Explore R7lab's live remote Streamable HTTP MCP suite at **[https://r7ai.xyz/mcp](https://r7ai.xyz/mcp)**.

## License

MIT — Copyright (c) 2026 R7lab.
