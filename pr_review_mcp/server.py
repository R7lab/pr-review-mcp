#!/usr/bin/env python3
"""Standalone pure-stdlib MCP 2025-03-26 server for Git Diff, PR Security,
Breaking-Change & SARIF 2.1.0 Review.

Zero external dependencies, zero API keys, 100% offline local computation.

Supports both transports:
- stdio (default, or `--stdio`): Claude Desktop, Cursor, Windsurf, Cline, etc.
  Zero stray stdout logs; all diagnostics go strictly to stderr.
- Streamable HTTP (`--http --port 8080`): JSON-RPC 2.0 over POST /mcp (or POST /),
  GET /healthz, DELETE /mcp (204), GET /mcp (405).
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
import threading
from typing import Any
import uuid

from . import __version__
from .engine import (
    build_checklist,
    detect_breaking_changes,
    generate_diff_sarif,
    render_markdown,
    review_diff,
)

SERVER_NAME = "pr-review-mcp"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"
MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_CONTENT_LEN = 2 * 1024 * 1024  # 2M chars
MAX_LABEL_LEN = 128

_VALID_FAIL_ON = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")

_READ_ONLY_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "review_unified_diff",
        "title": "Unified Diff Security, Quality & Breaking-Change Review",
        "description": (
            "Statically review a unified/git diff completely offline. Flags hardcoded credentials "
            "(values redacted), high-entropy literals, risky dynamic execution, shell invocation, "
            "unsafe deserialization, SQL string interpolation, weak crypto/TLS, wildcard CORS, "
            "removed/changed public signatures (Python/JS/TS/Go), removed routes, destructive SQL DDL, "
            "sensitive auth/infra/CI paths, missing test updates, and giant-PR blind spots."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "diff": {
                    "type": "string",
                    "description": "Raw unified diff text (e.g., output of `git diff --no-color`).",
                },
                "source_name": {
                    "type": "string",
                    "default": "pr.diff",
                    "description": "Optional filename/PR label shown in the review report.",
                },
                "max_lines": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 300,
                    "description": "Threshold of changed lines before flagging a large PR (default: 300).",
                },
                "fail_on": {
                    "type": "string",
                    "enum": list(_VALID_FAIL_ON),
                    "default": "NONE",
                    "description": "Optional CI gate severity threshold used to compute `gate_passed`.",
                },
                "min_score": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 100,
                    "description": "Optional minimum merge readiness score (0-100) for `gate_passed`.",
                },
                "include_markdown": {
                    "type": "boolean",
                    "default": False,
                    "description": "When true, include a formatted Markdown review table alongside JSON.",
                },
            },
            "required": ["diff"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "detect_breaking_changes",
        "title": "Public API, Route & DDL Breaking-Change Detector",
        "description": (
            "Inspect a unified diff offline for backwards-incompatible changes across Python, "
            "JavaScript/TypeScript, and Go: removed public functions/classes/exports/types, "
            "removed/reordered/newly-required parameters, optional parameters turned required, "
            "removed API routes, and destructive SQL DDL (DROP TABLE/COLUMN, TRUNCATE TABLE). "
            "Returns a recommended semver bump (`major`, `minor`, `patch`, `none`)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "diff": {
                    "type": "string",
                    "description": "Raw unified diff text to scan for breaking changes.",
                },
                "source_name": {
                    "type": "string",
                    "default": "pr.diff",
                    "description": "Optional label for the report.",
                },
                "include_routes": {
                    "type": "boolean",
                    "default": True,
                    "description": "Flag removed `@app`/`@router` HTTP route handlers (default: true).",
                },
                "include_ddl": {
                    "type": "boolean",
                    "default": True,
                    "description": "Flag destructive SQL DDL statements such as DROP/TRUNCATE (default: true).",
                },
            },
            "required": ["diff"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "generate_pr_checklist",
        "title": "Executive PR Review Checklist Generator",
        "description": (
            "Generate a structured and Markdown executive GitHub PR review checklist covering "
            "security/secrets, API/schema compatibility, test coverage parity, diff size, and "
            "sensitive auth/infra/CI paths, complete with merge recommendation and changed-file summary."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "diff": {
                    "type": "string",
                    "description": "Raw unified diff text to summarize into a PR checklist.",
                },
                "source_name": {
                    "type": "string",
                    "default": "pr.diff",
                    "description": "Optional PR/diff label shown in the checklist heading.",
                },
                "max_lines": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 300,
                    "description": "Diff size threshold for the reviewable-size check (default: 300).",
                },
            },
            "required": ["diff"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "generate_diff_sarif",
        "title": "SARIF 2.1.0 PR Security Report Generator",
        "description": (
            "Analyze a unified diff offline and emit a valid SARIF 2.1.0 JSON report with rule "
            "definitions, severities, physical file/line locations, and remediation guidance, "
            "ready for GitHub Code Scanning or CI security gates."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "diff": {
                    "type": "string",
                    "description": "Raw unified diff text to convert into SARIF 2.1.0 findings.",
                },
                "source_name": {
                    "type": "string",
                    "default": "pr.diff",
                    "description": "Optional label stored in `runs[0].properties.source_name`.",
                },
                "max_lines": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 300,
                    "description": "Diff size threshold for PR-SIZ-001 (default: 300).",
                },
            },
            "required": ["diff"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY_ANNOTATIONS,
    },
]

_TOOL_SCHEMAS = {t["name"]: t["inputSchema"] for t in TOOLS}


def _check_unexpected_args(tool_name: str, args: dict[str, Any]) -> None:
    allowed = set(_TOOL_SCHEMAS[tool_name]["properties"].keys())
    extra = sorted(k for k in args.keys() if k not in allowed)
    if extra:
        raise ValueError(f"Unexpected argument(s) for '{tool_name}': {', '.join(extra)}.")


def _validate_str(
    args: dict[str, Any],
    key: str,
    *,
    required: bool = False,
    allow_empty: bool = False,
    max_len: int = MAX_CONTENT_LEN,
    default: str = "",
) -> str:
    if key not in args or args[key] is None:
        if required:
            raise ValueError(f"Missing required argument '{key}'.")
        return default
    val = args[key]
    if not isinstance(val, str):
        raise ValueError(f"'{key}' must be a string.")
    if len(val) > max_len:
        raise ValueError(f"'{key}' exceeds maximum length ({max_len} chars).")
    if required and not allow_empty and not val.strip():
        raise ValueError(f"'{key}' must not be empty.")
    return val


def _validate_bool(args: dict[str, Any], key: str, default: bool = False) -> bool:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, bool):
        raise ValueError(f"'{key}' must be a boolean.")
    return val


def _validate_int(
    args: dict[str, Any],
    key: str,
    default: int | None,
    *,
    minimum: int = 1,
    maximum: int | None = None,
) -> int | None:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"'{key}' must be an integer.")
    if val < minimum:
        raise ValueError(f"'{key}' must be >= {minimum}.")
    if maximum is not None and val > maximum:
        raise ValueError(f"'{key}' must be <= {maximum}.")
    return val


def _validate_enum(args: dict[str, Any], key: str, allowed: tuple[str, ...], default: str) -> str:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, str) or val.upper() not in allowed:
        raise ValueError(f"'{key}' must be one of {list(allowed)}.")
    return val.upper()


def execute_tool(name: str, arguments: dict[str, Any] | None) -> tuple[bool, dict[str, Any] | str]:
    """Execute one MCP tool safely. Returns (is_error, payload)."""
    if name not in _TOOL_SCHEMAS:
        return True, f"Unknown tool: {name!r}"

    args = {} if arguments is None else arguments
    if not isinstance(args, dict):
        return True, "Tool arguments must be a JSON object."

    try:
        _check_unexpected_args(name, args)

        if name == "review_unified_diff":
            diff = _validate_str(args, "diff", required=True, allow_empty=True)
            source_name = (
                _validate_str(args, "source_name", max_len=MAX_LABEL_LEN, default="pr.diff").strip()
                or "pr.diff"
            )
            max_lines = _validate_int(args, "max_lines", 300, minimum=1) or 300
            fail_on = _validate_enum(args, "fail_on", _VALID_FAIL_ON, "NONE")
            min_score = _validate_int(args, "min_score", None, minimum=0, maximum=100)
            include_md = _validate_bool(args, "include_markdown", False)
            report = review_diff(
                diff,
                source_name=source_name,
                max_lines=max_lines,
                fail_on=fail_on,
                min_score=min_score,
            )
            if include_md:
                report["markdown"] = render_markdown(report, source_name)
            return False, report

        if name == "detect_breaking_changes":
            diff = _validate_str(args, "diff", required=True, allow_empty=True)
            source_name = (
                _validate_str(args, "source_name", max_len=MAX_LABEL_LEN, default="pr.diff").strip()
                or "pr.diff"
            )
            include_routes = _validate_bool(args, "include_routes", True)
            include_ddl = _validate_bool(args, "include_ddl", True)
            report = detect_breaking_changes(
                diff,
                source_name=source_name,
                include_routes=include_routes,
                include_ddl=include_ddl,
            )
            return False, report

        if name == "generate_pr_checklist":
            diff = _validate_str(args, "diff", required=True, allow_empty=True)
            source_name = (
                _validate_str(args, "source_name", max_len=MAX_LABEL_LEN, default="pr.diff").strip()
                or "pr.diff"
            )
            max_lines = _validate_int(args, "max_lines", 300, minimum=1) or 300
            report = build_checklist(diff, source_name=source_name, max_lines=max_lines)
            return False, report

        if name == "generate_diff_sarif":
            diff = _validate_str(args, "diff", required=True, allow_empty=True)
            source_name = (
                _validate_str(args, "source_name", max_len=MAX_LABEL_LEN, default="pr.diff").strip()
                or "pr.diff"
            )
            max_lines = _validate_int(args, "max_lines", 300, minimum=1) or 300
            report = generate_diff_sarif(diff, source_name=source_name, max_lines=max_lines)
            return False, report

        return True, f"Unhandled tool: {name!r}"

    except ValueError as exc:
        return True, f"Invalid input: {exc}"
    except Exception as exc:
        return True, f"Tool execution error ({type(exc).__name__}): {exc}"


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any | None = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def handle_rpc_message(msg: Any) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request or notification. Returns None for notifications."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object.")

    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return _jsonrpc_error(msg.get("id"), -32600, "Invalid Request: missing or invalid 'method'.")

    is_notification = "id" not in msg
    req_id = msg.get("id")
    params = msg.get("params")
    if params is None:
        params = {}
    elif not isinstance(params, dict):
        if is_notification:
            return None
        return _jsonrpc_error(req_id, -32602, "Invalid params: expected object.")

    if method.startswith("notifications/") or is_notification:
        return None

    if method == "initialize":
        requested_ver = params.get("protocolVersion")
        proto = requested_ver if requested_ver in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": proto,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": __version__,
                },
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOLS})

    if method == "tools/call":
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return _jsonrpc_error(req_id, -32602, "Invalid params: missing tool 'name'.")
        if tool_name not in _TOOL_SCHEMAS:
            return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name!r}")
        tool_args = params.get("arguments", {})
        is_error, payload = execute_tool(tool_name, tool_args)
        text = payload if isinstance(payload, str) else json.dumps(payload, indent=2, ensure_ascii=False)
        return _jsonrpc_result(
            req_id,
            {
                "content": [{"type": "text", "text": text}],
                "isError": is_error,
            },
        )

    if method in ("resources/list", "resources/templates/list"):
        key = "resources" if method == "resources/list" else "resourceTemplates"
        return _jsonrpc_result(req_id, {key: []})

    if method == "prompts/list":
        return _jsonrpc_result(req_id, {"prompts": []})

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method!r}")


def run_stdio() -> int:
    """Run newline-delimited JSON-RPC 2.0 MCP server over stdin/stdout."""
    stdout = sys.stdout
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            err = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            stdout.write(json.dumps(err, separators=(",", ":")) + "\n")
            stdout.flush()
            continue

        if isinstance(parsed, list):
            if not parsed:
                err = _jsonrpc_error(None, -32600, "Invalid Request: empty batch.")
                stdout.write(json.dumps(err, separators=(",", ":")) + "\n")
                stdout.flush()
                continue
            responses = []
            for item in parsed:
                resp = handle_rpc_message(item)
                if resp is not None:
                    responses.append(resp)
            if responses:
                stdout.write(json.dumps(responses, separators=(",", ":")) + "\n")
                stdout.flush()
        else:
            resp = handle_rpc_message(parsed)
            if resp is not None:
                stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
                stdout.flush()
    return 0


class _SessionStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: set[str] = set()

    def create(self) -> str:
        sid = uuid.uuid4().hex
        with self._lock:
            if len(self._sessions) > 4096:
                self._sessions.clear()
            self._sessions.add(sid)
        return sid

    def delete(self, sid: str) -> None:
        with self._lock:
            self._sessions.discard(sid)


def _make_http_handler(sessions: _SessionStore) -> type[BaseHTTPRequestHandler]:
    class MCPHTTPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            sys.stderr.write(f"[{SERVER_NAME}] {self.address_string()} - {format % args}\n")

        def _send_cors_headers(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
            self.send_header(
                "Access-Control-Allow-Headers",
                "Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
            )
            self.send_header("Access-Control-Expose-Headers", "Mcp-Session-Id")

        def _send_json(self, status: int, body: Any, *, session_id: str | None = None) -> None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self._send_cors_headers()
            if session_id:
                self.send_header("Mcp-Session-Id", session_id)
            self.end_headers()
            self.wfile.write(data)

        def _send_empty(
            self,
            status: int,
            *,
            allow: str | None = None,
            session_id: str | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self._send_cors_headers()
            if allow:
                self.send_header("Allow", allow)
            if session_id:
                self.send_header("Mcp-Session-Id", session_id)
            self.end_headers()

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._send_empty(204)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                self._send_json(
                    200,
                    {"status": "ok", "server": SERVER_NAME, "version": __version__},
                )
                return
            if path == "/":
                self._send_json(
                    200,
                    {
                        "name": SERVER_NAME,
                        "version": __version__,
                        "protocol": DEFAULT_PROTOCOL_VERSION,
                        "transport": "streamable-http",
                        "endpoint": "/mcp",
                        "tools": [t["name"] for t in TOOLS],
                    },
                )
                return
            if path == "/mcp":
                self._send_empty(405, allow="POST, DELETE, OPTIONS")
                return
            self._send_json(404, {"error": "Not found"})

        def do_DELETE(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path not in ("/mcp", "/"):
                self._send_json(404, {"error": "Not found"})
                return
            sid = self.headers.get("Mcp-Session-Id")
            if sid:
                sessions.delete(sid)
            self._send_empty(204)

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path not in ("/mcp", "/"):
                self._send_json(404, {"error": "Not found"})
                return

            cl_raw = self.headers.get("Content-Length")
            try:
                content_length = int(cl_raw) if cl_raw is not None else 0
            except ValueError:
                self._send_json(400, _jsonrpc_error(None, -32700, "Invalid Content-Length header."))
                return
            if content_length < 0 or content_length > MAX_HTTP_BODY_BYTES:
                self._send_json(413, _jsonrpc_error(None, -32600, "Request body exceeds 4 MiB limit."))
                return

            raw_body = self.rfile.read(content_length) if content_length > 0 else b""
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, _jsonrpc_error(None, -32700, f"Parse error: {exc}"))
                return

            sid = self.headers.get("Mcp-Session-Id")
            if isinstance(parsed, list):
                if not parsed:
                    self._send_json(400, _jsonrpc_error(None, -32600, "Invalid Request: empty batch."))
                    return
                responses = []
                for item in parsed:
                    if isinstance(item, dict) and item.get("method") == "initialize" and not sid:
                        sid = sessions.create()
                    resp = handle_rpc_message(item)
                    if resp is not None:
                        responses.append(resp)
                if not responses:
                    self._send_empty(202)
                else:
                    self._send_json(200, responses, session_id=sid)
                return

            if isinstance(parsed, dict) and parsed.get("method") == "initialize" and not sid:
                sid = sessions.create()
            resp = handle_rpc_message(parsed)
            if resp is None:
                self._send_empty(202)
            else:
                self._send_json(200, resp, session_id=sid)

    return MCPHTTPHandler


def run_http(host: str, port: int) -> int:
    sessions = _SessionStore()
    server = ThreadingHTTPServer((host, port), _make_http_handler(sessions))
    sys.stderr.write(
        f"[{SERVER_NAME}] v{__version__} listening on http://{host}:{port}/mcp "
        f"(Streamable HTTP, MCP {DEFAULT_PROTOCOL_VERSION})\n"
    )
    sys.stderr.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pr-review-mcp",
        description=(
            "Zero-dependency offline open-source Git Diff, PR Security, Breaking-Change & "
            "SARIF 2.1.0 Review MCP server (pure Python stdlib)."
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--stdio", action="store_true", help="Run over stdio transport (default).")
    mode.add_argument("--http", action="store_true", help="Run over Streamable HTTP transport.")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8080, help="HTTP bind port (default: 8080).")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.http:
        return run_http(args.host, args.port)
    return run_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
