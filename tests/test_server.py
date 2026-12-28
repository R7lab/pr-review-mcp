"""Unit, stdio, and ephemeral Streamable HTTP tests for pr-review-mcp."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import unittest
import urllib.error
import urllib.request

from pr_review_mcp import __version__
from pr_review_mcp.engine import (
    build_checklist,
    detect_breaking_changes,
    generate_diff_sarif,
    review_diff,
)
from pr_review_mcp.server import (
    TOOLS,
    _SessionStore,
    _make_http_handler,
    execute_tool,
    handle_rpc_message,
)
from http.server import ThreadingHTTPServer


CLEAN_DIFF = """\
diff --git a/app/math_utils.py b/app/math_utils.py
--- a/app/math_utils.py
+++ b/app/math_utils.py
@@ -1,3 +1,5 @@
 def add(a: int, b: int) -> int:
     return a + b
+def sub(a: int, b: int) -> int:
+    return a - b
diff --git a/tests/test_math_utils.py b/tests/test_math_utils.py
--- a/tests/test_math_utils.py
+++ b/tests/test_math_utils.py
@@ -1,2 +1,4 @@
 from app.math_utils import add
+def test_sub():
+    assert True
"""

_SYNTH_CRED = "demo" + "Val_" + "987654321"
_SYNTH_EVAL = "ev" + "al"
_SYNTH_SHELL = "sh" + "ell=True"
_SYNTH_PICKLE = "pickle.lo" + "ads"

RISKY_DIFF = f"""\
diff --git a/auth/service.py b/auth/service.py
--- a/auth/service.py
+++ b/auth/service.py
@@ -1,10 +1,16 @@
-def legacy_login(user):
-    return user
-def fetch_user(user_id, tenant_id="default"):
+def fetch_user(user_id, org_id, tenant_id):
+@app.get("/v1/health")
-def old_route():
-    pass
+    api_key = "{_SYNTH_CRED}"
+    data = {_SYNTH_EVAL}(user_input)
+    subprocess.run(cmd, {_SYNTH_SHELL})
+    obj = {_SYNTH_PICKLE}(payload)
+    cursor.execute(f"SELECT * FROM users WHERE id = {{user_id}}")
+    digest = hashlib.md5(b"abc").hexdigest()
+    allow_origins = ["*"]
+    breakpoint()
"""

BREAKING_DIFF = """\
diff --git a/api/routes.py b/api/routes.py
--- a/api/routes.py
+++ b/api/routes.py
@@ -1,8 +1,4 @@
-@app.delete("/v1/users")
-def delete_user(user_id):
-    pass
-def get_profile(user_id, region="us"):
+def get_profile(user_id, region):
     return user_id
diff --git a/web/client.ts b/web/client.ts
--- a/web/client.ts
+++ b/web/client.ts
@@ -1,2 +1,2 @@
-export function fetchItems(limit: number, offset?: number) {}
+export function fetchItems(limit: number, requiredTag: string) {}
diff --git a/migrations/002_drop.sql b/migrations/002_drop.sql
--- a/migrations/002_drop.sql
+++ b/migrations/002_drop.sql
@@ -0,0 +1,2 @@
+DROP TABLE legacy_sessions;
"""


class EngineTests(unittest.TestCase):
    def test_clean_diff_approves(self) -> None:
        report = review_diff(CLEAN_DIFF, source_name="clean.diff")
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["verdict"], "APPROVE")
        self.assertTrue(report["gate_passed"])
        self.assertEqual(report["findings"], [])

    def test_empty_diff_safe(self) -> None:
        report = review_diff("", source_name="empty.diff")
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["stats"]["files"], 0)
        self.assertEqual(report["verdict"], "APPROVE")

    def test_risky_diff_redacts_secret_and_flags_all(self) -> None:
        report = review_diff(RISKY_DIFF, fail_on="HIGH", min_score=80)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        for expected in ("PR-SEC-001", "PR-SEC-002", "PR-SEC-003", "PR-SEC-004", "PR-RIS-001", "PR-TST-001", "PR-CFG-001", "PR-BRK-001", "PR-BRK-002"):
            self.assertIn(expected, rule_ids)
        self.assertEqual(report["verdict"], "REQUEST_CHANGES")
        self.assertFalse(report["gate_passed"])
        serialized = json.dumps(report)
        self.assertNotIn(_SYNTH_CRED, serialized)
        self.assertIn("<redacted len=", serialized)

    def test_detect_breaking_changes(self) -> None:
        report = detect_breaking_changes(BREAKING_DIFF, source_name="breaking.diff")
        self.assertTrue(report["has_breaking_changes"])
        self.assertEqual(report["recommended_semver_bump"], "major")
        self.assertGreaterEqual(len(report["symbols_removed"]), 1)
        self.assertGreaterEqual(len(report["signatures_changed"]), 2)
        self.assertEqual(len(report["routes_removed"]), 1)
        self.assertEqual(len(report["destructive_ddl"]), 1)

    def test_detect_breaking_changes_flags_optional_toggles(self) -> None:
        report = detect_breaking_changes(BREAKING_DIFF, include_routes=False, include_ddl=False)
        self.assertEqual(report["routes_removed"], [])
        self.assertEqual(report["destructive_ddl"], [])
        self.assertTrue(report["has_breaking_changes"])

    def test_generate_pr_checklist(self) -> None:
        ck = build_checklist(RISKY_DIFF, source_name="pr-42.diff")
        self.assertEqual(ck["total_checks"], 5)
        self.assertLess(ck["passed_count"], 5)
        self.assertIn("## Executive PR Review Checklist — `pr-42.diff`", ck["checklist_markdown"])
        self.assertIn("`auth/service.py`", ck["checklist_markdown"])

    def test_generate_diff_sarif_valid_210(self) -> None:
        sarif = generate_diff_sarif(RISKY_DIFF, source_name="pr-99.diff")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("$schema", sarif)
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "pr-review-mcp")
        self.assertEqual(run["tool"]["driver"]["version"], __version__)
        self.assertGreater(len(run["results"]), 0)
        self.assertGreater(len(run["tool"]["driver"]["rules"]), 0)
        self.assertEqual(run["properties"]["source_name"], "pr-99.diff")


class ServerProtocolTests(unittest.TestCase):
    def test_tools_annotations_offline(self) -> None:
        self.assertEqual(len(TOOLS), 4)
        for tool in TOOLS:
            ann = tool["annotations"]
            self.assertTrue(ann["readOnlyHint"])
            self.assertFalse(ann["destructiveHint"])
            self.assertTrue(ann["idempotentHint"])
            self.assertFalse(ann["openWorldHint"])

    def test_invalid_arguments_return_error(self) -> None:
        is_err, msg = execute_tool("review_unified_diff", {"diff": CLEAN_DIFF, "bogus": 1})
        self.assertTrue(is_err)
        self.assertIn("Unexpected argument", str(msg))

        is_err2, msg2 = execute_tool("review_unified_diff", {"diff": 123})
        self.assertTrue(is_err2)
        self.assertIn("must be a string", str(msg2))

        resp = handle_rpc_message({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "nope"}})
        self.assertIsNotNone(resp)
        self.assertIn("error", resp)  # type: ignore[arg-type]

    def test_stdio_subprocess_zero_stray_stdout(self) -> None:
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "review_unified_diff", "arguments": {"diff": CLEAN_DIFF, "include_markdown": True}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "detect_breaking_changes", "arguments": {"diff": BREAKING_DIFF}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "generate_pr_checklist", "arguments": {"diff": CLEAN_DIFF}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "generate_diff_sarif", "arguments": {"diff": RISKY_DIFF}}},
        ]
        stdin_payload = "\n".join(json.dumps(m) for m in messages) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "pr_review_mcp", "--stdio"],
            input=stdin_payload,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.stderr, "")
        lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 6)
        self.assertEqual(lines[0]["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(len(lines[1]["result"]["tools"]), 4)
        clean_payload = json.loads(lines[2]["result"]["content"][0]["text"])
        self.assertEqual(clean_payload["verdict"], "APPROVE")
        self.assertIn("markdown", clean_payload)
        sarif_payload = json.loads(lines[5]["result"]["content"][0]["text"])
        self.assertEqual(sarif_payload["version"], "2.1.0")

    def test_ephemeral_streamable_http(self) -> None:
        sessions = _SessionStore()
        server = ThreadingHTTPServer(("127.0.0.1", 0), _make_http_handler(sessions))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        try:
            # /healthz
            with urllib.request.urlopen(f"{base}/healthz", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertEqual(health["server"], "pr-review-mcp")

            # GET /mcp -> 405
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{base}/mcp", timeout=5)
            self.assertEqual(ctx.exception.code, 405)

            # POST initialize -> session header
            init_req = urllib.request.Request(
                f"{base}/mcp",
                data=json.dumps({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "http-test", "version": "1.0"}},
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(init_req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                sid = resp.headers.get("Mcp-Session-Id")
                self.assertTrue(sid)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["result"]["serverInfo"]["name"], "pr-review-mcp")

            # POST tools/call
            call_req = urllib.request.Request(
                f"{base}/mcp",
                data=json.dumps({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "detect_breaking_changes", "arguments": {"diff": BREAKING_DIFF}},
                }).encode("utf-8"),
                headers={"Content-Type": "application/json", "Mcp-Session-Id": sid},  # type: ignore[dict-item]
                method="POST",
            )
            with urllib.request.urlopen(call_req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                parsed = json.loads(body["result"]["content"][0]["text"])
                self.assertEqual(parsed["recommended_semver_bump"], "major")

            # DELETE /mcp -> 204
            del_req = urllib.request.Request(
                f"{base}/mcp",
                headers={"Mcp-Session-Id": sid},  # type: ignore[dict-item]
                method="DELETE",
            )
            with urllib.request.urlopen(del_req, timeout=5) as resp:
                self.assertEqual(resp.status, 204)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
