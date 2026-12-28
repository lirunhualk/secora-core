import json
import unittest
from io import BytesIO
from unittest.mock import patch

from secora import mcp


def rpc(method, request_id=None, **params):
    request = {"jsonrpc": "2.0", "method": method, "params": params}
    if request_id is not None:
        request["id"] = request_id
    return json.dumps(request).encode() + b"\n"


def exchange(*frames):
    output = BytesIO()
    mcp.serve(BytesIO(b"".join(frames)), output)
    return [json.loads(line) for line in output.getvalue().splitlines()]


INIT = rpc("initialize", 0, protocolVersion="2025-11-25", capabilities={},
           clientInfo={"name": "test", "version": "1"})
READY = rpc("notifications/initialized")
MODERN = {mcp.PREFIX + "protocolVersion": "2026-07-28", mcp.PREFIX + "clientCapabilities": {}}
CALL = rpc("tools/call", "scan", name="secora_scan", arguments={})


@patch("secora.mcp.scan")
class MCPTests(unittest.TestCase):
    def test_handshake_and_tool(self, scan):
        finding = {"rule": "test", "severity": "high", "title": "检查", "advice": "复查",
                   "detail": "private", "location": "private"}
        scan.return_value = {
            "schema_version": 1, "scanned_at": "2026-01-02T03:04:05Z",
            "summary": {"high": 14, "medium": 0, "low": 0, "ok": 0, "review": 1,
                        "unknown": 0, "skipped": 0, "extra": "private"},
            "checks": [{"title": "状态", "status": "review",
                        "findings": [finding] * 5 + [dict(finding, rule=str(i)) for i in range(9)]}],
            "host": "private",
        }
        init, tools, call, limited = exchange(INIT, READY, rpc("tools/list", 1), CALL, CALL)
        self.assertEqual(init["result"]["protocolVersion"], "2025-11-25")
        self.assertFalse(tools["result"]["tools"][0]["inputSchema"]["additionalProperties"])
        self.assertEqual(call["id"], "scan")
        self.assertNotIn("private", str(call))
        report = json.loads(call["result"]["content"][0]["text"])
        self.assertEqual(report["summary"]["high"], 14)
        self.assertEqual(len(report["checks"][0]["findings"]), 8)
        self.assertEqual(report["checks"][0]["findings"][0]["count"], 5)
        self.assertTrue(report["truncated"])
        self.assertTrue(limited["result"]["isError"])
        scan.assert_called_once_with()

    def test_stateless_discovery_and_errors(self, scan):
        bad_version = {**MODERN, mcp.PREFIX + "protocolVersion": "unknown"}
        scan.side_effect = OSError("private")
        version, missing, discover, call = exchange(
            rpc("server/discover", 1, _meta=bad_version),
            rpc("server/discover", 2),
            rpc("server/discover", 3, _meta=MODERN),
            rpc("tools/call", 4, _meta=MODERN, name="secora_scan"),
        )
        self.assertEqual(version["error"]["code"], -32022)
        self.assertEqual(missing["error"]["code"], -32602)
        self.assertIn("2026-07-28", discover["result"]["supportedVersions"])
        self.assertEqual(call["result"]["resultType"], "complete")
        self.assertTrue(call["result"]["isError"])
        self.assertNotIn("private", str(call))
        scan.assert_called_once_with()

    def test_never_honors_arguments_or_notifications(self, scan):
        replies = exchange(
            CALL, INIT, CALL, READY, rpc("tools/call", name="secora_scan"),
            rpc("tools/call", 1, name="secora_scan", arguments={"path": "private"}),
            rpc("tools/call", 2, name="secora_scan", command="private"),
            rpc("tools/call", 3, name="unknown"), rpc("unknown", 4),
        )
        self.assertEqual([r["error"]["code"] for r in replies if "error" in r],
                         [-32002, -32002, -32602, -32602, -32602, -32601])
        self.assertNotIn("private", str(replies))
        scan.assert_not_called()

    def test_invalid_frames_are_drained(self, scan):
        replies = exchange(INIT, READY, b"[]\n", b"\xff\n", b"NaN\n", b"{" * (mcp.MAX_LINE + 1) + CALL,
                           rpc("tools/call", True, name="secora_scan"), rpc("ping", 0))
        self.assertEqual([r["error"]["code"] for r in replies[1:-1]],
                         [-32600, -32700, -32700, -32600, -32600])
        self.assertEqual(replies[-1], {"id": 0, "jsonrpc": "2.0", "result": {}})
        scan.assert_not_called()
