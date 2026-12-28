"""Read-only MCP over newline-delimited UTF-8 JSON on stdio."""

import json
import sys
from time import monotonic
from typing import BinaryIO

from . import __version__
from .models import LEVELS, STATES
from .scanner import scan

MAX_LINE = 64 * 1024
MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
PREFIX = "io.modelcontextprotocol/"
INFO = {"name": "secora-core", "version": __version__}
TOOL = {
    "name": "secora_scan",
    "description": "在本机执行默认只读安全检查，返回脱敏的风险统计和建议。无参数，不执行修复。",
    "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    "annotations": {"readOnlyHint": True, "openWorldHint": False},
}


def _report_text(report: dict) -> str:
    """Only send controlled labels and counts. Never forward raw evidence or paths."""
    checks = []
    truncated = len(report["checks"]) > 32
    for check in report["checks"][:32]:
        # Locations are intentionally absent. Collapse duplicate alerts into a count.
        by_rule = {}
        for finding in sorted(check["findings"], key=lambda f: LEVELS.index(f["severity"])):
            rule = finding["rule"]
            if rule not in by_rule:
                if len(by_rule) >= 8:
                    truncated = True
                    continue
                item = {k: finding[k][:160] for k in ("rule", "severity", "title", "advice")}
                by_rule[rule] = dict(item, count=0)
            by_rule[rule]["count"] += 1
        checks.append({
            "title": check["title"][:80], "status": check["status"], "findings": list(by_rule.values()),
            "partial": bool(check.get("partial")),
        })
    return json.dumps({
        "schema_version": report["schema_version"],
        "scanned_at": report["scanned_at"],
        "summary": {k: report["summary"][k] for k in (*LEVELS, *STATES)},
        "checks": checks,
        "truncated": truncated,
    }, ensure_ascii=False, separators=(",", ":"))


def _error(request_id, code, message, **data):
    error = {"code": code, "message": message}
    if data:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


class _Session:
    def __init__(self):
        self.legacy_state = "new"
        self.next_scan = 0.0

    def _run(self) -> dict:
        now = monotonic()
        failed = True
        if now < self.next_scan:
            text = "检查过于频繁，请稍后重试。"
        else:
            self.next_scan = now + 2
            try:
                text = _report_text(scan())
                failed = False
            except Exception:
                # Scanner exceptions can contain local paths and configuration values.
                text = "本机检查未完成，请使用本地命令行复查。"
        return {"content": [{"type": "text", "text": text}], "isError": failed}

    def handle(self, request) -> dict | None:
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return _error(None, -32600, "Invalid request")
        request_id = request.get("id")
        method = request.get("method")
        params = request.get("params", {})
        if not isinstance(method, str) or ("id" in request and type(request_id) not in (str, int)):
            return _error(None, -32600, "Invalid request")
        if "id" not in request:
            if (method == "notifications/initialized" and self.legacy_state == "starting"
                    and isinstance(params, dict)):
                self.legacy_state = "ready"
            return None

        invalid = _error(request_id, -32602, "Invalid params")
        if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
            return invalid
        meta = params.get("_meta", {})
        modern = PREFIX + "protocolVersion" in meta
        if modern:
            version = meta[PREFIX + "protocolVersion"]
            if not isinstance(version, str) or not isinstance(meta.get(PREFIX + "clientCapabilities"), dict):
                return invalid
            if version != MODERN:
                return _error(request_id, -32022, "Unsupported protocol version",
                              supported=[MODERN, *LEGACY], requested=version)

        if method == "initialize" and not modern:
            version = params.get("protocolVersion")
            if self.legacy_state != "new" or not isinstance(version, str):
                return invalid
            self.legacy_state = "starting"
            result = {
                "protocolVersion": version if version in LEGACY else LEGACY[0],
                "capabilities": {"tools": {}}, "serverInfo": INFO,
            }
        elif method == "ping":
            result = {}
        elif method == "server/discover":
            if not modern:
                return invalid
            result = {"supportedVersions": [MODERN, *LEGACY], "capabilities": {"tools": {}}}
        elif not modern and self.legacy_state != "ready":
            return _error(request_id, -32002, "Server not initialized")
        elif method == "tools/list":
            result = {"tools": [TOOL]}
        elif method == "tools/call":
            if (params.get("name") != TOOL["name"] or params.get("arguments", {}) != {}
                    or params.keys() - {"name", "arguments", "_meta"}):
                return invalid
            result = self._run()
        else:
            return _error(request_id, -32601, "Method not found")

        if modern:
            result.update(resultType="complete", _meta={PREFIX + "serverInfo": INFO})
        return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _reject_constant(_):
    raise ValueError("Invalid JSON constant")


def serve(source: BinaryIO, sink: BinaryIO) -> None:
    session = _Session()
    while line := source.readline(MAX_LINE + 1):
        if len(line) > MAX_LINE:
            # Drain the whole frame so a suffix cannot be interpreted as a new request.
            while line and not line.endswith(b"\n"):
                line = source.readline(MAX_LINE)
            response = _error(None, -32600, "Request too large")
        else:
            try:
                request = json.loads(line.decode("utf-8"), parse_constant=_reject_constant)
            except (ValueError, RecursionError):
                response = _error(None, -32700, "Parse error")
            else:
                response = session.handle(request)
        if response is not None:
            sink.write(json.dumps(response, ensure_ascii=False).encode("utf-8", "backslashreplace") + b"\n")
            sink.flush()


def main() -> None:
    try:
        serve(sys.stdin.buffer, sys.stdout.buffer)
    except (BrokenPipeError, KeyboardInterrupt):
        pass


if __name__ == "__main__":
    main()
