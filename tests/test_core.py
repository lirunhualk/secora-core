"""Cross-provider behavior and public interfaces. No real host or user files."""

import json
import stat
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from secora import cli, scanner
from secora.developer import MAX_BYTES, scan_developer
from secora.models import Check, Finding
from secora.policy import exit_code
from secora.reporting import render_html, render_text


ALERT = Finding("test", "medium", "示例提醒", "详情", "复核", "配置")
REVIEW = Check("test", "测试", "developer", "review", "两条提醒", (ALERT, ALERT))


class DeveloperTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(data, encoding="utf-8")

    def test_real_file_parsers_redact_local_values(self):
        marker = "example-opaque-value"
        self.write(".ssh/config", f"Host {marker}\n  StrictHostKeyChecking = off\n  ForwardAgent yes # note")
        self.write(".docker/config.json", json.dumps({"auths": {marker: {"auth": marker}}}))
        self.write(".env", "SERVICE_TOKEN=" + marker)
        self.write("compose.yaml", "services:\n  test:\n    privileged: true")
        checks = scan_developer(self.root, self.root)
        self.assertCountEqual(
            [f.rule for c in checks for f in c.findings],
            ["ssh.host_key", "ssh.forwarding", "docker.auth", "project.credential", "compose.privilege"],
        )
        data = scanner.report(checks)
        for rendered in (json.dumps(data), render_html(data), render_text(data)):
            self.assertNotIn(marker, rendered)
            self.assertNotIn(self.root.name, rendered)

    def test_no_implied_project_and_no_warning_on_placeholders(self):
        self.write(".env", "EXAMPLE_TOKEN=***\nTEST_SECRET=$OTHER\n# DEMO_TOKEN=example\n")
        self.write(".docker/config.json", '{"auths":{"example":{}},"credsStore":"desktop"}')
        self.write(".ssh/config", "# ForwardAgent yes\nStrictHostKeyChecking yes")
        self.assertEqual([c.id for c in scan_developer(self.root)], ["ssh", "docker"])
        self.assertEqual([c.status for c in scan_developer(self.root, self.root)], ["ok"] * 3)

    def test_absent_and_unreadable_inputs_are_distinct(self):
        self.assertEqual([c.status for c in scan_developer(self.root)], ["skipped", "skipped"])
        self.write(".ssh/config", "a" * (MAX_BYTES + 1))
        self.write(".docker/config.json", '{"auths":[]}')
        self.write(".env", "a\0b")
        self.assertEqual([c.status for c in scan_developer(self.root, self.root)], ["unknown"] * 3)

    def test_links_and_windows_reparse_points_are_not_opened(self):
        for mode, attributes in ((stat.S_IFLNK, 0), (stat.S_IFREG, stat.FILE_ATTRIBUTE_REPARSE_POINT)):
            info = SimpleNamespace(st_mode=mode, st_file_attributes=attributes, st_size=0)
            with patch.object(Path, "lstat", return_value=info), patch.object(Path, "open") as reader:
                self.assertEqual([c.status for c in scan_developer(self.root, self.root)], ["unknown"] * 3)
                reader.assert_not_called()

    def test_invalid_registry_is_not_reported_as_ok(self):
        self.write(".docker/config.json", '{"auths":{"example":false}}')
        self.assertEqual(scan_developer(self.root)[1].status, "unknown")

    def test_partial_input_cannot_pass_completeness_policy(self):
        self.write(".env", "EXAMPLE_TOKEN=example")
        self.write(".env.local", "unreadable\0")
        project = scan_developer(self.root, self.root)[-1]
        self.assertEqual(project.status, "review")
        self.assertTrue(project.partial)
        self.assertEqual(exit_code(scanner.report([project]), require_complete=True), 2)

    def test_early_findings_do_not_hide_higher_risk_in_later_files(self):
        self.write(".env", "EXAMPLE_TOKEN=example\n" * 80)
        self.write("compose.yaml", "services:\n  demo:\n    privileged: true")
        project = scan_developer(self.root, self.root)[-1]
        self.assertEqual(len(project.findings), 50)
        self.assertTrue(project.partial)
        self.assertEqual(exit_code(scanner.report([project]), "high"), 1)


class ReportTests(unittest.TestCase):
    def test_counts_and_thresholds(self):
        data = scanner.report([REVIEW])
        self.assertEqual(data["schema_version"], 1)
        self.assertIsNotNone(datetime.fromisoformat(data["scanned_at"]).tzinfo)
        self.assertEqual(data["summary"], {
            "high": 0, "medium": 2, "low": 0, "ok": 0, "review": 1, "unknown": 0, "skipped": 0,
        })
        self.assertEqual([exit_code(data, level) for level in (None, "high", "medium", "low")],
                         [0, 0, 1, 1])
        for status in ("unknown", "skipped"):
            partial = scanner.report([REVIEW, Check("extra", "测试", "system", status, "")])
            self.assertEqual(exit_code(partial, "medium", require_complete=True), 2)

    @patch("secora.scanner.scan_developer", return_value=[REVIEW])
    @patch("secora.scanner.scan_agents", return_value=[])
    @patch("secora.scanner.scan_host", side_effect=PermissionError("private"))
    @patch("secora.scanner.Path.home", return_value=Path("home"))
    def test_one_failure_does_not_hide_other_findings(self, home, host, agents, developer):
        data = scanner.scan(project=Path("project"), codex_home=Path("example"))
        agents.assert_called_once_with(home.return_value, Path("project"), codex_home=Path("example"))
        developer.assert_called_once_with(home.return_value, Path("project"))
        self.assertEqual(data["summary"]["unknown"], 1)
        self.assertEqual(data["summary"]["medium"], 2)
        self.assertNotIn("private", str(data))

    def test_html_escapes_findings_and_check_fields(self):
        tag = "<script>"
        item = Finding(tag, "low", tag, tag, tag, tag)
        data = scanner.report([Check("test", tag, "agents", "review", tag, (item,))])
        html = render_html(data)
        self.assertNotIn(tag, html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("default-src 'none'", html)


@patch("secora.cli.scan", return_value=scanner.report([REVIEW]))
class CliTests(unittest.TestCase):
    def test_json_and_exit_status(self, scan):
        out = StringIO()
        with redirect_stdout(out):
            code = cli.main(["scan", "--format", "json", "--fail-on", "medium"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue())["summary"]["medium"], 2)
        scan.assert_called_once_with(project=None, codex_home=None)

    def test_new_file_only_and_explicit_directories(self, scan):
        with TemporaryDirectory() as folder:
            output = Path(folder) / "report.html"
            args = ["scan", "--format", "html", "--output", str(output),
                    "--project", folder, "--codex-home", folder]
            self.assertEqual(cli.main(args), 0)
            scan.assert_called_once_with(project=Path(folder), codex_home=Path(folder))
            self.assertIn("示例提醒", output.read_text(encoding="utf-8"))
            output.write_bytes(b"keep")
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                cli.main(args)
            self.assertEqual(output.read_bytes(), b"keep")

    def test_invalid_directory_prevents_scan(self, scan):
        with TemporaryDirectory() as folder, redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            cli.main(["scan", "--project", str(Path(folder) / "missing")])
        scan.assert_not_called()
