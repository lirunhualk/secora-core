import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from secora import host


def checks(**data):
    with patch.object(host.sys, "platform", "win32"), patch.object(host, "_snapshot", return_value=data):
        return {check.id: check for check in host.scan_host()}


class HostTests(unittest.TestCase):
    def test_all_protections_on(self):
        result = checks(
            antivirus=True, realtime=True, Domain="True", Public="True", Private="True",
            protection=1, ports={},
        )
        self.assertEqual(len(result), 6)
        self.assertEqual({item.status for item in result.values()}, {"ok"})
        self.assertEqual(result["tcp_listeners"].group, "network")

    def test_partial_data_is_not_a_clean_scan(self):
        result = checks(
            antivirus=True, Domain="NotConfigured", Public="False", Private="True", protection=2,
        )
        self.assertEqual(result["firewall_public"].findings[0].severity, "high")
        self.assertEqual(result["firewall_private"].status, "ok")
        for key in ("firewall_domain", "defender", "bitlocker", "tcp_listeners"):
            self.assertEqual(result[key].status, "unknown")

    def test_defender_disabled_does_not_rule_out_another_provider(self):
        item = checks(antivirus=True, realtime=False, otherAv=2)["defender"]
        self.assertEqual(item.status, "review")
        self.assertIn("实时防护", item.findings[0].detail)
        self.assertIn("其他安全软件", item.findings[0].detail)
        self.assertIn("2 条", item.findings[0].detail)
        self.assertIn("无法证明", item.findings[0].detail)

    def test_failed_av_registration_query_differs_from_zero(self):
        for count in (None, False, -1, "unexpected"):
            item = checks(antivirus=False, otherAv=count)["defender"]
            self.assertIn("未能确认", item.findings[0].detail)
            self.assertNotIn("unexpected", repr(item))
        self.assertIn("未发现", checks(antivirus=False, otherAv=0)["defender"].findings[0].detail)

    def test_unprotected_disk_can_also_mean_suspended(self):
        item = checks(protection=0)["bitlocker"]
        self.assertEqual(item.status, "review")
        self.assertIn("暂停保护", item.findings[0].detail)
        self.assertEqual(checks(protection=False)["bitlocker"].status, "unknown")

    def test_listeners_are_scoped_and_ordered_by_port(self):
        item = checks(ports={"6379": "interface", "22": "any"})["tcp_listeners"]
        self.assertEqual([f.location for f in item.findings], ["TCP 22", "TCP 6379"])
        self.assertIn("通配地址", item.findings[0].title)
        self.assertIn("非回环地址", item.findings[1].title)
        for finding in item.findings:
            self.assertIn("不能说明公网可达", finding.detail)

    def test_malformed_snapshots_are_not_reflected(self):
        for ports in ([], {"22": []}, {"22": "unexpected"}, {"unexpected": "any"}):
            item = checks(ports=ports)["tcp_listeners"]
            self.assertEqual(item.status, "unknown")
            self.assertNotIn("unexpected", repr(item))

    def test_other_platform_skips_without_launching_powershell(self):
        with patch.object(host.sys, "platform", "linux"), patch.object(host, "_snapshot") as reader:
            self.assertEqual({item.status for item in host.scan_host()}, {"skipped"})
            reader.assert_not_called()

    def test_subprocess_is_bounded_and_noninteractive(self):
        system = Path.cwd()
        with patch.object(host, "_system_directory", return_value=system), patch.object(subprocess, "run") as run:
            run.return_value.stdout = json.dumps({"protection": 1})
            self.assertEqual(host._snapshot(), {"protection": 1})
        argv = run.call_args.args[0]
        kwargs = run.call_args.kwargs
        self.assertTrue(Path(argv[0]).is_absolute())
        self.assertIn("-NoProfile", argv)
        self.assertIn("-NonInteractive", argv)
        self.assertLessEqual(kwargs["timeout"], 20)
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertFalse(kwargs.get("shell"))

    def test_errors_and_output_are_not_in_reports(self):
        with patch.object(host, "_system_directory", return_value=Path.cwd()), \
                patch.object(host.sys, "platform", "win32"), patch.object(subprocess, "run") as run:
            for error in (OSError("unexpected"), subprocess.TimeoutExpired("unexpected", 1), None):
                run.side_effect = error
                run.return_value.stdout = "unexpected"
                result = host.scan_host()
                self.assertEqual({item.status for item in result}, {"unknown"})
                self.assertNotIn("unexpected", repr(result))

    @unittest.skipUnless(sys.platform == "win32", "Windows PowerShell required")
    def test_windows_address_filter_with_synthetic_endpoints(self):
        # Exercise the actual filter without invoking providers or enumerating listeners.
        fixtures = r"""
        $examples = @(
            [Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 22)
            [Net.IPEndPoint]::new([Net.IPAddress]::IPv6Loopback, 3306)
            [Net.IPEndPoint]::new([Net.IPAddress]::Loopback.MapToIPv6(), 3389)
            [Net.IPEndPoint]::new([Net.IPAddress]::Any, 65530)
            [Net.IPEndPoint]::new([Net.IPAddress]::Any, 2375)
            [Net.IPEndPoint]::new([Net.IPAddress]::IPv6Any, 2375)
            [Net.IPEndPoint]::new([Net.IPAddress]::Parse('2001:db8::1'), 2375)
            [Net.IPEndPoint]::new([Net.IPAddress]::Parse('2001:db8::2'), 6379)
        )
        @{ports = Get-ListenerScopes $examples} | ConvertTo-Json -Compress
        """
        with patch.object(host, "_SCRIPT", host._PORT_FILTER + fixtures):
            self.assertEqual(host._snapshot(), {"ports": {"2375": "any", "6379": "interface"}})
