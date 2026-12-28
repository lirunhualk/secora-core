"""Read-only Windows checks. Only flags, a count and port scopes leave PowerShell."""

import ctypes
import json
import subprocess
import sys
from pathlib import Path

from .models import Check, Finding


_PROFILES = {"Domain": "域", "Private": "专用", "Public": "公用"}
_PORTS = {
    22: "SSH", 23: "Telnet", 445: "SMB 文件共享", 1433: "SQL Server",
    2375: "Docker API", 2376: "Docker API", 3306: "MySQL", 3389: "远程桌面",
    5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 5986: "WinRM",
    6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}
_PORT_KEYS = tuple(map(str, _PORTS))
_CHECKS = {
    "defender": ("Microsoft Defender 实时防护", "system"),
    **{f"firewall_{key.lower()}": (f"{label}网络防火墙", "system")
       for key, label in _PROFILES.items()},
    "bitlocker": ("系统盘加密保护", "system"),
    "tcp_listeners": ("敏感 TCP 端口监听", "network"),
}

_PORT_FILTER = r"""
function Get-ListenerScopes($listeners) {
    $ports = @{}
    foreach ($listener in $listeners) {
        if ($listener.Port -notin @(__PORTS__)) { continue }
        $ip = $listener.Address
        if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
        if ([Net.IPAddress]::IsLoopback($ip)) { continue }
        $key = [string]$listener.Port
        if ($ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any)) {
            $ports[$key] = 'any'
        } elseif (!$ports.ContainsKey($key)) {
            $ports[$key] = 'interface'
        }
    }
    return $ports
}
""".replace("__PORTS__", ",".join(_PORT_KEYS))

# Each provider can fail independently. Never serialize CIM objects, error records,
# process details or addresses. Only our fixed list of integer ports enters the script.
_SCRIPT = _PORT_FILTER + r"""
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = "$PSHOME\Modules"
$result = @{}
try {
    $av = Get-CimInstance -Namespace root\Microsoft\Windows\Defender -ClassName MSFT_MpComputerStatus -Property AntivirusEnabled,RealTimeProtectionEnabled -OperationTimeoutSec 4
    $result.antivirus = $av.AntivirusEnabled
    $result.realtime = $av.RealTimeProtectionEnabled
} catch {}
try {
    if ($false -eq $result.antivirus -or $false -eq $result.realtime) {
        $known = 'Windows Defender','Microsoft Defender','Microsoft Defender Antivirus'
        $products = Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -Property displayName -OperationTimeoutSec 3
        $result.otherAv = @($products | Where-Object { $_.displayName -and $_.displayName -notin $known }).Count
    }
} catch {}
try {
    foreach ($profile in Get-NetFirewallProfile -PolicyStore ActiveStore) {
        if ($profile.Name -in 'Domain','Private','Public') {
            $result[$profile.Name] = [string]$profile.Enabled
        }
    }
} catch {}
try {
    $drive = [Environment]::SystemDirectory.Substring(0, 2)
    $volume = Get-CimInstance -Namespace root\CIMV2\Security\MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter = '$drive'" -Property ProtectionStatus -OperationTimeoutSec 4
    $result.protection = $volume.ProtectionStatus
} catch {}
try {
    $network = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $result.ports = Get-ListenerScopes ($network.GetActiveTcpListeners())
} catch {}
$result | ConvertTo-Json -Compress
"""


def _system_directory() -> Path:
    # Do not resolve executables via the caller's PATH, working directory or SystemRoot.
    buf = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    if not 0 < length < len(buf):
        raise OSError
    return Path(buf.value)


def _snapshot() -> dict:
    try:
        system = _system_directory()
        exe = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        result = subprocess.run(
            [str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _SCRIPT],
            cwd=system,
            env={
                "SystemRoot": str(system.parent), "windir": str(system.parent),
                "PATH": str(system), "PSModulePath": str(exe.parent / "Modules"),
            },
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdout=subprocess.PIPE,
            timeout=18, check=True, encoding="utf-8-sig",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        data = json.loads(result.stdout)
        return data if isinstance(data, dict) else {}
    except (OSError, subprocess.SubprocessError, ValueError):
        return {}


def _unknown(key: str) -> Check:
    return Check(key, *_CHECKS[key], "unknown", "未能读取状态，可能缺少权限或系统组件。")


def _defender(data: dict) -> Check:
    key = "defender"
    fields = {"antivirus": "防病毒功能", "realtime": "实时防护"}
    disabled = [name for field, name in fields.items() if data.get(field) is False]
    if disabled:
        # Product names are only a hint. Registration can outlive an installation.
        count = data.get("otherAv")
        if type(count) is not int or count < 0:
            context = "未能确认其他安全软件的注册情况。"
        elif count == 0:
            context = "安全中心未发现其他防病毒软件的注册记录。"
        else:
            context = (
                f"按产品名称判断，安全中心有 {count} 条其他防病毒软件的注册记录。"
                "其他安全软件可能已接管，注册记录无法证明实时防护正在运行。"
            )
        finding = Finding(
            "defender_disabled", "medium", "请确认防病毒软件是否在运行",
            f"Microsoft Defender 的{'、'.join(disabled)}未开启。{context}",
            "打开「Windows 安全中心 → 病毒和威胁防护」，确认当前防病毒提供商和实时防护状态。",
        )
        return Check(key, *_CHECKS[key], "review", "Defender 有防护项未开启。", (finding,))
    if not all(data.get(field) is True for field in fields):
        return _unknown(key)
    return Check(key, *_CHECKS[key], "ok", "防病毒功能和实时防护均已开启。")


def _firewall(profile: str, value: object) -> Check:
    key = f"firewall_{profile.lower()}"
    label = _PROFILES[profile]
    if value == "True":
        return Check(key, *_CHECKS[key], "ok", f"已为{label}网络启用防火墙。")
    if value != "False":
        return _unknown(key)
    finding = Finding(
        f"{key}_disabled", "high" if profile == "Public" else "medium",
        f"{label}网络防火墙已关闭",
        f"使用{label}网络时，Windows 防火墙不会按此配置筛选连接。",
        "在「Windows 安全中心 → 防火墙和网络保护」中确认此配置。设备受管理时请联系管理员。",
    )
    return Check(key, *_CHECKS[key], "review", finding.title, (finding,))


def _bitlocker(value: object) -> Check:
    key = "bitlocker"
    if type(value) is not int or value not in (0, 1):
        return _unknown(key)
    if value == 1:
        return Check(key, *_CHECKS[key], "ok", "系统盘已启用 BitLocker 加密保护。")
    finding = Finding(
        "bitlocker_unprotected", "medium", "系统盘未受到完整的 BitLocker 保护",
        "系统盘可能尚未加密、正在加密或已暂停保护。",
        "在「设备加密」或「管理 BitLocker」中查看进度，确认恢复密钥已安全备份后再调整设置。",
    )
    return Check(key, *_CHECKS[key], "review", finding.title, (finding,))


def _listeners(ports: object) -> Check:
    key = "tcp_listeners"
    scopes = {"any": "通配地址", "interface": "指定的非回环地址"}
    if not isinstance(ports, dict) or any(
        port not in _PORT_KEYS or not isinstance(scope, str) or scope not in scopes
        for port, scope in ports.items()
    ):
        return _unknown(key)
    findings = tuple(
        Finding(
            f"tcp_listen_{port}", "medium",
            f"TCP {port} 在{scopes[ports[str(port)]]}上监听",
            f"该端口常用于{service}，实际服务尚未确认。监听范围不能说明公网可达。",
            "确认是否需要远程访问。仅供本机使用时限制为回环地址，否则检查防火墙允许的来源。",
            f"TCP {port}",
        )
        for port, service in _PORTS.items() if str(port) in ports
    )
    if findings:
        summary = f"{len(findings)} 个敏感端口监听范围超出本机回环地址。"
        return Check(key, *_CHECKS[key], "review", summary, findings)
    return Check(key, *_CHECKS[key], "ok", f"检查了 {len(_PORTS)} 个常用敏感端口，未发现非回环监听。")


def scan_host() -> list[Check]:
    """Inspect this Windows host only, without connecting to any service."""
    if sys.platform != "win32":
        return [Check(key, *info, "skipped", "此项仅适用于 Windows。") for key, info in _CHECKS.items()]
    data = _snapshot()
    return [
        _defender(data),
        *(_firewall(profile, data.get(profile)) for profile in _PROFILES),
        _bitlocker(data.get("protection")),
        _listeners(data.get("ports")),
    ]
