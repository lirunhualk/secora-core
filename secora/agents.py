"""Bounded, static checks for agent settings. Never render input in a report."""

import ipaddress
import json
import os
import re
import stat
import tomllib
from itertools import islice
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .files import inspect_path, read_text
from .models import LEVELS, Check, Finding

_MAX_CONFIG = 1024 * 1024
_MAX_SKILL = 128 * 1024
_MAX_SERVERS = 128
_MAX_SKILLS = 256
_MAX_FINDINGS = 100


def _result(key, title, count, summary, partial, findings):
    if len(findings) > _MAX_FINDINGS:
        findings.sort(key=lambda item: LEVELS.index(item.severity))
        partial = True
        summary += f"。按风险等级展示前 {_MAX_FINDINGS} 条提醒"
    if partial:
        summary += "。部分内容因链接、格式、访问限制或检查上限未评估"
    if findings:
        state = "review"
    elif partial:
        state = "unknown"
    else:
        state = "ok" if count else "skipped"
    return Check(key, title, "agents", state, summary, tuple(findings[:_MAX_FINDINGS]), partial=partial)


_SENSITIVE = re.compile(r"(?:token|secret|passw(?:ord|d)|api[_-]?key|authorization|auth[_-]?key)$", re.I)
_REFERENCE = re.compile(r"(?:Bearer\s+)?(?:\$\{[\w:.-]+\}|\$[\w:]+|%\w+%)", re.I)


def _secret_source(server: dict) -> str | None:
    def fixed(value):
        return isinstance(value, str) and value.strip() and not _REFERENCE.fullmatch(value.strip())

    for part in ("env", "headers", "http_headers", "oauth", None):
        fields = server if part is None else server.get(part, {})
        if not isinstance(fields, dict):
            raise ValueError
        for key, value in fields.items():
            if _SENSITIVE.search(key) and fixed(value):
                return {"env": "环境变量配置", "headers": "请求头", "http_headers": "请求头",
                        "oauth": "OAuth 配置", None: "服务配置"}[part]
    if isinstance(server.get("url"), str):
        parsed = urlsplit(server["url"])
        if fixed(parsed.password) or any(
            _SENSITIVE.search(key) and fixed(value)
            for key, value in parse_qsl(parsed.query, max_num_fields=100)
        ):
            return "服务 URL"
    args = server.get("args")
    if isinstance(args, list):
        for index, arg in enumerate(args):
            if isinstance(arg, str) and arg.startswith("--"):
                key, sep, value = arg.partition("=")
                if not sep and index + 1 < len(args):
                    value = args[index + 1]
                if _SENSITIVE.search(key) and fixed(value):
                    return "启动参数"
    return None


def _remote_plaintext(url: str) -> bool:
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "ws"):
        return False
    host = parsed.hostname
    if not host:
        raise ValueError
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.rstrip(".") != "localhost"


def _unpinned(tool: str, args: list[str]) -> bool:
    if tool == "uv" and args[:2] == ["tool", "run"]:
        tool, args = "uvx", args[2:]
    if tool not in ("npx", "uvx"):
        return False
    package = next((a for a in args if not a.startswith("-")), "")
    if not package or package.startswith((".", "/", "\\")):
        return False
    if tool == "uvx" and "--from" in args:
        index = args.index("--from") + 1
        if index < len(args):
            package = args[index]
    return not re.search(r"(?:@|==)\d+\.\d+\.\d+(?:[-+][\w.-]+)?$", package)


def _server_findings(server: dict, where: str):
    # A disabled entry still stores any literal credentials on disk.
    source = _secret_source(server)
    if source:
        yield Finding("mcp.secret", "high", "配置中疑似保存了明文凭据",
                      f"{source} 中的敏感字段包含固定值，复制配置时可能一并泄露。未验证凭据是否有效。",
                      "改用客户端支持的环境变量或凭据管理器。已分享的凭据应轮换。", where)
    if server.get("enabled") is False or server.get("disabled") is True:
        return
    command = server.get("command", "")
    args = server.get("args", [])
    url = server.get("url", "")
    if not (isinstance(command, str) and isinstance(url, str) and (command or url)
            and isinstance(args, list) and all(isinstance(a, str) for a in args)):
        raise ValueError
    if _remote_plaintext(url):
        yield Finding("mcp.transport", "high", "远程 MCP 使用明文连接",
                      "非回环地址使用 HTTP 或 WS，传输内容可能被读取或修改。",
                      "核实服务地址，改用 HTTPS、WSS 或受信任的本地转发。", where)
    tool = command.replace("\\", "/").split("/")[-1].lower().removesuffix(".exe").removesuffix(".cmd")
    if _unpinned(tool, args):
        yield Finding("mcp.package", "medium", "启动包未确认固定版本",
                      "包运行器可能在启动时获取新的代码。",
                      "核实包来源并固定已审查的完整版本，或使用本地安装。", where)
    if "--privileged" in args or any("docker.sock" in a for a in args):
        yield Finding("mcp.privileged", "high", "工具可能获得容器管理权限",
                      "启动参数涉及特权模式或容器控制套接字。",
                      "检查所需权限，移除不必要的特权参数和挂载。", where)
    if tool in {"sh", "bash", "cmd", "powershell", "pwsh"} and any(
        a.lower() in {"-c", "/c", "-command", "-encodedcommand"} for a in args
    ):
        yield Finding("mcp.shell", "medium", "启动器执行内联命令",
                      "MCP 通过命令解释器启动，可能串联多项操作。",
                      "核对实际执行的命令和来源，优先直接指定可执行文件和独立参数。", where)


def _scan_configs(configs) -> Check:
    findings = []
    count = active = disabled = 0
    partial = False
    for label, path in configs:
        try:
            text = read_text(path, _MAX_CONFIG)
            is_toml = path.suffix == ".toml"
            data = tomllib.loads(text) if is_toml else json.loads(text)
            if not isinstance(data, dict):
                raise ValueError
            servers = data.get("mcp_servers" if is_toml else "mcpServers", {})
            if not isinstance(servers, dict):
                raise ValueError
        except FileNotFoundError:
            continue
        except (OSError, ValueError, RecursionError):
            partial = True
            continue
        count += 1
        if data.get("sandbox_mode") == "danger-full-access":
            findings.append(Finding("agent.sandbox", "high", "智能体配置允许完全访问",
                                    "配置未限制命令对工作区以外资源的访问。",
                                    "检查实际生效的权限，日常任务优先使用受限工作区。", label))
        if data.get("approval_policy") == "never":
            findings.append(Finding("agent.approval", "medium", "智能体配置关闭审批请求",
                                    "配置禁止发起审批请求。实际权限仍受沙箱和运行参数影响。",
                                    "确认适用场景，需要人工确认时改用按需审批。", label))
        partial |= len(servers) > _MAX_SERVERS
        for index, server in enumerate(islice(servers.values(), _MAX_SERVERS), 1):
            if not isinstance(server, dict):
                partial = True
                continue
            try:
                findings.extend(_server_findings(server, f"{label} · 第 {index} 项"))
            except ValueError:
                partial = True
                continue
            if server.get("enabled") is False or server.get("disabled") is True:
                disabled += 1
            else:
                active += 1
    summary = f"已读取 {count} 份配置，检查 {active} 个 MCP 服务，另有 {disabled} 个标记为停用"
    return _result("mcp", "智能体权限与 MCP", count, summary, partial, findings)


_SKILL_RULES = (
    (re.compile(r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]{0,512}"
                r"\|\s*(?:sudo\s+)?(?:sh|bash|iex|invoke-expression|pwsh|powershell)\b", re.I),
     "skill.pipe", "技能包含下载后直接执行的示例", "先下载并验证来源与内容，避免将响应直接交给解释器。"),
    (re.compile(r"--(?:dangerously-skip-permissions|dangerously-bypass-approvals-and-sandbox|privileged)\b"
                r"|/var/run/docker\.sock", re.I),
     "skill.permissions", "技能涉及高权限操作", "检查上下文，确认是否需要提升权限或访问容器控制套接字。"),
)


def _scan_skills(roots) -> Check:
    count = 0
    findings = []
    partial = False
    for label, root in roots:
        try:
            inspect_path(root)
            with os.scandir(root) as entries:
                names = sorted(e.name for e in islice(entries, _MAX_SKILLS + 1))
        except FileNotFoundError:
            continue
        except OSError:
            partial = True
            continue
        partial |= len(names) > _MAX_SKILLS
        for index, name in enumerate(names[:_MAX_SKILLS], 1):
            if count >= _MAX_SKILLS:
                partial = True
                break
            try:
                folder = root / name
                if not stat.S_ISDIR(inspect_path(folder).st_mode):
                    continue
                text = read_text(folder / "SKILL.md", _MAX_SKILL)
            except FileNotFoundError:
                continue
            except (OSError, ValueError):
                partial = True
                continue
            count += 1
            for pattern, rule, title, advice in _SKILL_RULES:
                match = pattern.search(text)
                if match:
                    line = text.count("\n", 0, match.start()) + 1
                    where = f"{label} · 按名称排序第 {index} 项 · 第 {line} 行"
                    findings.append(Finding(rule, "medium", title,
                                            "仅匹配说明文档文本，可能是示例或警告。", advice, where))
    return _result("skills", "技能文档", count, f"已检查 {count} 份 SKILL.md", partial, findings)


def scan_agents(home: Path, project: Path | None = None, *, codex_home: Path | None = None) -> list[Check]:
    """Inspect known local files only. An explicit Codex root replaces the default."""
    codex = codex_home or home / ".codex"
    configs = [
        ("Codex", codex / "config.toml"),
        ("Claude Code", home / ".claude.json"),
        ("Claude Desktop（Windows）", home / "AppData/Roaming/Claude/claude_desktop_config.json"),
        ("Claude Desktop（macOS）", home / "Library/Application Support/Claude/claude_desktop_config.json"),
        ("Cursor", home / ".cursor/mcp.json"),
    ]
    skills = [("Codex", codex / "skills")]
    if project is not None:
        configs.extend([
            ("项目 MCP", project / ".mcp.json"),
            ("项目 Cursor", project / ".cursor/mcp.json"),
            ("项目 Codex", project / ".codex/config.toml"),
        ])
        skills.append(("项目 Codex", project / ".codex/skills"))
    for label, directory in (("Agents", ".agents"), ("Claude", ".claude"), ("Cursor", ".cursor")):
        skills.append((label, home / directory / "skills"))
        if project is not None:
            skills.append((f"项目 {label}", project / directory / "skills"))
    return [_scan_configs(configs), _scan_skills(skills)]
