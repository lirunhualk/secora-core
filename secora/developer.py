"""Bounded checks of specific configuration files. Never execute file contents."""

import json
import re
from itertools import islice
from pathlib import Path

from .files import read_text
from .models import Check, Finding, LEVELS

MAX_BYTES = 512 * 1024


def _ssh(text: str, name: str):
    for number, line in enumerate(text.splitlines(), 1):
        parts = re.split(r"[=\s]+", line.partition("#")[0].strip().lower(), maxsplit=1)
        if len(parts) != 2:
            continue
        key, value = parts
        location = f"{name} · 第 {number} 行"
        value = value.strip('"')
        if key == "stricthostkeychecking" and value in ("no", "off"):
            yield Finding("ssh.host_key", "medium", "SSH 放宽了主机密钥校验",
                          "匹配该配置的连接可能接受已变化的主机密钥。",
                          "核对主机指纹，按需改用 ask 或 yes，再确认对应的 Host 范围。", location)
        if key == "forwardagent" and value in ("yes", "on"):
            yield Finding("ssh.forwarding", "low", "SSH 开启了代理转发",
                          "远端可以请求本地代理执行签名操作。",
                          "只为确实需要转发的可信主机开启该选项。", location)


def _docker(text: str, name: str):
    config = json.loads(text)
    if not isinstance(config, dict) or not isinstance(config.get("auths", {}), dict):
        raise ValueError("invalid Docker config")
    if any(not isinstance(item, dict) for item in config.get("auths", {}).values()):
        raise ValueError("invalid registry entry")
    if any(any(item.get(k) for k in ("auth", "identitytoken", "registrytoken"))
           for item in config.get("auths", {}).values()):
        yield Finding("docker.auth", "medium", "Docker 配置里保存了认证信息",
                      "至少一个镜像仓库的登录信息直接保存在配置文件中。",
                      "配置凭据助手并重新登录，确认旧文件中的认证信息已移除。", name)


def _project(text: str, name: str):
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        location = f"{name} · 第 {number} 行"
        if name.endswith((".yaml", ".yml")):
            if re.search(r"^\s*privileged:\s*['\"]?true\b|/var/run/docker\.sock\b", line, re.I):
                yield Finding("compose.privilege", "high", "容器可能拥有主机管理权限",
                              "配置中出现特权模式或 Docker 套接字。请核对服务实际挂载。",
                              "移除不必要的特权和套接字挂载，只授予需要的权限。", location)
            continue
        key, _, value = line.partition("=")
        value = value.strip().strip("'\"")
        if not value or value.startswith(("$", "<", "%")) or set(value) <= {"*", "x", "X"}:
            continue
        if re.search(r"(?i)(?:password|passwd|token|secret|api[_-]?key|private[_-]?key)\s*$", key):
            yield Finding("project.credential", "medium", "配置文件中可能有固定凭据",
                          "仅识别字段和值的形式，未核验有效性或版本库跟踪状态。",
                          "确认文件未纳入版本控制，优先使用凭据管理器。若已泄露，请撤销并轮换。", location)


def _check(root: Path, key: str, title: str, names: tuple[str, ...], inspect) -> Check:
    read = failed = 0
    findings = []
    for name in names:
        try:
            text = read_text(root / name, MAX_BYTES)
            findings.extend(islice(inspect(text, name), 51))
            read += 1
        except FileNotFoundError:
            continue
        except (OSError, ValueError, RecursionError):
            failed += 1
    summary = f"已检查 {read} 份配置"
    if failed:
        summary += f"，另有 {failed} 份无法读取或解析"
    if findings:
        findings.sort(key=lambda f: LEVELS.index(f.severity))
        if len(findings) > 50:
            summary += "，仅显示前 50 项"
        status = "review"
    elif failed:
        status = "unknown"
    elif read:
        status = "ok"
    else:
        status, summary = "skipped", "未找到适用的配置文件"
    return Check(key, title, "developer", status, summary, tuple(findings[:50]),
                 partial=bool(failed or len(findings) > 50))


def scan_developer(home: Path, project: Path | None = None) -> list[Check]:
    checks = [
        _check(home, "ssh", "SSH 客户端", (".ssh/config",), _ssh),
        _check(home, "docker", "Docker 登录凭据", (".docker/config.json",), _docker),
    ]
    if project:
        checks.append(_check(project, "project", "项目配置", (
            ".env", ".env.local", ".env.production", ".npmrc", "compose.yaml", "compose.yml",
            "docker-compose.yaml", "docker-compose.yml",
        ), _project))
    return checks
