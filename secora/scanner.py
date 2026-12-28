"""Local scan orchestrator. A failing provider never counts as passing."""

from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .agents import scan_agents
from .developer import scan_developer
from .host import scan_host
from .models import Check, LEVELS, STATES


def report(checks: list[Check]) -> dict:
    counts = Counter(c.status for c in checks)
    counts.update(f.severity for c in checks for f in c.findings)
    return {
        "schema_version": 1,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {k: counts[k] for k in (*LEVELS, *STATES)},
        "checks": [asdict(c) for c in checks],
    }


def scan(*, project: Path | None = None, codex_home: Path | None = None) -> dict:
    home = Path.home()
    checks = []
    for group, title, provider in (
        ("system", "主机防护", scan_host),
        ("agents", "智能体配置", lambda: scan_agents(home, project, codex_home=codex_home)),
        ("developer", "开发环境", lambda: scan_developer(home, project)),
    ):
        try:
            checks.extend(provider())
        except Exception:
            # Never include exception strings from untrusted files or OS tools.
            checks.append(Check(group + "_error", title, group, "unknown", "本次检查未完成，请检查权限或配置格式。"))
    return report(checks)
