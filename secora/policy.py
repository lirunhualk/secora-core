"""A finding threshold and independent coverage requirement for local automation."""

from .models import LEVELS


def exit_code(report: dict, fail_on: str | None = None, require_complete: bool = False) -> int:
    summary = report["summary"]
    if require_complete and (summary["unknown"] or summary["skipped"]
                             or any(c.get("partial") for c in report["checks"])):
        return 2
    if fail_on and any(summary[level] for level in LEVELS[:LEVELS.index(fail_on) + 1]):
        return 1
    return 0
