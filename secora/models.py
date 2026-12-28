"""Stable report types shared by scanner plugins and local consumers."""

from dataclasses import dataclass
from typing import Literal

LEVELS = ("high", "medium", "low")
STATES = ("review", "ok", "unknown", "skipped")


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    severity: Literal["high", "medium", "low"]
    title: str
    detail: str
    advice: str
    location: str = ""

    def __post_init__(self):
        if self.severity not in LEVELS:
            raise ValueError("invalid severity")


@dataclass(frozen=True, slots=True)
class Check:
    id: str
    title: str
    group: str
    status: Literal["ok", "review", "unknown", "skipped"]
    summary: str
    findings: tuple[Finding, ...] = ()
    partial: bool = False

    def __post_init__(self):
        if self.status not in STATES or (self.status == "review") != bool(self.findings):
            raise ValueError("invalid check status or findings")
