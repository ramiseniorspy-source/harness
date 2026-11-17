"""Findings and evidence.

A Finding is a structured, reviewable claim. Confidence is explicit and
*verified* is a hard boolean: the agent may only set it when captured evidence
actually confirms the behavior. Unverified / low-confidence findings are kept
but clearly flagged, and the agent is instructed never to assert exploitation
it did not observe.

Raw tool output is written to an evidence/ directory keyed by timestamp; every
finding references the evidence files that support it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def coerce(cls, v: str) -> "Severity":
        try:
            return cls(str(v).lower())
        except ValueError:
            return cls.INFO


_SEVERITY_ORDER = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _slug(text: str, maxlen: int = 40) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", text).strip("-").lower()
    return s[:maxlen] or "finding"


@dataclass
class Finding:
    title: str
    severity: Severity
    target: str
    description: str = ""
    reproduction: list[str] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)  # paths under evidence/
    confidence: float = 0.0            # 0.0 - 1.0
    verified: bool = False             # True only when evidence confirms it
    cwe: str = ""
    references: list[str] = field(default_factory=list)
    created: str = field(default_factory=_now)
    id: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.severity, str):
            self.severity = Severity.coerce(self.severity)
        self.confidence = max(0.0, min(1.0, float(self.confidence)))
        if not self.id:
            self.id = f"{_slug(self.title)}-{int(datetime.now().timestamp())}"

    @property
    def unverified(self) -> bool:
        return (not self.verified) or self.confidence < 0.5

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        d = dict(d)
        d["severity"] = Severity.coerce(d.get("severity", "info"))
        allowed = cls.__dataclass_fields__.keys()
        return cls(**{k: v for k, v in d.items() if k in allowed})


class FindingStore:
    """Holds findings for a run and persists them to JSON."""

    def __init__(self, path: Path, evidence_dir: Path) -> None:
        self.path = path
        self.evidence_dir = evidence_dir
        self.findings: list[Finding] = []
        if path.exists():
            self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text())
            self.findings = [Finding.from_dict(x) for x in data.get("findings", [])]
        except (OSError, json.JSONDecodeError):
            self.findings = []

    def add(self, finding: Finding) -> Finding:
        self.findings.append(finding)
        self.save()
        return finding

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated": _now(),
            "count": len(self.findings),
            "findings": [f.to_dict() for f in self._sorted()],
        }
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2))
        tmp.replace(self.path)

    def _sorted(self) -> list[Finding]:
        # verified + high severity + high confidence first
        return sorted(
            self.findings,
            key=lambda f: (f.verified, _SEVERITY_ORDER[f.severity], f.confidence),
            reverse=True,
        )

    # -- evidence -----------------------------------------------------------

    def write_evidence(self, name: str, content: str, suffix: str = ".txt") -> str:
        """Write a blob of raw evidence and return its path relative to the
        run directory."""
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%f")
        fname = f"{ts}_{_slug(name)}{suffix}"
        path = self.evidence_dir / fname
        path.write_text(content)
        return str(path)

    # -- reporting ----------------------------------------------------------

    def summary(self) -> str:
        if not self.findings:
            return "No findings recorded."
        lines = [f"{len(self.findings)} finding(s):"]
        for f in self._sorted():
            tag = "VERIFIED" if f.verified else "UNVERIFIED"
            lines.append(
                f"  [{f.severity.value.upper()}] ({tag}, conf={f.confidence:.2f}) "
                f"{f.title} @ {f.target}"
            )
        return "\n".join(lines)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity.value] = out.get(f.severity.value, 0) + 1
        return out
