"""Tool adapter contract.

Every adapter:
  * declares its binary and an install hint (apt/go),
  * takes typed keyword arguments (validated, with a timeout),
  * explicitly declares the *targets* it will touch (so the scope guard can
    validate them before the command is ever built),
  * knows whether it is *intrusive* (so recon mode can refuse it),
  * builds an argv list (never a shell string — no shell injection),
  * parses stdout/stderr/returncode into a structured dict.

The adapter never runs the command itself; the executor does, after the scope
guard approves. This keeps the "no bypass path" guarantee in one place.
"""

from __future__ import annotations

import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


class ArgError(ValueError):
    """Raised when adapter arguments are invalid."""


@dataclass
class ToolResult:
    tool: str
    command: list[str]
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    duration: float = 0.0
    parsed: dict[str, Any] = field(default_factory=dict)
    evidence_path: str | None = None
    timed_out: bool = False
    skipped: bool = False
    error: str | None = None
    scope_denied: bool = False

    @property
    def ok(self) -> bool:
        return (
            not self.skipped
            and not self.timed_out
            and not self.scope_denied
            and self.error is None
            and (self.returncode == 0 or bool(self.parsed))
        )

    def short(self) -> str:
        """One-line summary for state history / console."""
        if self.scope_denied:
            return self.error or "scope denied"
        if self.skipped:
            return f"skipped: {self.error}"
        if self.timed_out:
            return f"timed out after {self.duration:.0f}s"
        if self.error:
            return f"error: {self.error}"
        summ = self.parsed.get("summary")
        if summ:
            return str(summ)
        return f"rc={self.returncode} out={len(self.stdout)}b err={len(self.stderr)}b"


@dataclass
class ToolSpec:
    """Metadata the planner is shown about a tool."""

    name: str
    description: str
    intrusive: bool
    args_schema: dict[str, Any]  # JSON-schema-ish for the planner tool definition


class ToolAdapter(ABC):
    name: str = ""
    binary: str = ""
    install_apt: str = ""
    install_go: str = ""
    intrusive: bool = False
    description: str = ""

    # -- availability -------------------------------------------------------

    @classmethod
    def binary_path(cls) -> str | None:
        return shutil.which(cls.binary or cls.name)

    @classmethod
    def is_installed(cls) -> bool:
        return cls.binary_path() is not None

    @classmethod
    def install_hint(cls) -> str:
        hints = []
        if cls.install_apt:
            hints.append(f"apt-get install -y {cls.install_apt}")
        if cls.install_go:
            hints.append(f"go install {cls.install_go}")
        return "  OR  ".join(hints) if hints else "(no install hint available)"

    # -- contract -----------------------------------------------------------

    @abstractmethod
    def targets(self, **kwargs: Any) -> list[str]:
        """Return the list of targets (IPs/hosts/URLs) this invocation touches.
        Used by the scope guard *before* the command is built/run."""

    @abstractmethod
    def build_command(self, **kwargs: Any) -> list[str]:
        """Build the argv list. Must validate args and raise ArgError on bad
        input. Must never return a shell string."""

    @abstractmethod
    def parse(self, stdout: str, stderr: str, returncode: int | None) -> dict[str, Any]:
        """Turn raw output into a structured result dict. Should include a
        'summary' key with a short human string."""

    # -- planner schema -----------------------------------------------------

    @abstractmethod
    def args_schema(self) -> dict[str, Any]:
        """JSON-schema properties describing the args this tool accepts."""

    def spec(self) -> ToolSpec:
        return ToolSpec(
            name=self.name,
            description=self.description,
            intrusive=self.intrusive,
            args_schema=self.args_schema(),
        )


# -- small parsing helpers shared by adapters -------------------------------


def iter_json_lines(text: str):
    """Yield parsed objects from JSONL output, skipping blanks/garbage."""
    import json

    for line in text.splitlines():
        line = line.strip()
        if not line or not (line.startswith("{") or line.startswith("[")):
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            continue


def require_str(kwargs: dict[str, Any], key: str) -> str:
    v = kwargs.get(key)
    if not isinstance(v, str) or not v.strip():
        raise ArgError(f"missing/invalid required string argument {key!r}")
    return v.strip()


def opt_str(kwargs: dict[str, Any], key: str, default: str = "") -> str:
    v = kwargs.get(key, default)
    return v.strip() if isinstance(v, str) else default


def opt_list(kwargs: dict[str, Any], key: str) -> list[str]:
    v = kwargs.get(key)
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v]
    raise ArgError(f"argument {key!r} must be a string or list")
