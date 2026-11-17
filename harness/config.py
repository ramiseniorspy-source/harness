"""Configuration objects for the harness.

Everything tunable lives here: the planner model name, budget ceilings,
per-tool timeouts, and filesystem paths. Values can be overridden from a
YAML config file or environment variables, but sane defaults let the agent
run with nothing but `ANTHROPIC_API_KEY` set.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field, asdict
from enum import Enum
from pathlib import Path
from typing import Any

import yaml


class RunMode(str, Enum):
    """Operating modes. Each mode gates which tools the planner may call and
    how aggressive it is allowed to be."""

    RECON = "recon"  # enumeration only, nothing intrusive
    HTB = "htb"      # single HackTheBox target, full chain allowed
    CTF = "ctf"      # optimize for flag discovery

    def __str__(self) -> str:  # nicer CLI output
        return self.value


# Approximate USD pricing per 1M tokens, used only to enforce the cost
# ceiling. These are not billing-accurate; override in config if needed.
DEFAULT_PRICES: dict[str, dict[str, float]] = {
    "claude-opus-5-5": {"input": 4.0, "output": 20.0},
    "claude-opus-5": {"input": 5.0, "output": 25.0},
    "claude-opus-4-8": {"input": 5.0, "output": 25.0},
    "claude-sonnet-5-5": {"input": 2.0, "output": 10.0},
    "claude-sonnet-5": {"input": 2.0, "output": 10.0},
    "claude-haiku-5-5": {"input": 0.10, "output": 0.50},
    "claude-fable-5-2": {"input": 8.0, "output": 40.0},
    # Fallback used when the configured model is unknown.
    "_default": {"input": 5.0, "output": 25.0},
}


@dataclass
class BudgetConfig:
    """Hard limits that halt a run."""

    max_steps: int = 40
    max_tokens: int = 1_500_000          # cumulative input+output across the run
    max_cost_usd: float = 10.0           # cumulative estimated spend
    max_wall_seconds: int = 3 * 60 * 60  # 3h default wall-clock cap

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PlannerConfig:
    """LLM planner settings."""

    model: str = "claude-opus-5-5"
    max_tokens_per_call: int = 4096
    # Reasoning effort: one of low|medium|high|xhigh|max, or "" to leave the
    # model default. Sent via output_config.effort on supporting models.
    effort: str = ""
    prices: dict[str, dict[str, float]] = field(default_factory=lambda: dict(DEFAULT_PRICES))

    def price_for(self, model: str) -> dict[str, float]:
        return self.prices.get(model, self.prices.get("_default", {"input": 3.0, "output": 15.0}))


@dataclass
class ToolConfig:
    """Defaults for tool execution."""

    default_timeout: int = 600          # seconds per tool invocation
    nmap_timeout: int = 1800
    ffuf_timeout: int = 1200
    feroxbuster_timeout: int = 1200
    nuclei_timeout: int = 1800
    # Resolve hostnames when scope-checking. Turning this off means hostnames
    # must be explicitly allow-listed by name and are never resolved.
    resolve_hostnames: bool = True
    # If True, a hostname that resolves fully into an allowed network is
    # accepted even when it is not named in scope.yaml. Default False: the
    # safe reading of "hostnames are declared in scope.yaml".
    allow_resolved_in_scope: bool = False

    def timeout_for(self, tool: str) -> int:
        return getattr(self, f"{tool}_timeout", self.default_timeout)


@dataclass
class Paths:
    """Where the harness writes its artifacts."""

    workdir: Path = field(default_factory=lambda: Path.cwd() / "engagements")
    run_name: str = "default"

    @property
    def run_dir(self) -> Path:
        return self.workdir / self.run_name

    @property
    def state_file(self) -> Path:
        return self.run_dir / "state.json"

    @property
    def findings_file(self) -> Path:
        return self.run_dir / "findings.json"

    @property
    def evidence_dir(self) -> Path:
        return self.run_dir / "evidence"

    @property
    def log_file(self) -> Path:
        return self.run_dir / "run.log"

    @property
    def scope_decisions_file(self) -> Path:
        return self.run_dir / "scope_decisions.log"

    def ensure(self) -> None:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)


@dataclass
class Config:
    """Top-level configuration passed around the harness."""

    mode: RunMode = RunMode.RECON
    budget: BudgetConfig = field(default_factory=BudgetConfig)
    planner: PlannerConfig = field(default_factory=PlannerConfig)
    tools: ToolConfig = field(default_factory=ToolConfig)
    paths: Paths = field(default_factory=Paths)
    dry_run: bool = False

    @property
    def api_key(self) -> str | None:
        return os.environ.get("ANTHROPIC_API_KEY")

    @classmethod
    def from_file(cls, path: str | Path) -> "Config":
        """Load overrides from a YAML file. Unknown keys are ignored."""
        raw = yaml.safe_load(Path(path).read_text()) or {}
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Config":
        cfg = cls()
        if "mode" in raw:
            cfg.mode = RunMode(raw["mode"])
        if "dry_run" in raw:
            cfg.dry_run = bool(raw["dry_run"])
        for section, klass in (
            ("budget", BudgetConfig),
            ("planner", PlannerConfig),
            ("tools", ToolConfig),
        ):
            if section in raw and isinstance(raw[section], dict):
                current = getattr(cfg, section)
                for k, v in raw[section].items():
                    if hasattr(current, k):
                        setattr(current, k, v)
        if "paths" in raw and isinstance(raw["paths"], dict):
            p = raw["paths"]
            if "workdir" in p:
                cfg.paths.workdir = Path(p["workdir"])
            if "run_name" in p:
                cfg.paths.run_name = p["run_name"]
        return cfg
