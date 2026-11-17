"""Bridge configuration (YAML file + environment overrides)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class EngineConfig:
    # ptai
    ptai_bin: str = "ptai"
    ptai_default_scope: str = "full"          # recon|web|ad|cloud|full
    ptai_default_intensity: str = "safe"      # stealth|safe|normal|aggressive
    # claude (drives pentest-ai-agents headless); {prompt} is substituted.
    claude_cmd: list[str] = field(default_factory=lambda: ["claude", "-p", "{prompt}"])
    claude_timeout: int = 300
    # A directive prepended to every /plan prompt to keep the headless run
    # advisory (planning/analysis), not command-executing.
    claude_planning_preamble: str = (
        "You are assisting an authorized penetration test. Use the pentest-ai-agents "
        "planning and analysis subagents. Produce analysis, recommendations, and a concrete "
        "next-step plan. Do NOT execute shell commands or tools; reason and advise only.\n\n"
    )


@dataclass
class JobConfig:
    progress_seconds: int = 20          # how often to push a progress update
    max_runtime_seconds: int = 7200     # hard kill a job after this
    output_tail_lines: int = 2000       # ring-buffer size kept in memory
    progress_tail_lines: int = 12       # lines shown in a progress update


@dataclass
class BridgeConfig:
    token: str = ""
    allowed_chat_ids: set[int] = field(default_factory=set)
    scope_file: str = "scope.yaml"
    workdir: Path = field(default_factory=lambda: Path.cwd() / "engagements_phone")
    armed_default: bool = False
    arm_window_minutes: int = 30
    resolve_hostnames: bool = True
    allow_resolved_in_scope: bool = False
    engines: EngineConfig = field(default_factory=EngineConfig)
    job: JobConfig = field(default_factory=JobConfig)

    # -- loading ------------------------------------------------------------

    @classmethod
    def load(cls, path: str | Path | None) -> "BridgeConfig":
        raw: dict[str, Any] = {}
        if path and Path(path).exists():
            raw = yaml.safe_load(Path(path).read_text()) or {}
        cfg = cls.from_dict(raw)
        cfg._apply_env()
        return cfg

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "BridgeConfig":
        cfg = cls()
        tg = raw.get("telegram", {}) or {}
        if "token" in tg:
            cfg.token = str(tg["token"])
        if "allowed_chat_ids" in tg and tg["allowed_chat_ids"]:
            cfg.allowed_chat_ids = {int(x) for x in tg["allowed_chat_ids"]}
        for key in ("scope_file", "armed_default", "arm_window_minutes",
                    "resolve_hostnames", "allow_resolved_in_scope"):
            if key in raw:
                setattr(cfg, key, raw[key])
        if "workdir" in raw:
            cfg.workdir = Path(raw["workdir"])
        if isinstance(raw.get("engines"), dict):
            e = raw["engines"]
            for k, v in e.items():
                if hasattr(cfg.engines, k):
                    setattr(cfg.engines, k, v)
        if isinstance(raw.get("job"), dict):
            for k, v in raw["job"].items():
                if hasattr(cfg.job, k):
                    setattr(cfg.job, k, v)
        return cfg

    def _apply_env(self) -> None:
        if os.environ.get("TELEGRAM_BOT_TOKEN"):
            self.token = os.environ["TELEGRAM_BOT_TOKEN"]
        ids = os.environ.get("TELEGRAM_ALLOWED_IDS")
        if ids:
            self.allowed_chat_ids = {int(x) for x in ids.replace(" ", "").split(",") if x}

    def validate(self) -> list[str]:
        """Return a list of fatal config problems (empty == ok)."""
        problems = []
        if not self.token:
            problems.append("no Telegram bot token (set telegram.token or TELEGRAM_BOT_TOKEN)")
        if not self.allowed_chat_ids:
            problems.append(
                "no allowed_chat_ids — refusing to run an open bot that controls offensive "
                "tooling. Set telegram.allowed_chat_ids or TELEGRAM_ALLOWED_IDS."
            )
        if not Path(self.scope_file).exists():
            problems.append(f"scope file not found: {self.scope_file}")
        return problems
