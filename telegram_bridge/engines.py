"""Engine command builders.

Pure functions that turn a validated request into an argv list. No shell, ever.
Covers the ptai subcommands the bot drives, plus the claude (pentest-ai-agents)
planning invocation.
"""

from __future__ import annotations

from .config import EngineConfig
from .safety import ValidationError, validate_target

PTAI_SCOPES = {"recon", "web", "ad", "cloud", "full"}
PTAI_INTENSITIES = {"stealth", "safe", "normal", "aggressive"}


def _check_choice(value: str, allowed: set[str], label: str) -> str:
    if value not in allowed:
        raise ValidationError(f"invalid {label} {value!r} (allowed: {sorted(allowed)})")
    return value


# -- ptai (execution engine, scope-enforced, verified findings) -------------


def ptai_start(target: str, e: EngineConfig, *, scope: str | None = None, intensity: str | None = None) -> list[str]:
    t = validate_target(target)
    scope = _check_choice(scope or e.ptai_default_scope, PTAI_SCOPES, "scope")
    intensity = _check_choice(intensity or e.ptai_default_intensity, PTAI_INTENSITIES, "intensity")
    return [e.ptai_bin, "start", t, "--scope", scope, "--intensity", intensity]


def ptai_route(target: str, e: EngineConfig) -> list[str]:
    return [e.ptai_bin, "route", validate_target(target), "--json"]


def ptai_list(e: EngineConfig, n: int = 10) -> list[str]:
    return [e.ptai_bin, "list", "--ci", "-n", str(max(1, int(n)))]


def ptai_status(engagement_id: str, e: EngineConfig) -> list[str]:
    return [e.ptai_bin, "status", _clean_id(engagement_id), "--ci"]


def ptai_findings(engagement_id: str, e: EngineConfig, *, severity: str | None = None,
                  verdict: str | None = None) -> list[str]:
    argv = [e.ptai_bin, "findings", _clean_id(engagement_id), "--ci"]
    if severity:
        argv += ["--severity", _check_choice(severity, {"critical", "high", "medium", "low", "info"}, "severity")]
    if verdict:
        argv += ["--verdict", _check_choice(verdict, {"verified", "candidate", "refuted"}, "verdict")]
    return argv


def ptai_report(engagement_id: str, e: EngineConfig, out_path: str, fmt: str = "markdown") -> list[str]:
    fmt = _check_choice(fmt, {"markdown", "html", "pdf", "json", "sarif", "junit"}, "format")
    return [e.ptai_bin, "report", _clean_id(engagement_id), "-f", fmt, "-o", out_path]


def ptai_replay(capsule_path: str, e: EngineConfig, intensity: str | None = None) -> list[str]:
    argv = [e.ptai_bin, "replay", _clean_path(capsule_path)]
    if intensity:
        argv += ["--intensity", _check_choice(intensity, PTAI_INTENSITIES, "intensity")]
    return argv


def ptai_demo(e: EngineConfig, capsule_out: str | None = None) -> list[str]:
    argv = [e.ptai_bin, "demo"]
    if capsule_out:
        argv += ["--capsule", _clean_path(capsule_out)]
    return argv


def ptai_tools(e: EngineConfig) -> list[str]:
    return [e.ptai_bin, "tools"]


def ptai_ps(e: EngineConfig) -> list[str]:
    return [e.ptai_bin, "ps"]


# -- claude (pentest-ai-agents planning/analysis, headless) -----------------


def claude_plan(prompt_text: str, e: EngineConfig) -> list[str]:
    if not prompt_text.strip():
        raise ValidationError("empty prompt")
    full = e.claude_planning_preamble + prompt_text.strip()
    argv: list[str] = []
    substituted = False
    for part in e.claude_cmd:
        if "{prompt}" in part:
            argv.append(part.replace("{prompt}", full))
            substituted = True
        else:
            argv.append(part)
    if not substituted:
        argv.append(full)
    return argv


# -- helpers ----------------------------------------------------------------


def _clean_id(engagement_id: str) -> str:
    s = (engagement_id or "").strip()
    if not s or not all(c.isalnum() or c in "-_" for c in s):
        raise ValidationError(f"invalid engagement id: {engagement_id!r}")
    return s


def _clean_path(path: str) -> str:
    s = (path or "").strip()
    bad = set(" \t\n\r;|&$><`\"'")
    if not s or s[0] == "-" or any(c in bad for c in s):
        raise ValidationError(f"invalid path: {path!r}")
    return s
