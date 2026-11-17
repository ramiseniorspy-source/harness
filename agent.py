#!/usr/bin/env python3
"""CLI entrypoint for the autonomous security-testing harness.

Examples:
    python agent.py --mode recon --scope scope.yaml
    python agent.py --mode htb --target 10.10.11.42 --scope scope.yaml
    python agent.py --mode ctf --target 10.10.11.42 --scope scope.yaml --dry-run
    python agent.py --check-tools
    python agent.py --mode htb --target 10.10.11.42 --scope scope.yaml --resume
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from harness.config import Config, RunMode
from harness.executor import ToolExecutor
from harness.findings import FindingStore
from harness.logging_setup import setup_logging
from harness.loop import AgentRunner
from harness.planner import Planner
from harness.scope import Scope, ScopeGuard, ScopeError
from harness.state import EngagementState
from harness.tools.registry import build_registry, installed_report


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent.py",
        description="Autonomous security-testing agent harness (authorized targets only).",
    )
    p.add_argument("--mode", type=RunMode, choices=list(RunMode), default=RunMode.RECON)
    p.add_argument("--target", help="primary target (required for htb/ctf; single IP/host)")
    p.add_argument("--scope", default="scope.yaml", help="path to scope.yaml (default: scope.yaml)")
    p.add_argument("--config", help="optional YAML config file with overrides")
    p.add_argument("--run-name", default=None, help="name for this engagement run (dir under engagements/)")
    p.add_argument("--workdir", default=None, help="base directory for engagement artifacts")
    p.add_argument("--model", default=None, help="override planner model name")
    p.add_argument("--max-steps", type=int, default=None, help="override max step budget")
    p.add_argument("--max-cost", type=float, default=None, help="override max USD cost ceiling")
    p.add_argument("--max-tokens", type=int, default=None, help="override max token budget")
    p.add_argument("--dry-run", action="store_true", help="print commands that WOULD run; execute nothing")
    p.add_argument("--resume", action="store_true", help="resume from an existing state.json")
    p.add_argument("--verbose", action="store_true", help="verbose console logging")
    p.add_argument("--check-tools", action="store_true", help="report tool install status and exit")
    return p


def apply_overrides(cfg: Config, args: argparse.Namespace) -> None:
    cfg.mode = args.mode
    cfg.dry_run = args.dry_run or cfg.dry_run
    if args.model:
        cfg.planner.model = args.model
    if args.max_steps is not None:
        cfg.budget.max_steps = args.max_steps
    if args.max_cost is not None:
        cfg.budget.max_cost_usd = args.max_cost
    if args.max_tokens is not None:
        cfg.budget.max_tokens = args.max_tokens
    if args.workdir:
        cfg.paths.workdir = Path(args.workdir)
    if args.run_name:
        cfg.paths.run_name = args.run_name
    elif cfg.paths.run_name == "default":
        # Derive a stable run name from mode + target so resume works naturally.
        tgt = (args.target or "scope").replace("/", "_").replace(":", "_")
        cfg.paths.run_name = f"{args.mode}_{tgt}"


def cmd_check_tools(cfg: Config) -> int:
    print("Tool availability (install the missing ones):\n")
    # Report across all adapters regardless of mode.
    registry = build_registry("htb")
    rows = installed_report(registry.values())
    ok = True
    for name, installed, hint in sorted(rows):
        mark = "OK  " if installed else "MISS"
        if not installed:
            ok = False
        line = f"  [{mark}] {name:<14}"
        if not installed:
            line += f"  install: {hint}"
        print(line)
    print("\nrun_command adapter: always available (for other tools, behind scope guard).")
    return 0 if ok else 0  # informational; never fail hard


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    cfg = Config.from_file(args.config) if args.config else Config()
    apply_overrides(cfg, args)
    cfg.paths.ensure()

    setup_logging(cfg.paths.log_file, verbose=args.verbose)
    import logging

    log = logging.getLogger("harness")

    if args.check_tools:
        return cmd_check_tools(cfg)

    # --- scope (load first; it is the safety boundary) ---
    try:
        scope = Scope.load(args.scope)
    except (OSError, ScopeError) as exc:
        log.error("failed to load scope %r: %s", args.scope, exc)
        return 2

    guard = ScopeGuard(
        scope,
        resolve_hostnames=cfg.tools.resolve_hostnames,
        allow_resolved_in_scope=cfg.tools.allow_resolved_in_scope,
        decisions_log=cfg.paths.scope_decisions_file,
    )

    # --- validate mode/target preconditions ---
    if cfg.mode in (RunMode.HTB, RunMode.CTF) and not args.target:
        log.error("--target is required for %s mode", cfg.mode)
        return 2

    if args.target:
        decision = guard.check_targets([args.target])
        if not decision.allowed:
            log.error(
                "primary target %s is NOT in scope: %s",
                args.target,
                "; ".join(decision.denied_reasons),
            )
            log.error("add it to %s before running.", args.scope)
            return 3
        log.info("primary target %s is in scope.", args.target)

    # The planner (LLM) chooses the actions even in --dry-run (we just don't
    # execute them), so the API key is required to run the loop at all.
    if not cfg.api_key:
        log.error("ANTHROPIC_API_KEY not set. Export it and retry (needed even for --dry-run).")
        return 4

    # --- state (fresh or resumed) ---
    if args.resume and cfg.paths.state_file.exists():
        state = EngagementState.load(cfg.paths.state_file)
        log.info("resumed state from %s (step %d)", cfg.paths.state_file, state.step)
    else:
        state = EngagementState(mode=str(cfg.mode), primary_target=args.target or "")
        if args.target:
            state.host(args.target)  # seed
            state.note(f"primary target: {args.target} (mode={cfg.mode})")

    # --- wiring ---
    registry = build_registry(str(cfg.mode))
    findings = FindingStore(cfg.paths.findings_file, cfg.paths.evidence_dir)
    planner = Planner(cfg, registry)
    executor = ToolExecutor(cfg, guard, registry, findings)
    runner = AgentRunner(cfg, planner, executor, state, findings)

    # --- tool availability warning (informational) ---
    for name, installed, hint in installed_report(registry.values()):
        if not installed:
            log.warning("tool %s not installed; planner may try it. install: %s", name, hint)

    if cfg.dry_run:
        log.warning("DRY-RUN mode: no commands will be executed.")

    try:
        stop = runner.run()
    except KeyboardInterrupt:
        log.warning("interrupted by user; saving state.")
        state.save(cfg.paths.state_file)
        findings.save()
        return 130

    print()
    print(findings.summary())
    return 0 if stop.code in ("planner_finish", "max_steps") else 0


if __name__ == "__main__":
    sys.exit(main())
