"""Tool executor.

Takes an action (tool name + args) from the planner and runs it, but only
after the scope guard approves. Responsibilities:

  * mode gating (recon forbids intrusive tools),
  * install detection with an actionable apt/go hint,
  * scope validation of declared + scraped targets (no bypass),
  * dry-run (print the command, don't execute),
  * subprocess execution with a timeout and captured stdout/stderr,
  * writing raw output to evidence/,
  * parsing into a structured ToolResult.
"""

from __future__ import annotations

import logging
import shlex
import subprocess
import time
from dataclasses import dataclass
from typing import Any

from .config import Config
from .findings import FindingStore
from .scope import ScopeGuard
from .tools.base import ToolAdapter, ToolResult, ArgError

log = logging.getLogger("harness.executor")


@dataclass
class Action:
    tool: str
    args: dict[str, Any]


class ToolExecutor:
    def __init__(
        self,
        config: Config,
        guard: ScopeGuard,
        registry: dict[str, ToolAdapter],
        findings: FindingStore,
    ) -> None:
        self.config = config
        self.guard = guard
        self.registry = registry
        self.findings = findings

    def execute(self, action: Action) -> ToolResult:
        adapter = self.registry.get(action.tool)
        if adapter is None:
            return ToolResult(
                tool=action.tool,
                command=[],
                skipped=True,
                error=f"tool {action.tool!r} not available in mode {self.config.mode} "
                f"(available: {sorted(self.registry)})",
            )

        # 1. build command + collect declared targets (needs no binary present,
        #    so a --dry-run preview works even on a host without the tools).
        try:
            declared = adapter.targets(**action.args)
            command = adapter.build_command(**action.args)
        except ArgError as exc:
            return ToolResult(tool=adapter.name, command=[], skipped=True, error=f"bad arguments: {exc}")
        except Exception as exc:  # defensive: never let adapter errors crash the loop
            return ToolResult(tool=adapter.name, command=[], skipped=True, error=f"adapter error: {exc}")

        # 2. scope check (always, even in dry-run)
        decision = self.guard.check_command(command, declared_targets=declared)
        no_target_ok = getattr(adapter, "allows_no_target", lambda **_: False)(**action.args)
        if not decision.targets and no_target_ok:
            log.info("scope ALLOW (no-target local command) cmd=%r", " ".join(command))
        elif not decision.allowed:
            reasons = "; ".join(decision.denied_reasons) or "no in-scope target found"
            log.warning("scope DENY cmd=%r reasons=%s", " ".join(command), reasons)
            return ToolResult(
                tool=adapter.name,
                command=command,
                scope_denied=True,
                error=f"scope denied: {reasons}",
            )

        # 4. dry run — preview the exact command, execute nothing
        printable = " ".join(shlex.quote(c) for c in command)
        if self.config.dry_run:
            log.info("[DRY-RUN] would execute: %s", printable)
            return ToolResult(
                tool=adapter.name,
                command=command,
                skipped=True,
                error="dry-run: command not executed",
                parsed={"summary": f"[dry-run] {printable}"},
            )

        # 5. install check (gates real execution only)
        import shutil

        if adapter.name == "run_command":
            if shutil.which(command[0]) is None:
                return ToolResult(
                    tool=adapter.name, command=command, skipped=True,
                    error=f"binary {command[0]!r} not found on PATH",
                )
        elif not adapter.is_installed():
            return ToolResult(
                tool=adapter.name, command=command, skipped=True,
                error=f"{adapter.binary or adapter.name} not installed. Install with: {adapter.install_hint()}",
            )

        # 6. execute
        timeout = self.config.tools.timeout_for(adapter.name)
        stdin_data = getattr(adapter, "stdin", lambda **_: None)(**action.args)
        log.info("exec %s (timeout=%ss): %s", adapter.name, timeout, printable)
        start = time.time()
        timed_out = False
        try:
            proc = subprocess.run(
                command,
                input=stdin_data,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            rc: int | None = proc.returncode
            stdout, stderr = proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = None
            stdout = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        except OSError as exc:
            return ToolResult(tool=adapter.name, command=command, error=f"execution failed: {exc}")
        duration = time.time() - start

        # 7. evidence
        evidence_blob = (
            f"$ {printable}\n\n"
            f"--- exit code: {rc}{' (TIMEOUT)' if timed_out else ''}  duration: {duration:.1f}s ---\n\n"
            f"=== STDOUT ===\n{stdout}\n\n=== STDERR ===\n{stderr}\n"
        )
        target_tag = (declared[0] if declared else "local")
        evidence_path = self.findings.write_evidence(f"{adapter.name}_{target_tag}", evidence_blob)

        # 8. parse
        try:
            parsed = adapter.parse(stdout, stderr, rc)
        except Exception as exc:  # defensive
            parsed = {"summary": f"parse error: {exc}"}

        return ToolResult(
            tool=adapter.name,
            command=command,
            returncode=rc,
            stdout=stdout,
            stderr=stderr,
            duration=duration,
            parsed=parsed,
            evidence_path=evidence_path,
            timed_out=timed_out,
        )
