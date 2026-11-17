"""The agent loop: observe -> plan -> act -> record -> repeat.

Enforces the step / token / cost / wall-clock budgets, dispatches planner
actions to the executor or the control handlers, folds results into state,
and persists state + findings after every step so a run is resumable.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass

from .config import Config
from .executor import Action, ToolExecutor
from .findings import Finding, FindingStore, Severity
from .ingest import ingest
from .planner import Planner, PlannerDecision, PlannerError
from .state import EngagementState

log = logging.getLogger("harness.loop")

CONTROL_ACTIONS = {"record_note", "report_finding", "record_flag", "finish"}


@dataclass
class StopReason:
    code: str
    detail: str


class AgentRunner:
    def __init__(
        self,
        config: Config,
        planner: Planner,
        executor: ToolExecutor,
        state: EngagementState,
        findings: FindingStore,
    ) -> None:
        self.config = config
        self.planner = planner
        self.executor = executor
        self.state = state
        self.findings = findings
        self._start = time.time()

    # -- budget checks ------------------------------------------------------

    def _budget_stop(self) -> StopReason | None:
        b = self.config.budget
        if self.state.step >= b.max_steps:
            return StopReason("max_steps", f"reached step budget ({b.max_steps})")
        if self.planner.usage.total_tokens >= b.max_tokens:
            return StopReason("max_tokens", f"token budget exhausted ({self.planner.usage.total_tokens})")
        if self.planner.usage.cost_usd >= b.max_cost_usd:
            return StopReason("max_cost", f"cost ceiling reached (${self.planner.usage.cost_usd:.2f})")
        if time.time() - self._start >= b.max_wall_seconds:
            return StopReason("max_wall", "wall-clock budget reached")
        return None

    # -- main loop ----------------------------------------------------------

    def run(self) -> StopReason:
        log.info("=" * 70)
        log.info(
            "starting %s run | model=%s | budget: %d steps, %d tokens, $%.2f",
            self.config.mode,
            self.config.planner.model,
            self.config.budget.max_steps,
            self.config.budget.max_tokens,
            self.config.budget.max_cost_usd,
        )
        log.info("available tools: %s", ", ".join(self.planner.tool_names()))
        log.info("=" * 70)

        if self.state.finished:
            log.info("state already marked finished (%s); nothing to do", self.state.finish_reason)
            return StopReason("already_finished", self.state.finish_reason)

        while True:
            stop = self._budget_stop()
            if stop:
                log.warning("HALT: %s", stop.detail)
                self._finish(stop.code, stop.detail)
                return stop

            self.state.step += 1
            log.info("")
            log.info("------ step %d ------", self.state.step)

            # OBSERVE + PLAN
            summary = self.state.summary()
            try:
                decision = self.planner.plan(summary)
            except PlannerError as exc:
                log.error("planner error: %s", exc)
                self._finish("planner_error", str(exc))
                return StopReason("planner_error", str(exc))

            self._log_decision(decision)

            # ACT
            if decision.action in CONTROL_ACTIONS:
                stop = self._handle_control(decision)
                self.state.save(self.config.paths.state_file)
                if stop:
                    return stop
                continue

            result = self.executor.execute(Action(tool=decision.action, args=decision.args))

            # RECORD
            target = (result.command and _first_target(result.command)) or decision.args.get("targets") or "-"
            self.state.record_action(decision.action, str(target), result.short(), result.ok)
            if result.evidence_path:
                log.info("  evidence: %s", result.evidence_path)
            if result.ok:
                log.info("  result: %s", result.short())
                ingest(self.state, result)
            else:
                log.warning("  result: %s", result.short())
            # Surface nuclei matches as low-confidence candidate findings automatically.
            if result.ok and decision.action == "nuclei":
                self._auto_nuclei_findings(result)

            self.state.save(self.config.paths.state_file)
            self._log_budget()

    # -- control handlers ---------------------------------------------------

    def _handle_control(self, decision: PlannerDecision) -> StopReason | None:
        action, args = decision.action, decision.args

        if action == "record_note":
            text = str(args.get("text", "")).strip()
            if text:
                self.state.note(text)
                log.info("  note recorded")
            self.state.record_action("record_note", "-", text[:80], True)
            return None

        if action == "record_flag":
            flag = str(args.get("flag", "")).strip()
            if flag and flag not in self.state.flags:
                self.state.flags.append(flag)
                log.info("  FLAG recorded: %s", flag)
            self.state.record_action("record_flag", str(args.get("where", "-")), flag, True)
            return None

        if action == "report_finding":
            self._record_finding(args)
            return None

        if action == "finish":
            reason = str(args.get("reason", "planner requested finish"))
            log.info("  planner requested finish: %s", reason)
            self._finish("planner_finish", reason)
            return StopReason("planner_finish", reason)

        return None

    def _record_finding(self, args: dict) -> None:
        try:
            finding = Finding(
                title=str(args.get("title", "untitled")),
                severity=Severity.coerce(args.get("severity", "info")),
                target=str(args.get("target", "")),
                description=str(args.get("description", "")),
                reproduction=list(args.get("reproduction", []) or []),
                evidence_refs=list(args.get("evidence_refs", []) or []),
                confidence=float(args.get("confidence", 0.0) or 0.0),
                verified=bool(args.get("verified", False)),
                cwe=str(args.get("cwe", "")),
            )
        except (TypeError, ValueError) as exc:
            log.warning("  malformed finding ignored: %s", exc)
            return
        self.findings.add(finding)
        tag = "VERIFIED" if finding.verified else "UNVERIFIED"
        log.info(
            "  FINDING [%s] %s (%s, conf=%.2f) @ %s",
            finding.severity.value.upper(),
            finding.title,
            tag,
            finding.confidence,
            finding.target,
        )
        self.state.record_action("report_finding", finding.target, f"{finding.severity.value}:{finding.title}", True)

    def _auto_nuclei_findings(self, result) -> None:
        """Record nuclei matches as findings, flagged verified only for the
        detection itself (nuclei confirmed a signature matched)."""
        for m in result.parsed.get("matches", []):
            sev = Severity.coerce(m.get("severity", "info"))
            if sev in (Severity.INFO,):
                continue  # keep info-level noise out of findings
            self.findings.add(
                Finding(
                    title=f"nuclei: {m.get('name') or m.get('template_id')}",
                    severity=sev,
                    target=str(m.get("matched_at", "")),
                    description=m.get("description", ""),
                    reproduction=[f"nuclei -id {m.get('template_id')} -u {m.get('matched_at')}"],
                    evidence_refs=[result.evidence_path] if result.evidence_path else [],
                    confidence=0.6,
                    verified=True,  # the signature match itself is evidenced
                    references=[],
                )
            )

    # -- finish / logging ---------------------------------------------------

    def _finish(self, code: str, detail: str) -> None:
        self.state.finished = True
        self.state.finish_reason = f"{code}: {detail}"
        self.state.save(self.config.paths.state_file)
        self.findings.save()
        log.info("")
        log.info("=" * 70)
        log.info("run finished: %s", self.state.finish_reason)
        log.info(
            "steps=%d  planner calls=%d  tokens=%d  est.cost=$%.3f",
            self.state.step,
            self.planner.usage.calls,
            self.planner.usage.total_tokens,
            self.planner.usage.cost_usd,
        )
        log.info("findings: %s", self.findings.counts() or "none")
        if self.state.flags:
            log.info("flags: %s", self.state.flags)
        log.info("state:     %s", self.config.paths.state_file)
        log.info("findings:  %s", self.config.paths.findings_file)
        log.info("evidence:  %s", self.config.paths.evidence_dir)
        log.info("=" * 70)

    def _log_decision(self, decision: PlannerDecision) -> None:
        if decision.reasoning:
            log.info("  reasoning: %s", _truncate(decision.reasoning, 600))
        arg_preview = {k: v for k, v in decision.args.items() if k != "reason"}
        log.info("  action: %s %s", decision.action, _truncate(str(arg_preview), 300))

    def _log_budget(self) -> None:
        u = self.planner.usage
        log.info(
            "  budget: step %d/%d  tokens %d/%d  $%.3f/$%.2f",
            self.state.step,
            self.config.budget.max_steps,
            u.total_tokens,
            self.config.budget.max_tokens,
            u.cost_usd,
            self.config.budget.max_cost_usd,
        )


def _truncate(s: str, n: int) -> str:
    s = s.replace("\n", " ")
    return s if len(s) <= n else s[: n - 1] + "…"


def _first_target(command: list[str]) -> str:
    from .scope import extract_targets

    t = extract_targets(command)
    return t[0] if t else ""
