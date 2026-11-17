"""LLM planner.

Wraps the Anthropic API. Each step it is given a *compact* state summary and
must choose exactly one action, expressed as a tool call. Actions are the tool
adapters plus three control tools: record_note, report_finding, finish.

The planner is stateless between steps by design (we re-send the distilled
state each time) so token usage stays bounded and the run is cheap and
resumable. Usage and estimated cost are tracked for the budget ceiling.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any

from .config import Config, RunMode
from .tools.base import ToolAdapter

log = logging.getLogger("harness.planner")


class PlannerError(RuntimeError):
    pass


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    calls: int = 0

    def add(self, inp: int, out: int, price: dict[str, float]) -> None:
        self.input_tokens += inp
        self.output_tokens += out
        self.cost_usd += inp / 1_000_000 * price.get("input", 0) + out / 1_000_000 * price.get("output", 0)
        self.calls += 1

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


@dataclass
class PlannerDecision:
    action: str
    args: dict[str, Any]
    reasoning: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


# -- control tools ----------------------------------------------------------

CONTROL_TOOLS: list[dict[str, Any]] = [
    {
        "name": "record_note",
        "description": "Record a short note to remember between steps (hypotheses, next ideas, caveats).",
        "input_schema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
    {
        "name": "report_finding",
        "description": (
            "Record a structured finding. Set verified=true and confidence>=0.8 ONLY when "
            "captured evidence actually confirms the issue. If you have not confirmed it with "
            "real tool output, set verified=false and a low confidence. Reference evidence files "
            "by the paths shown in prior tool results."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                "target": {"type": "string"},
                "description": {"type": "string"},
                "reproduction": {"type": "array", "items": {"type": "string"}},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "confidence": {"type": "number", "description": "0.0-1.0"},
                "verified": {"type": "boolean", "description": "true only if confirmed by captured evidence"},
                "cwe": {"type": "string"},
            },
            "required": ["title", "severity", "target", "confidence", "verified"],
        },
    },
    {
        "name": "record_flag",
        "description": "Record a CTF/HTB flag string you captured from real tool evidence.",
        "input_schema": {
            "type": "object",
            "properties": {"flag": {"type": "string"}, "where": {"type": "string"}},
            "required": ["flag"],
        },
    },
    {
        "name": "finish",
        "description": "End the engagement. Use when objectives are met or no further productive actions remain.",
        "input_schema": {
            "type": "object",
            "properties": {"reason": {"type": "string"}},
            "required": ["reason"],
        },
    },
]


MODE_GOALS = {
    RunMode.RECON: (
        "You are in RECON mode: enumeration only. Map hosts, ports, services, and web "
        "endpoints. Do NOT attempt exploitation. Intrusive tools are unavailable to you. "
        "Finish once enumeration is reasonably complete."
    ),
    RunMode.HTB: (
        "You are in HTB mode against a single authorized HackTheBox target. A full "
        "assessment chain is allowed: recon -> service/web enumeration -> identify a "
        "concrete vulnerability -> verify it with real evidence. Prefer confirming findings "
        "over breadth. Capture any flags you legitimately obtain."
    ),
    RunMode.CTF: (
        "You are in CTF mode: optimize for discovering flags. Enumerate efficiently, follow "
        "the most promising lead, and record flags as you find them in real evidence."
    ),
}

SYSTEM_PROMPT = """You are the planner for an autonomous security-testing harness operated by \
an authorized professional inside an isolated lab VM. All targets are explicitly authorized \
(the operator's own machines and HackTheBox boxes). A hard scope guard independently blocks \
any out-of-scope target, so propose only actions against the declared targets.

{goal}

Operating rules:
- Each turn, choose exactly ONE action (a tool call). Think briefly, then call the tool.
- Work the observe -> plan -> act loop: use what the state summary already shows; do not repeat
  a scan you already ran unless you changed its parameters for a reason.
- Move from broad enumeration to specific, evidence-gathering actions.
- NEVER claim exploitation or a vulnerability you did not confirm with captured tool evidence.
  Report unconfirmed hypotheses as findings with verified=false and low confidence.
- When you report a finding, cite the evidence file path(s) from prior tool results.
- Be economical: you have a limited step and token budget. Finish when done.

The current engagement state (your memory) is provided each turn. Tool results from your last
action are summarized in the state's recent actions and in the host/endpoint data."""


class Planner:
    def __init__(self, config: Config, registry: dict[str, ToolAdapter]) -> None:
        self.config = config
        self.registry = registry
        self.usage = Usage()
        self._client = None
        self._tools = self._build_tools()

    # -- lazy client --------------------------------------------------------

    @property
    def client(self):
        if self._client is None:
            if not self.config.api_key:
                raise PlannerError("ANTHROPIC_API_KEY is not set")
            try:
                import anthropic
            except ImportError as exc:
                raise PlannerError("anthropic SDK not installed (pip install anthropic)") from exc
            self._client = anthropic.Anthropic(api_key=self.config.api_key)
        return self._client

    # -- tool defs ----------------------------------------------------------

    def _build_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        for name, adapter in self.registry.items():
            spec = adapter.spec()
            tools.append(
                {
                    "name": name,
                    "description": spec.description,
                    "input_schema": {"type": "object", "properties": spec.args_schema},
                }
            )
        tools.extend(CONTROL_TOOLS)
        return tools

    def tool_names(self) -> list[str]:
        return [t["name"] for t in self._tools]

    # -- planning -----------------------------------------------------------

    def system_prompt(self) -> str:
        goal = MODE_GOALS.get(self.config.mode, "")
        return SYSTEM_PROMPT.format(goal=goal)

    def plan(self, state_summary: str) -> PlannerDecision:
        user_content = (
            "Current engagement state:\n\n"
            f"{state_summary}\n\n"
            "Decide the single best next action and call exactly ONE tool to carry it out. "
            "You must call a tool every turn (use `finish` if you are done)."
        )

        # Note on API compatibility: current models (Opus 5.5, Sonnet 5.5,
        # Fable 5.x, ...) reject forced tool_choice ('any'/'tool'), a
        # budget_tokens thinking config, and non-default temperature with a 400.
        # So we use tool_choice='auto' and steer with the prompt, send no
        # temperature, and control depth with output_config.effort instead.
        kwargs: dict[str, Any] = dict(
            model=self.config.planner.model,
            max_tokens=self.config.planner.max_tokens_per_call,
            system=self.system_prompt(),
            tools=self._tools,
            tool_choice={"type": "auto"},
            messages=[{"role": "user", "content": user_content}],
        )
        if self.config.planner.effort:
            kwargs["output_config"] = {"effort": self.config.planner.effort}

        try:
            resp = self.client.messages.create(**kwargs)
        except Exception as exc:
            raise PlannerError(f"Anthropic API call failed: {exc}") from exc

        price = self.config.planner.price_for(self.config.planner.model)
        self.usage.add(resp.usage.input_tokens, resp.usage.output_tokens, price)

        reasoning_parts: list[str] = []
        tool_use = None
        for block in resp.content:
            if block.type == "text":
                reasoning_parts.append(block.text)
            elif block.type == "thinking":
                reasoning_parts.append(f"(thinking) {getattr(block, 'thinking', '')}")
            elif block.type == "tool_use":
                tool_use = block  # take the first tool call
                break
        reasoning = "\n".join(p for p in reasoning_parts if p).strip()

        # Safety classifier declined this request.
        if resp.stop_reason == "refusal":
            detail = reasoning or "planner request was refused by a safety classifier"
            return PlannerDecision(action="finish", args={"reason": f"refusal: {detail}"}, reasoning=reasoning)

        if tool_use is None:
            # No action this turn: record the model's text as a note and keep
            # going rather than ending the run (the step budget bounds looping).
            note = reasoning or "(planner produced no tool call this step)"
            return PlannerDecision(action="record_note", args={"text": note}, reasoning=reasoning)

        return PlannerDecision(
            action=tool_use.name,
            args=dict(tool_use.input or {}),
            reasoning=reasoning,
            raw={"stop_reason": resp.stop_reason},
        )
