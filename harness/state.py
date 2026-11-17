"""Engagement state.

A single serializable object tracks everything the agent has learned: hosts,
open ports, services, discovered endpoints, and candidate findings. It is
persisted to disk after every step so a run is fully resumable, and it knows
how to produce a *compact* text summary for the planner (so we never feed raw
tool dumps back into the model).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Service:
    port: int
    protocol: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    state: str = "open"
    extra: dict[str, Any] = field(default_factory=dict)

    def label(self) -> str:
        bits = [f"{self.port}/{self.protocol}"]
        if self.name:
            bits.append(self.name)
        pv = " ".join(x for x in (self.product, self.version) if x)
        if pv:
            bits.append(f"({pv})")
        return " ".join(bits)


@dataclass
class Endpoint:
    url: str
    status: int | None = None
    source: str = ""          # which tool found it
    title: str = ""
    tech: list[str] = field(default_factory=list)
    content_length: int | None = None
    notes: str = ""


@dataclass
class Host:
    address: str
    hostnames: list[str] = field(default_factory=list)
    os_guess: str = ""
    services: dict[str, Service] = field(default_factory=dict)  # keyed "port/proto"
    endpoints: dict[str, Endpoint] = field(default_factory=dict)  # keyed url
    notes: list[str] = field(default_factory=list)
    first_seen: str = field(default_factory=_now)

    def add_service(self, svc: Service) -> None:
        self.services[f"{svc.port}/{svc.protocol}"] = svc

    def add_endpoint(self, ep: Endpoint) -> None:
        existing = self.endpoints.get(ep.url)
        if existing is None:
            self.endpoints[ep.url] = ep
        else:
            # merge useful fields
            if ep.status is not None:
                existing.status = ep.status
            if ep.title:
                existing.title = ep.title
            if ep.tech:
                existing.tech = sorted(set(existing.tech) | set(ep.tech))

    def open_ports(self) -> list[Service]:
        return [s for s in self.services.values() if s.state == "open"]


@dataclass
class EngagementState:
    mode: str = "recon"
    primary_target: str = ""
    created: str = field(default_factory=_now)
    updated: str = field(default_factory=_now)
    step: int = 0
    hosts: dict[str, Host] = field(default_factory=dict)
    # Free-form notes the planner wants to remember between steps.
    scratchpad: list[str] = field(default_factory=list)
    # Record of actions taken (tool, target, summary) for the planner's memory.
    history: list[dict[str, Any]] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)  # CTF flags captured
    finished: bool = False
    finish_reason: str = ""

    # -- mutation -----------------------------------------------------------

    def host(self, address: str) -> Host:
        if address not in self.hosts:
            self.hosts[address] = Host(address=address)
        return self.hosts[address]

    def note(self, text: str) -> None:
        self.scratchpad.append(f"[{_now()}] {text}")

    def record_action(self, tool: str, target: str, summary: str, ok: bool) -> None:
        self.history.append(
            {"step": self.step, "tool": tool, "target": target, "ok": ok, "summary": summary, "ts": _now()}
        )

    def touch(self) -> None:
        self.updated = _now()

    # -- compact summary for the planner ------------------------------------

    def summary(self, max_endpoints_per_host: int = 15, max_history: int = 12) -> str:
        """A compact, human-readable state digest fed to the planner each step.
        Deliberately small: no raw tool output, just distilled facts."""
        lines: list[str] = []
        lines.append(f"mode={self.mode} step={self.step} primary_target={self.primary_target or '-'}")
        if self.flags:
            lines.append(f"FLAGS CAPTURED: {self.flags}")
        lines.append(f"hosts known: {len(self.hosts)}")

        for addr, h in sorted(self.hosts.items()):
            hn = f" ({', '.join(h.hostnames)})" if h.hostnames else ""
            os_ = f" os~{h.os_guess}" if h.os_guess else ""
            lines.append(f"- {addr}{hn}{os_}")
            ports = h.open_ports()
            if ports:
                lines.append("    ports: " + ", ".join(s.label() for s in sorted(ports, key=lambda s: s.port)))
            if h.endpoints:
                shown = list(h.endpoints.values())[:max_endpoints_per_host]
                for ep in shown:
                    st = f" [{ep.status}]" if ep.status is not None else ""
                    tech = f" tech={','.join(ep.tech)}" if ep.tech else ""
                    ti = f" '{ep.title}'" if ep.title else ""
                    lines.append(f"    url {ep.url}{st}{ti}{tech}")
                if len(h.endpoints) > max_endpoints_per_host:
                    lines.append(f"    ... (+{len(h.endpoints) - max_endpoints_per_host} more endpoints)")
            if h.notes:
                for n in h.notes[-3:]:
                    lines.append(f"    note: {n}")

        if self.scratchpad:
            lines.append("scratchpad:")
            for s in self.scratchpad[-6:]:
                lines.append(f"  {s}")

        if self.history:
            lines.append("recent actions:")
            for a in self.history[-max_history:]:
                mark = "ok" if a["ok"] else "FAIL"
                lines.append(f"  step{a['step']} {a['tool']} -> {a['target']} [{mark}] {a['summary']}")

        return "\n".join(lines)

    # -- persistence --------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "primary_target": self.primary_target,
            "created": self.created,
            "updated": self.updated,
            "step": self.step,
            "finished": self.finished,
            "finish_reason": self.finish_reason,
            "flags": self.flags,
            "scratchpad": self.scratchpad,
            "history": self.history,
            "hosts": {
                addr: {
                    "address": h.address,
                    "hostnames": h.hostnames,
                    "os_guess": h.os_guess,
                    "notes": h.notes,
                    "first_seen": h.first_seen,
                    "services": {k: asdict(v) for k, v in h.services.items()},
                    "endpoints": {k: asdict(v) for k, v in h.endpoints.items()},
                }
                for addr, h in self.hosts.items()
            },
        }

    def save(self, path: Path) -> None:
        self.touch()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.to_dict(), indent=2))
        tmp.replace(path)

    @classmethod
    def load(cls, path: Path) -> "EngagementState":
        data = json.loads(path.read_text())
        st = cls(
            mode=data.get("mode", "recon"),
            primary_target=data.get("primary_target", ""),
            created=data.get("created", _now()),
            updated=data.get("updated", _now()),
            step=data.get("step", 0),
            scratchpad=data.get("scratchpad", []),
            history=data.get("history", []),
            flags=data.get("flags", []),
            finished=data.get("finished", False),
            finish_reason=data.get("finish_reason", ""),
        )
        for addr, hd in data.get("hosts", {}).items():
            h = Host(
                address=hd["address"],
                hostnames=hd.get("hostnames", []),
                os_guess=hd.get("os_guess", ""),
                notes=hd.get("notes", []),
                first_seen=hd.get("first_seen", _now()),
            )
            for k, sv in hd.get("services", {}).items():
                h.services[k] = Service(**sv)
            for k, ev in hd.get("endpoints", {}).items():
                h.endpoints[k] = Endpoint(**ev)
            st.hosts[addr] = h
        return st
