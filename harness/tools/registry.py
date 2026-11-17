"""Tool registry.

Maps tool names to adapter instances and knows, per run mode, which tools the
planner is allowed to call. Recon mode strips out every intrusive adapter.
"""

from __future__ import annotations

from typing import Iterable

from .base import ToolAdapter
from .recon import NmapAdapter, HttpxAdapter, SubfinderAdapter, DnsxAdapter
from .web import FfufAdapter, FeroxbusterAdapter, NucleiAdapter, WhatwebAdapter
from .generic import GenericCommandAdapter

# All adapters the harness knows about.
ADAPTERS: list[type[ToolAdapter]] = [
    NmapAdapter,
    HttpxAdapter,
    SubfinderAdapter,
    DnsxAdapter,
    WhatwebAdapter,
    FfufAdapter,
    FeroxbusterAdapter,
    NucleiAdapter,
    GenericCommandAdapter,
]


def build_registry(mode: str) -> dict[str, ToolAdapter]:
    """Instantiate the adapters available in the given mode.

    recon  -> non-intrusive adapters only (enumeration).
    htb    -> everything.
    ctf    -> everything.
    """
    instances = {cls.name: cls() for cls in ADAPTERS}
    if mode == "recon":
        return {name: a for name, a in instances.items() if not a.intrusive}
    return instances


def installed_report(adapters: Iterable[ToolAdapter]) -> list[tuple[str, bool, str]]:
    """Return (name, installed, install_hint) for each adapter."""
    out = []
    for a in adapters:
        if a.name == "run_command":
            continue
        out.append((a.name, a.is_installed(), a.install_hint()))
    return out
