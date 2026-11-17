"""Fold parsed tool output into the engagement state.

Keeps the loop thin: each tool's structured `parsed` dict is translated here
into hosts / services / endpoints so the planner's next state summary reflects
what was just learned.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

from .state import EngagementState, Service, Endpoint
from .tools.base import ToolResult


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _host_key_for_url(state: EngagementState, url: str) -> str:
    """Pick the host key an endpoint belongs to: its IP if the URL host is an
    IP, otherwise match a known host by hostname, else use the hostname."""
    host = urlparse(url).hostname or ""
    if _is_ip(host):
        return host
    for addr, h in state.hosts.items():
        if host in h.hostnames:
            return addr
    return host or "unknown"


def ingest(state: EngagementState, result: ToolResult) -> None:
    if not result.ok or not result.parsed:
        return
    tool = result.tool
    p = result.parsed

    if tool == "nmap":
        for hd in p.get("hosts", []):
            addr = hd.get("address") or ""
            if not addr:
                continue
            host = state.host(addr)
            for hn in hd.get("hostnames", []):
                if hn and hn not in host.hostnames:
                    host.hostnames.append(hn)
            if hd.get("os_guess"):
                host.os_guess = hd["os_guess"]
            for pd in hd.get("ports", []):
                host.add_service(
                    Service(
                        port=pd["port"],
                        protocol=pd.get("protocol", "tcp"),
                        name=pd.get("name", ""),
                        product=pd.get("product", ""),
                        version=pd.get("version", ""),
                        state=pd.get("state", "open"),
                    )
                )

    elif tool == "httpx":
        for ep in p.get("endpoints", []):
            url = ep.get("url")
            if not url:
                continue
            key = _host_key_for_url(state, url)
            host = state.host(key)
            host.add_endpoint(
                Endpoint(
                    url=url,
                    status=ep.get("status"),
                    source="httpx",
                    title=ep.get("title", "") or "",
                    tech=list(ep.get("tech", []) or []),
                    content_length=ep.get("content_length"),
                )
            )

    elif tool == "whatweb":
        for r in p.get("results", []):
            target = r.get("target", "")
            if not target:
                continue
            key = _host_key_for_url(state, target) if "://" in target else target
            host = state.host(key)
            if r.get("plugins"):
                host.add_endpoint(
                    Endpoint(url=target, status=r.get("status"), source="whatweb", tech=list(r["plugins"]))
                )

    elif tool in ("ffuf", "feroxbuster"):
        for hit in p.get("hits", []):
            url = hit.get("url")
            if not url:
                continue
            key = _host_key_for_url(state, url)
            host = state.host(key)
            host.add_endpoint(
                Endpoint(url=url, status=hit.get("status"), source=tool, content_length=hit.get("length"))
            )

    elif tool == "subfinder":
        subs = p.get("subdomains", [])
        if subs:
            state.note(f"subfinder found {len(subs)} subdomains: {', '.join(subs[:20])}")

    elif tool == "dnsx":
        for rec in p.get("records", []):
            host_name = rec.get("host", "")
            for a in rec.get("a", []):
                h = state.host(a)
                if host_name and host_name not in h.hostnames:
                    h.hostnames.append(host_name)

    elif tool == "nuclei":
        # nuclei matches become candidate findings in the loop; note counts here
        by_sev = p.get("by_severity", {})
        if by_sev:
            state.note(f"nuclei matches by severity: {by_sev}")
