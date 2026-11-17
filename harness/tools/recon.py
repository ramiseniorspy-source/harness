"""Recon adapters: nmap, httpx, subfinder, dnsx."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from .base import (
    ToolAdapter,
    ArgError,
    iter_json_lines,
    opt_list,
    opt_str,
    require_str,
)


class NmapAdapter(ToolAdapter):
    name = "nmap"
    binary = "nmap"
    install_apt = "nmap"
    intrusive = False
    description = (
        "Port/service/version scan with default NSE scripts. Args: targets "
        "(list of IPs/CIDRs/hostnames), ports (e.g. '22,80,443' or '1-65535', "
        "optional), top_ports (int, optional), extra_flags (list, optional). "
        "Runs -sV -sC by default and returns parsed open ports & services."
    )

    def targets(self, **kwargs: Any) -> list[str]:
        t = opt_list(kwargs, "targets")
        if not t:
            raise ArgError("nmap requires a non-empty 'targets' list")
        return t

    def build_command(self, **kwargs: Any) -> list[str]:
        targets = self.targets(**kwargs)
        cmd = ["nmap", "-Pn", "-sV", "-sC", "-oX", "-"]
        ports = opt_str(kwargs, "ports")
        top = kwargs.get("top_ports")
        if ports:
            if not all(c.isdigit() or c in ",-" for c in ports):
                raise ArgError(f"invalid ports spec: {ports!r}")
            cmd += ["-p", ports]
        elif isinstance(top, int) and top > 0:
            cmd += ["--top-ports", str(top)]
        # Disallow aggressive/script-category flags that could act beyond scope.
        for f in opt_list(kwargs, "extra_flags"):
            if any(bad in f for bad in ("--script=vuln", "-sS", "idle", "--script=exploit")):
                # -sS needs root; vuln/exploit scripts can be intrusive.
                raise ArgError(f"disallowed nmap flag in this adapter: {f!r}")
            cmd.append(f)
        cmd += targets
        return cmd

    def parse(self, stdout: str, stderr: str, returncode: int | None) -> dict[str, Any]:
        hosts: list[dict[str, Any]] = []
        try:
            root = ET.fromstring(stdout)
        except ET.ParseError:
            return {"summary": "nmap produced no parseable XML", "hosts": [], "raw_error": stderr[-500:]}

        for host_el in root.findall("host"):
            addr = ""
            for a in host_el.findall("address"):
                if a.get("addrtype") in ("ipv4", "ipv6"):
                    addr = a.get("addr", "")
            hostnames = [h.get("name", "") for h in host_el.findall("hostnames/hostname")]
            ports: list[dict[str, Any]] = []
            for p in host_el.findall("ports/port"):
                state_el = p.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                svc = p.find("service")
                ports.append(
                    {
                        "port": int(p.get("portid", "0")),
                        "protocol": p.get("protocol", "tcp"),
                        "state": "open",
                        "name": svc.get("name", "") if svc is not None else "",
                        "product": svc.get("product", "") if svc is not None else "",
                        "version": svc.get("version", "") if svc is not None else "",
                    }
                )
            os_guess = ""
            osmatch = host_el.find("os/osmatch")
            if osmatch is not None:
                os_guess = osmatch.get("name", "")
            hosts.append({"address": addr, "hostnames": [h for h in hostnames if h], "ports": ports, "os_guess": os_guess})

        total_open = sum(len(h["ports"]) for h in hosts)
        return {
            "summary": f"{len(hosts)} host(s), {total_open} open port(s)",
            "hosts": hosts,
        }

    def args_schema(self) -> dict[str, Any]:
        return {
            "targets": {"type": "array", "items": {"type": "string"}, "description": "IPs/CIDRs/hostnames to scan"},
            "ports": {"type": "string", "description": "port spec e.g. '22,80,443' or '1-65535'"},
            "top_ports": {"type": "integer", "description": "scan N most common ports"},
            "extra_flags": {"type": "array", "items": {"type": "string"}, "description": "extra nmap flags (restricted)"},
        }


class HttpxAdapter(ToolAdapter):
    name = "httpx"
    binary = "httpx"
    install_go = "github.com/projectdiscovery/httpx/cmd/httpx@latest"
    install_apt = ""
    intrusive = False
    description = (
        "ProjectDiscovery httpx HTTP prober. Args: targets (list of hosts/IPs/URLs). "
        "Returns status code, title, web server, detected tech, content length per URL."
    )

    def targets(self, **kwargs: Any) -> list[str]:
        t = opt_list(kwargs, "targets")
        if not t:
            raise ArgError("httpx requires a non-empty 'targets' list")
        return t

    def build_command(self, **kwargs: Any) -> list[str]:
        targets = self.targets(**kwargs)
        cmd = ["httpx", "-json", "-silent", "-no-color", "-title", "-tech-detect", "-status-code", "-web-server", "-content-length"]
        for t in targets:
            cmd += ["-u", t]
        ports = opt_str(kwargs, "ports")
        if ports:
            cmd += ["-ports", ports]
        return cmd

    def parse(self, stdout: str, stderr: str, returncode: int | None) -> dict[str, Any]:
        results = []
        for obj in iter_json_lines(stdout):
            results.append(
                {
                    "url": obj.get("url") or obj.get("input", ""),
                    "status": obj.get("status_code") or obj.get("status-code"),
                    "title": obj.get("title", ""),
                    "webserver": obj.get("webserver", ""),
                    "tech": obj.get("tech") or obj.get("technologies") or [],
                    "content_length": obj.get("content_length") or obj.get("content-length"),
                    "host": obj.get("host", ""),
                }
            )
        return {"summary": f"{len(results)} live HTTP endpoint(s)", "endpoints": results}

    def args_schema(self) -> dict[str, Any]:
        return {
            "targets": {"type": "array", "items": {"type": "string"}, "description": "hosts/IPs/URLs to probe"},
            "ports": {"type": "string", "description": "optional comma-separated ports e.g. '80,443,8080'"},
        }


class SubfinderAdapter(ToolAdapter):
    name = "subfinder"
    binary = "subfinder"
    install_go = "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    intrusive = False
    description = "Passive subdomain enumeration for a domain. Args: domain (string)."

    def targets(self, **kwargs: Any) -> list[str]:
        return [require_str(kwargs, "domain")]

    def build_command(self, **kwargs: Any) -> list[str]:
        domain = require_str(kwargs, "domain")
        return ["subfinder", "-silent", "-json", "-d", domain]

    def parse(self, stdout: str, stderr: str, returncode: int | None) -> dict[str, Any]:
        subs = []
        for obj in iter_json_lines(stdout):
            host = obj.get("host") or obj.get("input")
            if host:
                subs.append(host)
        if not subs:
            # subfinder -silent without -json emits plain lines
            subs = [l.strip() for l in stdout.splitlines() if l.strip() and "." in l]
        subs = sorted(set(subs))
        return {"summary": f"{len(subs)} subdomain(s)", "subdomains": subs}

    def args_schema(self) -> dict[str, Any]:
        return {"domain": {"type": "string", "description": "root domain to enumerate"}}


class DnsxAdapter(ToolAdapter):
    name = "dnsx"
    binary = "dnsx"
    install_go = "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    intrusive = False
    description = (
        "DNS resolver/toolkit. Args: hosts (list of hostnames). Returns A/AAAA "
        "records and resolution status."
    )

    def targets(self, **kwargs: Any) -> list[str]:
        hosts = opt_list(kwargs, "hosts")
        if not hosts:
            raise ArgError("dnsx requires a non-empty 'hosts' list")
        return hosts

    def build_command(self, **kwargs: Any) -> list[str]:
        # dnsx reads targets from stdin; the executor will feed them.
        return ["dnsx", "-json", "-silent", "-a", "-resp"]

    def stdin(self, **kwargs: Any) -> str:
        return "\n".join(self.targets(**kwargs))

    def parse(self, stdout: str, stderr: str, returncode: int | None) -> dict[str, Any]:
        records = []
        for obj in iter_json_lines(stdout):
            records.append({"host": obj.get("host", ""), "a": obj.get("a", []), "status": obj.get("status_code", "")})
        return {"summary": f"{len(records)} resolved record(s)", "records": records}

    def args_schema(self) -> dict[str, Any]:
        return {"hosts": {"type": "array", "items": {"type": "string"}, "description": "hostnames to resolve"}}
