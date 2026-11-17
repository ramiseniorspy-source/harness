"""Web adapters: ffuf, feroxbuster, nuclei, whatweb."""

from __future__ import annotations

import json
import os
from typing import Any
from urllib.parse import urlparse

from .base import (
    ToolAdapter,
    ArgError,
    iter_json_lines,
    opt_list,
    opt_str,
    require_str,
)

# Common wordlist locations on Kali/Ubuntu, tried in order.
_DEFAULT_WORDLISTS = [
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
]


def _resolve_wordlist(kwargs: dict[str, Any]) -> str:
    wl = opt_str(kwargs, "wordlist")
    if wl:
        if not os.path.isfile(wl):
            raise ArgError(f"wordlist not found: {wl}")
        return wl
    for cand in _DEFAULT_WORDLISTS:
        if os.path.isfile(cand):
            return cand
    raise ArgError(
        "no wordlist provided and no default found; install seclists "
        "(apt-get install -y seclists) or pass 'wordlist'"
    )


def _host_from_url(url: str) -> str:
    p = urlparse(url)
    if not p.hostname:
        raise ArgError(f"could not parse host from url: {url!r}")
    return p.hostname


class FfufAdapter(ToolAdapter):
    name = "ffuf"
    binary = "ffuf"
    install_apt = "ffuf"
    install_go = "github.com/ffuf/ffuf/v2@latest"
    intrusive = True
    description = (
        "Web content/parameter fuzzer. Args: url (must contain the FUZZ "
        "keyword, e.g. 'http://10.10.10.10/FUZZ'), wordlist (optional path), "
        "match_codes (optional, default 200,204,301,302,307,401,403), "
        "extensions (optional list). Brute-forces paths — intrusive."
    )

    def targets(self, **kwargs: Any) -> list[str]:
        url = require_str(kwargs, "url")
        return [_host_from_url(url)]

    def build_command(self, **kwargs: Any) -> list[str]:
        url = require_str(kwargs, "url")
        if "FUZZ" not in url:
            raise ArgError("ffuf url must contain the FUZZ keyword")
        wordlist = _resolve_wordlist(kwargs)
        mc = opt_str(kwargs, "match_codes", "200,204,301,302,307,401,403")
        cmd = ["ffuf", "-json", "-u", url, "-w", wordlist, "-mc", mc, "-noninteractive"]
        exts = opt_list(kwargs, "extensions")
        if exts:
            cmd += ["-e", ",".join(exts)]
        rate = kwargs.get("rate")
        if isinstance(rate, int) and rate > 0:
            cmd += ["-rate", str(rate)]
        return cmd

    def parse(self, stdout: str, stderr: str, returncode: int | None) -> dict[str, Any]:
        # ffuf output shape varies by version: `-json` may emit NDJSON records,
        # or a single JSON document with a "results" array. Handle both.
        records: list[dict] = []
        try:
            doc = json.loads(stdout)
            if isinstance(doc, dict) and isinstance(doc.get("results"), list):
                records = doc["results"]
        except json.JSONDecodeError:
            pass
        if not records:
            records = [o for o in iter_json_lines(stdout) if isinstance(o, dict)]

        hits = []
        for obj in records:
            inp = obj.get("input", {})
            status = obj.get("status", obj.get("status_code"))
            if status is None and "url" not in obj:
                continue  # skip config/summary records
            hits.append(
                {
                    "path": inp.get("FUZZ") if isinstance(inp, dict) else obj.get("input"),
                    "url": obj.get("url", ""),
                    "status": status,
                    "length": obj.get("length"),
                    "words": obj.get("words"),
                    "lines": obj.get("lines"),
                }
            )
        return {"summary": f"{len(hits)} path hit(s)", "hits": hits}

    def args_schema(self) -> dict[str, Any]:
        return {
            "url": {"type": "string", "description": "target URL containing FUZZ keyword"},
            "wordlist": {"type": "string", "description": "path to wordlist (optional)"},
            "match_codes": {"type": "string", "description": "comma-separated HTTP codes to match"},
            "extensions": {"type": "array", "items": {"type": "string"}, "description": "extensions e.g. ['.php','.txt']"},
            "rate": {"type": "integer", "description": "max requests/second (politeness)"},
        }


class FeroxbusterAdapter(ToolAdapter):
    name = "feroxbuster"
    binary = "feroxbuster"
    install_apt = "feroxbuster"
    intrusive = True
    description = (
        "Recursive web content discovery. Args: url, wordlist (optional), "
        "depth (optional int). Brute-forces paths recursively — intrusive."
    )

    def targets(self, **kwargs: Any) -> list[str]:
        return [_host_from_url(require_str(kwargs, "url"))]

    def build_command(self, **kwargs: Any) -> list[str]:
        url = require_str(kwargs, "url")
        wordlist = _resolve_wordlist(kwargs)
        # --json emits NDJSON to stdout; banner/progress go to stderr.
        cmd = ["feroxbuster", "--json", "-u", url, "-w", wordlist]
        depth = kwargs.get("depth")
        if isinstance(depth, int) and depth >= 0:
            cmd += ["--depth", str(depth)]
        rate = kwargs.get("rate_limit")
        if isinstance(rate, int) and rate > 0:
            cmd += ["--rate-limit", str(rate)]
        return cmd

    def parse(self, stdout: str, stderr: str, returncode: int | None) -> dict[str, Any]:
        hits = []
        for obj in iter_json_lines(stdout):
            if obj.get("type") == "response":
                hits.append(
                    {
                        "url": obj.get("url", ""),
                        "status": obj.get("status"),
                        "length": obj.get("content_length"),
                        "words": obj.get("word_count"),
                        "lines": obj.get("line_count"),
                    }
                )
        return {"summary": f"{len(hits)} response(s)", "hits": hits}

    def args_schema(self) -> dict[str, Any]:
        return {
            "url": {"type": "string", "description": "base URL to scan"},
            "wordlist": {"type": "string", "description": "path to wordlist (optional)"},
            "depth": {"type": "integer", "description": "recursion depth (0 = unlimited)"},
            "rate_limit": {"type": "integer", "description": "max requests/second"},
        }


class NucleiAdapter(ToolAdapter):
    name = "nuclei"
    binary = "nuclei"
    install_go = "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    intrusive = True
    description = (
        "Template-based vulnerability scanner. Args: targets (list of URLs/hosts), "
        "severity (optional, e.g. 'low,medium,high,critical'), tags (optional list), "
        "templates (optional list of template paths/ids). Intrusive."
    )

    def targets(self, **kwargs: Any) -> list[str]:
        t = opt_list(kwargs, "targets")
        if not t:
            raise ArgError("nuclei requires a non-empty 'targets' list")
        return [_host_from_url(x) if "://" in x else x for x in t]

    def build_command(self, **kwargs: Any) -> list[str]:
        targets = opt_list(kwargs, "targets")
        if not targets:
            raise ArgError("nuclei requires a non-empty 'targets' list")
        cmd = ["nuclei", "-jsonl", "-silent", "-no-color"]
        for t in targets:
            cmd += ["-u", t]
        sev = opt_str(kwargs, "severity")
        if sev:
            cmd += ["-severity", sev]
        for tag in opt_list(kwargs, "tags"):
            cmd += ["-tags", tag]
        for tmpl in opt_list(kwargs, "templates"):
            cmd += ["-t", tmpl]
        rate = kwargs.get("rate_limit")
        if isinstance(rate, int) and rate > 0:
            cmd += ["-rate-limit", str(rate)]
        return cmd

    def parse(self, stdout: str, stderr: str, returncode: int | None) -> dict[str, Any]:
        findings = []
        for obj in iter_json_lines(stdout):
            info = obj.get("info", {})
            findings.append(
                {
                    "template_id": obj.get("template-id") or obj.get("templateID", ""),
                    "name": info.get("name", ""),
                    "severity": info.get("severity", "info"),
                    "matched_at": obj.get("matched-at") or obj.get("host", ""),
                    "type": obj.get("type", ""),
                    "description": info.get("description", ""),
                }
            )
        by_sev: dict[str, int] = {}
        for f in findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        return {"summary": f"{len(findings)} match(es) {by_sev}", "matches": findings, "by_severity": by_sev}

    def args_schema(self) -> dict[str, Any]:
        return {
            "targets": {"type": "array", "items": {"type": "string"}, "description": "URLs/hosts to scan"},
            "severity": {"type": "string", "description": "e.g. 'medium,high,critical'"},
            "tags": {"type": "array", "items": {"type": "string"}, "description": "nuclei template tags"},
            "templates": {"type": "array", "items": {"type": "string"}, "description": "specific template ids/paths"},
            "rate_limit": {"type": "integer", "description": "max requests/second"},
        }


class WhatwebAdapter(ToolAdapter):
    name = "whatweb"
    binary = "whatweb"
    install_apt = "whatweb"
    intrusive = False
    description = "Web technology fingerprinter. Args: targets (list of URLs/hosts)."

    def targets(self, **kwargs: Any) -> list[str]:
        t = opt_list(kwargs, "targets")
        if not t:
            raise ArgError("whatweb requires a non-empty 'targets' list")
        return [_host_from_url(x) if "://" in x else x for x in t]

    def build_command(self, **kwargs: Any) -> list[str]:
        targets = opt_list(kwargs, "targets")
        if not targets:
            raise ArgError("whatweb requires a non-empty 'targets' list")
        aggression = opt_str(kwargs, "aggression", "1")  # 1=passive/stealthy
        if aggression not in {"1", "3", "4"}:
            raise ArgError("whatweb aggression must be 1, 3, or 4")
        return ["whatweb", "--colour=never", f"-a={aggression}", "--log-json=/dev/stdout", "--quiet", *targets]

    def parse(self, stdout: str, stderr: str, returncode: int | None) -> dict[str, Any]:
        entries = []
        # whatweb json log is a JSON array; fall back to JSONL
        try:
            data = json.loads(stdout)
            if isinstance(data, list):
                raw = data
            else:
                raw = [data]
        except json.JSONDecodeError:
            raw = list(iter_json_lines(stdout))
        for obj in raw:
            if not isinstance(obj, dict):
                continue
            plugins = obj.get("plugins", {})
            entries.append(
                {
                    "target": obj.get("target", ""),
                    "status": obj.get("http_status"),
                    "plugins": sorted(plugins.keys()) if isinstance(plugins, dict) else [],
                }
            )
        return {"summary": f"{len(entries)} fingerprint result(s)", "results": entries}

    def args_schema(self) -> dict[str, Any]:
        return {
            "targets": {"type": "array", "items": {"type": "string"}, "description": "URLs/hosts to fingerprint"},
            "aggression": {"type": "string", "description": "1 (stealthy, default), 3, or 4"},
        }
