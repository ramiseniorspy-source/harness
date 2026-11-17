"""Scope guard.

This is the hard safety boundary. No tool runs until its targets have been
checked here, and the default is *deny*. The guard:

  * loads allowed targets from scope.yaml (explicit IPs, CIDRs, hostnames),
  * extracts every host-like token from a structured target list AND from the
    raw command string (defense in depth),
  * resolves hostnames and verifies every resulting IP is in scope,
  * refuses RFC1918 (and other) broadcast addresses, the VM's own default
    gateway, loopback, and anything not explicitly allowed,
  * logs every allow/deny decision to disk.

There is deliberately no bypass path. `run_command` goes through the same
guard as the typed adapters.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

import yaml

log = logging.getLogger("harness.scope")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class ScopeError(Exception):
    """Raised when a target is rejected by the scope guard."""


# ---------------------------------------------------------------------------
# Target extraction
# ---------------------------------------------------------------------------

# Tokens we never treat as targets even if they look host-ish.
_FLAG_PREFIXES = ("-",)
_IGNORE_KEYWORDS = {"FUZZ", "FUZ2Z", "localhost"}

# A loose hostname pattern: labels separated by dots, TLD >= 2 letters.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


def _strip_port(host: str) -> str:
    # strip a trailing :port but not IPv6 (handled separately)
    if host.count(":") == 1:
        left, right = host.split(":")
        if right.isdigit():
            return left
    return host


def extract_targets(tokens: Iterable[str]) -> list[str]:
    """Pull every token that looks like an IP, CIDR, URL host, or hostname
    out of a command token list. Flags, FUZZ keywords, and file paths are
    skipped. Returns de-duplicated host strings (ports/schemes stripped)."""
    found: list[str] = []
    seen: set[str] = set()

    def add(host: str) -> None:
        host = host.strip().rstrip("/")
        if not host or host in seen or host in _IGNORE_KEYWORDS:
            return
        seen.add(host)
        found.append(host)

    for tok in tokens:
        if not tok or tok.startswith(_FLAG_PREFIXES):
            continue

        # URL form: take the hostname.
        if "://" in tok:
            parsed = urlparse(tok)
            if parsed.hostname:
                add(parsed.hostname)
            continue

        # Looks like a filesystem path (wordlist etc.) -> ignore.
        if "/" in tok and not _looks_like_cidr(tok):
            continue

        candidate = _strip_port(tok)

        # CIDR?
        if _looks_like_cidr(candidate):
            add(candidate)
            continue

        # Bare IP?
        if _is_ip(candidate):
            add(candidate)
            continue

        # Comma-separated target lists (nmap accepts these).
        if "," in candidate:
            for part in candidate.split(","):
                part = part.strip()
                if _is_ip(part) or _looks_like_cidr(part) or _HOSTNAME_RE.match(part):
                    add(part)
            continue

        # Hostname?
        if _HOSTNAME_RE.match(candidate):
            add(candidate)
            continue

    return found


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _looks_like_cidr(s: str) -> bool:
    if "/" not in s:
        return False
    try:
        ipaddress.ip_network(s, strict=False)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Scope definition
# ---------------------------------------------------------------------------


@dataclass
class Scope:
    """Parsed scope.yaml."""

    networks: list[IPNetwork] = field(default_factory=list)
    hostnames: set[str] = field(default_factory=set)
    # Wildcard domain suffixes, e.g. ".example.htb" allows *.example.htb
    domain_suffixes: list[str] = field(default_factory=list)
    # Explicit extra denies beyond the automatic ones.
    denied_networks: list[IPNetwork] = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        data = yaml.safe_load(Path(path).read_text()) or {}
        if not isinstance(data, dict):
            raise ScopeError(f"scope file {path} is not a mapping")

        networks: list[IPNetwork] = []
        for item in _as_list(data.get("ips")) + _as_list(data.get("cidrs")):
            net = _parse_network(str(item))
            networks.append(net)

        hostnames: set[str] = set()
        suffixes: list[str] = []
        for item in _as_list(data.get("hostnames")):
            h = str(item).strip().lower()
            if h.startswith("*."):
                suffixes.append(h[1:])  # ".example.htb"
            elif h.startswith("."):
                suffixes.append(h)
            else:
                hostnames.add(h)

        denied: list[IPNetwork] = []
        for item in _as_list(data.get("deny")):
            denied.append(_parse_network(str(item)))

        if not networks and not hostnames and not suffixes:
            raise ScopeError(
                f"scope file {path} declares no targets "
                "(need at least one of ips/cidrs/hostnames)"
            )

        return cls(
            networks=networks,
            hostnames=hostnames,
            domain_suffixes=suffixes,
            denied_networks=denied,
            raw=data,
        )

    def hostname_allowed_by_name(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        if host in self.hostnames:
            return True
        return any(host.endswith(sfx) for sfx in self.domain_suffixes)


def _as_list(v) -> list:
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return list(v)
    return [v]


def _parse_network(s: str) -> IPNetwork:
    try:
        if "/" in s:
            return ipaddress.ip_network(s, strict=False)
        addr = ipaddress.ip_address(s)
        return ipaddress.ip_network(f"{addr}/32" if addr.version == 4 else f"{addr}/128")
    except ValueError as exc:
        raise ScopeError(f"invalid network/ip in scope: {s!r} ({exc})") from exc


# ---------------------------------------------------------------------------
# Decisions
# ---------------------------------------------------------------------------


@dataclass
class TargetDecision:
    target: str
    allowed: bool
    reason: str
    resolved_ips: list[str] = field(default_factory=list)


@dataclass
class ScopeDecision:
    command: list[str]
    targets: list[TargetDecision]

    @property
    def allowed(self) -> bool:
        # Default-deny: must have at least one target, and *all* allowed.
        return bool(self.targets) and all(t.allowed for t in self.targets)

    @property
    def denied_reasons(self) -> list[str]:
        return [f"{t.target}: {t.reason}" for t in self.targets if not t.allowed]


# ---------------------------------------------------------------------------
# Guard
# ---------------------------------------------------------------------------


class ScopeGuard:
    """Checks targets against a Scope. Stateless except for a cached gateway
    and the decision log path."""

    def __init__(
        self,
        scope: Scope,
        *,
        resolve_hostnames: bool = True,
        allow_resolved_in_scope: bool = False,
        decisions_log: Path | None = None,
    ) -> None:
        self.scope = scope
        self.resolve_hostnames = resolve_hostnames
        self.allow_resolved_in_scope = allow_resolved_in_scope
        self.decisions_log = decisions_log
        self._gateways = self._detect_gateways()
        self._auto_denied = self._build_auto_denies()
        if self._gateways:
            log.info("detected default gateway(s): %s", ", ".join(self._gateways))

    # -- deny construction --------------------------------------------------

    def _detect_gateways(self) -> list[str]:
        gws: list[str] = []
        try:
            out = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout
            for line in out.splitlines():
                parts = line.split()
                if "via" in parts:
                    gws.append(parts[parts.index("via") + 1])
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
        return gws

    def _build_auto_denies(self) -> list[IPNetwork]:
        denies: list[IPNetwork] = list(self.scope.denied_networks)
        # Loopback.
        denies.append(ipaddress.ip_network("127.0.0.0/8"))
        denies.append(ipaddress.ip_network("::1/128"))
        # Global broadcast.
        denies.append(ipaddress.ip_network("255.255.255.255/32"))
        # Detected gateways.
        for gw in self._gateways:
            try:
                addr = ipaddress.ip_address(gw)
                denies.append(ipaddress.ip_network(f"{addr}/{32 if addr.version == 4 else 128}"))
            except ValueError:
                pass
        return denies

    def _broadcast_addresses(self) -> set[IPAddress]:
        bcasts: set[IPAddress] = set()
        for net in self.scope.networks:
            if isinstance(net, ipaddress.IPv4Network) and net.num_addresses > 1:
                bcasts.add(net.broadcast_address)
        return bcasts

    # -- public API ---------------------------------------------------------

    def check_command(self, command: list[str], declared_targets: list[str] | None = None) -> ScopeDecision:
        """Validate a full command. Checks declared targets (from the typed
        adapter) plus any host-like tokens scraped from the command itself."""
        targets = list(declared_targets or [])
        targets += extract_targets(command)
        # de-dup preserving order
        seen: set[str] = set()
        uniq = [t for t in targets if not (t in seen or seen.add(t))]

        decisions = [self._check_target(t) for t in uniq]
        decision = ScopeDecision(command=command, targets=decisions)
        self._log_decision(decision)
        return decision

    def check_targets(self, targets: list[str]) -> ScopeDecision:
        decisions = [self._check_target(t) for t in targets]
        decision = ScopeDecision(command=[], targets=decisions)
        self._log_decision(decision)
        return decision

    # -- per-target logic ---------------------------------------------------

    def _check_target(self, target: str) -> TargetDecision:
        # A CIDR target: the whole range must be inside an allowed network.
        if _looks_like_cidr(target) and "/" in target:
            return self._check_cidr(target)
        if _is_ip(target):
            return self._check_ip_target(target)
        # hostname
        return self._check_hostname(target)

    def _check_cidr(self, target: str) -> TargetDecision:
        net = ipaddress.ip_network(target, strict=False)
        if not any(self._subnet_of(net, allowed) for allowed in self.scope.networks):
            return TargetDecision(target, False, "CIDR not contained in any allowed network")
        # Even inside scope, forbid ranges that pull in a denied address.
        for denied in self._auto_denied:
            if self._overlaps(net, denied):
                return TargetDecision(target, False, f"CIDR overlaps denied range {denied}")
        return TargetDecision(target, True, f"CIDR within scope")

    def _check_ip_target(self, target: str) -> TargetDecision:
        addr = ipaddress.ip_address(target)
        verdict = self._judge_ip(addr)
        return TargetDecision(target, verdict[0], verdict[1], resolved_ips=[str(addr)])

    def _check_hostname(self, target: str) -> TargetDecision:
        host = target.lower().rstrip(".")
        named = self.scope.hostname_allowed_by_name(host)

        if not self.resolve_hostnames:
            if named:
                return TargetDecision(target, True, "hostname allow-listed by name (no resolution)")
            return TargetDecision(target, False, "hostname not in scope and resolution disabled")

        try:
            resolved = self._resolve(host)
        except OSError as exc:
            return TargetDecision(target, False, f"DNS resolution failed: {exc}")

        if not resolved:
            return TargetDecision(target, False, "hostname did not resolve")

        # Every resolved IP must be judged in-scope (defense against rebinding).
        ip_verdicts = {ip: self._judge_ip(ipaddress.ip_address(ip)) for ip in resolved}
        bad = {ip: v[1] for ip, v in ip_verdicts.items() if not v[0]}
        resolved_list = sorted(resolved)

        if bad:
            detail = "; ".join(f"{ip} ({why})" for ip, why in bad.items())
            return TargetDecision(target, False, f"resolves out of scope: {detail}", resolved_list)

        # All resolved IPs are in scope.
        if named:
            return TargetDecision(target, True, "hostname allow-listed; all IPs in scope", resolved_list)
        if self.allow_resolved_in_scope:
            return TargetDecision(
                target, True,
                "hostname not named but all resolved IPs in scope (allow_resolved_in_scope)",
                resolved_list,
            )
        return TargetDecision(
            target, False,
            "hostname not declared in scope.yaml (resolves in-scope, but name not allow-listed)",
            resolved_list,
        )

    def _judge_ip(self, addr: IPAddress) -> tuple[bool, str]:
        # Denies first.
        for denied in self._auto_denied:
            if addr in denied:
                return False, f"denied ({denied})"
        if addr in self._broadcast_addresses():
            return False, "broadcast address"
        # Must be inside an allowed network.
        for net in self.scope.networks:
            if addr in net:
                return True, f"in allowed network {net}"
        return False, "not in any allowed network"

    # -- helpers ------------------------------------------------------------

    def _resolve(self, host: str) -> set[str]:
        infos = socket.getaddrinfo(host, None)
        return {info[4][0] for info in infos}

    @staticmethod
    def _subnet_of(net: IPNetwork, allowed: IPNetwork) -> bool:
        if net.version != allowed.version:
            return False
        return net.subnet_of(allowed)  # type: ignore[arg-type]

    @staticmethod
    def _overlaps(a: IPNetwork, b: IPNetwork) -> bool:
        if a.version != b.version:
            return False
        return a.overlaps(b)  # type: ignore[arg-type]

    def _log_decision(self, decision: ScopeDecision) -> None:
        verdict = "ALLOW" if decision.allowed else "DENY"
        cmd = " ".join(decision.command) if decision.command else "(targets only)"
        for t in decision.targets:
            line = (
                f"{verdict} target={t.target} allowed={t.allowed} "
                f"reason={t.reason!r} resolved={t.resolved_ips} cmd={cmd!r}"
            )
            if t.allowed:
                log.info("scope %s", line)
            else:
                log.warning("scope %s", line)
            if self.decisions_log:
                try:
                    with self.decisions_log.open("a") as fh:
                        from datetime import datetime, timezone
                        ts = datetime.now(timezone.utc).isoformat()
                        fh.write(f"{ts} {line}\n")
                except OSError:
                    pass
