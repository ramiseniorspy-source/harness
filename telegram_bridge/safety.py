"""Safety layer: auth, target validation, scope pre-check, arm/safe gate.

This sits in front of every engine invocation. It reuses the harness scope
guard (`harness.scope`) as an independent pre-check before ptai runs — ptai
enforces its own scope too, so a target must pass both.
"""

from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass
from urllib.parse import urlparse

from harness.scope import Scope, ScopeGuard, extract_targets

# Characters that must never appear in a target we pass to a subprocess as an
# argv element. We never use a shell, but this also blocks flag-injection
# (leading '-') and obviously malformed input.
_FORBIDDEN = set(" \t\n\r;|&$><`\"'\\")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


class ValidationError(ValueError):
    pass


def validate_target(raw: str) -> str:
    """Validate a user-supplied target (IP, CIDR, hostname, or http(s) URL).
    Returns the cleaned target string, or raises ValidationError."""
    s = (raw or "").strip()
    if not s:
        raise ValidationError("empty target")
    if s[0] == "-":
        raise ValidationError("target may not start with '-'")
    if any(c in _FORBIDDEN for c in s):
        raise ValidationError("target contains forbidden characters")

    if "://" in s:
        p = urlparse(s)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise ValidationError("only http(s) URLs with a host are allowed")
        return s
    # IP / CIDR
    try:
        ipaddress.ip_network(s, strict=False) if "/" in s else ipaddress.ip_address(s)
        return s
    except ValueError:
        pass
    # hostname
    if _HOSTNAME_RE.match(s):
        return s
    raise ValidationError(f"not a valid IP/CIDR/hostname/URL: {s!r}")


def target_hosts(target: str) -> list[str]:
    """Normalize a target into the host/ip/cidr tokens the scope guard checks."""
    hosts = extract_targets([target])
    return hosts or [target]


@dataclass
class ScopeVerdict:
    allowed: bool
    detail: str


class Authorizer:
    """Chat-id allowlist + scope pre-check."""

    def __init__(self, allowed_chat_ids: set[int], scope: Scope, guard: ScopeGuard) -> None:
        self.allowed_chat_ids = set(allowed_chat_ids)
        self.scope = scope
        self.guard = guard

    def is_authorized(self, chat_id: int) -> bool:
        return chat_id in self.allowed_chat_ids

    def check_scope(self, target: str) -> ScopeVerdict:
        hosts = target_hosts(target)
        decision = self.guard.check_targets(hosts)
        if decision.allowed:
            reasons = "; ".join(f"{t.target} {t.reason}" for t in decision.targets)
            return ScopeVerdict(True, reasons or "in scope")
        return ScopeVerdict(False, "; ".join(decision.denied_reasons) or "not in scope")


class ArmState:
    """Intrusive actions require the bot to be 'armed'. Auto-disarms after a
    window so a phone can't leave a live scan a tap away indefinitely."""

    def __init__(self, armed_default: bool, window_minutes: int) -> None:
        self.window_seconds = window_minutes * 60
        self._armed_until = time.time() + self.window_seconds if armed_default else 0.0

    def is_armed(self) -> bool:
        return time.time() < self._armed_until

    def arm(self, minutes: int | None = None) -> int:
        secs = (minutes * 60) if minutes else self.window_seconds
        self._armed_until = time.time() + secs
        return int(secs // 60)

    def disarm(self) -> None:
        self._armed_until = 0.0

    def remaining_seconds(self) -> int:
        return max(0, int(self._armed_until - time.time()))
