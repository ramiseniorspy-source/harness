"""Tests for the scope guard — the safety boundary. Run: pytest -q"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from harness.scope import Scope, ScopeGuard, extract_targets


@pytest.fixture
def scope(tmp_path: Path) -> Scope:
    p = tmp_path / "scope.yaml"
    p.write_text(
        textwrap.dedent(
            """
            ips:
              - 10.10.11.42
            cidrs:
              - 192.168.56.0/24
            hostnames:
              - target.htb
              - ".example.htb"
            deny:
              - 192.168.56.1
            """
        )
    )
    return Scope.load(p)


@pytest.fixture
def guard(scope: Scope) -> ScopeGuard:
    # Disable DNS resolution so tests are hermetic.
    return ScopeGuard(scope, resolve_hostnames=False)


# -- target extraction ------------------------------------------------------


def test_extract_ip():
    assert extract_targets(["nmap", "-sV", "10.10.11.42"]) == ["10.10.11.42"]


def test_extract_url_host():
    assert extract_targets(["ffuf", "-u", "http://10.10.11.42:8080/FUZZ"]) == ["10.10.11.42"]


def test_extract_ignores_flags_and_wordlists():
    got = extract_targets(["ffuf", "-u", "http://target.htb/FUZZ", "-w", "/usr/share/wordlists/common.txt"])
    assert got == ["target.htb"]


def test_extract_cidr():
    assert "192.168.56.0/24" in extract_targets(["nmap", "192.168.56.0/24"])


def test_extract_comma_list():
    got = extract_targets(["nmap", "10.10.11.42,192.168.56.10"])
    assert set(got) == {"10.10.11.42", "192.168.56.10"}


def test_fuzz_keyword_not_a_target():
    assert "FUZZ" not in extract_targets(["ffuf", "-u", "http://10.10.11.42/FUZZ"])


# -- allow decisions --------------------------------------------------------


def test_allow_explicit_ip(guard: ScopeGuard):
    d = guard.check_targets(["10.10.11.42"])
    assert d.allowed


def test_allow_in_cidr(guard: ScopeGuard):
    assert guard.check_targets(["192.168.56.77"]).allowed


def test_allow_cidr_subnet(guard: ScopeGuard):
    # a subnet fully inside scope that avoids the denied .1 and the /24 broadcast .255
    assert guard.check_targets(["192.168.56.128/26"]).allowed


def test_deny_cidr_subnet_containing_denied_host(guard: ScopeGuard):
    # .0/25 is in scope but pulls in the explicitly denied 192.168.56.1 -> refuse
    assert not guard.check_targets(["192.168.56.0/25"]).allowed


# -- deny decisions ---------------------------------------------------------


def test_deny_out_of_scope_ip(guard: ScopeGuard):
    d = guard.check_targets(["1.1.1.1"])
    assert not d.allowed
    assert "not in any allowed network" in d.denied_reasons[0]


def test_deny_broadcast(guard: ScopeGuard):
    d = guard.check_targets(["192.168.56.255"])
    assert not d.allowed
    assert "broadcast" in d.denied_reasons[0]


def test_deny_explicit_deny_rule(guard: ScopeGuard):
    d = guard.check_targets(["192.168.56.1"])
    assert not d.allowed
    assert "denied" in d.denied_reasons[0]


def test_deny_loopback(guard: ScopeGuard):
    assert not guard.check_targets(["127.0.0.1"]).allowed


def test_deny_cidr_overlapping_denied(guard: ScopeGuard):
    # a /24 that pulls in the denied .1 and broadcast .255
    d = guard.check_targets(["192.168.56.0/24"])
    assert not d.allowed


def test_deny_cidr_not_contained(guard: ScopeGuard):
    assert not guard.check_targets(["10.0.0.0/8"]).allowed


def test_hostname_by_name_allowed(guard: ScopeGuard):
    assert guard.check_targets(["target.htb"]).allowed


def test_hostname_wildcard_suffix(guard: ScopeGuard):
    assert guard.check_targets(["admin.example.htb"]).allowed


def test_hostname_not_listed_denied(guard: ScopeGuard):
    assert not guard.check_targets(["evil.com"]).allowed


def test_empty_targets_is_denied(guard: ScopeGuard):
    # default-deny: a command with no detectable target is not allowed
    assert not guard.check_command(["whoami"]).allowed


def test_command_with_out_of_scope_token_denied(guard: ScopeGuard):
    d = guard.check_command(["nmap", "10.10.11.42", "8.8.8.8"])
    # one in scope, one out -> whole command denied
    assert not d.allowed


def test_command_all_in_scope_allowed(guard: ScopeGuard):
    d = guard.check_command(["nmap", "-sV", "10.10.11.42"])
    assert d.allowed
