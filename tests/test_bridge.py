"""Tests for the Telegram bridge pure logic (no bot token / network needed)."""

from __future__ import annotations

import asyncio
import textwrap
from pathlib import Path

import pytest

from harness.scope import Scope, ScopeGuard
from telegram_bridge.config import BridgeConfig, EngineConfig
from telegram_bridge.engines import (
    claude_plan,
    ptai_findings,
    ptai_route,
    ptai_start,
)
from telegram_bridge.jobs import JobManager
from telegram_bridge.safety import Authorizer, ArmState, ValidationError, validate_target


# -- target validation ------------------------------------------------------


@pytest.mark.parametrize("good", ["10.10.11.42", "192.168.56.0/24", "target.htb", "http://10.10.11.42:8080/app"])
def test_validate_target_ok(good):
    assert validate_target(good) == good


@pytest.mark.parametrize("bad", ["-oG", "10.0.0.1; rm -rf /", "a b", "`id`", "ftp://x", "", "$(whoami)"])
def test_validate_target_rejects(bad):
    with pytest.raises(ValidationError):
        validate_target(bad)


# -- engine argv building (no shell, validated) -----------------------------


def test_ptai_start_argv():
    e = EngineConfig()
    argv = ptai_start("10.10.11.42", e, scope="web", intensity="safe")
    assert argv == ["ptai", "start", "10.10.11.42", "--scope", "web", "--intensity", "safe"]


def test_ptai_start_rejects_bad_scope():
    with pytest.raises(ValidationError):
        ptai_start("10.10.11.42", EngineConfig(), scope="everything")


def test_ptai_start_rejects_flag_injection():
    with pytest.raises(ValidationError):
        ptai_start("--targets", EngineConfig())


def test_ptai_findings_severity_validated():
    with pytest.raises(ValidationError):
        ptai_findings("eng123", EngineConfig(), severity="spicy")
    assert ptai_findings("eng123", EngineConfig(), severity="high")[-2:] == ["--severity", "high"]


def test_ptai_route_argv():
    assert ptai_route("app.example.htb", EngineConfig())[:3] == ["ptai", "route", "app.example.htb"]


def test_claude_plan_substitutes_prompt():
    e = EngineConfig()
    argv = claude_plan("enumerate smb on the box", e)
    assert argv[0] == "claude" and argv[1] == "-p"
    assert "enumerate smb on the box" in argv[2]
    assert "advise only" in argv[2].lower() or "do not execute" in argv[2].lower()


# -- auth + scope pre-check --------------------------------------------------


@pytest.fixture
def authorizer(tmp_path: Path) -> Authorizer:
    sf = tmp_path / "scope.yaml"
    sf.write_text(textwrap.dedent("""
        ips:
          - 10.10.11.42
        cidrs:
          - 192.168.56.0/24
    """))
    scope = Scope.load(sf)
    guard = ScopeGuard(scope, resolve_hostnames=False)
    return Authorizer({111}, scope, guard)


def test_auth_allowlist(authorizer: Authorizer):
    assert authorizer.is_authorized(111)
    assert not authorizer.is_authorized(999)


def test_scope_precheck_allows_in_scope(authorizer: Authorizer):
    assert authorizer.check_scope("10.10.11.42").allowed
    assert authorizer.check_scope("http://10.10.11.42/app").allowed  # URL host extracted


def test_scope_precheck_denies_out_of_scope(authorizer: Authorizer):
    assert not authorizer.check_scope("8.8.8.8").allowed


# -- arm state ---------------------------------------------------------------


def test_arm_state_default_disarmed():
    a = ArmState(armed_default=False, window_minutes=30)
    assert not a.is_armed()
    a.arm(5)
    assert a.is_armed()
    a.disarm()
    assert not a.is_armed()


# -- config validation -------------------------------------------------------


def test_config_refuses_without_allowlist(tmp_path: Path):
    sf = tmp_path / "scope.yaml"
    sf.write_text("ips:\n  - 10.10.11.42\n")
    cfg = BridgeConfig(token="x", scope_file=str(sf))
    problems = cfg.validate()
    assert any("allowed_chat_ids" in p for p in problems)


# -- job manager (real subprocess, no network) -------------------------------


def test_job_manager_runs_and_captures(tmp_path: Path):
    async def go():
        jm = JobManager(max_runtime=30)
        job = await jm.launch("echo", ["printf", "hello\\nworld\\n"], str(tmp_path), 111)
        rc = await jm.wait(job)
        return rc, job.output(), job.status

    rc, out, status = asyncio.run(go())
    assert rc == 0 and status == "done"
    assert "hello" in out and "world" in out


def test_job_manager_cancel(tmp_path: Path):
    async def go():
        jm = JobManager(max_runtime=30)
        job = await jm.launch("sleeper", ["sleep", "30"], str(tmp_path), 111)
        await asyncio.sleep(0.3)
        ok = await jm.cancel(job.id)
        await jm.wait(job)
        return ok, job.status

    ok, status = asyncio.run(go())
    assert ok and status == "cancelled"
