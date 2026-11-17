"""Telegram bot entrypoint.

Run on the Kali/Ubuntu VM:

    python -m telegram_bridge.bot --config bridge.yaml

Commands (all restricted to allowed_chat_ids):
  /help /status /tools
  /route <target>                 what ptai would do (deterministic, safe)
  /plan <text>                    ask the pentest-ai-agents (planning/analysis)
  /engagements                    list ptai engagements
  /findings [id] [severity]       findings for an engagement (default: latest)
  /report [id]                    generate a markdown report, sent as a file
  /demo                           safe end-to-end proof run (no target)
  /arm [minutes] | /safe          enable/disable intrusive actions
  /scan <target> [scope] [intensity]   launch a ptai engagement (needs arm+confirm)
  /replay <capsule.json>          re-prove a proof capsule (needs arm+confirm)
  /jobs | /log <id> | /cancel <id>     manage background jobs
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import secrets
import sys
from pathlib import Path

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from harness.scope import Scope, ScopeGuard

from . import engines as E
from .config import BridgeConfig
from .formatting import chunk, summarize_engagements, summarize_findings
from .jobs import JobManager
from .safety import Authorizer, ArmState, ValidationError

log = logging.getLogger("bridge")


class AppState:
    def __init__(self, cfg: BridgeConfig) -> None:
        self.cfg = cfg
        scope = Scope.load(cfg.scope_file)
        guard = ScopeGuard(
            scope,
            resolve_hostnames=cfg.resolve_hostnames,
            allow_resolved_in_scope=cfg.allow_resolved_in_scope,
            decisions_log=cfg.workdir / "scope_decisions.log",
        )
        self.auth = Authorizer(cfg.allowed_chat_ids, scope, guard)
        self.arm = ArmState(cfg.armed_default, cfg.arm_window_minutes)
        self.jm = JobManager(max_lines=cfg.job.output_tail_lines, max_runtime=cfg.job.max_runtime_seconds)
        self.pending: dict[str, dict] = {}
        self.cwd = str(cfg.workdir)
        cfg.workdir.mkdir(parents=True, exist_ok=True)


def st(context: ContextTypes.DEFAULT_TYPE) -> AppState:
    return context.application.bot_data["state"]


# --------------------------------------------------------------------------
# auth
# --------------------------------------------------------------------------


def _chat_id(update: Update) -> int | None:
    if update.effective_chat:
        return update.effective_chat.id
    return None


async def _ensure_auth(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    cid = _chat_id(update)
    if cid is not None and st(context).auth.is_authorized(cid):
        return True
    uid = update.effective_user.id if update.effective_user else "?"
    log.warning("UNAUTHORIZED access attempt chat_id=%s user_id=%s", cid, uid)
    if update.effective_message:
        await update.effective_message.reply_text(
            f"⛔ Not authorized. This bot is locked to its operator.\nYour chat id: {cid}"
        )
    return False


# --------------------------------------------------------------------------
# subprocess capture (short read-only commands)
# --------------------------------------------------------------------------


async def _capture(argv: list[str], cwd: str, timeout: int) -> tuple[int, str]:
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, cwd=cwd,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
    except FileNotFoundError:
        return (127, f"binary not found: {argv[0]!r} (is it installed / on PATH?)")
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        return (-1, f"timed out after {timeout}s")
    return (proc.returncode if proc.returncode is not None else -1, out.decode(errors="replace"))


# --------------------------------------------------------------------------
# long-running job runner + progress
# --------------------------------------------------------------------------


async def _run_job_and_report(app, chat_id: int, name: str, argv: list[str], post=None) -> None:
    state: AppState = app.bot_data["state"]
    jm = state.jm
    jobcfg = state.cfg.job
    bot = app.bot

    try:
        job = await jm.launch(name, argv, state.cwd, chat_id)
    except FileNotFoundError:
        await bot.send_message(chat_id, f"⚠️ cannot start {name}: binary not found ({argv[0]!r}).")
        return

    await bot.send_message(chat_id, f"▶️ #{job.id} {name} started\n{' '.join(argv)}")
    wait_task = asyncio.create_task(jm.wait(job))
    last = ""
    while not wait_task.done():
        done, _ = await asyncio.wait({wait_task}, timeout=jobcfg.progress_seconds)
        if wait_task.done():
            break
        tail = job.tail(jobcfg.progress_tail_lines)
        if tail and tail != last:
            last = tail
            try:
                await bot.send_message(chat_id, f"… #{job.id} {name} ({int(job.runtime)}s)\n{tail[-3500:]}")
            except Exception:  # noqa: BLE001
                pass
    rc = await wait_task

    icon = {"done": "✅", "failed": "⚠️", "cancelled": "🛑", "timeout": "⏰"}.get(job.status, "•")
    header = f"{icon} #{job.id} {name} {job.status} (rc={rc}, {int(job.runtime)}s)"
    out = job.output()
    if len(out) > 3500:
        await bot.send_message(chat_id, header)
        path = Path(state.cwd) / f"{name}_{job.id}.log"
        try:
            path.write_text(out)
            with path.open("rb") as fh:
                await bot.send_document(chat_id, document=fh, filename=path.name)
        except Exception:  # noqa: BLE001
            for part in chunk(out)[:4]:
                await bot.send_message(chat_id, part)
    else:
        await bot.send_message(chat_id, f"{header}\n\n{out}".rstrip())

    if post and job.status == "done":
        try:
            await post(app, chat_id)
        except Exception as exc:  # noqa: BLE001
            await bot.send_message(chat_id, f"(post-step failed: {exc})")


def _latest_engagement_id(ci_out: str) -> str | None:
    try:
        data = json.loads(ci_out)
    except json.JSONDecodeError:
        return None
    items = data if isinstance(data, list) else data.get("engagements", data.get("items", []))
    if items and isinstance(items[0], dict):
        return items[0].get("id") or items[0].get("engagement_id")
    return None


# --------------------------------------------------------------------------
# command handlers
# --------------------------------------------------------------------------

HELP = (
    "pentest phone bridge — authorized targets only.\n\n"
    "READ-ONLY / SAFE:\n"
    "  /status — engines, VPN, jobs, arm state\n"
    "  /tools — ptai tool install status\n"
    "  /route <target> — what ptai would run (no scan)\n"
    "  /plan <text> — ask the pentest-ai-agents (analysis/plan)\n"
    "  /engagements — list ptai engagements\n"
    "  /findings [id] [sev] — findings (default: latest engagement)\n"
    "  /report [id] — markdown report as a file\n"
    "  /demo — safe end-to-end proof run\n\n"
    "INTRUSIVE (need /arm then a confirm tap):\n"
    "  /scan <target> [scope] [intensity] — launch a ptai engagement\n"
    "      scope: recon|web|ad|cloud|full   intensity: stealth|safe|normal|aggressive\n"
    "  /replay <capsule.json> — re-prove a proof capsule live\n\n"
    "CONTROL:\n"
    "  /arm [minutes] — enable intrusive actions (auto-disarms)\n"
    "  /safe — disable intrusive actions now\n"
    "  /jobs /log <id> /cancel <id>\n"
)


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    await update.effective_message.reply_text("✅ Bridge online.\n\n" + HELP)


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    await update.effective_message.reply_text(HELP)


async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    s = st(context)
    import shutil

    vpn = "up" if _tun_up() else "DOWN"
    engines = {
        "ptai": bool(shutil.which(s.cfg.engines.ptai_bin)),
        "claude": bool(shutil.which(s.cfg.engines.claude_cmd[0])),
    }
    arm = f"ARMED ({s.arm.remaining_seconds()}s left)" if s.arm.is_armed() else "safe (disarmed)"
    running = s.jm.running()
    lines = [
        f"arm: {arm}",
        f"VPN (tun0): {vpn}",
        "engines: " + ", ".join(f"{k}={'ok' if v else 'MISSING'}" for k, v in engines.items()),
        f"scope file: {s.cfg.scope_file}",
        f"running jobs: {len(running)}",
    ]
    for j in running:
        lines.append(f"  #{j.id} {j.name} ({int(j.runtime)}s)")
    await update.effective_message.reply_text("\n".join(lines))


async def cmd_tools(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    s = st(context)
    rc, out = await _capture(E.ptai_tools(s.cfg.engines), s.cwd, 60)
    await _send_long(update.effective_message, out or f"(rc={rc})")


async def cmd_route(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    if not context.args:
        await update.effective_message.reply_text("usage: /route <target>")
        return
    s = st(context)
    try:
        argv = E.ptai_route(context.args[0], s.cfg.engines)
    except ValidationError as exc:
        await update.effective_message.reply_text(f"bad target: {exc}")
        return
    rc, out = await _capture(argv, s.cwd, 60)
    await _send_long(update.effective_message, out or f"(rc={rc})")


async def cmd_plan(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    text = " ".join(context.args) if context.args else (update.effective_message.text or "")
    text = text.replace("/plan", "", 1).strip() if text.startswith("/plan") else text.strip()
    if not text:
        await update.effective_message.reply_text("usage: /plan <what to analyze or plan>")
        return
    s = st(context)
    try:
        argv = E.claude_plan(text, s.cfg.engines)
    except ValidationError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    await update.effective_message.reply_text("🧠 asking the agents…")
    rc, out = await _capture(argv, s.cwd, s.cfg.engines.claude_timeout)
    await _send_long(update.effective_message, out or f"(no output, rc={rc})")


async def cmd_engagements(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    s = st(context)
    rc, out = await _capture(E.ptai_list(s.cfg.engines, 10), s.cwd, 60)
    await _send_long(update.effective_message, summarize_engagements(out) if rc == 0 else out)


async def cmd_findings(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    s = st(context)
    eid = context.args[0] if context.args else None
    severity = context.args[1] if len(context.args) > 1 else None
    if not eid:
        rc, out = await _capture(E.ptai_list(s.cfg.engines, 1), s.cwd, 60)
        eid = _latest_engagement_id(out)
        if not eid:
            await update.effective_message.reply_text("no engagements yet (run /scan first)")
            return
    try:
        argv = E.ptai_findings(eid, s.cfg.engines, severity=severity)
    except ValidationError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    rc, out = await _capture(argv, s.cwd, 120)
    await _send_long(update.effective_message, summarize_findings(out) if rc == 0 else out)


async def cmd_report(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    s = st(context)
    eid = context.args[0] if context.args else None
    if not eid:
        rc, out = await _capture(E.ptai_list(s.cfg.engines, 1), s.cwd, 60)
        eid = _latest_engagement_id(out)
        if not eid:
            await update.effective_message.reply_text("no engagements yet")
            return
    out_path = str(Path(s.cwd) / f"report_{eid}.md")
    try:
        argv = E.ptai_report(eid, s.cfg.engines, out_path)
    except ValidationError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    rc, out = await _capture(argv, s.cwd, 300)
    p = Path(out_path)
    if p.exists():
        with p.open("rb") as fh:
            await context.bot.send_document(update.effective_chat.id, document=fh, filename=p.name)
    else:
        await _send_long(update.effective_message, out or f"report failed (rc={rc})")


async def cmd_demo(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    s = st(context)
    await _run_job_and_report(context.application, update.effective_chat.id, "demo", E.ptai_demo(s.cfg.engines))


async def cmd_arm(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    minutes = None
    if context.args:
        try:
            minutes = max(1, int(context.args[0]))
        except ValueError:
            await update.effective_message.reply_text("usage: /arm [minutes]")
            return
    got = st(context).arm.arm(minutes)
    await update.effective_message.reply_text(f"🔓 ARMED for {got} min. Intrusive actions allowed. /safe to disarm.")


async def cmd_safe(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    st(context).arm.disarm()
    await update.effective_message.reply_text("🔒 Disarmed. Intrusive actions blocked.")


async def cmd_scan(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    if not context.args:
        await update.effective_message.reply_text("usage: /scan <target> [scope] [intensity]")
        return
    s = st(context)
    target = context.args[0]
    scope = context.args[1] if len(context.args) > 1 else None
    intensity = context.args[2] if len(context.args) > 2 else None

    if not s.arm.is_armed():
        await update.effective_message.reply_text("🔒 Disarmed. Send /arm first, then /scan.")
        return
    # independent scope pre-check (ptai also enforces its own scope)
    verdict = s.auth.check_scope(target)
    if not verdict.allowed:
        log.warning("scope DENY scan target=%s: %s", target, verdict.detail)
        await update.effective_message.reply_text(f"⛔ OUT OF SCOPE: {verdict.detail}\nEdit {s.cfg.scope_file} to authorize.")
        return
    try:
        argv = E.ptai_start(target, s.cfg.engines, scope=scope, intensity=intensity)
    except ValidationError as exc:
        await update.effective_message.reply_text(f"bad request: {exc}")
        return

    token = secrets.token_hex(4)
    s.pending[token] = {"name": f"scan {target}", "argv": argv, "kind": "scan"}
    kb = InlineKeyboardMarkup([[
        InlineKeyboardButton("✅ Launch", callback_data=f"ok:{token}"),
        InlineKeyboardButton("✖ Cancel", callback_data=f"no:{token}"),
    ]])
    await update.effective_message.reply_text(
        f"Confirm scan:\n  target: {target}\n  in scope: {verdict.detail}\n  cmd: {' '.join(argv)}",
        reply_markup=kb,
    )


async def cmd_replay(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    if not context.args:
        await update.effective_message.reply_text("usage: /replay <capsule.json>")
        return
    s = st(context)
    if not s.arm.is_armed():
        await update.effective_message.reply_text("🔒 Disarmed. Send /arm first.")
        return
    try:
        argv = E.ptai_replay(context.args[0], s.cfg.engines)
    except ValidationError as exc:
        await update.effective_message.reply_text(str(exc))
        return
    token = secrets.token_hex(4)
    s.pending[token] = {"name": "replay", "argv": argv, "kind": "replay"}
    kb = InlineKeyboardMarkup([[
        InlineKeyboardButton("✅ Replay", callback_data=f"ok:{token}"),
        InlineKeyboardButton("✖ Cancel", callback_data=f"no:{token}"),
    ]])
    await update.effective_message.reply_text(f"Confirm replay:\n  {' '.join(argv)}", reply_markup=kb)


async def on_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    q = update.callback_query
    await q.answer()
    cid = q.message.chat_id if q.message else None
    s = st(context)
    if cid is None or not s.auth.is_authorized(cid):
        await q.edit_message_text("⛔ not authorized")
        return
    try:
        action, token = (q.data or "").split(":", 1)
    except ValueError:
        await q.edit_message_text("bad callback")
        return
    pend = s.pending.pop(token, None)
    if not pend:
        await q.edit_message_text("⌛ expired or already handled")
        return
    if action == "no":
        await q.edit_message_text("✖ cancelled")
        return
    # re-check arm at launch time
    if not s.arm.is_armed():
        await q.edit_message_text("🔒 disarmed in the meantime; aborted")
        return
    await q.edit_message_text(f"launching: {pend['name']}")
    post = _scan_post if pend["kind"] == "scan" else None
    await _run_job_and_report(context.application, cid, pend["name"], pend["argv"], post=post)


async def _scan_post(app, chat_id: int) -> None:
    """After a scan finishes, fetch the latest engagement's findings."""
    s: AppState = app.bot_data["state"]
    rc, out = await _capture(E.ptai_list(s.cfg.engines, 1), s.cwd, 60)
    eid = _latest_engagement_id(out)
    if not eid:
        return
    rc, fout = await _capture(E.ptai_findings(eid, s.cfg.engines), s.cwd, 120)
    await app.bot.send_message(chat_id, f"findings for {eid}:\n\n" + summarize_findings(fout))


async def cmd_jobs(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    jobs = st(context).jm.list()
    if not jobs:
        await update.effective_message.reply_text("no jobs yet")
        return
    lines = [f"#{j.id} {j.name} [{j.status}] {int(j.runtime)}s rc={j.returncode}" for j in jobs[-15:]]
    await update.effective_message.reply_text("\n".join(lines))


async def cmd_log(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    if not context.args or not context.args[0].isdigit():
        await update.effective_message.reply_text("usage: /log <job id>")
        return
    job = st(context).jm.get(int(context.args[0]))
    if not job:
        await update.effective_message.reply_text("no such job")
        return
    await _send_long(update.effective_message, job.tail(60) or "(no output yet)")


async def cmd_cancel(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not await _ensure_auth(update, context):
        return
    if not context.args or not context.args[0].isdigit():
        await update.effective_message.reply_text("usage: /cancel <job id>")
        return
    ok = await st(context).jm.cancel(int(context.args[0]))
    await update.effective_message.reply_text("🛑 cancelled" if ok else "nothing to cancel (not running?)")


async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Plain text (no command) is routed to the agents as a /plan."""
    if not await _ensure_auth(update, context):
        return
    await cmd_plan(update, context)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


async def _send_long(message, text: str) -> None:
    for part in chunk(text):
        await message.reply_text(part if part else "(empty)")


def _tun_up() -> bool:
    try:
        import socket
        import fcntl
        import struct

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", b"tun0"))  # SIOCGIFADDR
            return True
        except OSError:
            return False
        finally:
            s.close()
    except Exception:  # noqa: BLE001
        return False


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------


def build_application(cfg: BridgeConfig) -> Application:
    app = Application.builder().token(cfg.token).build()
    app.bot_data["state"] = AppState(cfg)

    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("status", cmd_status))
    app.add_handler(CommandHandler("tools", cmd_tools))
    app.add_handler(CommandHandler("route", cmd_route))
    app.add_handler(CommandHandler("plan", cmd_plan))
    app.add_handler(CommandHandler("engagements", cmd_engagements))
    app.add_handler(CommandHandler("findings", cmd_findings))
    app.add_handler(CommandHandler("report", cmd_report))
    app.add_handler(CommandHandler("demo", cmd_demo))
    app.add_handler(CommandHandler("arm", cmd_arm))
    app.add_handler(CommandHandler("safe", cmd_safe))
    app.add_handler(CommandHandler("scan", cmd_scan))
    app.add_handler(CommandHandler("replay", cmd_replay))
    app.add_handler(CommandHandler("jobs", cmd_jobs))
    app.add_handler(CommandHandler("log", cmd_log))
    app.add_handler(CommandHandler("cancel", cmd_cancel))
    app.add_handler(CallbackQueryHandler(on_callback))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text))
    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="telegram_bridge.bot")
    parser.add_argument("--config", default="bridge.yaml")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )

    cfg = BridgeConfig.load(args.config)
    problems = cfg.validate()
    if problems:
        for p in problems:
            log.error("config: %s", p)
        return 2

    log.info("authorized chat ids: %s", sorted(cfg.allowed_chat_ids))
    log.info("scope file: %s | workdir: %s", cfg.scope_file, cfg.workdir)
    app = build_application(cfg)
    log.info("bridge starting (long-polling). Ctrl-C to stop.")
    app.run_polling(allowed_updates=Update.ALL_TYPES)
    return 0


if __name__ == "__main__":
    sys.exit(main())
