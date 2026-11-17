# Driving the pentest engines from your phone (Telegram bridge)

This runs a small Telegram bot **on your Kali/Ubuntu VM** (the box with the HTB
VPN and the tools). From your phone you chat to the bot; it runs the engines on
the VM and streams results back. Nothing is exposed to the internet — the bot
*polls* Telegram outbound, so there are no open ports.

It drives **both** engines you picked:

- **ptai** (`pentest-ai`) — the execution engine: scope-enforced scans, an
  independent oracle that re-proves each finding, replayable proof capsules.
- **pentest-ai-agents** — 50 Claude Code subagents, driven headless for
  planning and analysis (`/plan`).

```
 phone (Telegram app)
      │  outbound long-poll (no inbound ports)
      ▼
 Telegram  ──►  bridge bot  ──►  scope pre-check (scope.yaml)
 (on your VM)        │                 │ allow
                     │                 ▼
                     ├──► ptai start/findings/report/replay/demo   (execution)
                     └──► claude -p  (pentest-ai-agents)           (planning)
```

---

## 1. Install the engines on the VM

```bash
# ptai (execution engine)
sudo apt-get install -y pipx && pipx ensurepath
pipx install ptai
ptai doctor            # check its LLM provider config
ptai tools             # see which external scanners are present

# Claude Code + the pentest-ai-agents subagents (for /plan)
# (needs Node 18+ and a Claude Pro/Max login)
npm install -g @anthropic-ai/claude-code
curl -fsSL https://raw.githubusercontent.com/0xSteph/pentest-ai-agents/main/install.sh | bash -s -- --global
claude        # first run: log in once in the browser
```

Both are MIT-licensed and **authorized-targets-only** — same rule as your lab.

## 2. Install the bridge on the VM

```bash
git clone <this-repo> sec-agent && cd sec-agent
python3 -m venv .venv && source .venv/bin/activate
pip install -r telegram_bridge/requirements.txt
```

## 3. Create the Telegram bot and find your chat id

1. In Telegram, message **@BotFather** → `/newbot` → follow prompts → copy the
   **bot token** it gives you.
2. Message **@userinfobot** (or @RawDataBot) → it replies with your numeric
   **chat id**.
3. Start a chat with *your* new bot and send it any message once (so it can
   message you back).

## 4. Configure

```bash
cp bridge.sample.yaml bridge.yaml
# edit bridge.yaml: paste allowed_chat_ids: [ <your id> ]
export TELEGRAM_BOT_TOKEN='123456:your-token'   # keep the token out of the file
```

Point `scope_file` at the same `scope.yaml` you use for the harness, and make
sure your authorized targets (HTB box IP, lab subnet) are listed. **The bridge
refuses to start without an allow-list** — it will not run an open bot that
controls offensive tooling.

## 5. Run it

```bash
python -m telegram_bridge.bot --config bridge.yaml
```

Leave it running (see the systemd unit below to keep it up). Then, from your
phone, message your bot `/help`.

### Keep it running (systemd)

```ini
# /etc/systemd/system/pentest-bridge.service
[Unit]
Description=pentest Telegram bridge
After=network-online.target

[Service]
Type=simple
User=youruser
WorkingDirectory=/home/youruser/sec-agent
Environment=TELEGRAM_BOT_TOKEN=123456:your-token
# If ptai/claude use an API key, add it here too, e.g.:
# Environment=ANTHROPIC_API_KEY=sk-ant-...
ExecStart=/home/youruser/sec-agent/.venv/bin/python -m telegram_bridge.bot --config bridge.yaml
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now pentest-bridge
journalctl -u pentest-bridge -f
```

---

## Using it from your phone

A typical HTB flow, all from Telegram:

```
/status                      → engines ok, VPN tun0 up, disarmed
/route 10.10.11.42           → which specialist ptai would pick (safe, no scan)
/plan recon plan for 10.10.11.42, likely AD box, 1-week window
                             → the agents hand back a plan/analysis
/arm 30                      → enable intrusive actions for 30 min
/scan 10.10.11.42 full safe  → bot scope-checks, asks you to confirm, then
                               launches ptai; streams progress; on finish it
                               posts the verified findings automatically
/findings                    → findings for the latest engagement
/report                      → markdown report delivered as a file
/plan given these findings, what's the most promising path to a foothold?
/safe                        → disarm
```

### Command reference

| Command | What it does | Safe? |
|---|---|---|
| `/status` | engines, VPN (tun0), running jobs, arm state | read-only |
| `/tools` | ptai external-tool install status | read-only |
| `/route <target>` | which agent ptai would run (deterministic, no LLM, no scan) | read-only |
| `/plan <text>` (or just type) | ask the pentest-ai-agents to analyze/plan | planning only |
| `/engagements` | list ptai engagements | read-only |
| `/findings [id] [sev]` | findings for an engagement (default: latest) | read-only |
| `/report [id]` | markdown report, sent as a file | read-only |
| `/demo` | scan a bundled vulnerable app + its hardened twin (no target) | safe |
| `/arm [min]` / `/safe` | enable / disable intrusive actions | control |
| `/scan <target> [scope] [intensity]` | launch a ptai engagement | **intrusive** |
| `/replay <capsule.json>` | re-prove a proof capsule against the live target | **intrusive** |
| `/jobs` `/log <id>` `/cancel <id>` | manage background jobs | control |

`scope` ∈ `recon web ad cloud full` · `intensity` ∈ `stealth safe normal aggressive`.

---

## Safety model

- **Allow-list only.** Every message is checked against `allowed_chat_ids`.
  Anyone else gets a refusal and the attempt is logged. Treat the bot token like
  a credential — anyone with it + an allowed id can drive your tools.
- **Two independent scope guards.** Before `/scan` launches, the bridge
  re-checks the target against your `scope.yaml` (the harness scope guard); ptai
  then enforces its own scope. A target must pass both. Every decision is logged
  to `engagements_phone/scope_decisions.log`.
- **Arm/safe gate.** Intrusive actions are blocked until you `/arm`, and arming
  auto-expires (default 30 min) so a live scan is never one stray tap away.
- **Confirm before launch.** `/scan` and `/replay` show the exact command and a
  Launch/Cancel button before anything runs.
- **No shell.** Commands are built as argv lists; targets are validated and
  rejected if they contain shell metacharacters or start with `-` (no flag
  injection). The bot never passes your text to a shell.
- **`/plan` is advisory.** The agents run headless with a preamble telling them
  to analyze and plan, not execute. For agent-driven *execution* with per-command
  approval, drive Claude Code directly on the VM.

## Notes & limits

- The bot talks to Telegram's servers (your message text and tool summaries pass
  through Telegram). Don't send anything there you wouldn't put in a chat app.
- Long output is delivered as a file attachment; progress updates are throttled.
- `ptai` needs an LLM provider configured (run `ptai doctor`); the
  pentest-ai-agents need a Claude Code login. Those are separate from the bot.
- If `ptai`/`claude` aren't on `PATH` for the service user, set absolute paths in
  `bridge.yaml` (`engines.ptai_bin`, `engines.claude_cmd`).
