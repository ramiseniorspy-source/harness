# sec-agent — autonomous security-testing harness

A planner/executor loop that drives real CLI security tools against **authorized**
targets, behind a hard scope guard. An Anthropic-API "planner" decides the next
action from the current engagement state; a typed tool-executor layer runs the
command (only if the scope guard approves), parses the output into structured
JSON, folds it back into state, and the loop repeats under step / token / cost
budgets.

> **Authorized use only.** Run this inside a dedicated lab VM against machines
> you own or are explicitly permitted to test (your own VMs, HackTheBox boxes
> over the HTB VPN). You are responsible for staying in scope. The scope guard
> is a safety aid, not a license.

---

## Design in one picture

```
            ┌──────────────────────────────────────────────┐
            │                 agent loop                     │
            │   observe → plan → act → record → repeat        │
            └───────┬───────────────┬───────────────┬────────┘
                    │ compact state │ action        │ parsed result
                    ▼               ▼               │
             ┌────────────┐   ┌───────────┐         │
             │  Planner   │   │ Executor  │         │
             │ (Anthropic │   │           │         │
             │   API)     │   │  ┌────────▼───────┐ │
             └────────────┘   │  │  SCOPE GUARD   │ │  default-deny
                              │  │ (scope.yaml)   │ │  logs every decision
                              │  └────────┬───────┘ │
                              │           ▼         │
                              │   tool adapters     │
                              │ nmap httpx ffuf ... │──► evidence/*.txt
                              └─────────────────────┘
                                        │
                                        ▼
                            engagement state (JSON, resumable)
                            findings (JSON) + evidence (raw output)
```

Everything a tool touches passes through the scope guard **before** execution.
There is no bypass path — the generic `run_command` adapter goes through the same
check, and refuses shells/interpreters that could smuggle a target past it.

---

## Install

### 1. Python side

```bash
cd harness
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...        # required (the planner is the LLM)
```

### 2. Security tools

The harness *wraps* existing CLI tools; it does not bundle them. Check what's
present and get install hints for anything missing:

```bash
python agent.py --check-tools
```

On Kali/Ubuntu, typical installs:

```bash
sudo apt-get update
sudo apt-get install -y nmap ffuf feroxbuster whatweb seclists
# ProjectDiscovery tools (need Go): https://go.dev/dl/
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
# ensure $(go env GOPATH)/bin is on your PATH
```

A missing tool never crashes the run — the executor detects it and reports the
exact install command; the planner moves on.

---

## Define your scope (do this first)

Edit `scope.yaml`. It is the hard boundary. Example:

```yaml
ips:
  - 10.10.11.42          # the HTB box you're attacking
cidrs:
  - 192.168.56.0/24      # your local VM subnet
hostnames:
  - target.htb
  - ".example.htb"       # wildcard suffix: *.example.htb
deny:
  - 192.168.56.1         # don't touch the gateway
```

Automatic denies (no config needed): loopback, the broadcast address of each
allowed CIDR, `255.255.255.255`, and the VM's detected default gateway. A
hostname is allowed only if it's listed **and** every IP it resolves to is in
scope (blocks DNS tricks). Every allow/deny decision is logged to
`engagements/<run>/scope_decisions.log`.

Verify a target is in scope without running anything:

```bash
python agent.py --mode htb --target 10.10.11.42 --scope scope.yaml --dry-run --max-steps 1
```

---

## Usage

```bash
# Recon only — enumeration, no intrusive tools, uses the whole scope
python agent.py --mode recon --scope scope.yaml

# HackTheBox — single target, full chain allowed
python agent.py --mode htb --target 10.10.11.42 --scope scope.yaml

# CTF — optimize for flag discovery
python agent.py --mode ctf --target 10.10.11.42 --scope scope.yaml

# Preview: print the commands the agent WOULD run, execute nothing
python agent.py --mode htb --target 10.10.11.42 --scope scope.yaml --dry-run

# Resume an interrupted run (state is saved every step)
python agent.py --mode htb --target 10.10.11.42 --scope scope.yaml --resume
```

Useful flags: `--model <id>`, `--max-steps N`, `--max-cost USD`, `--max-tokens N`,
`--run-name NAME`, `--workdir DIR`, `--config config.yaml`, `--verbose`.

### Modes

| Mode    | Target          | Tools available                         | Intent                       |
|---------|-----------------|-----------------------------------------|------------------------------|
| `recon` | scope (any)     | nmap, httpx, subfinder, dnsx, whatweb   | enumeration only, no attacks |
| `htb`   | single IP/host  | all (+ ffuf, feroxbuster, nuclei, run_command) | full assessment chain  |
| `ctf`   | single IP/host  | all                                     | flag discovery               |

Recon mode strips every *intrusive* adapter from the registry, so the planner
physically cannot call them.

---

## Output

Each run writes to `engagements/<run-name>/`:

```
state.json             # full engagement state (hosts, ports, services, endpoints)
findings.json          # structured findings, sorted by verified/severity/confidence
evidence/              # raw stdout/stderr of every tool invocation, timestamped
run.log                # full verbose log
scope_decisions.log    # every allow/deny the scope guard made
```

### Findings

A finding carries `title, severity, target, description, reproduction,
evidence_refs, confidence (0–1), verified`. `verified` is only `true` when
captured evidence confirms the behavior; the planner is instructed never to
assert exploitation it didn't observe. Unverified / low-confidence findings are
kept but flagged `UNVERIFIED` in the summary so you can triage them separately.

---

## Budgets & cost

The run halts on the first of: `--max-steps` (default 40), `--max-tokens`
(default 1.5M), `--max-cost` (default $10, estimated from a per-model price
table in `harness/config.py`), or a wall-clock cap. The planner is called once
per step with a *compact* state digest — never raw tool dumps — so token use
stays bounded and runs are cheap.

The default model is `claude-opus-5-5`. Override with `--model` or in config.

---

## What acts outside the VM

Two things leave the VM, both expected:

1. **The planner** sends the compact engagement-state summary to the Anthropic
   API to decide the next action. No raw evidence files are uploaded.
2. **The tools** send traffic to your in-scope targets (that's the job), gated
   by the scope guard.

Nothing else phones home. The harness adds no telemetry and auto-submits
findings nowhere. Anything beyond these — e.g. a new adapter that reaches a
service other than the target — should be reviewed before you add it.

---

## Phone control (Telegram bridge)

`telegram_bridge/` is an optional bot you run **on the VM** to drive pentest
engines from your phone — it wraps [`ptai`](https://github.com/0xSteph/pentest-ai)
(execution, verified findings) and the
[pentest-ai-agents](https://github.com/0xSteph/pentest-ai-agents) (planning via
headless Claude Code). It reuses this repo's scope guard as an independent
pre-check, is locked to your Telegram chat id, and gates intrusive scans behind
an arm/confirm step. Setup and command reference: **[docs/PHONE.md](docs/PHONE.md)**.

```bash
pip install -r telegram_bridge/requirements.txt
cp bridge.sample.yaml bridge.yaml        # set allowed_chat_ids + scope_file
export TELEGRAM_BOT_TOKEN=123456:...
python -m telegram_bridge.bot --config bridge.yaml
```

## Project layout

```
agent.py                 CLI entrypoint
requirements.txt
scope.yaml               sample scope (edit this)
config.sample.yaml       optional config overrides
harness/
  config.py              config dataclasses, model + budget defaults
  scope.py               SCOPE GUARD — target extraction + allow/deny (built first)
  state.py               engagement state, persistence, compact summary
  findings.py            findings + evidence store
  ingest.py              fold parsed tool output into state
  planner.py             Anthropic-API planner (tool-calling, usage/cost)
  executor.py            scope-checked tool execution, timeouts, evidence
  loop.py                observe→plan→act→record loop + budgets
  logging_setup.py       console + file logging
  tools/
    base.py              adapter contract + ToolResult
    recon.py             nmap, httpx, subfinder, dnsx
    web.py               ffuf, feroxbuster, nuclei, whatweb
    generic.py           run_command (strict binary policy)
    registry.py          tool registry + per-mode gating
tests/                   pytest suite (scope guard + adapters)
```

---

## Tests

```bash
pip install pytest
python -m pytest -q
```

The suite focuses on the safety-critical parts: scope target-extraction and
allow/deny logic, the generic-command binary policy, adapter command-building,
and output parsing.

---

## Extending it

Add a tool by subclassing `ToolAdapter` (see `harness/tools/recon.py`), then
register it in `harness/tools/registry.py`. Implement `targets()` (what hosts it
touches — used by the scope guard), `build_command()` (argv list, validate args,
raise `ArgError` on bad input), `parse()` (output → dict with a `summary`), and
`args_schema()` (shown to the planner). Set `intrusive = True` to keep it out of
recon mode. Everything else — scope checking, timeouts, evidence capture — is
handled for you.
