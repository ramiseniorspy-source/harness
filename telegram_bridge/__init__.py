"""Telegram control bridge for the pentest engines (ptai + pentest-ai-agents).

Runs on the Kali/Ubuntu VM that holds the VPN and tools. Lets an authorized
operator drive engagements from their phone over Telegram, with a scope
pre-check, an arm/safe gate, and per-launch confirmation for intrusive actions.

The Telegram SDK is only imported by `bot.py`; every other module is pure and
unit-testable without a bot token.
"""

__version__ = "0.1.0"
