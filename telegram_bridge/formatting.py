"""Telegram output helpers: chunking and JSON summarization.

Telegram caps a text message at 4096 chars. Long output is chunked; very long
output should be sent as a document by the caller.
"""

from __future__ import annotations

import json

TELEGRAM_LIMIT = 4096


def chunk(text: str, limit: int = TELEGRAM_LIMIT) -> list[str]:
    """Split text into Telegram-sized chunks, preferring line boundaries."""
    text = text or ""
    if len(text) <= limit:
        return [text] if text else [""]
    out: list[str] = []
    buf = ""
    for line in text.splitlines(keepends=True):
        while len(line) > limit:  # a single very long line
            if buf:
                out.append(buf)
                buf = ""
            out.append(line[:limit])
            line = line[limit:]
        if len(buf) + len(line) > limit:
            out.append(buf)
            buf = line
        else:
            buf += line
    if buf:
        out.append(buf)
    return out


def code_block(text: str) -> str:
    return f"```\n{text}\n```"


def summarize_findings(ci_json: str, limit: int = 25) -> str:
    """Render ptai `findings --ci` JSON into a compact list."""
    try:
        data = json.loads(ci_json)
    except json.JSONDecodeError:
        return ci_json.strip()[:TELEGRAM_LIMIT]
    items = data if isinstance(data, list) else data.get("findings", data.get("items", []))
    if not items:
        return "No findings."
    lines = [f"{len(items)} finding(s):"]
    for f in items[:limit]:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity", "?")).upper()
        verdict = f.get("verdict", "?")
        title = f.get("title") or f.get("name") or f.get("id", "finding")
        tgt = f.get("target") or f.get("url") or f.get("matched_at") or ""
        lines.append(f"• [{sev}/{verdict}] {title} {('@ ' + str(tgt)) if tgt else ''}".rstrip())
    if len(items) > limit:
        lines.append(f"… (+{len(items) - limit} more)")
    return "\n".join(lines)


def summarize_engagements(ci_json: str, limit: int = 10) -> str:
    try:
        data = json.loads(ci_json)
    except json.JSONDecodeError:
        return ci_json.strip()[:TELEGRAM_LIMIT]
    items = data if isinstance(data, list) else data.get("engagements", data.get("items", []))
    if not items:
        return "No engagements."
    lines = ["Engagements:"]
    for e in items[:limit]:
        if not isinstance(e, dict):
            continue
        eid = e.get("id") or e.get("engagement_id") or "?"
        status = e.get("status", "?")
        target = e.get("target", "")
        lines.append(f"• {eid} [{status}] {target}".rstrip())
    return "\n".join(lines)
