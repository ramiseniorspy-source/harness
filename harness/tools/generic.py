"""Generic command adapter: run_command.

An escape hatch for tools we don't have a typed adapter for — still behind the
scope guard. To preserve the "no bypass path" guarantee:

  * Commands are argv lists only (never shell strings): no shell, no globbing,
    no command substitution.
  * A denylist of interpreters/shells/privilege tools is refused outright,
    because they could execute arbitrary code and hide a network target from
    the scope extractor.
  * Any binary not on a small "local/offline" allowlist MUST have at least one
    in-scope target token, or it is denied (default-deny).
"""

from __future__ import annotations

import os
from typing import Any

from .base import ToolAdapter, ArgError, opt_list

# Binaries that can execute arbitrary code or privilege-escalate; refused so
# they can't be used to smuggle a network connection past the scope guard.
DENY_BINARIES = {
    "bash", "sh", "zsh", "dash", "fish", "ksh",
    "python", "python2", "python3", "perl", "ruby", "php", "node", "nodejs",
    "lua", "awk", "gawk", "env", "xargs", "eval", "exec",
    "sudo", "su", "doas", "docker", "podman", "chroot", "nsenter",
}

# Local/offline tools that legitimately take no network target.
LOCAL_OK_BINARIES = {
    "searchsploit", "strings", "file", "exiftool", "binwalk",
    "steghide", "stegseek", "hashid", "hash-identifier", "zsteg",
    "ltrace", "readelf", "objdump", "nm", "xxd",
}


class GenericCommandAdapter(ToolAdapter):
    name = "run_command"
    binary = ""  # resolved per-invocation
    intrusive = True
    description = (
        "Run an arbitrary CLI tool as an argv list (no shell). Args: argv "
        "(list of strings, argv[0] is the binary), targets (optional explicit "
        "list of hosts/IPs this command touches; also auto-detected from argv). "
        "Shells and interpreters are refused. Non-local binaries require an "
        "in-scope target."
    )

    def _argv(self, kwargs: dict[str, Any]) -> list[str]:
        argv = opt_list(kwargs, "argv")
        if not argv:
            raise ArgError("run_command requires a non-empty 'argv' list")
        if any(not isinstance(a, str) for a in argv):
            raise ArgError("argv must be a list of strings")
        return argv

    def binary_name(self, argv: list[str]) -> str:
        return os.path.basename(argv[0])

    def targets(self, **kwargs: Any) -> list[str]:
        # Explicitly declared targets; argv is additionally scraped by the guard.
        return opt_list(kwargs, "targets")

    def allows_no_target(self, **kwargs: Any) -> bool:
        argv = opt_list(kwargs, "argv")
        if not argv:
            return False
        return self.binary_name(argv) in LOCAL_OK_BINARIES

    def build_command(self, **kwargs: Any) -> list[str]:
        argv = self._argv(kwargs)
        bname = self.binary_name(argv)
        if bname in DENY_BINARIES:
            raise ArgError(
                f"binary {bname!r} is refused by run_command (shells/interpreters/"
                "privilege tools can bypass the scope guard). Use a typed adapter "
                "or a specific tool instead."
            )
        # Reject shell metacharacters that only matter if something later uses a
        # shell; defensive even though we never invoke a shell.
        for tok in argv:
            if any(ch in tok for ch in ("`", "$(", "&&", "||", ";", "|", ">", "<")) and tok not in ("|",):
                # allow bare pipes only inside quoted single tokens is still risky; refuse.
                raise ArgError(f"refusing argv token with shell metacharacters: {tok!r}")
        return list(argv)

    def parse(self, stdout: str, stderr: str, returncode: int | None) -> dict[str, Any]:
        out = stdout.strip()
        lines = out.splitlines()
        preview = "\n".join(lines[:40])
        return {
            "summary": f"rc={returncode}, {len(lines)} line(s) stdout",
            "stdout_preview": preview,
            "stdout_lines": len(lines),
        }

    def args_schema(self) -> dict[str, Any]:
        return {
            "argv": {"type": "array", "items": {"type": "string"}, "description": "command as argv list (no shell)"},
            "targets": {"type": "array", "items": {"type": "string"}, "description": "explicit in-scope hosts this touches"},
        }
