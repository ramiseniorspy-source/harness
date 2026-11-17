"""Console + file logging.

Streams the planner's reasoning and each action to the console, and writes a
full, verbose run log to disk.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path


class _ColorFormatter(logging.Formatter):
    COLORS = {
        logging.DEBUG: "\033[90m",
        logging.INFO: "\033[0m",
        logging.WARNING: "\033[33m",
        logging.ERROR: "\033[31m",
        logging.CRITICAL: "\033[1;31m",
    }
    RESET = "\033[0m"

    def __init__(self, use_color: bool) -> None:
        super().__init__("%(message)s")
        self.use_color = use_color

    def format(self, record: logging.LogRecord) -> str:
        msg = super().format(record)
        if self.use_color:
            c = self.COLORS.get(record.levelno, "")
            return f"{c}{msg}{self.RESET}"
        return msg


def setup_logging(log_file: Path, verbose: bool = False) -> None:
    root = logging.getLogger("harness")
    root.setLevel(logging.DEBUG)
    root.handlers.clear()

    # Console: concise, colored.
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.DEBUG if verbose else logging.INFO)
    ch.setFormatter(_ColorFormatter(use_color=sys.stdout.isatty()))
    root.addHandler(ch)

    # File: verbose, timestamped.
    log_file.parent.mkdir(parents=True, exist_ok=True)
    fh = logging.FileHandler(log_file)
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    root.addHandler(fh)

    root.propagate = False
