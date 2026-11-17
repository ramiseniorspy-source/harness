"""Async background job manager.

Runs an engine as a subprocess (no shell), rings-buffers its combined output,
supports progress polling, cancellation, and a hard runtime cap. Telegram
concerns live in bot.py; this module is pure asyncio/stdlib and unit-testable.
"""

from __future__ import annotations

import asyncio
import os
import signal
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Job:
    id: int
    name: str
    argv: list[str]
    cwd: str
    chat_id: int
    proc: asyncio.subprocess.Process | None = None
    started: float = field(default_factory=time.time)
    ended: float | None = None
    returncode: int | None = None
    status: str = "pending"  # pending|running|done|failed|cancelled|timeout
    _lines: deque[str] = field(default_factory=lambda: deque(maxlen=2000))

    def tail(self, n: int) -> str:
        if not self._lines:
            return ""
        return "\n".join(list(self._lines)[-n:])

    def output(self) -> str:
        return "\n".join(self._lines)

    @property
    def runtime(self) -> float:
        return (self.ended or time.time()) - self.started


class JobManager:
    def __init__(self, max_lines: int = 2000, max_runtime: int = 7200) -> None:
        self.jobs: dict[int, Job] = {}
        self._next = 1
        self.max_lines = max_lines
        self.max_runtime = max_runtime

    def list(self) -> list[Job]:
        return list(self.jobs.values())

    def get(self, job_id: int) -> Job | None:
        return self.jobs.get(job_id)

    def running(self) -> list[Job]:
        return [j for j in self.jobs.values() if j.status == "running"]

    async def launch(self, name: str, argv: list[str], cwd: str, chat_id: int) -> Job:
        Path(cwd).mkdir(parents=True, exist_ok=True)
        job = Job(id=self._next, name=name, argv=list(argv), cwd=cwd, chat_id=chat_id)
        job._lines = deque(maxlen=self.max_lines)
        self.jobs[self._next] = job
        self._next += 1

        # New process group so we can signal the whole tree on cancel/timeout.
        job.proc = await asyncio.create_subprocess_exec(
            *argv,
            cwd=cwd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,
        )
        job.status = "running"
        asyncio.create_task(self._pump(job))
        return job

    async def _pump(self, job: Job) -> None:
        assert job.proc and job.proc.stdout
        try:
            async for raw in job.proc.stdout:
                job._lines.append(raw.decode(errors="replace").rstrip("\n"))
        except Exception as exc:  # noqa: BLE001 - never let the pump crash the bot
            job._lines.append(f"[bridge] output read error: {exc}")
        rc = await job.proc.wait()
        job.returncode = rc
        job.ended = time.time()
        if job.status == "cancelled":
            pass
        elif job.status == "timeout":
            pass
        else:
            job.status = "done" if rc == 0 else "failed"

    async def wait(self, job: Job) -> int:
        """Await completion, enforcing the runtime cap."""
        assert job.proc
        try:
            await asyncio.wait_for(job.proc.wait(), timeout=self.max_runtime)
        except asyncio.TimeoutError:
            job.status = "timeout"
            await self._terminate(job)
        # give the pump a moment to flush
        for _ in range(50):
            if job.ended is not None:
                break
            await asyncio.sleep(0.05)
        return job.returncode if job.returncode is not None else -1

    async def cancel(self, job_id: int) -> bool:
        job = self.jobs.get(job_id)
        if not job or job.status != "running":
            return False
        job.status = "cancelled"
        await self._terminate(job)
        return True

    async def _terminate(self, job: Job) -> None:
        if not job.proc or job.proc.returncode is not None:
            return
        try:
            os.killpg(os.getpgid(job.proc.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            try:
                job.proc.terminate()
            except ProcessLookupError:
                return
        try:
            await asyncio.wait_for(job.proc.wait(), timeout=10)
        except asyncio.TimeoutError:
            try:
                os.killpg(os.getpgid(job.proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
