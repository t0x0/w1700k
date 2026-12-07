# SPDX-License-Identifier: MIT
"""Async subprocess execution helper for the W1700K TUI.

Strictly uses `asyncio.create_subprocess_exec` with explicit `argv` lists — NEVER
`shell=True` — and handles graceful cancellation without leaking child processes.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import os
from pathlib import Path
import signal
from typing import Awaitable, Callable

from .commands import CommandSpec

LineCallback = Callable[[str], None]
RunnerOverride = Callable[[CommandSpec, LineCallback], Awaitable['RunResult']]
MAX_LINE_BYTES = 65_536


@dataclass(frozen=True)
class RunResult:
    """Outcome of a command run or dry-run preview."""

    returncode: int
    cancelled: bool = False
    dry_run: bool = False
    command: tuple[str, ...] = ()
    error: str | None = None


class AsyncCommandRunner:
    """Manages one streaming async subprocess at a time with safe cancellation."""

    def __init__(self, runner_override: RunnerOverride | None = None) -> None:
        self._override = runner_override
        self._proc: asyncio.subprocess.Process | None = None
        self._cancelled = False

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    async def cancel(self) -> bool:
        """Terminate the active subprocess (and its POSIX process group) cleanly: SIGTERM then SIGKILL."""
        proc = self._proc
        if proc is None or proc.returncode is not None:
            return False
        self._cancelled = True
        try:
            if os.name == 'posix':
                os.killpg(proc.pid, signal.SIGTERM)
            else:
                proc.terminate()
        except ProcessLookupError:
            return True
        except OSError:
            try:
                proc.terminate()
            except ProcessLookupError:
                return True
        try:
            await asyncio.wait_for(proc.wait(), timeout=3.0)
        except asyncio.TimeoutError:
            try:
                if os.name == 'posix':
                    os.killpg(proc.pid, signal.SIGKILL)
                else:
                    proc.kill()
            except ProcessLookupError:
                pass
            except OSError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            await proc.wait()
        return True

    async def run(
        self,
        spec: CommandSpec,
        on_line: LineCallback,
        *,
        dry_run: bool = False,
    ) -> RunResult:
        """Run `spec` without blocking the event loop, streaming lines to `on_line`."""
        self._cancelled = False
        if not spec.argv:
            return RunResult(returncode=2, command=(), error='Empty command')

        if dry_run:
            on_line(f'[dry-run] cwd: {spec.cwd}')
            on_line(f'[dry-run] argv: {list(spec.argv)}')
            on_line(f'[dry-run] cmd:  {spec.display}')
            return RunResult(returncode=0, dry_run=True, command=spec.argv)

        if self._override is not None:
            return await self._override(spec, on_line)

        env = os.environ.copy()
        env['PYTHONUNBUFFERED'] = '1'
        env.update(spec.env_overrides)

        try:
            exec_kwargs: dict[str, object] = {
                'cwd': str(Path(spec.cwd)),
                'env': env,
                'stdout': asyncio.subprocess.PIPE,
                'stderr': asyncio.subprocess.STDOUT,
            }
            if os.name == 'posix':
                exec_kwargs['start_new_session'] = True
            proc = await asyncio.create_subprocess_exec(
                *spec.argv,
                **exec_kwargs,  # type: ignore[arg-type]
            )
        except FileNotFoundError as exc:
            on_line(f'ERROR: executable not found: {exc}')
            return RunResult(returncode=127, command=spec.argv, error=str(exc))
        except OSError as exc:
            on_line(f'ERROR: failed to start process: {exc}')
            return RunResult(returncode=1, command=spec.argv, error=str(exc))

        self._proc = proc
        try:
            assert proc.stdout is not None
            buf = b''
            while True:
                chunk = await proc.stdout.read(4096)
                if not chunk:
                    break
                buf += chunk
                while True:
                    nl = buf.find(b'\n')
                    cr = buf.find(b'\r')
                    candidates = [i for i in (nl, cr) if i != -1]
                    if not candidates:
                        if len(buf) >= MAX_LINE_BYTES:
                            line = buf[:MAX_LINE_BYTES].decode('utf-8', errors='replace').rstrip()
                            buf = buf[MAX_LINE_BYTES:]
                            if line:
                                on_line(line)
                        break
                    cut = min(candidates)
                    line = buf[:cut].decode('utf-8', errors='replace').rstrip()
                    buf = buf[cut + 1:]
                    if line:
                        on_line(line)
            if buf:
                tail = buf.decode('utf-8', errors='replace').rstrip()
                if tail:
                    on_line(tail)
            rc = await proc.wait()
            return RunResult(returncode=rc, cancelled=self._cancelled, command=spec.argv)
        except asyncio.CancelledError:
            await self.cancel()
            return RunResult(returncode=130, cancelled=True, command=spec.argv)
        finally:
            self._proc = None
