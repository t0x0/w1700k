# SPDX-License-Identifier: MIT
"""Cross-platform clipboard helpers for the W1700K TUI (OSC 52 + native OS backends).

Uses only Python stdlib + Textual's built-in OSC 52 ``app.copy_to_clipboard()``.
Never uses ``shell=True`` or ``os.system``.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Callable, Mapping

from .catalog import format_bytes


@dataclass(frozen=True)
class ClipboardCopyResult:
    """Structured result from copying text to the clipboard."""

    ok: bool
    backends: tuple[str, ...]
    char_count: int
    byte_count: int
    line_count: int
    detail: str


@dataclass(frozen=True)
class ClipboardReadResult:
    """Structured result from reading text from the clipboard."""

    ok: bool
    text: str
    backend: str
    detail: str


def _is_wsl(env: Mapping[str, str] | None = None) -> bool:
    """Return True when running inside Windows Subsystem for Linux."""
    e = os.environ if env is None else env
    if e.get('WSL_DISTRO_NAME') or e.get('WSL_INTEROP'):
        return True
    try:
        proc_ver = Path('/proc/version').read_text(encoding='utf-8', errors='ignore').lower()
        return 'microsoft' in proc_ver
    except OSError:
        return False


def detect_copy_commands(
    *,
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
    which: Callable[[str], str | None] | None = None,
    is_wsl: bool | None = None,
) -> list[tuple[str, tuple[str, ...]]]:
    """Return ordered list of ``(backend_label, argv)`` native clipboard copy commands."""
    plat = sys.platform if platform is None else platform
    e = os.environ if env is None else env
    wsl = _is_wsl(e) if is_wsl is None else is_wsl
    which_fn = shutil.which if which is None else which

    candidates: list[tuple[str, tuple[str, ...]]] = []
    if plat == 'darwin':
        candidates.append(('pbcopy', ('pbcopy',)))
    elif plat == 'win32':
        candidates.append(('clip', ('clip',)))
    else:
        if wsl:
            candidates.append(('clip.exe', ('clip.exe',)))
        if e.get('WAYLAND_DISPLAY'):
            candidates.append(('wl-copy', ('wl-copy',)))
        candidates.append(('xclip', ('xclip', '-selection', 'clipboard')))
        candidates.append(('xsel', ('xsel', '--clipboard', '--input')))
        if not e.get('WAYLAND_DISPLAY'):
            candidates.append(('wl-copy', ('wl-copy',)))

    found: list[tuple[str, tuple[str, ...]]] = []
    for label, argv in candidates:
        resolved = which_fn(argv[0])
        if resolved:
            found.append((label, (resolved, *argv[1:])))
    return found


def detect_paste_commands(
    *,
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
    which: Callable[[str], str | None] | None = None,
    is_wsl: bool | None = None,
) -> list[tuple[str, tuple[str, ...]]]:
    """Return ordered list of ``(backend_label, argv)`` native clipboard paste commands."""
    plat = sys.platform if platform is None else platform
    e = os.environ if env is None else env
    wsl = _is_wsl(e) if is_wsl is None else is_wsl
    which_fn = shutil.which if which is None else which

    candidates: list[tuple[str, tuple[str, ...]]] = []
    if plat == 'darwin':
        candidates.append(('pbpaste', ('pbpaste',)))
    elif plat == 'win32':
        candidates.append(('powershell', ('powershell', '-NoProfile', '-Command', 'Get-Clipboard')))
    else:
        if wsl:
            candidates.append(('powershell.exe', ('powershell.exe', '-NoProfile', '-Command', 'Get-Clipboard')))
        if e.get('WAYLAND_DISPLAY'):
            candidates.append(('wl-paste', ('wl-paste', '--no-newline')))
        candidates.append(('xclip', ('xclip', '-selection', 'clipboard', '-o')))
        candidates.append(('xsel', ('xsel', '--clipboard', '--output')))
        if not e.get('WAYLAND_DISPLAY'):
            candidates.append(('wl-paste', ('wl-paste', '--no-newline')))

    found: list[tuple[str, tuple[str, ...]]] = []
    for label, argv in candidates:
        resolved = which_fn(argv[0])
        if resolved:
            found.append((label, (resolved, *argv[1:])))
    return found


def copy_to_clipboard(
    app: Any | None,
    text: str,
    *,
    scope: str = 'log',
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
    which: Callable[[str], str | None] | None = None,
    is_wsl: bool | None = None,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
    timeout: float = 2.0,
) -> ClipboardCopyResult:
    """Copy ``text`` via Textual OSC 52 and native OS clipboard when available."""
    if not text:
        return ClipboardCopyResult(
            ok=False,
            backends=(),
            char_count=0,
            byte_count=0,
            line_count=0,
            detail='Nothing to copy (log is empty).',
        )

    encoded = text.encode('utf-8', errors='replace')
    line_count = len(text.splitlines()) or 1
    backends: list[str] = []
    run_fn = subprocess.run if runner is None else runner

    if app is not None and hasattr(app, 'copy_to_clipboard'):
        try:
            app.copy_to_clipboard(text)
            backends.append('OSC 52')
        except Exception:
            pass

    for label, argv in detect_copy_commands(platform=platform, env=env, which=which, is_wsl=is_wsl):
        try:
            proc = run_fn(
                list(argv),
                input=encoded,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
            )
            if proc.returncode == 0:
                backends.append(label)
                break
        except (OSError, subprocess.SubprocessError):
            continue

    ok = bool(backends)
    unit_word = 'line' if line_count == 1 else 'lines'
    size_str = format_bytes(len(encoded))
    prefix = 'Copied selection' if scope == 'selection' else 'Copied'
    if ok:
        if backends == ['OSC 52']:
            via = 'terminal OSC 52'
        else:
            via = ' + '.join(backends)
        detail = f'{prefix} {line_count} {unit_word} ({size_str}) to clipboard ({via})'
    else:
        detail = 'Clipboard copy unavailable (no OSC 52 driver or OS clipboard utility found).'

    return ClipboardCopyResult(
        ok=ok,
        backends=tuple(backends),
        char_count=len(text),
        byte_count=len(encoded),
        line_count=line_count,
        detail=detail,
    )


def read_from_clipboard(
    app: Any | None = None,
    *,
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
    which: Callable[[str], str | None] | None = None,
    is_wsl: bool | None = None,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
    timeout: float = 2.0,
) -> ClipboardReadResult:
    """Read text from the native OS clipboard, falling back to Textual's in-app clipboard."""
    run_fn = subprocess.run if runner is None else runner
    for label, argv in detect_paste_commands(platform=platform, env=env, which=which, is_wsl=is_wsl):
        try:
            proc = run_fn(
                list(argv),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                raw = proc.stdout.decode('utf-8', errors='replace')
                # Normalize Windows CRLF and trailing PowerShell Get-Clipboard newline
                cleaned = raw.replace('\r\n', '\n').replace('\r', '\n')
                if label in ('powershell', 'powershell.exe') and cleaned.endswith('\n'):
                    cleaned = cleaned[:-1]
                if cleaned:
                    return ClipboardReadResult(
                        ok=True,
                        text=cleaned,
                        backend=label,
                        detail=f'Pasted from {label}',
                    )
        except (OSError, subprocess.SubprocessError):
            continue

    app_clip = getattr(app, 'clipboard', '') if app is not None else ''
    if isinstance(app_clip, str) and app_clip:
        return ClipboardReadResult(
            ok=True,
            text=app_clip,
            backend='app-clipboard',
            detail='Pasted from session clipboard',
        )

    return ClipboardReadResult(
        ok=False,
        text='',
        backend='',
        detail='Clipboard is empty or native clipboard reader is unavailable.',
    )


def sanitize_single_line_paste(text: str) -> str:
    """Convert clipboard text into a safe single-line string for Input widgets."""
    normalized = text.replace('\r\n', '\n').replace('\r', '\n').strip('\n')
    if '\n' in normalized:
        normalized = ' '.join(part.strip() for part in normalized.splitlines() if part.strip())
    return normalized
