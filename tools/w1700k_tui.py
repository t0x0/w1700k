#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "textual>=0.80.0",
#     "pyserial>=3.5",
# ]
# ///
"""Textual TUI Manager for W1700K SDR builds, package selection, OTA deploys, and serial flashing.

    uv run tools/w1700k_tui.py
    uv run tools/w1700k_tui.py --tab ota --ip 10.77.0.1
    uv run tools/w1700k_tui.py --tab build --profile counter-uas
    uv run build.py --tui
    uv run tools/sandbox_deploy.py --tui

All existing non-interactive CLI workflows (`build.py`, `tools/sandbox_deploy.py`,
`init/flash.py`, `init/install.py`, `init/provision`) remain 100% preserved and are
invoked directly via safe `argv` lists (never `shell=True`).
"""
from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.tui.catalog import CatalogAdapter  # noqa: E402
from tools.tui.commands import (  # noqa: E402
    DEFAULT_OTA_HOST,
    DEFAULT_SCRATCH,
    default_ssh_key_path,
    validate_host,
)


def _run_ota_verify_user_ssh(host: str, cmd: str) -> int:
    """Run post-boot OTA status/confirm using standard user SSH (~/.ssh, ssh-agent, or Paramiko)."""
    ssh_bin = shutil.which('ssh')
    if ssh_bin:
        try:
            res = subprocess.run(
                [ssh_bin, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', f'root@{host}', cmd],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f'OTA verify failed connecting to {host}: {exc}', file=sys.stderr)
            return 1
        if res.stdout.strip():
            print(res.stdout.strip())
        if res.stderr.strip():
            print(res.stderr.strip(), file=sys.stderr)
        return res.returncode

    try:
        import paramiko  # type: ignore[import-not-found]
    except ImportError:
        print(
            f'OTA verify failed connecting to {host}: neither `ssh` nor `paramiko` is available',
            file=sys.stderr,
        )
        return 1

    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            host,
            username='root',
            look_for_keys=True,
            allow_agent=True,
            timeout=10,
        )
    except Exception as exc:
        print(f'OTA verify failed connecting to {host}: {exc}', file=sys.stderr)
        return 1
    try:
        import threading
        _, stdout, stderr = client.exec_command(cmd, timeout=30)
        err_box: list[bytes] = []

        def _drain_err() -> None:
            try:
                err_box.append(stderr.read())
            except Exception:
                err_box.append(b'')

        t_err = threading.Thread(target=_drain_err, daemon=True)
        t_err.start()
        out = stdout.read().decode(errors='replace').strip()
        t_err.join(timeout=10.0)
        err = (err_box[0] if err_box else b'').decode(errors='replace').strip()
        rc = stdout.channel.recv_exit_status()
        if out:
            print(out)
        if err:
            print(err, file=sys.stderr)
        return rc
    finally:
        client.close()


def _run_ota_verify(ip: str, key_path: Path | None, confirm: bool) -> int:
    """Run post-boot OTA status/confirm over SSH (explicit key via sandbox_deploy, else user SSH)."""
    try:
        host = validate_host(ip, 'Target host')
    except ValueError as exc:
        print(f'OTA verify failed: {exc}', file=sys.stderr)
        return 1
    cmd = 'system-update confirm && system-update status' if confirm else 'system-update status'
    default_key = default_ssh_key_path(ROOT)

    resolved_key: Path | None = None
    if key_path is not None:
        cand = Path(key_path).expanduser()
        if cand.suffix == '.pub':
            priv = cand.with_suffix('')
            if priv.is_file():
                cand = priv
        if cand.is_file():
            resolved_key = cand
        elif cand != default_key:
            print(f'OTA verify failed: SSH key not found: {cand}', file=sys.stderr)
            return 1
    elif default_key.is_file():
        resolved_key = default_key

    if resolved_key is None:
        return _run_ota_verify_user_ssh(host, cmd)

    sd_path = ROOT / 'tools/sandbox_deploy.py'
    mod_name = 'w1700k_sandbox_deploy'
    spec = importlib.util.spec_from_file_location(mod_name, sd_path)
    if spec is None or spec.loader is None:
        print(f'ERROR: cannot load {sd_path}', file=sys.stderr)
        return 1
    sd = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(mod_name)
    sys.modules[mod_name] = sd
    try:
        spec.loader.exec_module(sd)
    except BaseException as exc:
        if prev is None:
            sys.modules.pop(mod_name, None)
        else:
            sys.modules[mod_name] = prev
        print(f'ERROR: failed to load {sd_path}: {exc}', file=sys.stderr)
        return 1
    try:
        client = sd.ssh_connect(host, resolved_key)
    except BaseException as exc:
        print(f'OTA verify failed connecting to {host}: {exc}', file=sys.stderr)
        return 1
    try:
        rc, out, err = sd.ssh_run(client, cmd)
        if out.strip():
            print(out.strip())
        if err.strip():
            print(err.strip(), file=sys.stderr)
        return rc
    finally:
        client.close()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        '--tab',
        choices=('packages', 'build', 'ota', 'serial'),
        default='packages',
        help='Initial tab to display (default: packages)',
    )
    p.add_argument(
        '--profile',
        default=None,
        help='Preselect a named package profile (minimal, default, counter-uas, ism-esb, rf-survey, fpv, audio, netops, full)',
    )
    p.add_argument(
        '--packages',
        action='append',
        default=None,
        help='Preselect comma-separated package IDs',
    )
    p.add_argument(
        '--exclude-packages',
        action='append',
        default=None,
        help='Exclude comma-separated optional package IDs from the initial selection',
    )
    p.add_argument(
        '--with-tx',
        action='store_true',
        default=False,
        help='Preselect opt-in --with-tx mode',
    )
    p.add_argument(
        '--mode', '--build-mode',
        dest='mode',
        choices=('full', 'host', 'unit'),
        default='full',
        help='Initial Build tab mode: full (build.py), host (build.py host), or unit (dev sandbox) (default: full)',
    )
    p.add_argument(
        '--ota-method',
        choices=('flash', 'sandbox'),
        default='flash',
        help='Initial OTA Deploy tab method: flash (init/flash.py --rootfs --ssh) or sandbox (dev repack) (default: flash)',
    )
    p.add_argument(
        '--ip',
        default=DEFAULT_OTA_HOST,
        help=f'Initial OTA target host/IP (default: {DEFAULT_OTA_HOST})',
    )
    p.add_argument(
        '--scratch',
        type=Path,
        default=DEFAULT_SCRATCH,
        help='Sandbox deploy scratch directory',
    )
    p.add_argument(
        '--key',
        type=Path,
        default=None,
        help='Optional SSH private key path for OTA operations (defaults to ~/.ssh / ssh-agent)',
    )
    p.add_argument(
        '--uart',
        default='auto',
        help='Initial serial console device (default: auto)',
    )
    p.add_argument(
        '--ota-verify',
        action='store_true',
        help='Non-interactive helper: query `system-update status` over SSH and exit',
    )
    p.add_argument(
        '--ota-confirm',
        action='store_true',
        help='With --ota-verify: run `system-update confirm && system-update status`',
    )
    return p


def _parse_packages(raw_list: list[str] | None) -> list[str] | None:
    if not raw_list:
        return None
    out: list[str] = []
    for item in raw_list:
        for tok in item.split(','):
            t = tok.strip()
            if t and t not in out:
                out.append(t)
    return out or None


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.ota_verify:
        return _run_ota_verify(args.ip, args.key, confirm=args.ota_confirm)

    try:
        from tools.tui.app import W1700KTuiApp
    except ImportError as exc:
        print(
            f'Textual is required to launch the TUI ({exc}). '
            'Run via `uv run tools/w1700k_tui.py`.',
            file=sys.stderr,
        )
        return 1

    catalog = CatalogAdapter(root=ROOT)
    if args.profile and catalog.get_profile(args.profile) is None:
        valid = ', '.join(p.id for p in catalog.list_profiles())
        parser.error(f'Unknown --profile "{args.profile}". Available profiles: {valid}')

    init_pkgs = _parse_packages(args.packages)
    exc_pkgs = _parse_packages(args.exclude_packages)
    if exc_pkgs:
        res = catalog.resolve_selection(
            selected_ids=init_pkgs,
            profile=args.profile,
            exclude_ids=exc_pkgs,
            with_tx=True if args.with_tx else None,
        )
        init_pkgs = list(res.resolved_ids)

    app = W1700KTuiApp(
        root=ROOT,
        catalog=catalog,
        initial_tab=args.tab,
        initial_profile=None if exc_pkgs else args.profile,
        initial_packages=init_pkgs,
        initial_with_tx=args.with_tx,
        initial_build_mode=args.mode,
        initial_ota_method=args.ota_method,
        initial_ota_host=args.ip,
        initial_scratch=args.scratch,
        initial_ssh_key=args.key,
        initial_uart=args.uart,
    )
    app.run()
    return 0


if __name__ == '__main__':
    sys.exit(main())
