# SPDX-License-Identifier: MIT
"""Safe argv command builders, serial port discovery, and OTA gate inspection.

Every command returned by this module is a strict `list[str]` intended exclusively for
`asyncio.create_subprocess_exec` / `subprocess.run(..., shell=False)`. Never construct
shell command strings for execution.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import glob
import hashlib
import os
from pathlib import Path
import re
import shlex
import sys
import tempfile
from typing import Iterable

from .catalog import ROLLBACK_SAFE_THRESHOLD, ROOT, ROOTFS_HARD_CAP

HOST_RE = re.compile(r'^[A-Za-z0-9._:-]+$')
SERIAL_RE = re.compile(r'^[A-Za-z0-9._:/\\-]+$')
UNIT_SERIAL_RE = re.compile(r'^[A-Za-z0-9._-]+$')

DEFAULT_OTA_HOST = '10.77.0.1'
DEFAULT_HOST_IP = '192.168.1.10'
DEFAULT_DEVICE_IP = '192.168.1.1'
DEFAULT_SCRATCH = Path(
    os.environ.get('W1700K_SANDBOX_SCRATCH')
    or (Path(tempfile.gettempdir()) / 'w1700k-sandbox-scratch')
)

SANDBOX_UNIT_TARGETS = (
    'firmware', 'netd', 'mesh', 'sniffer', 'sigwatch', 'gps', 'spectrum', 'radar',
    'ddc', 'fpv', 'elrs', 'esb', 'esb-video', 'droneid', 'hub', 'tx',
)
HOST_SERVICE_TARGETS = (
    'netd', 'mesh', 'sniffer', 'sigwatch', 'gps', 'elrs', 'esb', 'esb-video',
    'droneid', 'spectrum', 'radar', 'ddc', 'fpv', 'hub', 'tx',
)
FULL_BUILD_PRESETS = (
    ('all', 'All (images, dumper, restorer, firmware, host, services)'),
    ('sdr rootfs images', 'Unit Daemons + Rootfs + Update Bundle'),
    ('images', 'Kernel FIT + Rootfs + U-Boot Loader Images'),
    ('rootfs', 'Rootfs SquashFS Only'),
    ('firmware', 'MT7996 RISC-V Firmware'),
    ('linux', 'Linux Kernel & Device Tree'),
    ('loader', 'U-Boot Bootloader'),
    ('check', 'Full Test Suite (build.py check)'),
    ('clean', 'Clean Build Outputs'),
    ('distclean', 'Distclean (All Outputs + Downloads)'),
)


@dataclass(frozen=True)
class CommandSpec:
    """Validated subprocess invocation specification."""

    argv: tuple[str, ...]
    cwd: Path = ROOT
    label: str = ''
    dangerous: bool = False
    summary: str = ''
    env_overrides: dict[str, str] = field(default_factory=dict)

    @property
    def display(self) -> str:
        """Human-readable shell-quoted preview (display ONLY, never passed to a shell)."""
        return shlex.join(self.argv)


@dataclass(frozen=True)
class SafetyGateStatus:
    """Status of one pre-flash OTA safety gate."""

    id: str
    label: str
    status: str  # 'pass' | 'warn' | 'fail' | 'pending'
    detail: str


def default_ssh_key_path(root: Path = ROOT) -> Path:
    env_key = os.environ.get('W1700K_SSH_KEY')
    if env_key:
        return Path(env_key)
    for candidate in (root / '.ssh/id_ed25519', root.parent / '.ssh/id_ed25519'):
        if candidate.is_file():
            return candidate
    return root / '.ssh/id_ed25519'


def validate_host(host: str, field_name: str = 'Host') -> str:
    value = host.strip()
    if not value:
        raise ValueError(f'{field_name} cannot be empty')
    if len(value) > 253 or not HOST_RE.match(value) or value.startswith('-'):
        raise ValueError(f'Invalid {field_name}: {value!r}')
    return value


def validate_serial_port(port: str) -> str:
    value = port.strip()
    if not value:
        return 'auto'
    if len(value) > 128 or not SERIAL_RE.match(value) or value.startswith('-'):
        raise ValueError(f'Invalid serial port: {value!r}')
    return value


def validate_optional_path(path_str: str, field_name: str = 'Path') -> str | None:
    value = path_str.strip()
    if not value:
        return None
    if '\x00' in value or '\n' in value or '\r' in value or value.startswith('-'):
        raise ValueError(f'Invalid {field_name}: {value!r}')
    return value


def validate_optional_int(raw: str, field_name: str, minimum: int = 1, maximum: int = 65535) -> int | None:
    value = raw.strip()
    if not value:
        return None
    try:
        parsed = int(value)
    except ValueError as exc:
        raise ValueError(f'{field_name} must be an integer') from exc
    if parsed < minimum or parsed > maximum:
        raise ValueError(f'{field_name} must be between {minimum} and {maximum}')
    return parsed


def validate_unit_serial(serial: str) -> str | None:
    value = serial.strip()
    if not value:
        return None
    if not UNIT_SERIAL_RE.match(value) or value.startswith('-'):
        raise ValueError(f'Invalid unit serial: {value!r}')
    return value


def discover_serial_ports(root: Path = ROOT) -> list[tuple[str, str, bool]]:
    """Auto-discover local serial ports without requiring root or external shells.

    Tries `init/initkit/session.available_ports()` (pyserial) first, then merges any
    `/dev/ttyUSB*`, `/dev/ttyACM*`, and `/dev/cu.usb*` device nodes found on disk.
    Returns `[(device, description, is_usb), ...]`.
    """
    seen: dict[str, tuple[str, str, bool]] = {}

    init_dir = str(root / 'init')
    try:
        if init_dir not in sys.path:
            sys.path.insert(0, init_dir)
        from initkit import session as init_session  # type: ignore[import-not-found]
        for dev, desc, is_usb in init_session.available_ports():
            seen[str(dev)] = (str(dev), str(desc or 'Serial adapter'), bool(is_usb))
    except Exception:
        pass

    if os.name == 'posix':
        patterns = ('/dev/ttyUSB*', '/dev/ttyACM*', '/dev/cu.usb*', '/dev/cu.SLAB*')
        for pat in patterns:
            for dev in sorted(glob.glob(pat)):
                if dev not in seen:
                    seen[dev] = (dev, 'USB serial device', True)

    return [seen[k] for k in sorted(seen)]


def inspect_ota_safety_gates(
    scratch: Path,
    projected_bytes: int,
    hard_limit: int = ROOTFS_HARD_CAP,
    rollback_threshold: int = ROLLBACK_SAFE_THRESHOLD,
) -> list[SafetyGateStatus]:
    """Read-only inspection of the 4 pre-flash safety gates enforced by sandbox_deploy.py."""
    scratch = Path(scratch)
    unit_dir = scratch / 'rootfs_new_unit'
    prov = scratch / 'provision'
    img = prov / 'rootfs-10.77.0.1.squashfs'

    gates: list[SafetyGateStatus] = []

    # Gate 1: -all-root & 100% root/root (enforced during sandbox_deploy.py pack & push)
    if unit_dir.is_dir():
        gates.append(SafetyGateStatus(
            id='ownership',
            label='1. Ownership (-all-root & 100% root/root)',
            status='pass',
            detail=f'Staging tree present; sandbox_deploy.py enforces -all-root & unsquashfs -ll',
        ))
    else:
        gates.append(SafetyGateStatus(
            id='ownership',
            label='1. Ownership (-all-root & 100% root/root)',
            status='pending',
            detail=f'Staging dir not found ({unit_dir}); enforced on pack/push',
        ))

    # Gate 2: Provisioned authorized_keys & network.conf byte-for-byte match
    auth_bak = prov / 'authorized_keys'
    net_bak = prov / 'network.conf'
    auth_stg = unit_dir / 'root/.ssh/authorized_keys'
    net_stg = unit_dir / 'etc/w1700k/network.conf'
    if auth_bak.is_file() and net_bak.is_file():
        if auth_stg.is_file() and net_stg.is_file():
            auth_ok = auth_bak.read_bytes() == auth_stg.read_bytes()
            net_ok = net_bak.read_bytes() == net_stg.read_bytes()
            if auth_ok and net_ok:
                gates.append(SafetyGateStatus(
                    id='provisioned',
                    label='2. Provisioned authorized_keys & network.conf',
                    status='pass',
                    detail='Staging matches provisioned backups byte-for-byte',
                ))
            else:
                bad = []
                if not auth_ok:
                    bad.append('authorized_keys')
                if not net_ok:
                    bad.append('network.conf')
                gates.append(SafetyGateStatus(
                    id='provisioned',
                    label='2. Provisioned authorized_keys & network.conf',
                    status='fail',
                    detail=f'Mismatch in {", ".join(bad)} vs {prov}',
                ))
        else:
            gates.append(SafetyGateStatus(
                id='provisioned',
                label='2. Provisioned authorized_keys & network.conf',
                status='warn',
                detail='Backups exist; staging rootfs tree missing provisioned files',
            ))
    else:
        gates.append(SafetyGateStatus(
            id='provisioned',
            label='2. Provisioned authorized_keys & network.conf',
            status='pending',
            detail=f'No provisioned backups in {prov} yet (checked on pack/push)',
        ))

    # Gate 3: Size <= 7,618,560 B (plus rollback threshold <= 5.5 MiB)
    disk_size = img.stat().st_size if img.is_file() else None
    effective = max(projected_bytes, disk_size) if disk_size is not None else projected_bytes
    if effective > hard_limit:
        gates.append(SafetyGateStatus(
            id='size',
            label=f'3. SquashFS Size <= {hard_limit:,} B',
            status='fail',
            detail=f'{effective:,} B exceeds NAND UBI cap by {effective - hard_limit:,} B (Pack/OTA disabled)',
        ))
    elif effective > rollback_threshold:
        gates.append(SafetyGateStatus(
            id='size',
            label=f'3. SquashFS Size <= {hard_limit:,} B',
            status='warn',
            detail=(
                f'{effective:,} B fits UBI cap, but exceeds ~5.5 MiB W25N04LV rollback margin '
                f'(headroom {hard_limit - effective:,} B)'
            ),
        ))
    else:
        detail = f'Projected {projected_bytes:,} B <= {hard_limit:,} B (rollback-safe)'
        if disk_size is not None:
            detail = f'Packed {disk_size:,} B / Projected {projected_bytes:,} B (rollback-safe)'
        gates.append(SafetyGateStatus(
            id='size',
            label=f'3. SquashFS Size <= {hard_limit:,} B',
            status='pass',
            detail=detail,
        ))

    # Gate 4: Remote SHA-256 verification before system-update stage
    if img.is_file():
        digest = hashlib.sha256(img.read_bytes()).hexdigest()
        gates.append(SafetyGateStatus(
            id='sha256',
            label='4. SHA-256 Verification (pre-stage)',
            status='pass',
            detail=f'Packed image ready: {digest[:16]}... (verified on remote upload)',
        ))
    else:
        gates.append(SafetyGateStatus(
            id='sha256',
            label='4. SHA-256 Verification (pre-stage)',
            status='pending',
            detail='Run Pack SquashFS first; push verifies remote SHA-256 before staging',
        ))

    return gates


def build_command(
    mode: str,
    *,
    selected_targets: Iterable[str] = (),
    selected_packages: Iterable[str] = (),
    profile: str | None = None,
    full_targets: Iterable[str] = ('all',),
    with_tx: bool = False,
    jobs: int | None = None,
    container_mode: str = 'auto',  # 'auto' | 'docker' | 'native'
    clean_first: bool = False,
    supports_pkg_flags: bool = False,
    scratch: str | Path | None = None,
    root: Path = ROOT,
) -> CommandSpec:
    """Build a safe argv list for Unit, Host, or Full builds."""
    targets_list = [t for t in selected_targets if t]
    pkg_list = [p for p in selected_packages if p]

    if mode == 'unit':
        argv: list[str] = ['uv', 'run', 'tools/sandbox_deploy.py']
        clean_scratch = validate_optional_path(str(scratch) if scratch is not None else '', 'Scratch path')
        if clean_scratch and Path(clean_scratch) != DEFAULT_SCRATCH:
            argv += ['--scratch', clean_scratch]
        argv.append('--with-tx' if with_tx else '--without-tx')
        argv.append('build')
        if supports_pkg_flags and profile and profile != 'custom':
            argv += ['--profile', profile]
        elif supports_pkg_flags and pkg_list:
            argv += ['--packages', ','.join(pkg_list)]
        else:
            unit_targets = [t for t in targets_list if t in SANDBOX_UNIT_TARGETS]
            if not with_tx:
                unit_targets = [t for t in unit_targets if t != 'tx']
            if unit_targets:
                argv.extend(unit_targets)
        return CommandSpec(
            argv=tuple(argv),
            cwd=root,
            label='Unit Cross-Build (sandbox_deploy.py)',
            dangerous=False,
            summary='Cross-compile selected AArch64 unit binaries via zig cc',
        )

    if mode == 'host':
        argv = ['uv', 'run', 'build.py']
        if jobs is not None:
            argv += ['--jobs', str(jobs)]
        argv.append('--with-tx' if with_tx else '--without-tx')
        if container_mode == 'docker':
            argv.append('--docker')
        elif container_mode == 'native':
            argv.append('--native')
        if clean_first:
            argv.append('clean')
        argv.append('host')
        for t in targets_list:
            if t in HOST_SERVICE_TARGETS and (with_tx or t != 'tx') and t not in argv:
                argv.append(t)
        return CommandSpec(
            argv=tuple(argv),
            cwd=root,
            label='Host Tools & Service Decoders Build',
            dangerous=False,
            summary='Compile host IQ tools and selected host-side protocol decoders',
        )

    if mode == 'full':
        argv = ['uv', 'run', 'build.py']
        if jobs is not None:
            argv += ['--jobs', str(jobs)]
        argv.append('--with-tx' if with_tx else '--without-tx')
        if container_mode == 'docker':
            argv.append('--docker')
        elif container_mode == 'native':
            argv.append('--native')
        if supports_pkg_flags:
            if profile and profile != 'custom':
                argv += ['--profile', profile]
            elif pkg_list:
                argv += ['--packages', ','.join(pkg_list)]
        ordered_targets: list[str] = []
        if clean_first and 'clean' not in full_targets and 'distclean' not in full_targets:
            ordered_targets.append('clean')
        for t in full_targets:
            for tok in str(t).split():
                if tok and tok not in ordered_targets:
                    ordered_targets.append(tok)
        if not ordered_targets:
            ordered_targets = ['all']
        argv.extend(ordered_targets)
        return CommandSpec(
            argv=tuple(argv),
            cwd=root,
            label='Full Buildroot / Kernel / Rootfs Build',
            dangerous=False,
            summary='Run build.py for full firmware, kernel, rootfs, and image targets',
        )

    raise ValueError(f'Unknown build mode: {mode!r}')


def ota_command(
    action: str,  # 'pack' | 'push' | 'all'
    *,
    target_ip: str = DEFAULT_OTA_HOST,
    key_path: str | None = None,
    scratch: str | Path | None = None,
    with_tx: bool = False,
    no_reboot: bool = False,
    prune_unselected: bool = False,
    selected_packages: Iterable[str] = (),
    selected_targets: Iterable[str] = (),
    profile: str | None = None,
    supports_pkg_flags: bool = False,
    root: Path = ROOT,
) -> CommandSpec:
    """Build a safe argv list strictly delegating OTA operations to tools/sandbox_deploy.py."""
    if action not in ('pack', 'push', 'all'):
        raise ValueError(f'Unsupported OTA action: {action!r}')

    host = validate_host(target_ip, 'Target host')
    argv: list[str] = ['uv', 'run', 'tools/sandbox_deploy.py']
    clean_scratch = validate_optional_path(str(scratch) if scratch is not None else '', 'Scratch path')
    if clean_scratch:
        argv += ['--scratch', clean_scratch]
    argv += ['--ip', host]
    clean_key = validate_optional_path(key_path or '', 'SSH key path')
    if clean_key:
        argv += ['--key', clean_key]
    argv.append('--with-tx' if with_tx else '--without-tx')
    argv.append(action)

    pkg_list = [p for p in selected_packages if p]
    if action in ('pack', 'all') and supports_pkg_flags:
        if profile and profile != 'custom':
            argv += ['--profile', profile]
        elif pkg_list:
            argv += ['--packages', ','.join(pkg_list)]
        if prune_unselected:
            argv.append('--prune-unselected')

    if action == 'all' and not supports_pkg_flags:
        unit_targets = [t for t in selected_targets if t in SANDBOX_UNIT_TARGETS]
        if not with_tx:
            unit_targets = [t for t in unit_targets if t != 'tx']
        argv.extend(unit_targets)

    if action in ('push', 'all') and no_reboot:
        argv.append('--no-reboot')

    labels = {
        'pack': 'OTA SquashFS Pack & Verify (sandbox_deploy.py pack)',
        'push': f'OTA Push to {host} (sandbox_deploy.py push)',
        'all': f'OTA Build + Pack + Push to {host} (sandbox_deploy.py all)',
    }
    summaries = {
        'pack': 'Repack -all-root SquashFS and verify ownership, credentials, and 7,618,560 B cap',
        'push': (
            f'Upload verified SquashFS to {host}, verify remote SHA-256, stage'
            + (' (no reboot)' if no_reboot else ', reboot, and confirm')
        ),
        'all': (
            f'Cross-build services, pack verified SquashFS, and deploy to {host}'
            + (' (no reboot)' if no_reboot else ' with reboot & confirm')
        ),
    }
    return CommandSpec(
        argv=tuple(argv),
        cwd=root,
        label=labels[action],
        dangerous=action in ('push', 'all'),
        summary=summaries[action],
    )


def ota_verify_command(
    *,
    target_ip: str = DEFAULT_OTA_HOST,
    key_path: str | None = None,
    confirm: bool = False,
    root: Path = ROOT,
) -> CommandSpec:
    """Post-boot OTA status check / confirm delegating to sandbox_deploy.ssh_connect."""
    host = validate_host(target_ip, 'Target host')
    argv: list[str] = [
        'uv', 'run', '--with', 'paramiko>=3.4',
        'tools/w1700k_tui.py', '--ota-verify', '--ip', host,
    ]
    clean_key = validate_optional_path(key_path or '', 'SSH key path')
    if clean_key:
        argv += ['--key', clean_key]
    if confirm:
        argv.append('--ota-confirm')
    return CommandSpec(
        argv=tuple(argv),
        cwd=root,
        label=f'Post-Boot OTA {"Confirm" if confirm else "Status"} ({host})',
        dangerous=confirm,
        summary=(
            f'Connect via sandbox_deploy Paramiko SSH to {host} and run '
            + ('`system-update confirm && system-update status`' if confirm else '`system-update status`')
        ),
    )


def serial_command(
    tool: str,  # 'flash' | 'install' | 'provision'
    *,
    uart: str = 'auto',
    host_ip: str = DEFAULT_HOST_IP,
    device_ip: str = DEFAULT_DEVICE_IP,
    stock_transport: str = 'tftp',
    stock_port: int | None = None,
    transfer_port: int | None = None,
    unit: str | None = None,
    authorized_key: str | None = None,
    no_login_key: bool = False,
    data_dir: str | None = None,
    # flash-specific
    flash_action: str = 'system',  # system|fit|rootfs|loader|durable|recovery|detect-only|bundle
    flash_ssh: bool = False,
    no_boot: bool = False,
    no_rollback: bool = False,
    bundle_path: str | None = None,
    # install-specific
    expect_serial: str | None = None,
    import_host_key: str | None = None,
    backup_only: bool = False,
    force: bool = False,
    accept_untested: bool = False,
    enable_ble: bool = False,
    enable_gps: bool = False,
    root: Path = ROOT,
) -> CommandSpec:
    """Build a safe argv list wrapping init/flash.py, init/install.py, or init/provision."""
    clean_auth = validate_optional_path(authorized_key or '', 'Authorized key path')
    clean_data = validate_optional_path(data_dir or '', 'Data directory')
    clean_import = validate_optional_path(import_host_key or '', 'Host key import path')

    if tool == 'provision':
        clean_unit = validate_unit_serial(unit or '')
        if not clean_unit:
            raise ValueError('Unit serial (--unit) is required for init/provision')
        argv: list[str] = ['uv', 'run', 'init/provision', '--unit', clean_unit]
        if clean_data:
            argv += ['--data-dir', clean_data]
        if clean_auth and not no_login_key:
            argv += ['--authorized-key', clean_auth]
        if no_login_key:
            argv.append('--no-login-key')
        if clean_import:
            argv += ['--import-host-key', clean_import]
        return CommandSpec(
            argv=tuple(argv),
            cwd=root,
            label=f'Provision Unit Rootfs ({clean_unit})',
            dangerous=False,
            summary=f'Provision per-unit rootfs with SSH keys for serial {clean_unit}',
        )

    clean_uart = validate_serial_port(uart)
    clean_host_ip = validate_host(host_ip, 'Host IP')
    clean_device_ip = validate_host(device_ip, 'Device IP')
    if stock_transport not in ('tftp', 'serial'):
        raise ValueError(f'Invalid stock_transport: {stock_transport!r}')

    if tool == 'flash':
        argv = [
            'uv', 'run', 'init/flash.py',
            '--uart', clean_uart,
            '--host-ip', clean_host_ip,
            '--device-ip', clean_device_ip,
            '--stock-transport', stock_transport,
        ]
        if stock_port is not None:
            argv += ['--stock-port', str(stock_port)]
        if transfer_port is not None:
            argv += ['--transfer-port', str(transfer_port)]
        if clean_data:
            argv += ['--data-dir', clean_data]

        clean_unit = validate_unit_serial(unit or '')
        if clean_unit:
            argv += ['--unit', clean_unit]
        if clean_auth and not no_login_key:
            argv += ['--authorized-key', clean_auth]
        if no_login_key:
            argv.append('--no-login-key')

        if flash_action == 'bundle':
            clean_bundle = validate_optional_path(bundle_path or '', 'Bundle path')
            if not clean_bundle:
                raise ValueError('Bundle file path (--bundle) is required for bundle mode')
            argv += ['--bundle', clean_bundle]
            if no_rollback:
                argv.append('--no-rollback')
        else:
            valid_actions = ('system', 'fit', 'rootfs', 'loader', 'durable', 'recovery', 'detect-only')
            if flash_action not in valid_actions:
                raise ValueError(f'Unknown flash action: {flash_action!r}')
            argv.append(f'--{flash_action}')
            if flash_ssh and flash_action in ('rootfs', 'loader'):
                argv.append('--ssh')
            if no_boot and not flash_ssh and flash_action not in ('detect-only',):
                argv.append('--no-boot')
            if no_rollback and flash_ssh and flash_action == 'rootfs':
                argv.append('--no-rollback')

        is_readonly = flash_action in ('detect-only', 'recovery')
        return CommandSpec(
            argv=tuple(argv),
            cwd=root,
            label=f'Serial Flash ({flash_action})',
            dangerous=not is_readonly,
            summary=f'Run init/flash.py --{flash_action} on {clean_uart} (device {clean_device_ip})',
        )

    if tool == 'install':
        argv = [
            'uv', 'run', 'init/install.py',
            '--uart', clean_uart,
            '--host-ip', clean_host_ip,
            '--device-ip', clean_device_ip,
            '--stock-transport', stock_transport,
        ]
        if stock_port is not None:
            argv += ['--stock-port', str(stock_port)]
        if transfer_port is not None:
            argv += ['--transfer-port', str(transfer_port)]
        if clean_data:
            argv += ['--data-dir', clean_data]
        clean_expect = validate_unit_serial(expect_serial or '')
        if clean_expect:
            argv += ['--expect-serial', clean_expect]
        if clean_auth and not no_login_key:
            argv += ['--authorized-key', clean_auth]
        if no_login_key:
            argv.append('--no-login-key')
        if clean_import:
            argv += ['--import-host-key', clean_import]
        if backup_only:
            argv.append('--backup-only')
        if force:
            argv.append('--force')
        if accept_untested:
            argv.append('--i-dont-care-about-nand-corruption')
        if enable_ble:
            argv.append('--enable-ble')
        if enable_gps:
            argv.append('--enable-gps')
        return CommandSpec(
            argv=tuple(argv),
            cwd=root,
            label='First-Time Serial Backup & Install (init/install.py)',
            dangerous=not backup_only,
            summary=(
                f'Back up stock NAND only via {clean_uart}'
                if backup_only
                else f'Back up stock NAND and flash W1700K SDR system via {clean_uart}'
            ),
        )

    raise ValueError(f'Unknown serial tool: {tool!r}')


def format_command(argv: Iterable[str]) -> str:
    """Format an argv list for display only (never for shell execution)."""
    return shlex.join(argv)
