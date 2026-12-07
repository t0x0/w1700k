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
import shutil
import subprocess
import sys
import tempfile
from typing import Iterable

from .catalog import ROLLBACK_SAFE_THRESHOLD, ROOT, ROOTFS_HARD_CAP, format_bytes

HOST_RE = re.compile(r'^[A-Za-z0-9._:-]+$')
SERIAL_RE = re.compile(r'^[A-Za-z0-9._:/\\-]+$')
UNIT_SERIAL_RE = re.compile(r'^[A-Za-z0-9._-]+$')
_COM_PORT_RE = re.compile(r'^(?:\\\\\.\\)?com(\d+)$', re.IGNORECASE)
_TRAILING_NUM_RE = re.compile(r'^(.*?)(\d+)$')
_WIN_PNP_COM_RE = re.compile(r'\((COM\d+)\)', re.IGNORECASE)
_USB_SERIAL_TOKENS = (
    'usb', 'ftdi', 'cp210', 'ch34', 'ch910', 'pl2303', 'prolific',
    'slab', 'silab', 'acm', 'vcp', 'wch',
)

DEFAULT_OTA_HOST = '10.77.0.1'
DEFAULT_HOST_IP = '192.168.1.10'
DEFAULT_DEVICE_IP = '192.168.1.1'
DEFAULT_FLASH_BUNDLE = 'platform/build/images/w1700k-update.tar'
DEFAULT_SCRATCH = Path(
    os.environ.get('W1700K_SANDBOX_SCRATCH')
    or (Path(tempfile.gettempdir()) / 'w1700k-sandbox-scratch')
)

SANDBOX_UNIT_TARGETS = (
    'firmware', 'led', 'netd', 'mesh', 'sniffer', 'sigwatch', 'gps', 'spectrum', 'radar',
    'ddc', 'fpv', 'wfb', 'auracast', 'tap', 'ism', 'elrs', 'esb', 'esb-video', 'droneid', 'hub', 'tx',
)
HOST_SERVICE_TARGETS = (
    'netd', 'mesh', 'sniffer', 'sigwatch', 'gps', 'elrs', 'esb', 'esb-video',
    'droneid', 'spectrum', 'radar', 'ddc', 'fpv', 'wfb', 'auracast', 'tap', 'ism', 'hub', 'tx',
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


def normalize_serial_port_name(port: str) -> str:
    """Normalize Windows COM port casing (`com12` -> `COM12`, `\\\\.\\com12` -> `\\\\.\\COM12`)."""
    value = port.strip()
    m = _COM_PORT_RE.match(value)
    if m:
        prefix = '\\\\.\\' if value.startswith('\\\\.\\') else ''
        return f'{prefix}COM{m.group(1)}'
    return value


def _serial_port_dedup_key(device: str) -> str:
    value = device.strip()
    m = _COM_PORT_RE.match(value)
    if m:
        return f'com{int(m.group(1))}'
    return value


def serial_port_sort_key(device: str) -> tuple[int, str, int, str]:
    """Natural sort key: COM3 before COM10, /dev/ttyUSB2 before /dev/ttyUSB10."""
    value = device.strip()
    m = _COM_PORT_RE.match(value)
    if m:
        return (0, 'COM', int(m.group(1)), value.lower())
    m_num = _TRAILING_NUM_RE.match(value)
    if m_num:
        return (1, m_num.group(1).lower(), int(m_num.group(2)), value.lower())
    return (2, value.lower(), 0, value.lower())


def default_stock_transport() -> str:
    """Match init/initkit/config.py: non-Linux hosts default to serial (no UDP 69 redirect)."""
    return 'serial' if sys.platform != 'linux' else 'tftp'


def default_serial_placeholder() -> str:
    """Platform-appropriate placeholder for the manual serial port input."""
    if sys.platform == 'win32' or os.name == 'nt':
        return 'COM3 (or \\\\.\\COM10)'
    if sys.platform == 'darwin':
        return '/dev/cu.usbserial-0001'
    return '/dev/ttyUSB0'


def validate_serial_port(port: str) -> str:
    value = port.strip()
    if not value:
        return 'auto'
    if len(value) > 128 or not SERIAL_RE.match(value) or value.startswith('-'):
        raise ValueError(f'Invalid serial port: {value!r}')
    return normalize_serial_port_name(value)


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


def _is_usb_serial(device: str, desc: str = '', hwid: str = '', vid: object = None) -> bool:
    if vid is not None:
        return True
    blob = f'{device} {desc} {hwid}'.lower()
    return any(tok in blob for tok in _USB_SERIAL_TOKENS)


def _discover_pyserial_ports() -> list[tuple[str, str, bool]]:
    try:
        from serial.tools import list_ports  # type: ignore[import-not-found]
    except Exception:
        return []
    found: list[tuple[str, str, bool]] = []
    try:
        for info in list_ports.comports():
            dev = normalize_serial_port_name(str(info.device))
            desc = str(getattr(info, 'description', '') or '')
            hwid = str(getattr(info, 'hwid', '') or '')
            is_usb = _is_usb_serial(dev, desc, hwid, getattr(info, 'vid', None))
            found.append((dev, desc or 'Serial adapter', is_usb))
    except Exception:
        return []
    return found


def _discover_winreg_serial_ports() -> list[tuple[str, str, bool]]:
    """Enumerate active Windows COM ports via stdlib `winreg` (`HARDWARE\\DEVICEMAP\\SERIALCOMM`)."""
    if sys.platform != 'win32' and os.name != 'nt':
        return []
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return []

    found: list[tuple[str, str, bool]] = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'HARDWARE\DEVICEMAP\SERIALCOMM') as key:
            idx = 0
            while True:
                try:
                    kernel_name, com_val, _ = winreg.EnumValue(key, idx)
                except OSError:
                    break
                idx += 1
                if not com_val:
                    continue
                dev = normalize_serial_port_name(str(com_val))
                klow = str(kernel_name or '').lower()
                if 'silab' in klow or 'cp210' in klow:
                    desc = 'Silicon Labs USB-UART'
                elif 'ch34' in klow or 'ch910' in klow or 'wch' in klow:
                    desc = 'WCH CH34x USB-UART'
                elif 'prolific' in klow or 'pl2303' in klow:
                    desc = 'Prolific USB-UART'
                elif 'vcp' in klow or 'ftdi' in klow:
                    desc = 'FTDI / VCP USB-UART'
                elif 'usb' in klow:
                    desc = 'USB Serial Device'
                else:
                    desc = str(kernel_name).rsplit('\\', 1)[-1] or 'Windows Serial Port'
                is_usb = _is_usb_serial(dev, f'{desc} {kernel_name}')
                found.append((dev, desc, is_usb))
    except OSError:
        return []
    return found


def _discover_windows_cim_serial_ports() -> list[tuple[str, str, bool]]:
    """Last-resort Windows fallback via PowerShell `Get-CimInstance` (safe argv, never shell=True)."""
    if sys.platform != 'win32' and os.name != 'nt':
        return []
    ps = shutil.which('powershell') or shutil.which('pwsh')
    if not ps:
        return []
    ps_script = (
        "Get-CimInstance Win32_PnPEntity -Filter \"Name LIKE '%(COM%'\" "
        "| ForEach-Object { \"$($_.Name)|$($_.PNPDeviceID)\" }"
    )
    kwargs: dict[str, object] = {
        'capture_output': True,
        'text': True,
        'timeout': 3.0,
        'check': False,
    }
    if hasattr(subprocess, 'CREATE_NO_WINDOW'):
        kwargs['creationflags'] = subprocess.CREATE_NO_WINDOW
    try:
        res = subprocess.run([ps, '-NoProfile', '-NonInteractive', '-Command', ps_script], **kwargs)  # type: ignore[arg-type]
    except Exception:
        return []
    if res.returncode != 0 or not res.stdout:
        return []

    found: list[tuple[str, str, bool]] = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        name, _, pnp_id = line.partition('|')
        m = _WIN_PNP_COM_RE.search(name)
        if not m:
            continue
        dev = normalize_serial_port_name(m.group(1))
        desc = name.strip() or 'Windows Serial Port'
        is_usb = _is_usb_serial(dev, desc, pnp_id)
        found.append((dev, desc, is_usb))
    return found


def discover_serial_ports(root: Path = ROOT) -> list[tuple[str, str, bool]]:
    """Auto-discover local serial ports across Linux, macOS, and Windows without root.

    Discovery order (merged & deduplicated, naturally sorted with USB adapters first):
    1. `init/initkit/session.available_ports()` (pyserial + Windows `winreg`)
    2. Direct `serial.tools.list_ports.comports()` fallback (if `initkit` failed to import)
    3. On Windows: stdlib `winreg` (`HKLM\\HARDWARE\\DEVICEMAP\\SERIALCOMM`), then
       PowerShell `Get-CimInstance Win32_PnPEntity` if both `pyserial` and `winreg` found nothing.
    4. On POSIX: `/dev/ttyUSB*`, `/dev/ttyACM*`, `/dev/cu.usb*`, `/dev/cu.SLAB*` globs.

    Returns `[(device, description, is_usb), ...]`.
    """
    seen: dict[str, tuple[str, str, bool]] = {}
    is_windows = sys.platform == 'win32' or os.name == 'nt'

    def _merge(entries: Iterable[tuple[str, str, bool]], *, prefer_new_desc: bool = False) -> None:
        for raw_dev, raw_desc, raw_usb in entries:
            dev = normalize_serial_port_name(str(raw_dev))
            if not dev:
                continue
            desc = str(raw_desc or 'Serial adapter').strip()
            is_usb = bool(raw_usb)
            key = _serial_port_dedup_key(dev)
            if key not in seen:
                seen[key] = (dev, desc, is_usb)
            else:
                prev_dev, prev_desc, prev_usb = seen[key]
                new_desc = desc if (prefer_new_desc and desc and desc != 'n/a') else (prev_desc or desc)
                seen[key] = (prev_dev, new_desc, prev_usb or is_usb)

    init_dir = str(root / 'init')
    try:
        if init_dir not in sys.path:
            sys.path.insert(0, init_dir)
        from initkit import session as init_session  # type: ignore[import-not-found]
        _merge(init_session.available_ports())
    except Exception:
        pass

    _merge(_discover_pyserial_ports(), prefer_new_desc=False)

    if is_windows:
        _merge(_discover_winreg_serial_ports(), prefer_new_desc=False)
        if not seen:
            _merge(_discover_windows_cim_serial_ports(), prefer_new_desc=False)
    elif os.name == 'posix':
        patterns = ('/dev/ttyUSB*', '/dev/ttyACM*', '/dev/cu.usb*', '/dev/cu.SLAB*')
        for pat in patterns:
            for dev in sorted(glob.glob(pat)):
                _merge([(dev, 'USB serial device', True)])

    return sorted(seen.values(), key=lambda item: (not item[2], serial_port_sort_key(item[0])))


_HASH_CACHE: dict[Path, tuple[int, int, str]] = {}


def _sha256_file_cached(path: Path) -> tuple[int, str] | None:
    """Return `(size_bytes, sha256_hex)` using chunked reads cached by `(mtime_ns, size)`."""
    try:
        st = path.stat()
    except OSError:
        return None
    cached = _HASH_CACHE.get(path)
    if cached is not None and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
        return st.st_size, cached[2]
    h = hashlib.sha256()
    try:
        with path.open('rb') as fh:
            while True:
                chunk = fh.read(131_072)
                if not chunk:
                    break
                h.update(chunk)
    except OSError:
        return None
    digest = h.hexdigest()
    if len(_HASH_CACHE) >= 32:
        _HASH_CACHE.clear()
    _HASH_CACHE[path] = (st.st_mtime_ns, st.st_size, digest)
    return st.st_size, digest


def inspect_ota_safety_gates(
    scratch: Path,
    projected_bytes: int,
    hard_limit: int = ROOTFS_HARD_CAP,
    rollback_threshold: int = ROLLBACK_SAFE_THRESHOLD,
) -> list[SafetyGateStatus]:
    """Read-only inspection of the 4 pre-flash safety gates enforced by sandbox_deploy.py."""
    scratch = Path(scratch).expanduser()
    unit_dir = scratch / 'rootfs_new_unit'
    prov = scratch / 'provision'
    img = prov / 'rootfs-10.77.0.1.squashfs'

    gates: list[SafetyGateStatus] = []

    # Gate 1: -all-root & 100% root/root (enforced during sandbox_deploy.py pack & push)
    if unit_dir.is_dir():
        gates.append(SafetyGateStatus(
            id='ownership',
            label='1. Ownership',
            status='pass',
            detail='Staging tree ready (-all-root & root/root verified on pack)',
        ))
    else:
        gates.append(SafetyGateStatus(
            id='ownership',
            label='1. Ownership',
            status='pending',
            detail='No rootfs_new_unit — run sandbox bootstrap or point --scratch to initialized tree',
        ))

    # Gate 2: Provisioned authorized_keys & network.conf byte-for-byte match (reject symlink components)
    def _has_symlink_component(base: Path, rel: str) -> bool:
        cur = base
        for part in Path(rel).parts:
            cur = cur / part
            if cur.is_symlink():
                return True
        return False

    auth_bak = prov / 'authorized_keys'
    net_bak = prov / 'network.conf'
    auth_stg = unit_dir / 'root/.ssh/authorized_keys'
    net_stg = unit_dir / 'etc/w1700k/network.conf'
    if auth_bak.is_file() and net_bak.is_file():
        if _has_symlink_component(unit_dir, 'root/.ssh/authorized_keys') or _has_symlink_component(
            unit_dir, 'etc/w1700k/network.conf'
        ):
            gates.append(SafetyGateStatus(
                id='provisioned',
                label='2. Provisioned',
                status='fail',
                detail='Symlink component detected under staging rootfs provisioned paths',
            ))
        elif auth_stg.is_file() and net_stg.is_file():
            try:
                auth_ok = auth_bak.read_bytes() == auth_stg.read_bytes()
                net_ok = net_bak.read_bytes() == net_stg.read_bytes()
            except OSError as exc:
                gates.append(SafetyGateStatus(
                    id='provisioned',
                    label='2. Provisioned',
                    status='warn',
                    detail=f'Could not read provisioned files: {exc}',
                ))
            else:
                if auth_ok and net_ok:
                    gates.append(SafetyGateStatus(
                        id='provisioned',
                        label='2. Provisioned',
                        status='pass',
                        detail='authorized_keys & network.conf match backups byte-for-byte',
                    ))
                else:
                    bad = []
                    if not auth_ok:
                        bad.append('authorized_keys')
                    if not net_ok:
                        bad.append('network.conf')
                    gates.append(SafetyGateStatus(
                        id='provisioned',
                        label='2. Provisioned',
                        status='fail',
                        detail=f'Mismatch in {", ".join(bad)} vs {prov.name}/',
                    ))
        else:
            gates.append(SafetyGateStatus(
                id='provisioned',
                label='2. Provisioned',
                status='warn',
                detail='Backups found; staging rootfs missing provisioned files',
            ))
    else:
        gates.append(SafetyGateStatus(
            id='provisioned',
            label='2. Provisioned',
            status='pending',
            detail='No provisioned backups yet (verified byte-for-byte on pack/push)',
        ))

    # Gate 3: Size <= 7,618,560 B (plus rollback threshold <= 5.25 MiB / 5.50 MB)
    img_info = _sha256_file_cached(img) if img.is_file() else None
    disk_size = img_info[0] if img_info is not None else None
    effective = max(projected_bytes, disk_size) if disk_size is not None else projected_bytes
    cap_str = format_bytes(hard_limit)
    rb_str = format_bytes(rollback_threshold)
    rb_mb = f'{rollback_threshold / 1_000_000:.2f} MB'
    if effective > hard_limit:
        gates.append(SafetyGateStatus(
            id='size',
            label=f'3. Size <= {cap_str}',
            status='fail',
            detail=f'{format_bytes(effective)} OVER cap by {format_bytes(effective - hard_limit)} (Pack/OTA blocked)',
        ))
    elif effective > rollback_threshold:
        gates.append(SafetyGateStatus(
            id='size',
            label=f'3. Size <= {cap_str}',
            status='warn',
            detail=(
                f'{format_bytes(effective)} fits cap, above {rb_str} ({rb_mb}) rollback margin '
                f'(+{format_bytes(hard_limit - effective)} UBI)'
            ),
        ))
    else:
        detail = f'Projected {format_bytes(projected_bytes)} <= {cap_str} (rollback-safe)'
        if disk_size is not None:
            detail = f'Packed {format_bytes(disk_size)} / Projected {format_bytes(projected_bytes)} (rollback-safe)'
        gates.append(SafetyGateStatus(
            id='size',
            label=f'3. Size <= {cap_str}',
            status='pass',
            detail=detail,
        ))

    # Gate 4: Remote SHA-256 verification before system-update stage
    if img_info is not None:
        digest = img_info[1]
        gates.append(SafetyGateStatus(
            id='sha256',
            label='4. SHA-256',
            status='pass',
            detail=f'Packed image ready: {digest[:16]}... (verified on remote upload)',
        ))
    else:
        gates.append(SafetyGateStatus(
            id='sha256',
            label='4. SHA-256',
            status='pending',
            detail='Run Pack SquashFS first (push verifies remote SHA-256 pre-stage)',
        ))

    return gates


def inspect_flash_ota_gates(
    root: Path,
    projected_bytes: int,
    *,
    action: str = 'rootfs',
    bundle_path: str | None = None,
    unit: str | None = None,
    authorized_key: str | None = None,
    no_rollback: bool = False,
    hard_limit: int = ROOTFS_HARD_CAP,
    rollback_threshold: int = ROLLBACK_SAFE_THRESHOLD,
) -> list[SafetyGateStatus]:
    """Read-only pre-flight inspection for Standard SSH OTA (init/flash.py --rootfs --ssh / --bundle)."""
    root = Path(root)
    gates: list[SafetyGateStatus] = []

    if action == 'bundle':
        rel_or_abs = (bundle_path or DEFAULT_FLASH_BUNDLE).strip() or DEFAULT_FLASH_BUNDLE
        img_path = Path(rel_or_abs).expanduser()
        if not img_path.is_absolute():
            img_path = root / img_path
        img_label = img_path.name
    else:
        img_path = root / 'platform/build/images/rootfs.squashfs'
        img_label = 'platform/build/images/rootfs.squashfs'

    img_size: int | None = None
    img_info = _sha256_file_cached(img_path) if img_path.is_file() else None
    if img_info is not None:
        img_size, digest = img_info
        gates.append(SafetyGateStatus(
            id='image',
            label='1. Built Image',
            status='pass',
            detail=f'{img_label} ready ({format_bytes(img_size)}, sha256 {digest[:16]}...)',
        ))
    else:
        gates.append(SafetyGateStatus(
            id='image',
            label='1. Built Image',
            status='pending',
            detail=f'{img_label} not built yet — run Standard Build on Tab 2 first',
        ))

    effective = (
        max(projected_bytes, img_size)
        if (img_size is not None and action != 'bundle')
        else projected_bytes
    )
    cap_str = format_bytes(hard_limit)
    rb_str = format_bytes(rollback_threshold)
    rb_mb = f'{rollback_threshold / 1_000_000:.2f} MB'
    if effective > hard_limit:
        gates.append(SafetyGateStatus(
            id='size',
            label=f'2. Size <= {cap_str}',
            status='fail',
            detail=f'{format_bytes(effective)} OVER cap by {format_bytes(effective - hard_limit)} (OTA blocked)',
        ))
    elif effective > rollback_threshold:
        gates.append(SafetyGateStatus(
            id='size',
            label=f'2. Size <= {cap_str}',
            status='warn',
            detail=(
                f'{format_bytes(effective)} fits cap, above {rb_str} ({rb_mb}) rollback margin '
                f'(+{format_bytes(hard_limit - effective)} UBI)'
            ),
        ))
    else:
        detail = f'Projected {format_bytes(projected_bytes)} <= {cap_str} (rollback-safe)'
        if img_size is not None and action != 'bundle':
            detail = f'Built {format_bytes(img_size)} / Projected {format_bytes(projected_bytes)} (rollback-safe)'
        gates.append(SafetyGateStatus(
            id='size',
            label=f'2. Size <= {cap_str}',
            status='pass',
            detail=detail,
        ))

    auth_str = (authorized_key or '').strip()
    unit_str = (unit or '').strip()
    if auth_str:
        auth_p = Path(auth_str).expanduser()
        if auth_p.is_file():
            gates.append(SafetyGateStatus(
                id='provisioning',
                label='3. Provisioning',
                status='pass',
                detail=f'Authorized key ready ({auth_p.name})' + (f' · unit {unit_str}' if unit_str else ''),
            ))
        else:
            gates.append(SafetyGateStatus(
                id='provisioning',
                label='3. Provisioning',
                status='warn',
                detail=f'Authorized key not found at {auth_str}',
            ))
    else:
        unit_note = f'unit {unit_str}' if unit_str else 'auto-detect single known unit'
        gates.append(SafetyGateStatus(
            id='provisioning',
            label='3. Provisioning',
            status='pending',
            detail=f'init/flash.py embeds per-unit SSH keys ({unit_note})',
        ))

    if no_rollback:
        gates.append(SafetyGateStatus(
            id='rollback',
            label='4. Rollback',
            status='warn',
            detail='--no-rollback enabled (skips rootfs.old backup for W25N04LV 256 KiB NAND)',
        ))
    else:
        gates.append(SafetyGateStatus(
            id='rollback',
            label='4. Rollback',
            status='pass',
            detail='Atomic stage, reboot, verify-storage & auto-confirm with rootfs.old rollback',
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
            label='Dev Sandbox Cross-Build (sandbox_deploy.py)',
            dangerous=False,
            summary='Dev sandbox: cross-compile AArch64 unit binaries via Linux/zig',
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
            label='Host Tools & Decoders (build.py)',
            dangerous=False,
            summary='Compile host IQ tools and selected host-side protocol decoders via build.py',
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
            label='Standard Build (build.py)',
            dangerous=False,
            summary='Run build.py for firmware, kernel, rootfs, services, and images (Docker/Podman auto on non-Linux)',
        )

    raise ValueError(f'Unknown build mode: {mode!r}')


def ota_flash_command(
    action: str = 'rootfs',  # 'rootfs' | 'bundle' | 'joint'
    *,
    device_ip: str = DEFAULT_OTA_HOST,
    unit: str | None = None,
    authorized_key: str | None = None,
    no_rollback: bool = False,
    bundle_path: str | None = None,
    root: Path = ROOT,
) -> CommandSpec:
    """Build a safe argv list for cross-platform SSH OTA updates via init/flash.py."""
    host = validate_host(device_ip, 'Target host')
    clean_unit = validate_unit_serial(unit or '')
    clean_auth = validate_optional_path(authorized_key or '', 'Authorized key path')

    argv: list[str] = ['uv', 'run', 'init/flash.py']
    if action == 'rootfs':
        argv += ['--rootfs', '--ssh']
        label = f'Standard SSH OTA Rootfs ({host})'
        summary = f'Provision and flash platform/build/images/rootfs.squashfs to {host} via init/flash.py --rootfs --ssh'
    elif action == 'joint':
        argv.append('--ssh')
        label = f'Standard SSH OTA Loader+Rootfs ({host})'
        summary = f'Flash loader + rootfs to {host} in one reboot via init/flash.py --ssh'
    elif action == 'bundle':
        clean_bundle = validate_optional_path(bundle_path or '', 'Bundle path')
        if not clean_bundle:
            raise ValueError('Bundle file path (--bundle) is required for bundle OTA')
        argv += ['--bundle', clean_bundle]
        label = f'Standard SSH OTA Bundle ({host})'
        summary = f'Flash update archive {clean_bundle} to {host} via init/flash.py --bundle'
    else:
        raise ValueError(f'Unsupported SSH OTA action: {action!r}')

    argv += ['--device-ip', host]
    if clean_unit:
        argv += ['--unit', clean_unit]
    if clean_auth:
        argv += ['--authorized-key', clean_auth]
    if no_rollback:
        argv.append('--no-rollback')
        summary += ' (without rootfs.old rollback copy)'

    return CommandSpec(
        argv=tuple(argv),
        cwd=root,
        label=label,
        dangerous=True,
        summary=summary,
    )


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
    """Post-boot OTA status check / confirm over SSH (user SSH or explicit --key)."""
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
            f'Connect over SSH to {host} and run '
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
