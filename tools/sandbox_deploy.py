#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "paramiko>=3.4",
#     "ziglang>=0.13",
# ]
# ///
"""Reproducible sandbox build, SquashFS repack, and SSH OTA deploy tool for 10.77.0.1.

Eliminates ad-hoc shell one-liners and enforces hard safety checks before any image
can be staged or flashed:
  1. Always passes `-all-root` to `mksquashfs`.
  2. Verifies via `unsquashfs -ll` that 100% of SquashFS entries are `root/root`
     (preventing Dropbear SSH pubkey rejection).
  3. Verifies `root/.ssh/authorized_keys` and `etc/w1700k/network.conf` match the
     unit's provisioned backups byte-for-byte.
  4. Verifies total image size <= 7,618,560 bytes (NAND rootfs UBI volume limit).
  5. Verifies remote SHA-256 after upload, stages cleanly, reboots, and confirms.

Usage:
    uv run tools/sandbox_deploy.py build [spectrum hub ...] [--profile NAME | --packages A,B]
    uv run tools/sandbox_deploy.py pack [--profile NAME | --packages A,B] [--prune-unselected]
    uv run tools/sandbox_deploy.py push [--ip 10.77.0.1] [--key .ssh/id_ed25519]
    uv run tools/sandbox_deploy.py all [spectrum hub ...] [--profile NAME] [--prune-unselected]
    uv run tools/sandbox_deploy.py packages list [--include-planned] [--json]
    uv run tools/sandbox_deploy.py packages budget [--profile NAME | --packages A,B] [--json]
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
try:
    import paramiko
except ImportError:
    paramiko = None

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
import cbuild  # noqa: E402
import pkg_manager  # noqa: E402

ROOTFS_LIMIT = 7_618_560
NEVER_OVERWRITE_OVERLAY = frozenset({
    'root/.ssh/authorized_keys',
    'etc/w1700k/network.conf',
})
PRESERVE_IF_PRESENT_OVERLAY = frozenset({
    'etc/w1700k/sniffer.conf',
})

DEFAULT_SCRATCH = Path(
    os.environ.get('W1700K_SANDBOX_SCRATCH')
    or (Path(tempfile.gettempdir()) / 'w1700k-sandbox-scratch')
)
MODE_LINE_RE = re.compile(
    r'^([dlcbps-])([rwxstST-]{9})\s+(\S+)\s+\S+(?:,\s*\S+)?\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+(.+)$'
)
MODE_LINE_FALLBACK_RE = re.compile(r'^([dlcbps-])([rwxstST-]{9})\s+(\S+)\s+')
PROVISIONED_FILES = (
    ('root/.ssh/authorized_keys', 'authorized_keys', 0o600),
    ('etc/w1700k/network.conf', 'network.conf', 0o644),
)

RX_SERVICES = {
    'sniffer':   ('services/sniffer/build.py',   ['services/sniffer/build/unit/w1700k-sniffd']),
    'sigwatch':  ('services/sigwatch/build.py',  ['services/sigwatch/build/unit/w1700k-sigwatchd']),
    'gps':       ('services/gps/build.py',       ['services/gps/build/unit/w1700k-gpsd']),
    'spectrum':  ('services/spectrum/build.py',  ['services/spectrum/build/unit/w1700k-specd']),
    'radar':     ('services/radar/build.py',     ['services/radar/build/unit/w1700k-radard']),
    'elrs':      ('services/elrs/build.py',      ['services/elrs/build/unit/w1700k-elrsd']),
    'esb':       ('services/esb/build.py',       ['services/esb/build/unit/w1700k-esbd']),
    'esb-video': ('services/esb-video/build.py', ['services/esb-video/build/unit/w1700k-esb-videod']),
    'droneid':   ('services/droneid/build.py',   ['services/droneid/build/unit/w1700k-droneidd']),
    'hub':       ('services/hub/build.py',       ['services/hub/build/unit/w1700k-hubd',
                                                  'services/hub/build/unit/w1700k-sdrd']),
    'netd':      ('services/netd/build.py',      ['services/netd/build/unit/w1700k-netd']),
    'mesh':      ('services/mesh/build.py',      ['services/mesh/build/unit/w1700k-meshd']),
    'ddc':       ('services/ddc/build.py',       ['services/ddc/build/unit/w1700k-ddcd']),
    'fpv':       ('services/fpv/build.py',       ['services/fpv/build/unit/w1700k-fpvd']),
    'wfb':       ('services/wfb/build.py',       ['services/wfb/build/unit/w1700k-wfbd']),
    'auracast':  ('services/auracast/build.py',  ['services/auracast/build/unit/w1700k-auracastd']),
    'tap':       ('services/tap/build.py',       ['services/tap/build/unit/w1700k-tapd']),
    'ism':       ('services/ism/build.py',       ['services/ism/build/unit/w1700k-ismd']),
}
TX_SERVICES = {
    'tx':        ('services/tx/build.py',        ['services/tx/build/unit/w1700k-txd']),
}
SERVICES = {**RX_SERVICES, **TX_SERVICES}

OVERLAY_SCRIPTS = (
    'w1700k-auracast', 'w1700k-ddc', 'w1700k-dhcp', 'w1700k-droneid', 'w1700k-efr32', 'w1700k-elrs',
    'w1700k-esb', 'w1700k-esb-video', 'w1700k-fpv', 'w1700k-gps', 'w1700k-gpsview', 'w1700k-hub',
    'w1700k-ism', 'w1700k-keyslot', 'w1700k-mesh', 'w1700k-mesh-slice', 'w1700k-network', 'w1700k-radar', 'w1700k-sdr',
    'w1700k-sigwatch', 'w1700k-sniffer', 'w1700k-spectrum', 'w1700k-tap', 'w1700k-wfb',
)
TX_OVERLAY_SCRIPTS = ('w1700k-tx',)

OVERLAY_CONFS = (
    'auracast.conf', 'ddc.conf', 'droneid.conf', 'elrs.conf', 'esb.conf', 'esb-video.conf',
    'fpv.conf', 'gpsview.conf', 'hub.conf', 'ism.conf', 'mesh.conf', 'radar.conf', 'sdr.conf',
    'sigwatch.conf', 'spectrum.conf', 'tap.conf', 'wfb.conf',
)
TX_OVERLAY_CONFS = ('tx.conf',)
TX_INITTAB_LINE = '::respawn:/usr/sbin/w1700k-tx run'


def default_key_path():
    env_key = os.environ.get('W1700K_SSH_KEY')
    if env_key:
        return Path(env_key)
    for candidate in (ROOT / '.ssh/id_ed25519', ROOT.parent / '.ssh/id_ed25519'):
        if candidate.is_file():
            return candidate
    return ROOT / '.ssh/id_ed25519'


def find_squashfs_tool(scratch, name):
    """Locate `mksquashfs` or `unsquashfs`: scratch/sqtools -> Buildroot host/bin -> PATH."""
    candidates = [
        Path(scratch) / 'sqtools' / name,
        ROOT / 'platform/build/buildroot/host/bin' / name,
    ]
    for path in candidates:
        if path.is_file():
            return path
    found = shutil.which(name)
    if found:
        return Path(found)
    raise SystemExit(
        f'Missing required SquashFS tool "{name}" '
        f'(checked {Path(scratch) / "sqtools"}, Buildroot host/bin, and PATH)'
    )


def _normalize_sq_member(raw_path):
    # Strip trailing symlink target ("a -> b") and leading squashfs-root/ prefix
    path = raw_path.split(' -> ', 1)[0].strip()
    if path.startswith('squashfs-root/'):
        return path[len('squashfs-root/'):]
    if path == 'squashfs-root':
        return ''
    return path.lstrip('./')


def verify_squashfs_ownership(unsq, img):
    """Gate #1: verify 100% of SquashFS entries are owned by root/root and Dropbear SSH paths have safe modes."""
    listing = subprocess.check_output(
        [str(unsq), '-ll', str(img)],
        text=True,
        encoding='utf-8',
        errors='replace',
    )
    entries = 0
    bad_own = []
    bad_ssh_modes = []
    for line in listing.splitlines():
        m = MODE_LINE_RE.match(line)
        member = None
        if m:
            ftype, perms, owner, raw_path = m.group(1), m.group(2), m.group(3), m.group(4)
            member = _normalize_sq_member(raw_path)
        else:
            mf = MODE_LINE_FALLBACK_RE.match(line)
            if not mf:
                continue
            ftype, perms, owner = mf.group(1), mf.group(2), mf.group(3)
        entries += 1
        if owner != 'root/root':
            bad_own.append(line)
        if member in ('root', 'root/.ssh'):
            # Dropbear refuses pubkey auth if /root or /root/.ssh is symlinked or group/world-writable
            if ftype != 'd' or perms[4] == 'w' or perms[7] == 'w':
                bad_ssh_modes.append(line)
        elif member == 'root/.ssh/authorized_keys':
            # Dropbear requires regular file with zero group/other permission bits (e.g. 0600/0400)
            if ftype != '-' or perms[3:9] != '------':
                bad_ssh_modes.append(line)
    if entries == 0:
        raise SystemExit(f'SAFETY ABORT: unsquashfs -ll produced zero parseable entries for {img}')
    if bad_own:
        raise SystemExit(f'SAFETY ABORT: non-root files in SquashFS: {bad_own[:5]}')
    if bad_ssh_modes:
        raise SystemExit(f'SAFETY ABORT: unsafe Dropbear SSH path mode/type in SquashFS: {bad_ssh_modes[:5]}')
    return entries


def _assert_no_symlink_components(base_dir, rel_path):
    """Reject any symlink along `base_dir / rel_path` (including parent dirs and final file)."""
    cur = Path(base_dir)
    for part in Path(rel_path).parts:
        cur = cur / part
        if cur.is_symlink():
            raise SystemExit(f'SAFETY ABORT: symlink component forbidden at {cur}')
    if not cur.is_file():
        raise SystemExit(f'SAFETY ABORT: required regular file missing: {cur}')
    return cur


def extract_squashfs_provision_hashes(unsq, img):
    """Extract provisioned files from SquashFS `img` and return `{rel_path: sha256_hex}` (fail-closed)."""
    hashes = {}
    with tempfile.TemporaryDirectory(prefix='w1700k-verify-') as td:
        extract_dir = Path(td) / 'root'
        members = [rel for rel, _, _ in PROVISIONED_FILES]
        subprocess.check_call(
            [str(unsq), '-no-xattrs', '-quiet', '-no-progress', '-d', str(extract_dir), str(img), *members],
            stdout=subprocess.DEVNULL,
        )
        for rel, _, _ in PROVISIONED_FILES:
            extracted = _assert_no_symlink_components(extract_dir, rel)
            hashes[rel] = hashlib.sha256(extracted.read_bytes()).hexdigest()
    return hashes


def verify_squashfs_provisioned(unsq, img, prov):
    """Gate #2: verify provisioned credentials inside SquashFS match backups byte-for-byte."""
    backup_hashes = {}
    for rel, prov_name, _ in PROVISIONED_FILES:
        backup = Path(prov) / prov_name
        if backup.is_symlink() or not backup.is_file():
            raise SystemExit(f'SAFETY ABORT: missing provisioned backup {backup}')
        backup_hashes[rel] = hashlib.sha256(backup.read_bytes()).hexdigest()
    img_hashes = extract_squashfs_provision_hashes(unsq, img)
    for rel, prov_name, _ in PROVISIONED_FILES:
        if img_hashes.get(rel) != backup_hashes[rel]:
            raise SystemExit(f'SAFETY ABORT: {rel} inside SquashFS differs from provisioned backup {Path(prov) / prov_name}')
    return img_hashes


def parse_kv_status(text):
    """Parse `key=value` status lines (e.g. `system-update status`) into a dict."""
    out = {}
    for line in (text or '').splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            out[k.strip()] = v.strip()
    return out


def parse_remote_sha256sum(text):
    """Parse BusyBox/coreutils `sha256sum` output into `{path: sha256_hex}`."""
    out = {}
    for line in (text or '').splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and len(parts[0]) == 64 and all(c in '0123456789abcdefABCDEF' for c in parts[0]):
            path_tok = parts[1].lstrip('*').strip()
            out[path_tok] = parts[0].lower()
    return out


def verify_live_provision_match(ssh_client, ip, expected_hashes):
    """Gate #2b: verify live target unit's `/root/.ssh/authorized_keys` (preferring `/.lower/...`
    when present so an active paperclip keyslot entry in RAM overlay does not false-block) and
    `/etc/w1700k/network.conf` match the SquashFS image's baked-in digests before uploading/staging."""
    probe = (
        'auth=/root/.ssh/authorized_keys; '
        '[ -f /.lower/root/.ssh/authorized_keys ] && auth=/.lower/root/.ssh/authorized_keys; '
        'sha256sum "$auth" /etc/w1700k/network.conf'
    )
    rc, out, err = ssh_run(ssh_client, probe)
    if rc != 0:
        raise SystemExit(
            f'SAFETY ABORT: failed to read live provisioned file hashes on {ip} (rc={rc}): '
            f'{(err or out).strip()}'
        )
    live_hashes = parse_remote_sha256sum(out)
    mismatches = []
    for rel, _, _ in PROVISIONED_FILES:
        abs_path = f'/{rel.lstrip("/")}'
        want = expected_hashes.get(rel)
        if rel == 'root/.ssh/authorized_keys':
            got = live_hashes.get('/.lower/root/.ssh/authorized_keys') or live_hashes.get('/root/.ssh/authorized_keys')
        else:
            got = live_hashes.get(abs_path)
        if not want or not got or got != want:
            mismatches.append(f'{abs_path} (live={got or "missing"}, image={want or "missing"})')
    if mismatches:
        raise SystemExit(
            f'SAFETY ABORT: refusing to stage mismatched provisioned file(s) onto {ip}: '
            + '; '.join(mismatches)
            + ' (use per-unit --scratch or pass --allow-provision-change if intentional)'
        )
    return live_hashes


def verify_squashfs_image(unsq, img, prov):
    """Enforce Gates #1 (ownership), #2 (provisioned backups), and #3 (size limit) on `img`."""
    data = Path(img).read_bytes()
    if len(data) > ROOTFS_LIMIT:
        raise SystemExit(f'SAFETY ABORT: rootfs {len(data):,} B exceeds {ROOTFS_LIMIT:,} B limit!')
    verify_squashfs_ownership(unsq, img)
    verify_squashfs_provisioned(unsq, img, prov)
    return data, hashlib.sha256(data).hexdigest()


def build_firmware(with_tx=False):
    out_dir = ROOT / 'firmware/build'
    tx_flag = '--with-tx' if with_tx else '--without-tx'
    print(f'==> Building firmware (WM/DSP/WA/patch, {tx_flag})...')
    subprocess.check_call(
        [sys.executable, str(ROOT / 'firmware/build.py'), '--out', str(out_dir), tx_flag],
        cwd=str(ROOT),
    )


def build_led():
    sdr_dir = ROOT / 'kernel/w1700k_sdr'
    out = sdr_dir / 'build/w1700k-led'
    print('==> Building led (w1700k-led, stripped ARM64)...')
    compiler, extra = cbuild.cross_compiler(
        ROOT / 'platform/build/buildroot/host/bin/aarch64-buildroot-linux-musl-',
        unit_cflags=('-mcpu=cortex-a53',),
    )
    flags = [
        '-std=c11', '-Os', '-ffunction-sections', '-fdata-sections',
        '-Wall', '-Wextra', '-Werror',
        *extra,
        f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "include"}',
    ]
    cbuild.program(
        compiler,
        flags,
        [sdr_dir / 'ledd.c'],
        out,
        libs=['-lpthread', '-lm'],
        ldflags=['-static', '-Wl,--gc-sections', '-s'],
        objdir=sdr_dir / 'build/obj-led',
    )
    print(f'    {out.name}: {out.stat().st_size:,} B')
    return out


def pack_led(unit_dir):
    src = ROOT / 'kernel/w1700k_sdr/build/w1700k-led'
    if not src.is_file():
        return
    dst = unit_dir / 'usr/sbin/w1700k-led'
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    dst.chmod(0o755)


def pack_firmware(unit_dir):
    fw_dir = ROOT / 'firmware/build'
    meta_path = fw_dir / 'firmware.json'
    if not meta_path.is_file():
        return
    described = json.loads(meta_path.read_text(encoding='utf-8'))
    rom = described['rom']
    dst_dir = unit_dir / 'usr/share/w1700k/firmware'
    dst_dir.mkdir(parents=True, exist_ok=True)
    lines = []
    expected_bins = set()
    for entry in described['containers']:
        name = entry['file']
        if not isinstance(name, str) or Path(name).name != name or name in ('', '.', '..'):
            raise SystemExit(f'SAFETY ABORT: unsafe firmware filename {name!r} in firmware.json')
        src = fw_dir / name
        data = src.read_bytes()
        if len(data) != entry['size'] or hashlib.sha256(data).hexdigest() != entry['sha256']:
            raise SystemExit(f'SAFETY ABORT: {src} does not match firmware.json; re-run build firmware')
        dst = dst_dir / name
        dst.write_bytes(data)
        dst.chmod(0o644)
        expected_bins.add(name)
        lines.append(' '.join([entry['role'], name, entry['sha256'], *entry.get('flags', [])]))
    for stale in dst_dir.glob('*.bin'):
        if stale.name not in expected_bins:
            stale.unlink(missing_ok=True)
    manifest = (
        '# Generated from firmware.json by tools/sandbox_deploy.py; read by w1700k-sniffer load.\n'
        f'SCHEMA={described["schema"]}\n'
        f'ROM_BASE={rom["base"]:#010x}\n'
        f'ROM_SIZE={rom["size"]}\n'
        f"ROM_SHA256='{' '.join(rom['sha256'])}'\n"
        "IMAGES='" + '\n'.join(lines) + "'\n"
    )
    (dst_dir / 'manifest').write_text(manifest, encoding='utf-8', newline='\n')
    (dst_dir / 'manifest').chmod(0o644)
    shutil.copy2(meta_path, dst_dir / 'firmware.json')
    (dst_dir / 'firmware.json').chmod(0o644)


def _resolve_deploy_selection(
    packages=None,
    exclude_packages=None,
    profile=None,
    with_tx=False,
    explicit_with_tx=False,
    explicit_without_tx=False,
    require_implemented=True,
):
    """Resolve optional package selection flags for build/pack/push."""
    if not packages and not exclude_packages and not profile:
        return None, None, None
    mf = pkg_manager.load_manifest()
    tx_arg = True if explicit_with_tx else (False if explicit_without_tx else None)
    try:
        selection = pkg_manager.resolve_selection(
            selected_ids=packages,
            profile=profile,
            exclude_ids=exclude_packages,
            manifest=mf,
            with_tx=tx_arg,
        )
        budget = pkg_manager.estimate_squashfs_budget(selection.resolved, built_dir=ROOT, manifest=mf)
    except pkg_manager.PackageError as exc:
        raise SystemExit(f'Package selection error: {exc}') from exc
    if not selection.ok:
        raise SystemExit('Package selection conflicts: ' + '; '.join(selection.conflicts))
    if selection.requires_tx and not with_tx:
        raise SystemExit('Service "tx" requires --with-tx (default builds are receive-only).')
    if require_implemented:
        planned = [pid for pid in selection.resolved if not mf.packages[pid].is_implemented]
        if planned:
            raise SystemExit('Cannot build/pack planned (not yet implemented) package(s): ' + ', '.join(planned))
    for warn in selection.warnings:
        print(f'WARNING: {warn}', file=sys.stderr)
    return mf, selection, budget


def cmd_build(
    names,
    with_tx=False,
    *,
    packages=None,
    exclude_packages=None,
    profile=None,
    explicit_with_tx=False,
    explicit_without_tx=False,
):
    active = SERVICES if with_tx else RX_SERVICES
    mf, selection, _ = _resolve_deploy_selection(
        packages=packages,
        exclude_packages=exclude_packages,
        profile=profile,
        with_tx=with_tx,
        explicit_with_tx=explicit_with_tx,
        explicit_without_tx=explicit_without_tx,
        require_implemented=True,
    )
    effective_tx = ('tx' in selection.resolved) if selection is not None else with_tx
    if selection is not None:
        sel_targets = [t for t in pkg_manager.selected_build_targets(selection.resolved, mf) if t in SERVICES]
        if names:
            targets = list(names)
            for t in sel_targets:
                if t not in targets:
                    targets.append(t)
        else:
            targets = (
                (['firmware'] if (ROOT / 'firmware/build.py').is_file() else [])
                + (['led'] if (ROOT / 'kernel/w1700k_sdr/ledd.c').is_file() else [])
                + sel_targets
            )
    else:
        default_targets = (
            (['firmware'] if (ROOT / 'firmware/build.py').is_file() else [])
            + (['led'] if (ROOT / 'kernel/w1700k_sdr/ledd.c').is_file() else [])
            + [k for k in active if (ROOT / active[k][0]).is_file()]
        )
        targets = names or default_targets
    valid_choices = ['firmware', 'led', *SERVICES]
    for name in targets:
        if name == 'firmware':
            build_firmware(with_tx=effective_tx)
            continue
        if name == 'led':
            build_led()
            continue
        if name not in SERVICES:
            raise SystemExit(f'Unknown target "{name}". Choices: {", ".join(valid_choices)}')
        if name in TX_SERVICES and not effective_tx:
            raise SystemExit('Service "tx" requires --with-tx (default builds are receive-only).')
        script, bins = SERVICES[name]
        print(f'==> Building {name} (unit)...')
        env = os.environ.copy()
        env['LDFLAGS'] = (env.get('LDFLAGS', '') + ' -Wl,--gc-sections -s').strip()
        subprocess.check_call([sys.executable, str(ROOT / script), 'unit'], cwd=str(ROOT), env=env)
        for b in bins:
            p = ROOT / b
            print(f'    {p.name}: {p.stat().st_size:,} B')


def _is_case_sensitive(directory):
    with tempfile.TemporaryDirectory(prefix='w1700k-case-', dir=directory) as td:
        probe = Path(td) / 'w1700k_case_probe'
        probe.write_bytes(b'1')
        return not (Path(td) / 'W1700K_CASE_PROBE').exists()


def _drain_channel(ch):
    """Drain both stdout and stderr from a Paramiko channel until EOF without window deadlock."""
    out_chunks = []
    err_chunks = []
    while True:
        progressed = False
        if ch.recv_ready():
            chunk = ch.recv(4096)
            if chunk:
                out_chunks.append(chunk)
                progressed = True
        if ch.recv_stderr_ready():
            chunk = ch.recv_stderr(4096)
            if chunk:
                err_chunks.append(chunk)
                progressed = True
        if not progressed:
            if ch.exit_status_ready():
                break
            time.sleep(0.01)
    while ch.recv_ready():
        chunk = ch.recv(4096)
        if not chunk:
            break
        out_chunks.append(chunk)
    while ch.recv_stderr_ready():
        chunk = ch.recv_stderr(4096)
        if not chunk:
            break
        err_chunks.append(chunk)
    rc = ch.recv_exit_status()
    return rc, b''.join(out_chunks).decode(errors='replace'), b''.join(err_chunks).decode(errors='replace')


def cmd_pack(
    scratch,
    with_tx=False,
    *,
    packages=None,
    exclude_packages=None,
    profile=None,
    prune_unselected=False,
    explicit_with_tx=False,
    explicit_without_tx=False,
):
    if os.name != 'posix':
        raise SystemExit(
            'SAFETY ABORT: SquashFS packing requires POSIX (Windows NTFS cannot preserve Linux modes/symlinks); '
            'run under WSL or a Linux container.'
        )
    scratch = Path(scratch)
    sq = find_squashfs_tool(scratch, 'mksquashfs')
    unsq = find_squashfs_tool(scratch, 'unsquashfs')
    unit_dir = scratch / 'rootfs_new_unit'
    prov = scratch / 'provision'
    out = prov / 'rootfs-10.77.0.1.squashfs'

    mf, selection, budget = _resolve_deploy_selection(
        packages=packages,
        exclude_packages=exclude_packages,
        profile=profile,
        with_tx=with_tx,
        explicit_with_tx=explicit_with_tx,
        explicit_without_tx=explicit_without_tx,
        require_implemented=True,
    )
    if selection is None and prune_unselected:
        mf = pkg_manager.load_manifest()
        selection = pkg_manager.resolve_selection(
            with_tx=True if with_tx else False,
            manifest=mf,
        )
        budget = pkg_manager.estimate_squashfs_budget(selection.resolved, built_dir=ROOT, manifest=mf)

    for req in (unit_dir, prov / 'authorized_keys', prov / 'network.conf'):
        if not req.exists():
            raise SystemExit(f'Missing required sandbox asset: {req}')
    if sys.platform == 'darwin' and not _is_case_sensitive(unit_dir):
        raise SystemExit(
            'SAFETY ABORT: cannot pack Linux rootfs on case-insensitive macOS APFS; '
            'use a case-sensitive volume or Linux container.'
        )

    # Copy built radio firmware set (if firmware/build/firmware.json exists)
    pack_firmware(unit_dir)
    # Copy built stripped w1700k-led daemon (if kernel/w1700k_sdr/build/w1700k-led exists)
    pack_led(unit_dir)

    effective_tx = ('tx' in selection.resolved) if selection is not None else with_tx

    ov = ROOT / 'platform/rootfs/overlay'
    if selection is None:
        # Copy all built unit binaries that exist (respecting --with-tx / --without-tx)
        active = SERVICES if effective_tx else RX_SERVICES
        for _, (_, bins) in active.items():
            for b in bins:
                src = ROOT / b
                if src.is_file():
                    dst = unit_dir / 'usr/sbin' / src.name
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                    dst.chmod(0o755)

        # Copy overlay scripts, configs, and inittab (never overwriting unit's network.conf / sniffer.conf / SSH keys)
        scripts = OVERLAY_SCRIPTS + (TX_OVERLAY_SCRIPTS if effective_tx else ())
        confs = OVERLAY_CONFS + (TX_OVERLAY_CONFS if effective_tx else ())
        for s in scripts:
            src = ov / 'usr/sbin' / s
            if src.is_file():
                dst = unit_dir / 'usr/sbin' / s
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                dst.chmod(0o755)
        for c in confs:
            src = ov / 'etc/w1700k' / c
            if src.is_file():
                dst = unit_dir / 'etc/w1700k' / c
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                dst.chmod(0o644)
    else:
        # Selective package mode: copy only binaries and overlay files for resolved packages
        for pid in selection.resolved:
            pkg = mf.packages[pid]
            for art in pkg.built_artifacts:
                src = ROOT / art
                if src.is_file():
                    dst = unit_dir / 'usr/sbin' / src.name
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                    dst.chmod(0o755)
            for rel in pkg.overlay_files:
                if rel in NEVER_OVERWRITE_OVERLAY or rel == 'etc/inittab':
                    continue
                dst = unit_dir / rel
                if rel in PRESERVE_IF_PRESENT_OVERLAY and dst.exists():
                    continue
                src = ov / rel
                if src.is_file():
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                    dst.chmod(0o755 if rel.startswith(('usr/sbin/', 'etc/init.d/')) else 0o644)

    inittab_lines = (ov / 'etc/inittab').read_text(encoding='utf-8').splitlines()
    if not effective_tx:
        inittab_lines = [ln for ln in inittab_lines if ln.strip() != TX_INITTAB_LINE]
        for stale in ('usr/sbin/w1700k-txd', 'usr/sbin/w1700k-tx', 'etc/w1700k/tx.conf'):
            (unit_dir / stale).unlink(missing_ok=True)
    if selection is not None and not prune_unselected:
        selected_set = set(selection.resolved)
        missing_inittab = set()
        for pkg in mf.packages.values():
            if pkg.required or pkg.id in selected_set:
                continue
            scripts_in_pkg = [p for p in pkg.overlay_files if p.startswith('usr/sbin/')]
            if scripts_in_pkg and not any((unit_dir / s).exists() for s in scripts_in_pkg):
                missing_inittab.update(e.strip() for e in pkg.inittab_entries)
        if missing_inittab:
            inittab_lines = [ln for ln in inittab_lines if ln.strip() not in missing_inittab]
    (unit_dir / 'etc').mkdir(parents=True, exist_ok=True)
    (unit_dir / 'etc/inittab').write_text('\n'.join(inittab_lines) + '\n', encoding='utf-8', newline='\n')

    if selection is not None:
        apply_res = pkg_manager.apply_rootfs_selection(
            unit_dir,
            selection.resolved,
            manifest=mf,
            prune_unselected=prune_unselected,
            profile=selection.profile,
            budget=budget,
        )
        for warn in apply_res.warnings:
            print(f'WARNING: {warn}', file=sys.stderr)
        print(
            f'PACKAGE SELECTION: {len(apply_res.installed_packages)} installed'
            + (f', {len(apply_res.removed_files)} pruned file(s)' if prune_unselected else ' (prune disabled)')
        )

    # Ensure provisioned unit credentials are intact in staging tree (no symlink components)
    for rel, prov_name, mode in PROVISIONED_FILES:
        stg = _assert_no_symlink_components(unit_dir, rel)
        if stg.read_bytes() != (prov / prov_name).read_bytes():
            raise SystemExit(f'SAFETY ABORT: {rel} differs from provisioned backup {prov / prov_name}')
        stg.chmod(mode)
    (unit_dir / 'root/.ssh').chmod(0o700)
    (unit_dir / 'root').chmod(0o700)

    # Pack with mandatory -all-root into a temporary image; only publish after all gates pass
    with tempfile.TemporaryDirectory(prefix='.pack-', dir=out.parent) as td:
        tmp_out = Path(td) / out.name
        subprocess.check_call([
            str(sq), str(unit_dir), str(tmp_out),
            '-comp', 'zstd', '-b', '131072', '-all-root', '-no-xattrs', '-noappend', '-quiet',
        ])
        data, sha = verify_squashfs_image(unsq, tmp_out, prov)
        tmp_out.replace(out)

    print(f'PACK OK: {out}')
    print(f'  size:   {len(data):,} / {ROOTFS_LIMIT:,} B ({100.0 * len(data) / ROOTFS_LIMIT:.1f}%, free {ROOTFS_LIMIT - len(data):,} B)')
    if len(data) > pkg_manager.ROLLBACK_SAFE_BYTES:
        print(
            f'  notice: size exceeds {pkg_manager.ROLLBACK_SAFE_BYTES:,} B W25N04LV automatic rollback threshold'
        )
    print(f'  sha256: {sha}')
    print('  owner:  100% root/root verified')
    return out, sha


def ssh_connect(ip, key_path, timeout=5):
    if paramiko is None:
        raise SystemExit('paramiko is required for SSH operations (run via `uv run tools/sandbox_deploy.py`)')
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    with tempfile.TemporaryDirectory(prefix='w1700k-ssh-') as td:
        os.chmod(td, 0o700)
        tmp_key = Path(td) / 'id'
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
        fd = os.open(tmp_key, flags, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(Path(key_path).read_bytes())
        c.connect(ip, username='root', key_filename=str(tmp_key), timeout=timeout)
    return c


def ssh_run(c, cmd):
    ch = c.get_transport().open_session()
    try:
        ch.exec_command(cmd)
        return _drain_channel(ch)
    finally:
        ch.close()


def cmd_push(scratch, ip, key_path, no_reboot=False, allow_provision_change=False):
    scratch = Path(scratch)
    prov = scratch / 'provision'
    img = prov / 'rootfs-10.77.0.1.squashfs'
    unsq = find_squashfs_tool(scratch, 'unsquashfs')
    if not img.is_file():
        raise SystemExit(f'Missing {img}; run `pack` first')

    # Re-verify Gates #1, #2, and #3 even if `push` is invoked standalone
    data, sha = verify_squashfs_image(unsq, img, prov)
    # Gate #2 already verified byte-for-byte equality between the SquashFS contents and `prov/` backups
    img_prov_hashes = {
        rel: hashlib.sha256((prov / backup).read_bytes()).hexdigest()
        for rel, backup, _mode in PROVISIONED_FILES
    }

    c = ssh_connect(ip, key_path)
    try:
        # Gate #2b: prevent flashing one unit's network.conf/authorized_keys onto a different unit
        if not allow_provision_change:
            verify_live_provision_match(c, ip, img_prov_hashes)

        rc, st, err_st = ssh_run(c, 'system-update status')
        if rc != 0:
            raise SystemExit(f'system-update status failed on {ip} (rc={rc}): {(err_st or st).strip()}')
        status = parse_kv_status(st)
        if status.get('running') == sha and not status.get('staged'):
            print(f'Unit {ip} is already running and confirmed on {sha}.')
            return

        # If a previous unconfirmed update is currently running, confirm it before staging over it.
        # (If a different unbooted image is staged, system-update stage replaces it cleanly.)
        staged_hash = status.get('staged', '')
        if staged_hash and staged_hash == status.get('running'):
            print('Confirming currently running update before staging next...')
            rc_c, out_c, err_c = ssh_run(c, 'system-update confirm')
            if rc_c != 0:
                raise SystemExit(f'confirm failed: {out_c}{err_c}')
        elif staged_hash:
            print(f'Replacing previously staged (unbooted) update {staged_hash[:12]}...')

        print(f'Uploading {len(data):,} B to {ip}:/work/system-update.squashfs ...')
        ch = c.get_transport().open_session()
        try:
            ch.exec_command('mkdir -p /work && cat > /work/system-update.squashfs && sha256sum /work/system-update.squashfs')
            mv = memoryview(data)
            for off in range(0, len(data), 65536):
                ch.sendall(mv[off:off + 65536])
            ch.shutdown_write()
            rc, out, err = _drain_channel(ch)
        finally:
            ch.close()
        tokens = out.strip().split()
        if rc != 0 or not tokens or tokens[0] != sha:
            raise SystemExit(f'Upload checksum mismatch (rc={rc}): {out}{err}')

        print('Staging with --no-rollback ...')
        rc, out, err = ssh_run(
            c,
            f'system-update stage --no-rollback /work/system-update.squashfs {sha} '
            '&& rm -f /work/system-update.squashfs',
        )
        if rc != 0:
            raise SystemExit(f'Stage failed (rc={rc}):\n{out}{err}')
        print(out.strip())

        if no_reboot:
            print('Staged (skipping reboot due to --no-reboot).')
            return

        rc_bid, pre_bid_out, _ = ssh_run(c, 'cat /proc/sys/kernel/random/boot_id')
        pre_boot_id = pre_bid_out.strip() if rc_bid == 0 else ''

        print('Rebooting unit and waiting for SSH reconnect...')
        try:
            rc_r, out_r, err_r = ssh_run(c, 'sync && (sleep 1; reboot) >/dev/null 2>&1 </dev/null &')
            if rc_r not in (0, -1, 255):
                raise SystemExit(f'Reboot command failed (rc={rc_r}): {out_r}{err_r}')
        except (EOFError, OSError):
            pass
        except Exception as exc:
            if paramiko is not None and isinstance(exc, paramiko.SSHException):
                pass
            else:
                raise
    finally:
        c.close()

    time.sleep(20)
    for attempt in range(25):
        try:
            c2 = ssh_connect(ip, key_path, timeout=4)
            try:
                if pre_boot_id:
                    rc_b, cur_bid_out, _ = ssh_run(c2, 'cat /proc/sys/kernel/random/boot_id')
                    if rc_b != 0 or cur_bid_out.strip() == pre_boot_id:
                        print(f'  waiting (attempt {attempt + 1}): kernel boot_id unchanged')
                        continue
                rc, st, _ = ssh_run(c2, 'system-update status')
                if rc == 0 and parse_kv_status(st).get('running') == sha:
                    rc_c, out_c, err_c = ssh_run(c2, 'system-update confirm && system-update status')
                    if rc_c != 0:
                        raise SystemExit(f'Post-reboot confirm failed: {out_c}{err_c}')
                    print(f'DEPLOYED & CONFIRMED: {ip} running {sha}')
                    return
                print(f'  waiting (attempt {attempt + 1}): running hash not yet updated')
            finally:
                c2.close()
        except Exception as e:
            print(f'  waiting for reboot (attempt {attempt + 1}): {e}')
        time.sleep(3)
    raise SystemExit('Timed out waiting for unit to come back after reboot')


def cmd_packages(args, explicit_with_tx=False, explicit_without_tx=False):
    mf = pkg_manager.load_manifest()
    if args.pkg_cmd == 'list':
        pkgs = pkg_manager.list_packages(mf, include_planned=args.include_planned, category=args.category)
        if args.as_json:
            print(json.dumps({
                'packages': [p.to_dict() for p in pkgs],
                'profiles': [p.to_dict() for p in pkg_manager.list_profiles(mf)],
            }, indent=2))
        else:
            print(pkg_manager.format_packages_table(mf, include_planned=args.include_planned, category=args.category))
        return 0
    if args.pkg_cmd == 'budget':
        tx_arg = True if explicit_with_tx else (False if explicit_without_tx else None)
        try:
            selection = pkg_manager.resolve_selection(
                selected_ids=args.packages,
                profile=args.profile,
                exclude_ids=args.exclude_packages,
                manifest=mf,
                with_tx=tx_arg,
            )
            report = pkg_manager.estimate_squashfs_budget(
                selection.resolved,
                base_bytes=args.base_bytes,
                built_dir=args.built_dir or ROOT,
                manifest=mf,
            )
        except pkg_manager.PackageError as exc:
            raise SystemExit(f'Package budget error: {exc}') from exc
        if args.as_json:
            print(json.dumps({'selection': selection.to_dict(), 'budget': report.to_dict()}, indent=2))
        else:
            print(pkg_manager.format_budget_report(report, selection))
        if not selection.ok or not report.within_cap:
            raise SystemExit(2)
        return 0
    raise SystemExit(f'Unknown packages subcommand: {args.pkg_cmd}')


def main(argv=None):
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--scratch', type=Path, default=argparse.SUPPRESS)
    common.add_argument('--ip', default=argparse.SUPPRESS)
    common.add_argument('--key', type=Path, default=argparse.SUPPRESS)
    common.add_argument('--packages', action='append', default=argparse.SUPPRESS)
    common.add_argument('--exclude-packages', action='append', default=argparse.SUPPRESS)
    common.add_argument('--profile', default=argparse.SUPPRESS)
    common.add_argument('--prune-unselected', action='store_true', default=argparse.SUPPRESS)
    common.add_argument('--allow-provision-change', action='store_true', default=argparse.SUPPRESS)
    common.add_argument('--tui', action='store_true', default=argparse.SUPPRESS)
    common_tx = common.add_mutually_exclusive_group()
    common_tx.add_argument('--with-tx', action='store_true', default=argparse.SUPPRESS)
    common_tx.add_argument('--without-tx', action='store_true', default=argparse.SUPPRESS)

    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--scratch', type=Path, default=DEFAULT_SCRATCH)
    p.add_argument('--ip', default='10.77.0.1')
    p.add_argument('--key', type=Path, default=default_key_path())
    p.add_argument('--packages', action='append', default=None, metavar='PKG[,PKG...]',
                   help='Select specific service packages from services/manifest.json')
    p.add_argument('--exclude-packages', action='append', default=None, metavar='PKG[,PKG...]',
                   help='Exclude optional service packages from the selected set')
    p.add_argument('--profile', default=None, metavar='PROFILE',
                   help='Select a named package profile (minimal, default, counter-uas, ism-esb, rf-survey, fpv, audio, netops, full)')
    p.add_argument('--prune-unselected', action='store_true', default=False,
                   help='Prune unselected optional service binaries/scripts/inittab lines when packing')
    p.add_argument('--allow-provision-change', action='store_true', default=False,
                   help='Allow push even if live unit /etc/w1700k/network.conf or /root/.ssh/authorized_keys differ from image')
    p.add_argument('--tui', action='store_true', default=False,
                   help='Launch the interactive Textual TUI manager (tools/w1700k_tui.py)')
    tx_mode = p.add_mutually_exclusive_group()
    tx_mode.add_argument('--with-tx', action='store_true', default=False,
                         help='Include opt-in TX service (w1700k-txd / w1700k-tx); omitted by default')
    tx_mode.add_argument('--without-tx', action='store_true', default=False,
                         help='Build/pack receive-only image without TX (overrides W1700K_TX=1)')
    sub = p.add_subparsers(dest='cmd', required=False)

    pb = sub.add_parser('build', parents=[common], help='Cross-compile unit services')
    pb.add_argument('services', nargs='*')

    sub.add_parser('pack', parents=[common], help='Repack and verify -all-root SquashFS')

    pp = sub.add_parser('push', parents=[common], help='Upload, stage, reboot, and confirm over SSH')
    pp.add_argument('--no-reboot', action='store_true')

    pa = sub.add_parser('all', parents=[common], help='Build, pack, and push in one guarded flow')
    pa.add_argument('services', nargs='*')
    pa.add_argument('--no-reboot', action='store_true')

    ppkg = sub.add_parser('packages', parents=[common], help='Inspect declarative package catalog and SquashFS budgets')
    pkg_sub = ppkg.add_subparsers(dest='pkg_cmd', required=True)
    ppl = pkg_sub.add_parser('list', parents=[common], help='List available packages and built-in profiles')
    ppl.add_argument('--include-planned', action='store_true', help='Include planned roadmap packages')
    ppl.add_argument('--category', default=None, help='Filter packages by category')
    ppl.add_argument('--json', action='store_true', dest='as_json', help='Emit JSON')

    ppb = pkg_sub.add_parser('budget', parents=[common], help='Compute SquashFS size budget for a package selection')
    ppb.add_argument('--built-dir', type=Path, default=None, help='Directory to scan for built unit binaries')
    ppb.add_argument('--base-bytes', type=int, default=None, help='Override base OS compressed bytes')
    ppb.add_argument('--json', action='store_true', dest='as_json', help='Emit JSON')

    args = p.parse_args(argv)
    if args.with_tx and args.without_tx:
        p.error('--with-tx and --without-tx cannot be used together')
    with_tx = True if args.with_tx else (False if args.without_tx else os.environ.get('W1700K_TX') == '1')
    if args.tui:
        tui_script = str(ROOT / 'tools/w1700k_tui.py')
        tab = 'build' if args.cmd == 'build' else 'ota'
        tui_args = [
            '--tab', tab,
            '--ota-method', 'sandbox',
            '--ip', args.ip,
            '--scratch', str(args.scratch),
            '--key', str(args.key),
        ]
        if args.cmd == 'build':
            tui_args += ['--mode', 'unit']
        if with_tx:
            tui_args.append('--with-tx')
        if args.profile:
            tui_args += ['--profile', args.profile]
        for pkg in (args.packages or ()):
            tui_args += ['--packages', pkg]
        for exc in (args.exclude_packages or ()):
            tui_args += ['--exclude-packages', exc]
        cmd = ['uv', 'run', tui_script, *tui_args] if shutil.which('uv') else [sys.executable, tui_script, *tui_args]
        rc = subprocess.run(cmd, cwd=ROOT).returncode
        if rc:
            raise SystemExit(rc)
        return
    if not args.cmd:
        p.error('the following arguments are required: cmd')
    pkg_kwargs = {
        'packages': args.packages,
        'exclude_packages': args.exclude_packages,
        'profile': args.profile,
        'explicit_with_tx': args.with_tx,
        'explicit_without_tx': args.without_tx,
    }
    if args.cmd == 'packages':
        cmd_packages(args, explicit_with_tx=args.with_tx, explicit_without_tx=args.without_tx)
    elif args.cmd == 'build':
        cmd_build(args.services, with_tx=with_tx, **pkg_kwargs)
    elif args.cmd == 'pack':
        cmd_pack(args.scratch, with_tx=with_tx, prune_unselected=args.prune_unselected, **pkg_kwargs)
    elif args.cmd == 'push':
        _resolve_deploy_selection(with_tx=with_tx, require_implemented=True, **pkg_kwargs)
        cmd_push(
            args.scratch, args.ip, args.key,
            no_reboot=args.no_reboot,
            allow_provision_change=args.allow_provision_change,
        )
    elif args.cmd == 'all':
        cmd_build(args.services, with_tx=with_tx, **pkg_kwargs)
        cmd_pack(args.scratch, with_tx=with_tx, prune_unselected=args.prune_unselected, **pkg_kwargs)
        cmd_push(
            args.scratch, args.ip, args.key,
            no_reboot=args.no_reboot,
            allow_provision_change=args.allow_provision_change,
        )


if __name__ == '__main__':
    main()
