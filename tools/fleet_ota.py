#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Zero-downtime sequential rolling Fleet OTA orchestrator for W1700K mesh clusters (T3-03).

Queries the cluster leader's /api/mesh/ota (or /api/mesh/state) endpoint, orders
all online paired nodes strictly **followers first, leader last** so wide-area RF
monitoring remains continuously online, and upgrades one unit at a time:
  1. Push & stage rootfs.squashfs via tools/sandbox_deploy.py (verified SHA-256)
  2. Reboot target unit and wait for SSH to return
  3. Mandatory zero-NAND post-reboot gate: run `/usr/sbin/verify-storage` and
     assert `W1700K_STORAGE_READY` with `erase_completed=0` and `program_completed=0`
     BEFORE any `system-update confirm`!
  4. Run `system-update confirm`
  5. Wait for upgraded node to rejoin cluster online before advancing to next node
  6. Abort immediately on ANY stage, verify-storage, confirm, or rejoin failure.

Zero SquashFS footprint (host-side tool only).
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
SANDBOX_DEPLOY = ROOT / 'tools/sandbox_deploy.py'
SANDBOX_IMAGE_REL = Path('provision/rootfs-10.77.0.1.squashfs')
IPV4_RE = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')


def _valid_ipv4(ip: str) -> bool:
    if not ip or not IPV4_RE.match(ip):
        return False
    parts = [int(p) for p in ip.split('.')]
    if any(p < 0 or p > 255 for p in parts):
        return False
    if parts[0] in (0, 224, 240) or parts[0] >= 224:
        return False
    return True


def _split_host_port(spec: str, default_port: int = 80) -> tuple[str, int]:
    spec = spec.strip()
    if spec.startswith('http://'):
        spec = spec[7:]
    elif spec.startswith('https://'):
        spec = spec[8:]
    spec = spec.split('/', 1)[0]
    if ':' in spec:
        host, pstr = spec.rsplit(':', 1)
        port = int(pstr)
        if not (1 <= port <= 65535):
            raise ValueError(f'invalid port: {port}')
        return host, port
    return spec, default_port


def http_get_json(host: str, port: int, path: str, timeout: float = 5.0) -> dict:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request('GET', path, headers={'Accept': 'application/json'})
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status != 200:
            raise RuntimeError(f'GET http://{host}:{port}{path} -> HTTP {resp.status}')
        return json.loads(raw.decode('utf-8'))
    finally:
        conn.close()


def build_rolling_order(state_or_ota: dict) -> list[dict]:
    """Return deterministic follower-first, leader-last upgrade plan from /api/mesh/ota or /api/mesh/state."""
    if isinstance(state_or_ota.get('order'), list):
        nodes = list(state_or_ota['order'])
    else:
        nodes = []
        leader_id = (state_or_ota.get('leader') or {}).get('node_id', '')
        self_n = state_or_ota.get('self')
        if isinstance(self_n, dict) and self_n.get('node_id'):
            nodes.append({
                'node_id': self_n['node_id'],
                'ip': self_n.get('ip', ''),
                'http_port': self_n.get('http_port', 80),
                'is_leader': bool(self_n.get('is_leader') or self_n['node_id'] == leader_id),
                'role': self_n.get('active_service', 'idle'),
            })
        for p in state_or_ota.get('peers') or []:
            if not isinstance(p, dict) or not p.get('paired') or not p.get('online'):
                continue
            nodes.append({
                'node_id': p['node_id'],
                'ip': p.get('ip', ''),
                'http_port': p.get('http_port', 80),
                'is_leader': bool(p.get('is_leader') or p['node_id'] == leader_id),
                'role': p.get('active_service', 'idle'),
            })

    # Enforce strict follower-first (is_leader=False), then node_id ascending; leader strictly last
    nodes.sort(key=lambda n: (1 if n.get('is_leader') else 0, str(n.get('node_id', ''))))
    out = []
    for idx, n in enumerate(nodes, start=1):
        entry = dict(n)
        entry['step'] = idx
        out.append(entry)
    return out


def fetch_fleet_plan(leader_spec: str, fetcher: Callable[[str, int, str], dict] = http_get_json) -> list[dict]:
    host, port = _split_host_port(leader_spec)
    try:
        data = fetcher(host, port, '/api/mesh/ota')
    except Exception:
        data = fetcher(host, port, '/api/mesh/state')
    plan = build_rolling_order(data)
    if not plan:
        raise RuntimeError('no online paired nodes found in cluster plan')
    return plan


def parse_verify_storage_ok(output: str) -> tuple[bool, str]:
    """Validate mandatory zero-NAND boot storage gate output (fail-closed)."""
    if 'W1700K_STORAGE_READY' not in output:
        return False, 'missing W1700K_STORAGE_READY'
    m_er = re.search(r'erase_completed\s*=\s*(\d+)', output)
    if not m_er:
        return False, 'missing erase_completed counter'
    if int(m_er.group(1)) != 0:
        return False, f'erase_completed={m_er.group(1)} != 0'
    m_pr = re.search(r'program_completed\s*=\s*(\d+)', output)
    if not m_pr:
        return False, 'missing program_completed counter'
    if int(m_pr.group(1)) != 0:
        return False, f'program_completed={m_pr.group(1)} != 0'
    return True, 'W1700K_STORAGE_READY (erase_completed=0, program_completed=0)'


def resolve_sandbox_scratch(image: Path | None, scratch: Path | None = None) -> tuple[Path, Path]:
    """Resolve (scratch_dir, image_path) compatible with tools/sandbox_deploy.py push."""
    if scratch is not None:
        sc = Path(scratch).resolve()
        img = sc / SANDBOX_IMAGE_REL
        if image is not None and Path(image).resolve() != img:
            raise ValueError(
                f'--image ({image}) must match <scratch>/{SANDBOX_IMAGE_REL} ({img}) for sandbox_deploy.py push'
            )
        return sc, img
    if image is None:
        raise ValueError('either --scratch or --image (<scratch>/provision/rootfs-10.77.0.1.squashfs) is required')
    img = Path(image).resolve()
    if img.name != SANDBOX_IMAGE_REL.name or img.parent.name != SANDBOX_IMAGE_REL.parent.name:
        raise ValueError(
            f'image path {img} is not a sandbox_deploy.py staging path '
            f'(<scratch>/{SANDBOX_IMAGE_REL}); pass --scratch <dir>'
        )
    return img.parent.parent, img


def build_sandbox_push_cmd(ip: str, scratch: Path, key: str | None = None) -> list[str]:
    """Build exact tools/sandbox_deploy.py push command using supported flags (--ip, --scratch, --no-reboot)."""
    if not _valid_ipv4(ip):
        raise ValueError(f'invalid target IPv4: {ip!r}')
    cmd = ['uv', 'run', str(SANDBOX_DEPLOY), 'push', '--ip', ip, '--scratch', str(scratch), '--no-reboot']
    if key:
        cmd += ['--key', key]
    return cmd


def _ssh_cmd(ip: str, key: str | None, remote_cmd: str, timeout: int = 20) -> subprocess.CompletedProcess:
    if not _valid_ipv4(ip):
        raise ValueError(f'invalid target IPv4: {ip!r}')
    cmd = [
        'ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5',
        '-o', 'StrictHostKeyChecking=accept-new',
    ]
    if key:
        cmd += ['-i', key]
    cmd += ['--', f'root@{ip}', remote_cmd]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def _default_stage_and_reboot(node: dict, image: Path, key: str | None) -> None:
    ip = node['ip']
    if not _valid_ipv4(ip):
        raise RuntimeError(f"node {node['node_id']} has invalid IP {ip!r}")
    scratch_override = node.get('_scratch')
    scratch_dir, img_path = resolve_sandbox_scratch(image, Path(scratch_override) if scratch_override else None)
    if not img_path.is_file():
        raise RuntimeError(f'image not found: {img_path}')

    raw = img_path.read_bytes()
    node['_expected_sha'] = hashlib.sha256(raw).hexdigest()
    node['_expected_size'] = len(raw)

    # Capture pre-reboot boot_id so post-reboot verification never races the shutting-down kernel
    r_bid = _ssh_cmd(ip, key, 'cat /proc/sys/kernel/random/boot_id', timeout=10)
    pre_boot_id = r_bid.stdout.strip()
    if r_bid.returncode != 0 or not pre_boot_id:
        raise RuntimeError(f"failed to read pre-reboot boot_id on {node['node_id']} ({ip})")
    node['_pre_boot_id'] = pre_boot_id

    cmd = build_sandbox_push_cmd(ip, scratch_dir, key)
    r = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"stage failed on {node['node_id']} ({ip}): {r.stderr.strip() or r.stdout.strip()}")

    r_reb = _ssh_cmd(ip, key, 'sync && (sleep 1; reboot) >/dev/null 2>&1 </dev/null &', timeout=10)
    if r_reb.returncode != 0:
        raise RuntimeError(f"reboot command failed on {node['node_id']} ({ip}): {r_reb.stderr.strip()}")


def _default_verify_storage(node: dict, key: str | None, timeout: int) -> tuple[bool, str]:
    ip = node['ip']
    pre_boot_id = node.get('_pre_boot_id')
    expected_sha = node.get('_expected_sha')
    expected_size = node.get('_expected_size')
    deadline = time.monotonic() + timeout
    last_err = 'unreachable'
    while time.monotonic() < deadline:
        try:
            r_bid = _ssh_cmd(ip, key, 'cat /proc/sys/kernel/random/boot_id', timeout=10)
            if r_bid.returncode != 0 or not r_bid.stdout.strip():
                last_err = r_bid.stderr.strip() or f'boot_id rc={r_bid.returncode}'
                time.sleep(3.0)
                continue
            cur_boot_id = r_bid.stdout.strip()
            if pre_boot_id and cur_boot_id == pre_boot_id:
                last_err = 'waiting for reboot (boot_id unchanged)'
                time.sleep(3.0)
                continue

            # Unit is now on a new kernel: enforce fail-closed verify-storage + BMT counters (no `|| true`)
            r = _ssh_cmd(
                ip, key,
                '/usr/sbin/verify-storage && cat /sys/kernel/sdr_bmt/counters',
                timeout=15,
            )
            if r.returncode != 0:
                return False, f'verify-storage/BMT check exited rc={r.returncode}: {r.stderr.strip() or r.stdout.strip()}'
            ok, msg = parse_verify_storage_ok(r.stdout)
            if not ok:
                return False, msg

            if expected_sha and expected_size:
                r_sha = _ssh_cmd(
                    ip, key,
                    f'head -c {int(expected_size)} /dev/ubi0_3 | sha256sum',
                    timeout=30,
                )
                tokens = r_sha.stdout.strip().split()
                if r_sha.returncode != 0 or not tokens or tokens[0] != expected_sha:
                    got = tokens[0] if tokens else (r_sha.stderr.strip() or f'rc={r_sha.returncode}')
                    return False, f'read-only /dev/ubi0_3 sha256 mismatch: expected {expected_sha}, got {got}'
            return True, msg
        except Exception as exc:
            last_err = str(exc)
        time.sleep(3.0)
    return False, f'timeout waiting for post-reboot verify-storage: {last_err}'


def _default_confirm(node: dict, key: str | None) -> None:
    r = _ssh_cmd(node['ip'], key, 'system-update confirm', timeout=20)
    if r.returncode != 0:
        raise RuntimeError(f"confirm failed on {node['node_id']}: {r.stderr.strip() or r.stdout.strip()}")


def _default_wait_rejoin(leader_spec: str, node: dict, timeout: int,
                         fetcher: Callable[[str, int, str], dict] = http_get_json) -> bool:
    host, port = _split_host_port(leader_spec)
    nid = node['node_id']
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            st = fetcher(host, port, '/api/mesh/state')
            if (st.get('self') or {}).get('node_id') == nid:
                return True
            for p in st.get('peers') or []:
                if p.get('node_id') == nid and p.get('paired') and p.get('online'):
                    return True
        except Exception:
            pass
        time.sleep(2.0)
    return False


def run_rolling_ota(
    plan: list[dict],
    leader_spec: str,
    image: Path | None,
    scratch: Path | None = None,
    key: str | None = None,
    dry_run: bool = False,
    skip_confirm: bool = False,
    timeout: int = 120,
    stage_fn: Callable[[dict, Path, str | None], None] = _default_stage_and_reboot,
    verify_fn: Callable[[dict, str | None, int], tuple[bool, str]] = _default_verify_storage,
    confirm_fn: Callable[[dict, str | None], None] = _default_confirm,
    rejoin_fn: Callable[[str, dict, int], bool] = _default_wait_rejoin,
) -> dict:
    """Execute sequential follower-first rolling OTA, aborting immediately on any failure."""
    ordered = build_rolling_order({'order': plan})
    report = {
        'ok': True,
        'dry_run': dry_run,
        'leader_last': bool(ordered[-1].get('is_leader')) if ordered else True,
        'completed': [],
        'aborted_node': None,
        'error': None,
        'order': ordered,
    }
    if dry_run:
        return report

    img_path: Path | None = Path(image) if image is not None else None
    if scratch is not None:
        try:
            _, img_path = resolve_sandbox_scratch(img_path, scratch)
        except ValueError as exc:
            report['ok'] = False
            report['error'] = str(exc)
            return report
    if img_path is None or not img_path.is_file():
        report['ok'] = False
        report['error'] = f'image not found: {img_path}'
        return report

    for node in ordered:
        nid = node['node_id']
        run_node = dict(node)
        if scratch is not None:
            run_node['_scratch'] = str(scratch)
        try:
            stage_fn(run_node, img_path, key)
            ok, msg = verify_fn(run_node, key, timeout)
            if not ok:
                raise RuntimeError(f'verify-storage gate failed on {nid}: {msg}')
            if not skip_confirm:
                confirm_fn(run_node, key)
            if not rejoin_fn(leader_spec, run_node, timeout):
                raise RuntimeError(f'node {nid} did not rejoin mesh within {timeout}s')
            report['completed'].append(nid)
        except Exception as exc:
            report['ok'] = False
            report['aborted_node'] = nid
            report['error'] = str(exc)
            return report
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--leader', default='10.77.0.1:80', help='Leader Hub host[:port] (default 10.77.0.1:80)')
    parser.add_argument('--scratch', type=Path, default=None, help='sandbox_deploy.py scratch dir (containing provision/rootfs-10.77.0.1.squashfs)')
    parser.add_argument('--image', type=Path, default=None, help='Path to <scratch>/provision/rootfs-10.77.0.1.squashfs')
    parser.add_argument('--key', default=None, help='SSH private key path')
    parser.add_argument('--dry-run', action='store_true', help='Print follower-first rolling plan and exit 0')
    parser.add_argument('--skip-confirm', action='store_true', help='Stage & verify without system-update confirm')
    parser.add_argument('--timeout', type=int, default=120, help='Per-node reboot/rejoin timeout seconds')
    args = parser.parse_args(argv)

    try:
        plan = fetch_fleet_plan(args.leader)
    except Exception as exc:
        print(json.dumps({'ok': False, 'error': str(exc)}))
        return 1

    res = run_rolling_ota(
        plan=plan,
        leader_spec=args.leader,
        image=args.image,
        scratch=args.scratch,
        key=args.key,
        dry_run=args.dry_run,
        skip_confirm=args.skip_confirm,
        timeout=args.timeout,
    )
    print(json.dumps(res, indent=2))
    return 0 if res['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
