#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "paramiko>=3.4",
# ]
# ///
"""Zero-downtime sequential rolling Fleet OTA orchestrator for W1700K mesh clusters (T3-03).

Queries the cluster leader's /api/mesh/ota (or /api/mesh/state) endpoint, orders
all online paired nodes strictly **followers first, leader last** so wide-area RF
monitoring remains continuously online, and upgrades one unit at a time:
  0. Mandatory fail-closed pre-stage credential gate (across ALL target nodes before
     staging node 1): extract `/etc/w1700k/network.conf` and `/root/.ssh/authorized_keys`
     from each node's target SquashFS via `unsquashfs` and assert exact SHA-256 match
     against that live unit's files (preventing heterogeneous `network.conf` overwrites!)
  1. Push & stage per-node rootfs.squashfs via tools/sandbox_deploy.py (verified SHA-256)
  2. Reboot target unit and wait for SSH + kernel `boot_id` change
  3. Mandatory zero-NAND post-reboot gate: run `/usr/sbin/verify-storage` and
     assert `W1700K_STORAGE_READY` with `erase_completed=0` and `program_completed=0`
     BEFORE any `system-update confirm`!
  4. Run `system-update confirm`
  5. Wait for upgraded node to rejoin cluster online before advancing to next node
  6. Abort immediately on ANY preflight, stage, verify-storage, confirm, or rejoin failure.

Per-node scratch/provision support for heterogeneous clusters:
  --node-scratch 10.77.0.2=/tmp/scratch-2 --node-scratch 10.77.0.1=/tmp/scratch-1
  --scratch '/tmp/w1700k-sandbox-scratch-{ip}'

Zero SquashFS footprint (host-side tool only).
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Callable

try:
    import paramiko
except ImportError:
    paramiko = None

ROOT = Path(__file__).resolve().parents[1]
SANDBOX_DEPLOY = ROOT / 'tools/sandbox_deploy.py'
SANDBOX_IMAGE_REL = Path('provision/rootfs-10.77.0.1.squashfs')
PROVISIONED_FILES = (
    ('root/.ssh/authorized_keys', '/root/.ssh/authorized_keys'),
    ('etc/w1700k/network.conf', '/etc/w1700k/network.conf'),
)
IPV4_RE = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')
SAFE_NODE_ID_RE = re.compile(r'^[A-Za-z0-9._-]{1,64}$')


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
        raw_nodes = list(state_or_ota['order'])
        nodes = []
        seen_ids: set[str] = set()
        seen_endpoints: set[tuple[str, int]] = set()
        for n in raw_nodes:
            if not isinstance(n, dict):
                continue
            if n.get('paired') is False or n.get('online') is False:
                continue
            nid = str(n.get('node_id', '')).strip()
            ip = str(n.get('ip', '')).strip()
            port = int(n.get('http_port', 80) or 80)
            ep = (ip, port)
            is_loopback = ip.startswith('127.') or ip == '::1'
            if nid and nid in seen_ids:
                continue
            if ip and not is_loopback and ep in seen_endpoints:
                continue
            if nid:
                seen_ids.add(nid)
            if ip and not is_loopback:
                seen_endpoints.add(ep)
            nodes.append(n)
    else:
        nodes = []
        leader_id = (state_or_ota.get('leader') or {}).get('node_id', '')
        self_n = state_or_ota.get('self')
        seen_ids = set()
        seen_endpoints = set()
        if isinstance(self_n, dict) and self_n.get('node_id'):
            nid = str(self_n['node_id']).strip()
            ip = str(self_n.get('ip', '')).strip()
            port = int(self_n.get('http_port', 80) or 80)
            is_loopback = ip.startswith('127.') or ip == '::1'
            seen_ids.add(nid)
            if ip and not is_loopback:
                seen_endpoints.add((ip, port))
            nodes.append({
                'node_id': nid,
                'ip': ip,
                'http_port': port,
                'is_leader': bool(self_n.get('is_leader') or nid == leader_id),
                'role': self_n.get('active_service', 'idle'),
            })
        for p in state_or_ota.get('peers') or []:
            if not isinstance(p, dict) or not p.get('paired') or not p.get('online'):
                continue
            nid = str(p.get('node_id', '')).strip()
            ip = str(p.get('ip', '')).strip()
            port = int(p.get('http_port', 80) or 80)
            is_loopback = ip.startswith('127.') or ip == '::1'
            if not nid or nid in seen_ids or (ip and not is_loopback and (ip, port) in seen_endpoints):
                continue
            seen_ids.add(nid)
            if ip and not is_loopback:
                seen_endpoints.add((ip, port))
            nodes.append({
                'node_id': nid,
                'ip': ip,
                'http_port': port,
                'is_leader': bool(p.get('is_leader') or nid == leader_id),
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


STEADY_STORAGE_CMD = (
    'set -e; '
    'grep -Eq " /\\.lower squashfs ro[, ]" /proc/mounts; '
    'if grep -Eq "^/dev/ubiblock0_3 /\\.lower " /proc/mounts; then '
    '  [ "$(cat /sys/class/ubi/ubi0/ro_mode)" = 1 ]; '
    'fi; '
    'if grep -Eq " /durable " /proc/mounts; then '
    '  echo "W1700K_STEADY_STORAGE_FAILED: /durable is mounted" >&2; exit 1; '
    'fi; '
    'for node in /sys/class/mtd/mtd[0-9]*; do '
    '  case $node in *ro) continue ;; esac; '
    '  [ -r "$node/name" ] && [ "$(cat "$node/name")" = durable ] || continue; '
    '  dm=${node##*mtd}; '
    '  for ubi in /sys/class/ubi/ubi[0-9]*; do '
    '    [ -r "$ubi/mtd_num" ] || continue; '
    '    [ "$(cat "$ubi/mtd_num")" != "$dm" ]; '
    '  done; '
    'done; '
    'cat /sys/kernel/sdr_bmt/counters; '
    'echo W1700K_STEADY_STORAGE_OK'
)


def parse_steady_storage_ok(output: str) -> tuple[bool, str]:
    """Validate steady-state storage health on an un-rebooted already-confirmed node (fail-closed).

    Unlike fresh-boot `verify-storage`, `erase_completed` and `program_completed` may be >0
    from earlier `/durable` UBIFS mounts during `system-update status`/`confirm`, but `/.lower`
    must be ro SquashFS, `ubi0` read-only, `/durable` detached, `markbad_completed=0`, and
    `remap_publications=0`.
    """
    if 'W1700K_STEADY_STORAGE_OK' not in output:
        return False, 'missing W1700K_STEADY_STORAGE_OK'
    m_mb = re.search(r'markbad_completed\s*=\s*(\d+)', output)
    if not m_mb:
        return False, 'missing markbad_completed counter'
    if int(m_mb.group(1)) != 0:
        return False, f'markbad_completed={m_mb.group(1)} != 0'
    m_rm = re.search(r'remap_publications\s*=\s*(\d+)', output)
    if not m_rm:
        return False, 'missing remap_publications counter'
    if int(m_rm.group(1)) != 0:
        return False, f'remap_publications={m_rm.group(1)} != 0'
    return True, 'W1700K_STEADY_STORAGE_OK (ro rootfs, durable detached, markbad=0, remap=0)'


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


def parse_node_scratch_specs(specs: list[str] | None) -> dict[str, Path]:
    """Parse repeatable `--node-scratch NODE_OR_IP=DIR` arguments into a mapping."""
    mapping: dict[str, Path] = {}
    for raw in specs or ():
        if '=' not in raw:
            raise ValueError(f'invalid --node-scratch {raw!r}: expected <ip_or_node_id>=<scratch_dir>')
        key_part, dir_part = raw.split('=', 1)
        key_part = key_part.strip()
        dir_part = dir_part.strip()
        if not key_part or not dir_part:
            raise ValueError(f'invalid --node-scratch {raw!r}: both key and scratch dir must be non-empty')
        if not (_valid_ipv4(key_part) or SAFE_NODE_ID_RE.match(key_part)):
            raise ValueError(f'invalid --node-scratch key {key_part!r}')
        mapping[key_part] = Path(dir_part)
    return mapping


def _expand_node_template(path: Path | None, node: dict) -> Path | None:
    if path is None:
        return None
    raw = str(path)
    if '{ip}' not in raw and '{node_id}' not in raw:
        return path
    ip = str(node.get('ip', '')).strip()
    nid = str(node.get('node_id', '')).strip()
    if '{ip}' in raw and not _valid_ipv4(ip):
        raise ValueError(f'node {nid!r} has invalid IP {ip!r} for {{ip}} template')
    if '{node_id}' in raw and (not SAFE_NODE_ID_RE.match(nid) or '..' in nid):
        raise ValueError(f'node has unsafe node_id {nid!r} for {{node_id}} template')
    return Path(raw.replace('{ip}', ip).replace('{node_id}', nid))


def resolve_node_sandbox_scratch(
    node: dict,
    image: Path | None,
    scratch: Path | None = None,
    node_scratches: dict[str, Path] | None = None,
) -> tuple[Path, Path]:
    """Resolve per-node `(scratch_dir, image_path)` supporting `--node-scratch`, `{ip}`/`{node_id}`
    templates, per-node subdirectories (`<scratch>/<ip>` or `<scratch>/<node_id>`), or single scratch."""
    ip = str(node.get('ip', '')).strip()
    nid = str(node.get('node_id', '')).strip()

    if node_scratches:
        override = node_scratches.get(ip) or node_scratches.get(nid)
        if override is not None:
            return resolve_sandbox_scratch(None, override)

    if scratch is not None:
        expanded_sc = _expand_node_template(scratch, node)
        expanded_img = _expand_node_template(image, node)
        # If scratch was a static base directory containing per-node subdirs (<scratch>/<ip> or <node_id>),
        # prefer the node-specific subdir automatically when it holds a staged image.
        if expanded_sc == scratch and expanded_sc is not None:
            for candidate_key in (ip, nid):
                if candidate_key and SAFE_NODE_ID_RE.match(candidate_key) and '..' not in candidate_key:
                    sub = expanded_sc / candidate_key
                    if (sub / SANDBOX_IMAGE_REL).is_file():
                        return resolve_sandbox_scratch(expanded_img, sub)
        return resolve_sandbox_scratch(expanded_img, expanded_sc)

    expanded_img = _expand_node_template(image, node)
    return resolve_sandbox_scratch(expanded_img, None)


def _load_build_mod():
    """Load top-level build.py to share container engine, Darwin PATH, and image tag."""
    spec = importlib.util.spec_from_file_location('w1700k_top_build', ROOT / 'build.py')
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _find_local_unsquashfs(scratch: Path | None = None) -> Path | None:
    """Locate local `unsquashfs`: <scratch>/sqtools -> Buildroot host/bin -> PATH."""
    candidates: list[Path] = []
    if scratch is not None:
        candidates.append(Path(scratch) / 'sqtools' / 'unsquashfs')
    candidates.append(ROOT / 'platform/build/buildroot/host/bin/unsquashfs')
    for cand in candidates:
        if cand.is_file():
            return cand
    found = shutil.which('unsquashfs')
    if found:
        return Path(found)
    return None


def find_unsquashfs(scratch: Path | None = None) -> Path:
    """Locate `unsquashfs`: <scratch>/sqtools -> Buildroot host/bin -> PATH."""
    found = _find_local_unsquashfs(scratch)
    if found is not None:
        return found
    raise RuntimeError(
        'SAFETY ABORT: missing required `unsquashfs` to verify SquashFS provisioned credentials '
        '(install squashfs-tools or Docker/Podman)'
    )


def _should_use_container_for_unsquashfs(
    scratch: Path | None = None,
    *,
    docker: bool = False,
    native: bool = False,
) -> bool:
    if docker:
        return True
    if native:
        return False
    if sys.platform != 'linux':
        return True
    if _find_local_unsquashfs(scratch) is not None:
        return False
    return _load_build_mod()._find_engine() is not None


CONTAINER_EXTRACT_PROVISION_SCRIPT = """\
import hashlib, json, subprocess, sys, tempfile
from pathlib import Path

img = Path(sys.argv[1])
pairs = [arg.split('=', 1) for arg in sys.argv[2:]]
members = [rel for rel, _ in pairs]
hashes = {}
with tempfile.TemporaryDirectory(prefix='w1700k-fleet-verify-') as td:
    extract_dir = Path(td) / 'root'
    res = subprocess.run(
        ['unsquashfs', '-no-xattrs', '-quiet', '-no-progress', '-d', str(extract_dir), str(img), *members],
        capture_output=True, text=True, encoding='utf-8', errors='replace',
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or '').strip()
        print(f'SAFETY ABORT: unsquashfs failed inspecting {img.name} (rc={res.returncode}): {detail}', file=sys.stderr)
        sys.exit(1)
    for rel, abs_path in pairs:
        cur = extract_dir
        for part in Path(rel).parts:
            cur = cur / part
            if cur.is_symlink():
                print(f'SAFETY ABORT: symlink component forbidden for {abs_path} inside SquashFS image {img.name}', file=sys.stderr)
                sys.exit(1)
        if not cur.is_file():
            print(f'SAFETY ABORT: {abs_path} missing inside SquashFS image {img.name}', file=sys.stderr)
            sys.exit(1)
        hashes[abs_path] = hashlib.sha256(cur.read_bytes()).hexdigest()
print(json.dumps(hashes))
"""


def extract_image_provision_hashes_in_container(img_path: Path) -> dict[str, str]:
    """Extract `/root/.ssh/authorized_keys` and `/etc/w1700k/network.conf` via `unsquashfs`
    inside the `w1700k-sdr-build` container and return `{abs_path: sha256_hex}` (fail-closed)."""
    bmod = _load_build_mod()
    try:
        tool = bmod.engine()
        tag = bmod.ensure_image(tool, stream=sys.stderr)
    except bmod.Failed as exc:
        raise RuntimeError(f'SAFETY ABORT: {exc}') from exc
    resolved = Path(img_path).resolve()
    pairs = [f'{rel}={abs_path}' for rel, abs_path in PROVISIONED_FILES]
    cmd = [
        tool, 'run', '--rm',
        '-v', f'{resolved.parent}:/work/img:ro',
        *bmod.container_user_args(tool),
        tag, 'python3', '-c', CONTAINER_EXTRACT_PROVISION_SCRIPT, f'/work/img/{resolved.name}', *pairs,
    ]
    res = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='replace',
        timeout=60,
        env=bmod.container_env(tool),
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or '').strip()
        if detail.startswith('SAFETY ABORT:'):
            raise RuntimeError(detail)
        raise RuntimeError(
            f'SAFETY ABORT: container unsquashfs failed inspecting {img_path} (rc={res.returncode}): {detail}'
        )
    try:
        hashes = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f'SAFETY ABORT: invalid container verification JSON for {img_path}: {exc}') from exc
    for _, abs_path in PROVISIONED_FILES:
        digest = hashes.get(abs_path)
        if not isinstance(digest, str) or len(digest) != 64:
            raise RuntimeError(f'SAFETY ABORT: container verification missing digest for {abs_path}')
    return hashes


def extract_image_provision_hashes(
    img_path: Path,
    scratch: Path | None = None,
    *,
    docker: bool = False,
    native: bool = False,
) -> dict[str, str]:
    """Extract `/root/.ssh/authorized_keys` and `/etc/w1700k/network.conf` from `img_path` via
    `unsquashfs` (native on Linux when present, or `w1700k-sdr-build` Docker container on
    macOS/Windows or when local `unsquashfs` is absent) and return `{abs_path: sha256_hex}` (fail-closed)."""
    if _should_use_container_for_unsquashfs(scratch, docker=docker, native=native):
        return extract_image_provision_hashes_in_container(img_path)
    unsq = find_unsquashfs(scratch)
    members = [rel for rel, _ in PROVISIONED_FILES]
    hashes: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix='w1700k-fleet-verify-') as td:
        extract_dir = Path(td) / 'root'
        res = subprocess.run(
            [str(unsq), '-no-xattrs', '-quiet', '-no-progress', '-d', str(extract_dir), str(img_path), *members],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f'SAFETY ABORT: unsquashfs failed inspecting {img_path} (rc={res.returncode}): '
                f'{(res.stderr or res.stdout).strip()}'
            )
        for rel, abs_path in PROVISIONED_FILES:
            cur = extract_dir
            for part in Path(rel).parts:
                cur = cur / part
                if cur.is_symlink():
                    raise RuntimeError(
                        f'SAFETY ABORT: symlink component forbidden for {abs_path} inside SquashFS image {img_path}'
                    )
            if not cur.is_file():
                raise RuntimeError(
                    f'SAFETY ABORT: {abs_path} missing inside SquashFS image {img_path}'
                )
            hashes[abs_path] = hashlib.sha256(cur.read_bytes()).hexdigest()
    return hashes


def parse_sha256sum_output(text: str) -> dict[str, str]:
    """Parse BusyBox/coreutils `sha256sum` output into `{path: sha256_hex}`."""
    out: dict[str, str] = {}
    for line in (text or '').splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and len(parts[0]) == 64 and all(c in '0123456789abcdefABCDEF' for c in parts[0]):
            out[parts[1].lstrip('*').strip()] = parts[0].lower()
    return out


def verify_node_provision_match(
    node: dict,
    img_path: Path,
    scratch: Path | None,
    key: str | None,
) -> tuple[bool, str]:
    """Hard fail-closed TC-20 safety gate: compare live target unit's `/etc/w1700k/network.conf`
    and `/root/.ssh/authorized_keys` SHA-256 against the SquashFS image's baked-in files."""
    ip = str(node.get('ip', ''))
    nid = str(node.get('node_id', ip))
    if not _valid_ipv4(ip):
        return False, f'SAFETY ABORT: node {nid} has invalid IP {ip!r}'
    if not img_path.is_file():
        return False, f'SAFETY ABORT: image not found for {nid} ({ip}): {img_path}'
    try:
        img_hashes = extract_image_provision_hashes(img_path, scratch=scratch)
    except Exception as exc:
        return False, str(exc)

    # Prefer /.lower/root/.ssh/authorized_keys on installed SquashFS roots so an active paperclip
    # keyslot line appended in the RAM overlay does not cause a false mismatch.
    probe_cmd = (
        'auth=/root/.ssh/authorized_keys; '
        '[ -f /.lower/root/.ssh/authorized_keys ] && auth=/.lower/root/.ssh/authorized_keys; '
        'sha256sum "$auth" /etc/w1700k/network.conf'
    )
    try:
        r = _ssh_cmd(ip, key, probe_cmd, timeout=15)
    except Exception as exc:
        return False, f'SAFETY ABORT: failed SSH credential probe on {nid} ({ip}): {exc}'
    if r.returncode != 0:
        return False, (
            f'SAFETY ABORT: failed to read live provisioned file hashes on {nid} ({ip}) '
            f'(rc={r.returncode}): {(r.stderr or r.stdout).strip()}'
        )
    live_hashes = parse_sha256sum_output(r.stdout)
    mismatches = []
    for _, abs_path in PROVISIONED_FILES:
        want = img_hashes.get(abs_path)
        if abs_path == '/root/.ssh/authorized_keys':
            got = live_hashes.get('/.lower/root/.ssh/authorized_keys') or live_hashes.get('/root/.ssh/authorized_keys')
        else:
            got = live_hashes.get(abs_path)
        if not want or not got or got != want:
            mismatches.append(f'{abs_path} (live={got or "missing"}, image={want or "missing"})')
    if mismatches:
        return False, (
            f'SAFETY ABORT: refusing to stage mismatched provisioned file(s) onto {nid} ({ip}): '
            + '; '.join(mismatches)
            + ' — pass per-node --node-scratch <ip>=<dir> or --scratch /path/to/scratch-{ip}'
        )
    return True, f'live network.conf & authorized_keys match {img_path.name}'


def resolve_default_ssh_key(key: str | None = None) -> str | None:
    """Resolve explicit or default workspace/env/home SSH private key path so 0600 temp-key copy works."""
    if key:
        return str(Path(key).expanduser())
    candidates: list[Path] = []
    env_key = os.environ.get('W1700K_SSH_KEY', '').strip()
    if env_key:
        candidates.append(Path(env_key).expanduser())
    candidates.extend([
        ROOT / '.ssh/id_ed25519',
        ROOT.parent / '.ssh/id_ed25519',
        Path.home() / '.ssh/id_ed25519',
        Path.home() / '.ssh/id_rsa',
    ])
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return None


def _parse_kv_status(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (text or '').splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            out[k.strip()] = v.strip()
    return out


def build_sandbox_push_cmd(ip: str, scratch: Path, key: str | None = None) -> list[str]:
    """Build exact tools/sandbox_deploy.py push command using supported flags (--ip, --scratch, --no-reboot)."""
    if not _valid_ipv4(ip):
        raise ValueError(f'invalid target IPv4: {ip!r}')
    cmd = ['uv', 'run', str(SANDBOX_DEPLOY), 'push', '--ip', ip, '--scratch', str(scratch), '--no-reboot']
    if key:
        cmd += ['--key', key]
    return cmd


def _drain_paramiko_channel(ch, timeout: float) -> tuple[int, str, str]:
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    deadline = time.monotonic() + timeout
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
            if time.monotonic() >= deadline:
                raise TimeoutError(f'SSH command timed out after {timeout}s')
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


def _ssh_cmd_paramiko(ip: str, key: str | None, remote_cmd: str, timeout: int = 20) -> subprocess.CompletedProcess:
    assert paramiko is not None
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_timeout = min(8, max(1, int(timeout)))
    if key:
        with tempfile.TemporaryDirectory(prefix='w1700k-fleet-ssh-') as td:
            os.chmod(td, 0o700)
            tmp_key = Path(td) / 'id'
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
            fd = os.open(tmp_key, flags, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(Path(key).read_bytes())
            client.connect(ip, username='root', key_filename=str(tmp_key), timeout=connect_timeout)
    else:
        client.connect(ip, username='root', look_for_keys=True, allow_agent=True, timeout=connect_timeout)
    try:
        ch = client.get_transport().open_session()
        try:
            ch.exec_command(remote_cmd)
            rc, out, err = _drain_paramiko_channel(ch, timeout=float(timeout))
        finally:
            ch.close()
        return subprocess.CompletedProcess(['paramiko', ip, remote_cmd], rc, stdout=out, stderr=err)
    finally:
        client.close()


def _ssh_cmd(ip: str, key: str | None, remote_cmd: str, timeout: int = 20) -> subprocess.CompletedProcess:
    if not _valid_ipv4(ip):
        raise ValueError(f'invalid target IPv4: {ip!r}')
    effective_key = resolve_default_ssh_key(key)
    if paramiko is not None:
        return _ssh_cmd_paramiko(ip, effective_key, remote_cmd, timeout=timeout)
    ssh_bin = shutil.which('ssh')
    if not ssh_bin:
        raise RuntimeError('neither paramiko nor OpenSSH `ssh` CLI is available for SSH operations')
    cmd = [
        ssh_bin, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5',
        '-o', 'StrictHostKeyChecking=accept-new',
    ]
    if effective_key:
        with tempfile.TemporaryDirectory(prefix='w1700k-fleet-ssh-') as td:
            os.chmod(td, 0o700)
            tmp_key = Path(td) / 'id'
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
            fd = os.open(tmp_key, flags, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(Path(effective_key).read_bytes())
            full_cmd = [*cmd, '-i', str(tmp_key), '--', f'root@{ip}', remote_cmd]
            return subprocess.run(full_cmd, capture_output=True, text=True, timeout=timeout)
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

    # Hard fail-closed TC-20 credential gate immediately before staging
    ok_prov, prov_msg = verify_node_provision_match(node, img_path, scratch_dir, key)
    if not ok_prov:
        raise RuntimeError(prov_msg)

    raw = img_path.read_bytes()
    expected_sha = hashlib.sha256(raw).hexdigest()
    node['_expected_sha'] = expected_sha
    node['_expected_size'] = len(raw)
    node['_already_confirmed'] = False

    # Capture pre-reboot boot_id so post-reboot verification never races the shutting-down kernel
    r_bid = _ssh_cmd(ip, key, 'cat /proc/sys/kernel/random/boot_id', timeout=10)
    pre_boot_id = r_bid.stdout.strip()
    if r_bid.returncode != 0 or not pre_boot_id:
        raise RuntimeError(f"failed to read pre-reboot boot_id on {node['node_id']} ({ip})")
    node['_pre_boot_id'] = pre_boot_id

    effective_key = resolve_default_ssh_key(key)
    cmd = build_sandbox_push_cmd(ip, scratch_dir, effective_key)
    r = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"stage failed on {node['node_id']} ({ip}): {r.stderr.strip() or r.stdout.strip()}")

    # Resumable partial rollout: if the node is already running and confirmed on the exact target SHA,
    # sandbox_deploy.py exits 0 without staging anything. Skip the redundant reboot so subsequent
    # verify-storage, /dev/ubi0_3 SHA-256, confirm (no-op), and rejoin checks succeed cleanly.
    if f'already running and confirmed on {expected_sha}' in (r.stdout or ''):
        node['_already_confirmed'] = True
        return

    try:
        r_reb = _ssh_cmd(ip, key, 'sync && (sleep 1; reboot) >/dev/null 2>&1 </dev/null &', timeout=10)
        # rc 255 / -1 is expected if the remote dropbear transport closes during reboot
        if r_reb.returncode not in (0, -1, 255):
            raise RuntimeError(
                f"reboot command failed on {node['node_id']} ({ip}) (rc={r_reb.returncode}): "
                f"{r_reb.stderr.strip() or r_reb.stdout.strip()}"
            )
    except (EOFError, OSError):
        pass
    except Exception as exc:
        if paramiko is not None and isinstance(exc, paramiko.SSHException):
            pass
        else:
            raise


def _default_verify_storage(node: dict, key: str | None, timeout: int) -> tuple[bool, str]:
    ip = node['ip']
    pre_boot_id = node.get('_pre_boot_id')
    already_confirmed = bool(node.get('_already_confirmed'))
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
            if not already_confirmed and pre_boot_id and cur_boot_id == pre_boot_id:
                last_err = 'waiting for reboot (boot_id unchanged)'
                time.sleep(3.0)
                continue

            if already_confirmed:
                # Un-rebooted already-confirmed node: prior /durable UBIFS mounts make erase/program > 0,
                # so verify steady-state storage health (ro rootfs, ubi0 ro_mode=1, durable detached, markbad=0).
                r = _ssh_cmd(ip, key, STEADY_STORAGE_CMD, timeout=15)
                if r.returncode != 0:
                    return False, (
                        f'steady-state storage check exited rc={r.returncode}: '
                        f'{r.stderr.strip() or r.stdout.strip()}'
                    )
                ok, msg = parse_steady_storage_ok(r.stdout)
                if not ok:
                    return False, msg
            else:
                # Unit is on a fresh reboot: enforce fail-closed zero-NAND verify-storage + BMT counters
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
    expected_sha = node.get('_expected_sha')
    if node.get('_already_confirmed'):
        r_st = _ssh_cmd(node['ip'], key, 'system-update status', timeout=20)
        st = _parse_kv_status(r_st.stdout)
        if r_st.returncode == 0 and expected_sha and st.get('running') == expected_sha and not st.get('staged'):
            return
        raise RuntimeError(
            f"already-confirmed verification failed on {node['node_id']}: "
            f"{r_st.stderr.strip() or r_st.stdout.strip()}"
        )
    r = _ssh_cmd(node['ip'], key, 'system-update confirm', timeout=20)
    if r.returncode != 0:
        # Handle idempotent resume if the unit is already confirmed on expected_sha
        if expected_sha:
            r_st = _ssh_cmd(node['ip'], key, 'system-update status', timeout=20)
            st = _parse_kv_status(r_st.stdout)
            if r_st.returncode == 0 and st.get('running') == expected_sha and not st.get('staged'):
                return
        raise RuntimeError(f"confirm failed on {node['node_id']}: {r.stderr.strip() or r.stdout.strip()}")


def _default_wait_rejoin(leader_spec: str, node: dict, timeout: int,
                         fetcher: Callable[[str, int, str], dict] | None = None) -> bool:
    fetch = fetcher or http_get_json
    host, port = _split_host_port(leader_spec)
    nid = node['node_id']
    cluster_size = int(node.get('_cluster_size', 1) or 1)
    is_leader = bool(node.get('is_leader'))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            st = fetch(host, port, '/api/mesh/state')
            peers = [p for p in (st.get('peers') or []) if isinstance(p, dict)]
            online_paired = [p for p in peers if p.get('paired') and p.get('online')]
            if (st.get('self') or {}).get('node_id') == nid:
                # For an upgraded leader in a multi-node cluster, require >=1 online paired peer
                # so an isolated leader with broken networking is not falsely declared rejoined.
                if is_leader and cluster_size >= 2:
                    if online_paired:
                        return True
                else:
                    return True
            for p in online_paired:
                if p.get('node_id') == nid:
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
    node_scratches: dict[str, Path] | None = None,
    stage_fn: Callable[[dict, Path, str | None], None] = _default_stage_and_reboot,
    verify_fn: Callable[[dict, str | None, int], tuple[bool, str]] = _default_verify_storage,
    confirm_fn: Callable[[dict, str | None], None] = _default_confirm,
    rejoin_fn: Callable[[str, dict, int], bool] = _default_wait_rejoin,
    provision_check_fn: Callable[[dict, Path, Path | None, str | None], tuple[bool, str]] | None = None,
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

    if not ordered:
        report['ok'] = False
        report['error'] = 'SAFETY ABORT: cluster plan has zero online paired nodes'
        return report
    leaders = [n for n in ordered if n.get('is_leader')]
    if len(leaders) != 1:
        report['ok'] = False
        report['error'] = (
            f'SAFETY ABORT: expected exactly 1 cluster leader in rolling OTA plan, found {len(leaders)}'
        )
        return report

    # Phase 0a: Resolve and validate EVERY node's scratch & image upfront before touching node 1.
    resolved_targets: list[tuple[dict, Path | None, Path]] = []
    use_default_stage = (stage_fn is _default_stage_and_reboot)
    effective_prov_check = provision_check_fn if provision_check_fn is not None else (
        verify_node_provision_match if use_default_stage else None
    )

    for node in ordered:
        nid = str(node.get('node_id', ''))
        ip = str(node.get('ip', ''))
        if not _valid_ipv4(ip):
            report['ok'] = False
            report['aborted_node'] = nid
            report['error'] = f'node {nid} has invalid IP {ip!r}'
            return report
        try:
            if scratch is not None or node_scratches:
                sc_dir, img_path = resolve_node_sandbox_scratch(node, image, scratch, node_scratches)
            elif image is not None:
                expanded_img = _expand_node_template(Path(image), node)
                assert expanded_img is not None
                if use_default_stage:
                    sc_dir, img_path = resolve_sandbox_scratch(expanded_img, None)
                else:
                    sc_dir, img_path = None, expanded_img
            else:
                raise ValueError(
                    'either --node-scratch, --scratch, or --image is required'
                )
        except ValueError as exc:
            report['ok'] = False
            report['aborted_node'] = nid
            report['error'] = str(exc)
            return report
        if not img_path.is_file():
            report['ok'] = False
            report['aborted_node'] = nid
            report['error'] = f'image not found for {nid} ({ip}): {img_path}'
            return report
        resolved_targets.append((node, sc_dir, img_path))

    # Phase 0b: Fail-closed live provision SHA-256 gate across ALL nodes BEFORE staging node 1!
    if effective_prov_check is not None:
        for node, sc_dir, img_path in resolved_targets:
            nid = node['node_id']
            ok_prov, prov_msg = effective_prov_check(node, img_path, sc_dir, key)
            if not ok_prov:
                report['ok'] = False
                report['aborted_node'] = nid
                report['error'] = prov_msg
                return report

    for node, sc_dir, img_path in resolved_targets:
        nid = node['node_id']
        run_node = dict(node)
        run_node['_cluster_size'] = len(ordered)
        if sc_dir is not None:
            run_node['_scratch'] = str(sc_dir)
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
    parser.add_argument(
        '--scratch', type=Path, default=None,
        help='sandbox_deploy.py scratch dir or template with {ip}/{node_id} (e.g. /tmp/scratch-{ip})',
    )
    parser.add_argument(
        '--node-scratch', action='append', default=None, metavar='IP_OR_ID=DIR',
        help='Explicit per-node scratch dir mapping (repeatable, e.g. --node-scratch 10.77.0.2=/tmp/sc-2)',
    )
    parser.add_argument(
        '--image', type=Path, default=None,
        help='Path (or {ip}/{node_id} template) to <scratch>/provision/rootfs-10.77.0.1.squashfs',
    )
    parser.add_argument('--key', default=None, help='SSH private key path')
    parser.add_argument('--dry-run', action='store_true', help='Print follower-first rolling plan and exit 0')
    parser.add_argument('--skip-confirm', action='store_true', help='Stage & verify without system-update confirm')
    parser.add_argument('--timeout', type=int, default=120, help='Per-node reboot/rejoin timeout seconds')
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        print(json.dumps({'ok': False, 'error': '--timeout must be > 0'}))
        return 1

    try:
        node_scratches = parse_node_scratch_specs(args.node_scratch)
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
        node_scratches=node_scratches or None,
    )
    print(json.dumps(res, indent=2))
    return 0 if res['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
