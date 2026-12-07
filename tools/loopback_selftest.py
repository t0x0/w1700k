#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "paramiko>=3.4",
# ]
# ///
"""Closed-loop on-die loopback RF self-test & hardware CI runner (T3-06).

Runs end-to-end closed-loop RF verification in two modes:
  1. Offline synthetic CI (`--synthetic`, default):
     Invokes host-built `w1700k-txd selftest --synthetic --dump-dir ...` and verifies
     all per-band RF metrics (CW SNR, IMRR, LO leakage, passband flatness, ESB/LoRa BER)
     AND feeds the captured raw14 loopback IQ slices directly into the real production
     `w1700k-esbd --replay` and `w1700k-elrsd --replay` decoders to confirm 100% decode
     with 0 bit errors.
  2. Live `--with-tx` unit hardware CI (`--host 10.77.0.1`):
     Enforces the hard 'LPBK' on-die loopback safety interlock FIRST (refusing to run
     if TX_MODE != loopback or lpbk_guard_verified != true), executes `selftest` via
     HTTP (`POST /api/selftest`) or SSH (`w1700k-tx selftest --json`), records metrics
     and optional JUnit XML, and restores the previous unit radio service cleanly.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

try:
    import paramiko
except ImportError:
    paramiko = None

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TXD = ROOT / 'services/tx/build/host/w1700k-txd'
DEFAULT_ESBD = ROOT / 'services/esb/build/host/w1700k-esbd'
DEFAULT_ELRSD = ROOT / 'services/elrs/build/host/w1700k-elrsd'

EXPECTED_ESB_ADDR = 'e7d3a55ac3'
EXPECTED_ESB_PAYLOAD_HEX = b'W1700K-LPBK-TEST'.hex()
EXPECTED_ELRS_UID = '3344'
EXPECTED_ELRS_RAW_HEX = '060000142233449c'

RADIO_SERVICES = (
    'sniffer', 'elrs', 'esb', 'droneid', 'spectrum',
    'radar', 'sdr', 'ddc', 'fpv', 'auracast', 'ism', 'tx',
)


def _bit_errors_hex(got_hex: str, exp_hex: str) -> int:
    try:
        a = bytes.fromhex(got_hex)
        b = bytes.fromhex(exp_hex)
    except ValueError:
        return max(len(exp_hex) * 4, 1)
    if len(a) != len(b):
        return max(len(a), len(b)) * 8
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def _ensure_host_binary(path: Path, build_script: str, allow_build: bool) -> Path:
    if path.is_file():
        return path
    if not allow_build:
        raise FileNotFoundError(
            f'Missing host binary {path} (run with --build or build {build_script} host)'
        )
    cmd = ['uv', 'run']
    if 'tx' in build_script:
        cmd += ['--with', 'ziglang']
    cmd += [str(ROOT / build_script), 'host']
    res = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if res.returncode != 0 or not path.is_file():
        raise RuntimeError(f'Failed building {build_script}:\n{res.stderr}\n{res.stdout}')
    return path


def verify_esb_offline(esbd: Path, iq_path: Path, lo_hz: int = 2_442_000_000, rate_msps: int = 40) -> dict:
    """Replay captured raw14 ESB loopback IQ through production w1700k-esbd."""
    if not iq_path.is_file():
        return {'ok': False, 'err': f'missing ESB IQ file {iq_path}', 'bit_errors': -1}
    with tempfile.TemporaryDirectory(prefix='w1700k-lpbk-esb-') as td:
        jout = Path(td) / 'esb.json'
        cmd = [
            str(esbd), '--replay', str(iq_path),
            '--rate', str(rate_msps), '--lo', str(lo_hz),
            '--write-json', str(jout),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            return {'ok': False, 'err': f'w1700k-esbd rc={res.returncode}: {res.stderr.strip()}', 'bit_errors': -1}
        lines = [ln for ln in res.stdout.strip().splitlines() if ln.strip()]
        if not lines:
            return {'ok': False, 'err': 'w1700k-esbd produced empty stdout', 'bit_errors': -1}
        try:
            summary = json.loads(lines[-1])
            devices_doc = json.loads(jout.read_text(encoding='utf-8')) if jout.is_file() else {'devices': []}
        except ValueError as exc:
            return {'ok': False, 'err': f'w1700k-esbd invalid JSON: {exc}', 'bit_errors': -1}
        matched = [d for d in devices_doc.get('devices', []) if d.get('addr', '').lower() == EXPECTED_ESB_ADDR]
        if not matched:
            return {
                'ok': False,
                'err': f'expected ESB addr {EXPECTED_ESB_ADDR} not decoded',
                'packets': summary.get('packets', 0),
                'devices_confirmed': summary.get('devices_confirmed', 0),
                'bit_errors': len(EXPECTED_ESB_PAYLOAD_HEX) * 4,
            }
        dev = matched[0]
        got_pay = dev.get('last_payload', '').lower()
        berr = _bit_errors_hex(got_pay, EXPECTED_ESB_PAYLOAD_HEX)
        ok = (
            summary.get('packets', 0) >= 2
            and summary.get('devices_confirmed', 0) >= 1
            and berr == 0
        )
        return {
            'ok': ok,
            'packets': summary.get('packets', 0),
            'devices_confirmed': summary.get('devices_confirmed', 0),
            'addr': dev.get('addr', ''),
            'payload_hex': got_pay,
            'channel': (dev.get('channels') or [None])[0],
            'bit_errors': berr,
            'err': '' if ok else f'ESB mismatch (packets={summary.get("packets")} berr={berr})',
        }


def verify_elrs_offline(elrsd: Path, iq_path: Path, lo_hz: int = 2_442_000_000, rate_msps: int = 40) -> dict:
    """Replay captured raw14 LoRa SF7 loopback IQ through production w1700k-elrsd."""
    if not iq_path.is_file():
        return {'ok': False, 'err': f'missing LoRa IQ file {iq_path}', 'bit_errors': -1}
    with tempfile.TemporaryDirectory(prefix='w1700k-lpbk-elrs-') as td:
        ev_path = Path(td) / 'elrs.jsonl'
        cmd = [
            str(elrsd), '--replay', str(iq_path),
            '--rate', str(rate_msps), '--lo', str(lo_hz),
            '--mode', 'all', '--workers', '1', '--write', str(ev_path),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            return {'ok': False, 'err': f'w1700k-elrsd rc={res.returncode}: {res.stderr.strip()}', 'bit_errors': -1}
        lines = [ln for ln in res.stdout.strip().splitlines() if ln.strip()]
        if not lines:
            return {'ok': False, 'err': 'w1700k-elrsd produced empty stdout', 'bit_errors': -1}
        try:
            summary = json.loads(lines[-1])
        except ValueError as exc:
            return {'ok': False, 'err': f'w1700k-elrsd invalid JSON: {exc}', 'bit_errors': -1}
        events = []
        if ev_path.is_file():
            for line in ev_path.read_text(encoding='utf-8').splitlines():
                if line.strip():
                    try:
                        events.append(json.loads(line))
                    except ValueError:
                        continue
        syncs = [e for e in events if e.get('event') == 'packet' and e.get('type') == 'SYNC']
        if not syncs:
            return {
                'ok': False,
                'err': 'no ELRS SYNC packet decoded',
                'packets': summary.get('packets', 0),
                'lora_pkts': summary.get('lora_pkts', 0),
                'bit_errors': len(EXPECTED_ELRS_RAW_HEX) * 4,
            }
        ev = syncs[0]
        got_raw = ev.get('raw', '').lower()
        berr = _bit_errors_hex(got_raw, EXPECTED_ELRS_RAW_HEX)
        ok = (
            summary.get('packets', 0) >= 1
            and summary.get('lora_pkts', 0) >= 1
            and ev.get('uid', '').lower() == EXPECTED_ELRS_UID
            and berr == 0
        )
        return {
            'ok': ok,
            'packets': summary.get('packets', 0),
            'lora_pkts': summary.get('lora_pkts', 0),
            'uid': ev.get('uid', ''),
            'channel': ev.get('channel'),
            'raw_hex': got_raw,
            'bit_errors': berr,
            'err': '' if ok else f'ELRS mismatch (uid={ev.get("uid")} raw={got_raw} berr={berr})',
        }


def run_synthetic_ci(
    band: str,
    txd: Path,
    esbd: Path | None,
    elrsd: Path | None,
    impair: str = 'none',
    skip_decoders: bool = False,
) -> tuple[int, dict]:
    """Run offline synthetic loopback CI + production ESB/ELRS offline decoder checks."""
    with tempfile.TemporaryDirectory(prefix='w1700k-selftest-dump-') as dump_dir:
        cmd = [str(txd), 'selftest', '--band', band, '--json', '--synthetic', '--dump-dir', dump_dir]
        if impair and impair != 'none':
            cmd += ['--impair', impair]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if not res.stdout.strip():
            raise RuntimeError(f'w1700k-txd produced no JSON output (rc={res.returncode}): {res.stderr}')
        try:
            report = json.loads(res.stdout)
        except ValueError as exc:
            raise RuntimeError(f'w1700k-txd produced invalid JSON (rc={res.returncode}): {exc}') from exc

        # Fail-closed safety interlock verification
        if not (report.get('lpbk_guard_verified') is True and report.get('epa_off') is True
                and report.get('tx_mode') == 'loopback'):
            report['ci_pass'] = False
            report['ci_err'] = 'SAFETY ABORT: LPBK guard or ePA-off not verified'
            return 2, report

        decoders = {}
        tested_bands = [b.get('band') for b in report.get('bands', [])]
        if not skip_decoders and 0 in tested_bands:
            if esbd and esbd.is_file():
                decoders['esb'] = verify_esb_offline(esbd, Path(dump_dir) / 'band0_esb.iq')
            if elrsd and elrsd.is_file():
                decoders['elrs'] = verify_elrs_offline(elrsd, Path(dump_dir) / 'band0_lora.iq')

        report['offline_decoders'] = decoders
        dec_ok = all(v.get('ok', False) for v in decoders.values())
        overall_pass = bool(report.get('ok')) and bool(report.get('pass')) and dec_ok
        report['ci_pass'] = overall_pass
        return (0 if overall_pass else 1), report


def _http_json(host: str, port: int, method: str, path: str, body: dict | None = None, timeout: float = 30.0) -> tuple[int, dict]:
    host_fmt = f'[{host}]' if (':' in host and not host.startswith('[')) else host
    url = f'http://{host_fmt}:{port}{path}'
    data = json.dumps(body).encode('utf-8') if body is not None else None
    headers = {'Accept': 'application/json'}
    if data is not None:
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode('utf-8', errors='replace')
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode('utf-8', errors='replace')
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {'ok': False, 'err': raw.strip() or str(exc)}
        return exc.code, payload
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        return 0, {'ok': False, 'err': str(exc)}


def run_host_http_ci(host: str, port: int, band: str, timeout: float = 60.0) -> tuple[int, dict]:
    """Run hardware CI against w1700k-txd HTTP endpoint with mandatory pre-flight LPBK gate."""
    # Pre-flight GET /api/selftest MUST verify TX_MODE == loopback & lpbk_guard_verified == true
    st_code, pre = _http_json(host, port, 'GET', '/api/selftest', timeout=10.0)
    if st_code != 200 or pre.get('tx_mode') != 'loopback' or not pre.get('lpbk_guard_verified') or not pre.get('epa_off'):
        return 2, {
            'ok': False,
            'pass': False,
            'ci_pass': False,
            'lpbk_guard_verified': bool(pre.get('lpbk_guard_verified', False)),
            'epa_off': bool(pre.get('epa_off', False)),
            'tx_mode': pre.get('tx_mode', 'unknown'),
            'err': f'PRE-FLIGHT SAFETY REFUSAL (HTTP {st_code}): '
                   f'{pre.get("err") or "remote TX_MODE is not verified loopback"}',
            'bands': [],
        }

    # Execute POST /api/selftest
    post_code, report = _http_json(host, port, 'POST', '/api/selftest', body={'band': band}, timeout=timeout)
    if post_code != 200:
        report.setdefault('ok', False)
        report.setdefault('pass', False)
        report['ci_pass'] = False
        return (2 if post_code == 403 else 1), report

    if not (report.get('lpbk_guard_verified') is True and report.get('epa_off') is True
            and report.get('tx_mode') == 'loopback'):
        report['ci_pass'] = False
        report['err'] = 'POST-CHECK SAFETY ABORT: LPBK guard or ePA-off not verified'
        return 2, report

    overall = bool(report.get('ok')) and bool(report.get('pass'))
    report['ci_pass'] = overall
    return (0 if overall else 1), report


VALID_BANDS = frozenset({'0', '1', '2', 'all'})


def _validate_ssh_token(label: str, value: str, *, allow_colon: bool = False) -> str:
    """Reject leading '-', whitespace, control chars, or shell/option-injection tokens."""
    if not value or value.startswith('-'):
        raise ValueError(f'invalid SSH {label}: must not be empty or start with "-"')
    allowed_extra = '.-_:' if allow_colon else '.-_'
    for ch in value:
        if ord(ch) < 0x21 or ord(ch) >= 0x7f:
            raise ValueError(f'invalid SSH {label}: whitespace or control character rejected')
        if not (ch.isalnum() or ch in allowed_extra):
            raise ValueError(f'invalid SSH {label}: disallowed character {ch!r}')
    return value


def _validate_band(band: str) -> str:
    if band not in VALID_BANDS:
        raise ValueError(f'invalid band {band!r} (expected one of 0, 1, 2, all)')
    return band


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
    return ch.recv_exit_status(), b''.join(out_chunks).decode(errors='replace'), b''.join(err_chunks).decode(errors='replace')


def _ssh_cmd_paramiko(safe_host: str, safe_user: str, key: str | None, remote_cmd: str, timeout: float) -> subprocess.CompletedProcess:
    assert paramiko is not None
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_timeout = min(8.0, max(1.0, float(timeout)))
    if key:
        with tempfile.TemporaryDirectory(prefix='w1700k-lpbk-ssh-') as td:
            os.chmod(td, 0o700)
            tmp_key = Path(td) / 'id'
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
            fd = os.open(tmp_key, flags, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(Path(key).read_bytes())
            client.connect(safe_host, username=safe_user, key_filename=str(tmp_key), timeout=connect_timeout)
    else:
        client.connect(safe_host, username=safe_user, look_for_keys=True, allow_agent=True, timeout=connect_timeout)
    try:
        ch = client.get_transport().open_session()
        try:
            ch.exec_command(remote_cmd)
            rc, out, err = _drain_paramiko_channel(ch, timeout=timeout)
        finally:
            ch.close()
        return subprocess.CompletedProcess(['paramiko', safe_host, remote_cmd], rc, stdout=out, stderr=err)
    finally:
        client.close()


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


def _ssh_cmd(host: str, user: str, key: str | None, remote_cmd: str, timeout: float = 60.0) -> subprocess.CompletedProcess:
    safe_host = _validate_ssh_token('host', host, allow_colon=True)
    safe_user = _validate_ssh_token('user', user, allow_colon=False)
    if key and key.startswith('-'):
        raise ValueError('invalid SSH key path: must not start with "-"')
    effective_key = resolve_default_ssh_key(key)
    if effective_key and effective_key.startswith('-'):
        raise ValueError('invalid SSH key path: must not start with "-"')
    ssh_bin = shutil.which('ssh')
    if ssh_bin is None:
        if paramiko is not None:
            return _ssh_cmd_paramiko(safe_host, safe_user, effective_key, remote_cmd, timeout=timeout)
        raise RuntimeError('neither OpenSSH `ssh` CLI nor `paramiko` is available')
    cmd = [ssh_bin, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8']
    if effective_key:
        with tempfile.TemporaryDirectory(prefix='w1700k-lpbk-ssh-') as td:
            os.chmod(td, 0o700)
            tmp_key = Path(td) / 'id'
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
            fd = os.open(tmp_key, flags, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(Path(effective_key).read_bytes())
            full_cmd = [*cmd, '-i', str(tmp_key), '--', f'{safe_user}@{safe_host}', remote_cmd]
            return subprocess.run(full_cmd, capture_output=True, text=True, timeout=timeout)
    cmd += ['--', f'{safe_user}@{safe_host}', remote_cmd]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def run_host_ssh_ci(host: str, user: str, key: str | None, band: str, timeout: float = 90.0) -> tuple[int, dict]:
    """Run hardware CI on a --with-tx unit over SSH with pre-flight LPBK guard & clean service restore."""
    _validate_ssh_token('host', host, allow_colon=True)
    _validate_ssh_token('user', user, allow_colon=False)
    safe_band = _validate_band(band)

    # 1. Pre-flight check: verify w1700k-tx exists and TX_MODE == loopback with NO --allow-antenna!
    pre = _ssh_cmd(host, user, key, '/usr/sbin/w1700k-tx args', timeout=15.0)
    if pre.returncode != 0:
        return 2, {
            'ok': False, 'pass': False, 'ci_pass': False,
            'lpbk_guard_verified': False, 'epa_off': False,
            'err': f'PRE-FLIGHT FAILED: w1700k-tx not installed or unreachable: {pre.stderr.strip()}',
            'bands': [],
        }
    args_lines = [ln.strip() for ln in pre.stdout.splitlines() if ln.strip()]
    mode_val = None
    for i, tok in enumerate(args_lines):
        if tok in ('-m', '--mode') and i + 1 < len(args_lines):
            mode_val = args_lines[i + 1]
    if mode_val != 'loopback' or '--allow-antenna' in args_lines:
        return 2, {
            'ok': False, 'pass': False, 'ci_pass': False,
            'lpbk_guard_verified': False, 'epa_off': False,
            'tx_mode': mode_val or 'unknown',
            'err': f'PRE-FLIGHT SAFETY REFUSAL: remote TX_MODE={mode_val!r} (must be loopback without --allow-antenna)',
            'bands': [],
        }

    # 2. Record previously active radio service so we restore it cleanly on exit
    prev_service = None
    detect_cmd = (
        'for s in ' + ' '.join(RADIO_SERVICES) + '; do '
        '  if [ -x "/usr/sbin/w1700k-$s" ] && /usr/sbin/w1700k-$s status >/dev/null 2>&1; then '
        '    echo "$s"; break; '
        '  fi; '
        'done'
    )
    det = _ssh_cmd(host, user, key, detect_cmd, timeout=15.0)
    if det.returncode == 0 and det.stdout.strip() in RADIO_SERVICES:
        prev_service = det.stdout.strip()

    try:
        if prev_service:
            _ssh_cmd(host, user, key, f'/usr/sbin/w1700k-{prev_service} stop', timeout=20.0)
        run = _ssh_cmd(host, user, key, f'/usr/sbin/w1700k-tx selftest --band {safe_band} --json', timeout=timeout)
        if not run.stdout.strip():
            return 1, {
                'ok': False, 'pass': False, 'ci_pass': False,
                'lpbk_guard_verified': False, 'epa_off': False,
                'err': f'remote selftest produced no output (rc={run.returncode}): {run.stderr.strip()}',
                'bands': [],
            }
        try:
            report = json.loads(run.stdout)
        except ValueError as exc:
            return 1, {
                'ok': False, 'pass': False, 'ci_pass': False,
                'lpbk_guard_verified': False, 'epa_off': False,
                'err': f'remote selftest produced invalid JSON (rc={run.returncode}): {exc}',
                'bands': [],
            }
        if not (report.get('lpbk_guard_verified') is True and report.get('epa_off') is True
                and report.get('tx_mode') == 'loopback'):
            report['ci_pass'] = False
            report['err'] = 'POST-CHECK SAFETY ABORT: LPBK guard or ePA-off not verified'
            return 2, report
        report['restored_service'] = prev_service
        report['ci_pass'] = bool(report.get('ok')) and bool(report.get('pass'))
        return (0 if report['ci_pass'] else 1), report
    finally:
        if prev_service:
            _ssh_cmd(host, user, key, f'/usr/sbin/w1700k-{prev_service} start', timeout=20.0)


def write_junit_xml(report: dict, out_path: Path, elapsed_s: float) -> None:
    """Emit standard JUnit XML covering LPBK guard, per-band RF metrics, and offline decoders."""
    tests = []

    guard_ok = bool(report.get('lpbk_guard_verified')) and bool(report.get('epa_off'))
    tests.append((
        'safety.lpbk_interlock',
        guard_ok,
        '' if guard_ok else (report.get('err') or 'LPBK guard / ePA-off verification failed'),
    ))

    for b in report.get('bands', []):
        bnum = b.get('band')
        ok = bool(b.get('pass'))
        msg = '' if ok else (
            b.get('fail_reason')
            or f"SNR={b.get('cw_snr_db')} IMRR={b.get('imrr_db')} LO={b.get('lo_leakage_db')} "
               f"Flat={b.get('flatness_db')} ESB={b.get('esb_decode_ok')} LoRa={b.get('lora_decode_ok')}"
        )
        tests.append((f'rf.band{bnum}', ok, msg))

    for dec_name, dec in (report.get('offline_decoders') or {}).items():
        ok = bool(dec.get('ok'))
        tests.append((f'decoder.{dec_name}', ok, '' if ok else (dec.get('err') or f'{dec_name} decode failed')))

    failures = sum(1 for _, ok, _ in tests if not ok)
    ts = ET.Element('testsuite', {
        'name': 'w1700k_loopback_selftest',
        'tests': str(len(tests)),
        'failures': str(failures),
        'errors': '0',
        'time': f'{elapsed_s:.3f}',
    })
    for name, ok, msg in tests:
        tc = ET.SubElement(ts, 'testcase', {'classname': 'w1700k.loopback_ci', 'name': name})
        if not ok:
            fail = ET.SubElement(tc, 'failure', {'message': msg})
            fail.text = msg
    root = ET.Element('testsuites')
    root.append(ts)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(root).write(out_path, encoding='utf-8', xml_declaration=True)


def print_table(report: dict) -> None:
    mode = 'synthetic' if report.get('synthetic') else 'hardware'
    status = 'PASS' if report.get('ci_pass') else 'FAIL'
    print(f'W1700K Loopback RF CI ({mode}, tx_mode={report.get("tx_mode", "?")}, '
          f'LPBK={report.get("lpbk_guard_verified")}, ePA_OFF={report.get("epa_off")}): {status}')
    if report.get('err'):
        print(f'  ERROR: {report["err"]}')
    for b in report.get('bands', []):
        bstat = 'PASS' if b.get('pass') else f'FAIL ({b.get("fail_reason", "")})'
        print(
            f'  Band {b["band"]} ({b["freq_mhz"]:.1f} MHz): '
            f'SNR={b["cw_snr_db"]:.2f} dB | IMRR={b["imrr_db"]:.2f} dB | '
            f'LO={b["lo_leakage_db"]:.2f} dBc | Flat={b["flatness_db"]:.2f} dB | '
            f'ESB={"OK" if b["esb_decode_ok"] else "FAIL"}(ber={b["esb_ber"]:.4f}) | '
            f'LoRa={"OK" if b["lora_decode_ok"] else "FAIL"}(ber={b["lora_ber"]:.4f}) -> {bstat}'
        )
    for name, dec in (report.get('offline_decoders') or {}).items():
        dstat = 'PASS' if dec.get('ok') else f'FAIL ({dec.get("err", "")})'
        print(f'  Offline Decoder [{name}]: packets={dec.get("packets", 0)} bit_errors={dec.get("bit_errors", -1)} -> {dstat}')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode_grp = parser.add_mutually_exclusive_group()
    mode_grp.add_argument('--synthetic', action='store_true', help='run deterministic offline synthetic loopback CI (default)')
    mode_grp.add_argument('--host', metavar='IP', help='run hardware CI against a --with-tx unit (e.g. 10.77.0.1)')
    parser.add_argument('--transport', choices=('ssh', 'http'), default='ssh',
                        help='transport when --host is given (default: ssh; http queries :7702 /api/selftest)')
    parser.add_argument('--http-port', type=int, default=7702, help='HTTP port for --transport http (default: 7702)')
    parser.add_argument('--user', default='root', help='SSH user for --host --transport ssh (default: root)')
    parser.add_argument('--key', default=None, help='SSH private key path for --host --transport ssh')
    parser.add_argument('--band', choices=('0', '1', '2', 'all'), default='all', help='band to test (default: all)')
    parser.add_argument('--impair', default='none',
                        choices=('none', 'iq', 'dc', 'noise', 'flatness', 'esb_corrupt', 'lora_corrupt'),
                        help='inject controlled impairment in --synthetic mode (for negative testing)')
    parser.add_argument('--txd', type=Path, default=DEFAULT_TXD, help='path to host w1700k-txd binary')
    parser.add_argument('--esbd', type=Path, default=DEFAULT_ESBD, help='path to host w1700k-esbd binary')
    parser.add_argument('--elrsd', type=Path, default=DEFAULT_ELRSD, help='path to host w1700k-elrsd binary')
    parser.add_argument('--build', action='store_true', help='auto-build missing host binaries before running')
    parser.add_argument('--skip-decoders', action='store_true', help='skip w1700k-esbd/w1700k-elrsd offline replay')
    parser.add_argument('--json', action='store_true', help='emit JSON report on stdout')
    parser.add_argument('--json-out', type=Path, default=None, help='write JSON report to file')
    parser.add_argument('--junit-xml', type=Path, default=None, help='write JUnit XML report to file')
    args = parser.parse_args(argv)

    t0 = time.monotonic()
    if args.host:
        if args.transport == 'http':
            rc, report = run_host_http_ci(args.host, args.http_port, args.band)
        else:
            rc, report = run_host_ssh_ci(args.host, args.user, args.key, args.band)
    else:
        txd = _ensure_host_binary(args.txd, 'services/tx/build.py', args.build)
        esbd = None if args.skip_decoders else _ensure_host_binary(args.esbd, 'services/esb/build.py', args.build)
        elrsd = None if args.skip_decoders else _ensure_host_binary(args.elrsd, 'services/elrs/build.py', args.build)
        rc, report = run_synthetic_ci(
            args.band, txd, esbd, elrsd, impair=args.impair, skip_decoders=args.skip_decoders,
        )

    elapsed = time.monotonic() - t0
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    if args.junit_xml:
        write_junit_xml(report, args.junit_xml, elapsed)
    if args.json:
        print(json.dumps(report))
    else:
        print_table(report)
    return rc


if __name__ == '__main__':
    sys.exit(main())
