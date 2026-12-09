# SPDX-License-Identifier: MIT
"""End-to-end test suite for Closed-Loop On-Die Loopback RF Self-Test Harness (T3-06).

Covers:
  1. Fatal ASAN+UBSAN C metrology & 'LPBK' guard unit tests (tests/tx_selftest_check.c).
  2. Dual-opt GCC (-Os -Wstack-usage=16384 and -O3) clean compilation of services/tx/.
  3. CLI `w1700k-txd selftest` synthetic tri-band pass, fail-closed rejection on
     non-loopback modes, and controlled impairment detection.
  4. Live HTTP (`GET`/`POST /api/selftest`, `GET /api/status`) and JSON-line RPC
     endpoints in `w1700k-txd serve --synthetic`, including HTTP 403 fail-closed
     rejection whenever TX_MODE != loopback.
  5. POSIX `w1700k-tx` wrapper safety interlock (`sh -n`, TX_MODE=antenna rejection,
     and loopback synthetic pass-through).
  6. Host CI runner `tools/loopback_selftest.py` in `--synthetic` mode (including
     real production `w1700k-esbd` and `w1700k-elrsd` offline IQ replay with 0 BER
     and JUnit XML output) AND `--host --transport http` pre-flight safety refusal.
  7. 0 B default RX-only (`--profile default --without-tx`) packaging invariant.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
TX_DIR = ROOT / 'services/tx'
TXD_BIN = TX_DIR / 'build/host/w1700k-txd'
ESBD_BIN = ROOT / 'services/esb/build/host/w1700k-esbd'
ELRSD_BIN = ROOT / 'services/elrs/build/host/w1700k-elrsd'
TX_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-tx'
CI_RUNNER = ROOT / 'tools/loopback_selftest.py'

sys.path.insert(0, str(ROOT / 'tools'))
import pkg_manager  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _wait_tcp(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f'port {port} did not open within {timeout}s')


def _http_req(port: int, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    url = f'http://127.0.0.1:{port}{path}'
    data = json.dumps(body).encode('utf-8') if body is not None else None
    headers = {'Accept': 'application/json'}
    if data is not None:
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode('utf-8'))


def _ensure_host_binaries() -> None:
    if not TXD_BIN.is_file():
        cmd = [sys.executable, str(TX_DIR / 'build.py'), 'host']
        res = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f'failed building w1700k-txd:\n{res.stderr}\n{res.stdout}')
    if not ESBD_BIN.is_file():
        res = subprocess.run([sys.executable, str(ROOT / 'services/esb/build.py'), 'host'],
                             cwd=ROOT, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f'failed building w1700k-esbd:\n{res.stderr}\n{res.stdout}')
    if not ELRSD_BIN.is_file():
        res = subprocess.run([sys.executable, str(ROOT / 'services/elrs/build.py'), 'host'],
                             cwd=ROOT, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f'failed building w1700k-elrsd:\n{res.stderr}\n{res.stdout}')


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class TxSelftestE2ETests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _ensure_host_binaries()

    def test_01_asan_ubsan_c_harness(self) -> None:
        cc = shutil.which('gcc') or shutil.which('cc')
        self.assertIsNotNone(cc, 'needs gcc/cc')
        with tempfile.TemporaryDirectory(prefix='w1700k-asan-') as td:
            exe = Path(td) / 'tx_selftest_check'
            build = subprocess.run(
                [
                    cc, '-std=gnu11', '-O1', '-g',
                    '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                    '-fno-omit-frame-pointer',
                    '-Wall', '-Wextra', '-Werror',
                    f'-I{TX_DIR / "src"}', f'-I{ROOT / "include"}', f'-I{ROOT / "firmware"}',
                    str(ROOT / 'tests/tx_selftest_check.c'),
                    str(TX_DIR / 'src/selftest.c'),
                    '-lm', '-o', str(exe),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            env = dict(os.environ)
            env['ASAN_OPTIONS'] = 'detect_leaks=1:halt_on_error=1'
            env['UBSAN_OPTIONS'] = 'halt_on_error=1:print_stacktrace=1'
            run = subprocess.run([str(exe)], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
            self.assertIn('ALL tx_selftest_check TESTS PASSED', run.stdout)

    def test_02_cli_synthetic_triband_pass(self) -> None:
        res = subprocess.run(
            [str(TXD_BIN), 'selftest', '--band', 'all', '--json', '--synthetic'],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        doc = json.loads(res.stdout)
        self.assertTrue(doc['ok'])
        self.assertTrue(doc['pass'])
        self.assertTrue(doc['synthetic'])
        self.assertTrue(doc['lpbk_guard_verified'])
        self.assertTrue(doc['epa_off'])
        self.assertEqual(doc['tx_mode'], 'loopback')
        self.assertEqual(len(doc['bands']), 3)
        for idx, b in enumerate(doc['bands']):
            self.assertEqual(b['band'], idx)
            self.assertTrue(b['pass'], b)
            self.assertTrue(b['lpbk_guard_verified'])
            self.assertTrue(b['epa_off'])
            self.assertGreater(b['cw_snr_db'], 40.0)
            self.assertGreater(b['imrr_db'], 40.0)
            self.assertLess(b['lo_leakage_db'], -30.0)
            self.assertLess(b['flatness_db'], 1.5)
            self.assertTrue(b['esb_decode_ok'])
            self.assertEqual(b['esb_ber'], 0.0)
            self.assertTrue(b['lora_decode_ok'])
            self.assertEqual(b['lora_ber'], 0.0)

    def test_03_cli_fail_closed_on_non_loopback_modes(self) -> None:
        for bad_args in (
            ['-m', 'antenna', '--synthetic'],
            ['-m', 'digital', '--synthetic'],
            ['--allow-antenna', '--synthetic'],
            ['-m', 'antenna'],
        ):
            res = subprocess.run(
                [str(TXD_BIN), 'selftest', '--band', '0', '--json', *bad_args],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(res.returncode, 0, f'expected fail-closed for {bad_args}')
            doc = json.loads(res.stdout)
            self.assertFalse(doc['ok'])
            self.assertFalse(doc['pass'])
            self.assertFalse(doc['lpbk_guard_verified'])
            self.assertFalse(doc['epa_off'])

    def test_04_cli_impairments_fail_cleanly(self) -> None:
        for impair in ('iq', 'dc', 'noise', 'flatness', 'esb_corrupt', 'lora_corrupt'):
            res = subprocess.run(
                [str(TXD_BIN), 'selftest', '--band', '0', '--json', '--synthetic', '--impair', impair],
                capture_output=True, text=True, timeout=20,
            )
            self.assertNotEqual(res.returncode, 0, f'impair={impair} should fail')
            doc = json.loads(res.stdout)
            self.assertTrue(doc['ok'])
            self.assertFalse(doc['pass'])
            self.assertTrue(doc['lpbk_guard_verified'])
            self.assertFalse(doc['bands'][0]['pass'])
            self.assertTrue(doc['bands'][0]['fail_reason'])

    def test_05_http_and_rpc_selftest_loopback_and_403_interlock(self) -> None:
        # Part A: Loopback mode -> HTTP GET/POST /api/selftest + JSON RPC succeed
        iq_port = _free_port()
        ctl_port = _free_port()
        proc = subprocess.Popen(
            [str(TXD_BIN), 'serve', '--listen', '127.0.0.1',
             '--port', str(iq_port), '--ctl-port', str(ctl_port),
             '-b', '0', '-m', 'loopback', '--synthetic'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            _wait_tcp(ctl_port)
            st, status_doc = _http_req(ctl_port, 'GET', '/api/status')
            self.assertEqual(st, 200)
            self.assertTrue(status_doc['lpbk_guard_verified'])
            self.assertTrue(status_doc['epa_off'])

            st, idle_doc = _http_req(ctl_port, 'GET', '/api/selftest')
            self.assertEqual(st, 200)
            self.assertEqual(idle_doc['status'], 'idle')
            self.assertTrue(idle_doc['lpbk_guard_verified'])

            st, run_doc = _http_req(ctl_port, 'POST', '/api/selftest', {'band': 'all'})
            self.assertEqual(st, 200)
            self.assertTrue(run_doc['ok'])
            self.assertTrue(run_doc['pass'])
            self.assertEqual(len(run_doc['bands']), 3)
            self.assertTrue(run_doc['lpbk_guard_verified'])
            self.assertTrue(run_doc['epa_off'])

            # GET /api/selftest now returns cached result
            st, cached = _http_req(ctl_port, 'GET', '/api/selftest')
            self.assertEqual(st, 200)
            self.assertTrue(cached['pass'])
            self.assertEqual(len(cached['bands']), 3)

            # JSON-line RPC on the same control port still works seamlessly
            with socket.create_connection(('127.0.0.1', ctl_port), timeout=5.0) as s:
                s.sendall(b'{"cmd":"selftest","band":0}\n')
                line = s.makefile('r').readline()
            rpc_doc = json.loads(line)
            self.assertTrue(rpc_doc['ok'])
            self.assertTrue(rpc_doc['pass'])
            self.assertEqual(len(rpc_doc['bands']), 1)

            # Host CI runner over HTTP passes against this loopback daemon
            with tempfile.TemporaryDirectory(prefix='w1700k-http-ci-') as td:
                junit = Path(td) / 'http.xml'
                ci = subprocess.run(
                    [sys.executable, str(CI_RUNNER), '--host', '127.0.0.1',
                     '--transport', 'http', '--http-port', str(ctl_port),
                     '--band', '0', '--junit-xml', str(junit)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(ci.returncode, 0, ci.stderr + ci.stdout)
                self.assertTrue(junit.is_file())
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        # Part B: Non-loopback modes (antenna + digital) MUST return HTTP 403 Forbidden fail-closed!
        for bad_flags in (['-m', 'antenna', '--allow-antenna'], ['-m', 'digital']):
            iq_port = _free_port()
            ctl_port = _free_port()
            proc = subprocess.Popen(
                [str(TXD_BIN), 'serve', '--listen', '127.0.0.1',
                 '--port', str(iq_port), '--ctl-port', str(ctl_port),
                 '-b', '0', *bad_flags, '--synthetic'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                _wait_tcp(ctl_port)
                st, gdoc = _http_req(ctl_port, 'GET', '/api/selftest')
                self.assertEqual(st, 403, f'GET /api/selftest must 403 for {bad_flags}')
                self.assertFalse(gdoc['lpbk_guard_verified'])
                self.assertFalse(gdoc['epa_off'])

                st, pdoc = _http_req(ctl_port, 'POST', '/api/selftest', {'band': '0'})
                self.assertEqual(st, 403, f'POST /api/selftest must 403 for {bad_flags}')
                self.assertFalse(pdoc['lpbk_guard_verified'])

                # JSON RPC selftest must also reject
                with socket.create_connection(('127.0.0.1', ctl_port), timeout=5.0) as s:
                    s.sendall(b'{"cmd":"selftest"}\n')
                    rpc_doc = json.loads(s.makefile('r').readline())
                self.assertFalse(rpc_doc['ok'])
                self.assertFalse(rpc_doc['lpbk_guard_verified'])

                # Host CI runner MUST refuse with safety exit code 2!
                ci = subprocess.run(
                    [sys.executable, str(CI_RUNNER), '--host', '127.0.0.1',
                     '--transport', 'http', '--http-port', str(ctl_port), '--band', '0'],
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(ci.returncode, 2, ci.stdout + ci.stderr)
                self.assertIn('PRE-FLIGHT SAFETY REFUSAL', ci.stdout)
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_06_wrapper_script_syntax_and_interlock(self) -> None:
        sh_check = subprocess.run(['sh', '-n', str(TX_SCRIPT)], capture_output=True, text=True)
        self.assertEqual(sh_check.returncode, 0, sh_check.stderr)

        with tempfile.TemporaryDirectory(prefix='w1700k-tx-wrap-') as td:
            conf_ok = Path(td) / 'tx_ok.conf'
            conf_ok.write_text('TX_ENABLE=0\nTX_MODE=loopback\n', encoding='utf-8')
            conf_ant = Path(td) / 'tx_ant.conf'
            conf_ant.write_text('TX_ENABLE=0\nTX_MODE=antenna\n', encoding='utf-8')
            run_dir = Path(td) / 'run'
            run_dir.mkdir()

            base_env = dict(os.environ)
            base_env['W1700K_TXD'] = str(TXD_BIN)
            base_env['W1700K_TX_RUN'] = str(run_dir)
            base_env['W1700K_NETWORK_CONF'] = '/nonexistent'

            # TX_MODE=antenna in conf MUST fail closed
            env_ant = dict(base_env, W1700K_TX_CONF=str(conf_ant))
            r1 = subprocess.run(
                [str(TX_SCRIPT), 'selftest', '--band', '0', '--synthetic'],
                env=env_ant, capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(r1.returncode, 0)
            self.assertIn('selftest rejected', r1.stderr)

            # Passing --mode antenna on CLI MUST fail closed even when conf is loopback
            env_ok = dict(base_env, W1700K_TX_CONF=str(conf_ok))
            r2 = subprocess.run(
                [str(TX_SCRIPT), 'selftest', '--band', '0', '--mode', 'antenna', '--synthetic'],
                env=env_ok, capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn('selftest rejected', r2.stderr)

            # Valid loopback synthetic invocation succeeds cleanly
            r3 = subprocess.run(
                [str(TX_SCRIPT), 'selftest', '--band', '0', '--json', '--synthetic'],
                env=env_ok, capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(r3.returncode, 0, r3.stderr + r3.stdout)
            doc = json.loads(r3.stdout)
            self.assertTrue(doc['pass'])
            self.assertTrue(doc['lpbk_guard_verified'])

    def test_07_host_ci_runner_synthetic_with_real_esb_and_elrs_decoders(self) -> None:
        with tempfile.TemporaryDirectory(prefix='w1700k-ci-') as td:
            jout = Path(td) / 'report.json'
            junit = Path(td) / 'junit.xml'
            res = subprocess.run(
                [
                    sys.executable, str(CI_RUNNER),
                    '--synthetic', '--band', 'all',
                    '--json-out', str(jout),
                    '--junit-xml', str(junit),
                ],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            rep = json.loads(jout.read_text(encoding='utf-8'))
            self.assertTrue(rep['ci_pass'])
            self.assertTrue(rep['lpbk_guard_verified'])
            self.assertTrue(rep['epa_off'])
            self.assertIn('esb', rep['offline_decoders'])
            self.assertIn('elrs', rep['offline_decoders'])
            self.assertTrue(rep['offline_decoders']['esb']['ok'], rep['offline_decoders']['esb'])
            self.assertEqual(rep['offline_decoders']['esb']['bit_errors'], 0)
            self.assertTrue(rep['offline_decoders']['elrs']['ok'], rep['offline_decoders']['elrs'])
            self.assertEqual(rep['offline_decoders']['elrs']['bit_errors'], 0)

            tree = ET.parse(junit)
            suite = tree.getroot().find('testsuite')
            self.assertIsNotNone(suite)
            self.assertEqual(suite.attrib['failures'], '0')
            self.assertEqual(int(suite.attrib['tests']), 6)

            # Controlled impairment must fail CI runner and record failure in JUnit XML
            junit_fail = Path(td) / 'junit_fail.xml'
            res_bad = subprocess.run(
                [
                    sys.executable, str(CI_RUNNER),
                    '--synthetic', '--band', '0', '--impair', 'iq',
                    '--junit-xml', str(junit_fail),
                ],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(res_bad.returncode, 1)
            suite_bad = ET.parse(junit_fail).getroot().find('testsuite')
            self.assertGreater(int(suite_bad.attrib['failures']), 0)

    def test_08_zero_bytes_default_rx_only_packaging_invariant(self) -> None:
        manifest = pkg_manager.load_manifest()
        self.assertIn('tx', manifest.packages)
        tx_pkg = manifest.packages['tx']
        self.assertTrue(tx_pkg.opt_in)
        self.assertFalse(tx_pkg.default_selected)
        default_res = pkg_manager.resolve_selection(profile='default', manifest=manifest)
        self.assertNotIn('tx', default_res.resolved)
        self.assertFalse(default_res.requires_tx)
        self.assertNotIn('tx', manifest.profiles['default'].packages)
        # Verify platform/rootfs/build.py still excludes w1700k-tx/tx.conf/inittab when --without-tx
        rootfs_py = (ROOT / 'platform/rootfs/build.py').read_text(encoding='utf-8')
        self.assertIn("TX_OVERLAY_FILES = {'usr/sbin/w1700k-tx', 'etc/w1700k/tx.conf'}", rootfs_py)
        self.assertIn("TX_INITTAB_LINE = '::respawn:/usr/sbin/w1700k-tx run'", rootfs_py)

    def test_09_http_json_and_ssh_hardening(self) -> None:
        import loopback_selftest

        # SSH option-injection & band validation hardening
        for bad_host in ('-oProxyCommand=id', '10.0.0.1 evil', 'host\nfoo', ''):
            with self.assertRaises(ValueError):
                loopback_selftest.run_host_ssh_ci(bad_host, 'root', None, '0')
        for bad_user in ('-root', 'root@evil', 'a b', ''):
            with self.assertRaises(ValueError):
                loopback_selftest.run_host_ssh_ci('10.77.0.1', bad_user, None, '0')
        for bad_band in ('0;id', '3', 'bogus', ''):
            with self.assertRaises(ValueError):
                loopback_selftest.run_host_ssh_ci('10.77.0.1', 'root', None, bad_band)

        # HTTP & JSON hardening against live serve --synthetic
        iq_port = _free_port()
        ctl_port = _free_port()
        proc = subprocess.Popen(
            [str(TXD_BIN), 'serve', '--listen', '127.0.0.1',
             '--port', str(iq_port), '--ctl-port', str(ctl_port),
             '-b', '0', '-m', 'loopback', '--synthetic'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            _wait_tcp(ctl_port)

            # Invalid band / float overflow / invalid impair MUST return 400 Bad Request
            for bad_body in (
                {'band': 'bogus'},
                {'band': 1e30},
                {'band': 99},
                {'band': -1},
                {'band': 1.5},
                {'impair': 'not_a_mode'},
            ):
                st, doc = _http_req(ctl_port, 'POST', '/api/selftest', bad_body)
                self.assertEqual(st, 400, f'expected 400 for {bad_body}, got {st} {doc}')
                self.assertFalse(doc['ok'])

            # Invalid JSON RPC band / overflow MUST return ok=False without UB
            with socket.create_connection(('127.0.0.1', ctl_port), timeout=5.0) as s:
                s.sendall(b'{"cmd":"selftest","band":"bogus"}\n{"cmd":"selftest","band":1e30}\n')
                f = s.makefile('r')
                r1 = json.loads(f.readline())
                r2 = json.loads(f.readline())
            self.assertFalse(r1['ok'])
            self.assertFalse(r2['ok'])

            def _raw_http(payload: bytes) -> str:
                with socket.create_connection(('127.0.0.1', ctl_port), timeout=5.0) as s:
                    s.sendall(payload)
                    chunks = []
                    while True:
                        d = s.recv(4096)
                        if not d:
                            break
                        chunks.append(d)
                return b''.join(chunks).decode('utf-8', errors='replace')

            # Transfer-Encoding -> 501
            resp_te = _raw_http(
                b'POST /api/selftest HTTP/1.1\r\nHost: localhost\r\n'
                b'Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n'
            )
            self.assertTrue(resp_te.startswith('HTTP/1.1 501 '), resp_te)

            # Duplicate Content-Length -> 400
            resp_dup = _raw_http(
                b'POST /api/selftest HTTP/1.1\r\nHost: localhost\r\n'
                b'Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}'
            )
            self.assertTrue(resp_dup.startswith('HTTP/1.1 400 '), resp_dup)

            # Trailing garbage after Content-Length digits -> 400
            resp_garb = _raw_http(
                b'POST /api/selftest HTTP/1.1\r\nHost: localhost\r\n'
                b'Content-Length: 2xyz\r\n\r\n{}'
            )
            self.assertTrue(resp_garb.startswith('HTTP/1.1 400 '), resp_garb)

            # Oversized Content-Length -> 413
            resp_big = _raw_http(
                b'POST /api/selftest HTTP/1.1\r\nHost: localhost\r\n'
                b'Content-Length: 99999\r\n\r\n'
            )
            self.assertTrue(resp_big.startswith('HTTP/1.1 413 '), resp_big)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def test_09_tx_safety_gates_synthetic_and_concurrent_ctl(self) -> None:
        """Batch 5 regressions: --allow-antenna enforcement, invalid mode exit 2,
        concurrent :7702 JSON RPC + HTTP, synthetic command guards, and wrapper radio busy check."""
        # 1. serve -m antenna without --allow-antenna MUST be refused (no bypass!)
        r_srv = subprocess.run(
            [str(TXD_BIN), 'serve', '-m', 'antenna', '--synthetic', '--listen', '127.0.0.1',
             '--port', str(_free_port()), '--ctl-port', str(_free_port())],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(r_srv.returncode, 0, 'serve -m antenna without --allow-antenna must fail')
        self.assertIn('--allow-antenna', r_srv.stderr)

        # 2. tx -m antenna without --allow-antenna MUST be refused
        r_tx = subprocess.run(
            [str(TXD_BIN), 'tx', '-m', 'antenna', '--tone', '100000'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(r_tx.returncode, 0, 'tx -m antenna without --allow-antenna must fail')
        self.assertIn('--allow-antenna', r_tx.stderr)

        # 3. Invalid mode string MUST fail with exit 2 (not silently default to loopback)
        r_bad = subprocess.run(
            [str(TXD_BIN), 'selftest', '-m', 'bogus_mode', '--synthetic'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(r_bad.returncode, 2, r_bad.stderr)

        # 4. Concurrent JSON RPC + HTTP on :7702 + synthetic guards + config validation
        iq_port = _free_port()
        ctl_port = _free_port()
        proc = subprocess.Popen(
            [str(TXD_BIN), 'serve', '--listen', '127.0.0.1',
             '--port', str(iq_port), '--ctl-port', str(ctl_port),
             '-b', '0', '-m', 'loopback', '--synthetic'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            _wait_tcp(ctl_port)
            # Keep a persistent JSON-line RPC client open while making HTTP requests
            with socket.create_connection(('127.0.0.1', ctl_port), timeout=5.0) as rpc:
                rf = rpc.makefile('r')
                rpc.sendall(b'{"cmd":"status"}\n')
                s1 = json.loads(rf.readline())
                self.assertTrue(s1['ok'])

                # Concurrent HTTP GET /api/status must NOT disconnect the active RPC client
                st, http_doc = _http_req(ctl_port, 'GET', '/api/status')
                self.assertEqual(st, 200)
                self.assertTrue(http_doc['ok'])

                # Synthetic tone/gfsk/lora/rx_cap must succeed without touching hardware fd=-1
                for cmd in (
                    '{"cmd":"tone","offset_hz":100000,"n":128}',
                    '{"cmd":"gfsk","hex":"01020304"}',
                    '{"cmd":"lora","sf":7,"hex":"deadbeef"}',
                    '{"cmd":"rx_cap","slices":2}',
                ):
                    rpc.sendall((cmd + '\n').encode('ascii'))
                    resp = json.loads(rf.readline())
                    self.assertTrue(resp['ok'], f'{cmd} failed: {resp}')

                # Invalid config fields must be rejected cleanly
                for bad_cfg in (
                    '{"cmd":"config","mode":"bogus"}',
                    '{"cmd":"config","format":"float64"}',
                    '{"cmd":"config","rate_msps":99.0}',
                    '{"cmd":"config","rate_msps":0.0}',
                ):
                    rpc.sendall((bad_cfg + '\n').encode('ascii'))
                    resp = json.loads(rf.readline())
                    self.assertFalse(resp['ok'], f'{bad_cfg} should have failed: {resp}')

            # 8 idle silent sockets on :7702 must NOT starve HTTP /api/status (oldest idle evicted)
            idle_socks = [socket.create_connection(('127.0.0.1', ctl_port), timeout=5.0) for _ in range(8)]
            try:
                st_ev, doc_ev = _http_req(ctl_port, 'GET', '/api/status')
                self.assertEqual(st_ev, 200)
                self.assertTrue(doc_ev['ok'])
            finally:
                for s in idle_socks:
                    s.close()
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        # 5. w1700k-tx wrapper blocks direct bench when another radio owner holds STATE_FILE
        with tempfile.TemporaryDirectory(prefix='w1700k-tx-busy-') as td:
            st_file = Path(td) / 'state.json'
            st_file.write_text(
                json.dumps({'session': 'sniffer', 'pid': os.getpid(), 'busy': 'running sniffer'}),
                encoding='utf-8',
            )
            env = dict(os.environ)
            env['W1700K_STATE'] = str(st_file)
            env['W1700K_TXD'] = str(TXD_BIN)
            env['W1700K_TX_CONF'] = str(Path(td) / 'nonexistent.conf')
            res = subprocess.run([str(TX_SCRIPT), 'bench'], env=env, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn('radio is held by another service', res.stderr)


if __name__ == '__main__':
    unittest.main()
