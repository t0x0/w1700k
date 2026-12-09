# SPDX-License-Identifier: MIT
"""Unit and E2E tests for T2-18: Authenticated Unit Control Socket (w1700k-ctld)
inside w1700k-hubd, plus host/w1700k CtlClient and transport='tcp' integration."""
import http.client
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'host'))

from w1700k import config, rf  # noqa: E402
from w1700k.ctl_client import CtlAuthError, CtlClient, CtlClientError  # noqa: E402

HUB_BUILD = ROOT / 'services/hub/build.py'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
HUB_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-hub'
CC = shutil.which(os.environ.get('CC', 'gcc')) or shutil.which('cc')
TEST_TOKEN = 'test-token-0123456789abcdef'


def _wait_port(path: Path, timeout: float = 5.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            txt = path.read_text(encoding='utf-8').strip()
            if txt.isdigit() and int(txt) > 0:
                return int(txt)
        time.sleep(0.03)
    raise TimeoutError(f'port file not ready: {path}')


@unittest.skipUnless(sys.platform == 'linux', 'Linux kernel headers / socket APIs (use `uv run build.py check` with Docker on macOS/Windows)')
class CtldCoreCTest(unittest.TestCase):
    """Compile and run tests/ctld_check.c with ASAN+UBSAN under strict -Os -Werror."""

    @unittest.skipUnless(CC, 'no C compiler')
    def test_ctld_check_asan_ubsan(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-ctld-c-') as td:
            exe = Path(td) / 'ctld_check'
            cmd = [
                CC, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                f'-I{ROOT / "services/hub/src"}',
                f'-I{ROOT / "include"}',
                f'-I{ROOT / "include/uapi"}',
                f'-I{ROOT / "firmware"}',
                f'-I{ROOT / "services/common/src"}',
                str(ROOT / 'tests/ctld_check.c'),
                str(ROOT / 'services/hub/src/ctld.c'),
                str(ROOT / 'services/common/src/radio.c'),
                '-lm', '-o', str(exe),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f'compile failed:\n{res.stderr}')
            run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, f'ctld_check failed:\n{run.stderr}\n{run.stdout}')
            self.assertIn('ALL ctld_check C tests passed!', run.stdout)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class CtldEndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if CC:
            env = dict(os.environ, CC=CC, CFLAGS='-Os -Wall -Wextra -Werror')
            subprocess.run([sys.executable, str(HUB_BUILD), 'host'], check=True, env=env)

    def _spawn_hub(self, td: Path, extra_args: list[str]):
        http_pf = td / 'hub.port'
        proc = subprocess.Popen(
            [str(HUB_BIN), '--listen', '127.0.0.1', '--port', '0',
             '--port-file', str(http_pf),
             '--state', str(td / 'state.json'),
             '--net-state', str(td / 'missing-net.json'),
             '--mesh-state', str(td / 'missing-mesh.json'),
             *extra_args],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        http_port = _wait_port(http_pf)
        return proc, http_port

    def _get_services(self, port: int) -> tuple[int, str, dict]:
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        conn.request('GET', '/api/services')
        resp = conn.getresponse()
        raw = resp.read().decode('utf-8')
        conn.close()
        return resp.status, raw, json.loads(raw)

    @unittest.skipUnless(CC, 'no C compiler')
    def test_disabled_by_default_and_unsafe_token_rejected(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-ctld-off-') as td:
            td = Path(td)
            ctl_pf = td / 'ctl.port'

            # 1. Missing token file -> ctld disabled, port NOT bound
            proc, http_port = self._spawn_hub(
                td, ['--ctl-token', str(td / 'missing.token'), '--ctl-port', '0', '--ctl-port-file', str(ctl_pf)],
            )
            try:
                status, _, body = self._get_services(http_port)
                self.assertEqual(status, 200)
                self.assertEqual(body['ctld'], {'enabled': False, 'port': 0})
                self.assertFalse(ctl_pf.exists())
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                proc.stderr.close()

            # 2. World-readable 0644 token file -> rejected, ctld stays disabled
            bad_perm = td / 'perm.token'
            bad_perm.write_text(TEST_TOKEN + '\n', encoding='utf-8')
            bad_perm.chmod(0o644)
            proc2, http_port2 = self._spawn_hub(
                td, ['--ctl-token', str(bad_perm), '--ctl-port', '0', '--ctl-port-file', str(ctl_pf)],
            )
            try:
                _, _, body2 = self._get_services(http_port2)
                self.assertEqual(body2['ctld'], {'enabled': False, 'port': 0})
                self.assertFalse(ctl_pf.exists())
            finally:
                proc2.terminate()
                proc2.wait(timeout=5)
                proc2.stderr.close()

            # 3. Short token (<16 chars) -> rejected, ctld stays disabled
            short_tok = td / 'short.token'
            short_tok.write_text('short123\n', encoding='utf-8')
            short_tok.chmod(0o600)
            proc3, http_port3 = self._spawn_hub(
                td, ['--ctl-token', str(short_tok), '--ctl-port', '0', '--ctl-port-file', str(ctl_pf)],
            )
            try:
                _, _, body3 = self._get_services(http_port3)
                self.assertEqual(body3['ctld'], {'enabled': False, 'port': 0})
                self.assertFalse(ctl_pf.exists())
            finally:
                proc3.terminate()
                proc3.wait(timeout=5)
                proc3.stderr.close()

    @unittest.skipUnless(CC, 'no C compiler')
    def test_authenticated_ctl_client_and_security_guards(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-ctld-e2e-') as td:
            td = Path(td)
            tok_file = td / 'ctl.token'
            tok_file.write_text(TEST_TOKEN + '\n', encoding='utf-8')
            tok_file.chmod(0o600)
            ctl_pf = td / 'ctl.port'
            # Multi-line pretty-printed state.json (regression for NDJSON framing)
            (td / 'state.json').write_text(
                json.dumps({'session': 'sdr', 'loaded': True, 'band': 1}, indent=2) + '\n',
                encoding='utf-8',
            )

            proc, http_port = self._spawn_hub(
                td,
                ['--ctl-token', str(tok_file), '--ctl-port', '0',
                 '--ctl-port-file', str(ctl_pf), '--ctl-dry-run'],
            )
            try:
                ctl_port = _wait_port(ctl_pf)
                status, raw, body = self._get_services(http_port)
                self.assertEqual(status, 200)
                self.assertEqual(body['ctld'], {'enabled': True, 'port': ctl_port})
                self.assertNotIn(TEST_TOKEN, raw, 'bearer token must NEVER leak in HTTP API')

                # Wrong / empty tokens rejected
                for bad_tok in ('', 'short', 'wrong-token-0123456789abcdef'):
                    with self.assertRaises(CtlAuthError):
                        with CtlClient('127.0.0.1', ctl_port, bad_tok) as bad_cli:
                            bad_cli.ping()

                # Brute-force: 3 failed auth attempts disconnect cleanly
                with socket.create_connection(('127.0.0.1', ctl_port), timeout=3.0) as s:
                    for _ in range(3):
                        s.sendall(b'{"op":"ping","token":"wrong-token-0123456789abcdef"}\n')
                        line = s.recv(1024)
                        self.assertIn(b'"unauthorized"', line)
                    self.assertEqual(s.recv(1024), b'', 'server must close socket after 3 auth fails')

                # Oversized line (> 4 KiB) receives line_too_long and disconnects cleanly
                with socket.create_connection(('127.0.0.1', ctl_port), timeout=3.0) as s:
                    s.sendall(b'{"op":"ping","pad":"' + b'A' * 4200 + b'"}\n')
                    line = s.recv(1024)
                    self.assertIn(b'"line_too_long"', line)
                    self.assertEqual(s.recv(1024), b'')

                # Empty line & embedded NUL before newline return bad_json
                with socket.create_connection(('127.0.0.1', ctl_port), timeout=3.0) as s:
                    s.sendall(b'\n')
                    self.assertIn(b'"bad_json"', s.recv(1024))
                    s.sendall(b'{"op":"ping"}\x00junk\n')
                    self.assertIn(b'"bad_json"', s.recv(1024))

                # Valid authenticated persistent TCP session: ping, status, tune, gain, filter, rate
                with CtlClient('127.0.0.1', ctl_port, token_file=tok_file) as cli:
                    t0 = time.monotonic()
                    pong = cli.ping()
                    dt_ms = (time.monotonic() - t0) * 1000.0
                    self.assertTrue(pong['ok'])
                    self.assertEqual(pong['proto'], 1)
                    self.assertLess(dt_ms, 500.0)

                    res_tune = cli.tune(0, freq_mhz=2442.0)
                    self.assertEqual(res_tune['freq_hz'], 2442000000)
                    self.assertTrue(res_tune['locked'])

                    res_gain = cli.gain(0, lna=3, lpf=6, chain=1)
                    self.assertEqual((res_gain['lna'], res_gain['lpf'], res_gain['chain']), (3, 6, 1))

                    res_flt = cli.filter(0, 160)
                    self.assertEqual(res_flt['mhz'], 160)

                    res_rate = cli.rate(0, 80)
                    self.assertEqual((res_rate['msps'], res_rate['bw']), (80, 1))

                    st = cli.status(band=0)
                    self.assertTrue(st['dry_run'])
                    self.assertEqual(st['freq_hz'], 2442000000)
                    self.assertEqual((st['lna'], st['lpf'], st['filter_mhz'], st['rate_msps']), (3, 6, 160, 80))
                    self.assertEqual(st['state']['session'], 'sdr')

                    # AGC mode
                    res_agc = cli.gain(0)
                    self.assertTrue(res_agc['agc'])
                    self.assertTrue(cli.status(band=0)['agc'])

                    # OOB freq & unknown op rejected cleanly while keeping session alive
                    with self.assertRaises(CtlClientError):
                        cli.tune(0, freq_mhz=5800.0)
                    with self.assertRaises(CtlClientError):
                        cli.request('shell', cmd='id')
                    self.assertTrue(cli.ping()['ok'])

                # host/w1700k config.parse() + rf.open_session() transport="tcp" end-to-end
                cfg = config.parse({
                    'unit': {
                        'host': '127.0.0.1',
                        'transport': 'tcp',
                        'ctl_port': ctl_port,
                        'ctl_token_file': str(tok_file),
                    },
                })
                self.assertEqual(cfg.unit.transport, 'tcp')
                sess = rf.open_session(cfg.unit)
                try:
                    self.assertIsInstance(sess, rf.TcpCtlSession)
                    self.assertEqual(rf.tune(sess, 1, 5250_000_000), 5250_000_000)
                    self.assertEqual(rf.set_gain(sess, 1, 2, 5)['lna'], 2)
                    self.assertEqual(rf.set_filter(sess, 1, 80)['mhz'], 80)
                    self.assertEqual(rf.set_rate(sess, 1, 160)['msps'], 160)
                    st1 = rf.status(sess, 1)
                    self.assertEqual(st1['freq_hz'], 5250_000_000)
                    self.assertEqual(st1['filter_mhz'], 80)
                finally:
                    sess.close()
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                stderr_txt = proc.stderr.read()
                proc.stderr.close()
                self.assertNotIn(TEST_TOKEN, stderr_txt, 'bearer token must NEVER appear in stderr logs')


    @unittest.skipUnless(CC, 'no C compiler')
    def test_hw_backend_rejects_unsupported_per_chain_gain(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-ctld-hw-') as td:
            td = Path(td)
            tok_file = td / 'ctl.token'
            tok_file.write_text(TEST_TOKEN + '\n', encoding='utf-8')
            tok_file.chmod(0o600)
            ctl_pf = td / 'ctl.port'
            proc, _ = self._spawn_hub(
                td,
                ['--ctl-token', str(tok_file), '--ctl-port', '0',
                 '--ctl-port-file', str(ctl_pf),
                 '--ctl-device', str(td / 'no-such-device')],
            )
            try:
                ctl_port = _wait_port(ctl_pf)
                with CtlClient('127.0.0.1', ctl_port, TEST_TOKEN) as cli:
                    with self.assertRaises(CtlClientError) as ctx:
                        cli.gain(0, lna=2, lpf=5, chain=1)
                    self.assertIn('per-chain gain', str(ctx.exception))
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                proc.stderr.close()

    @unittest.skipUnless(CC, 'no C compiler')
    def test_hw_backend_ownership_gate_allows_sdr_and_controller_blocks_autonomous_daemons(self):
        """Autonomous unit daemons (e.g. sniffer) must block hw ctld mutations & mailbox probes,
        while w1700k-sdrd ('sdr', except rate) and host Controller 8-hex sessions stay allowed."""
        with tempfile.TemporaryDirectory(prefix='w1700k-ctld-own-') as td:
            td = Path(td)
            tok_file = td / 'ctl.token'
            tok_file.write_text(TEST_TOKEN + '\n', encoding='utf-8')
            tok_file.chmod(0o600)
            ctl_pf = td / 'ctl.port'
            state_file = td / 'state.json'
            proc, _ = self._spawn_hub(
                td,
                ['--ctl-token', str(tok_file), '--ctl-port', '0',
                 '--ctl-port-file', str(ctl_pf),
                 '--ctl-device', str(td / 'no-such-device')],
            )
            try:
                ctl_port = _wait_port(ctl_pf)
                # Realistic ~950-byte state.json with "session" near byte ~850 (matching sniffd/sdrd/controller.py)
                pad_bands = {str(b): {'freq_hz': 2442000000 + b * 1000, 'rate_msps': 160, 'bw_mhz': 160,
                                      'agc': True, 'lna': 4, 'lpf': 9, 'filter_mhz': 160,
                                      'notes': 'x' * 160} for b in range(3)}

                def write_state(sess):
                    doc = {'version': 1, 'bands': pad_bands, 'rf': {'locked': [True, True, True]}, 'session': sess}
                    raw = json.dumps(doc)
                    self.assertGreater(len(raw), 750)
                    state_file.write_text(raw + '\n', encoding='utf-8')

                with CtlClient('127.0.0.1', ctl_port, TEST_TOKEN) as cli:
                    # 1. Autonomous sniffer owns radio -> status reports busy without poking hw; tune rejected as busy
                    write_state('sniffer')
                    st = cli.status(0)
                    self.assertTrue(st.get('busy'))
                    self.assertEqual(st.get('owner'), 'sniffer')
                    with self.assertRaises(CtlClientError) as ctx:
                        cli.tune(0, freq_mhz=2442.0)
                    self.assertIn('radio busy (owned by sniffer)', str(ctx.exception))

                    # 2. w1700k-sdrd ('sdr') -> tune passes ownership gate (hits missing device), rate rejected as busy
                    write_state('sdr')
                    st_sdr = cli.status(0)
                    self.assertFalse(st_sdr.get('busy', False))
                    with self.assertRaises(CtlClientError) as ctx:
                        cli.tune(0, freq_mhz=2442.0)
                    self.assertNotIn('radio busy', str(ctx.exception))
                    self.assertIn('radio device unavailable', str(ctx.exception))
                    with self.assertRaises(CtlClientError) as ctx:
                        cli.rate(0, 160)
                    self.assertIn('radio busy (owned by sdr)', str(ctx.exception))

                    # 3. Host Controller 8-hex-char session token -> tune & rate both pass ownership gate
                    write_state('a1b2c3d4')
                    st_ctl = cli.status(0)
                    self.assertFalse(st_ctl.get('busy', False))
                    with self.assertRaises(CtlClientError) as ctx:
                        cli.tune(0, freq_mhz=2442.0)
                    self.assertNotIn('radio busy', str(ctx.exception))
                    with self.assertRaises(CtlClientError) as ctx:
                        cli.rate(0, 160)
                    self.assertNotIn('radio busy', str(ctx.exception))
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                proc.stderr.close()

    def test_ctl_client_transparent_reconnect_after_server_fin(self):
        import threading

        conns = [0]
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0))
        port = srv.getsockname()[1]
        srv.listen(4)

        def serve():
            # Connection 1: accept auth, then close cleanly (simulating idle timeout FIN)
            c1, _ = srv.accept()
            conns[0] += 1
            c1.recv(1024)
            c1.sendall(b'{"ok":true,"op":"auth","proto":1}\n')
            c1.shutdown(socket.SHUT_WR)
            c1.close()
            # Connection 2: accept auth + ping
            c2, _ = srv.accept()
            conns[0] += 1
            c2.recv(1024)
            c2.sendall(b'{"ok":true,"op":"auth","proto":1}\n')
            c2.recv(1024)
            c2.sendall(b'{"ok":true,"op":"ping","proto":1,"uptime_s":42}\n')
            c2.close()
            srv.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        with CtlClient('127.0.0.1', port, TEST_TOKEN, timeout=3.0) as cli:
            time.sleep(0.05)  # let FIN arrive on c1
            pong = cli.ping()
            self.assertTrue(pong['ok'])
            self.assertEqual(pong['uptime_s'], 42)
        t.join(timeout=3.0)
        self.assertEqual(conns[0], 2)


class CtldConfigAndScriptTest(unittest.TestCase):
    def test_host_config_transport_validation(self):
        # Default remains backward-compatible 'ssh'
        c_def = config.parse({})
        self.assertEqual(c_def.unit.transport, 'ssh')
        self.assertEqual(c_def.unit.ctl_port, 7703)

        # transport='tcp' requires token or token_file
        with self.assertRaises(config.ConfigError):
            config.parse({'unit': {'transport': 'tcp'}})
        with self.assertRaises(config.ConfigError):
            config.parse({'unit': {'transport': 'bogus'}})
        with self.assertRaises(config.ConfigError):
            config.parse({'unit': {'ctl_port': True}})
        with self.assertRaises(config.ConfigError):
            config.parse({'unit': {'ctl_port': None}})
        with self.assertRaises(config.ConfigError):
            config.parse({'unit': {'ctl_port': 70000}})

        c_tcp = config.parse({'unit': {'transport': 'tcp', 'ctl_token': TEST_TOKEN}})
        self.assertEqual(c_tcp.unit.transport, 'tcp')
        self.assertEqual(c_tcp.unit.ctl_port, 7703)
        self.assertNotIn(TEST_TOKEN, repr(c_tcp.unit), 'ctl_token must never appear in UnitConfig repr')

    def test_w1700k_hub_script_ctld_args(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-hub-ctl-') as td:
            td = Path(td)
            conf = td / 'hub.conf'
            conf.write_text('HUB_ENABLE=1\nHUB_PORT=80\n', encoding='utf-8')
            env = dict(os.environ, W1700K_HUB_CONF=str(conf))
            env.pop('CTL_TOKEN_PATH', None)
            r1 = subprocess.run(['sh', str(HUB_SCRIPT), 'args'], capture_output=True, text=True, check=True, env=env)
            self.assertNotIn('--ctl-token', r1.stdout.splitlines())

            conf.write_text('HUB_ENABLE=1\nCTL_TOKEN_PATH=/etc/w1700k/ctl.token\nCTL_PORT=7703\n', encoding='utf-8')
            r2 = subprocess.run(['sh', str(HUB_SCRIPT), 'args'], capture_output=True, text=True, check=True, env=env)
            args2 = r2.stdout.splitlines()
            self.assertEqual(args2[args2.index('--ctl-token') + 1], '/etc/w1700k/ctl.token')
            self.assertEqual(args2[args2.index('--ctl-port') + 1], '7703')


if __name__ == '__main__':
    unittest.main()
