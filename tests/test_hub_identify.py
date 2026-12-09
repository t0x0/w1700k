# SPDX-License-Identifier: MIT
"""End-to-end tests for HUB-ID-01: Control Hub 'Identify' button, device dropdown,
60 s alternating red/blue front LED blink, runtime serial propagation across mesh,
and /peer/<node_id>/api/identify proxying.
"""
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
HUB_BUILD = ROOT / 'services/hub/build.py'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
MESH_BUILD = ROOT / 'services/mesh/build.py'
MESH_BIN = ROOT / 'services/mesh/build/host/w1700k-meshd'
HUB_HTML = ROOT / 'services/hub/web/index.html'
CC = shutil.which(os.environ.get('CC', 'gcc')) or shutil.which('cc')
NODE = shutil.which('node')


def _free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _http_req(port, method, path, payload=None, raw_body=None, timeout=5):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        hdrs = {}
        body = None
        if raw_body is not None:
            body = raw_body.encode('utf-8') if isinstance(raw_body, str) else raw_body
            hdrs['Content-Type'] = 'application/json'
        elif payload is not None:
            body = json.dumps(payload).encode('utf-8')
            hdrs['Content-Type'] = 'application/json'
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict(resp.getheaders()), data
    finally:
        conn.close()


def _wait_for_port_file(path, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            txt = path.read_text(encoding='utf-8').strip()
            if txt.isdigit() and int(txt) > 0:
                return int(txt)
        time.sleep(0.02)
    raise AssertionError(f'Timed out waiting for port file {path}')


def _wait_until(pred, timeout=5.0, interval=0.05, msg='condition not met'):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = pred()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f'Timed out ({timeout}s): {msg} (last={last!r})')


@unittest.skipUnless(CC, 'no C compiler')
class LedIdentifyCTest(unittest.TestCase):
    """Compile and run tests/led_identify_check.c under strict GCC and fatal ASAN+UBSAN."""

    def test_led_identify_strict_and_asan_ubsan(self):
        src = ROOT / 'tests/led_identify_check.c'
        inc = ROOT / 'kernel/w1700k_sdr'
        if str(ROOT / 'tools') not in sys.path:
            sys.path.insert(0, str(ROOT / 'tools'))
        import cbuild
        stack_flags = cbuild.first_accepted([CC], [['-Wstack-usage=16384'], []])
        with tempfile.TemporaryDirectory(prefix='w1700k-led-id-') as td:
            td = Path(td)
            strict_exe = td / 'led_identify_strict'
            cmd = [
                CC, '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror',
                *stack_flags, f'-I{inc}', str(src), '-lm', '-o', str(strict_exe),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f'strict compile failed:\n{r.stderr}')
            run = subprocess.run([str(strict_exe)], capture_output=True, text=True, timeout=15)
            self.assertEqual(run.returncode, 0, f'strict run failed:\n{run.stderr}\n{run.stdout}')
            self.assertIn('ALL led_identify_check C tests passed!', run.stdout)

            asan_exe = td / 'led_identify_asan'
            cmd_asan = [
                CC, '-std=c11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                '-fno-omit-frame-pointer', f'-I{inc}', str(src), '-lm', '-o', str(asan_exe),
            ]
            ra = subprocess.run(cmd_asan, capture_output=True, text=True)
            self.assertEqual(ra.returncode, 0, f'ASAN+UBSAN compile failed:\n{ra.stderr}')
            run_a = subprocess.run([str(asan_exe)], capture_output=True, text=True, timeout=15)
            self.assertEqual(run_a.returncode, 0, f'ASAN+UBSAN run failed:\n{run_a.stderr}\n{run_a.stdout}')
            self.assertIn('ALL led_identify_check C tests passed!', run_a.stdout)


@unittest.skipUnless(CC, 'no C compiler')
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class HubIdentifyAndMeshE2ETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = dict(os.environ, CC=CC, CFLAGS='-Os -Wall -Wextra -Werror -Wstack-usage=16384')
        subprocess.run([sys.executable, str(HUB_BUILD), 'host'], check=True, env=env)
        subprocess.run([sys.executable, str(MESH_BUILD), 'host'], check=True, env=env)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-hub-id-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.procs = []
        self.addCleanup(self._stop_all)

    def _stop_all(self):
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            if p.stdout:
                p.stdout.close()
            if p.stderr:
                p.stderr.close()

    def _spawn_hub(self, tag, *, serial_file, identify_file, mesh_state=None, mesh_port=0, reboot_cmd=None, extra_env=None):
        ndir = self.tmp / f'hub-{tag}'
        ndir.mkdir(parents=True, exist_ok=True)
        pf = ndir / 'hub.port'
        env = dict(os.environ)
        env['W1700K_LED_IDENTIFY_FILE'] = str(identify_file)
        env['W1700K_SERIAL_FILE'] = str(serial_file)
        if extra_env:
            env.update(extra_env)
        cmd = [
            str(HUB_BIN),
            '--listen', '127.0.0.1',
            '--port', '0',
            '--port-file', str(pf),
            '--state', str(ndir / 'radio.json'),
            '--net-dir', str(ndir / 'no-net-dir'),
            '--net-state', str(ndir / 'no-net.json'),
            '--mesh-state', str(mesh_state or (ndir / 'no-mesh.json')),
            '--mesh-port', str(mesh_port),
        ]
        if reboot_cmd:
            cmd += ['--reboot-cmd', str(reboot_cmd)]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.procs.append(p)
        port = _wait_for_port_file(pf)
        return {'port': port, 'proc': p, 'dir': ndir, 'identify_file': Path(identify_file)}

    def _spawn_mesh(self, node_id, mac, udp_port, peer_ports, *, hub_port, serial_file, prio=100):
        ndir = self.tmp / f'mesh-{node_id}'
        ndir.mkdir(parents=True, exist_ok=True)
        role_script = ndir / 'role-ctl'
        role_script.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        role_script.chmod(0o755)
        pf = ndir / 'mesh.port'
        env = dict(os.environ)
        env['W1700K_SERIAL_FILE'] = str(serial_file)
        peers_csv = ','.join(f'127.0.0.1:{p}' for p in peer_ports)
        cmd = [
            str(MESH_BIN),
            '--conf', str(ndir / 'no-mesh.conf'),
            '--run-dir', str(ndir),
            '--node-id', node_id,
            '--mac', mac,
            '--advertise-ip', '127.0.0.1',
            '--hub-port', str(hub_port),
            '--udp-bind', '127.0.0.1',
            '--udp-port', str(udp_port),
            '--no-mcast',
            '--peers', peers_csv,
            '--http-listen', '127.0.0.1',
            '--http-port', '0',
            '--http-port-file', str(pf),
            '--role-script', str(role_script),
            '--net-state', str(ndir / 'no-net.json'),
            '--radio-state', str(ndir / 'no-radio.json'),
            '--prio', str(prio),
            '--beacon-ms', '150',
            '--lease-ms', '800',
            '--stepdown-ms', '3000',
        ]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        self.procs.append(p)
        http_port = _wait_for_port_file(pf)
        return {'id': node_id, 'http_port': http_port, 'state_file': ndir / 'state.json', 'proc': p}

    def test_identify_api_lifecycle_validation_and_serial(self):
        # Device-tree string property often ends with NUL byte; verify sanitization too
        serial_file = self.tmp / 'dt-serial'
        serial_file.write_bytes(b'  SIM-UNIT-0042\x00\n')
        id_file = self.tmp / 'led-run/identify'
        hub = self._spawn_hub('single', serial_file=serial_file, identify_file=id_file)

        # 1. Initial GET /api/identify -> inactive
        st, _, raw = _http_req(hub['port'], 'GET', '/api/identify')
        self.assertEqual(st, 200)
        d = json.loads(raw)
        self.assertFalse(d['active'])
        self.assertEqual(d['remaining_s'], 0)

        # 2. GET /api/services exposes runtime system.serial and identify_remaining_s=0
        st, _, raw = _http_req(hub['port'], 'GET', '/api/services')
        self.assertEqual(st, 200)
        svc = json.loads(raw)
        self.assertEqual(svc['system']['serial'], 'SIM-UNIT-0042')
        self.assertEqual(svc['system']['identify_remaining_s'], 0)

        # 3. POST /api/identify with duration_s=60 writes monotonic-ms file atomically
        st, _, raw = _http_req(hub['port'], 'POST', '/api/identify', payload={'duration_s': 60})
        self.assertEqual(st, 200)
        d = json.loads(raw)
        self.assertEqual(d, {'ok': True, 'active': True, 'remaining_s': 60, 'duration_s': 60})
        self.assertTrue(id_file.is_file())
        until_ms = int(id_file.read_text(encoding='utf-8').strip())
        now_mono_ms = int(time.monotonic() * 1000)
        self.assertGreater(until_ms, now_mono_ms + 50_000)
        self.assertLess(until_ms, now_mono_ms + 65_000)

        # 4. Subsequent GET /api/identify and GET /api/services reflect active countdown
        st, _, raw = _http_req(hub['port'], 'GET', '/api/identify')
        self.assertEqual(st, 200)
        d = json.loads(raw)
        self.assertTrue(d['active'])
        self.assertGreaterEqual(d['remaining_s'], 55)
        self.assertLessEqual(d['remaining_s'], 60)

        st, _, raw = _http_req(hub['port'], 'GET', '/api/services')
        self.assertEqual(st, 200)
        svc = json.loads(raw)
        self.assertGreaterEqual(svc['system']['identify_remaining_s'], 55)

        # 5. POST /api/identify {"stop": true} unlinks file & clears state
        st, _, raw = _http_req(hub['port'], 'POST', '/api/identify', payload={'stop': True})
        self.assertEqual(st, 200)
        d = json.loads(raw)
        self.assertEqual(d, {'ok': True, 'active': False, 'remaining_s': 0, 'duration_s': 0})
        self.assertFalse(id_file.exists())

        st, _, raw = _http_req(hub['port'], 'GET', '/api/identify')
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw), {'active': False, 'remaining_s': 0})

        # 6. Empty POST body defaults cleanly to 60 s
        st, _, raw = _http_req(hub['port'], 'POST', '/api/identify', raw_body='')
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)['duration_s'], 60)

        # 7. Strict 400 validation on malformed / out-of-range payloads
        for bad in (
            '{malformed',
            '{"duration_s": 0}',
            '{"duration_s": -10}',
            '{"duration_s": 301}',
            '{"duration_s": 60.5}',
            '{"duration_s": "60"}',
            '{"stop": "true"}',
            '{"duration_s": 60} trailing',
            '{"duration_s": 60,}',
            '[60]',
        ):
            with self.subTest(bad=bad):
                st, _, raw = _http_req(hub['port'], 'POST', '/api/identify', raw_body=bad)
                self.assertEqual(st, 400, f'expected 400 for {bad!r}, got {st}: {raw!r}')
                self.assertFalse(json.loads(raw)['ok'])

        # 8. Wrong HTTP method -> 405
        st, _, _ = _http_req(hub['port'], 'DELETE', '/api/identify')
        self.assertEqual(st, 405)

    def test_missing_serial_file_graceful_fallback(self):
        hub = self._spawn_hub(
            'noserial',
            serial_file=self.tmp / 'does-not-exist-serial',
            identify_file=self.tmp / 'noserial-id',
            extra_env={'W1700K_PROC_MTD': str(self.tmp / 'no-proc-mtd')},
        )
        st, _, raw = _http_req(hub['port'], 'GET', '/api/services')
        self.assertEqual(st, 200)
        svc = json.loads(raw)
        self.assertEqual(svc['system']['serial'], '')
        self.assertEqual(svc['system']['identify_remaining_s'], 0)

    def test_calibration_mtd_readonly_serial_fallback_and_startup_cache(self):
        proc_mtd = self.tmp / 'proc_mtd'
        mtd_dir = self.tmp / 'mtd_dev'
        mtd_dir.mkdir()
        proc_mtd.write_text(
            'dev:    size   erasesize  name\n'
            'mtd0: 00100000 00040000 "loader"\n'
            'mtd1: 00100000 00040000 "u-boot-env"\n'
            'mtd2: 00200000 00040000 "calibration"\n'
            'mtd3: 04000000 00040000 "system"\n',
            encoding='utf-8',
        )
        mtd2ro = mtd_dir / 'mtd2ro'
        payload = (
            b'board_rev=1\n'
            b'serial_number=W1700KTEST000001\x00'
            b'extra_field=ignored\n'
            + b'\xff' * 1024
        )
        mtd2ro.write_bytes(payload)
        mtd2ro.chmod(0o444)  # Strictly read-only: any O_RDWR/O_WRONLY open fails

        mtd_env = {
            'W1700K_PROC_MTD': str(proc_mtd),
            'W1700K_MTD_DIR': str(mtd_dir),
        }
        # 1. w1700k-hubd falls back to /dev/mtd2ro when DT serial file is absent
        hub = self._spawn_hub(
            'mtd-fallback',
            serial_file=self.tmp / 'absent-dt-serial',
            identify_file=self.tmp / 'mtd-id',
            extra_env=mtd_env,
        )
        st, _, raw = _http_req(hub['port'], 'GET', '/api/services')
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)['system']['serial'], 'W1700KTEST000001')

        # Remove mock mtd2ro while hubd is live: cached-once-at-startup serial remains intact (0 poll reads!)
        mtd2ro.unlink()
        st, _, raw = _http_req(hub['port'], 'GET', '/api/services')
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)['system']['serial'], 'W1700KTEST000001')

        # 2. w1700k-meshd ALSO resolves the same read-only calibration MTD serial
        mtd2ro.write_bytes(payload)
        mtd2ro.chmod(0o444)
        mesh_env = dict(os.environ, W1700K_SERIAL_FILE=str(self.tmp / 'absent-dt-serial'), **mtd_env)
        dr = subprocess.run(
            [str(MESH_BIN), '--conf', str(self.tmp / 'no-mesh.conf'), '--dry-run'],
            capture_output=True, text=True, check=True, env=mesh_env,
        )
        self.assertEqual(json.loads(dr.stdout)['serial'], 'W1700KTEST000001')

    def test_two_node_mesh_serial_propagation_and_peer_identify_proxy(self):
        ser_a = self.tmp / 'ser-a'
        ser_b = self.tmp / 'ser-b'
        ser_a.write_text('SIM-ALPHA-01\n', encoding='utf-8')
        ser_b.write_text('SIM-BETA-02\n', encoding='utf-8')

        id_a = self.tmp / 'id-a/identify'
        id_b = self.tmp / 'id-b/identify'

        # Start Hub B first so we know its bound HTTP port for Mesh B's --hub-port
        hub_b = self._spawn_hub('peer-b', serial_file=ser_b, identify_file=id_b)

        u1, u2 = _free_udp_port(), _free_udp_port()
        mesh_a = self._spawn_mesh(
            'alpha1', '02:aa:00:00:00:01', u1, [u2],
            hub_port=18080, serial_file=ser_a, prio=200,
        )
        mesh_b = self._spawn_mesh(
            'beta2', '02:aa:00:00:00:02', u2, [u1],
            hub_port=hub_b['port'], serial_file=ser_b, prio=100,
        )

        # Wait until Mesh A sees paired+online peer beta2 with its propagated serial & IP
        def mesh_converged():
            st, _, raw = _http_req(mesh_a['http_port'], 'GET', '/api/state')
            if st != 200:
                return None
            d = json.loads(raw)
            if not d.get('is_leader'):
                return None
            peers = [p for p in d.get('peers', []) if p.get('node_id') == 'beta2' and p.get('paired') and p.get('online')]
            if not peers or peers[0].get('serial') != 'SIM-BETA-02':
                return None
            return d

        mstate = _wait_until(mesh_converged, timeout=6.0, msg='2-node mesh serial propagation')
        self.assertEqual(mstate['self']['serial'], 'SIM-ALPHA-01')
        self.assertEqual(mstate['leader']['serial'], 'SIM-ALPHA-01')
        self.assertEqual(mstate['peers'][0]['serial'], 'SIM-BETA-02')
        self.assertEqual(mstate['peers'][0]['ip'], '127.0.0.1')

        # Start Leader Hub A wired to Mesh A's state.json & HTTP port
        hub_a = self._spawn_hub(
            'leader-a',
            serial_file=ser_a,
            identify_file=id_a,
            mesh_state=mesh_a['state_file'],
            mesh_port=mesh_a['http_port'],
        )

        # Verify Hub A /api/services + /api/mesh/state expose BOTH units' serials & IPs
        st, _, raw = _http_req(hub_a['port'], 'GET', '/api/services')
        self.assertEqual(st, 200)
        svc = json.loads(raw)
        self.assertEqual(svc['system']['serial'], 'SIM-ALPHA-01')
        self.assertEqual(svc['mesh']['self']['serial'], 'SIM-ALPHA-01')
        self.assertEqual(svc['mesh']['peers'][0]['serial'], 'SIM-BETA-02')
        self.assertEqual(svc['mesh']['peers'][0]['ip'], '127.0.0.1')

        st, _, raw = _http_req(hub_a['port'], 'GET', '/api/mesh/state')
        self.assertEqual(st, 200)
        ms = json.loads(raw)
        self.assertEqual(ms['self']['serial'], 'SIM-ALPHA-01')
        self.assertEqual(ms['peers'][0]['serial'], 'SIM-BETA-02')

        # Proxy POST /peer/beta2/api/identify -> blinks ONLY peer B (never leader A!)
        st, _, raw = _http_req(hub_a['port'], 'POST', '/peer/beta2/api/identify', payload={'duration_s': 60})
        self.assertEqual(st, 200)
        d = json.loads(raw)
        self.assertTrue(d['ok'])
        self.assertTrue(d['active'])
        self.assertEqual(d['duration_s'], 60)
        self.assertTrue(id_b.is_file())
        self.assertFalse(id_a.exists())

        # Proxy GET /peer/beta2/api/identify -> active
        st, _, raw = _http_req(hub_a['port'], 'GET', '/peer/beta2/api/identify')
        self.assertEqual(st, 200)
        d = json.loads(raw)
        self.assertTrue(d['active'])
        self.assertGreaterEqual(d['remaining_s'], 55)

        # Proxy POST /peer/beta2/api/identify {"stop": true} -> cancels peer B
        st, _, raw = _http_req(hub_a['port'], 'POST', '/peer/beta2/api/identify', payload={'stop': True})
        self.assertEqual(st, 200)
        self.assertFalse(json.loads(raw)['active'])
        self.assertFalse(id_b.exists())

        # SSRF guard: unknown/unpaired peer rejected with 403
        st, _, _ = _http_req(hub_a['port'], 'POST', '/peer/rogue99/api/identify', payload={'duration_s': 60})
        self.assertEqual(st, 403)

    def test_reboot_api_validation_detached_exec_and_mesh_peer_proxy(self):
        """E2E: POST /api/reboot validates method/JSON, executes detached --reboot-cmd
        after returning 200 OK, deduplicates rapid repeats, and works via /peer/<id>/api/reboot."""
        ser_a = self.tmp / 'reb-serial-a'
        ser_b = self.tmp / 'reb-serial-b'
        ser_a.write_text('SIM-REBOOT-A1\n', encoding='utf-8')
        ser_b.write_text('SIM-REBOOT-B2\n', encoding='utf-8')

        mark_a = self.tmp / 'rebooted-a.log'
        mark_b = self.tmp / 'rebooted-b.log'
        cmd_a = self.tmp / 'mock-reboot-a.sh'
        cmd_b = self.tmp / 'mock-reboot-b.sh'
        cmd_a.write_text(f'#!/bin/sh\necho reboot-a >> "{mark_a}"\n', encoding='utf-8')
        cmd_b.write_text(f'#!/bin/sh\necho reboot-b >> "{mark_b}"\n', encoding='utf-8')
        cmd_a.chmod(0o755)
        cmd_b.chmod(0o755)

        udp_a, udp_b = _free_udp_port(), _free_udp_port()
        mesh_state_a = self.tmp / 'mesh-ralph1/state.json'
        mesh_state_b = self.tmp / 'mesh-rbeta2/state.json'

        hub_a = self._spawn_hub('reb-a', serial_file=ser_a, identify_file=self.tmp / 'rid-a',
                                mesh_state=mesh_state_a, reboot_cmd=cmd_a)
        hub_b = self._spawn_hub('reb-b', serial_file=ser_b, identify_file=self.tmp / 'rid-b',
                                mesh_state=mesh_state_b, reboot_cmd=cmd_b)

        self._spawn_mesh('ralph1', '02:aa:bb:cc:22:01', udp_a, [udp_b],
                         hub_port=hub_a['port'], serial_file=ser_a, prio=200)
        self._spawn_mesh('rbeta2', '02:aa:bb:cc:22:02', udp_b, [udp_a],
                         hub_port=hub_b['port'], serial_file=ser_b, prio=100)

        def peer_ready():
            st, _, raw = _http_req(hub_a['port'], 'GET', '/api/services')
            if st != 200:
                return None
            peers = (json.loads(raw).get('mesh') or {}).get('peers') or []
            for p in peers:
                if p.get('node_id') == 'rbeta2' and p.get('paired') and p.get('online'):
                    return p
            return None

        _wait_until(peer_ready, timeout=6.0, msg='mesh peer rbeta2 online')

        # Method & payload validation (strict explicit {"confirm": true} required)
        st, _, _ = _http_req(hub_a['port'], 'GET', '/api/reboot')
        self.assertEqual(st, 405)
        st, _, _ = _http_req(hub_a['port'], 'POST', '/api/reboot', raw_body='')
        self.assertEqual(st, 400)
        st, _, _ = _http_req(hub_a['port'], 'POST', '/api/reboot', payload={})
        self.assertEqual(st, 400)
        st, _, _ = _http_req(hub_a['port'], 'POST', '/api/reboot', payload={'confirm': False})
        self.assertEqual(st, 400)
        st, _, _ = _http_req(hub_a['port'], 'POST', '/api/reboot', raw_body='not-json')
        self.assertEqual(st, 400)
        self.assertFalse(mark_a.exists())

        # Proxy POST /peer/rbeta2/api/reboot -> triggers ONLY peer B
        st, _, raw = _http_req(hub_a['port'], 'POST', '/peer/rbeta2/api/reboot', payload={'confirm': True})
        self.assertEqual(st, 200)
        d = json.loads(raw)
        self.assertTrue(d['ok'])
        self.assertTrue(d['rebooting'])
        _wait_until(lambda: mark_b.is_file() and 'reboot-b' in mark_b.read_text(encoding='utf-8'),
                    timeout=3.0, msg='peer B detached reboot executed')
        self.assertFalse(mark_a.exists())

        # Cooldown prevents duplicate spawn on peer B
        st, _, raw = _http_req(hub_a['port'], 'POST', '/peer/rbeta2/api/reboot', payload={'confirm': True})
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw).get('already_pending'))
        time.sleep(0.4)
        self.assertEqual(len(mark_b.read_text(encoding='utf-8').splitlines()), 1)

        # Direct self POST /api/reboot -> triggers leader A
        st, _, raw = _http_req(hub_a['port'], 'POST', '/api/reboot', payload={'confirm': True})
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw)['rebooting'])
        _wait_until(lambda: mark_a.is_file() and 'reboot-a' in mark_a.read_text(encoding='utf-8'),
                    timeout=3.0, msg='self detached reboot executed')

        # SSRF guard: unknown peer rejected with 403
        st, _, _ = _http_req(hub_a['port'], 'POST', '/peer/rogue99/api/reboot', payload={'confirm': True})
        self.assertEqual(st, 403)


class HubIdentifyUiAndDeployTest(unittest.TestCase):
    def test_hub_spa_identify_dom_hygiene_and_dropdown_logic(self):
        html = HUB_HTML.read_text(encoding='utf-8')
        # Header Identify & Reboot buttons & dropdowns present next to Refresh
        self.assertIn('id="btn-identify"', html)
        self.assertIn('id="identify-menu"', html)
        self.assertIn('id="identify-bar"', html)
        self.assertIn('id="btn-reboot"', html)
        self.assertIn('id="reboot-menu"', html)
        self.assertLess(html.index('id="btn-identify"'), html.index('id="btn-reboot"'))
        self.assertLess(html.index('id="btn-reboot"'), html.index('id="btn-refresh"'))
        self.assertIn('./api/identify', html)
        self.assertIn("'/api/identify'", html)
        self.assertIn('./api/reboot', html)
        self.assertIn("'/api/reboot'", html)

        # Zero external CDN script/link references
        self.assertNotRegex(html, r'<(?:script|link)[^>]+https?://')

        # Strictly DOM-only in Identify JS section (zero innerHTML/outerHTML/document.write)
        id_start = html.index('function identifyDeviceKey')
        id_end = html.index('async function poll()')
        id_js = html[id_start:id_end]
        for forbidden in ('innerHTML', 'outerHTML', 'document.write'):
            self.assertNotIn(forbidden, id_js)

        if NODE:
            scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.S)
            self.assertTrue(scripts)
            full_js = '\n'.join(scripts)
            with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as f:
                f.write(full_js)
                js_path = Path(f.name)
            try:
                r = subprocess.run([NODE, '--check', str(js_path)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f'node --check failed:\n{r.stderr}')
            finally:
                js_path.unlink(missing_ok=True)

            # Execute buildIdentifyDevices in Node for 1-device standalone & 2-device mesh
            harness = (
                "const window = {location: {hostname: '10.77.0.1'}};\n"
                "function unitHost() { return window.location.hostname; }\n"
                "function validIpv4(s) { return typeof s === 'string' && /^(\\d{1,3}\\.){3}\\d{1,3}$/.test(s); }\n"
                + id_js[:id_js.index('function syncSelfIdentifyFromHub')]
                + "\nconst solo = buildIdentifyDevices({system: {serial: 'SIM-SOLO-01', interfaces: [{name: 'eth1', ipv4: '10.77.0.1', internal: false}]}, mesh: null});\n"
                + "const duo = buildIdentifyDevices({\n"
                + "  system: {serial: 'SIM-A-01', interfaces: []},\n"
                + "  mesh: {\n"
                + "    is_leader: true,\n"
                + "    self: {node_id: 'a1', serial: 'SIM-A-01', ip: '192.168.10.11'},\n"
                + "    peers: [{node_id: 'b2', serial: 'SIM-B-02', ip: '192.168.10.12', paired: true, online: true, is_leader: false}]\n"
                + "  }\n"
                + "});\n"
                + "console.log(JSON.stringify({solo, duo}));\n"
            )
            res = subprocess.run([NODE, '-e', harness], capture_output=True, text=True, check=True)
            out = json.loads(res.stdout)
            # Standalone single-device mesh ALWAYS produces 1 dropdown item with serial + IP
            self.assertEqual(len(out['solo']), 1)
            self.assertEqual(out['solo'][0]['serial'], 'SIM-SOLO-01')
            self.assertEqual(out['solo'][0]['ip'], '10.77.0.1')
            self.assertTrue(out['solo'][0]['is_self'])
            # 2-node mesh produces 2 dropdown items with both serials & IPs
            self.assertEqual(len(out['duo']), 2)
            self.assertEqual((out['duo'][0]['serial'], out['duo'][0]['ip']), ('SIM-A-01', '192.168.10.11'))
            self.assertEqual((out['duo'][1]['serial'], out['duo'][1]['ip']), ('SIM-B-02', '192.168.10.12'))

    def test_sandbox_deploy_pack_led_stages_binary(self):
        spec = importlib.util.spec_from_file_location('sd_id_mod', ROOT / 'tools/sandbox_deploy.py')
        sd = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sd)
        with tempfile.TemporaryDirectory(prefix='w1700k-pack-led-') as td:
            td = Path(td)
            fake_root = td / 'repo'
            led_src = fake_root / 'kernel/w1700k_sdr/build/w1700k-led'
            led_src.parent.mkdir(parents=True)
            led_src.write_bytes(b'\x7fELFFAKESTRIPPEDLED')
            unit_dir = td / 'unit'
            unit_dir.mkdir()
            orig_root = sd.ROOT
            try:
                sd.ROOT = fake_root
                sd.pack_led(unit_dir)
            finally:
                sd.ROOT = orig_root
            dst = unit_dir / 'usr/sbin/w1700k-led'
            self.assertTrue(dst.is_file())
            self.assertEqual(dst.read_bytes(), b'\x7fELFFAKESTRIPPEDLED')


if __name__ == '__main__':
    unittest.main()
