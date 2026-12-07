# SPDX-License-Identifier: MIT
"""Multi-node E2E, C ASAN/UBSAN & Rolling Fleet OTA tests for T3-03:
Coherent 2-Ch AoA Cross-Bearing Triangulation (with 180-deg mirror resolution),
Stock-HW Ambient Common-Beacon GCC-PHAT IQ TDOA (unknown ADC clock calibration),
Multi-Node RTK Base->Rover Coordination, Zero-Downtime Rolling Fleet OTA
(follower-first, leader-last + verify-storage abort gate), and Hub SPA safety.
"""
import base64
import http.client
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
MESH_SRC = ROOT / 'services/mesh/src'
MESH_BUILD = ROOT / 'services/mesh/build.py'
MESH_BIN = ROOT / 'services/mesh/build/host/w1700k-meshd'
HUB_BUILD = ROOT / 'services/hub/build.py'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
HUB_HTML = ROOT / 'services/hub/web/index.html'
FLEET_OTA_PATH = ROOT / 'tools/fleet_ota.py'
CC = shutil.which(os.environ.get('CC', 'gcc')) or shutil.which('cc')
NODE = shutil.which('node')


def _load_fleet_ota():
    spec = importlib.util.spec_from_file_location('fleet_ota', FLEET_OTA_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _free_udp_port(bind_ip='127.0.0.1'):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((bind_ip, 0))
        return s.getsockname()[1]


def _http_req(port, method, path, payload=None, timeout=5):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        hdrs = {'Content-Type': 'application/json'} if payload is not None else {}
        body = json.dumps(payload).encode('utf-8') if isinstance(payload, dict) else payload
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


def _wait_until(pred, timeout=6.0, interval=0.05, msg='condition not met'):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = pred()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f'Timed out ({timeout}s): {msg} (last={last!r})')


def _synth_cs16_burst_b64(n, delay_samp, phi_rad, seed):
    freqs = [-0.35 + (0.70 * k) / 23.0 for k in range(24)]
    phases = []
    st = seed
    for _ in range(24):
        st = (st * 1664525 + 1013904223) & 0xffffffff
        phases.append(((st & 0xffff) / 65536.0) * 2.0 * math.pi)
    center = 0.5 * n
    width = 0.14 * n
    raw = bytearray()
    for i in range(n):
        t = i - delay_samp
        dt = (t - center) / width
        env = math.exp(-0.5 * dt * dt)
        re_v = 0.0
        im_v = 0.0
        for f, ph in zip(freqs, phases):
            ang = 2.0 * math.pi * f * t + ph + phi_rad
            re_v += math.cos(ang)
            im_v += math.sin(ang)
        iv = max(-32767, min(32767, int(round((env * re_v / 24.0) * 28000.0))))
        qv = max(-32767, min(32767, int(round((env * im_v / 24.0) * 28000.0))))
        raw += struct.pack('<hh', iv, qv)
    return base64.b64encode(bytes(raw)).decode('ascii')


class MeshGeolocCTests(unittest.TestCase):
    """Compile and run tests/mesh_geoloc_check.c AND full w1700k-meshd under strict dual-opt & fatal ASAN+UBSAN."""

    @unittest.skipUnless(CC, 'no C compiler')
    def test_mesh_geoloc_c_strict_dual_opt_and_fatal_asan(self):
        unit_sources = [
            ROOT / 'tests/mesh_geoloc_check.c',
            MESH_SRC / 'crypto.c',
            MESH_SRC / 'proto.c',
            MESH_SRC / 'cluster.c',
            MESH_SRC / 'trilat.c',
            MESH_SRC / 'federate.c',
            MESH_SRC / 'tdoa.c',
            MESH_SRC / 'geoloc.c',
        ]
        daemon_sources = [
            MESH_SRC / 'main.c',
            MESH_SRC / 'crypto.c',
            MESH_SRC / 'proto.c',
            MESH_SRC / 'cluster.c',
            MESH_SRC / 'partition.c',
            MESH_SRC / 'trilat.c',
            MESH_SRC / 'federate.c',
            MESH_SRC / 'coord.c',
            MESH_SRC / 'tdoa.c',
            MESH_SRC / 'geoloc.c',
        ]
        with tempfile.TemporaryDirectory(prefix='w1700k-mgeo-c-') as td:
            td = Path(td)
            for tag, flags in (
                ('os', ['-Os', '-Wall', '-Wextra', '-Werror', '-Wstack-usage=16384']),
                ('o3', ['-O3', '-Wall', '-Wextra', '-Werror']),
                ('asan', ['-O1', '-g', '-Wall', '-Wextra', '-Werror',
                          '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                          '-fno-omit-frame-pointer']),
            ):
                exe = td / f'mesh_geoloc_{tag}'
                cmd = [
                    CC, '-std=gnu11', *flags, f'-I{MESH_SRC}',
                    *[str(s) for s in unit_sources], '-lm', '-o', str(exe),
                ]
                r = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f'{tag} unit compile failed:\n{r.stderr}')
                env = dict(os.environ, ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',
                           UBSAN_OPTIONS='print_stacktrace=1:halt_on_error=1')
                run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30, env=env)
                self.assertEqual(run.returncode, 0, f'{tag} run failed:\n{run.stderr}\n{run.stdout}')
                self.assertIn('ALL mesh_geoloc_check C tests passed!', run.stdout)

            # Full-binary fatal ASAN+UBSAN compile check (zero -lm on daemon!)
            d_asan = td / 'meshd_asan'
            cmd_d = [
                CC, '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                '-fno-omit-frame-pointer', f'-I{MESH_SRC}',
                *[str(s) for s in daemon_sources], '-o', str(d_asan),
            ]
            rd = subprocess.run(cmd_d, capture_output=True, text=True)
            self.assertEqual(rd.returncode, 0, f'full meshd ASAN compile failed:\n{rd.stderr}')


@unittest.skipUnless(CC, 'no C compiler')
class MeshGeolocE2ETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = dict(os.environ, CC=CC, CFLAGS='-Os -Wall -Wextra -Werror -Wstack-usage=16384')
        subprocess.run([sys.executable, str(MESH_BUILD), 'host'], check=True, env=env)
        subprocess.run([sys.executable, str(HUB_BUILD), 'host'], check=True, env=env)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-mgeo-e2e-'))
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

    def _spawn_mesh(self, node_id, mac, udp_port, peer_ports, lat, lon):
        ndir = self.tmp / f'mesh-{node_id}'
        ndir.mkdir(exist_ok=True)
        port_file = ndir / 'http.port'
        peers_csv = ','.join(f'127.0.0.1:{p}' for p in peer_ports)
        cmd = [
            str(MESH_BIN),
            '--conf', str(ndir / 'none.conf'),
            '--run-dir', str(ndir),
            '--node-id', node_id,
            '--mac', mac,
            '--advertise-ip', '127.0.0.1',
            '--udp-bind', '127.0.0.1',
            '--udp-port', str(udp_port),
            '--no-mcast', '--no-bcast',
            '--peers', peers_csv,
            '--http-listen', '127.0.0.1',
            '--http-port', '0',
            '--http-port-file', str(port_file),
            '--lat', str(lat), '--lon', str(lon),
            '--beacon-ms', '150', '--lease-ms', '800',
            '--allow-open-loopback',
        ]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.procs.append(p)
        return {'proc': p, 'dir': ndir, 'http_port': _wait_for_port_file(port_file)}

    def _spawn_hub(self, mesh_state_file, mesh_http_port):
        hdir = self.tmp / 'hub'
        hdir.mkdir(exist_ok=True)
        port_file = hdir / 'hub.port'
        cmd = [
            str(HUB_BIN),
            '--listen', '127.0.0.1', '--port', '0', '--port-file', str(port_file),
            '--mesh-state', str(mesh_state_file),
            '--mesh-host', '127.0.0.1', '--mesh-port', str(mesh_http_port),
            '--status', str(hdir / 'status.json'),
        ]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.procs.append(p)
        return _wait_for_port_file(port_file)

    def test_e2e_aoa_tdoa_rtk_ota_and_hardening(self):
        base_lat, base_lon = 10.0, 20.0
        m_lat = 111194.9266
        m_lon = m_lat * math.cos(math.radians(base_lat))

        p1, p2, p3 = _free_udp_port(), _free_udp_port(), _free_udp_port()
        n1 = self._spawn_mesh('g01', '02:00:00:00:00:01', p1, [p2, p3], base_lat, base_lon)
        n2 = self._spawn_mesh('g02', '02:00:00:00:00:02', p2, [p1, p3], base_lat, base_lon + 300.0 / m_lon)
        n3 = self._spawn_mesh('g03', '02:00:00:00:00:03', p3, [p1, p2], base_lat + 300.0 / m_lat, base_lon)
        hub_port = self._spawn_hub(n1['dir'] / 'state.json', n1['http_port'])

        def ready():
            st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/state')
            if st != 200:
                return None
            d = json.loads(raw)
            return d if d.get('is_leader') and d.get('cluster_size') == 3 else None

        _wait_until(ready, msg='3-node cluster ready')

        # Propagate GPS positions to leader for RTK baseline computation
        _http_req(hub_port, 'POST', '/api/mesh/telemetry', {'node_id': 'g02', 'lat': base_lat, 'lon': base_lon + 300.0 / m_lon})
        _http_req(hub_port, 'POST', '/api/mesh/telemetry', {'node_id': 'g03', 'lat': base_lat + 300.0 / m_lat, 'lon': base_lon})

        # 1) Coherent 2-ch AoA cross-bearing triangulation WITH 180-deg mirror ambiguity via Hub
        tx, ty = 140.0, 120.0
        true_lat = base_lat + ty / m_lat
        true_lon = base_lon + tx / m_lon
        node_xy = [('g01', 0.0, 0.0), ('g02', 300.0, 0.0), ('g03', 0.0, 300.0)]
        aoa_obs = []
        for nid, nx, ny in node_xy:
            az = math.degrees(math.atan2(tx - nx, ty - ny)) % 360.0
            rel = az
            if rel > 180.0:
                rel -= 360.0
            if rel > 90.0:
                rel = 180.0 - rel
            elif rel < -90.0:
                rel = -180.0 - rel
            aoa_obs.append({
                'node_id': nid, 'lat': base_lat + ny / m_lat, 'lon': base_lon + nx / m_lon,
                'bearing_deg': rel, 'heading_deg': 0.0, 'coherence': 0.93, 'mirror_ambiguous': True,
            })

        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/aoa', {
            'category': 'droneid', 'key': 'SYNTH-GEO-01', 'label': 'AoATarget', 'obs': aoa_obs,
        })
        self.assertEqual(st, 200, raw)
        aoa_res = json.loads(raw)
        self.assertTrue(aoa_res['fix']['valid'])
        self.assertEqual(aoa_res['fix']['method'], 'aoa')
        err_aoa = math.hypot((aoa_res['fix']['lon'] - true_lon) * m_lon,
                             (aoa_res['fix']['lat'] - true_lat) * m_lat)
        self.assertLess(err_aoa, 1.0)

        # 2) Stock-HW Ambient Common-Beacon GCC-PHAT IQ TDOA via Hub (base64 CS16 bursts + unknown clock offsets!)
        fs_hz = 160e6
        c_ns = 0.299792458
        ref_x, ref_y = 110.0, -70.0
        true_clk = [0.0, 137.4, -412.8]
        lo_ph = [0.0, 1.15, -2.05]
        r0 = math.hypot(0.0 - ref_x, 0.0 - ref_y) / c_ns
        t0 = math.hypot(0.0 - tx, 0.0 - ty) / c_ns
        tdoa_nodes = []
        for idx, (nid, nx, ny) in enumerate(node_xy):
            ri = math.hypot(nx - ref_x, ny - ref_y) / c_ns
            ti = math.hypot(nx - tx, ny - ty) / c_ns
            ref_d = ((ri - r0) + true_clk[idx]) * 1e-9 * fs_hz
            tgt_d = ((ti - t0) + true_clk[idx]) * 1e-9 * fs_hz
            tdoa_nodes.append({
                'node_id': nid,
                'lat': base_lat + ny / m_lat,
                'lon': base_lon + nx / m_lon,
                'ref_iq_b64': _synth_cs16_burst_b64(256, ref_d, lo_ph[idx], 0x3333),
                'target_iq_b64': _synth_cs16_burst_b64(256, tgt_d, lo_ph[idx] + 0.4, 0x4444),
            })

        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/tdoa', {
            'category': 'droneid', 'key': 'SYNTH-GEO-01', 'label': 'TdoaTarget',
            'fs_hz': fs_hz, 'iq_fmt': 'cs16',
            'ref_lat': base_lat + ref_y / m_lat, 'ref_lon': base_lon + ref_x / m_lon,
            'nodes': tdoa_nodes,
        })
        self.assertEqual(st, 200, raw)
        tdoa_res = json.loads(raw)
        self.assertTrue(tdoa_res['fix']['valid'])
        self.assertTrue(tdoa_res['fix']['iq_calibrated'])
        self.assertLess(abs(tdoa_res['clk_offset_ns'][1] - 137.4), 1.5)
        self.assertLess(abs(tdoa_res['clk_offset_ns'][2] - (-412.8)), 1.5)
        err_tdoa = math.hypot((tdoa_res['fix']['lon'] - true_lon) * m_lon,
                              (tdoa_res['fix']['lat'] - true_lat) * m_lat)
        self.assertLess(err_tdoa, 2.0)

        # Unified GET /api/mesh/geoloc and GET /api/mesh/tracks both expose TDOA-promoted fix!
        st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/geoloc')
        self.assertEqual(st, 200)
        gd = json.loads(raw)
        self.assertEqual(gd['fixes'][0]['best']['method'], 'tdoa')
        self.assertEqual(gd['fixes'][0]['aoa']['method'], 'aoa')

        st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/tracks')
        self.assertEqual(st, 200)
        td = json.loads(raw)
        self.assertIn('geoloc', td)
        self.assertEqual(td['geoloc'][0]['best']['method'], 'tdoa')

        # 3) Multi-node RTK Base -> Rover coordination
        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/rtk', {'base_node_id': 'g01', 'enabled': True})
        self.assertEqual(st, 200, raw)
        rtk = json.loads(raw)
        self.assertTrue(rtk['enabled'])
        self.assertEqual(rtk['base_node_id'], 'g01')
        self.assertEqual(rtk['rtcm3_endpoint'], '127.0.0.1:57020')
        rovers = {n['node_id']: n for n in rtk['nodes'] if n['rtk_role'] == 'rtk_msm7'}
        self.assertAlmostEqual(rovers['g02']['baseline_m'], 300.0, delta=2.0)
        self.assertAlmostEqual(rovers['g03']['baseline_m'], 300.0, delta=2.0)

        # 4) GET /api/mesh/ota & tools/fleet_ota.py --dry-run follower-first, leader-last order
        st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/ota')
        self.assertEqual(st, 200)
        ota = json.loads(raw)
        self.assertTrue(ota['leader_last'])
        order_ids = [n['node_id'] for n in ota['order']]
        self.assertEqual(order_ids, ['g02', 'g03', 'g01'])

        r_dry = subprocess.run(
            [sys.executable, str(FLEET_OTA_PATH), '--leader', f'127.0.0.1:{hub_port}', '--dry-run'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
        dry_json = json.loads(r_dry.stdout)
        self.assertTrue(dry_json['ok'])
        self.assertEqual([n['node_id'] for n in dry_json['order']], ['g02', 'g03', 'g01'])

        # 5) Input hardening checks via Hub
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/aoa', {
            'category': 'sigwatch', 'key': 'BAD', 'node_id': 'g01',
            'lat': 10.0, 'lon': 20.0, 'bearing_deg': 999.0, 'coherence': 0.8,
        })
        self.assertEqual(st, 400)
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/tdoa', {
            'category': 'sigwatch', 'key': 'BAD', 'fs_hz': 0, 'nodes': [],
        })
        self.assertEqual(st, 400)
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/rtk', {
            'base_node_id': 'bad\nid', 'enabled': True,
        })
        self.assertEqual(st, 400)

    def test_fleet_ota_abort_on_verify_storage_failure(self):
        fleet_ota = _load_fleet_ota()
        img = self.tmp / 'fake.squashfs'
        img.write_bytes(b'sqsh')
        plan = [
            {'node_id': 'ldr1', 'ip': '10.77.0.1', 'is_leader': True},
            {'node_id': 'fol2', 'ip': '10.77.0.3', 'is_leader': False},
            {'node_id': 'fol1', 'ip': '10.77.0.2', 'is_leader': False},
        ]
        staged, confirmed = [], []

        def mock_stage(node, image, key):
            staged.append(node['node_id'])

        def mock_verify(node, key, timeout):
            # fol1 succeeds zero-NAND check; fol2 fails with erase_completed=1!
            if node['node_id'] == 'fol1':
                return fleet_ota.parse_verify_storage_ok('W1700K_STORAGE_READY\nerase_completed=0\nprogram_completed=0\n')
            return fleet_ota.parse_verify_storage_ok('W1700K_STORAGE_READY\nerase_completed=1\n')

        def mock_confirm(node, key):
            confirmed.append(node['node_id'])

        res = fleet_ota.run_rolling_ota(
            plan=plan, leader_spec='10.77.0.1:80', image=img,
            stage_fn=mock_stage, verify_fn=mock_verify, confirm_fn=mock_confirm,
            rejoin_fn=lambda l, n, t: True,
        )
        self.assertFalse(res['ok'])
        self.assertEqual(staged, ['fol1', 'fol2'])
        self.assertEqual(confirmed, ['fol1'])  # fol2 never confirmed, ldr1 never touched!
        self.assertEqual(res['aborted_node'], 'fol2')
        self.assertIn('erase_completed=1', res['error'])

    @unittest.skipUnless(NODE, 'no node binary')
    def test_hub_spa_geoloc_ui_and_node_check(self):
        html = HUB_HTML.read_text(encoding='utf-8')
        m = re.search(r'<script[^>]*>(.*?)</script>', html, re.S)
        self.assertIsNotNone(m)
        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as tf:
            tf.write(m.group(1))
            tpath = Path(tf.name)
        try:
            r = subprocess.run([NODE, '--check', str(tpath)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        finally:
            tpath.unlink(missing_ok=True)
        for elem in ('mesh-geoloc-list', 'mesh-rtk-pill', 'btn-mesh-rtk-toggle', 'mesh-ota-seq'):
            self.assertIn(elem, html)


if __name__ == '__main__':
    unittest.main()
