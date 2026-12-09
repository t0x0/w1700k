# SPDX-License-Identifier: MIT
"""Batch 8 tests: Multi-Device Mesh Micro-Doppler Radar (dual_band vs multistatic,
cross-node motion correlation, 2-node AoA triangulation, Hub proxy, and SPA checks).
"""
import http.client
import json
import math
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
MESH_SRC = ROOT / 'services/mesh/src'
MESH_BIN = ROOT / 'services/mesh/build/host/w1700k-meshd'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
SBIN_DIR = ROOT / 'platform/rootfs/overlay/usr/sbin'
SLICE_BIN = SBIN_DIR / 'w1700k-mesh-slice'


def _free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait_for_port_file(path: Path, timeout=5.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if path.exists():
            txt = path.read_text(encoding='utf-8').strip()
            if txt.isdigit() and int(txt) > 0:
                return int(txt)
        time.sleep(0.05)
    raise TimeoutError(f'Timed out waiting for port file {path}')


def _http_req(port, method, path, body=None, timeout=4.0):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        headers = {}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode('utf-8') if isinstance(body, (dict, list)) else body
            headers['Content-Type'] = 'application/json'
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, dict(resp.getheaders()), raw
    finally:
        conn.close()


def _wait_until(fn, timeout=6.0, step=0.05):
    t0 = time.monotonic()
    last = None
    while time.monotonic() - t0 < timeout:
        last = fn()
        if last:
            return last
        time.sleep(step)
    raise AssertionError(f'Condition not met within {timeout}s (last={last!r})')


class MeshRadarCUnitTests(unittest.TestCase):
    def test_radar_fusion_and_triangulation_c_strict_asan(self):
        c_code = r'''
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "mesh.h"
#include "geoloc.h"

int main(void)
{
	struct mesh_cluster cl;
	uint8_t mac[6] = { 0x02, 0, 0, 0, 0, 1 };
	mesh_cluster_init(&cl, "r01", mac, "w1700k");

	struct mesh_geoloc_mgr g;
	mesh_geoloc_init(&g);
	assert(g.radar_mode == MESH_RADAR_MODE_DUAL_BAND);

	/* Synthetic coordinates (0,0) offset around neutral test reference (10.0, 20.0) */
	struct mesh_radar_obs o1 = {0}, o2 = {0};
	snprintf(o1.node_id, sizeof(o1.node_id), "r01");
	o1.band = 1; o1.channel = 36;
	snprintf(o1.state, sizeof(o1.state), "motion");
	o1.doppler_hz = 12.5f; o1.vel_mps = 0.72f; o1.score = 62.0f; o1.range_m = 4.2f;
	o1.aoa_valid = 1; o1.mirror_ambiguous = 0; o1.bearing_deg = 45.0f; o1.aoa_conf = 0.92f;
	o1.has_pos = 1; o1.lat = 10.000000; o1.lon = 20.000000;
	o1.ts_ms = 50000;

	snprintf(o2.node_id, sizeof(o2.node_id), "r02");
	o2.band = 0; o2.channel = 6;
	snprintf(o2.state, sizeof(o2.state), "active");
	o2.doppler_hz = -8.4f; o2.vel_mps = -0.51f; o2.score = 78.5f; o2.range_m = 3.8f;
	o2.aoa_valid = 1; o2.mirror_ambiguous = 0; o2.bearing_deg = 315.0f; o2.aoa_conf = 0.88f;
	o2.has_pos = 1; o2.lat = 10.000000; o2.lon = 20.002000;
	o2.ts_ms = 51000;

	assert(mesh_geoloc_ingest_radar(&g, &cl, &o1) >= 0);
	assert(mesh_geoloc_ingest_radar(&g, &cl, &o2) >= 0);

	char buf[4096];
	int n = mesh_geoloc_format_radar_json(&g, &cl, 51200, buf, sizeof(buf));
	assert(n > 0);
	assert(strstr(buf, "\"correlated_motion\":true") != NULL);
	assert(strstr(buf, "\"corroborating_nodes\":2") != NULL);
	assert(strstr(buf, "\"2.4g\"") != NULL);
	assert(strstr(buf, "\"5g\"") != NULL);
	assert(strstr(buf, "\"target\":{\"valid\":true") != NULL);

	/* Outside 2.5 s window -> correlated_motion must be false */
	o2.ts_ms = 54000;
	assert(mesh_geoloc_ingest_radar(&g, &cl, &o2) >= 0);
	n = mesh_geoloc_format_radar_json(&g, &cl, 54100, buf, sizeof(buf));
	assert(n > 0);
	assert(strstr(buf, "\"correlated_motion\":false") != NULL);

	/* Switch to multistatic mode */
	assert(mesh_geoloc_set_radar_mode(&g, MESH_RADAR_MODE_MULTISTATIC, 1, 149) == 0);
	n = mesh_geoloc_format_radar_json(&g, &cl, 54100, buf, sizeof(buf));
	assert(n > 0);
	assert(strstr(buf, "\"mode\":\"multistatic\"") != NULL);
	assert(strstr(buf, "\"target_channel\":149") != NULL);

	/* Both nodes STILL (actual w1700k-radard quiet state) with low score -> correlated_motion must be false */
	snprintf(o1.state, sizeof(o1.state), "STILL");
	o1.score = 3.2f; o1.ts_ms = 55000;
	snprintf(o2.state, sizeof(o2.state), "STILL");
	o2.score = 1.8f; o2.ts_ms = 55200;
	assert(mesh_geoloc_ingest_radar(&g, &cl, &o1) >= 0);
	assert(mesh_geoloc_ingest_radar(&g, &cl, &o2) >= 0);
	n = mesh_geoloc_format_radar_json(&g, &cl, 55300, buf, sizeof(buf));
	assert(n > 0);
	assert(strstr(buf, "\"correlated_motion\":false") != NULL);
	assert(strstr(buf, "\"active_motion\":true") == NULL);

	/* Invalid per-band (band, channel) pair must be rejected */
	assert(mesh_geoloc_set_radar_mode(&g, MESH_RADAR_MODE_MULTISTATIC, 0, 36) != 0);
	assert(mesh_geoloc_set_radar_mode(&g, MESH_RADAR_MODE_MULTISTATIC, 1, 6) != 0);
	assert(mesh_geoloc_set_radar_mode(&g, MESH_RADAR_MODE_MULTISTATIC, 0, 0) == 0);
	assert(g.radar_target_band == 0 && g.radar_target_channel == 6);

	/* Future wall-clock ts_ms must NOT poison now_ms and drop real monotonic nodes */
	struct mesh_radar_obs o_future = o1;
	snprintf(o_future.node_id, sizeof(o_future.node_id), "r99");
	o_future.ts_ms = 1760000000000ULL;
	assert(mesh_geoloc_ingest_radar(&g, &cl, &o_future) >= 0);
	n = mesh_geoloc_format_radar_json(&g, &cl, 55300, buf, sizeof(buf));
	assert(n > 0);
	assert(strstr(buf, "\"r01\"") != NULL);
	assert(strstr(buf, "\"r02\"") != NULL);
	assert(strstr(buf, "\"r99\"") == NULL);

	puts("ALL_RADAR_C_OK");
	return 0;
}
'''
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'test_rad.c'
            exe = Path(td) / 'test_rad'
            src.write_text(c_code, encoding='utf-8')
            cmd = [
                'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-I', str(MESH_SRC),
                str(src),
                str(MESH_SRC / 'geoloc.c'),
                str(MESH_SRC / 'tdoa.c'),
                str(MESH_SRC / 'federate.c'),
                str(MESH_SRC / 'trilat.c'),
                str(MESH_SRC / 'partition.c'),
                str(MESH_SRC / 'cluster.c'),
                str(MESH_SRC / 'proto.c'),
                str(MESH_SRC / 'crypto.c'),
                '-o', str(exe),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f'compile failed:\n{r.stderr}')
            rr = subprocess.run([str(exe)], capture_output=True, text=True)
            self.assertEqual(rr.returncode, 0, f'run failed:\n{rr.stderr}')
            self.assertIn('ALL_RADAR_C_OK', rr.stdout)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class MeshRadarE2ETest(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
        self._td.cleanup()

    def _spawn_mesh(self, nid, mac, udp_port, peer_ports, lat, lon, radar_status):
        ndir = self.tmp / nid
        ndir.mkdir(parents=True, exist_ok=True)
        port_file = ndir / 'http.port'
        peers_csv = ','.join(f'127.0.0.1:{p}' for p in peer_ports)
        cmd = [
            str(MESH_BIN),
            '--run-dir', str(ndir),
            '--node-id', nid,
            '--mac', mac,
            '--advertise-ip', '127.0.0.1',
            '--udp-bind', '127.0.0.1',
            '--udp-port', str(udp_port),
            '--no-mcast', '--no-bcast',
            '--peers', peers_csv,
            '--http-listen', '127.0.0.1',
            '--http-port', '0',
            '--http-port-file', str(port_file),
            '--active-svc', 'radar',
            '--lat', str(lat),
            '--lon', str(lon),
            '--radar-status', str(radar_status),
            '--beacon-ms', '150',
            '--lease-ms', '800',
            '--allow-open-loopback',
        ]
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        http_port = _wait_for_port_file(port_file)
        return {'proc': p, 'dir': ndir, 'http_port': http_port}

    def _spawn_hub(self, mesh_state, mesh_http_port):
        hdir = self.tmp / 'hub'
        hdir.mkdir(exist_ok=True)
        pf = hdir / 'hub.port'
        cmd = [
            str(HUB_BIN),
            '--listen', '127.0.0.1',
            '--port', '0',
            '--port-file', str(pf),
            '--mesh-state', str(mesh_state),
            '--mesh-host', '127.0.0.1',
            '--mesh-port', str(mesh_http_port),
            '--status', str(hdir / 'status.json'),
        ]
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        return _wait_for_port_file(pf)

    def test_e2e_radar_dual_band_multistatic_correlation_and_aoa_via_hub(self):
        p1, p2 = _free_udp_port(), _free_udp_port()
        rs1 = self.tmp / 'radar1-status.json'
        rs2 = self.tmp / 'radar2-status.json'

        # Synthetic non-real coordinates: 10.000, 20.000 and 10.000, 20.002 (~219 m E-W baseline)
        # Target at 10.001, 20.001 (~111 m N of midpoint): bearing from node1 ~45 deg, from node2 ~315 deg
        rs1.write_text(json.dumps({
            'state': 'running',
            'config': {'band': 1, 'channel': 36},
            'aoa': {'valid': True, 'bearing_deg': 44.6, 'coherence': 0.91, 'mirror_ambiguous': False},
            'frame': {
                'band': 1, 'channel': 36, 'state': 'motion',
                'motion_score': 68.0, 'peak_doppler_hz': 11.2, 'peak_vel_ms': 0.65,
                'aoa_valid': True, 'bearing_deg': 44.6, 'coherence': 0.91, 'mirror_ambiguous': False,
            },
        }), encoding='utf-8')
        rs2.write_text(json.dumps({
            'state': 'running',
            'config': {'band': 0, 'channel': 6},
            'aoa': {'valid': True, 'bearing_deg': 315.4, 'coherence': 0.89, 'mirror_ambiguous': False},
            'frame': {
                'band': 0, 'channel': 6, 'state': 'active',
                'motion_score': 74.5, 'peak_doppler_hz': -9.5, 'peak_vel_ms': -0.58,
                'aoa_valid': True, 'bearing_deg': 315.4, 'coherence': 0.89, 'mirror_ambiguous': False,
            },
        }), encoding='utf-8')

        n1 = self._spawn_mesh('r01', '02:00:00:00:00:11', p1, [p2], 10.0, 20.0, rs1)
        n2 = self._spawn_mesh('r02', '02:00:00:00:00:12', p2, [p1], 10.0, 20.002, rs2)
        hub_port = self._spawn_hub(n1['dir'] / 'state.json', n1['http_port'])

        # Wait until cluster is paired and Hub /api/mesh/radar reports both nodes via UDP W17R exchange
        def radar_fused():
            st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/radar')
            if st != 200:
                return None
            d = json.loads(raw)
            return d if len(d.get('nodes', [])) >= 2 else None

        rd = _wait_until(radar_fused, timeout=6.0)
        self.assertEqual(rd['mode'], 'dual_band')
        self.assertTrue(rd['correlated_motion'])
        self.assertEqual(rd['corroborating_nodes'], 2)
        self.assertGreaterEqual(rd['peak_score'], 74.0)
        self.assertGreaterEqual(rd['peak_vel_mps'], 0.64)
        self.assertEqual(sorted(rd['bands_active']), ['2.4g', '5g'])

        # Verify 2-node AoA triangulation converged near (10.001, 20.001)
        tgt = rd.get('target')
        self.assertIsNotNone(tgt)
        self.assertTrue(tgt['valid'])
        self.assertEqual(tgt['nodes_used'], 2)
        self.assertAlmostEqual(tgt['lat'], 10.001, delta=0.0003)
        self.assertAlmostEqual(tgt['lon'], 20.001, delta=0.0003)

        # Verify default dual_band radar partition via /api/mesh/plan?role=radar
        st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/plan?role=radar')
        self.assertEqual(st, 200)
        plan = json.loads(raw)
        self.assertEqual(plan['radar_mode'], 'dual_band')
        self.assertEqual([x['band_id'] for x in plan['partitions']], [1, 0])
        self.assertEqual([x['chan_start'] for x in plan['partitions']], [36, 6])

        # Switch to multistatic mode via POST /api/mesh/radar/mode and verify both nodes lock to 5G ch 44
        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/radar/mode', {
            'mode': 'multistatic', 'band': 1, 'channel': 44,
        })
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)['mode'], 'multistatic')

        st, _, raw = _http_req(hub_port, 'GET', '/api/mesh/plan?role=radar')
        self.assertEqual(st, 200)
        plan2 = json.loads(raw)
        self.assertEqual(plan2['radar_mode'], 'multistatic')
        self.assertEqual([x['band_mode'] for x in plan2['partitions']], ['multistatic', 'multistatic'])
        self.assertEqual([x['chan_start'] for x in plan2['partitions']], [44, 44])

        # Verify follower n2 automatically converges via authenticated W17M UDP propagation
        def follower_multistatic():
            s_r, _, r_r = _http_req(n2['http_port'], 'GET', '/api/radar')
            s_p, _, r_p = _http_req(n2['http_port'], 'GET', '/api/plan?role=radar')
            if s_r != 200 or s_p != 200:
                return None
            dr = json.loads(r_r)
            dp = json.loads(r_p)
            if dr.get('mode') == 'multistatic' and dr.get('target_channel') == 44 and dp.get('radar_mode') == 'multistatic':
                return (dr, dp)
            return None

        f_dr, f_dp = _wait_until(follower_multistatic, timeout=4.0)
        self.assertEqual([x['band_mode'] for x in f_dp['partitions']], ['multistatic', 'multistatic'])
        self.assertEqual([x['chan_start'] for x in f_dp['partitions']], [44, 44])

        # Switch back via POST /api/mesh/partition with radar_mode=dual_band and verify follower reverts
        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/partition', {'radar_mode': 'dual_band'})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)['radar_mode'], 'dual_band')

        def follower_dual_band():
            s_r, _, r_r = _http_req(n2['http_port'], 'GET', '/api/radar')
            return json.loads(r_r) if s_r == 200 and json.loads(r_r).get('mode') == 'dual_band' else None

        _wait_until(follower_dual_band, timeout=4.0)

        # Test invalid per-band (band, channel) rejection (prevents radard crash loop)
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/radar/mode', {
            'mode': 'multistatic', 'band': 0, 'channel': 36,
        })
        self.assertEqual(st, 400)
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/partition', {
            'radar_mode': 'multistatic', 'radar_band': 0, 'radar_channel': 36,
        })
        self.assertEqual(st, 400)

        # Test explicit POST /api/mesh/radar ingestion validation & float-overflow guard & monotonic stamp
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/radar', {
            'node_id': 'bad id!', 'band': 1, 'channel': 36,
        })
        self.assertEqual(st, 400)
        st, _, _ = _http_req(hub_port, 'POST', '/api/mesh/radar', {
            'node_id': 'r01', 'band': 1, 'channel': 36, 'doppler_hz': 1e300,
        })
        self.assertEqual(st, 400)
        st, _, raw = _http_req(hub_port, 'POST', '/api/mesh/radar', {
            'node_id': 'r03', 'band': 1, 'channel': 36, 'state': 'STILL', 'ts_ms': 1760000000000,
        })
        self.assertEqual(st, 200)
        # Real monotonic nodes r01 & r02 MUST still be present (no clock-domain poisoning!)
        nodes_after = [x['node_id'] for x in json.loads(raw).get('nodes', [])]
        self.assertIn('r01', nodes_after)
        self.assertIn('r02', nodes_after)

    def test_spas_zero_cdn_and_valid_js_syntax(self):
        spas = ('radar', 'esb', 'esb-video', 'droneid', 'fpv', 'elrs', 'spectrum', 'sigwatch')
        for svc in spas:
            html = (ROOT / f'services/{svc}/web/index.html').read_text(encoding='utf-8')
            self.assertNotIn('https://cdn.', html, f'CDN link found in {svc}')
            self.assertNotIn('http://cdn.', html, f'CDN link found in {svc}')
            self.assertIn('api/mesh/state', html, f'Missing mesh cluster hook in {svc}')
            self.assertNotRegex(html, r"(?:fetch|EventSource)\(\s*['`]/", f'Root-absolute URL in {svc}')
            scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.S)
            self.assertTrue(scripts, f'No scripts in {svc}')
            if shutil.which('node'):
                for idx, sc in enumerate(scripts):
                    with tempfile.NamedTemporaryFile('w', suffix='.js') as f:
                        f.write(sc)
                        f.flush()
                        r = subprocess.run(['node', '--check', f.name], capture_output=True, text=True)
                        self.assertEqual(r.returncode, 0, f'{svc} script[{idx}] syntax error: {r.stderr}')

    def test_two_node_radar_auto_rebalance_dual_band_and_multistatic_switch(self):
        """Regression for #140 TC-29: 2-node radar slots 1->2 (5g ch 36 vs 2g4 ch 6) and
        dual_band -> multistatic ch 44 switch flush state.json BEFORE invoking role_script
        rebalance once per transition (no flap) and produce exact w1700k-radar args."""
        p1, p2 = _free_udp_port(), _free_udp_port()
        rs1 = self.tmp / 'rad-radio1.json'
        rs2 = self.tmp / 'rad-radio2.json'
        log1 = self.tmp / 'rad-reb1.log'
        log2 = self.tmp / 'rad-reb2.log'

        def spawn_rad(nid, mac, uport, peers, rstate, log_path):
            ndir = self.tmp / f'rad-reb-{nid}'
            ndir.mkdir(parents=True, exist_ok=True)
            pf = ndir / 'http.port'
            state_f = ndir / 'state.json'
            sc = ndir / 'role-ctl.sh'
            sc.write_text(
                '#!/bin/sh\n'
                'set -u\n'
                f'STATE_F="{state_f}"\n'
                f'RSTATE_F="{rstate}"\n'
                f'LOG_F="{log_path}"\n'
                f'ARGS_OUT=$(W1700K_MESH_SLICE="{SLICE_BIN}" W1700K_MESH_STATE="$STATE_F" '
                f'W1700K_NETWORK_CONF="{self.tmp}/no-net.conf" W1700K_RADAR_CONF="{self.tmp}/no-rad.conf" '
                f'"{SBIN_DIR}/w1700k-radar" args | tr "\\n" " ")\n'
                'SNAP=$(tr -d "\\n" < "$STATE_F" 2>/dev/null || true)\n'
                'printf "%s\\t%s\\t%s\\n" "$*" "$ARGS_OUT" "$SNAP" >> "$LOG_F"\n'
                'if [ "${1:-}" = "rebalance" ]; then\n'
                '  rm -f "$RSTATE_F"\n'
                '  sleep 0.15\n'
                f'  printf \'{{"session":"radar","pid":{os.getpid()}}}\\n\' > "$RSTATE_F"\n'
                'fi\n'
                'exit 0\n',
                encoding='utf-8',
            )
            sc.chmod(0o755)
            cmd = [
                str(MESH_BIN),
                '--conf', str(ndir / 'none.conf'),
                '--run-dir', str(ndir),
                '--node-id', nid,
                '--mac', mac,
                '--advertise-ip', '127.0.0.1',
                '--udp-bind', '127.0.0.1',
                '--udp-port', str(uport),
                '--no-mcast', '--no-bcast',
                '--peers', ','.join(f'127.0.0.1:{p}' for p in peers),
                '--http-listen', '127.0.0.1',
                '--http-port', '0',
                '--http-port-file', str(pf),
                '--net-state', str(ndir / 'no-net.json'),
                '--radio-state', str(rstate),
                '--role-script', str(sc),
                '--role-grace-ms', '4000',
                '--rebalance-debounce-ms', '350',
                '--rebalance-cooldown-ms', '900',
                '--beacon-ms', '150',
                '--lease-ms', '800',
                '--allow-open-loopback',
            ]
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.procs.append(proc)
            return {'proc': proc, 'dir': ndir, 'http_port': _wait_for_port_file(pf)}

        n1 = spawn_rad('r01', '02:00:00:00:03:01', p1, [p2], rs1, log1)
        n2 = spawn_rad('r02', '02:00:00:00:03:02', p2, [p1], rs2, log2)

        _wait_until(lambda: json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2)
        _wait_until(lambda: json.loads(_http_req(n2['http_port'], 'GET', '/api/state')[2]).get('cluster_size') == 2)

        # 1. Start radar on r01 alone -> slots==1, no rebalance
        rs1.write_text(json.dumps({'session': 'radar', 'pid': os.getpid()}) + '\n', encoding='utf-8')
        _wait_until(lambda: json.loads(_http_req(n1['http_port'], 'GET', '/api/state')[2])['self']['active_service'] == 'radar')
        time.sleep(0.8)
        self.assertFalse(log1.exists(), 'Standalone radar must not trigger rebalance')

        # 2. Start radar on r02 -> slots 1 -> 2, dual_band rebalance (r01: 5g ch 36, r02: 2g4 ch 6)
        rs2.write_text(json.dumps({'session': 'radar', 'pid': os.getpid()}) + '\n', encoding='utf-8')

        def read_rebs(lp):
            if not lp.exists():
                return []
            return [ln.split('\t', 2) for ln in lp.read_text(encoding='utf-8').splitlines()
                    if ln.startswith('rebalance radar\t')]

        _wait_until(lambda: len(read_rebs(log1)) >= 1 and len(read_rebs(log2)) >= 1, timeout=6.0)
        r1_lines = read_rebs(log1)
        r2_lines = read_rebs(log2)
        self.assertIn('--band 5g --channel 36', r1_lines[0][1])
        self.assertIn('--band 2g4 --channel 6', r2_lines[0][1])
        self.assertEqual([x['slots'] for x in json.loads(r2_lines[0][2])['partitions'] if x['node_id'] == 'r02'], [2])

        # 3. Switch Leader r01 to multistatic 5G ch 44 -> BOTH nodes rebalance to --band 5g --channel 44!
        st, _, _ = _http_req(n1['http_port'], 'POST', '/api/radar/mode', {
            'mode': 'multistatic', 'band': 1, 'channel': 44,
        })
        self.assertEqual(st, 200)
        _wait_until(lambda: len(read_rebs(log1)) >= 2 and len(read_rebs(log2)) >= 2, timeout=6.0)
        r1_lines = read_rebs(log1)
        r2_lines = read_rebs(log2)
        self.assertIn('--band 5g --channel 44', r1_lines[1][1])
        self.assertIn('--band 5g --channel 44', r2_lines[1][1])
        p2_multi = [x for x in json.loads(r2_lines[1][2])['partitions'] if x['node_id'] == 'r02'][0]
        self.assertEqual(p2_multi['band_mode'], 'multistatic')
        self.assertEqual(p2_multi['chan_start'], 44)

        # Wait past debounce + cooldown -> exact count == 2 (zero flap loop!)
        time.sleep(1.5)
        self.assertEqual(len(read_rebs(log1)), 2, f'r01 flapped: {read_rebs(log1)}')
        self.assertEqual(len(read_rebs(log2)), 2, f'r02 flapped: {read_rebs(log2)}')


if __name__ == '__main__':
    unittest.main()
