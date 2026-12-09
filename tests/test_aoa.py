#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit and integration tests for T1-09 Coherent 2-Channel AoA / Direction-Finding Engine.

Covers:
  1. C11 shared library (services/common/src/aoa.{h,c}) via tests/aoa_check.c under
     ASan + UBSan and strict GCC -Os -Wall -Wextra -Werror -Wstack-usage=16384.
  2. Dual-RX ESB end-to-end replay, bearing recovery, SSE/status/device AoA fields,
     POST /api/aoa/calibrate persistence & validation, and zero-CDN Polar Rose UI.
  3. Dual-RX Radar end-to-end replay, per-source & frame bearing recovery, demo live
     POST /api/aoa/calibrate boresight zeroing, and zero-CDN compact bearing UI.
"""
import http.client
import json
import math
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

try:
    import numpy as np
except ImportError:
    np = None

ROOT = Path(__file__).resolve().parents[1]
ESB_BIN = ROOT / 'services/esb/build/host/w1700k-esbd'
RADAR_BIN = ROOT / 'services/radar/build/host/w1700k-radard'

sys.path.insert(0, str(ROOT / 'tests'))
import test_esb    # noqa: E402
test_radar = None
if np is not None:
    import test_radar  # noqa: E402


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def pack_dual_raw14(x0, x1):
    """Pack two equal-length complex64 arrays into MT7996 ICAP0 2-path interleaved 128-bit beats.

    Each 4-word (16-byte) beat carries: w0=path0[t], w1=path0[t+1], w2=path1[t], w3=path1[t+1].
    Each 8192-byte slice (2048 words) carries 1024 time samples per path.
    """
    n = (min(len(x0), len(x1)) // 1024) * 1024
    x0 = x0[:n]
    x1 = x1[:n]

    def enc(z):
        vi = np.clip(np.rint(z.real * 8191.0), -8192, 8191).astype(np.int32)
        vq = np.clip(np.rint(z.imag * 8191.0), -8192, 8191).astype(np.int32)
        return (((vi & 0x3fff) << 16) | (vq & 0x3fff)).astype('<u4')

    w0 = enc(x0).reshape(-1, 2)
    w1 = enc(x1).reshape(-1, 2)
    beats = np.concatenate([w0, w1], axis=1)
    return beats.reshape(-1).tobytes()


def synthesize_radar_dual_bearing(path, bearing_deg, phi0_rad=0.0, band=1, ch=36,
                                  duration_s=1.2, pkt_rate_hz=40.0):
    """Synthesize a clean 20 Msps dual-RX Wi-Fi Beacon capture arriving from `bearing_deg`."""
    freq_hz = (5000.0 + 5.0 * ch) * 1e6 if band == 1 else (2407.0 + 5.0 * ch) * 1e6
    lam_mm = 299792458.0 / freq_hz * 1000.0
    # Match aoa_default_spacing_mm(band)
    nom_hz = 5500e6 if band == 1 else 2440e6
    d_mm = 0.5 * (299792458.0 / nom_hz * 1000.0)
    dphi = 2.0 * math.pi * (d_mm / lam_mm) * math.sin(math.radians(bearing_deg)) + phi0_rad

    fs = 20_000_000.0
    rng = np.random.default_rng(123)
    base_pkt = test_radar.make_80211_beacon_20m(b'\x02\xaa\xbb\xcc\xdd\x01')
    base_pkt = base_pkt * (1500.0 / float(np.sqrt(np.mean(np.abs(base_pkt) ** 2))))
    n_pkt = len(base_pkt)
    cfo_rot = np.exp(1j * 2.0 * np.pi * 12000.0 * np.arange(n_pkt) / fs).astype(np.complex64)
    pkt_cfo = base_pkt * cfo_rot
    sig_rms = float(np.sqrt(np.mean(np.abs(pkt_cfo) ** 2)))
    noise_std = sig_rms * (10.0 ** (-28.0 / 20.0)) / math.sqrt(2.0)

    total_n = int(round(duration_s * fs))
    chunk_n = 20000
    pkt_starts = [int(round(t * fs)) for t in np.arange(0.02, duration_s - 0.02, 1.0 / pkt_rate_hz)]
    p_idx = 0
    phase_rot = np.complex64(np.exp(1j * dphi))
    with open(path, 'wb') as f:
        for start in range(0, total_n, chunk_n):
            n = min(chunk_n, total_n - start)
            x0 = (rng.normal(0, noise_std, n) + 1j * rng.normal(0, noise_std, n)).astype(np.complex64)
            x1 = (rng.normal(0, noise_std, n) + 1j * rng.normal(0, noise_std, n)).astype(np.complex64)
            end = start + n
            while p_idx < len(pkt_starts) and pkt_starts[p_idx] + n_pkt < start:
                p_idx += 1
            k = p_idx
            while k < len(pkt_starts) and pkt_starts[k] < end:
                ps = pkt_starts[k]
                ov0 = max(start, ps)
                ov1 = min(end, ps + n_pkt)
                if ov1 > ov0:
                    lo_ph = np.complex64(np.exp(1j * ((k * 1.73) % (2.0 * math.pi))))
                    seg = pkt_cfo[ov0 - ps:ov1 - ps] * lo_ph
                    x0[ov0 - start:ov1 - start] += seg
                    x1[ov0 - start:ov1 - start] += seg * phase_rot
                k += 1
            inter = np.empty(4 * n, dtype=np.float32)
            inter[0::4] = x0.real
            inter[1::4] = x0.imag
            inter[2::4] = x1.real
            inter[3::4] = x1.imag
            inter.tofile(f)


class AoaLibraryUnitTest(unittest.TestCase):
    def test_c_unit_suite_under_asan_ubsan_and_stack_limit(self):
        cc = shutil.which('gcc') or shutil.which('cc')
        if not cc:
            self.skipTest('no C compiler found')
        if str(ROOT / 'tools') not in sys.path:
            sys.path.insert(0, str(ROOT / 'tools'))
        import cbuild
        stack_flags = cbuild.first_accepted([cc], [['-Wstack-usage=16384'], []])
        with tempfile.TemporaryDirectory(prefix='w1700k-aoa-c-') as tmp:
            exe = Path(tmp) / 'aoa_check'
            base_cmd = [
                cc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', *stack_flags,
                f'-I{ROOT / "services/common/src"}',
                str(ROOT / 'tests/aoa_check.c'),
                str(ROOT / 'services/common/src/aoa.c'),
                '-lm', '-o', str(exe),
            ]
            res = subprocess.run([*base_cmd, '-fsanitize=address,undefined', '-fno-sanitize-recover=all'],
                                 capture_output=True, text=True)
            if res.returncode != 0:
                res = subprocess.run(base_cmd, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn('ALL PASS', run.stdout)


@unittest.skipIf(np is None, 'needs numpy')
@unittest.skipUnless(ESB_BIN.is_file(), f'build {ESB_BIN} first (uv run services/esb/build.py host)')
class EsbAoaIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-esb-aoa-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_dual_rx_bearing_recovery_and_boresight_calibration(self):
        """Synthesize 2 ESB transmitters at +30 deg and -45 deg with cable phase offset +40 deg."""
        fs, lo = 160e6, 2462.5e6
        rng = np.random.default_rng(77)
        n = ((int(round(0.024 * fs)) + 1023) // 1024) * 1024
        noise0 = (0.003 / np.sqrt(2.0)) * (rng.standard_normal(n) + 1j * rng.standard_normal(n)).astype(np.complex64)
        noise1 = (0.003 / np.sqrt(2.0)) * (rng.standard_normal(n) + 1j * rng.standard_normal(n)).astype(np.complex64)
        x0 = noise0.copy()
        x1 = noise1.copy()

        d_mm = 61.43288  # default band-0 lambda/2 at 2440 MHz
        phi0_rad = math.radians(40.0)

        def add_tx(addr_hex, ch, bearing_deg, times):
            freq_hz = (2400 + ch) * 1e6
            lam_mm = 299792458.0 / freq_hz * 1000.0
            dphi = 2.0 * math.pi * (d_mm / lam_mm) * math.sin(math.radians(bearing_deg)) + phi0_rad
            rot = np.complex64(np.exp(1j * dphi))
            addr = bytes.fromhex(addr_hex)
            for idx, t0 in enumerate(times):
                bits = test_esb.esb_frame_bits(addr, b'aoa-pkt!', pid=idx & 3)
                wf = test_esb.gfsk_modulate(bits, fs, 2_000_000)
                test_esb.mix_into_scene(x0, wf, t0, fs, ch, lo, 0.16)
                test_esb.mix_into_scene(x1, wf * rot, t0, fs, ch, lo, 0.16)

        add_tx('a1b2c3d4e5', 40, +30.0, [0.003, 0.009, 0.015])
        add_tx('f1e2d3c4b5', 60, -45.0, [0.005, 0.011, 0.017])

        iq_path = self.tmp / 'dual.iq'
        iq_path.write_bytes(pack_dual_raw14(x0, x1))

        # 1. Calibrated replay via --aoa-cal JSON -> exact +30 deg and -45 deg recovery
        cal_path = self.tmp / 'cal.json'
        cal_path.write_text(json.dumps({
            'version': 1,
            'bands': [
                {'band': 0, 'd_mm': d_mm, 'phi0_rad': phi0_rad, 'calibrated': True},
                {'band': 1, 'd_mm': 27.25, 'phi0_rad': 0.0, 'calibrated': False},
                {'band': 2, 'd_mm': 23.06, 'phi0_rad': 0.0, 'calibrated': False},
            ],
        }))
        dev_json = self.tmp / 'devices.json'
        res = subprocess.run(
            [str(ESB_BIN), '--replay', str(iq_path), '--dual-rx',
             '--aoa-cal', str(cal_path), '--write-json', str(dev_json)],
            capture_output=True, text=True, check=True, timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        devs = {d['addr']: d for d in json.loads(dev_json.read_text())['devices']}
        self.assertIn('a1b2c3d4e5', devs)
        self.assertIn('f1e2d3c4b5', devs)
        self.assertAlmostEqual(devs['a1b2c3d4e5']['bearing_deg'], +30.0, delta=3.0)
        self.assertAlmostEqual(devs['f1e2d3c4b5']['bearing_deg'], -45.0, delta=3.0)
        self.assertGreater(devs['a1b2c3d4e5']['coherence'], 0.90)
        self.assertTrue(devs['a1b2c3d4e5']['mirror_ambiguous'])
        self.assertAlmostEqual(devs['a1b2c3d4e5']['mirror_deg'], 150.0, delta=3.0)

        # 2. HTTP /api/aoa/calibrate, /api/status, SSE AoA fields & zero-CDN Polar Rose SPA
        http_port = free_port()
        pcap_port = free_port()
        live_cal = self.tmp / 'live_cal.json'
        proc = subprocess.Popen(
            [str(ESB_BIN), '--replay', str(iq_path), '--dual-rx', '--serve-clients', '1',
             '--listen', '127.0.0.1', '--port', str(pcap_port), '--http-port', str(http_port),
             '--aoa-cal', str(live_cal)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.monotonic() + 5.0
            html = ''
            while time.monotonic() < deadline:
                try:
                    c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=1)
                    c.request('GET', '/')
                    r = c.getresponse()
                    html = r.read().decode('utf-8')
                    c.close()
                    if r.status == 200:
                        break
                except OSError:
                    time.sleep(0.05)
            self.assertIn('2-Ch AoA Polar Rose', html)
            self.assertIn('Calibrate 0° Boresight', html)
            self.assertIn('./api/aoa/calibrate', html)
            self.assertIn('value="320"', html)
            self.assertNotIn('https://', html)
            self.assertNotIn('http://', html)

            # GET /api/status has aoa block
            c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
            c.request('GET', '/api/status')
            r = c.getresponse()
            st = json.loads(r.read())
            c.close()
            self.assertEqual(r.status, 200)
            self.assertIn('aoa', st)
            self.assertTrue(st['aoa']['enabled'])
            self.assertTrue(st['aoa']['mirror_ambiguous'])

            # POST /api/aoa/calibrate with explicit phase_deg & d_mm persists atomically
            c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
            c.request('POST', '/api/aoa/calibrate',
                      body=json.dumps({'d_mm': d_mm, 'phase_deg': 40.0}),
                      headers={'Content-Type': 'application/json'})
            r = c.getresponse()
            cal_resp = json.loads(r.read())
            c.close()
            self.assertEqual(r.status, 200)
            self.assertTrue(cal_resp['ok'])
            self.assertTrue(cal_resp['saved'])
            self.assertTrue(cal_resp['aoa']['calibrated'])
            self.assertAlmostEqual(cal_resp['aoa']['phi0_deg'], 40.0, delta=0.2)
            self.assertTrue(live_cal.is_file())

            # Integer flag {"reset": 1, "reset_spacing": 1} resets calibration cleanly (consistent with Radar)
            c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
            c.request('POST', '/api/aoa/calibrate',
                      body=json.dumps({'reset': 1, 'reset_spacing': 1}),
                      headers={'Content-Type': 'application/json'})
            r = c.getresponse()
            rst_resp = json.loads(r.read())
            c.close()
            self.assertEqual(r.status, 200)
            self.assertTrue(rst_resp['ok'])
            self.assertFalse(rst_resp['aoa']['calibrated'])
            self.assertAlmostEqual(rst_resp['aoa']['phi0_deg'], 0.0, delta=0.1)

            # Re-apply calibration before streaming replay so SSE verifies calibrated bearings
            c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
            c.request('POST', '/api/aoa/calibrate',
                      body=json.dumps({'d_mm': d_mm, 'phase_deg': 40.0}),
                      headers={'Content-Type': 'application/json'})
            r = c.getresponse()
            r.read()
            c.close()
            self.assertEqual(r.status, 200)

            # Invalid d_mm, wrong types, unknown keys & malformed JSON rejected with 400 without mutating calibration
            for bad_body in (json.dumps({'d_mm': -5.0}), '{"d_mm":"bad"}', '{"unknown":1}', '{garbage'):
                c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
                c.request('POST', '/api/aoa/calibrate',
                          body=bad_body,
                          headers={'Content-Type': 'application/json'})
                r = c.getresponse()
                r.read()
                c.close()
                self.assertEqual(r.status, 400, bad_body)

            # Attach SSE client to trigger replay and check AoA fields in SSE events
            sse_chunks = []

            def read_sse():
                with socket.create_connection(('127.0.0.1', http_port), timeout=10) as s:
                    s.sendall(b'GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n')
                    while True:
                        d = s.recv(4096)
                        if not d:
                            break
                        sse_chunks.append(d)

            th = threading.Thread(target=read_sse)
            th.start()
            out, err = proc.communicate(timeout=30)
            th.join(timeout=5)
            self.assertEqual(proc.returncode, 0, err)
            sse_text = b''.join(sse_chunks).decode('utf-8', errors='replace')
            evs = [json.loads(ln[6:]) for ln in sse_text.splitlines() if ln.startswith('data: ')]
            self.assertGreaterEqual(len(evs), 4)
            evs_a = [e for e in evs if e['addr'] == 'a1b2c3d4e5']
            evs_b = [e for e in evs if e['addr'] == 'f1e2d3c4b5']
            self.assertTrue(evs_a and evs_b)
            self.assertAlmostEqual(evs_a[0]['bearing_deg'], +30.0, delta=3.0)
            self.assertAlmostEqual(evs_b[0]['bearing_deg'], -45.0, delta=3.0)
            self.assertTrue(evs_a[0]['mirror_ambiguous'])
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


@unittest.skipIf(np is None, 'needs numpy')
@unittest.skipUnless(RADAR_BIN.is_file(), f'build {RADAR_BIN} first (uv run services/radar/build.py host)')
class RadarAoaIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-radar-aoa-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_radar_dual_rx_replay_bearing_recovery(self):
        cap_path = self.tmp / 'beacon_35deg.cf32'
        synthesize_radar_dual_bearing(cap_path, bearing_deg=+35.0, phi0_rad=0.0, band=1, ch=36)
        cal_path = self.tmp / 'empty_cal.json'
        res = subprocess.run(
            [str(RADAR_BIN), '--band', '5g', '--channel', '36',
             '--aoa-cal', str(cal_path), '--replay', str(cap_path), '--replay-dual'],
            capture_output=True, text=True, check=True, timeout=45,
        )
        out = json.loads(res.stdout.strip().splitlines()[-1])
        fr = out['frame']
        self.assertTrue(fr['aoa_valid'])
        self.assertTrue(fr['mirror_ambiguous'])
        self.assertAlmostEqual(fr['bearing_deg'], +35.0, delta=3.0)
        self.assertAlmostEqual(fr['mirror_deg'], 145.0, delta=3.0)
        self.assertGreater(fr['coherence'], 0.95)
        self.assertTrue(fr['sources'])
        s0 = fr['sources'][0]
        self.assertTrue(s0['aoa_valid'])
        self.assertAlmostEqual(s0['bearing_deg'], +35.0, delta=3.0)
        self.assertTrue(s0['mirror_ambiguous'])

    def test_radar_demo_live_boresight_calibration_and_ui(self):
        port = free_port()
        cal_path = self.tmp / 'radar_cal.json'
        proc = subprocess.Popen(
            [str(RADAR_BIN), '--demo', '--listen', '127.0.0.1', '--port', str(port),
             '--aoa-cal', str(cal_path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            url = f'http://127.0.0.1:{port}'
            st = None
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    with urllib.request.urlopen(url + '/api/status', timeout=2) as r:
                        st = json.loads(r.read().decode())
                        if st.get('frame', {}).get('aoa_valid'):
                            break
                except Exception:
                    pass
                time.sleep(0.05)
            self.assertIsNotNone(st)
            self.assertTrue(st['frame']['aoa_valid'])
            self.assertTrue(st['frame']['mirror_ambiguous'])
            self.assertIn('aoa', st)
            self.assertFalse(st['frame']['aoa_calibrated'])
            self.assertGreater(abs(st['frame']['bearing_deg']), 5.0)

            # Verify zero-CDN compact bearing indicator in SPA
            with urllib.request.urlopen(url + '/', timeout=2) as r:
                html = r.read().decode()
            self.assertIn('2-Ch AoA Bearing', html)
            self.assertIn('./api/aoa/calibrate', html)
            self.assertNotIn('https://', html)
            self.assertNotIn('http://', html)

            # One-click boresight calibration -> bearing snaps near 0 deg & saves JSON
            req = urllib.request.Request(
                url + '/api/aoa/calibrate',
                data=json.dumps({'calibrate': 1}).encode(),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with urllib.request.urlopen(req, timeout=2) as r:
                cresp = json.loads(r.read().decode())
            self.assertTrue(cresp['ok'])
            self.assertTrue(cresp['saved'])
            self.assertTrue(cresp['aoa']['calibrated'])
            self.assertTrue(cal_path.is_file())

            # Poll until next demo frame tick reflects aoa_calibrated=True (avoids load race)
            st2 = None
            cal_deadline = time.monotonic() + 3.0
            while time.monotonic() < cal_deadline:
                with urllib.request.urlopen(url + '/api/status', timeout=2) as r:
                    st2 = json.loads(r.read().decode())
                if st2.get('frame', {}).get('aoa_calibrated'):
                    break
                time.sleep(0.05)
            self.assertIsNotNone(st2)
            self.assertTrue(st2['frame']['aoa_calibrated'])
            self.assertLess(abs(st2['frame']['bearing_deg']), 12.0)

            # Reject invalid d_mm, invalid band, wrong types, unknown keys, malformed JSON & cross-band live cal with 400
            for bad_raw in (
                json.dumps({'d_mm': 0}).encode(),
                json.dumps({'d_mm': 9999}).encode(),
                json.dumps({'band': 9}).encode(),
                json.dumps({'band': 0}).encode(),
                json.dumps({'band': 0, 'calibrate': 1}).encode(),
                b'{"d_mm":"bad"}',
                b'{"unknown":1}',
                b'{garbage',
            ):
                breq = urllib.request.Request(
                    url + '/api/aoa/calibrate',
                    data=bad_raw,
                    headers={'Content-Type': 'application/json'},
                    method='POST',
                )
                with self.assertRaises(urllib.error.HTTPError, msg=bad_raw) as ctx:
                    urllib.request.urlopen(breq, timeout=2)
                self.assertEqual(ctx.exception.code, 400, bad_raw)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == '__main__':
    unittest.main()
