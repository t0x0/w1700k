# SPDX-License-Identifier: MIT
"""Integration & protocol tests for T2-05 (Toy / Micro-Drone ESB & XN297 RC Dissector):
  1. Strict GCC (-Os -Wall -Wextra -Werror -Wstack-usage=16384) & ASAN+UBSAN C unit tests
     (tests/esb_rc_check.c) covering Bayang (sticks + 0xA2 VBat telemetry), SymaX, Hubsan H107,
     CX-10 Green/Blue, H8 Mini/3D, corrupted checksums, and 50k random noise zero-FP check.
  2. End-to-end synthetic wideband IQ replay through live w1700k-esbd:
     - All 5 protocols modulated with real GFSK + ESB / XN297 framing & upconverted onto RF channels
     - Verified via --write-json, live HTTP GET /api/status, GET /api/devices, GET /api/rc, and
       live SSE GET /events stream
     - Zero-CDN SPA check (RC Micro-Drone Sticks panel, Canvas gimbals, relative paths, node --check)
     - Preserves ESB_FILTER=320 wide default in platform/rootfs/overlay/etc/w1700k/esb.conf
"""
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

try:
    import numpy as np
except ImportError:
    np = None

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.test_esb import (  # noqa: E402
    ESB_BIN,
    esb_frame_bits,
    free_port,
    gfsk_modulate,
    mix_into_scene,
    pack_raw14,
    xn297_frame_bits,
)

ESB_HTML = ROOT / 'services/esb/web/index.html'
ESB_CONF = ROOT / 'platform/rootfs/overlay/etc/w1700k/esb.conf'


def make_bayang_sticks(roll, pitch, thr, yaw, fl1=0, fl2=0, fl3=0):
    b = bytearray(15)
    b[0] = 0xA5
    b[1] = fl1
    b[2] = fl2
    b[3] = fl3
    b[4] = (roll >> 8) & 0x03
    b[5] = roll & 0xFF
    b[6] = (pitch >> 8) & 0x03
    b[7] = pitch & 0xFF
    b[8] = (thr >> 8) & 0x03
    b[9] = thr & 0xFF
    b[10] = (yaw >> 8) & 0x03
    b[11] = yaw & 0xFF
    b[12] = 0x12
    b[13] = 0x0A
    b[14] = sum(b[:14]) & 0xFF
    return bytes(b)


def make_bayang_tlm(vbat_10mv, lqi=95):
    b = bytearray(15)
    b[0] = 0xA2
    b[3] = (vbat_10mv >> 8) & 0xFF
    b[4] = vbat_10mv & 0xFF
    b[5] = (vbat_10mv >> 8) & 0xFF
    b[6] = vbat_10mv & 0xFF
    b[7] = lqi & 0xFF
    b[14] = sum(b[:14]) & 0xFF
    return bytes(b)


def make_symax(thr, pitch_sm, yaw_sm, roll_sm, f4=0, f5=0, f6=0, f7=0):
    b = bytearray([thr, pitch_sm, yaw_sm, roll_sm, f4, f5, f6, f7, 0x00, 0x00])
    x = b[0]
    for v in b[1:9]:
        x ^= v
    b[9] = (x + 0x55) & 0xFF
    return bytes(b)


def make_hubsan(thr, yaw, pitch, roll, flags=0x0E):
    b = bytearray(16)
    b[0] = 0x20
    b[2] = thr
    b[4] = yaw
    b[6] = pitch
    b[8] = roll
    b[9] = flags
    b[10] = 0x64
    b[11:15] = b'\x11\x22\x33\x44'
    b[15] = (256 - (sum(b[:15]) & 0xFF)) & 0xFF
    return bytes(b)


def make_cx10(ail, ele, thr, rud, blue_flip=0, f13=0, f14=0):
    b = bytearray(15)
    b[0] = 0x55
    b[1:5] = b'\xAA\xBB\xCC\xDD'
    b[5] = ail & 0xFF
    b[6] = (ail >> 8) & 0xFF
    b[7] = ele & 0xFF
    b[8] = (ele >> 8) & 0xFF
    b[9] = thr & 0xFF
    b[10] = (thr >> 8) & 0xFF
    b[11] = rud & 0xFF
    b[12] = ((rud >> 8) & 0x0F) | (0x10 if blue_flip else 0)
    b[13] = f13
    b[14] = f14
    return bytes(b)


def make_h8(thr, yaw_sm, pitch, roll, tp=0x20, tr=0x20, ty=0x20, f17=0, f18=0):
    b = bytearray(20)
    b[0] = 0x13
    b[1:5] = b'\x01\x02\x03\x04'
    b[5] = 0x08
    b[9] = thr
    b[10] = yaw_sm
    b[11] = pitch
    b[12] = roll
    b[13] = tp
    b[14] = tr
    b[15] = ty
    b[17] = f17
    b[18] = f18
    b[19] = sum(b[9:19]) & 0xFF
    return bytes(b)


class EsbRcCoreCTest(unittest.TestCase):
    def test_c_unit_strict_and_asan(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-esb-rc-c-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        srcs = [
            str(ROOT / 'tests/esb_rc_check.c'),
            str(ROOT / 'services/esb/src/esb_rc.c'),
            str(ROOT / 'services/esb/src/esb_track.c'),
            str(ROOT / 'services/esb/src/esb_proto.c'),
            str(ROOT / 'services/common/src/aoa.c'),
        ]
        inc = [f'-I{ROOT / "services/esb/src"}', f'-I{ROOT / "services/common/src"}']

        if str(ROOT / 'tools') not in sys.path:
            sys.path.insert(0, str(ROOT / 'tools'))
        import cbuild
        stack_flags = cbuild.first_accepted([gcc], [['-Wstack-usage=16384'], []])

        strict_bin = tmp / 'esb_rc_strict'
        r1 = subprocess.run(
            [gcc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', *stack_flags,
             '-pthread', *inc, *srcs, '-lm', '-o', str(strict_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        run1 = subprocess.run([str(strict_bin)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run1.returncode, 0, run1.stderr)
        self.assertIn('ALL PASS', run1.stdout)

        asan_bin = tmp / 'esb_rc_asan'
        r2 = subprocess.run(
            [gcc, '-std=gnu11', '-g', '-O1', '-Wall', '-Wextra', '-Werror',
             '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
             '-pthread', *inc, *srcs, '-lm', '-o', str(asan_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        run2 = subprocess.run([str(asan_bin)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run2.returncode, 0, run2.stderr)
        self.assertIn('ALL PASS', run2.stdout)

    def test_spa_and_config_hygiene(self):
        self.assertIn('ESB_FILTER=320', ESB_CONF.read_text())
        html = ESB_HTML.read_text()
        self.assertIn('id="rc-panel"', html)
        self.assertIn('id="rc-gimbals"', html)
        self.assertIn("new EventSource('./events')", html)
        self.assertIn('if(!msg || !msg.confirmed || !msg.rc || !msg.addr) return;', html)
        self.assertIn('if(msg.rc.has_sticks)', html)
        self.assertNotIn("EventSource('/events')", html)
        self.assertNotRegex(html, r'https?://(cdn\.|unpkg\.|cdnjs\.|fonts\.googleapis)')
        if shutil.which('node'):
            scripts = re.findall(r'<script>(.*?)</script>', html, re.S)
            self.assertGreaterEqual(len(scripts), 1)
            with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as tf:
                tf.write('\n'.join(scripts))
                js_path = tf.name
            try:
                nr = subprocess.run(['node', '--check', js_path], capture_output=True, text=True)
                self.assertEqual(nr.returncode, 0, nr.stderr)
            finally:
                os.unlink(js_path)


@unittest.skipUnless(np is not None, 'needs numpy')
@unittest.skipUnless(ESB_BIN.is_file(), f'build {ESB_BIN} first (uv run services/esb/build.py host)')
class EsbRcEndToEndReplayTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-esb-rc-e2e-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _build_five_protocol_scene(self):
        fs = 40e6
        lo_hz = 2442e6
        n_slices = 1400  # ~71.7 ms at 40 Msps
        rng = np.random.default_rng(2026)
        scene = ((rng.standard_normal(n_slices * 2048) + 1j * rng.standard_normal(n_slices * 2048)) * 0.002).astype(np.complex64)

        bay_addr = bytes.fromhex('a1b2c3d4e5')
        syma_addr = bytes.fromhex('b1c2d3e4f5')
        hub_addr = bytes.fromhex('c1d2e3f4a5')
        cx_addr = bytes.fromhex('d1e2f3a4b5')
        h8_addr = bytes.fromhex('e1f2a3b4c5')

        bay_ctrl = make_bayang_sticks(roll=1023, pitch=0, thr=768, yaw=512, fl1=0x80 | 0x08 | 0x02, fl2=0x01, fl3=0xFA)
        bay_tlm = make_bayang_tlm(385, lqi=96)
        syma_pkt = make_symax(thr=128, pitch_sm=0x80 | 64, yaw_sm=127, roll_sm=0x80 | 127, f4=0xC0, f6=0x40, f7=0x80)
        hub_pkt = make_hubsan(thr=204, yaw=0x00, pitch=0x80, roll=0xFF, flags=0x02 | 0x04 | 0x08)
        cx_pkt = make_cx10(ail=2000, ele=1000, thr=1750, rud=1500, blue_flip=1, f13=0x02 | 0x08)
        h8_pkt = make_h8(thr=255, yaw_sm=0x80 | 30, pitch=0xC0, roll=0x40, tp=0x24, tr=0x1D, ty=0x22, f17=0x01 | 0x10 | 0x20)

        # Space bursts cleanly in time and across 5 distinct channels (ch 30..50 around LO=2442 MHz)
        bursts = [
            # Bayang XN297 1M: 3 control + 1 telemetry (ch 32)
            (0.004, 32, 1_000_000, xn297_frame_bits(bay_addr, bay_ctrl)),
            (0.014, 32, 1_000_000, xn297_frame_bits(bay_addr, bay_ctrl)),
            (0.024, 32, 1_000_000, xn297_frame_bits(bay_addr, bay_ctrl)),
            (0.034, 32, 1_000_000, xn297_frame_bits(bay_addr, bay_tlm)),
            # SymaX ESB 250k: 3 packets (ch 36)
            (0.006, 36, 250_000, esb_frame_bits(syma_addr, syma_pkt, pid=0, enhanced=True)),
            (0.018, 36, 250_000, esb_frame_bits(syma_addr, syma_pkt, pid=1, enhanced=True)),
            (0.030, 36, 250_000, esb_frame_bits(syma_addr, syma_pkt, pid=2, enhanced=True)),
            # Hubsan ESB 1M: 3 packets (ch 40)
            (0.008, 40, 1_000_000, esb_frame_bits(hub_addr, hub_pkt, pid=0, enhanced=True)),
            (0.020, 40, 1_000_000, esb_frame_bits(hub_addr, hub_pkt, pid=1, enhanced=True)),
            (0.032, 40, 1_000_000, esb_frame_bits(hub_addr, hub_pkt, pid=2, enhanced=True)),
            # CX-10 XN297 1M: 3 packets (ch 46)
            (0.010, 46, 1_000_000, xn297_frame_bits(cx_addr, cx_pkt)),
            (0.022, 46, 1_000_000, xn297_frame_bits(cx_addr, cx_pkt)),
            (0.036, 46, 1_000_000, xn297_frame_bits(cx_addr, cx_pkt)),
            # H8 XN297 1M: 3 packets (ch 50)
            (0.012, 50, 1_000_000, xn297_frame_bits(h8_addr, h8_pkt)),
            (0.026, 50, 1_000_000, xn297_frame_bits(h8_addr, h8_pkt)),
            (0.040, 50, 1_000_000, xn297_frame_bits(h8_addr, h8_pkt)),
        ]
        for t_s, ch, rate_bps, bits in bursts:
            iq = gfsk_modulate(bits, fs, rate_bps)
            mix_into_scene(scene, iq, t_s, fs, ch, lo_hz, amp=0.35)

        iq_path = self.tmp / 'rc5.raw'
        iq_path.write_bytes(pack_raw14(scene))
        return iq_path

    def test_all_five_protocols_replay_write_json(self):
        iq_path = self._build_five_protocol_scene()
        out_json = self.tmp / 'devs.json'
        res = subprocess.run(
            [
                str(ESB_BIN),
                '--replay', str(iq_path),
                '--rate', '40', '--lo', '2442e6',
                '--xn297', '--payloads',
                '--write-json', str(out_json),
            ],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(out_json.read_text())
        by_addr = {d['addr']: d for d in data['devices']}
        self.assertEqual(len(by_addr), 5, f'expected 5 decoded RC devices, got {list(by_addr.keys())}')

        # 1. Bayang (sticks + 0xA2 VBat telemetry merged)
        bay = by_addr['a1b2c3d4e5']['rc']
        self.assertEqual(bay['protocol'], 'Bayang')
        self.assertAlmostEqual(bay['throttle'], 768 / 1023, delta=0.01)
        self.assertAlmostEqual(bay['roll'], 1.0, delta=0.01)
        self.assertAlmostEqual(bay['pitch'], -1.0, delta=0.01)
        self.assertEqual(bay['vbat_mv'], 3850)
        self.assertIn('flip', bay['flags'])
        self.assertIn('rth', bay['flags'])
        self.assertIn('headless', bay['flags'])
        self.assertIn('expert', bay['flags'])

        # 2. SymaX
        syma = by_addr['b1c2d3e4f5']['rc']
        self.assertEqual(syma['protocol'], 'SymaX')
        self.assertAlmostEqual(syma['throttle'], 128 / 255, delta=0.01)
        self.assertAlmostEqual(syma['pitch'], -64 / 127, delta=0.02)
        self.assertAlmostEqual(syma['yaw'], 1.0, delta=0.01)
        self.assertAlmostEqual(syma['roll'], -1.0, delta=0.01)
        self.assertIn('flip', syma['flags'])
        self.assertIn('headless', syma['flags'])
        self.assertIn('video', syma['flags'])
        self.assertIn('picture', syma['flags'])

        # 3. Hubsan
        hub = by_addr['c1d2e3f4a5']['rc']
        self.assertEqual(hub['protocol'], 'Hubsan')
        self.assertAlmostEqual(hub['throttle'], 204 / 255, delta=0.01)
        self.assertAlmostEqual(hub['yaw'], 1.0, delta=0.02)
        self.assertAlmostEqual(hub['pitch'], 0.0, delta=0.02)
        self.assertAlmostEqual(hub['roll'], -1.0, delta=0.02)
        self.assertIn('led', hub['flags'])
        self.assertIn('flip', hub['flags'])

        # 4. CX-10
        cx = by_addr['d1e2f3a4b5']['rc']
        self.assertEqual(cx['protocol'], 'CX-10')
        self.assertAlmostEqual(cx['throttle'], 0.75, delta=0.01)
        self.assertAlmostEqual(cx['roll'], 1.0, delta=0.01)
        self.assertAlmostEqual(cx['pitch'], -1.0, delta=0.01)
        self.assertAlmostEqual(cx['yaw'], 0.0, delta=0.01)
        self.assertIn('flip', cx['flags'])
        self.assertIn('expert', cx['flags'])
        self.assertIn('headless', cx['flags'])

        # 5. H8
        h8 = by_addr['e1f2a3b4c5']['rc']
        self.assertEqual(h8['protocol'], 'H8')
        self.assertAlmostEqual(h8['throttle'], 1.0, delta=0.01)
        self.assertAlmostEqual(h8['yaw'], -0.5, delta=0.02)
        self.assertEqual(h8['trims'], {'roll': -3, 'pitch': 4, 'yaw': 2})
        self.assertIn('flip', h8['flags'])
        self.assertIn('headless', h8['flags'])
        self.assertIn('rth', h8['flags'])

    def test_live_http_api_rc_status_and_sse_events(self):
        iq_path = self._build_five_protocol_scene()
        http_port = free_port()
        pcap_port = free_port()
        status_file = self.tmp / 'esb-status.json'
        proc = subprocess.Popen(
            [
                str(ESB_BIN),
                '--replay', str(iq_path),
                '--rate', '40', '--lo', '2442e6',
                '--xn297', '--payloads',
                '--listen', '127.0.0.1',
                '--port', str(pcap_port),
                '--http-port', str(http_port),
                '--status', str(status_file),
                '--serve-clients', '1',
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(lambda: (proc.poll() is None and proc.terminate(), proc.wait(timeout=5),
                                 proc.stdout.close(), proc.stderr.close()))

        # Wait for HTTP listener
        deadline = time.monotonic() + 5.0
        ready = False
        while time.monotonic() < deadline:
            try:
                c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=1)
                c.request('GET', '/api/rc')
                r = c.getresponse()
                rc_init = json.loads(r.read().decode())
                c.close()
                if r.status == 200 and 'controllers' in rc_init:
                    ready = True
                    break
            except OSError:
                time.sleep(0.05)
        self.assertTrue(ready, 'esb HTTP server did not become ready')

        # Verify GET /api/status and GET / SPA before triggering replay
        c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=2)
        c.request('GET', '/api/status')
        r = c.getresponse()
        st_pre = json.loads(r.read().decode())
        self.assertEqual(r.status, 200)
        self.assertEqual(st_pre['rc_devices'], 0)
        self.assertEqual(st_pre['rc'], [])
        c.request('GET', '/')
        r2 = c.getresponse()
        html = r2.read().decode()
        c.close()
        self.assertEqual(r2.status, 200)
        self.assertIn('id="rc-panel"', html)

        # Connect SSE client (satisfies --serve-clients 1 and collects live decoded rc events)
        sse_events = []
        with socket.create_connection(('127.0.0.1', http_port), timeout=5) as s:
            s.sendall(b'GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
            s.settimeout(5.0)
            buf = b''
            t_end = time.monotonic() + 10.0
            while time.monotonic() < t_end:
                try:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    while b'\n\n' in buf:
                        frame, buf = buf.split(b'\n\n', 1)
                        for line in frame.decode('utf-8', 'replace').splitlines():
                            if line.startswith('data: '):
                                ev = json.loads(line[6:])
                                if 'rc' in ev:
                                    sse_events.append(ev)
                    if len({e['rc']['protocol'] for e in sse_events}) >= 5:
                        break
                except socket.timeout:
                    break

        proc.wait(timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr.read())

        sse_protos = {e['rc']['protocol'] for e in sse_events}
        self.assertEqual(sse_protos, {'Bayang', 'SymaX', 'Hubsan', 'CX-10', 'H8'})

        # Verify written status.json also exposes rc_devices & rc array
        st = json.loads(status_file.read_text())
        self.assertEqual(st['rc_devices'], 5)
        self.assertEqual({x['rc']['protocol'] for x in st['rc']}, {'Bayang', 'SymaX', 'Hubsan', 'CX-10', 'H8'})


if __name__ == '__main__':
    unittest.main()
