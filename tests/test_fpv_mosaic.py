#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""T3-04 verification suite: 4-Channel Simultaneous Analog FPV Raceband Mosaic (160 Msps).

Covers:
  1. Strict GCC (-Os -Wall -Wextra -Werror -Wstack-usage=16384) & fatal ASAN+UBSAN
     C harness (tests/fpv_mosaic_check.c) synthesizing a genuine 4-carrier composite
     160 Msps IQ stream (NTSC+PAL mixed, 4 distinct luma patterns, zero cross-bleed).
  2. DOM-only SPA verification (zero innerHTML/outerHTML/document.write, zero external
     CDNs, strictly relative ./ URLs, node --check clean).
  3. Live w1700k-fpvd --demo E2E: default single-ch 320x240 preserved, R1-R4 / R5-R8 /
     custom quad validation (<= 128 MHz span, 400 on oversized or mixed bands),
     640x480 composite JPEG & MJPEG, /api/slot/<0..3>/frame.jpg (320x240 + 400 bounds),
     audio_slot solo, and 1-click focus_slot drop to single mode.
  4. Hub /svc/fpv/ reverse proxy compatibility for mosaic endpoints & slot frames.
"""
from __future__ import annotations

import json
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
FPV_BIN = ROOT / 'services/fpv/build/host/w1700k-fpvd'
FPV_HTML = ROOT / 'services/fpv/web/index.html'
FPV_SRC = ROOT / 'services/fpv/src'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return int(s.getsockname()[1])


def raw_http(port: int, method: str, target: str, body: bytes = b'', extra_hdrs: str = '', timeout: float = 5.0):
    req = (
        f'{method} {target} HTTP/1.1\r\n'
        f'Host: 127.0.0.1:{port}\r\n'
        f'Connection: close\r\n'
    )
    if body and 'Content-Length:' not in extra_hdrs:
        req += f'Content-Type: application/json\r\nContent-Length: {len(body)}\r\n'
    req += extra_hdrs + '\r\n'
    with socket.create_connection(('127.0.0.1', port), timeout=timeout) as s:
        s.sendall(req.encode('latin-1') + body)
        chunks = []
        while True:
            d = s.recv(65536)
            if not d:
                break
            chunks.append(d)
    raw = b''.join(chunks)
    head, _, rbody = raw.partition(b'\r\n\r\n')
    status = int(head.decode('latin-1').split('\r\n')[0].split()[1])
    return status, head.decode('latin-1'), rbody


def parse_jpeg_sof0(jpg: bytes):
    if len(jpg) < 20 or jpg[:2] != b'\xff\xd8' or jpg[-2:] != b'\xff\xd9':
        return None
    i = 2
    while i + 4 <= len(jpg):
        if jpg[i] != 0xff:
            return None
        while i < len(jpg) and jpg[i] == 0xff:
            i += 1
        marker = jpg[i]
        i += 1
        if marker in (0xd9, 0xda):
            break
        slen = (jpg[i] << 8) | jpg[i + 1]
        if marker == 0xc0 and slen >= 9:
            h = (jpg[i + 3] << 8) | jpg[i + 4]
            w = (jpg[i + 5] << 8) | jpg[i + 6]
            comp = jpg[i + 7]
            return (w, h, comp)
        i += slen
    return None


def wait_http_ready(port: int, path: str = '/api/status', timeout: float = 6.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            code, _, body = raw_http(port, 'GET', path, timeout=1.0)
            if code == 200:
                return json.loads(body.decode('utf-8'))
        except Exception:
            pass
        time.sleep(0.05)
    raise AssertionError(f'Timed out waiting for 127.0.0.1:{port}{path}')


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class FpvMosaicCTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run([sys.executable, str(ROOT / 'services/fpv/build.py'), 'host'], check=True)
        subprocess.run([sys.executable, str(ROOT / 'services/hub/build.py'), 'host'], check=True)

    def test_c_mosaic_strict_and_asan_ubsan(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        with tempfile.TemporaryDirectory(prefix='w1700k-fpv-mosaic-c-') as td:
            td_p = Path(td)
            srcs = [
                str(ROOT / 'tests/fpv_mosaic_check.c'),
                str(FPV_SRC / 'fpv_channels.c'),
                str(FPV_SRC / 'fpv_dsp.c'),
                str(FPV_SRC / 'fpv_mosaic.c'),
                str(FPV_SRC / 'fpv_jpeg.c'),
                str(FPV_SRC / 'fpv_http.c'),
                str(ROOT / 'services/fpv/build/host/web_assets.c'),
            ]
            inc = [f'-I{FPV_SRC}', f'-I{ROOT / "include"}']

            strict_bin = td_p / 'fpv_mosaic_strict'
            r1 = subprocess.run(
                [gcc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-Wstack-usage=16384',
                 *inc, *srcs, '-pthread', '-lm', '-o', str(strict_bin)],
                capture_output=True, text=True,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            run1 = subprocess.run([str(strict_bin)], capture_output=True, text=True, timeout=45)
            self.assertEqual(run1.returncode, 0, run1.stderr + run1.stdout)
            self.assertIn('ALL PASS', run1.stdout)

            asan_bin = td_p / 'fpv_mosaic_asan'
            r2 = subprocess.run(
                [gcc, '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                 '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                 *inc, *srcs, '-pthread', '-lm', '-o', str(asan_bin)],
                capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            run2 = subprocess.run([str(asan_bin)], capture_output=True, text=True, timeout=60)
            self.assertEqual(run2.returncode, 0, run2.stderr + run2.stdout)
            self.assertIn('ALL PASS', run2.stdout)

    def test_spa_dom_only_zero_cdn_relative_urls_and_node_check(self):
        html = FPV_HTML.read_text(encoding='utf-8')
        # Zero unsafe DOM sinks
        self.assertNotRegex(html, r'\binnerHTML\b')
        self.assertNotRegex(html, r'\bouterHTML\b')
        self.assertNotRegex(html, r'\bdocument\.write\b')
        # Zero external CDN URLs
        self.assertNotRegex(html, r'https?://')
        # Strictly relative ./api/ URLs (no leading /api/ inside JS fetches or img src)
        self.assertNotRegex(html, r"['\"]/api/")
        self.assertIn('./api/mosaic', html)
        self.assertIn('./api/mjpg', html)
        self.assertIn('audio_slot', html)
        self.assertIn('focus_slot', html)
        self.assertIn('R1-R4', html)
        self.assertIn('R5-R8', html)

        # Syntax-check embedded <script> via node --check
        node = shutil.which('node')
        if node:
            m = re.search(r'<script>(.*?)</script>', html, re.S)
            self.assertIsNotNone(m)
            with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as f:
                f.write(m.group(1))
                js_path = f.name
            try:
                chk = subprocess.run([node, '--check', js_path], capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, chk.stderr)
            finally:
                Path(js_path).unlink(missing_ok=True)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class FpvMosaicIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run([sys.executable, str(ROOT / 'services/fpv/build.py'), 'host'], check=True)
        subprocess.run([sys.executable, str(ROOT / 'services/hub/build.py'), 'host'], check=True)

    def test_demo_mosaic_lifecycle_api_jpeg_mjpg_slots_and_focus(self):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-fpv-mosaic-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        port = pick_free_port()
        proc = subprocess.Popen(
            [str(FPV_BIN), '--demo', '--listen', '127.0.0.1', '--port', str(port),
             '--state', str(tmp / 'state.json'), '--status', str(tmp / 'status.json')],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            # 1. Default startup preserves single-channel T2-01 behavior (320x240)
            st = wait_http_ready(port)
            self.assertFalse(st['mosaic']['enabled'])
            self.assertEqual(st['width'], 320)
            self.assertEqual(st['height'], 240)

            t0 = time.monotonic()
            single_jpg = b''
            while time.monotonic() - t0 < 5.0:
                code, _, body = raw_http(port, 'GET', '/api/frame.jpg')
                if code == 200 and len(body) > 500:
                    single_jpg = body
                    break
                time.sleep(0.05)
            self.assertEqual(parse_jpeg_sof0(single_jpg), (320, 240, 3))

            # 2. Switch to 4-Channel R1-R4 Mosaic via POST /api/mosaic
            code, _, body = raw_http(
                port, 'POST', '/api/mosaic',
                json.dumps({'mode': 'mosaic', 'preset': 'R1-R4'}).encode('utf-8'),
            )
            self.assertEqual(code, 200, body)
            st = json.loads(body.decode('utf-8'))
            self.assertTrue(st['mosaic']['enabled'])
            self.assertEqual(st['mosaic']['preset'], 'R1-R4')
            self.assertAlmostEqual(st['mosaic']['lo_mhz'], 5713.5, places=1)
            self.assertEqual(st['mosaic']['rate_msps'], 160)
            self.assertEqual(st['width'], 640)
            self.assertEqual(st['height'], 480)

            # Wait until all 4 slots decode & lock
            t0 = time.monotonic()
            all_locked = False
            while time.monotonic() - t0 < 6.0:
                code, _, body = raw_http(port, 'GET', '/api/status')
                self.assertEqual(code, 200)
                st = json.loads(body.decode('utf-8'))
                slots = st['mosaic']['slots']
                if len(slots) == 4 and all(s['locked'] and s['frames'] >= 1 for s in slots):
                    all_locked = True
                    break
                time.sleep(0.05)
            self.assertTrue(all_locked, f'Slots did not all lock: {st}')
            self.assertEqual([s['channel'] for s in st['mosaic']['slots']], ['R1', 'R2', 'R3', 'R4'])

            # 3. Composite 640x480 JPEG frame
            code, _, mjpg_frame = raw_http(port, 'GET', '/api/frame.jpg')
            self.assertEqual(code, 200)
            self.assertEqual(parse_jpeg_sof0(mjpg_frame), (640, 480, 3))

            # 4. Live 640x480 MJPEG stream yields >= 2 composite frames
            with socket.create_connection(('127.0.0.1', port), timeout=5.0) as s:
                s.sendall(f'GET /api/mjpg HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n'.encode('latin-1'))
                buf = b''
                t0 = time.monotonic()
                while time.monotonic() - t0 < 4.0 and buf.count(b'\xff\xd8') < 2:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
            self.assertGreaterEqual(buf.count(b'\xff\xd8'), 2)
            # Validate first MJPEG frame is 640x480
            p0 = buf.find(b'\xff\xd8')
            p1 = buf.find(b'\xff\xd9', p0 + 2)
            self.assertGreater(p1, p0)
            self.assertEqual(parse_jpeg_sof0(buf[p0:p1 + 2]), (640, 480, 3))

            # 5. Per-slot individual 320x240 JPEG endpoints + bounds rejection
            for idx in range(4):
                code, _, sjpg = raw_http(port, 'GET', f'/api/slot/{idx}/frame.jpg')
                self.assertEqual(code, 200, f'slot {idx}')
                self.assertEqual(parse_jpeg_sof0(sjpg), (320, 240, 3), f'slot {idx}')
            for bad in ('4', '10', '-1', 'x'):
                code, _, _ = raw_http(port, 'GET', f'/api/slot/{bad}/frame.jpg')
                self.assertEqual(code, 400, f'bad slot {bad}')

            # 6. Audio solo slot update & validation
            code, _, body = raw_http(port, 'POST', '/api/control', b'{"audio_slot":2}')
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)['mosaic']['audio_slot'], 2)
            code, _, _ = raw_http(port, 'POST', '/api/control', b'{"audio_slot":9}')
            self.assertEqual(code, 400)

            # 7. Switch to R5-R8 preset
            code, _, body = raw_http(port, 'POST', '/api/mosaic', b'{"mode":"mosaic","preset":"R5-R8"}')
            self.assertEqual(code, 200)
            st = json.loads(body)
            self.assertEqual(st['mosaic']['preset'], 'R5-R8')
            self.assertAlmostEqual(st['mosaic']['lo_mhz'], 5861.5, places=1)
            self.assertEqual([s['channel'] for s in st['mosaic']['slots']], ['R5', 'R6', 'R7', 'R8'])

            # 8. Custom quad within 128 MHz span (F1..F4)
            code, _, body = raw_http(
                port, 'POST', '/api/mosaic',
                b'{"mode":"mosaic","preset":"custom","channels":["F1","F2","F3","F4"]}',
            )
            self.assertEqual(code, 200, body)
            st = json.loads(body)
            self.assertEqual(st['mosaic']['preset'], 'custom')
            self.assertAlmostEqual(st['mosaic']['lo_mhz'], 5770.0, places=1)
            self.assertEqual([s['channel'] for s in st['mosaic']['slots']], ['F1', 'F2', 'F3', 'F4'])

            # 9. Reject custom quad > 128 MHz span & mixed 5.8G/2.4G bands
            code, _, _ = raw_http(
                port, 'POST', '/api/mosaic',
                b'{"mode":"mosaic","preset":"custom","channels":["R1","R4","R6","R8"]}',
            )
            self.assertEqual(code, 400)
            code, _, _ = raw_http(
                port, 'POST', '/api/mosaic',
                b'{"mode":"mosaic","preset":"custom","channels":["R1","R2","R3","2G1"]}',
            )
            self.assertEqual(code, 400)

            # 10. 1-Click Focus Fullscreen drops cleanly to single mode on slot 1 (F2 = 5760 MHz)
            code, _, body = raw_http(port, 'POST', '/api/control', b'{"focus_slot":1}')
            self.assertEqual(code, 200)
            st = json.loads(body)
            self.assertFalse(st['mosaic']['enabled'])
            self.assertEqual(st['channel'], 'F2')
            self.assertEqual(st['freq_mhz'], 5760)
            self.assertEqual(st['width'], 320)
            self.assertEqual(st['height'], 240)

            # Wait for fresh 320x240 single-channel JPEG after returning from mosaic
            t0 = time.monotonic()
            got_single = False
            while time.monotonic() - t0 < 5.0:
                code, _, jpg = raw_http(port, 'GET', '/api/frame.jpg')
                if code == 200 and parse_jpeg_sof0(jpg) == (320, 240, 3):
                    got_single = True
                    break
                time.sleep(0.05)
            self.assertTrue(got_single)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def test_hub_proxy_mosaic_endpoints(self):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-hub-mosaic-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        fpv_port = pick_free_port()
        hub_port = pick_free_port()
        fpv_proc = subprocess.Popen(
            [str(FPV_BIN), '--demo', '--mosaic', '--listen', '127.0.0.1', '--port', str(fpv_port),
             '--state', str(tmp / 'fpv-state.json'), '--status', str(tmp / 'fpv-status.json')],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        hub_proc = subprocess.Popen(
            [str(HUB_BIN), '--listen', '127.0.0.1', '--port', str(hub_port),
             '--state', str(tmp / 'hub-state.json'), '--status', str(tmp / 'hub-status.json'),
             '--fpv-port', str(fpv_port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            wait_http_ready(fpv_port)
            wait_http_ready(hub_port, '/api/status')

            # Wait for 640x480 mosaic frame via Hub /svc/fpv/ proxy
            t0 = time.monotonic()
            got_640 = False
            while time.monotonic() - t0 < 6.0:
                code, _, jpg = raw_http(hub_port, 'GET', '/svc/fpv/api/frame.jpg')
                if code == 200 and parse_jpeg_sof0(jpg) == (640, 480, 3):
                    got_640 = True
                    break
                time.sleep(0.05)
            self.assertTrue(got_640)

            code, _, sjpg = raw_http(hub_port, 'GET', '/svc/fpv/api/slot/0/frame.jpg')
            self.assertEqual(code, 200)
            self.assertEqual(parse_jpeg_sof0(sjpg), (320, 240, 3))

            code, _, body = raw_http(
                hub_port, 'POST', '/svc/fpv/api/mosaic',
                b'{"mode":"mosaic","preset":"R5-R8"}',
            )
            self.assertEqual(code, 200, body)
            self.assertEqual(json.loads(body)['mosaic']['preset'], 'R5-R8')
        finally:
            for p in (hub_proc, fpv_proc):
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


if __name__ == '__main__':
    unittest.main()
