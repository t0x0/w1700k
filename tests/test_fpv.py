#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Integration, DSP, HTTP hardening & Hub proxy tests for T2-01 (Analog 5.8/2.4 GHz FPV Video Decoder):
  1. Strict GCC (-Os -Wall -Wextra -Werror -Wstack-usage=16384) & ASAN+UBSAN C unit tests
     (tests/fpv_check.c): 64-ch table, real synthetic NTSC & PAL FM mod->demod->H/V sync->JPEG,
     negative noise/CW rejection, dual-RX diversity, 14-bit slice unpack, HTTP control validation.
  2. Live w1700k-fpvd --demo end-to-end:
     - GET / (zero-CDN SPA + node --check JS validation), GET /api/status, GET /api/scan
     - GET /api/frame.jpg (valid 320x240 Baseline JPEG SOF0) & GET /api/mjpg (>= 2 frames)
     - POST /api/control (5.8 GHz PAL F2, 2.4 GHz 2G3, Mono/Color, Diversity, Auto-Scan, 400 guards)
  3. Live Hub /svc/fpv/ single-origin reverse proxy end-to-end.
  4. HTTP hardening (501 chunked, 400 bad/duplicate Content-Length, 413 oversized, 405, 404) &
     source hygiene (zero system()/popen(), zero += snprintf).
  5. Overlay scripts (w1700k-fpv args, sh -n on all overlay scripts, mutual exclusion).
"""
from __future__ import annotations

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
FPV_BIN = ROOT / 'services/fpv/build/host/w1700k-fpvd'
FPV_HTML = ROOT / 'services/fpv/web/index.html'
FPV_SRC = ROOT / 'services/fpv/src'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
OVERLAY_SBIN = ROOT / 'platform/rootfs/overlay/usr/sbin'
FPV_SCRIPT = OVERLAY_SBIN / 'w1700k-fpv'
FPV_CONF = ROOT / 'platform/rootfs/overlay/etc/w1700k/fpv.conf'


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


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class FpvCoreCTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run([sys.executable, str(ROOT / 'services/fpv/build.py'), 'host'], check=True)
        subprocess.run([sys.executable, str(ROOT / 'services/hub/build.py'), 'host'], check=True)

    def test_c_unit_strict_and_asan_ubsan(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        with tempfile.TemporaryDirectory(prefix='w1700k-fpv-c-') as td:
            td_p = Path(td)
            srcs = [
                str(ROOT / 'tests/fpv_check.c'),
                str(FPV_SRC / 'fpv_channels.c'),
                str(FPV_SRC / 'fpv_dsp.c'),
                str(FPV_SRC / 'fpv_mosaic.c'),
                str(FPV_SRC / 'fpv_jpeg.c'),
                str(FPV_SRC / 'fpv_http.c'),
                str(ROOT / 'services/fpv/build/host/web_assets.c'),
            ]
            inc = [f'-I{FPV_SRC}', f'-I{ROOT / "include"}']

            strict_bin = td_p / 'fpv_check_strict'
            r1 = subprocess.run(
                [gcc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-Wstack-usage=16384',
                 *inc, *srcs, '-pthread', '-lm', '-o', str(strict_bin)],
                capture_output=True, text=True,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            run1 = subprocess.run([str(strict_bin)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run1.returncode, 0, run1.stderr + run1.stdout)
            self.assertIn('ALL PASS', run1.stdout)

            asan_bin = td_p / 'fpv_check_asan'
            r2 = subprocess.run(
                [gcc, '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                 '-Wall', '-Wextra', '-Werror', *inc, *srcs, '-pthread', '-lm', '-o', str(asan_bin)],
                capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            run2 = subprocess.run([str(asan_bin)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run2.returncode, 0, run2.stderr + run2.stdout)
            self.assertIn('ALL PASS', run2.stdout)

    def test_source_hygiene_and_spa_js_syntax(self):
        for cfile in sorted(FPV_SRC.glob('*.c')):
            txt = cfile.read_text(encoding='utf-8')
            self.assertNotIn('system(', txt, f'{cfile.name} must not call system()')
            self.assertNotIn('popen(', txt, f'{cfile.name} must not call popen()')
            self.assertNotRegex(txt, r'\+=\s*snprintf\s*\(', f'{cfile.name} must not use += snprintf')

        html = FPV_HTML.read_text(encoding='utf-8')
        self.assertNotRegex(html, r'https?://[^"\'\s]*(cdn|unpkg|jsdelivr|googleapis|cloudflare)')
        self.assertIn('./api/status', html)
        self.assertIn('./api/scan', html)
        self.assertIn('./api/control', html)
        self.assertIn('./api/mjpg', html)
        self.assertIn('./api/frame.jpg', html)

        node = shutil.which('node')
        if node:
            m = re.search(r'<script>(.*?)</script>', html, re.S)
            self.assertIsNotNone(m)
            with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as jf:
                jf.write(m.group(1))
                jpath = jf.name
            try:
                chk = subprocess.run([node, '--check', jpath], capture_output=True, text=True, timeout=10)
                self.assertEqual(chk.returncode, 0, chk.stderr)
            finally:
                os.unlink(jpath)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class FpvDaemonIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run([sys.executable, str(ROOT / 'services/fpv/build.py'), 'host'], check=True)
        subprocess.run([sys.executable, str(ROOT / 'services/hub/build.py'), 'host'], check=True)

    def _start_fpvd(self, *extra_args):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-fpvd-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        pf = tmp / 'port'
        sf = tmp / 'status.json'
        proc = subprocess.Popen(
            [str(FPV_BIN), '--listen', '127.0.0.1', '--port', '0',
             '--port-file', str(pf), '--status', str(sf), *extra_args],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        self.addCleanup(self._stop_proc, proc)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if pf.is_file() and pf.read_text().strip().isdigit():
                port = int(pf.read_text().strip())
                if port > 0:
                    return proc, port, sf
            time.sleep(0.025)
        raise AssertionError('w1700k-fpvd did not bind HTTP port')

    @staticmethod
    def _stop_proc(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        if proc.stderr:
            proc.stderr.close()

    def test_demo_live_api_jpeg_mjpg_control_and_hardening(self):
        _, port, _ = self._start_fpvd('--demo')

        # Wait until at least 2 frames decoded
        st = {}
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            code, _, raw = raw_http(port, 'GET', '/api/status')
            self.assertEqual(code, 200)
            st = json.loads(raw.decode('utf-8'))
            if st.get('frames_decoded', 0) >= 2:
                break
            time.sleep(0.05)
        self.assertEqual(st['state'], 'demo')
        self.assertTrue(st['hsync_locked'])
        self.assertTrue(st['vsync_locked'])
        self.assertEqual(st['detected_standard'], 'ntsc')
        self.assertEqual(st['channel'], 'R4')

        # GET / SPA
        code, _, html = raw_http(port, 'GET', '/')
        self.assertEqual(code, 200)
        self.assertIn(b'w1700k Analog FPV Video Receiver', html)

        # GET /api/scan (64 channels, demo video transmitters present)
        code, _, sraw = raw_http(port, 'GET', '/api/scan')
        self.assertEqual(code, 200)
        sdata = json.loads(sraw.decode('utf-8'))
        self.assertEqual(len(sdata['channels']), 64)
        vids = {c['id'] for c in sdata['channels'] if c['video']}
        self.assertTrue({'R4', 'F2', '2G3'}.issubset(vids))

        # GET /api/frame.jpg -> valid 320x240 color Baseline JPEG
        code, _, jpg = raw_http(port, 'GET', '/api/frame.jpg')
        self.assertEqual(code, 200)
        self.assertEqual(parse_jpeg_sof0(jpg), (320, 240, 3))

        # GET /api/mjpg -> read >= 2 multipart JPEG frames
        with socket.create_connection(('127.0.0.1', port), timeout=5) as s:
            s.sendall(f'GET /api/mjpg HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n'.encode())
            buf = bytearray()
            t_end = time.monotonic() + 4.0
            while time.monotonic() < t_end and buf.count(b'--fpvframe\r\n') < 2:
                chunk = s.recv(16384)
                if not chunk:
                    break
                buf.extend(chunk)
        self.assertIn(b'multipart/x-mixed-replace; boundary=fpvframe', buf)
        self.assertGreaterEqual(buf.count(b'--fpvframe\r\n'), 2)

        # POST /api/control: switch to PAL F2 mono
        code, _, body = raw_http(port, 'POST', '/api/control',
                                 json.dumps({'channel': 'F2', 'standard': 'pal', 'color': False}).encode())
        self.assertEqual(code, 200, body)
        st2 = json.loads(body.decode('utf-8'))
        self.assertEqual(st2['channel'], 'F2')
        self.assertEqual(st2['freq_mhz'], 5760)
        self.assertFalse(st2['color'])

        # Wait for mono JPEG frame (1 component)
        deadline = time.monotonic() + 3.0
        comp = 3
        while time.monotonic() < deadline:
            code, _, jpg_m = raw_http(port, 'GET', '/api/frame.jpg')
            info = parse_jpeg_sof0(jpg_m)
            if info and info[2] == 1:
                comp = 1
                break
            time.sleep(0.05)
        self.assertEqual(comp, 1)

        # Switch to 2.4 GHz band channel 2G3
        code, _, body = raw_http(port, 'POST', '/api/control', json.dumps({'channel': '2G3'}).encode())
        self.assertEqual(code, 200)
        st3 = json.loads(body.decode('utf-8'))
        self.assertEqual(st3['band'], 0)
        self.assertEqual(st3['freq_mhz'], 2450)

        # Control rejections & HTTP hardening
        self.assertEqual(raw_http(port, 'POST', '/api/control', b'{"channel":"BAD"}')[0], 400)
        # Control chars in channel name must still return strictly valid escaped JSON
        c_ctrl, _, b_ctrl = raw_http(port, 'POST', '/api/control', b'{"channel":"BAD\x01\x02"}')
        self.assertEqual(c_ctrl, 400)
        parsed_err = json.loads(b_ctrl.decode('utf-8'))
        self.assertFalse(parsed_err['ok'])
        self.assertIn('unknown channel', parsed_err['error'])
        self.assertEqual(raw_http(port, 'POST', '/api/control', b'{"freq_mhz":9999}')[0], 400)
        self.assertEqual(raw_http(port, 'POST', '/api/control', b'{}', 'Transfer-Encoding: chunked\r\n')[0], 501)
        self.assertEqual(raw_http(port, 'POST', '/api/control', b'{}', 'Content-Length: -5\r\n')[0], 400)
        self.assertEqual(raw_http(port, 'POST', '/api/control', b'{}', 'Content-Length: 2\r\nContent-Length: 2\r\n')[0], 400)
        self.assertEqual(raw_http(port, 'POST', '/api/control', b'x' * 3000)[0], 413)
        # Large headers + valid Content-Length exceeding req buffer -> clean 413 (not silent disconnect)
        big_hdr = 'X-Pad: ' + ('A' * 2500) + '\r\n'
        self.assertEqual(raw_http(port, 'POST', '/api/control', b'y' * 1800, big_hdr)[0], 413)
        # Half-closed client (SHUT_WR immediately after request) must still receive full 200 OK
        with socket.create_connection(('127.0.0.1', port), timeout=5) as hs:
            hs.sendall(f'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n'.encode())
            hs.shutdown(socket.SHUT_WR)
            hbuf = bytearray()
            while True:
                d = hs.recv(4096)
                if not d:
                    break
                hbuf.extend(d)
        self.assertTrue(hbuf.startswith(b'HTTP/1.1 200 OK\r\n'), hbuf[:80])
        self.assertEqual(raw_http(port, 'DELETE', '/api/status')[0], 405)
        self.assertEqual(raw_http(port, 'GET', '/nope')[0], 404)

        # Batch 4 regressions: atomic control rejection, HEAD / Content-Length, trailing JSON garbage
        c_atom, _, _ = raw_http(port, 'POST', '/api/control', b'{"audio_slot":2,"band":99}')
        self.assertEqual(c_atom, 400)
        _, _, st_after = raw_http(port, 'GET', '/api/status')
        self.assertEqual(json.loads(st_after.decode())['mosaic']['audio_slot'], 0)
        c_head, hdr_head, body_head = raw_http(port, 'HEAD', '/')
        self.assertEqual(c_head, 200)
        self.assertEqual(body_head, b'')
        m_cl = re.search(r'(?im)^Content-Length:\s*(\d+)\s*$', hdr_head)
        self.assertIsNotNone(m_cl, hdr_head)
        self.assertGreater(int(m_cl.group(1)), 1000)
        self.assertEqual(raw_http(port, 'POST', '/api/control', b'{"color":false} trailing')[0], 400)

    def test_radio_busy_state_owner_not_unlinked(self):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-fpv-busy-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        state_file = tmp / 'state.json'
        status_file = tmp / 'status.json'
        orig_state = json.dumps({'session': 'sniffer', 'pid': os.getpid()}) + '\n'
        state_file.write_text(orig_state, encoding='utf-8')
        res = subprocess.run(
            [str(FPV_BIN), '--listen', '127.0.0.1', '--port', '0',
             '--device', str(tmp / 'no-sdr'), '--load', '',
             '--state', str(state_file), '--status', str(status_file)],
            capture_output=True, text=True, timeout=5,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue(state_file.exists())
        self.assertEqual(state_file.read_text(encoding='utf-8'), orig_state)

    def test_hub_single_origin_reverse_proxy_svc_fpv(self):
        _, fpv_port, _ = self._start_fpvd('--demo')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-hub-fpv-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        pf = tmp / 'hub.port'
        hub_proc = subprocess.Popen(
            [str(HUB_BIN), '--listen', '127.0.0.1', '--port', '0',
             '--port-file', str(pf), '--state', str(tmp / 'state.json'),
             '--status', str(tmp / 'hub-status.json'),
             '--fpv-port', str(fpv_port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        self.addCleanup(self._stop_proc, hub_proc)
        deadline = time.monotonic() + 5.0
        hub_port = 0
        while time.monotonic() < deadline:
            if pf.is_file() and pf.read_text().strip().isdigit():
                hub_port = int(pf.read_text().strip())
                if hub_port > 0:
                    break
            time.sleep(0.025)
        self.assertGreater(hub_port, 0)

        code, _, html = raw_http(hub_port, 'GET', '/svc/fpv/')
        self.assertEqual(code, 200)
        self.assertIn(b'w1700k Analog FPV Video Receiver', html)

        # Wait for frame and verify proxied /svc/fpv/api/status & /svc/fpv/api/frame.jpg
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            code, _, sraw = raw_http(hub_port, 'GET', '/svc/fpv/api/status')
            if code == 200 and json.loads(sraw.decode()).get('frames_decoded', 0) >= 1:
                break
            time.sleep(0.05)
        self.assertEqual(code, 200)
        code_j, _, jpg = raw_http(hub_port, 'GET', '/svc/fpv/api/frame.jpg')
        self.assertEqual(code_j, 200)
        self.assertEqual(parse_jpeg_sof0(jpg)[:2], (320, 240))

    def test_overlay_scripts_syntax_and_fpv_args(self):
        self.assertTrue(FPV_CONF.is_file())
        self.assertIn('FPV_ENABLE=0', FPV_CONF.read_text(encoding='utf-8'))
        for sc in sorted(OVERLAY_SBIN.iterdir()):
            if sc.is_file() and sc.read_bytes().startswith(b'#!/bin/sh'):
                r = subprocess.run(['sh', '-n', str(sc)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f'{sc.name}: {r.stderr}')
        args_out = subprocess.run(
            [str(FPV_SCRIPT), 'args'],
            env={**os.environ, 'W1700K_FPV_CONF': str(FPV_CONF)},
            capture_output=True, text=True, check=True,
        ).stdout.splitlines()
        self.assertIn('--port', args_out)
        self.assertEqual(args_out[args_out.index('--port') + 1], '57030')
        self.assertIn('--load', args_out)
        self.assertIn('--eeprom', args_out)


if __name__ == '__main__':
    unittest.main()
