# SPDX-License-Identifier: MIT
"""Integration, DSP, rtl_tcp & security tests for T1-07 (Wideband-to-Narrowband DDC Exporter):
  1. Strict GCC (-Os -Wall -Wextra -Werror -Wstack-usage=16384) & ASAN+UBSAN C unit tests
     (tests/ddc_check.c): NCO frequency accuracy, >55 dB half-band stopband rejection,
     decim 1..128, MT7996 14-bit raw unpack, CS16/CF32/CU8 packing, rtl_tcp header/cmd parser.
  2. Host w1700k-stream C++17 ASAN+UBSAN unit test of host/stream/src/decimate.h
     (StreamDecimator frequency shift + stopband rejection across decim 1|2|4|8|16|32).
  3. Live w1700k-ddcd integration tests (--synth-tone-hz and --input-file):
     - HTTP GET /api/status, GET / (zero-CDN SPA + node --check), POST /api/vfo, POST /api/radio
     - Simultaneous multi-VFO TCP streaming: VFO0 tuned to +5 MHz tone (CF32 strong DC) vs
       VFO1 tuned to 0 Hz (CS16 >50 dB stopband rejection)
     - rtl_tcp client handshake (RTL0 + R820T + 29 gains), 5-byte big-endian SET_FREQ /
       SET_SAMPLE_RATE / SET_GAIN_MODE / SET_GAIN commands, and live CU8 streaming
     - Offline --input-file replay mode
     - Input validation rejections (out-of-range VFO/decim/offset/format/LO/multicast UDP)
     - Overlay script w1700k-ddc args + sh -n syntax check
"""
import json
import math
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DDC_BIN = ROOT / 'services/ddc/build/host/w1700k-ddcd'
DDC_HTML = ROOT / 'services/ddc/web/index.html'
DDC_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-ddc'
DDC_CONF = ROOT / 'platform/rootfs/overlay/etc/w1700k/ddc.conf'


def http_req(port, method, path, body=b''):
    hdrs = f'{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n'
    if body:
        hdrs += f'Content-Type: application/json\r\nContent-Length: {len(body)}\r\n'
    hdrs += '\r\n'
    with socket.create_connection(('127.0.0.1', port), timeout=5) as s:
        s.sendall(hdrs.encode() + body)
        chunks = []
        while True:
            d = s.recv(65536)
            if not d:
                break
            chunks.append(d)
    raw = b''.join(chunks)
    head, _, rbody = raw.partition(b'\r\n\r\n')
    status = int(head.decode('latin-1').split('\r\n')[0].split()[1])
    return status, rbody


def recv_exact(sock, n, timeout=5.0):
    sock.settimeout(timeout)
    buf = bytearray()
    while len(buf) < n:
        d = sock.recv(n - len(buf))
        if not d:
            break
        buf.extend(d)
    return bytes(buf)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class DdcCoreUnitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run([sys.executable, str(ROOT / 'services/ddc/build.py'), 'host'],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise AssertionError('ddc host build failed:\n' + r.stderr)

    def test_ddc_c_unit_strict_and_asan(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-ddc-c-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        srcs = [
            str(ROOT / 'tests/ddc_check.c'),
            str(ROOT / 'services/ddc/src/ddc_dsp.c'),
            str(ROOT / 'services/ddc/src/rtltcp.c'),
            str(ROOT / 'services/ddc/src/ddc_http.c'),
            str(ROOT / 'services/ddc/build/host/web_assets.c'),
        ]
        inc = [f'-I{ROOT / "services/ddc/src"}', f'-I{ROOT / "services/common/src"}']

        strict_bin = tmp / 'ddc_check_strict'
        r1 = subprocess.run(
            [gcc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-Wstack-usage=16384',
             *inc, *srcs, '-pthread', '-lm', '-o', str(strict_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        run1 = subprocess.run([str(strict_bin)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run1.returncode, 0, run1.stderr)
        self.assertIn('ALL PASS', run1.stdout)

        asan_bin = tmp / 'ddc_check_asan'
        r2 = subprocess.run(
            [gcc, '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
             '-Wall', '-Wextra', '-Werror', *inc, *srcs, '-pthread', '-lm', '-o', str(asan_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        run2 = subprocess.run([str(asan_bin)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run2.returncode, 0, run2.stderr)
        self.assertIn('ALL PASS', run2.stdout)

    def test_host_stream_decimator_cpp17_asan(self):
        gxx = shutil.which('g++')
        if not gxx:
            self.skipTest('needs g++')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-sdec-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        harness = tmp / 'decim_test.cpp'
        harness.write_text(
            '#include <cassert>\n'
            '#include <cmath>\n'
            '#include <cstdio>\n'
            '#include <vector>\n'
            '#include "decimate.h"\n'
            'int main() {\n'
            '  const double two_pi = 6.28318530717958647692;\n'
            '  const double fs = 80e6;\n'
            '  const size_t N = 16384;\n'
            '  std::vector<int16_t> in(2 * N), out(2 * N);\n'
            '  for (size_t k = 0; k < N; ++k) {\n'
            '    double ph = two_pi * (5e6 / fs) * double(k);\n'
            '    in[2*k] = int16_t(std::llround(4096.0 * std::cos(ph)));\n'
            '    in[2*k+1] = int16_t(std::llround(4096.0 * std::sin(ph)));\n'
            '  }\n'
            '  w1700k_stream::StreamDecimator d;\n'
            '  d.configure(16, 5e6, fs);\n'
            '  size_t n_out = d.process(in.data(), N, out.data(), N);\n'
            '  assert(n_out == N / 16);\n'
            '  double si = 0, sq = 0;\n'
            '  for (size_t k = 64; k < n_out; ++k) { si += out[2*k]; sq += out[2*k+1]; }\n'
            '  double pass_mag = std::hypot(si, sq) / double(n_out - 64);\n'
            '  assert(pass_mag > 4000.0 && pass_mag < 4200.0);\n'
            '  d.configure(16, 0.0, fs);\n'
            '  n_out = d.process(in.data(), N, out.data(), N);\n'
            '  double pwr = 0;\n'
            '  for (size_t k = 64; k < n_out; ++k) pwr += double(out[2*k])*out[2*k] + double(out[2*k+1])*out[2*k+1];\n'
            '  double rej_rms = std::sqrt(pwr / double(n_out - 64));\n'
            '  double rej_db = 20.0 * std::log10(pass_mag / (rej_rms + 1e-9));\n'
            '  assert(rej_db > 55.0);\n'
            '  for (unsigned f : {1u, 2u, 4u, 8u, 16u, 32u}) {\n'
            '    assert(w1700k_stream::StreamDecimator::valid_factor(f));\n'
            '    d.configure(f, 0.0, fs);\n'
            '    assert(d.process(in.data(), 2048, out.data(), 2048) == 2048 / f);\n'
            '  }\n'
            '  assert(!w1700k_stream::StreamDecimator::valid_factor(3));\n'
            '  std::puts("stream_decim_test: PASS");\n'
            '  return 0;\n'
            '}\n',
            encoding='utf-8',
        )
        exe = tmp / 'decim_test'
        r = subprocess.run(
            [gxx, '-std=c++17', '-O1', '-g', '-fsanitize=address,undefined', '-Wall', '-Wextra', '-Werror',
             f'-I{ROOT / "host/stream/src"}', f'-I{ROOT / "services/common/src"}',
             str(harness), '-o', str(exe)],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('PASS', run.stdout)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class DdcDaemonIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run([sys.executable, str(ROOT / 'services/ddc/build.py'), 'host'],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise AssertionError('ddc host build failed:\n' + r.stderr)

    def _start_ddcd(self, *extra_args):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-ddcd-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        port_file = tmp / 'http.port'
        status_file = tmp / 'status.json'
        proc = subprocess.Popen(
            [str(DDC_BIN), '--listen', '127.0.0.1', '--http-port', '0',
             '--vfo-base-port', '0', '--rtltcp-port', '0',
             '--rate', '80', '--lo', '2442e6',
             '--port-file', str(port_file), '--status', str(status_file),
             *extra_args],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        self.addCleanup(self._stop_proc, proc)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if port_file.is_file():
                txt = port_file.read_text().strip()
                if txt.isdigit() and int(txt) > 0:
                    return proc, int(txt), status_file
            time.sleep(0.05)
        raise AssertionError('w1700k-ddcd did not bind HTTP port')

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

    def test_live_multi_vfo_rtltcp_and_validation(self):
        # Synthetic +5.0 MHz CW tone at 80 Msps (LO = 2442 MHz -> RF = 2447 MHz)
        _, http_port, _ = self._start_ddcd('--synth-tone-hz', '5000000', '--decim', '16', '--format', 'cf32')

        # 1. GET / SPA & GET /api/status
        code, html = http_req(http_port, 'GET', '/')
        self.assertEqual(code, 200)
        self.assertIn(b'w1700k 1 GbE DDC Exporter', html)
        self.assertIn(b'./api/status', html)
        self.assertNotRegex(html.decode('utf-8'), r'https?://[^"\'\s]*(cdn|unpkg|jsdelivr|googleapis|cloudflare)')

        code, raw = http_req(http_port, 'GET', '/api/status')
        self.assertEqual(code, 200)
        st = json.loads(raw)
        self.assertEqual(st['state'], 'streaming')
        self.assertEqual(st['mode'], 'synth')
        self.assertEqual(len(st['vfos']), 4)
        vfo0_port = st['vfos'][0]['tcp_port']
        vfo1_port = st['vfos'][1]['tcp_port']
        rtl_port = st['rtltcp']['port']
        self.assertGreater(vfo0_port, 0)
        self.assertGreater(vfo1_port, 0)
        self.assertGreater(rtl_port, 0)

        # 2. Tune VFO 0 to +5.0 MHz (on-tone, CF32) and VFO 1 to 0 Hz (off-tone stopband, CS16)
        code, _ = http_req(http_port, 'POST', '/api/vfo',
                           json.dumps({'vfo': 0, 'enabled': True, 'offset_hz': 5000000, 'decim': 16, 'format': 'cf32'}).encode())
        self.assertEqual(code, 200)
        code, _ = http_req(http_port, 'POST', '/api/vfo',
                           json.dumps({'vfo': 1, 'enabled': True, 'offset_hz': 0, 'decim': 16, 'format': 'cs16'}).encode())
        self.assertEqual(code, 200)

        # Stream simultaneously from both VFO TCP ports
        with socket.create_connection(('127.0.0.1', vfo0_port), timeout=5) as s0, \
             socket.create_connection(('127.0.0.1', vfo1_port), timeout=5) as s1:
            b0 = recv_exact(s0, 512 * 8)   # 512 CF32 samples
            b1 = recv_exact(s1, 512 * 4)   # 512 CS16 samples

        self.assertEqual(len(b0), 512 * 8)
        self.assertEqual(len(b1), 512 * 4)
        cf = struct.unpack('<1024f', b0)
        # Skip first 64 samples of filter settle
        si = sum(cf[2 * k] for k in range(64, 512)) / (512 - 64)
        sq = sum(cf[2 * k + 1] for k in range(64, 512)) / (512 - 64)
        vfo0_dc_mag = math.hypot(si, sq)
        self.assertGreater(vfo0_dc_mag, 0.45)

        cs = struct.unpack('<1024h', b1)
        p1 = sum((cs[2 * k] / 8192.0) ** 2 + (cs[2 * k + 1] / 8192.0) ** 2 for k in range(64, 512)) / (512 - 64)
        vfo1_rms = math.sqrt(p1)
        rej_db = 20.0 * math.log10(vfo0_dc_mag / (vfo1_rms + 1e-12))
        self.assertGreater(rej_db, 50.0)

        # 3. rtl_tcp protocol handshake + 5-byte big-endian commands + CU8 stream
        with socket.create_connection(('127.0.0.1', rtl_port), timeout=5) as rs:
            hdr = recv_exact(rs, 12)
            self.assertEqual(hdr[:4], b'RTL0')
            tuner_type, gain_cnt = struct.unpack('>II', hdr[4:12])
            self.assertEqual((tuner_type, gain_cnt), (5, 29))

            # Send SET_SAMPLE_RATE (5 Msps), SET_FREQ (2447 MHz = LO + 5 MHz), SET_GAIN_MODE (1), SET_GAIN (300)
            rs.sendall(struct.pack('>BI', 0x02, 5_000_000))
            rs.sendall(struct.pack('>BI', 0x01, 2_447_000_000))
            rs.sendall(struct.pack('>BI', 0x03, 1))
            rs.sendall(struct.pack('>BI', 0x04, 300))

            cu8 = recv_exact(rs, 1024)
            self.assertEqual(len(cu8), 1024)

            # Verify status reflects rtl_tcp commands
            deadline = time.monotonic() + 2.0
            rt = None
            while time.monotonic() < deadline:
                _, raw = http_req(http_port, 'GET', '/api/status')
                rt = json.loads(raw)['rtltcp']
                if rt['cmds_rx'] >= 4:
                    break
                time.sleep(0.05)
            self.assertTrue(rt['connected'])
            self.assertEqual(rt['sample_rate_hz'], 5_000_000)
            self.assertEqual(rt['center_hz'], 2_447_000_000)
            self.assertEqual(rt['gain_mode'], 1)
            self.assertEqual(rt['gain_tenth_db'], 300)

        # 4. Validation rejections
        for bad_vfo in (
            {'vfo': 9, 'enabled': True},
            {'vfo': 0, 'decim': 3},
            {'vfo': 0, 'format': 'raw'},
            {'vfo': 0, 'offset_hz': 999e6},
            {'vfo': 0, 'udp_host': '224.0.0.1', 'udp_port': 5000},
            {'vfo': 0, 'udp_host': '127.0.0.1', 'udp_port': 80},
        ):
            c, _ = http_req(http_port, 'POST', '/api/vfo', json.dumps(bad_vfo).encode())
            self.assertEqual(c, 400, bad_vfo)
        c, _ = http_req(http_port, 'POST', '/api/radio', json.dumps({'lo_hz': 5250e6}).encode())
        self.assertEqual(c, 400)

        # 5. Clearing udp_host ("") must automatically disable udp_enabled
        c, _ = http_req(http_port, 'POST', '/api/vfo',
                        json.dumps({'vfo': 2, 'udp_host': '127.0.0.1', 'udp_port': 59999, 'udp_enabled': True}).encode())
        self.assertEqual(c, 200)
        _, raw = http_req(http_port, 'GET', '/api/status')
        self.assertTrue(json.loads(raw)['vfos'][2]['udp_enabled'])
        c, _ = http_req(http_port, 'POST', '/api/vfo',
                        json.dumps({'vfo': 2, 'udp_host': ''}).encode())
        self.assertEqual(c, 200)
        _, raw = http_req(http_port, 'GET', '/api/status')
        v2 = json.loads(raw)['vfos'][2]
        self.assertFalse(v2['udp_enabled'])
        self.assertEqual(v2['udp_host'], '')

        # 6. Oversized Content-Length -> 413, malformed/negative/duplicate CL -> 400, Transfer-Encoding -> 501
        for bad_cl, expect_code in (('999999', ' 413 '), ('4096', ' 413 '), ('-5', ' 400 ')):
            raw_req = (
                f'POST /api/vfo HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\n'
                f'Content-Type: application/json\r\nContent-Length: {bad_cl}\r\n'
                f'Connection: close\r\n\r\n{{}}'
            ).encode()
            with socket.create_connection(('127.0.0.1', http_port), timeout=5) as s:
                s.sendall(raw_req)
                resp = s.recv(4096)
            status_line = resp.split(b'\r\n', 1)[0].decode('latin-1')
            self.assertIn(expect_code, status_line, f'bad_cl={bad_cl} got {status_line!r}')

        # 7. Batch 4 hardening: no wildcard CORS, OPTIONS -> 405, dup CL -> 400, TE -> 501, trailing JSON -> 400
        with socket.create_connection(('127.0.0.1', http_port), timeout=5) as s:
            s.sendall(f'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n'.encode())
            resp_get = s.recv(4096)
        self.assertNotIn(b'Access-Control-Allow-Origin', resp_get)
        with socket.create_connection(('127.0.0.1', http_port), timeout=5) as s:
            s.sendall(f'OPTIONS /api/vfo HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n'.encode())
            self.assertIn(b' 405 ', s.recv(1024).split(b'\r\n', 1)[0])
        with socket.create_connection(('127.0.0.1', http_port), timeout=5) as s:
            s.sendall(
                f'POST /api/vfo HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\n'
                f'Content-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}'.encode()
            )
            self.assertIn(b' 400 ', s.recv(1024).split(b'\r\n', 1)[0])
        with socket.create_connection(('127.0.0.1', http_port), timeout=5) as s:
            s.sendall(
                f'POST /api/vfo HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\n'
                f'Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n'.encode()
            )
            self.assertIn(b' 501 ', s.recv(1024).split(b'\r\n', 1)[0])
        c_junk, _ = http_req(http_port, 'POST', '/api/vfo', b'{"vfo":0,"enabled":true} junk')
        self.assertEqual(c_junk, 400)

    def test_radio_busy_state_owner_refusal(self):
        """Single-radio guard: ddcd refuses to steal /dev/w1700k-sdr or unlink another owner's state.json."""
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-ddc-busy-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        state_file = tmp / 'state.json'
        status_file = tmp / 'status.json'
        orig_state = json.dumps({'session': 'sniffer', 'pid': os.getpid()}) + '\n'
        state_file.write_text(orig_state, encoding='utf-8')
        res = subprocess.run(
            [str(DDC_BIN), '--listen', '127.0.0.1', '--http-port', '0',
             '--vfo-base-port', '0', '--rtltcp-port', '0',
             '--device', str(tmp / 'no-sdr'), '--load', '',
             '--state', str(state_file), '--status', str(status_file)],
            capture_output=True, text=True, timeout=5,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue(state_file.exists())
        self.assertEqual(state_file.read_text(encoding='utf-8'), orig_state)

    def test_offline_input_file_replay_and_overlay_script(self):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-ddc-file-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        iq_file = tmp / 'dc.ci16'
        # Constant DC vector (I=4096, Q=0) -> survives decimation cleanly
        iq_file.write_bytes(struct.pack('<2h', 4096, 0) * 4096)

        _, http_port, _ = self._start_ddcd('--input-file', str(iq_file), '--decim', '8', '--format', 'cs16')
        _, raw = http_req(http_port, 'GET', '/api/status')
        st = json.loads(raw)
        self.assertEqual(st['mode'], 'file')
        vfo0_port = st['vfos'][0]['tcp_port']
        with socket.create_connection(('127.0.0.1', vfo0_port), timeout=5) as s:
            data = recv_exact(s, 256 * 4)
        samples = struct.unpack('<512h', data)
        avg_i = sum(samples[2 * k] for k in range(64, 256)) / (256 - 64)
        self.assertGreater(avg_i, 4000)

        # Verify overlay script syntax & args output
        r_sh = subprocess.run(['sh', '-n', str(DDC_SCRIPT)], capture_output=True, text=True)
        self.assertEqual(r_sh.returncode, 0, r_sh.stderr)
        r_args = subprocess.run(['sh', str(DDC_SCRIPT), 'args'], capture_output=True, text=True,
                                env=dict(os.environ, W1700K_DDC_CONF=str(DDC_CONF)))
        self.assertEqual(r_args.returncode, 0, r_args.stderr)
        args = r_args.stdout.splitlines()
        self.assertEqual(args[args.index('--http-port') + 1], '57025')
        self.assertEqual(args[args.index('--vfo-base-port') + 1], '57026')
        self.assertEqual(args[args.index('--rtltcp-port') + 1], '1234')
        self.assertIn('--load', args)
        self.assertIn('--eeprom', args)

        # Verify single-radio mutual exclusion across all competing radio wrappers
        for name in ('w1700k-sniffer', 'w1700k-elrs', 'w1700k-esb', 'w1700k-droneid',
                     'w1700k-spectrum', 'w1700k-radar', 'w1700k-sdr', 'w1700k-tx'):
            p = ROOT / 'platform/rootfs/overlay/usr/sbin' / name
            txt = p.read_text(encoding='utf-8')
            self.assertEqual(subprocess.run(['sh', '-n', str(p)], capture_output=True).returncode, 0, name)
            self.assertIn('w1700k-ddcd', txt, name)
            self.assertIn('"ddc"', txt, name)
            self.assertIn('"$DDC"', txt, name)

        # Verify SPA JS syntax
        if shutil.which('node'):
            m = re.search(r'<script>([\s\S]*?)</script>', DDC_HTML.read_text(encoding='utf-8'))
            self.assertIsNotNone(m)
            js_file = tmp / 'ddc.js'
            js_file.write_text(m.group(1), encoding='utf-8')
            rn = subprocess.run(['node', '--check', str(js_file)], capture_output=True, text=True)
            self.assertEqual(rn.returncode, 0, rn.stderr)


if __name__ == '__main__':
    unittest.main()
