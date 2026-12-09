# SPDX-License-Identifier: MIT
"""Integration & security tests for T1-05:
  1. Strict GCC (-Os -Wall -Wextra -Werror -Wstack-usage=16384) & ASAN+UBSAN C unit tests
     for SigMF JSON formatter/GPS parser, filename sanitizer, 512 MiB cap, and capture FSM.
  2. Live w1700k-hubd /work/captures RAM burst recorder:
     - Mock loopback TCP streams (sniffer PCAPng, esb PCAP, gps_rtcm RTCM3)
     - Optional GPS-tagged .sigmf-meta sidecar via mock 127.0.0.1:<gpsview_port>/api/status
     - Active capture status, stop, streaming HTTP download (Content-Disposition), delete
     - Exact cap cutoff enforcement + 507 Insufficient Storage when full + 409 active-file guards
     - Path traversal, percent-encoding, symlink escape, and SSRF rejection
     - Zero-CDN Hub SPA RAM Captures panel & node --check JS syntax
  3. Host sdr-recv --sigmf end-to-end validation against a live POSIX shared-memory ring
     and mock HTTP GPS status server (1-ch, 2-ch, valid GPS, no-fix GPS, explicit flags,
     and 100% backward compatibility with legacy --out).
"""
import http.client
import http.server
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
RECV_BIN = ROOT / 'host/recv/build/sdr-recv'
HUB_HTML = ROOT / 'services/hub/web/index.html'


def free_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class MockTcpStreamServer:
    """Loopback TCP server that streams bytes to connected clients (simulates sniffer/esb/gps_rtcm)."""

    def __init__(self, payload_chunks, close_after=False, delay_s=0.01):
        self.payload_chunks = list(payload_chunks)
        self.close_after = close_after
        self.delay_s = delay_s
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(('127.0.0.1', 0))
        self.srv.listen(8)
        self.srv.settimeout(0.2)
        self.port = self.srv.getsockname()[1]
        self.stop_ev = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._serve_client, args=(conn,), daemon=True)
            t.start()

    def _serve_client(self, conn):
        try:
            for chunk in self.payload_chunks:
                if self.stop_ev.is_set():
                    break
                conn.sendall(chunk)
                if self.delay_s > 0:
                    time.sleep(self.delay_s)
            if not self.close_after:
                while not self.stop_ev.is_set():
                    time.sleep(0.05)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop_ev.set()
        try:
            self.srv.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


class MockGpsHttpServer:
    """Loopback HTTP server returning synthetic w1700k-gpsd /api/status JSON (zero private data)."""

    def __init__(self):
        outer = self
        self.mode = 'fix'

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == '/nofix' or outer.mode == 'nofix':
                    body = json.dumps({
                        'state': 'searching',
                        'fix': {'valid': False, 'dims': 0, 'lat': 0.0, 'lon': 0.0},
                    }).encode()
                else:
                    body = json.dumps({
                        'state': 'fix',
                        'fix': {
                            'valid': True,
                            'dims': 3,
                            'lat': 37.0,
                            'lon': -122.0,
                            'alt_msl': 42.5,
                            'have_alt': True,
                            'utc_date': '2026-12-06',
                            'utc_time': '12:00:00',
                        },
                    }).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


def raw_http_request(port, method, raw_target, body=b'', headers=None):
    """Send raw HTTP/1.1 request without client-side path normalization (tests traversal literally)."""
    hdrs = {'Host': f'127.0.0.1:{port}', 'Connection': 'close'}
    if body:
        hdrs['Content-Type'] = 'application/json'
        hdrs['Content-Length'] = str(len(body))
    if headers:
        hdrs.update(headers)
    req = f'{method} {raw_target} HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in hdrs.items()) + '\r\n'
    with socket.create_connection(('127.0.0.1', port), timeout=5) as s:
        s.sendall(req.encode() + body)
        chunks = []
        while True:
            d = s.recv(65536)
            if not d:
                break
            chunks.append(d)
    raw = b''.join(chunks)
    head, _, resp_body = raw.partition(b'\r\n\r\n')
    head_lines = head.decode('latin-1').split('\r\n')
    status = int(head_lines[0].split()[1])
    resp_hdrs = {}
    for line in head_lines[1:]:
        if ':' in line:
            k, v = line.split(':', 1)
            resp_hdrs[k.strip().lower()] = v.strip()
    return status, resp_hdrs, resp_body


@unittest.skipUnless(sys.platform == 'linux', 'Linux socket APIs (use `uv run build.py check` with Docker on macOS/Windows)')
class CapturesCoreCTest(unittest.TestCase):
    def test_c_unit_strict_and_asan(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-cap-c-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        srcs = [
            str(ROOT / 'tests/captures_check.c'),
            str(ROOT / 'services/hub/src/captures.c'),
            str(ROOT / 'host/recv/sigmf.c'),
        ]
        inc = [f'-I{ROOT / "services/hub/src"}', f'-I{ROOT / "host/recv"}']

        strict_bin = tmp / 'captures_check_strict'
        r1 = subprocess.run(
            [gcc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-Wstack-usage=16384',
             *inc, *srcs, '-lm', '-o', str(strict_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        run1 = subprocess.run([str(strict_bin)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run1.returncode, 0, run1.stderr)
        self.assertIn('ALL PASS', run1.stdout)

        asan_bin = tmp / 'captures_check_asan'
        r2 = subprocess.run(
            [gcc, '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
             '-Wall', '-Wextra', '-Werror', *inc, *srcs, '-lm', '-o', str(asan_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        run2 = subprocess.run([str(asan_bin)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run2.returncode, 0, run2.stderr)
        self.assertIn('ALL PASS', run2.stdout)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class HubRamCapturesIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run([sys.executable, str(ROOT / 'services/hub/build.py'), 'host'],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise AssertionError('hub host build failed:\n' + r.stderr)

    def _start_hub(self, cap_dir, sniffer_port, esb_port, gps_rtcm_port, gps_http_port, cap_bytes=None):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-hub-cap-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        port_file = tmp / 'port'
        args = [
            str(HUB_BIN),
            '--listen', '127.0.0.1', '--port', '0',
            '--state', str(tmp / 'state.json'),
            '--status', str(tmp / 'status.json'),
            '--port-file', str(port_file),
            '--sniffer-port', str(sniffer_port),
            '--esb-pcap-port', str(esb_port),
            '--gpsview-raw-port', str(gps_rtcm_port),
            '--gpsview-port', str(gps_http_port),
            '--captures-dir', str(cap_dir),
        ]
        if cap_bytes is not None:
            args += ['--captures-cap-bytes', str(cap_bytes)]
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(self._stop_proc, proc)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if port_file.is_file():
                txt = port_file.read_text().strip()
                if txt.isdigit() and int(txt) > 0:
                    return proc, int(txt)
            time.sleep(0.05)
        raise AssertionError('w1700k-hubd did not bind port')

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

    def test_live_capture_gps_sidecar_download_delete_and_security(self):
        cap_dir = Path(tempfile.mkdtemp(prefix='w1700k-ramcap-'))
        self.addCleanup(shutil.rmtree, cap_dir, True)

        pcapng_data = b'\x0a\x0d\x0d\x0a' + b'W1700K_PCAPNG_FRAME_' * 200
        rtcm_data = b'\xd3\x00\x10' + b'RTCM3_BURST_DATA' * 64
        sniffer_srv = MockTcpStreamServer([pcapng_data[:2048], pcapng_data[2048:]], close_after=False, delay_s=0.05)
        self.addCleanup(sniffer_srv.close)
        esb_srv = MockTcpStreamServer([b'ESB_PCAP_STREAM_' * 512], close_after=True, delay_s=0.01)
        self.addCleanup(esb_srv.close)
        gps_rtcm_srv = MockTcpStreamServer([rtcm_data], close_after=True, delay_s=0.01)
        self.addCleanup(gps_rtcm_srv.close)
        gps_http = MockGpsHttpServer()
        self.addCleanup(gps_http.close)

        _, hub_port = self._start_hub(cap_dir, sniffer_srv.port, esb_srv.port, gps_rtcm_srv.port, gps_http.port)

        # 1. Initial GET /api/captures
        code, _, raw = raw_http_request(hub_port, 'GET', '/api/captures')
        self.assertEqual(code, 200)
        d = json.loads(raw)
        self.assertEqual(d['limit_bytes'], 512 * 1024 * 1024)
        self.assertEqual(d['used_bytes'], 0)
        self.assertFalse(d['active']['recording'])
        self.assertEqual(d['files'], [])

        # 2. Start sniffer burst capture
        start_body = json.dumps({'source': 'sniffer', 'duration_s': 30, 'max_mb': 1, 'label': 'field_01'}).encode()
        code, _, raw = raw_http_request(hub_port, 'POST', '/api/captures/start', start_body)
        self.assertEqual(code, 200, raw)
        sd = json.loads(raw)
        self.assertTrue(sd['ok'])
        self.assertTrue(sd['active'])
        fname = sd['filename']
        self.assertRegex(fname, r'^\d{8}-\d{6}_sniffer_field_01\.pcapng$')

        # Wait until bytes are written
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            _, _, raw = raw_http_request(hub_port, 'GET', '/api/captures')
            st = json.loads(raw)
            if st['active']['recording'] and st['active']['bytes_written'] >= len(pcapng_data):
                break
            time.sleep(0.05)
        self.assertEqual(st['active']['bytes_written'], len(pcapng_data))

        # 3. Active capture guards: concurrent start -> 409; delete active file -> 409
        code, _, _ = raw_http_request(hub_port, 'POST', '/api/captures/start', start_body)
        self.assertEqual(code, 409)
        code, _, _ = raw_http_request(hub_port, 'DELETE', f'/api/captures/{fname}')
        self.assertEqual(code, 409)

        # 4. Stop capture -> emits GPS-tagged .sigmf-meta sidecar
        code, _, raw = raw_http_request(hub_port, 'POST', '/api/captures/stop')
        self.assertEqual(code, 200, raw)
        stop_d = json.loads(raw)
        self.assertTrue(stop_d['stopped'])
        self.assertEqual(stop_d['filename'], fname)
        self.assertEqual(stop_d['bytes'], len(pcapng_data))
        meta_name = stop_d['sigmf_meta']
        self.assertEqual(meta_name, fname + '.sigmf-meta')

        # 5. Streaming HTTP download of capture file and .sigmf-meta sidecar
        code, hdrs, dl_bytes = raw_http_request(hub_port, 'GET', f'/api/captures/{fname}')
        self.assertEqual(code, 200)
        self.assertIn(f'attachment; filename="{fname}"', hdrs.get('content-disposition', ''))
        self.assertEqual(hdrs.get('x-content-type-options'), 'nosniff')
        self.assertEqual(dl_bytes, pcapng_data)

        code, hdrs, meta_bytes = raw_http_request(hub_port, 'GET', f'/api/captures/{meta_name}')
        self.assertEqual(code, 200)
        self.assertIn('application/json', hdrs.get('content-type', ''))
        meta = json.loads(meta_bytes)
        self.assertEqual(meta['global']['core:version'], '1.2.0')
        self.assertEqual(meta['global']['core:geolocation'], {'type': 'Point', 'coordinates': [-122.0, 37.0, 42.5]})
        self.assertEqual(meta['captures'][0]['core:geolocation'], {'type': 'Point', 'coordinates': [-122.0, 37.0, 42.5]})
        self.assertEqual(meta['global']['w1700k:capture_file'], fname)

        # 6. Capture gps_rtcm stream (auto-stops on EOF)
        code, _, raw = raw_http_request(hub_port, 'POST', '/api/captures/start',
                                        json.dumps({'source': 'gps_rtcm', 'duration_s': 10}).encode())
        self.assertEqual(code, 200, raw)
        rtcm_file = json.loads(raw)['filename']
        self.assertTrue(rtcm_file.endswith('.rtcm3'))
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            _, _, raw = raw_http_request(hub_port, 'GET', '/api/captures')
            if not json.loads(raw)['active']['recording']:
                break
            time.sleep(0.05)
        code, _, dl_rtcm = raw_http_request(hub_port, 'GET', f'/api/captures/{rtcm_file}')
        self.assertEqual((code, dl_rtcm), (200, rtcm_data))

        # 7. Path traversal, percent-encoding, symlink escape, and SSRF rejections
        (cap_dir / 'sym_escape.pcap').symlink_to('/etc/passwd')
        for bad_target in (
            '/api/captures/../etc/passwd',
            '/api/captures/%2e%2e%2fetc%2fpasswd',
            '/api/captures/sub/file.pcap',
            '/api/captures/.hidden',
        ):
            c_get, _, _ = raw_http_request(hub_port, 'GET', bad_target)
            c_del, _, _ = raw_http_request(hub_port, 'DELETE', bad_target)
            self.assertEqual(c_get, 400, bad_target)
            self.assertEqual(c_del, 400, bad_target)

        c_sym_get, _, _ = raw_http_request(hub_port, 'GET', '/api/captures/sym_escape.pcap')
        c_sym_del, _, _ = raw_http_request(hub_port, 'DELETE', '/api/captures/sym_escape.pcap')
        self.assertEqual(c_sym_get, 403)
        self.assertEqual(c_sym_del, 403)

        _, _, list_raw = raw_http_request(hub_port, 'GET', '/api/captures')
        names = [f['name'] for f in json.loads(list_raw)['files']]
        self.assertNotIn('sym_escape.pcap', names)

        for bad_start in (
            {'source': 'http://127.0.0.1:22'},
            {'source': 'sniffer', 'host': '169.254.169.254'},
            {'source': 'sniffer', 'url': 'http://127.0.0.1:80/'},
            {'source': 'sniffer', 'port': 22},
            {'source': 'sniffer', 'duration_s': 0},
            {'source': 'sniffer', 'duration_s': -5},
            {'source': 'sniffer', 'duration_s': -4294967295},
            {'source': 'sniffer', 'duration_s': 4294967297},
            {'source': 'sniffer', 'duration_s': 301},
            {'source': 'sniffer', 'max_mb': 0},
            {'source': 'sniffer', 'max_mb': -10},
            {'source': 'sniffer', 'max_mb': -4294967295},
            {'source': 'sniffer', 'max_mb': 4294967297},
            {'source': 'sniffer', 'max_mb': 257},
            {'source': 'sniffer', 'label': '../evil'},
        ):
            c_bad, _, _ = raw_http_request(hub_port, 'POST', '/api/captures/start', json.dumps(bad_start).encode())
            self.assertEqual(c_bad, 400, bad_start)

        # 8. Delete completed capture files cleanly
        for f in (fname, meta_name, rtcm_file, rtcm_file + '.sigmf-meta'):
            c_del, _, _ = raw_http_request(hub_port, 'DELETE', f'/api/captures/{f}')
            self.assertEqual(c_del, 200, f)
        _, _, final_raw = raw_http_request(hub_port, 'GET', '/api/captures')
        self.assertEqual(json.loads(final_raw)['used_bytes'], 0)

    def test_cap_cutoff_and_507_when_full(self):
        cap_dir = Path(tempfile.mkdtemp(prefix='w1700k-ramcap-lim-'))
        self.addCleanup(shutil.rmtree, cap_dir, True)

        # Stream 64 KiB against a 16 KiB directory cap
        esb_srv = MockTcpStreamServer([b'X' * 8192] * 8, close_after=False, delay_s=0.005)
        self.addCleanup(esb_srv.close)
        unused_port = free_tcp_port()

        _, hub_port = self._start_hub(cap_dir, unused_port, esb_srv.port, unused_port, unused_port, cap_bytes=16384)

        code, _, raw = raw_http_request(hub_port, 'POST', '/api/captures/start',
                                        json.dumps({'source': 'esb', 'duration_s': 30, 'max_mb': 1}).encode())
        self.assertEqual(code, 200, raw)
        fname = json.loads(raw)['filename']

        deadline = time.monotonic() + 3.0
        st = None
        while time.monotonic() < deadline:
            _, _, raw = raw_http_request(hub_port, 'GET', '/api/captures')
            st = json.loads(raw)
            if not st['active']['recording']:
                break
            time.sleep(0.05)
        self.assertFalse(st['active']['recording'])
        self.assertEqual(st['last']['reason'], 'cap')
        self.assertEqual(st['used_bytes'], 16384)
        self.assertEqual((cap_dir / fname).stat().st_size, 16384)

        # Storage is now at cap -> starting a new capture returns 507 Insufficient Storage
        code, _, _ = raw_http_request(hub_port, 'POST', '/api/captures/start',
                                      json.dumps({'source': 'esb'}).encode())
        self.assertEqual(code, 507)

        # Deleting the file frees the cap
        code, _, _ = raw_http_request(hub_port, 'DELETE', f'/api/captures/{fname}')
        self.assertEqual(code, 200)
        _, _, raw = raw_http_request(hub_port, 'GET', '/api/captures')
        self.assertEqual(json.loads(raw)['used_bytes'], 0)

    def test_hub_spa_captures_panel_zero_cdn_and_js_syntax(self):
        html = HUB_HTML.read_text(encoding='utf-8')
        self.assertIn('id="captures-panel"', html)
        self.assertIn('./api/captures/start', html)
        self.assertIn('./api/captures/stop', html)
        self.assertIn('./api/captures/', html)
        self.assertNotRegex(html, r'https?://[^"\'\s]*(cdn|unpkg|jsdelivr|googleapis|cloudflare)')
        m = re.search(r'<script>([\s\S]*?)</script>', html)
        self.assertIsNotNone(m)
        if shutil.which('node'):
            tmp = Path(tempfile.mkdtemp(prefix='w1700k-js-'))
            self.addCleanup(shutil.rmtree, tmp, True)
            js_file = tmp / 'hub.js'
            js_file.write_text(m.group(1), encoding='utf-8')
            res = subprocess.run(['node', '--check', str(js_file)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host build (use `uv run build.py check` with Docker on macOS/Windows)')
class SdrRecvSigmfTest(unittest.TestCase):
    """End-to-end tests for host/recv/sdr-recv --sigmf using a real POSIX shm ring (zero FFTW3 dep)."""

    @classmethod
    def setUpClass(cls):
        r = subprocess.run([sys.executable, str(ROOT / 'host/build.py'), 'recv'],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise AssertionError('host/recv build failed:\n' + r.stderr)

    def _create_shm_ring(self, name, n_slices, channels=1, sample_rate=160_000_000):
        """Populate a valid version-2 w1700k_stream_header + tags + int16 IQ samples in /dev/shm."""
        ring_slices = 64
        tags_off = 4096
        samples_off = 8192
        slice_bytes = 2048 * 4
        total_bytes = samples_off + ring_slices * slice_bytes
        shm_path = Path('/dev/shm') / name.lstrip('/')
        fd = os.open(str(shm_path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        self.addCleanup(lambda: shm_path.unlink(missing_ok=True))
        expected_iq = bytearray()
        try:
            os.ftruncate(fd, total_bytes)
            # Fixed header fields (0..56)
            os.pwrite(fd, struct.pack('<IIIIQQQQQ',
                                      0x4D525453, 2, 4096, 2048,
                                      ring_slices, tags_off, samples_off, total_bytes, os.getpid()), 0)
            # Heartbeat (offset 56)
            now_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
            os.pwrite(fd, struct.pack('<Q', now_ns), 56)
            # Published position (offset 128): position_seq=0, run=1, newest=n_slices, ..., run_channels
            # Header layout: reserved0[7] ends at 128; position_seq(128), run(136), newest(144),
            # run_started_ns(152), last_any_ns(160), received(168), run_channels(176)
            os.pwrite(fd, struct.pack('<QQQQQQQ', 0, 1, n_slices, now_ns, now_ns, n_slices, channels), 128)
            # Control section offsets (matches tests/stream_shm.py):
            # 512: radio_sample_rate, 520: radio_capture_rate, 528: radio_filter_hz, 536: radio_channels
            os.pwrite(fd, struct.pack('<QQQQ', sample_rate, sample_rate, 0, channels), 512)

            for idx in range(n_slices):
                tag = (1 << 40) | (idx + 1)
                os.pwrite(fd, struct.pack('<Q', tag), tags_off + idx * 8)
                vals = [((idx * 17 + k) % 4000) - 2000 for k in range(4096)]
                raw_slot = struct.pack('<4096h', *vals)
                os.pwrite(fd, raw_slot, samples_off + idx * slice_bytes)
                if channels == 2:
                    # Slot stores ch0 (1024 IQ) then ch1 (1024 IQ); sdr-recv interleaves sample-by-sample
                    interleaved = []
                    for k in range(1024):
                        interleaved.extend((vals[2 * k], vals[2 * k + 1],
                                            vals[2048 + 2 * k], vals[2048 + 2 * k + 1]))
                    expected_iq.extend(struct.pack('<4096h', *interleaved))
                else:
                    expected_iq.extend(raw_slot)
        finally:
            os.close(fd)
        return bytes(expected_iq)

    def test_sigmf_export_with_gps_url_and_no_fix_and_explicit_and_legacy(self):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-sigmf-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        gps_http = MockGpsHttpServer()
        self.addCleanup(gps_http.close)

        # Case 1: Single-channel with --sigmf + --gps-url (valid fix)
        name1 = f'/w1700k-sigmf-1ch-{os.getpid()}'
        expected1 = self._create_shm_ring(name1, n_slices=4, channels=1, sample_rate=160_000_000)
        # Note: sdr-recv reads current run from newest if run != 0, so start run=0 then flip?
        # Even simpler: run=0 initially, flip to run=1 after "reading" appears!
        # Let's test via a helper thread that publishes slices right after sdr-recv attaches.
        shm_path = Path('/dev/shm') / name1.lstrip('/')
        with open(shm_path, 'r+b') as f:
            # Reset run=0 so sdr-recv records the next run from slice 0
            f.seek(136)
            f.write(struct.pack('<QQ', 0, 0))
            f.flush()

        prefix1 = tmp / 'burst1'
        proc = subprocess.Popen(
            [str(RECV_BIN), '--stream', name1, '--idle-ms', '200', '--wait', '5',
             '--capacity-mib', '4', '--seconds', '5',
             '--sigmf', str(prefix1),
             '--gps-url', f'http://127.0.0.1:{gps_http.port}/api/status',
             '--freq-hz', '5250e6', '--gain', 'agc', '--packing', 'raw'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.assertIn('reading', proc.stderr.readline())
        with open(shm_path, 'r+b') as f:
            f.seek(136)
            f.write(struct.pack('<QQ', 1, 4))
            f.flush()
        out, err = proc.communicate(timeout=15)
        self.assertEqual(proc.returncode, 0, err)
        report = json.loads(out.strip().splitlines()[-1])
        self.assertEqual((report['slices'], report['samples'], report['sigmf']), (4, 4 * 2048, str(prefix1)))

        data_file = Path(str(prefix1) + '.sigmf-data')
        meta_file = Path(str(prefix1) + '.sigmf-meta')
        self.assertTrue(data_file.is_file())
        self.assertTrue(meta_file.is_file())
        self.assertEqual(data_file.read_bytes(), expected1)

        meta = json.loads(meta_file.read_text(encoding='utf-8'))
        self.assertEqual(meta['global']['core:datatype'], 'ci16_le')
        self.assertEqual(meta['global']['core:sample_rate'], 160000000.0)
        self.assertEqual(meta['global']['core:version'], '1.2.0')
        self.assertEqual(meta['global']['core:num_channels'], 1)
        self.assertEqual(meta['global']['core:hw'], 'W1700K / MT7996 SDR')
        self.assertEqual(meta['global']['core:recorder'], 'w1700k sdr-recv')
        self.assertEqual(meta['global']['w1700k:packing'], 'raw')
        self.assertEqual(meta['global']['w1700k:gain'], 'agc')
        self.assertEqual(meta['global']['core:geolocation'], {'type': 'Point', 'coordinates': [-122.0, 37.0, 42.5]})
        cap0 = meta['captures'][0]
        self.assertEqual(cap0['core:sample_start'], 0)
        self.assertEqual(cap0['core:frequency'], 5250000000.0)
        self.assertRegex(cap0['core:datetime'], r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z$')
        self.assertEqual(cap0['core:geolocation'], {'type': 'Point', 'coordinates': [-122.0, 37.0, 42.5]})
        ann0 = meta['annotations'][0]
        self.assertEqual(ann0['core:sample_count'], 4 * 2048)
        self.assertEqual(ann0['w1700k:packing'], 'raw')
        self.assertEqual(ann0['w1700k:gain'], 'agc')

        # Case 2: Two-channel with --gps-url returning valid=false -> geolocation omitted cleanly
        name2 = f'/w1700k-sigmf-2ch-{os.getpid()}'
        expected2 = self._create_shm_ring(name2, n_slices=3, channels=2, sample_rate=80_000_000)
        shm_path2 = Path('/dev/shm') / name2.lstrip('/')
        with open(shm_path2, 'r+b') as f:
            f.seek(136)
            f.write(struct.pack('<QQ', 0, 0))
            f.flush()
        prefix2 = tmp / 'burst2'
        proc2 = subprocess.Popen(
            [str(RECV_BIN), '--stream', name2, '--idle-ms', '200', '--wait', '5',
             '--capacity-mib', '4', '--seconds', '5',
             '--sigmf', str(prefix2),
             '--gps-url', f'http://127.0.0.1:{gps_http.port}/nofix',
             '--freq-hz', '2442e6'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.assertIn('reading', proc2.stderr.readline())
        with open(shm_path2, 'r+b') as f:
            f.seek(136)
            f.write(struct.pack('<QQ', 1, 3))
            f.flush()
        out2, err2 = proc2.communicate(timeout=15)
        self.assertEqual(proc2.returncode, 0, err2)
        self.assertEqual(Path(str(prefix2) + '.sigmf-data').read_bytes(), expected2)
        meta2 = json.loads(Path(str(prefix2) + '.sigmf-meta').read_text(encoding='utf-8'))
        self.assertEqual(meta2['global']['core:num_channels'], 2)
        self.assertEqual(meta2['global']['core:sample_rate'], 80000000.0)
        self.assertNotIn('core:geolocation', meta2['global'])
        self.assertNotIn('core:geolocation', meta2['captures'][0])

        # Case 3: Explicit --lat/--lon/--alt + --rate-hz + legacy --out coexistence
        with open(shm_path, 'r+b') as f:
            f.seek(136)
            f.write(struct.pack('<QQ', 0, 0))
            f.flush()
        prefix3 = tmp / 'burst3'
        legacy_out = tmp / 'legacy.ci16'
        proc3 = subprocess.Popen(
            [str(RECV_BIN), '--stream', name1, '--idle-ms', '200', '--wait', '5',
             '--capacity-mib', '4', '--seconds', '5',
             '--out', str(legacy_out), '--sigmf', str(prefix3),
             '--lat', '0.0', '--lon', '0.0', '--alt', '10.5',
             '--rate-hz', '40e6', '--freq-hz', '6105e6'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.assertIn('reading', proc3.stderr.readline())
        with open(shm_path, 'r+b') as f:
            f.seek(136)
            f.write(struct.pack('<QQ', 1, 4))
            f.flush()
        out3, err3 = proc3.communicate(timeout=15)
        self.assertEqual(proc3.returncode, 0, err3)
        self.assertEqual(legacy_out.read_bytes(), expected1)
        self.assertEqual(json.loads(Path(str(legacy_out) + '.json').read_text())['slices'], 4)
        meta3 = json.loads(Path(str(prefix3) + '.sigmf-meta').read_text())
        self.assertEqual(meta3['global']['core:sample_rate'], 40000000.0)
        self.assertEqual(meta3['global']['core:geolocation'], {'type': 'Point', 'coordinates': [0.0, 0.0, 10.5]})

        # Case 4: Invalid --lat without --lon rejected with exit 2
        bad = subprocess.run([str(RECV_BIN), '--lat', '37.0'], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 2)


if __name__ == '__main__':
    unittest.main()
