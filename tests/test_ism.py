#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""End-to-end verification for w1700k-ismd (T3-05: 40-ch BLE + 16-ch IEEE 802.15.4 ISM Sniffer)."""
import http.client
import json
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
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
ISM_DIR = ROOT / 'services/ism'
ISM_BIN = ISM_DIR / 'build/host/w1700k-ismd'
ISM_SPA = ISM_DIR / 'web/index.html'
ISM_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-ism'


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return int(s.getsockname()[1])


def _http_json(port: int, path: str, method: str = 'GET', body=None):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(f'http://127.0.0.1:{port}{path}', data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as e:
        raw = e.read().decode('utf-8', errors='replace')
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def _parse_pcapng_blocks(data: bytes):
    blocks = []
    pos = 0
    while pos + 12 <= len(data):
        btype, blen = struct.unpack_from('<II', data, pos)
        if blen < 12 or (blen & 3) != 0 or pos + blen > len(data):
            break
        trail = struct.unpack_from('<I', data, pos + blen - 4)[0]
        if trail != blen:
            break
        blocks.append((btype, data[pos:pos + blen]))
        pos += blen
    return blocks


@unittest.skipUnless(sys.platform == 'linux', 'Linux C11/POSIX headers (use `uv run build.py check` with Docker on macOS/Windows)')
class IsmCheckCTest(unittest.TestCase):
    def test_c_harness_asan_ubsan(self):
        out = ROOT / 'tests/build/ism_check'
        out.parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            'gcc', '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
            '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
            f'-I{ISM_DIR / "src"}', f'-I{ROOT / "include"}', f'-I{ROOT / "include/uapi"}',
            f'-I{ROOT / "firmware"}', f'-I{ROOT / "services/common/src"}',
            str(ROOT / 'tests/ism_check.c'),
            str(ISM_DIR / 'src/ism_ble.c'),
            str(ISM_DIR / 'src/ism_zigbee.c'),
            str(ISM_DIR / 'src/ism_ddc.c'),
            str(ISM_DIR / 'src/ism_detect.c'),
            str(ISM_DIR / 'src/ism_pcapng.c'),
            '-lm', '-lpthread', '-o', str(out),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, f'compile failed:\n{r.stderr}')
        run = subprocess.run([str(out)], capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 0, f'ism_check failed:\n{run.stdout}\n{run.stderr}')
        self.assertIn('ALL ISM_CHECK TESTS PASSED!', run.stdout)


class IsmHygieneTest(unittest.TestCase):
    def test_spa_security_and_js_syntax(self):
        html = ISM_SPA.read_text(encoding='utf-8')
        # Zero unsafe DOM sinks, zero external CDNs
        self.assertNotIn('innerHTML', html)
        self.assertNotIn('outerHTML', html)
        self.assertNotIn('document.write', html)
        self.assertNotRegex(html, r'https?://')
        # Check JS syntax with node --check
        m = re.search(r'<script>(.*?)</script>', html, re.S)
        self.assertIsNotNone(m)
        if shutil.which('node'):
            with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as f:
                f.write(m.group(1))
                js_path = f.name
            try:
                r = subprocess.run(['node', '--check', js_path], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f'node --check failed:\n{r.stderr}')
            finally:
                os.unlink(js_path)

    def test_wrapper_shell_syntax(self):
        r = subprocess.run(['sh', '-n', str(ISM_SCRIPT)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        # Zero boot-time /durable access
        self.assertNotIn('/durable', ISM_SCRIPT.read_text(encoding='utf-8'))


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class IsmDaemonDemoE2ETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run([sys.executable, str(ISM_DIR / 'build.py'), 'host'],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f'host build failed: {r.stderr}')
        cls.td = tempfile.TemporaryDirectory()
        cls.cap_dir = Path(cls.td.name) / 'captures'
        cls.status_file = Path(cls.td.name) / 'status.json'
        cls.events_sock = Path(cls.td.name) / 'events.sock'
        cls.http_port = _free_port()
        cls.pcap_port = _free_port()

        # Optional Unix DGRAM listener to verify SigWatch event bus emission
        cls.ev_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        cls.ev_sock.bind(str(cls.events_sock))
        cls.ev_sock.setblocking(False)

        cls.proc = subprocess.Popen(
            [
                str(ISM_BIN), '--demo',
                '--bind', '127.0.0.1',
                '--port', str(cls.http_port),
                '--pcap-port', str(cls.pcap_port),
                '--captures-dir', str(cls.cap_dir),
                '--status', str(cls.status_file),
                '--events-sock', str(cls.events_sock),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        # Wait until both BLE and Zigbee demo packets have decoded
        deadline = time.time() + 10.0
        ready = False
        while time.time() < deadline:
            try:
                code, st = _http_json(cls.http_port, '/api/status')
                if code == 200 and st.get('ble_crc_ok', 0) >= 3 and st.get('zb_crc_ok', 0) >= 2:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.15)
        if not ready:
            cls.tearDownClass()
            raise RuntimeError('w1700k-ismd --demo did not become ready with BLE + Zigbee packets')

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, 'proc', None):
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
        if getattr(cls, 'ev_sock', None):
            cls.ev_sock.close()
        if getattr(cls, 'td', None):
            cls.td.cleanup()

    def test_spa_and_api_endpoints(self):
        with urllib.request.urlopen(f'http://127.0.0.1:{self.http_port}/', timeout=5) as r:
            self.assertEqual(r.status, 200)
            body = r.read().decode('utf-8')
            self.assertIn('W1700K 2.4 GHz Multi-Protocol ISM Sniffer', body)

        code, st = _http_json(self.http_port, '/api/status')
        self.assertEqual(code, 200)
        self.assertEqual(st['mode'], 'demo')
        self.assertIsInstance(st['slices'], int)
        self.assertIsInstance(st['slices_lost'], int)
        self.assertEqual(st['slices_lost'], 0)
        self.assertEqual(len(st['ble_channels']), 40)
        self.assertEqual(len(st['zb_channels']), 16)
        self.assertGreaterEqual(st['ble_crc_ok'], 3)
        self.assertGreaterEqual(st['zb_crc_ok'], 2)

        code, ble = _http_json(self.http_port, '/api/ble')
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(ble['connections']), 1)
        self.assertTrue(any(c['cleartext_gatt'] for c in ble['connections']))
        self.assertTrue(any(d['tracker'] == 'AirTag/FindMy' for d in ble['devices']))

        code, zb = _http_json(self.http_port, '/api/zigbee')
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(zb['pans']), 1)
        self.assertTrue(any(p['key_in_clear'] for p in zb['pans']))
        self.assertGreaterEqual(len(zb['alerts']), 1)

        # Verify SigWatch Unix datagram events were emitted
        events = []
        while True:
            try:
                pkt = self.ev_sock.recv(4096)
                events.append(json.loads(pkt.decode('utf-8')))
            except BlockingIOError:
                break
        self.assertGreaterEqual(len(events), 1)
        self.assertTrue(all(e.get('source') == 'ism' for e in events))

    def test_control_filter_and_custom_aa(self):
        code, res = _http_json(self.http_port, '/api/control', 'POST', {
            'filter': 'ble',
            'add_aa': '0x11223344',
            'crc_init': '0xabcdef',
            'phy': '2M',
        })
        self.assertEqual(code, 200)
        self.assertEqual(res['filter'], 'ble')
        _, ble = _http_json(self.http_port, '/api/ble')
        self.assertTrue(any(c['aa'] == '0x11223344' and c['phy'] == '2M' for c in ble['connections']))

        # Restore filter to all
        code, res = _http_json(self.http_port, '/api/control', 'POST', {'filter': 'all'})
        self.assertEqual(code, 200)
        self.assertEqual(res['filter'], 'all')

    def test_capture_lifecycle_and_traversal_rejected(self):
        # Start recording
        code, st = _http_json(self.http_port, '/api/capture/start', 'POST', {'label': 'unit_test'})
        self.assertEqual(code, 200)
        self.assertTrue(st['active'])
        fname = st['file']
        self.assertTrue(fname.endswith('.pcapng'))

        time.sleep(1.2)
        code, st = _http_json(self.http_port, '/api/capture/stop', 'POST', {})
        self.assertEqual(code, 200)
        self.assertFalse(st['active'])
        self.assertTrue(any(f['name'] == fname for f in st['files']))

        # Download and validate Dual-IDB PCAPng blocks
        with urllib.request.urlopen(f'http://127.0.0.1:{self.http_port}/api/capture/download?file={fname}', timeout=5) as r:
            self.assertEqual(r.status, 200)
            pcap_bytes = r.read()
        blocks = _parse_pcapng_blocks(pcap_bytes)
        self.assertGreaterEqual(len(blocks), 4)  # SHB + IDB0 + IDB1 + >=1 EPB
        self.assertEqual(blocks[0][0], 0x0A0D0D0A)
        self.assertEqual(blocks[1][0], 0x00000001)
        self.assertEqual(struct.unpack_from('<H', blocks[1][1], 8)[0], 256)
        self.assertEqual(blocks[2][0], 0x00000001)
        self.assertEqual(struct.unpack_from('<H', blocks[2][1], 8)[0], 195)
        self.assertTrue(any(b[0] == 0x00000006 for b in blocks[3:]))

        # Path traversal MUST return 400 (raw http.client so URL isn't normalized client-side)
        for bad in ('/api/capture/download?file=../etc/passwd',
                    '/api/capture/download?file=%2e%2e%2fetc%2fpasswd',
                    '/api/capture/..%2fsecret.pcapng'):
            conn = http.client.HTTPConnection('127.0.0.1', self.http_port, timeout=5)
            conn.request('GET', bad)
            resp = conn.getresponse()
            resp.read()
            conn.close()
            self.assertEqual(resp.status, 400, f'{bad} returned {resp.status}, expected 400')

        # Delete capture file
        code, st = _http_json(self.http_port, f'/api/capture/{fname}', 'DELETE')
        self.assertEqual(code, 200)
        self.assertFalse(any(f['name'] == fname for f in st['files']))

    def test_live_pcapng_tcp_stream(self):
        buf = bytearray()
        with socket.create_connection(('127.0.0.1', self.pcap_port), timeout=5) as s:
            s.settimeout(2.5)
            deadline = time.time() + 4.0
            while time.time() < deadline:
                try:
                    chunk = s.recv(8192)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    blocks = _parse_pcapng_blocks(bytes(buf))
                    epb_ifaces = {
                        struct.unpack_from('<I', b[1], 8)[0]
                        for b in blocks if b[0] == 0x00000006
                    }
                    if 0 in epb_ifaces and 1 in epb_ifaces:
                        break
                except socket.timeout:
                    break
        blocks = _parse_pcapng_blocks(bytes(buf))
        self.assertGreaterEqual(len(blocks), 5)
        self.assertEqual(blocks[0][0], 0x0A0D0D0A)  # SHB
        self.assertEqual(struct.unpack_from('<H', blocks[1][1], 8)[0], 256)  # IDB 0 = BLE
        self.assertEqual(struct.unpack_from('<H', blocks[2][1], 8)[0], 195)  # IDB 1 = 802.15.4
        epb_ifaces = {struct.unpack_from('<I', b[1], 8)[0] for b in blocks if b[0] == 0x00000006}
        self.assertIn(0, epb_ifaces, 'missing BLE EPB on live TCP :57035')
        self.assertIn(1, epb_ifaces, 'missing IEEE 802.15.4 EPB on live TCP :57035')

    def test_http_hardening_edge_cases(self):
        # 1. Oversized URI (>= 256 B) must return 414 URI Too Long
        long_uri = '/' + ('a' * 260)
        with socket.create_connection(('127.0.0.1', self.http_port), timeout=5) as s:
            s.sendall(f'GET {long_uri} HTTP/1.1\r\nHost: localhost\r\n\r\n'.encode())
            resp = s.recv(4096).decode('utf-8', errors='replace')
        self.assertTrue(resp.startswith('HTTP/1.1 414 '), f'expected 414, got: {resp[:80]}')

        # 2. Duplicate Content-Length header must return 400 Bad Request
        with socket.create_connection(('127.0.0.1', self.http_port), timeout=5) as s:
            s.sendall(b'POST /api/control HTTP/1.1\r\nHost: localhost\r\n'
                      b'Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}')
            resp = s.recv(4096).decode('utf-8', errors='replace')
        self.assertTrue(resp.startswith('HTTP/1.1 400 '), f'expected 400, got: {resp[:80]}')

        # 3. Malformed request line (missing HTTP version) must return 400
        with socket.create_connection(('127.0.0.1', self.http_port), timeout=5) as s:
            s.sendall(b'GET /api/status\r\nHost: localhost\r\n\r\n')
            resp = s.recv(4096).decode('utf-8', errors='replace')
        self.assertTrue(resp.startswith('HTTP/1.1 400 '), f'expected 400, got: {resp[:80]}')

        # 4. Negative add_aa rejected with 400
        code, _ = _http_json(self.http_port, '/api/control', 'POST', {'add_aa': '-1'})
        self.assertEqual(code, 400)

        # 5. Substring parameter xfile= must NOT match file=
        conn = http.client.HTTPConnection('127.0.0.1', self.http_port, timeout=5)
        conn.request('GET', '/api/capture/download?xfile=foo.pcapng')
        r = conn.getresponse()
        r.read()
        conn.close()
        self.assertEqual(r.status, 400)

        # 6. Batch 4 hardening: trailing CL garbage -> 400, TE -> 501, trailing JSON -> 400,
        # atomic /api/control rejection, half-closed HTTP & PCAPng client survival
        with socket.create_connection(('127.0.0.1', self.http_port), timeout=5) as s:
            s.sendall(b'POST /api/control HTTP/1.1\r\nHost: localhost\r\n'
                      b'Content-Length: 2 garbage\r\n\r\n{}')
            self.assertTrue(s.recv(4096).startswith(b'HTTP/1.1 400 '))
        with socket.create_connection(('127.0.0.1', self.http_port), timeout=5) as s:
            s.sendall(b'POST /api/control HTTP/1.1\r\nHost: localhost\r\n'
                      b'Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n')
            self.assertTrue(s.recv(4096).startswith(b'HTTP/1.1 501 '))
        with socket.create_connection(('127.0.0.1', self.http_port), timeout=5) as s:
            body = b'{"filter":"ble"} junk'
            s.sendall(f'POST /api/control HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(body)}\r\n\r\n'.encode() + body)
            self.assertTrue(s.recv(4096).startswith(b'HTTP/1.1 400 '))

        # Atomic /api/control: invalid add_aa MUST NOT mutate filter
        code, _ = _http_json(self.http_port, '/api/control', 'POST', {'filter': 'zigbee', 'add_aa': 'badhex'})
        self.assertEqual(code, 400)
        _, st_chk = _http_json(self.http_port, '/api/status')
        self.assertEqual(st_chk['filter'], 'all')

        # Half-closed HTTP request (SHUT_WR immediately) still returns full 200 OK
        with socket.create_connection(('127.0.0.1', self.http_port), timeout=5) as hs:
            hs.sendall(b'GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
            hs.shutdown(socket.SHUT_WR)
            hbuf = bytearray()
            while True:
                d = hs.recv(4096)
                if not d:
                    break
                hbuf.extend(d)
        self.assertTrue(hbuf.startswith(b'HTTP/1.1 200 OK\r\n'))

        # Half-closed live PCAPng client (SHUT_WR immediately) still receives SHB + EPBs
        pbuf = bytearray()
        with socket.create_connection(('127.0.0.1', self.pcap_port), timeout=5) as ps:
            ps.shutdown(socket.SHUT_WR)
            ps.settimeout(2.5)
            deadline = time.time() + 3.0
            while time.time() < deadline and len(pbuf) < 256:
                try:
                    d = ps.recv(4096)
                    if not d:
                        break
                    pbuf.extend(d)
                except socket.timeout:
                    break
        blocks = _parse_pcapng_blocks(bytes(pbuf))
        self.assertGreaterEqual(len(blocks), 3)
        self.assertEqual(blocks[0][0], 0x0A0D0D0A)


@unittest.skipUnless(ISM_BIN.is_file(), 'w1700k-ismd host binary not built (uv run build.py ism)')
class IsmNoRadioSafetyTest(unittest.TestCase):
    def test_no_radio_stays_idle_without_fake_alerts(self):
        http_port = _free_port()
        pcap_port = _free_port()
        with tempfile.TemporaryDirectory() as td:
            ev_path = Path(td) / 'events.sock'
            ev_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            ev_sock.bind(str(ev_path))
            ev_sock.setblocking(False)
            proc = subprocess.Popen(
                [
                    str(ISM_BIN),
                    '--device', str(Path(td) / 'missing-sdr'),
                    '--bind', '127.0.0.1',
                    '--port', str(http_port),
                    '--pcap-port', str(pcap_port),
                    '--captures-dir', str(Path(td) / 'cap'),
                    '--events-sock', str(ev_path),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                deadline = time.time() + 5.0
                st = None
                while time.time() < deadline:
                    try:
                        code, st = _http_json(http_port, '/api/status')
                        if code == 200 and st.get('state') == 'no_radio':
                            break
                    except Exception:
                        pass
                    time.sleep(0.1)
                self.assertIsNotNone(st)
                self.assertEqual(st['state'], 'no_radio')
                self.assertFalse(st['demo'])
                time.sleep(0.6)
                _, st2 = _http_json(http_port, '/api/status')
                self.assertEqual(st2['ble_crc_ok'], 0)
                self.assertEqual(st2['zb_crc_ok'], 0)
                self.assertEqual(st2['audit_alerts'], 0)
                with self.assertRaises(BlockingIOError):
                    ev_sock.recv(4096)

                # Explicit operator toggle {"demo": true} enables demo cleanly
                code, _ = _http_json(http_port, '/api/control', 'POST', {'demo': True})
                self.assertEqual(code, 200)
                time.sleep(0.5)
                _, st3 = _http_json(http_port, '/api/status')
                self.assertTrue(st3['demo'])
                self.assertGreaterEqual(st3['ble_crc_ok'], 1)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
                ev_sock.close()

    def test_radio_busy_state_owner_refusal(self):
        http_port = _free_port()
        pcap_port = _free_port()
        with tempfile.TemporaryDirectory() as td:
            st_file = Path(td) / 'state.json'
            orig_state = json.dumps({'session': 'sniffer', 'pid': os.getpid()}) + '\n'
            st_file.write_text(orig_state, encoding='utf-8')
            proc = subprocess.Popen(
                [
                    str(ISM_BIN),
                    '--device', str(Path(td) / 'missing-sdr'),
                    '--load-cmd', '',
                    '--state-file', str(st_file),
                    '--bind', '127.0.0.1',
                    '--port', str(http_port),
                    '--pcap-port', str(pcap_port),
                    '--captures-dir', str(Path(td) / 'cap'),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                deadline = time.time() + 5.0
                st = None
                while time.time() < deadline:
                    try:
                        code, st = _http_json(http_port, '/api/status')
                        if code == 200 and st.get('state') == 'radio-busy':
                            break
                    except Exception:
                        pass
                    time.sleep(0.1)
                self.assertIsNotNone(st)
                self.assertEqual(st['state'], 'radio-busy')
                self.assertEqual(st_file.read_text(encoding='utf-8'), orig_state)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
            self.assertTrue(st_file.exists())
            self.assertEqual(st_file.read_text(encoding='utf-8'), orig_state)


if __name__ == '__main__':
    unittest.main()
