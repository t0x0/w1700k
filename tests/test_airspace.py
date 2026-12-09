# SPDX-License-Identifier: MIT
"""End-to-end tests for T2-10 Live Tri-Band Wi-Fi Airspace Explorer (sigwatch companion).

Uses ONLY synthetic locally-administered MACs (02:00:00:...) and synthetic TestAP-* / TestClient-* SSIDs.
"""
import http.client
import json
from pathlib import Path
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

ROOT = Path(__file__).resolve().parents[1]
SIGWATCH_BIN = ROOT / 'services/sigwatch/build/host/w1700k-sigwatchd'


def ppi_header(freq_mhz, rssi_dbm):
    common = struct.pack('<HHQHHHHBBbB', 2, 20, 0, 1, 12, freq_mhz, 0x00c0, 0, 0, rssi_dbm, 0x80)
    total = 8 + len(common)
    return struct.pack('<BBHI', 0, 0, total, 105) + common


def pcapng_block(btype, body):
    pad = (-len(body)) & 3
    blen = 12 + len(body) + pad
    return struct.pack('<II', btype, blen) + body + (b'\x00' * pad) + struct.pack('<I', blen)


def pcapng_preamble(linktype=192):
    shb = pcapng_block(0x0a0d0d0a, struct.pack('<IHHq', 0x1a2b3c4d, 1, 0, -1))
    idb = pcapng_block(0x00000001, struct.pack('<HHI', linktype, 0, 262144))
    return shb + idb


def pcapng_epb(pkt_bytes):
    body = struct.pack('<IIIII', 0, 0, 0, len(pkt_bytes), len(pkt_bytes)) + pkt_bytes
    return pcapng_block(0x00000006, body)


def wifi_beacon(bssid, ssid, seq=1):
    fc = 0x08 << 4
    hdr = struct.pack('<HH6s6s6sH', fc, 0, b'\xff' * 6, bssid, bssid, (seq & 0x0fff) << 4)
    fixed = struct.pack('<QHH', 25_000_000, 100, 0x0411)
    sb = ssid.encode('ascii')
    ies = bytes([0, len(sb)]) + sb
    return hdr + fixed + ies + b'\x00\x00\x00\x00'


def wifi_probe_req(client_mac, ssid_bytes):
    fc = 0x04 << 4
    hdr = struct.pack('<HH6s6s6sH', fc, 0, b'\xff' * 6, client_mac, b'\xff' * 6, 0)
    ies = bytes([0, len(ssid_bytes)]) + ssid_bytes
    return hdr + ies + b'\x00\x00\x00\x00'


def wifi_mgmt_pair(subtype, addr1, addr2, bssid):
    fc = subtype << 4
    hdr = struct.pack('<HH6s6s6sH', fc, 0, addr1, addr2, bssid, 0)
    return hdr + b'\x00\x00\x00\x00\x00\x00'


def wifi_data(subtype, ds_flags, addr1, addr2, addr3):
    fc = (subtype << 4) | (2 << 2) | ((ds_flags & 0x03) << 8)
    hdr = struct.pack('<HH6s6s6sH', fc, 0, addr1, addr2, addr3, 0)
    return hdr + b'\x00\x00\x00\x00\x00\x00'


def wifi_ctrl(subtype, ra, ta=None):
    fc = (subtype << 4) | (1 << 2)
    if ta is None:
        return struct.pack('<HH6s', fc, 0, ra) + b'\x00\x00\x00\x00'
    return struct.pack('<HH6s6s', fc, 0, ra, ta) + b'\x00\x00\x00\x00'


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class AirspaceExplorerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run([sys.executable, str(ROOT / 'services/sigwatch/build.py'), 'host'], check=True)

    def _free_port(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(('127.0.0.1', 0))
            return s.getsockname()[1]

    def _http(self, port, method, path, body=None):
        c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        try:
            hdrs = {'Content-Type': 'application/json'} if body is not None else {}
            c.request(method, path, body=body, headers=hdrs)
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()

    def test_c_asan_ubsan_airspace_check(self):
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / 'airspace_check'
            cmd = [
                'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                '-Wstack-usage=16384',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                f'-I{ROOT / "include"}',
                f'-I{ROOT / "services/sigwatch/src"}',
                str(ROOT / 'tests/airspace_check.c'),
                str(ROOT / 'services/sigwatch/src/airspace.c'),
                str(ROOT / 'services/sigwatch/src/ble_sensors.c'),
                str(ROOT / 'services/sigwatch/src/audit.c'),
                str(ROOT / 'services/sigwatch/src/engine.c'),
                str(ROOT / 'services/sigwatch/src/wifi_ingest.c'),
                str(ROOT / 'services/sigwatch/src/rid.c'),
                '-lpthread', '-lm', '-o', str(bin_path),
            ]
            subprocess.run(cmd, check=True)
            res = subprocess.run([str(bin_path)], capture_output=True, text=True, check=True)
            self.assertIn('ALL TESTS PASSED', res.stdout)

    def test_sigwatch_airspace_api_and_ui_end_to_end(self):
        wifi_port = self._free_port()
        http_port = self._free_port()
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)

        ap_2g_1 = bytes.fromhex('02000000aa01')
        ap_2g_6 = bytes.fromhex('02000000aa06')
        ap_5g_36 = bytes.fromhex('02000000bb36')
        ap_6g_1 = bytes.fromhex('02000000cc01')
        ap_6g_37 = bytes.fromhex('02000000cc37')

        cl_1 = bytes.fromhex('020000001101')
        cl_2 = bytes.fromhex('020000001102')
        cl_3 = bytes.fromhex('020000001103')
        dst_peer = bytes.fromhex('020000009901')
        bcast = b'\xff' * 6
        mcast = bytes.fromhex('01005e0000fb')

        pkts = [
            # Tri-band beacons (including 2.4G ch 1 AND 6G ch 1 to prove zero channel collision)
            ppi_header(2412, -55) + wifi_beacon(ap_2g_1, 'TestAP-2G4-Ch1', seq=1),
            ppi_header(2437, -50) + wifi_beacon(ap_2g_6, 'TestAP-2G4-Ch6', seq=2),
            ppi_header(5180, -48) + wifi_beacon(ap_5g_36, 'TestAP-5G-Ch36', seq=3),
            ppi_header(5955, -62) + wifi_beacon(ap_6g_1, 'TestAP-6G-Ch1', seq=4),
            ppi_header(6135, -64) + wifi_beacon(ap_6g_37, 'TestAP-6G-Ch37', seq=5),

            # Probe requests: directed, duplicate (deduped), wildcard, and special/control chars
            ppi_header(2437, -59) + wifi_probe_req(cl_1, b'TestAP-"Q\\<script>\x01\nEnd'),
            ppi_header(2437, -58) + wifi_probe_req(cl_1, b'TestAP-"Q\\<script>\x01\nEnd'),
            ppi_header(2437, -57) + wifi_probe_req(cl_1, b'TestAP-"Q\\<script>\x01\nEnd'),
            ppi_header(2412, -65) + wifi_probe_req(cl_2, b''),
            ppi_header(5180, -61) + wifi_probe_req(cl_3, b'TestClient-5G-Target'),

            # AssocReq + AssocResp on 2.4G ch 6 (cl_1 <-> ap_2g_6)
            ppi_header(2437, -60) + wifi_mgmt_pair(0x00, ap_2g_6, cl_1, ap_2g_6),
            ppi_header(2437, -49) + wifi_mgmt_pair(0x01, cl_1, ap_2g_6, ap_2g_6),

            # Data frames: ToDS=1/FromDS=0 uplink & ToDS=0/FromDS=1 downlink on 5G ch 36 (cl_2 <-> ap_5g_36)
            ppi_header(5180, -67) + wifi_data(0x08, 0x01, ap_5g_36, cl_2, dst_peer),
            ppi_header(5180, -66) + wifi_data(0x08, 0x01, ap_5g_36, cl_2, dst_peer),
            ppi_header(5180, -47) + wifi_data(0x00, 0x02, cl_2, ap_5g_36, dst_peer),

            # Broadcast & Multicast downlink on 5G ch 36 must NOT create fake clients/links
            ppi_header(5180, -48) + wifi_data(0x00, 0x02, bcast, ap_5g_36, dst_peer),
            ppi_header(5180, -48) + wifi_data(0x00, 0x02, mcast, ap_5g_36, dst_peer),

            # Control frames (ACK & RTS) on 6G ch 37
            ppi_header(6135, -63) + wifi_ctrl(0x0d, ap_6g_37),
            ppi_header(6135, -62) + wifi_ctrl(0x0b, ap_6g_37, cl_3),
        ]
        # 16 QoS Null Data frames on 6G ch 1 (cl_3 -> ap_6g_1): must NOT trigger Deauth flood!
        for _ in range(16):
            pkts.append(ppi_header(5955, -68) + wifi_data(0x0c, 0x01, ap_6g_1, cl_3, dst_peer))

        stream = pcapng_preamble(192) + b''.join(pcapng_epb(p) for p in pkts)

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', wifi_port))
        srv.listen(2)
        srv.settimeout(5.0)
        self.addCleanup(srv.close)

        def serve():
            try:
                conn, _ = srv.accept()
                conn.sendall(stream)
                time.sleep(2.5)
                conn.close()
            except OSError:
                pass

        threading.Thread(target=serve, daemon=True).start()

        proc = subprocess.Popen(
            [
                str(SIGWATCH_BIN),
                '--listen', '127.0.0.1', '--port', str(http_port),
                '--wifi-host', '127.0.0.1', '--wifi-port', str(wifi_port),
                '--no-ble', '--no-dfs',
                '--rules', str(Path(td.name) / 'rules.jsonl'),
                '--status', str(Path(td.name) / 'status.json'),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )

        def cleanup():
            proc.terminate()
            proc.wait(timeout=3)
            proc.stdout.close()
            proc.stderr.close()

        self.addCleanup(cleanup)

        st = None
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                code, raw = self._http(http_port, 'GET', '/api/status')
                if code == 200:
                    st = json.loads(raw)
                    if st['wifi_frames'] >= len(pkts):
                        break
            except OSError:
                pass
            time.sleep(0.05)

        self.assertIsNotNone(st)
        self.assertEqual(st['wifi_frames'], len(pkts))
        self.assertEqual(st['deauth_frames'], 0)
        self.assertIn('airspace', st)
        self.assertEqual(st['airspace']['channels'], 5)
        self.assertEqual(st['airspace']['aps'], 5)
        self.assertEqual(st['airspace']['clients'], 3)
        self.assertEqual(st['airspace']['links'], 3)

        # GET /api/airspace
        code, araw = self._http(http_port, 'GET', '/api/airspace')
        self.assertEqual(code, 200)
        air = json.loads(araw)

        sumry = air['summary']
        self.assertEqual(sumry['channels_2g4'], 2)
        self.assertEqual(sumry['channels_5g'], 1)
        self.assertEqual(sumry['channels_6g'], 2)
        self.assertEqual(sumry['mgmt_frames'], 12)
        self.assertEqual(sumry['data_frames'], 21)
        self.assertEqual(sumry['ctrl_frames'], 2)
        self.assertEqual(sumry['aps'], 5)
        self.assertEqual(sumry['clients'], 3)
        self.assertEqual(sumry['links'], 3)
        self.assertEqual(sumry['probes_total'], 5)
        self.assertEqual(sumry['probes_ring'], 3)  # 3 duplicate cl_1 probes collapsed to 1

        ch_2g = {c['channel']: c for c in air['channels']['2g4']}
        ch_5g = {c['channel']: c for c in air['channels']['5g']}
        ch_6g = {c['channel']: c for c in air['channels']['6g']}
        self.assertEqual(set(ch_2g.keys()), {1, 6})
        self.assertEqual(set(ch_5g.keys()), {36})
        self.assertEqual(set(ch_6g.keys()), {1, 37})
        self.assertEqual(ch_2g[1]['freq_mhz'], 2412)
        self.assertEqual(ch_6g[1]['freq_mhz'], 5955)
        self.assertEqual(ch_6g[37]['ctrl'], 2)
        self.assertEqual(ch_5g[36]['data'], 5)
        self.assertEqual(len(ch_5g[36]['history']), 16)

        # Verify probes ring: special-char SSID safely escaped & dedup count == 3
        probes_by_client = {p['client_mac']: p for p in air['probes']}
        self.assertEqual(probes_by_client['02:00:00:00:11:01']['ssid'], 'TestAP-"Q\\<script>End')
        self.assertEqual(probes_by_client['02:00:00:00:11:01']['count'], 3)
        self.assertFalse(probes_by_client['02:00:00:00:11:01']['wildcard'])
        self.assertTrue(probes_by_client['02:00:00:00:11:02']['wildcard'])
        self.assertEqual(probes_by_client['02:00:00:00:11:03']['ssid'], 'TestClient-5G-Target')

        # Verify Client <-> AP links
        links = {(lk['client_mac'], lk['ap_bssid']): lk for lk in air['links']}
        l_assoc = links[('02:00:00:00:11:01', '02:00:00:00:aa:06')]
        self.assertTrue(l_assoc['assoc_seen'])
        self.assertFalse(l_assoc['data_seen'])
        self.assertEqual(l_assoc['tx_frames'], 1)
        self.assertEqual(l_assoc['rx_frames'], 1)
        self.assertEqual(l_assoc['ap_ssid'], 'TestAP-2G4-Ch6')

        l_data = links[('02:00:00:00:11:02', '02:00:00:00:bb:36')]
        self.assertTrue(l_data['data_seen'])
        self.assertEqual(l_data['tx_frames'], 2)
        self.assertEqual(l_data['rx_frames'], 1)
        self.assertEqual(l_data['rssi_client'], -66)
        self.assertEqual(l_data['rssi_ap'], -47)
        self.assertEqual(l_data['ap_ssid'], 'TestAP-5G-Ch36')

        l_6g = links[('02:00:00:00:11:03', '02:00:00:00:cc:01')]
        self.assertEqual(l_6g['tx_frames'], 16)
        self.assertEqual(l_6g['band'], '6G')
        self.assertEqual(l_6g['channel'], 1)

        # Ensure broadcast/multicast never appear as clients or links
        client_macs = {c['mac'] for c in air['clients']}
        self.assertNotIn('ff:ff:ff:ff:ff:ff', client_macs)
        self.assertNotIn('01:00:5e:00:00:fb', client_macs)

        # SPA checks: zero CDN, relative ./api/airspace, Airspace canvases, valid JS syntax
        code, html = self._http(http_port, 'GET', '/')
        self.assertEqual(code, 200)
        htxt = html.decode('utf-8')
        self.assertIn('id="tab-airspace"', htxt)
        self.assertIn('./api/airspace', htxt)
        self.assertIn('id="air-heat-canvas"', htxt)
        self.assertIn('id="air-graph-canvas"', htxt)
        self.assertNotRegex(htxt, re.compile(r'https?://', re.IGNORECASE))

        m = re.search(r'<script>([\s\S]*?)</script>', htxt)
        self.assertIsNotNone(m)
        js_src = m.group(1)
        # Verify Airspace rendering functions never use innerHTML, never clip at 24px, and unify Y-axis metric
        air_start = js_src.index('function drawAirspaceHeatmap')
        air_end = js_src.index('function setTab')
        air_js = js_src[air_start:air_end]
        self.assertNotIn('innerHTML', air_js)
        self.assertNotIn('Math.max(24,', air_js)
        self.assertIn('chans.some(c => c.fps > 0)', air_js)
        if shutil.which('node'):
            with tempfile.NamedTemporaryFile('w', suffix='.js') as jf:
                jf.write(js_src)
                jf.flush()
                subprocess.run(['node', '--check', jf.name], check=True)

        # POST /api/clear resets airspace cleanly
        code, _ = self._http(http_port, 'POST', '/api/clear', body='{}')
        self.assertEqual(code, 200)
        code, araw2 = self._http(http_port, 'GET', '/api/airspace')
        self.assertEqual(code, 200)
        air2 = json.loads(araw2)
        self.assertEqual(air2['summary']['total_frames'], 0)
        self.assertEqual(air2['summary']['aps'], 0)
        self.assertEqual(air2['summary']['links'], 0)
        self.assertEqual(air2['probes'], [])


if __name__ == '__main__':
    unittest.main()
