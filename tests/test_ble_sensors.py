# SPDX-License-Identifier: MIT
"""End-to-end tests for T2-11 Live BLE Neighborhood IoT & Environmental Sensor Wall.

Uses ONLY synthetic locally-administered MACs (02:00:00:...) and synthetic sensor readings.
"""
import http.client
import json
import os
from pathlib import Path
import pty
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


def ad_elem(ad_type, payload):
    return bytes([1 + len(payload), ad_type]) + payload


def bgapi_evt_legacy(mac_be, rssi_dbm, ad_bytes, addr_type=0, ch=37):
    mac_le = bytes(reversed(mac_be))
    body = struct.pack('<B6sBBbBB6sB', 0x03, mac_le, addr_type, 0xff, rssi_dbm, ch, 0, b'\x00' * 6, len(ad_bytes)) + ad_bytes
    return bytes([0xa0 | (len(body) >> 8), len(body) & 0xff, 0x05, 0x00]) + body


class FakeBGAPI:
    """Mock EFR32MG21 BGAPI v6.2.0 responder verifying strictly passive mode (mode == 0)."""
    def __init__(self, master_fd, events_to_send):
        self.fd = master_fd
        self.events = list(events_to_send)
        self.passive_mode_seen = None
        self.stop_evt = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_evt.set()
        self.thread.join(timeout=2)

    def _read_exact(self, n):
        buf = bytearray()
        while len(buf) < n and not self.stop_evt.is_set():
            try:
                chunk = os.read(self.fd, n - len(buf))
                if not chunk:
                    return None
                buf.extend(chunk)
            except OSError:
                time.sleep(0.01)
        return bytes(buf) if len(buf) == n else None

    def _send_resp(self, cls, cmd, payload):
        hdr = bytes([0x20 | (len(payload) >> 8), len(payload) & 0xff, cls, cmd])
        os.write(self.fd, hdr + payload)

    def _run(self):
        while not self.stop_evt.is_set():
            hdr = self._read_exact(4)
            if not hdr:
                break
            plen = ((hdr[0] & 7) << 8) | hdr[1]
            cls, cmd = hdr[2], hdr[3]
            body = self._read_exact(plen) if plen else b''
            if body is None:
                break
            if (cls, cmd) == (0x01, 0x00):
                self._send_resp(cls, cmd, b'\x00\x00')
            elif (cls, cmd) == (0x01, 0x1b):
                self._send_resp(cls, cmd, struct.pack('<HHHHHII', 0, 6, 2, 0, 212, 0, 0x1234))
            elif (cls, cmd) == (0x05, 0x05):
                self._send_resp(cls, cmd, b'\x00\x00')
            elif (cls, cmd) == (0x05, 0x06):
                self.passive_mode_seen = body[0] if body else None
                self._send_resp(cls, cmd, b'\x00\x00')
            elif (cls, cmd) == (0x05, 0x03):
                self._send_resp(cls, cmd, b'\x00\x00')
                for ev in self.events:
                    os.write(self.fd, ev)
                    time.sleep(0.004)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class BleSensorsTest(unittest.TestCase):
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

    def test_c_asan_ubsan_ble_sensors_check(self):
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / 'ble_sensors_check'
            cmd = [
                'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                '-Wstack-usage=16384',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                f'-I{ROOT / "include"}',
                f'-I{ROOT / "services/sigwatch/src"}',
                str(ROOT / 'tests/ble_sensors_check.c'),
                str(ROOT / 'services/sigwatch/src/ble_sensors.c'),
                str(ROOT / 'services/sigwatch/src/airspace.c'),
                str(ROOT / 'services/sigwatch/src/audit.c'),
                str(ROOT / 'services/sigwatch/src/engine.c'),
                str(ROOT / 'services/sigwatch/src/ble_ingest.c'),
                str(ROOT / 'services/sigwatch/src/rid.c'),
                '-lpthread', '-lm', '-o', str(bin_path),
            ]
            subprocess.run(cmd, check=True)
            res = subprocess.run([str(bin_path)], capture_output=True, text=True, check=True)
            self.assertIn('ALL TESTS PASSED', res.stdout)

    def test_passive_ble_sensors_wall_end_to_end(self):
        http_port = self._free_port()
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)

        # Build authentic synthetic BLE advertisements for all 5 protocol families + encrypted rejection
        # 1. BTHome v2 (0xFCD2): batt=92%, temp=22.50C, hum=47.25%, co2=610, motion=1
        bth_payload = bytes([
            0xd2, 0xfc, 0x40,
            0x01, 92,
            0x02, 0xca, 0x08,       # 2250 * 0.01 = 22.50C
            0x03, 0x75, 0x12,       # 4725 * 0.01 = 47.25%
            0x12, 0x62, 0x02,       # 610 ppm
            0x21, 0x01,             # motion=true
        ])
        ad_bth = ad_elem(0x09, b'TestSensor-BTHome') + ad_elem(0x16, bth_payload)

        # 2. Encrypted BTHome v2 (must be skipped cleanly, never decoded)
        ad_bth_enc = ad_elem(0x16, bytes([0xd2, 0xfc, 0x41, 0x11, 0x22, 0x33, 0x44, 0x55]))

        # 3. RuuviTag RAWv2 (0x0499, format 0x05)
        ruuvi_v2 = bytes([
            0x99, 0x04,
            0x05, 0x12, 0xfc, 0x53, 0x94, 0xc3, 0x7c,
            0x00, 0x04, 0xff, 0xfc, 0x04, 0x0c,
            0xac, 0x36, 0x42, 0x00, 0xcd,
            0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
        ])
        ad_ruuvi2 = ad_elem(0xff, ruuvi_v2)

        # 4. RuuviTag RAWv1 (0x0499, format 0x03)
        ruuvi_v1 = bytes([
            0x99, 0x04,
            0x03, 0x29, 0x1a, 0x1e, 0xce, 0x1e,
            0xfc, 0x18, 0xf9, 0x42, 0x02, 0xca, 0x0b, 0x53,
        ])
        ad_ruuvi1 = ad_elem(0xff, ruuvi_v1)

        # 5. Govee H5075 (0xEC88): 23.9C, 45.5%, batt=88%
        ad_govee = ad_elem(0x09, b'TestSensor-Govee') + ad_elem(0xff, bytes([0x88, 0xec, 0x00, 0x03, 0xa7, 0x5f, 88, 0x00]))

        # 6. Xiaomi ATC1441 (0x181A, 13B BE): 23.4C, 54%, batt=89%, 2995mV
        ad_atc = ad_elem(0x16, bytes([0x1a, 0x18, 0x02, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0xea, 54, 89, 0x0b, 0xb3, 0x01]))

        # 7. Xiaomi PVVX (0x181A, 15B LE): -3.45C, 67.89%, 2876mV, batt=77%
        ad_pvvx = ad_elem(0x16, bytes([0x1a, 0x18, 0x06, 0x00, 0x00, 0x00, 0x00, 0x02, 0xa7, 0xfe, 0x85, 0x1a, 0x3c, 0x0b, 77, 0x02, 0x04]))

        # 8. Passive BLE TPMS (UUID 0xFBB0 + Manufacturer 0x00AC 16B payload): 225.0 kPa, 28.50C, batt=91%, alarm=1
        tpms_mfg = struct.pack('<H6siiBB', 0x00ac, bytes.fromhex('800200000007'), 225000, 2850, 91, 1)
        ad_tpms = ad_elem(0x03, bytes([0xb0, 0xfb])) + ad_elem(0xff, tpms_mfg)

        ble_events = [
            bgapi_evt_legacy(bytes.fromhex('02000000aa01'), -55, ad_bth, ch=37),
            bgapi_evt_legacy(bytes.fromhex('02000000aa01'), -54, ad_bth, ch=38),  # 2nd reading -> sparkline len 2
            bgapi_evt_legacy(bytes.fromhex('02000000aa99'), -60, ad_bth_enc, ch=37),
            bgapi_evt_legacy(bytes.fromhex('02000000aa02'), -58, ad_ruuvi2, ch=37),
            bgapi_evt_legacy(bytes.fromhex('02000000aa03'), -61, ad_ruuvi1, ch=38),
            bgapi_evt_legacy(bytes.fromhex('02000000aa04'), -63, ad_govee, ch=39),
            bgapi_evt_legacy(bytes.fromhex('02000000aa05'), -64, ad_atc, ch=37),
            bgapi_evt_legacy(bytes.fromhex('02000000aa06'), -66, ad_pvvx, ch=38),
            bgapi_evt_legacy(bytes.fromhex('02000000aa07'), -68, ad_tpms, ch=39),
        ]

        master_fd, slave_fd = pty.openpty()
        slave_path = os.ttyname(slave_fd)
        self.addCleanup(os.close, master_fd)
        self.addCleanup(os.close, slave_fd)

        fake_ble = FakeBGAPI(master_fd, ble_events)
        fake_ble.start()
        self.addCleanup(fake_ble.stop)

        proc = subprocess.Popen(
            [
                str(SIGWATCH_BIN),
                '--listen', '127.0.0.1', '--port', str(http_port),
                '--no-wifi', '--no-dfs',
                '--ble-dev', slave_path, '--ble-baud', '115200',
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
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            try:
                code, raw = self._http(http_port, 'GET', '/api/status')
                if code == 200:
                    st = json.loads(raw)
                    if st.get('ble_advs', 0) >= len(ble_events):
                        break
            except OSError:
                pass
            time.sleep(0.05)

        self.assertIsNotNone(st)
        self.assertEqual(fake_ble.passive_mode_seen, 0)  # Strictly passive, zero SCAN_REQ TX!
        self.assertEqual(st['ble_advs'], len(ble_events))
        self.assertEqual(st['sensors']['active'], 7)
        self.assertEqual(st['sensors']['readings'], 8)

        # GET /api/sensors
        code, sraw = self._http(http_port, 'GET', '/api/sensors')
        self.assertEqual(code, 200)
        data = json.loads(sraw)
        self.assertTrue(data['passive_only'])
        self.assertTrue(data['ble_connected'])
        self.assertFalse(data['truncated'])
        self.assertEqual(data['summary']['active_sensors'], 7)
        self.assertEqual(data['summary']['total_readings'], 8)
        self.assertEqual(data['summary']['encrypted_skipped'], 1)
        self.assertEqual(data['summary']['by_protocol'], {
            'bthome_v2': 1, 'ruuvi': 2, 'govee': 1, 'xiaomi': 2, 'tpms': 1,
        })

        by_mac = {s['mac']: s for s in data['sensors']}
        s_bth = by_mac['02:00:00:00:aa:01']
        self.assertEqual(s_bth['proto_id'], 'bthome_v2')
        self.assertEqual(s_bth['name'], 'TestSensor-BTHome')
        self.assertAlmostEqual(s_bth['temp_c'], 22.50, places=2)
        self.assertAlmostEqual(s_bth['humidity_pct'], 47.25, places=2)
        self.assertEqual(s_bth['co2_ppm'], 610)
        self.assertTrue(s_bth['motion'])
        self.assertEqual(len(s_bth['history']), 2)

        s_r2 = by_mac['02:00:00:00:aa:02']
        self.assertEqual(s_r2['proto_id'], 'ruuvi_v2')
        self.assertAlmostEqual(s_r2['temp_c'], 24.30, places=2)
        self.assertAlmostEqual(s_r2['pressure_hpa'], 1000.44, places=1)
        self.assertEqual(s_r2['battery_mv'], 2977)
        self.assertEqual(s_r2['tx_power_dbm'], 4)
        self.assertEqual(s_r2['accel_mg'], [4, -4, 1036])

        s_r1 = by_mac['02:00:00:00:aa:03']
        self.assertEqual(s_r1['proto_id'], 'ruuvi_v1')
        self.assertAlmostEqual(s_r1['temp_c'], 26.30, places=2)
        self.assertEqual(s_r1['battery_mv'], 2899)

        s_gov = by_mac['02:00:00:00:aa:04']
        self.assertEqual(s_gov['proto_id'], 'govee')
        self.assertAlmostEqual(s_gov['temp_c'], 23.9, places=1)
        self.assertAlmostEqual(s_gov['humidity_pct'], 45.5, places=1)
        self.assertEqual(s_gov['battery_pct'], 88)

        s_atc = by_mac['02:00:00:00:aa:05']
        self.assertEqual(s_atc['proto_id'], 'xiaomi_atc')
        self.assertAlmostEqual(s_atc['temp_c'], 23.4, places=1)
        self.assertEqual(s_atc['battery_mv'], 2995)

        s_pvvx = by_mac['02:00:00:00:aa:06']
        self.assertEqual(s_pvvx['proto_id'], 'xiaomi_pvvx')
        self.assertAlmostEqual(s_pvvx['temp_c'], -3.45, places=2)
        self.assertAlmostEqual(s_pvvx['humidity_pct'], 67.89, places=2)

        s_tpms = by_mac['02:00:00:00:aa:07']
        self.assertEqual(s_tpms['proto_id'], 'tpms')
        self.assertAlmostEqual(s_tpms['tire_kpa'], 225.0, places=1)
        self.assertAlmostEqual(s_tpms['tire_psi'], 32.6, places=1)
        self.assertTrue(s_tpms['tpms_alarm'])
        self.assertEqual(s_tpms['sparkline_unit'], 'kPa')

        # Encrypted BTHome sensor must NOT appear in decoded list
        self.assertNotIn('02:00:00:00:aa:99', by_mac)

        # SPA verification: zero CDN, relative ./api/sensors, zero innerHTML in sensors UI, valid JS
        code, html = self._http(http_port, 'GET', '/')
        self.assertEqual(code, 200)
        htxt = html.decode('utf-8')
        self.assertIn('id="tab-sensors"', htxt)
        self.assertIn('./api/sensors', htxt)
        self.assertIn('id="sen-grid"', htxt)
        self.assertNotRegex(htxt, re.compile(r'https?://', re.IGNORECASE))

        m = re.search(r'<script>([\s\S]*?)</script>', htxt)
        self.assertIsNotNone(m)
        js_src = m.group(1)
        sen_js = js_src[js_src.index('function senProtoMatches'):js_src.index('function setTab')]
        self.assertNotIn('innerHTML', sen_js)
        if shutil.which('node'):
            with tempfile.NamedTemporaryFile('w', suffix='.js') as jf:
                jf.write(js_src)
                jf.flush()
                subprocess.run(['node', '--check', jf.name], check=True)

        # POST /api/clear resets sensors cleanly
        code, _ = self._http(http_port, 'POST', '/api/clear', body='{}')
        self.assertEqual(code, 200)
        code, sraw2 = self._http(http_port, 'GET', '/api/sensors')
        self.assertEqual(code, 200)
        data2 = json.loads(sraw2)
        self.assertEqual(data2['summary']['active_sensors'], 0)
        self.assertEqual(data2['summary']['total_readings'], 0)
        self.assertEqual(data2['sensors'], [])


if __name__ == '__main__':
    unittest.main()
