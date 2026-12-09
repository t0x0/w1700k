# SPDX-License-Identifier: MIT
"""End-to-end tests for w1700k-sigwatchd (tri-band Wi-Fi PCAPng/PPI, passive BGAPI BLE over PTY,
ASTM F3411 Remote ID, Flock/Axon/Meta/AirTag/Skimmer/Flipper/Deauth/BLE-spam detection,
Eye Spy threat score, and Live Scope HTTP/JSON/Rules API)."""
import http.client
import json
import os
from pathlib import Path
import pty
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


def ppi_header(freq_mhz, rssi_dbm, lat=None, lon=None):
    common = struct.pack('<HHQHHHHBBbB', 2, 20, 0, 1, 12, freq_mhz, 0x00c0, 0, 0, rssi_dbm, 0x80)
    gps = b''
    if lat is not None and lon is not None:
        lat_f = int(round(lat * 1e7)) + 1800000000
        lon_f = int(round(lon * 1e7)) + 1800000000
        gbody = struct.pack('<BBHI III', 2, 0, 20, 0x0007, 0x0002, lat_f, lon_f)
        gps = struct.pack('<HH', 30002, len(gbody)) + gbody
    total = 8 + len(common) + len(gps)
    return struct.pack('<BBHI', 0, 0, total, 105) + common + gps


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


def wifi_mgmt(subtype, sa, bssid=None, ssid=None, extra_ies=b'', body_raw=None):
    bssid = bssid or sa
    fc = (subtype << 4)
    hdr = struct.pack('<HH6s6s6sH', fc, 0, b'\xff' * 6, sa, bssid, 0)
    if body_raw is not None:
        return hdr + body_raw + b'\x00\x00\x00\x00'
    fixed = b'\x00' * 12 if subtype in (0x08, 0x05) else b''
    ies = b''
    if ssid is not None:
        sb = ssid.encode('ascii')
        ies += bytes([0, len(sb)]) + sb
    ies += extra_ies
    return hdr + fixed + ies + b'\x00\x00\x00\x00'


def odid_basic_id(uas_id):
    raw = uas_id.encode('ascii')[:20].ljust(20, b'\x00')
    return bytes([0x02, 0x12]) + raw + b'\x00\x00\x00'


def odid_location(lat, lon, alt_m=120.0):
    lat_i = int(round(lat * 1e7))
    lon_i = int(round(lon * 1e7))
    alt_u = int(round((alt_m + 1000.0) * 2.0))
    return struct.pack('<BBBBbiiHHHBBHBB', 0x12, 0x20, 90, 40, 0, lat_i, lon_i, alt_u, alt_u, 0, 0, 0, 0, 0, 0)


def odid_system(plat, plon):
    return struct.pack('<BBii', 0x42, 0x00, int(round(plat * 1e7)), int(round(plon * 1e7))) + b'\x00' * 15


def odid_pack(msgs):
    return bytes([0xf2, 25, len(msgs)]) + b''.join(msgs)


def bgapi_evt_legacy(mac_be, rssi_dbm, ad_bytes, addr_type=0, ch=37):
    mac_le = bytes(reversed(mac_be))
    body = struct.pack('<B6sBBbBB6sB', 0x03, mac_le, addr_type, 0xff, rssi_dbm, ch, 0, b'\x00' * 6, len(ad_bytes)) + ad_bytes
    return bytes([0xa0 | (len(body) >> 8), len(body) & 0xff, 0x05, 0x00]) + body


class FakeBGAPI:
    """Mock EFR32MG21 BGAPI v6.2.0 responder over PTY master fd."""
    def __init__(self, master_fd, events_to_send):
        self.fd = master_fd
        self.events = list(events_to_send)
        self.passive_mode_seen = None
        self.started = False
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
            if (cls, cmd) == (0x01, 0x00):  # system_hello
                self._send_resp(cls, cmd, b'\x00\x00')
            elif (cls, cmd) == (0x01, 0x1b):  # system_get_version
                self._send_resp(cls, cmd, struct.pack('<HHHHHII', 0, 6, 2, 0, 212, 0, 0x1234))
            elif (cls, cmd) == (0x05, 0x05):  # scanner_stop
                self._send_resp(cls, cmd, b'\x00\x00')
            elif (cls, cmd) == (0x05, 0x06):  # scanner_set_parameters
                self.passive_mode_seen = body[0] if body else None
                self._send_resp(cls, cmd, b'\x00\x00')
            elif (cls, cmd) == (0x05, 0x03):  # scanner_start
                self._send_resp(cls, cmd, b'\x00\x00')
                self.started = True
                for ev in self.events:
                    os.write(self.fd, ev)
                    time.sleep(0.003)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class SigWatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not SIGWATCH_BIN.is_file():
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

    def test_triband_wifi_and_passive_ble_detection_and_rules_api(self):
        wifi_port = self._free_port()
        http_port = self._free_port()
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        rules_file = Path(td.name) / 'rules.jsonl'
        status_file = Path(td.name) / 'status.json'

        # Build tri-band PCAPng Wi-Fi stream
        rid_pack = odid_pack([
            odid_basic_id('1581F5BKD2345678'),
            odid_location(37.7749, -122.4194, 85.0),
            odid_system(37.7700, -122.4100),
        ])
        rid_ie = bytes([221, 5 + len(rid_pack), 0xfa, 0x0b, 0xbc, 0x0d, 0x01]) + rid_pack
        nan_sinfo = bytes([0x01]) + odid_basic_id('NAN-DRONE-999')
        nan_attr = bytes([0x88, 0x69, 0x19, 0x9d, 0x92, 0x09, 1, 0, 0x10, len(nan_sinfo)]) + nan_sinfo
        nan_body = bytes([0x04, 0x09, 0x50, 0x6f, 0x9a, 0x13, 0x03]) + struct.pack('<H', len(nan_attr)) + nan_attr

        wifi_pkts = [
            # 2.4 GHz Flock ALPR with GPS tag
            ppi_header(2437, -58, 37.775, -122.418) + wifi_mgmt(0x08, bytes.fromhex('b41e52010203'), ssid='Flock-A1B2C3'),
            # 5 GHz Axon BWC
            ppi_header(5180, -64) + wifi_mgmt(0x08, bytes.fromhex('0025df112233'), ssid='AxonBody3-99'),
            # 6 GHz ambient AP
            ppi_header(6135, -72) + wifi_mgmt(0x08, bytes.fromhex('02aa00000001'), ssid='Home6G'),
            # 2.4 GHz Drone Remote ID Beacon
            ppi_header(2437, -60) + wifi_mgmt(0x08, bytes.fromhex('123456789abc'), ssid='DroneAP', extra_ies=rid_ie),
            # 2.4 GHz Drone Remote ID NAN
            ppi_header(2437, -62) + wifi_mgmt(0x0d, bytes.fromhex('223456789abd'), body_raw=nan_body),
        ]
        # Add 14 deauth frames to trigger deauth flood alert
        for _ in range(14):
            wifi_pkts.append(ppi_header(2412, -55) + wifi_mgmt(0x0c, bytes.fromhex('aa0011223344'), body_raw=b'\x07\x00'))
        # Single-sweep IoT scan (ch 1..7 once) must NOT false-trigger Flock probe cadence
        for ch in range(1, 8):
            wifi_pkts.append(ppi_header(2407 + 5 * ch, -68) + wifi_mgmt(0x04, bytes.fromhex('446132010203'), ssid=''))
        # Repeated 2-cycle ascending wildcard probe sweep (Flock-like cadence) MUST trigger
        for _cycle in range(2):
            for ch in range(1, 8):
                wifi_pkts.append(ppi_header(2407 + 5 * ch, -66) + wifi_mgmt(0x04, bytes.fromhex('02bbccddeeff'), ssid=''))

        wifi_stream = pcapng_preamble(192) + b''.join(pcapng_epb(p) for p in wifi_pkts)

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', wifi_port))
        srv.listen(2)
        srv.settimeout(5.0)
        self.addCleanup(srv.close)

        def wifi_serve():
            try:
                conn, _ = srv.accept()
                conn.sendall(wifi_stream)
                time.sleep(3.0)
                conn.close()
            except OSError:
                pass

        t_wifi = threading.Thread(target=wifi_serve, daemon=True)
        t_wifi.start()

        # Build passive BGAPI BLE events
        flock_uuid128_le = bytes(reversed(bytes.fromhex('e8ccbb38953246a89fe51814df172e6f')))
        ble_rid_ad = bytes([1 + 2 + 2 + 25, 0x16, 0xfa, 0xff, 0x0d, 0x01]) + odid_basic_id('BLE-UAS-777')
        ble_events = [
            # Ray-Ban Meta Smart Glasses (0xFD5F)
            bgapi_evt_legacy(bytes.fromhex('c1c2c3c4c5c6'), -52, bytes([3, 0x03, 0x5f, 0xfd])),
            # Flock Safety BLE 128-bit UUID
            bgapi_evt_legacy(bytes.fromhex('d1d2d3d4d5d6'), -61, bytes([17, 0x07]) + flock_uuid128_le),
            # Raven 0x3100
            bgapi_evt_legacy(bytes.fromhex('e1e2e3e4e5e6'), -65, bytes([3, 0x03, 0x00, 0x31])),
            # Apple AirTag DULT separated beacon
            bgapi_evt_legacy(bytes.fromhex('f1f2f3f4f5f6'), -59, bytes([29, 0xff, 0x4c, 0x00, 0x12, 0x19]) + b'\x10' + b'\x00' * 23, addr_type=1),
            # BT Card Skimmer HC-05
            bgapi_evt_legacy(bytes.fromhex('112233445566'), -50, bytes([6, 0x09]) + b'HC-05'),
            # Flipper Zero (0x3082)
            bgapi_evt_legacy(bytes.fromhex('778899aabbcc'), -48, bytes([3, 0x03, 0x82, 0x30])),
            # Drone Remote ID over BLE 0xFFFA
            bgapi_evt_legacy(bytes.fromhex('334455667788'), -63, ble_rid_ad),
        ]
        # Add 30 AppleJuice random-MAC BLE spam advs -> must be damped into single RF_ATTACK alert
        for i in range(30):
            mac = bytes([0xee, 0x00, 0x00, 0x00, (i >> 8) & 0xff, i & 0xff])
            ble_events.append(bgapi_evt_legacy(mac, -45, bytes([7, 0xff, 0x4c, 0x00, 0x07, 0x19, 0x01, 0x02]), addr_type=1))

        master_fd, slave_fd = pty.openpty()
        slave_path = os.ttyname(slave_fd)
        self.addCleanup(lambda: os.close(master_fd))
        self.addCleanup(lambda: os.close(slave_fd))
        fake_ble = FakeBGAPI(master_fd, ble_events)
        fake_ble.start()
        self.addCleanup(fake_ble.stop)

        proc = subprocess.Popen(
            [
                str(SIGWATCH_BIN),
                '--listen', '127.0.0.1', '--port', str(http_port),
                '--wifi-host', '127.0.0.1', '--wifi-port', str(wifi_port),
                '--ble-dev', slave_path, '--ble-baud', '115200',
                '--no-dfs',
                '--rules', str(rules_file),
                '--status', str(status_file),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        def cleanup_proc():
            proc.terminate()
            proc.wait(timeout=3)
            proc.stdout.close()
            proc.stderr.close()

        self.addCleanup(cleanup_proc)

        # Wait until both Wi-Fi and BLE packets are processed
        st = None
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                code, raw = self._http(http_port, 'GET', '/api/status')
                if code == 200:
                    st = json.loads(raw)
                    if st['wifi_frames'] >= len(wifi_pkts) and st['ble_advs'] >= len(ble_events):
                        break
            except OSError:
                pass
            time.sleep(0.05)

        self.assertIsNotNone(st)
        # Verify strictly passive BLE scan mode (0 = passive, zero SCAN_REQ)
        self.assertEqual(fake_ble.passive_mode_seen, 0, 'BLE scanner MUST configure passive mode=0')
        self.assertTrue(fake_ble.started)
        self.assertTrue(st['ble_connected'])
        self.assertIn('6.2.0', st['ble_version'])

        # Tri-band Wi-Fi counters
        self.assertGreaterEqual(st['wifi_2g'], 1)
        self.assertGreaterEqual(st['wifi_5g'], 1)
        self.assertGreaterEqual(st['wifi_6g'], 1)
        self.assertGreaterEqual(st['rid_decoded'], 3)
        self.assertGreaterEqual(st['deauth_frames'], 14)
        self.assertGreaterEqual(st['spam_suppressed'], 5)
        self.assertEqual(st['threat_level'], 'ALERT')
        self.assertTrue(st['gps']['valid'])
        self.assertAlmostEqual(st['gps']['lat'], 37.775, places=2)

        # Verify sightings & decoded Remote ID fields
        code, sraw = self._http(http_port, 'GET', '/api/sightings?matches=1')
        self.assertEqual(code, 200)
        sightings = {s['mac']: s for s in json.loads(sraw)['sightings']}
        self.assertEqual(sightings['b4:1e:52:01:02:03']['category'], 'ALPR')
        self.assertEqual(sightings['00:25:df:11:22:33']['category'], 'LE_GEAR')
        self.assertEqual(sightings['c1:c2:c3:c4:c5:c6']['category'], 'GLASSES_CAM')
        self.assertEqual(sightings['d1:d2:d3:d4:d5:d6']['category'], 'ALPR')
        self.assertEqual(sightings['e1:e2:e3:e4:e5:e6']['category'], 'ALPR')
        self.assertEqual(sightings['f1:f2:f3:f4:f5:f6']['category'], 'TRACKER')
        self.assertEqual(sightings['11:22:33:44:55:66']['category'], 'SKIMMER')
        self.assertEqual(sightings['77:88:99:aa:bb:cc']['category'], 'RF_ATTACK')
        self.assertEqual(sightings['02:bb:cc:dd:ee:ff']['rule_id'], 'alpr-probe-cadence')
        # Single-sweep IoT client must NOT false-trigger ALPR
        self.assertNotIn('44:61:32:01:02:03', sightings)

        # ASTM F3411 Drone Remote ID across Beacon, NAN, and BLE
        self.assertEqual(sightings['12:34:56:78:9a:bc']['rid']['uas_id'], '1581F5BKD2345678')
        self.assertAlmostEqual(sightings['12:34:56:78:9a:bc']['rid']['pilot_lat'], 37.77, places=2)
        self.assertEqual(sightings['22:34:56:78:9a:bd']['rid']['uas_id'], 'NAN-DRONE-999')
        self.assertEqual(sightings['33:44:55:66:77:88']['rid']['uas_id'], 'BLE-UAS-777')

        # Alerts include deauth flood and BLE spam storm
        code, araw = self._http(http_port, 'GET', '/api/alerts')
        self.assertEqual(code, 200)
        alert_ids = {a['rule_id'] for a in json.loads(araw)['alerts']}
        self.assertIn('rf-deauth-flood', alert_ids)
        self.assertIn('rf-ble-spam', alert_ids)

        # Live Scope HTML served on /
        code, html = self._http(http_port, 'GET', '/')
        self.assertEqual(code, 200)
        self.assertIn(b'w1700k-sigwatchd', html)

        # Runtime custom rule CRUD + persistence + Allowlist suppression
        code, resp = self._http(http_port, 'POST', '/api/rules', json.dumps({
            'action': 'add', 'id': 'usr-test', 'name': 'Test OUI',
            'category': 'WATCHLIST', 'tier': 'HIGH', 'weight': 5,
            'kind': 'oui', 'value': 'de:ad:00',
        }))
        self.assertEqual(code, 200, resp)
        # Rule whose name contains "allow" and embedded "action":"del_rule" must NOT hijack action or allowlist
        code, resp = self._http(http_port, 'POST', '/api/rules', json.dumps({
            'name': 'allow "action":"del_rule"', 'category': 'WATCHLIST', 'tier': 'HIGH', 'weight': 4,
            'kind': 'ssid_sub', 'value': 'allow-probe',
        }))
        self.assertEqual(code, 200, resp)
        code, resp = self._http(http_port, 'POST', '/api/rules', json.dumps({
            'name': 'Second Auto ID', 'kind': 'ssid_sub', 'value': 'auto-id-2',
        }))
        self.assertEqual(code, 200, resp)
        code, rraw = self._http(http_port, 'GET', '/api/rules')
        auto_ids = [r['id'] for r in json.loads(rraw)['rules'] if r['custom'] and r['id'].startswith('usr-') and r['id'] != 'usr-test']
        self.assertEqual(len(auto_ids), 2)
        self.assertEqual(len(set(auto_ids)), 2)
        # Delete second auto-ID rule and add another: must allocate a fresh unique ID (never duplicate!)
        code, _ = self._http(http_port, 'POST', '/api/rules', json.dumps({'action': 'del_rule', 'id': auto_ids[1]}))
        self.assertEqual(code, 200)
        code, _ = self._http(http_port, 'POST', '/api/rules', json.dumps({
            'name': 'Third Auto ID', 'kind': 'ssid_sub', 'value': 'auto-id-3',
        }))
        self.assertEqual(code, 200)
        code, rraw2 = self._http(http_port, 'GET', '/api/rules')
        auto_ids2 = [r['id'] for r in json.loads(rraw2)['rules'] if r['custom'] and r['id'].startswith('usr-') and r['id'] != 'usr-test']
        self.assertEqual(len(auto_ids2), 2)
        self.assertEqual(len(set(auto_ids2)), 2, f'duplicate custom rule IDs generated: {auto_ids2}')

        # Unknown action & invalid hex trailing garbage rejected with 400; prefix route rejected with 404; OPTIONS 204
        code, _ = self._http(http_port, 'POST', '/api/rules', json.dumps({'action': 'bogus', 'kind': 'ssid_sub', 'value': 'x'}))
        self.assertEqual(code, 400)
        code, _ = self._http(http_port, 'POST', '/api/rules', json.dumps({'kind': 'ble_uuid16', 'value': '1234xyz'}))
        self.assertEqual(code, 400)
        code, _ = self._http(http_port, 'GET', '/api/sightings_bogus')
        self.assertEqual(code, 404)
        code, _ = self._http(http_port, 'OPTIONS', '/api/status')
        self.assertEqual(code, 204)

        code, resp = self._http(http_port, 'POST', '/api/rules', json.dumps({
            'action': 'add_allow', 'value': 'b4:1e:52:01:02:03', 'note': 'Known test',
        }))
        self.assertEqual(code, 200, resp)
        code, sraw2 = self._http(http_port, 'GET', '/api/sightings?matches=1')
        s2 = {s['mac']: s for s in json.loads(sraw2)['sightings']}
        self.assertTrue(s2['b4:1e:52:01:02:03']['allowlisted'])
        self.assertTrue(rules_file.is_file())

        # Clear resets score & sightings
        code, _ = self._http(http_port, 'POST', '/api/clear', '{}')
        self.assertEqual(code, 200)
        code, st_after = self._http(http_port, 'GET', '/api/status')
        self.assertEqual(json.loads(st_after)['threat_score'], 0)

        # Reload rules_file in a fresh sigwatchd instance: rule containing "allow" must stay a rule, not allowlist!
        http_port2 = self._free_port()
        proc2 = subprocess.Popen(
            [
                str(SIGWATCH_BIN),
                '--listen', '127.0.0.1', '--port', str(http_port2),
                '--no-wifi', '--no-ble', '--no-dfs',
                '--rules', str(rules_file),
                '--status', str(Path(td.name) / 'status2.json'),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            r2 = None
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                try:
                    c2, raw2 = self._http(http_port2, 'GET', '/api/rules')
                    if c2 == 200:
                        r2 = json.loads(raw2)
                        break
                except OSError:
                    pass
                time.sleep(0.05)
            self.assertIsNotNone(r2)
            rule_vals = {r['value'] for r in r2['rules'] if r['custom']}
            allow_vals = {a['value'] for a in r2['allowlist']}
            self.assertIn('de:ad:00', rule_vals)
            self.assertIn('allow-probe', rule_vals)
            self.assertIn('auto-id-3', rule_vals)
            self.assertIn('b4:1e:52:01:02:03', allow_vals)
            self.assertNotIn('allow-probe', allow_vals)
        finally:
            proc2.terminate()
            proc2.wait(timeout=3)
            proc2.stdout.close()
            proc2.stderr.close()

    def test_ble_normal_apple_devices_do_not_false_trigger_spam(self):
        http_port = self._free_port()
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)

        # 3 normal nearby Apple devices sending 45 Continuity packets total (only 3 distinct MACs!)
        ble_events = []
        for _ in range(15):
            for idx in range(3):
                mac = bytes([0xdd, 0x11, 0x22, 0x33, 0x44, idx])
                ble_events.append(bgapi_evt_legacy(mac, -60, bytes([7, 0xff, 0x4c, 0x00, 0x0f, 0x05, 0x01, 0x02]), addr_type=1))

        master_fd, slave_fd = pty.openpty()
        slave_path = os.ttyname(slave_fd)
        self.addCleanup(lambda: os.close(master_fd))
        self.addCleanup(lambda: os.close(slave_fd))
        fake_ble = FakeBGAPI(master_fd, ble_events)
        fake_ble.start()
        self.addCleanup(fake_ble.stop)

        proc = subprocess.Popen(
            [
                str(SIGWATCH_BIN),
                '--listen', '127.0.0.1', '--port', str(http_port),
                '--no-wifi', '--no-dfs', '--ble-dev', slave_path, '--ble-baud', '115200',
                '--rules', str(Path(td.name) / 'r.jsonl'),
                '--status', str(Path(td.name) / 's.json'),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )

        def cleanup_proc():
            proc.terminate()
            proc.wait(timeout=3)
            proc.stdout.close()
            proc.stderr.close()

        self.addCleanup(cleanup_proc)

        st = None
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                code, raw = self._http(http_port, 'GET', '/api/status')
                if code == 200:
                    st = json.loads(raw)
                    if st['ble_advs'] >= len(ble_events):
                        break
            except OSError:
                pass
            time.sleep(0.05)

        self.assertIsNotNone(st)
        self.assertEqual(st['spam_suppressed'], 0, 'Normal nearby Apple devices must not trigger BLE spam')
        self.assertEqual(st['alerts'], 0)
        self.assertEqual(st['threat_level'], 'CLEAR')

    def test_dfs_rdd_pulse_classification_and_api(self):
        http_port = self._free_port()
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)

        # Build hardware-format 16-byte RDD ring records (w0, w1, meta, seq) over a PTY
        def dfs_rec(freq_mhz, rssi_dbm, ts_ticks_2m5, seq, width_raw=0, power_raw=0x78, test=False):
            meta = (freq_mhz & 0xffff) | ((rssi_dbm & 0xff) << 16) | ((1 << 25) if freq_mhz >= 4000 else 0)
            if test:
                w0, w1 = 0xccccdddd, 0xaaaabbbb
                meta |= (1 << 24)
            else:
                w0 = ((power_raw & 0xff) << 24) | 0x00000b98
                w1 = ((ts_ticks_2m5 & 0x03ffffff) << 6) | (width_raw & 0x3f)
            return struct.pack('<IIII', w0, w1, meta, seq)

        master_fd, slave_fd = pty.openpty()
        slave_path = os.ttyname(slave_fd)
        self.addCleanup(lambda: os.close(master_fd))
        self.addCleanup(lambda: os.close(slave_fd))

        proc = subprocess.Popen(
            [
                str(SIGWATCH_BIN),
                '--listen', '127.0.0.1', '--port', str(http_port),
                '--no-wifi', '--no-ble',
                '--dfs-dev', slave_path, '--dfs-freq', '5260', '--dfs-dwell', '500',
                '--rules', str(Path(td.name) / 'r.jsonl'),
                '--status', str(Path(td.name) / 's.json'),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )

        def cleanup_proc():
            proc.terminate()
            proc.wait(timeout=3)
            proc.stdout.close()
            proc.stderr.close()

        self.addCleanup(cleanup_proc)

        # Wait until HTTP & DFS ingest are live
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                code, raw = self._http(http_port, 'GET', '/api/status')
                if code == 200 and json.loads(raw).get('dfs_connected'):
                    break
            except OSError:
                pass
            time.sleep(0.05)

        # 1. Irregular ambient pulses must NOT false-trigger radar detection
        t0 = 100000
        ambient = b''.join([
            dfs_rec(5260, -74, t0, 1),
            dfs_rec(5260, -72, t0 + 5250, 2),      # +2100 us
            dfs_rec(5260, -75, t0 + 29500, 3),     # +9700 us
        ])
        os.write(master_fd, ambient)
        deadline = time.monotonic() + 3.0
        st = None
        while time.monotonic() < deadline:
            _, raw = self._http(http_port, 'GET', '/api/status')
            st = json.loads(raw)
            if st['dfs_pulses'] >= 3:
                break
            time.sleep(0.05)
        self.assertEqual(st['dfs_pulses'], 3)
        self.assertEqual(st['dfs_radar_events'], 0, 'Irregular ambient pulses must not trigger radar')
        self.assertEqual(st['alerts'], 0)

        # 2. FCC Type 0 radar train: 6 pulses at 1428 us PRI (3570 ticks @ 2.5 MHz) on 5260 MHz (ch 52)
        t_rad = t0 + 200000
        radar = b''.join(dfs_rec(5260, -64, t_rad + i * 3570, 10 + i) for i in range(6))
        os.write(master_fd, radar)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            _, raw = self._http(http_port, 'GET', '/api/status')
            st = json.loads(raw)
            if st['dfs_radar_events'] >= 1 and st['dfs_pulses'] >= 9:
                break
            time.sleep(0.05)

        self.assertGreaterEqual(st['dfs_pulses'], 9)
        self.assertEqual(st['dfs_radar_events'], 1)
        self.assertGreaterEqual(st['categories']['DFS_RADAR'], 1)
        self.assertGreaterEqual(st['threat_score'], 4)

        code, dfs_raw = self._http(http_port, 'GET', '/api/dfs')
        self.assertEqual(code, 200)
        dfs_doc = json.loads(dfs_raw)
        radar_evs = [ev for ev in dfs_doc['events'] if ev['is_radar']]
        self.assertTrue(radar_evs)
        self.assertIn('FCC Type 0', radar_evs[0]['kind'])
        self.assertAlmostEqual(radar_evs[0]['pri_us'], 1428, delta=15)
        self.assertEqual(radar_evs[0]['channel'], 52)

        # Sighting & alert exist for synthetic DFS channel MAC df:50:14:8c:00:34
        _, sraw = self._http(http_port, 'GET', '/api/sightings?matches=1')
        sights = {s['mac']: s for s in json.loads(sraw)['sightings']}
        self.assertIn('df:50:14:8c:00:34', sights)
        self.assertEqual(sights['df:50:14:8c:00:34']['category'], 'DFS_RADAR')
        self.assertEqual(sights['df:50:14:8c:00:34']['radio'], 'DFS')

        # 3. POST /api/dfs tune + invalid frequency validation + HW self-test pulse
        code, _ = self._http(http_port, 'POST', '/api/dfs', json.dumps({'action': 'tune', 'freq_mhz': 9999}))
        self.assertEqual(code, 400)
        code, resp = self._http(http_port, 'POST', '/api/dfs', json.dumps({'action': 'tune', 'freq_mhz': 5500}))
        self.assertEqual(code, 200, resp)
        score_before_test = st['threat_score']
        code, resp = self._http(http_port, 'POST', '/api/dfs', json.dumps({'action': 'test_pulse'}))
        self.assertEqual(code, 200, resp)

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            _, raw = self._http(http_port, 'GET', '/api/status')
            st2 = json.loads(raw)
            if st2['dfs_test_pulses'] >= 1 and st2['dfs_freq_mhz'] == 5500:
                break
            time.sleep(0.05)
        self.assertEqual(st2['dfs_freq_mhz'], 5500)
        self.assertEqual(st2['dfs_target_freq_mhz'], 5500)
        self.assertEqual(st2['dfs_test_pulses'], 1)
        self.assertEqual(st2['threat_score'], score_before_test, 'HW test pulse must not increase threat score')

        _, araw = self._http(http_port, 'GET', '/api/alerts')
        alert_ids = {a['rule_id'] for a in json.loads(araw)['alerts']}
        self.assertIn('dfs-radar-pri', alert_ids)
        self.assertIn('dfs-hw-test', alert_ids)

        # 4. Clear resets DFS counters and ring
        code, _ = self._http(http_port, 'POST', '/api/clear', '{}')
        self.assertEqual(code, 200)
        _, raw_clr = self._http(http_port, 'GET', '/api/dfs')
        clr = json.loads(raw_clr)
        self.assertEqual(clr['pulses'], 0)
        self.assertEqual(clr['radar_events'], 0)
        self.assertEqual(clr['events'], [])

    def test_dfs_radio_session_state_handles_full_length_state_json(self):
        """Real ~900-1200 B w1700k-state.json files place 'session' past byte 750;
        verify sw_dfs_radio_session_state() reads full files and fails closed on >4095 B truncation."""
        import shutil
        if not shutil.which('gcc'):
            self.skipTest('gcc not available')
        sig_src = ROOT / 'services' / 'sigwatch' / 'src'
        harness = r"""
#include <assert.h>
#include <stdio.h>
#include "sigwatch.h"
int main(int argc, char **argv) {
    assert(argc == 5);
    assert(sw_dfs_radio_session_state(argv[1]) == 1);   /* ~950 B sniffer */
    assert(sw_dfs_radio_session_state(argv[2]) == -1);  /* ~950 B sdr */
    assert(sw_dfs_radio_session_state(argv[3]) == -1);  /* >4096 B truncated -> fail closed */
    assert(sw_dfs_radio_session_state(argv[4]) == 0);   /* missing file -> idle */
    printf("DFS_SESSION_STATE_OK\n");
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            pad_bands = {str(b): {'freq_hz': 2442000000 + b * 1000, 'rate_msps': 160,
                                  'notes': 'x' * 180} for b in range(3)}
            f_snif = td / 'sniffer.json'
            f_sdr = td / 'sdr.json'
            f_big = td / 'big.json'
            f_miss = td / 'missing.json'
            s_snif = json.dumps({'bands': pad_bands, 'rf': {'locked': [True, True, True]}, 'session': 'sniffer'})
            s_sdr = json.dumps({'bands': pad_bands, 'rf': {'locked': [True, True, True]}, 'session': 'sdr'})
            self.assertGreater(len(s_snif), 750)
            f_snif.write_text(s_snif + '\n', encoding='utf-8')
            f_sdr.write_text(s_sdr + '\n', encoding='utf-8')
            f_big.write_text('{"pad":"' + ('a' * 5000) + '","session":"sniffer"}\n', encoding='utf-8')
            src = td / 'chk.c'
            exe = td / 'chk'
            src.write_text(harness, encoding='utf-8')
            subprocess.run([
                'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                f'-I{ROOT / "include"}', f'-I{ROOT / "include/uapi"}', f'-I{sig_src}',
                str(src), str(sig_src / 'dfs_ingest.c'), str(sig_src / 'engine.c'),
                str(sig_src / 'audit.c'), str(sig_src / 'airspace.c'), str(sig_src / 'ble_sensors.c'),
                '-lpthread', '-lm', '-o', str(exe),
            ], check=True)
            res = subprocess.run([str(exe), str(f_snif), str(f_sdr), str(f_big), str(f_miss)],
                                 capture_output=True, text=True, check=True, timeout=15)
            self.assertIn('DFS_SESSION_STATE_OK', res.stdout)

    def test_emitter_cap_ttl_pruning_hash_invariants_and_small_buf_asan(self):
        """ASan/UBSan C unit test for 2048 emitter cap, monotonic counters, O(1) backward-shift
        deletion hash invariants, ambient TTL pruning (preserving matched), and matched-first
        /api/sightings ordering + buffer-clip truncation flag."""
        import shutil
        if not shutil.which('gcc'):
            self.skipTest('gcc not available')
        sig_src = ROOT / 'services' / 'sigwatch' / 'src'
        harness = r"""
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sigwatch.h"

static void verify_hash_invariants(struct sw_engine *e) {
    int used_cnt = 0;
    int seen[SW_MAX_SIGHTINGS];
    memset(seen, 0, sizeof(seen));
    for (int i = 0; i < SW_MAX_SIGHTINGS; i++) {
        if (e->sightings[i].used)
            used_cnt++;
    }
    assert(used_cnt == e->n_sightings_used);

    int hash_entries = 0;
    for (int h = 0; h < SW_HASH_SZ; h++) {
        int idx = e->hash_slot[h];
        if (idx < 0)
            continue;
        assert(idx >= 0 && idx < SW_MAX_SIGHTINGS);
        assert(e->sightings[idx].used);
        assert(seen[idx] == 0);
        seen[idx] = 1;
        hash_entries++;
    }
    assert(hash_entries == used_cnt);

    /* Every used sighting must be reachable by linear probe without hitting -1 first. */
    for (int i = 0; i < SW_MAX_SIGHTINGS; i++) {
        if (!e->sightings[i].used)
            continue;
        uint32_t h = (uint32_t)e->sightings[i].is_ble * 0x9e3779b1u;
        const uint8_t *m = e->sightings[i].mac;
        h ^= (uint32_t)m[0] | ((uint32_t)m[1] << 8) | ((uint32_t)m[2] << 16) | ((uint32_t)m[3] << 24);
        h *= 0x85ebca6bu;
        h ^= (uint32_t)m[4] | ((uint32_t)m[5] << 8);
        h ^= h >> 16;
        h &= (SW_HASH_SZ - 1u);
        int found = 0;
        for (int step = 0; step < SW_HASH_SZ; step++) {
            int idx = e->hash_slot[h];
            if (idx < 0)
                break;
            if (idx == i) {
                found = 1;
                break;
            }
            h = (h + 1u) & (SW_HASH_SZ - 1u);
        }
        assert(found == 1);
    }
}

static void feed_wifi(struct sw_engine *e, const uint8_t mac[6], const char *ssid, uint64_t ts_ms) {
    struct sw_wifi_frame f;
    memset(&f, 0, sizeof(f));
    f.ts_ms = ts_ms;
    f.band = SW_BAND_2G;
    f.freq_mhz = 2437;
    f.channel = 6;
    f.rssi_dbm = -60;
    f.frame_type = 0;
    f.subtype = 0x08;
    memcpy(f.sa, mac, 6);
    memcpy(f.bssid, mac, 6);
    if (ssid && ssid[0]) {
        snprintf(f.ssid, sizeof(f.ssid), "%s", ssid);
        f.ssid_len = (int)strlen(f.ssid);
    } else {
        f.ssid_len = -1;
    }
    sw_engine_on_wifi(e, &f);
}

int main(void) {
    assert(SW_MAX_SIGHTINGS == 2048);
    assert(SW_HASH_SZ == 4096);

    struct sw_engine *e = calloc(1, sizeof(*e));
    assert(e != NULL);
    sw_engine_init(e, NULL);
    sw_engine_set_ambient_ttl_ms(e, 10000u);

    /* 1. Insert 2 matched emitters at t=1000 (oldest timestamps). */
    uint8_t flock_mac[6] = {0xb4, 0x1e, 0x52, 0x00, 0x00, 0x01};
    uint8_t axon_mac[6]  = {0x00, 0x25, 0xdf, 0x00, 0x00, 0x02};
    feed_wifi(e, flock_mac, "Flock-Test1", 1000u);
    feed_wifi(e, axon_mac,  "AxonBody-2",  1001u);

    /* 2. Insert 2200 unique ambient emitters (past 1024 and past 2048!). */
    for (int i = 0; i < 2200; i++) {
        uint8_t mac[6] = {0x02, 0xaa, (uint8_t)((i >> 8) & 0xff), (uint8_t)(i & 0xff), 0x00, 0x11};
        feed_wifi(e, mac, "AmbientAP", 2000u + (uint64_t)i);
    }
    verify_hash_invariants(e);
    assert(e->n_sightings_used == 2048);
    assert(e->st.total_unique_sightings == 2202u);
    assert(e->st.evicted_sightings == 154u);
    assert(e->st.expired_sightings == 0u);

    /* Re-seeing an existing matched MAC must not allocate or evict. */
    feed_wifi(e, flock_mac, "Flock-Test1", 1005u);
    assert(e->st.total_unique_sightings == 2202u);
    assert(e->st.evicted_sightings == 154u);

    /* Both matched emitters must still be present despite being the oldest! */
    int found_flock = 0, found_axon = 0;
    for (int i = 0; i < SW_MAX_SIGHTINGS; i++) {
        if (!e->sightings[i].used) continue;
        if (memcmp(e->sightings[i].mac, flock_mac, 6) == 0) found_flock = 1;
        if (memcmp(e->sightings[i].mac, axon_mac, 6) == 0) found_axon = 1;
    }
    assert(found_flock == 1);
    assert(found_axon == 1);

    /* 3. Small buffer serialization: matched MUST appear first and truncated MUST be true. */
    char small_buf[2048];
    struct sw_sb sb;
    sw_sb_init(&sb, small_buf, sizeof(small_buf));
    sw_json_sightings_limited(e, &sb, 0, 0);
    assert(sb.truncated == 1);
    assert(strstr(sb.buf, "\"truncated\":true") != NULL);
    assert(strstr(sb.buf, "\"total_active\":2048") != NULL);
    const char *p_flock = strstr(sb.buf, "b4:1e:52:00:00:01");
    const char *p_axon  = strstr(sb.buf, "00:25:df:00:00:02");
    assert(p_flock != NULL && p_axon != NULL);
    /* flock was refreshed at t=1005 > axon t=1001, so flock must precede axon. */
    assert(p_flock < p_axon);

    /* 4. Ambient TTL pruning: tick at t=13200 expires ambient with last_seen_ms <= 3200
     *    (2000..3200 minus the 154 already evicted = 1047 ambient entries), while preserving
     *    fresh ambient (>3200) and ALL matched entries (even though t=1005/1001 are stale!). */
    sw_engine_tick(e, 13200u);
    verify_hash_invariants(e);
    assert(e->st.expired_sightings == 1047u);
    assert(e->n_sightings_used == 2048 - 1047);

    /* Tick far in the future (t=50000): all remaining ambient expire; 2 matched stay intact! */
    sw_engine_tick(e, 50000u);
    verify_hash_invariants(e);
    assert(e->n_sightings_used == 2);
    assert(e->st.expired_sightings == 2046u);

    /* New ambient emitter after expiry uses a freed slot (no eviction!) and increments total_unique. */
    uint8_t fresh_mac[6] = {0x02, 0xbb, 0x00, 0x01, 0x02, 0x03};
    feed_wifi(e, fresh_mac, "FreshAfterTTL", 50001u);
    verify_hash_invariants(e);
    assert(e->n_sightings_used == 3);
    assert(e->st.evicted_sightings == 154u);
    assert(e->st.total_unique_sightings == 2203u);

    /* Clear resets counters & table while keeping ambient_ttl_ms config intact. */
    sw_engine_clear(e);
    verify_hash_invariants(e);
    assert(e->n_sightings_used == 0);
    assert(e->st.total_unique_sightings == 0u);
    assert(e->st.evicted_sightings == 0u);
    assert(e->st.expired_sightings == 0u);
    assert(e->ambient_ttl_ms == 10000u);

    sw_engine_destroy(e);
    free(e);
    printf("SIGWATCH_CAP_TTL_OK\n");
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / 'chk_cap.c'
            exe = td / 'chk_cap'
            src.write_text(harness, encoding='utf-8')
            subprocess.run([
                'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                f'-I{ROOT / "include"}', f'-I{ROOT / "include/uapi"}', f'-I{sig_src}',
                str(src), str(sig_src / 'engine.c'), str(sig_src / 'audit.c'),
                str(sig_src / 'airspace.c'), str(sig_src / 'ble_sensors.c'),
                '-lpthread', '-lm', '-o', str(exe),
            ], check=True)
            res = subprocess.run([str(exe)], capture_output=True, text=True, timeout=20)
            self.assertEqual(res.returncode, 0, f'chk_cap failed (rc={res.returncode}):\nstdout={res.stdout}\nstderr={res.stderr}')
            self.assertIn('SIGWATCH_CAP_TTL_OK', res.stdout)

    def test_http_2048_emitter_cap_honest_counters_and_sightings_limit(self):
        """End-to-end HTTP test with >2048 unique Wi-Fi emitters verifying:
        - active_sightings reaches 2048 (max_sightings=2048)
        - total_unique_sightings increments past 2048 and evicted_sightings increments accurately
        - matched emitters inserted early survive eviction and appear first in /api/sightings
        - ?limit=N clamping, total_active, and truncated flags behave accurately."""
        wifi_port = self._free_port()
        http_port = self._free_port()
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)

        wifi_pkts = [
            # 2 matched emitters inserted FIRST so they have the oldest timestamps
            ppi_header(2437, -55) + wifi_mgmt(0x08, bytes.fromhex('b41e52100001'), ssid='Flock-Early'),
            ppi_header(5180, -58) + wifi_mgmt(0x08, bytes.fromhex('0025df100002'), ssid='Axon-Early'),
        ]
        # 2150 unique synthetic ambient emitters (total 2152 > 2048)
        for i in range(2150):
            mac = bytes([0x02, 0xca, (i >> 8) & 0xff, i & 0xff, 0x00, 0x01])
            wifi_pkts.append(ppi_header(2412, -70) + wifi_mgmt(0x08, mac, ssid=f'Amb-{i:04d}'))

        wifi_stream = pcapng_preamble(192) + b''.join(pcapng_epb(p) for p in wifi_pkts)

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', wifi_port))
        srv.listen(2)
        srv.settimeout(5.0)
        self.addCleanup(srv.close)

        def wifi_serve():
            try:
                conn, _ = srv.accept()
                conn.sendall(wifi_stream)
                time.sleep(3.0)
                conn.close()
            except OSError:
                pass

        threading.Thread(target=wifi_serve, daemon=True).start()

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

        def cleanup_proc():
            proc.terminate()
            proc.wait(timeout=3)
            proc.stdout.close()
            proc.stderr.close()

        self.addCleanup(cleanup_proc)

        st = None
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                code, raw = self._http(http_port, 'GET', '/api/status')
                if code == 200:
                    st = json.loads(raw)
                    if st['wifi_frames'] >= len(wifi_pkts):
                        break
            except OSError:
                pass
            time.sleep(0.05)

        self.assertIsNotNone(st)
        self.assertEqual(st['wifi_frames'], 2152)
        self.assertEqual(st['max_sightings'], 2048)
        self.assertEqual(st['active_sightings'], 2048)
        self.assertEqual(st['matched_sightings'], 2)
        self.assertEqual(st['total_unique_sightings'], 2152)
        self.assertEqual(st['evicted_sightings'], 2152 - 2048)
        self.assertEqual(st['expired_sightings'], 0)

        # Full /api/sightings?matches=0 returns all 2048 without buffer truncation, matched first
        code, raw_all = self._http(http_port, 'GET', '/api/sightings?matches=0')
        self.assertEqual(code, 200)
        doc_all = json.loads(raw_all)
        self.assertEqual(doc_all['total_active'], 2048)
        self.assertFalse(doc_all['truncated'])
        self.assertEqual(len(doc_all['sightings']), 2048)
        top2_macs = {doc_all['sightings'][0]['mac'], doc_all['sightings'][1]['mac']}
        self.assertEqual(top2_macs, {'b4:1e:52:10:00:01', '00:25:df:10:00:02'})
        self.assertNotEqual(doc_all['sightings'][0]['category'], 'AMBIENT')
        self.assertNotEqual(doc_all['sightings'][1]['category'], 'AMBIENT')
        self.assertEqual(doc_all['sightings'][2]['category'], 'AMBIENT')

        # ?limit=20 returns 20 sightings, matched first, truncated=True, total_active=2048
        code, raw_lim = self._http(http_port, 'GET', '/api/sightings?matches=0&limit=20')
        self.assertEqual(code, 200)
        doc_lim = json.loads(raw_lim)
        self.assertEqual(len(doc_lim['sightings']), 20)
        self.assertTrue(doc_lim['truncated'])
        self.assertEqual(doc_lim['total_active'], 2048)
        self.assertEqual({doc_lim['sightings'][0]['mac'], doc_lim['sightings'][1]['mac']}, top2_macs)

        # ?limit=0 and ?limit=-5 clamp safely to 1 (returning a matched emitter)
        for q in ('limit=0', 'limit=-5'):
            code, raw_c = self._http(http_port, 'GET', f'/api/sightings?matches=0&{q}')
            self.assertEqual(code, 200)
            doc_c = json.loads(raw_c)
            self.assertEqual(len(doc_c['sightings']), 1)
            self.assertTrue(doc_c['truncated'])
            self.assertIn(doc_c['sightings'][0]['mac'], top2_macs)

        # ?limit=99999 clamps to 2048 and is not truncated
        code, raw_hi = self._http(http_port, 'GET', '/api/sightings?matches=0&limit=99999')
        self.assertEqual(code, 200)
        doc_hi = json.loads(raw_hi)
        self.assertEqual(len(doc_hi['sightings']), 2048)
        self.assertFalse(doc_hi['truncated'])

        # ?matches=1 returns only matched (2), truncated=False; ?matches=1&limit=1 -> 1, truncated=True
        code, raw_m = self._http(http_port, 'GET', '/api/sightings?matches=1')
        self.assertEqual(code, 200)
        doc_m = json.loads(raw_m)
        self.assertEqual(len(doc_m['sightings']), 2)
        self.assertFalse(doc_m['truncated'])
        self.assertEqual(doc_m['total_active'], 2048)

        code, raw_m1 = self._http(http_port, 'GET', '/api/sightings?matches=1&limit=1')
        self.assertEqual(code, 200)
        doc_m1 = json.loads(raw_m1)
        self.assertEqual(len(doc_m1['sightings']), 1)
        self.assertTrue(doc_m1['truncated'])
        self.assertEqual(doc_m1['total_active'], 2048)

    def test_web_ui_js_syntax_and_honest_labels(self):
        """Verify embedded JS syntax in sigwatch and hub web UIs and honest active/total labels."""
        import re
        import shutil
        sig_html = (ROOT / 'services/sigwatch/web/index.html').read_text(encoding='utf-8')
        hub_html = (ROOT / 'services/hub/web/index.html').read_text(encoding='utf-8')

        self.assertIn('Active Emitters', sig_html)
        self.assertIn('Total Seen', sig_html)
        self.assertIn('total_unique_sightings', sig_html)
        self.assertIn('max_sightings', sig_html)
        self.assertNotIn('<span>Total Sightings</span>', sig_html)
        self.assertIn('total_unique_sightings', hub_html)

        if not shutil.which('node'):
            self.skipTest('node not available for JS syntax check')

        geo_js = (ROOT / 'services/common/web/w1700k_geo.js').read_text(encoding='utf-8')
        for label, html in (('sigwatch', sig_html), ('hub', hub_html)):
            scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, flags=re.S | re.I)
            self.assertTrue(scripts, f'No inline script found in {label} index.html')
            with tempfile.TemporaryDirectory() as td:
                for idx, sc in enumerate(scripts):
                    js_src = sc.replace('/*__W1700K_GEO_JS__*/', geo_js)
                    js_path = Path(td) / f'{label}_{idx}.js'
                    js_path.write_text(js_src, encoding='utf-8')
                    res = subprocess.run(['node', '--check', str(js_path)], capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0, f'{label} script #{idx} JS syntax error:\n{res.stderr}')


if __name__ == '__main__':
    unittest.main()
