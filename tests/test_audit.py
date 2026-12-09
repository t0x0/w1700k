# SPDX-License-Identifier: MIT
"""End-to-end tests for T1-15 100% Passive Wireless Security Posture & Evil-Twin Auditor
and passive ESB HID / MouseJack exposure auditing.

Uses ONLY synthetic locally-administered MACs (02:00:00:...) and synthetic TestAP-* SSIDs.
"""
import http.client
import json
import math
import os
from pathlib import Path
import re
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
ESB_BIN = ROOT / 'services/esb/build/host/w1700k-esbd'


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


def build_rsn_ie(group_ciph, pw_types, akm_types, rsn_caps=0):
    body = bytearray(struct.pack('<H', 1))
    body += bytes([0x00, 0x0f, 0xac, group_ciph])
    body += struct.pack('<H', len(pw_types))
    for t in pw_types:
        body += bytes([0x00, 0x0f, 0xac, t])
    body += struct.pack('<H', len(akm_types))
    for a in akm_types:
        body += bytes([0x00, 0x0f, 0xac, a])
    body += struct.pack('<H', rsn_caps)
    return bytes([48, len(body)]) + bytes(body)


def build_wpa1_ie(mc_ciph=2, uc_ciph=2, akm=2):
    body = (
        bytes([0x00, 0x50, 0xf2, 0x01])
        + struct.pack('<H', 1)
        + bytes([0x00, 0x50, 0xf2, mc_ciph])
        + struct.pack('<H', 1)
        + bytes([0x00, 0x50, 0xf2, uc_ciph])
        + struct.pack('<H', 1)
        + bytes([0x00, 0x50, 0xf2, akm])
    )
    return bytes([221, len(body)]) + body


def build_wps_ie(locked=False):
    body = (
        bytes([0x00, 0x50, 0xf2, 0x04])
        + bytes([0x10, 0x44, 0x00, 0x01, 0x02])
        + bytes([0x10, 0x57, 0x00, 0x01, 1 if locked else 0])
    )
    return bytes([221, len(body)]) + body


def wifi_beacon(bssid, ssid, seq=1, tsf_us=10_000_000, beacon_int=100, cap_info=0x0411, extra_ies=b'', subtype=0x08):
    fc = subtype << 4
    hdr = struct.pack('<HH6s6s6sH', fc, 0, b'\xff' * 6, bssid, bssid, (seq & 0x0fff) << 4)
    fixed = struct.pack('<QHH', tsf_us, beacon_int, cap_info)
    sb = ssid.encode('ascii')
    ies = bytes([0, len(sb)]) + sb + extra_ies
    return hdr + fixed + ies + b'\x00\x00\x00\x00'


def esb_crc16_bits(bits):
    crc = 0xffff
    for b in bits:
        xor_in = ((crc >> 15) & 1) ^ b
        crc = ((crc << 1) & 0xffff)
        if xor_in:
            crc ^= 0x1021
    return crc


def bytes_to_bits(data):
    out = []
    for byte in data:
        for i in range(7, -1, -1):
            out.append((byte >> i) & 1)
    return out


def build_esb_frame_bits(addr, payload, pid=0, no_ack=0):
    pre = 0xAA if (addr[0] & 0x80) else 0x55
    body = bytes_to_bits(addr)
    # 9-bit PCF: 6-bit length, 2-bit PID, 1-bit NO_ACK
    plen = len(payload)
    for i in range(5, -1, -1):
        body.append((plen >> i) & 1)
    body.append((pid >> 1) & 1)
    body.append(pid & 1)
    body.append(no_ack & 1)
    body.extend(bytes_to_bits(payload))
    crc = esb_crc16_bits(body)
    crc_bits = [(crc >> i) & 1 for i in range(15, -1, -1)]
    return bytes_to_bits(bytes([pre])) + body + crc_bits


def synth_esb_cf32(packets_bits, fs_hz=40_000_000.0, lo_hz=2_462_500_000.0, chan=65, rate_bps=2_000_000):
    """Pure-Python synthetic CF32 FSK ESB capture (no numpy required)."""
    f_off = (2_400_000_000.0 + chan * 1_000_000.0) - lo_hz
    sps = int(round(fs_hz / rate_bps))
    dev_hz = 320_000.0
    amp = 0.25
    noise_amp = 0.002
    # Deterministic LCG for lightweight thermal noise floor so esb_detect establishes a valid floor
    rng = 0x12345678

    def next_noise():
        nonlocal rng
        rng = (rng * 1664525 + 1013904223) & 0xffffffff
        r1 = ((rng >> 16) / 32768.0) - 1.0
        rng = (rng * 1664525 + 1013904223) & 0xffffffff
        r2 = ((rng >> 16) / 32768.0) - 1.0
        return r1 * noise_amp, r2 * noise_amp

    # Leading quiet slices (~2 ms at 40 Msps = 40 slices) so detector floor settles cleanly
    lead_n = 2048 * 40
    gap_n = 2048 * 8
    tail_n = 2048 * 16
    pad_syms = 2 * sps
    two_pi_over_fs = 2.0 * math.pi / fs_hz
    dphi_carrier = two_pi_over_fs * f_off

    total = lead_n + tail_n
    for bits in packets_bits:
        total += pad_syms + len(bits) * sps + pad_syms + gap_n
    rem = total % 2048
    if rem:
        total += 2048 - rem

    buf = bytearray(total * 8)
    off = 0
    for _ in range(lead_n):
        ni, nq = next_noise()
        struct.pack_into('<ff', buf, off, ni, nq)
        off += 8

    phase = 0.0
    for bits in packets_bits:
        for _ in range(pad_syms):
            phase += dphi_carrier
            ni, nq = next_noise()
            struct.pack_into('<ff', buf, off, amp * math.cos(phase) + ni, amp * math.sin(phase) + nq)
            off += 8
        for bit in bits:
            dphi = two_pi_over_fs * (f_off + (dev_hz if bit else -dev_hz))
            for _ in range(sps):
                phase += dphi
                ni, nq = next_noise()
                struct.pack_into('<ff', buf, off, amp * math.cos(phase) + ni, amp * math.sin(phase) + nq)
                off += 8
        for _ in range(pad_syms):
            phase += dphi_carrier
            ni, nq = next_noise()
            struct.pack_into('<ff', buf, off, amp * math.cos(phase) + ni, amp * math.sin(phase) + nq)
            off += 8
        for _ in range(gap_n):
            ni, nq = next_noise()
            struct.pack_into('<ff', buf, off, ni, nq)
            off += 8

    while off < len(buf):
        ni, nq = next_noise()
        struct.pack_into('<ff', buf, off, ni, nq)
        off += 8
    return bytes(buf)


def logitech_unifying_payload(ftype, body_bytes):
    raw = bytearray([0x00, ftype]) + bytearray(body_bytes)
    ck = (-sum(raw)) & 0xff
    raw.append(ck)
    return bytes(raw)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class PassiveAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not SIGWATCH_BIN.is_file():
            subprocess.run([sys.executable, str(ROOT / 'services/sigwatch/build.py'), 'host'], check=True)
        if not ESB_BIN.is_file():
            subprocess.run([sys.executable, str(ROOT / 'services/esb/build.py'), 'host'], check=True)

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

    def test_c_asan_ubsan_audit_check(self):
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / 'audit_check'
            cmd = [
                'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                '-Wstack-usage=16384',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                f'-I{ROOT / "include"}',
                f'-I{ROOT / "services/sigwatch/src"}',
                f'-I{ROOT / "services/esb/src"}',
                f'-I{ROOT / "services/common/src"}',
                str(ROOT / 'tests/audit_check.c'),
                str(ROOT / 'services/sigwatch/src/audit.c'),
                str(ROOT / 'services/sigwatch/src/airspace.c'),
                str(ROOT / 'services/sigwatch/src/ble_sensors.c'),
                str(ROOT / 'services/sigwatch/src/engine.c'),
                str(ROOT / 'services/sigwatch/src/wifi_ingest.c'),
                str(ROOT / 'services/sigwatch/src/rid.c'),
                str(ROOT / 'services/esb/src/esb_rc.c'),
                str(ROOT / 'services/esb/src/esb_track.c'),
                str(ROOT / 'services/esb/src/esb_proto.c'),
                str(ROOT / 'services/common/src/aoa.c'),
                '-lpthread', '-lm', '-o', str(bin_path),
            ]
            subprocess.run(cmd, check=True)
            res = subprocess.run([str(bin_path)], capture_output=True, text=True, check=True)
            self.assertIn('PASSED', res.stdout)

    def test_sigwatch_audit_and_snapshot_api_and_ui(self):
        wifi_port = self._free_port()
        http_port = self._free_port()
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)

        esb_status_file = Path(td.name) / 'esb-status.json'
        esb_status_file.write_text(json.dumps({
            'state': 'running',
            'hid_audit': {
                'hid_devices': 2,
                'unencrypted_devices': 1,
                'mousejack_exposed': 1,
            },
        }))

        # Build synthetic beacons covering every security class + Evil-Twin anomalies
        rsn_wpa3_sae = build_rsn_ie(4, [4], [8], 0x00c0)
        rsn_wpa3_trans = build_rsn_ie(4, [4], [2, 8], 0x0080)
        rsn_wpa2_ent = build_rsn_ie(4, [4], [1], 0x00c0)
        rsn_wpa2_psk_tkip = build_rsn_ie(2, [2, 4], [2], 0x0000) + build_wps_ie(locked=False)
        wpa1_ie = build_wpa1_ie(2, 2, 2)

        b_wpa3 = bytes.fromhex('020000000101')
        b_trans = bytes.fromhex('020000000102')
        b_ent = bytes.fromhex('020000000103')
        b_psk = bytes.fromhex('020000000104')
        b_wpa1 = bytes.fromhex('020000000105')
        b_wep = bytes.fromhex('020000000106')
        b_open = bytes.fromhex('020000000107')
        b_rogue = bytes.fromhex('020000000199')

        wifi_pkts = [
            ppi_header(5180, -54) + wifi_beacon(b_wpa3, 'TestAP-WPA3', seq=10, tsf_us=30_000_000, extra_ies=rsn_wpa3_sae),
            ppi_header(5200, -58) + wifi_beacon(b_trans, 'TestAP-WPA3Trans', seq=20, tsf_us=30_000_000, extra_ies=rsn_wpa3_trans),
            # 4 baseline beacons for TestAP-WPA2Ent before spoofed Evil-Twin hits it
            ppi_header(5220, -70) + wifi_beacon(b_ent, 'TestAP-WPA2Ent', seq=30, tsf_us=60_000_000, beacon_int=100, extra_ies=rsn_wpa2_ent),
            ppi_header(5220, -71) + wifi_beacon(b_ent, 'TestAP-WPA2Ent', seq=31, tsf_us=60_102_400, beacon_int=100, extra_ies=rsn_wpa2_ent),
            ppi_header(5220, -70) + wifi_beacon(b_ent, 'TestAP-WPA2Ent', seq=32, tsf_us=60_204_800, beacon_int=100, extra_ies=rsn_wpa2_ent),
            ppi_header(5220, -70) + wifi_beacon(b_ent, 'TestAP-WPA2Ent', seq=33, tsf_us=60_307_200, beacon_int=100, extra_ies=rsn_wpa2_ent),
            # Spoofed-MAC Evil-Twin hitting b_ent: TSF reset + channel jump + RSSI split + BI mismatch
            ppi_header(2437, -38) + wifi_beacon(b_ent, 'TestAP-WPA2Ent', seq=1500, tsf_us=250_000, beacon_int=50, extra_ies=rsn_wpa2_ent),
            ppi_header(2412, -60) + wifi_beacon(b_psk, 'TestAP-WPA2Psk', seq=40, tsf_us=20_000_000, extra_ies=rsn_wpa2_psk_tkip),
            ppi_header(2437, -64) + wifi_beacon(b_wpa1, 'TestAP-WPA1', seq=50, tsf_us=20_000_000, extra_ies=wpa1_ie),
            ppi_header(2462, -66) + wifi_beacon(b_wep, 'TestAP-WEP', seq=60, tsf_us=20_000_000, cap_info=0x0411),
            ppi_header(2412, -68) + wifi_beacon(b_open, 'TestAP-Open', seq=70, tsf_us=20_000_000, cap_info=0x0401),
            # Cross-BSSID SSID downgrade Evil-Twin cloning TestAP-WPA3 as OPEN
            ppi_header(2437, -45) + wifi_beacon(b_rogue, 'TestAP-WPA3', seq=80, tsf_us=1_000_000, cap_info=0x0401),
        ]
        stream = pcapng_preamble(192) + b''.join(pcapng_epb(p) for p in wifi_pkts)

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
                '--esb-status', str(esb_status_file),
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
                    if st['wifi_frames'] >= len(wifi_pkts):
                        break
            except OSError:
                pass
            time.sleep(0.05)

        self.assertIsNotNone(st)
        self.assertGreaterEqual(st['wifi_frames'], len(wifi_pkts))
        self.assertIn('EVIL_TWIN', st['categories'])
        self.assertGreaterEqual(st['categories']['EVIL_TWIN'], 2)
        self.assertIn('audit', st)

        # GET /api/audit
        code, araw = self._http(http_port, 'GET', '/api/audit')
        self.assertEqual(code, 200)
        audit = json.loads(araw)
        self.assertTrue(audit['passive_only'])
        self.assertIn(audit['grade'], ('A', 'B', 'C', 'D', 'F'))
        self.assertEqual(audit['summary']['audited_aps'], 8)
        self.assertEqual(audit['summary']['wpa3_sae'], 1)
        self.assertEqual(audit['summary']['wpa3_transition'], 1)
        self.assertEqual(audit['summary']['wpa2_enterprise'], 1)
        self.assertEqual(audit['summary']['wpa2_psk'], 1)
        self.assertEqual(audit['summary']['wpa1_tkip'], 1)
        self.assertEqual(audit['summary']['wep'], 1)
        self.assertEqual(audit['summary']['open'], 2)  # TestAP-Open + rogue clone
        self.assertEqual(audit['summary']['evil_twin_aps'], 2)
        self.assertTrue(audit['esb_hid']['available'])
        self.assertEqual(audit['esb_hid']['mousejack_exposed'], 1)

        aps = {ap['bssid']: ap for ap in audit['aps']}
        self.assertEqual(aps['02:00:00:00:01:01']['security'], 'WPA3-SAE')
        self.assertEqual(aps['02:00:00:00:01:01']['pmf'], 'required')
        self.assertEqual(aps['02:00:00:00:01:01']['score'], 100)
        self.assertEqual(aps['02:00:00:00:01:02']['security'], 'WPA3-Transition')
        self.assertEqual(aps['02:00:00:00:01:02']['pmf'], 'capable')
        self.assertEqual(aps['02:00:00:00:01:03']['security'], 'WPA2-Enterprise')
        self.assertTrue(aps['02:00:00:00:01:03']['evil_twin'])
        self.assertIn('TSF_RESET', aps['02:00:00:00:01:03']['evidence'])
        self.assertIn('RSSI_SPLIT', aps['02:00:00:00:01:03']['evidence'])
        self.assertEqual(aps['02:00:00:00:01:04']['security'], 'WPA2-PSK')
        self.assertIn('WPS', aps['02:00:00:00:01:04']['flags'])
        self.assertIn('TKIP', aps['02:00:00:00:01:04']['flags'])
        self.assertEqual(aps['02:00:00:00:01:05']['security'], 'WPA1/TKIP')
        self.assertEqual(aps['02:00:00:00:01:06']['security'], 'WEP')
        self.assertEqual(aps['02:00:00:00:01:07']['security'], 'OPEN')
        self.assertTrue(aps['02:00:00:00:01:99']['evil_twin'])
        self.assertIn('SEC_MISMATCH', aps['02:00:00:00:01:99']['evidence'])

        # GET /api/snapshot
        code, snraw = self._http(http_port, 'GET', '/api/snapshot')
        self.assertEqual(code, 200)
        snap = json.loads(snraw)
        self.assertIn('status', snap)
        self.assertIn('audit', snap)
        self.assertEqual(snap['audit']['summary']['audited_aps'], 8)

        # GET /api/alerts includes EVIL_TWIN
        code, alraw = self._http(http_port, 'GET', '/api/alerts')
        self.assertEqual(code, 200)
        alerts = json.loads(alraw)['alerts']
        et_alerts = [a for a in alerts if a['category'] == 'EVIL_TWIN']
        self.assertGreaterEqual(len(et_alerts), 2)

        # SPA checks: zero CDN, relative ./api/ paths, Posture Audit UI present
        code, html = self._http(http_port, 'GET', '/')
        self.assertEqual(code, 200)
        htxt = html.decode('utf-8')
        self.assertIn('Posture Audit', htxt)
        self.assertIn('./api/audit', htxt)
        self.assertIn('exportRedactedJson', htxt)
        self.assertIn('exportRedactedCsv', htxt)
        self.assertNotRegex(htxt, re.compile(r'https?://', re.IGNORECASE))

    def test_esb_replay_passive_mousejack_exposure(self):
        with tempfile.TemporaryDirectory() as td:
            cap_path = Path(td) / 'unifying.cf32'
            json_path = Path(td) / 'devices.json'

            addr_unenc = bytes.fromhex('0211223344')
            addr_aes = bytes.fromhex('0211223355')
            p_unenc = logitech_unifying_payload(0xC1, bytes([0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]))
            p_aes = logitech_unifying_payload(0xD3, bytes(range(19)))

            frames = [
                build_esb_frame_bits(addr_unenc, p_unenc, pid=0),
                build_esb_frame_bits(addr_unenc, p_unenc, pid=1),
                build_esb_frame_bits(addr_unenc, p_unenc, pid=2),
                build_esb_frame_bits(addr_aes, p_aes, pid=0),
                build_esb_frame_bits(addr_aes, p_aes, pid=1),
                build_esb_frame_bits(addr_aes, p_aes, pid=2),
            ]
            cap_path.write_bytes(synth_esb_cf32(frames, fs_hz=40_000_000.0, lo_hz=2_462_500_000.0, chan=65))

            res = subprocess.run(
                [
                    str(ESB_BIN),
                    '--replay', str(cap_path), '--cf32', '--single-rx',
                    '--rate', '40', '--lo', '2462500000',
                    '--channels', '65', '--rates', '2M',
                    '--write-json', str(json_path),
                ],
                capture_output=True, text=True, check=True,
            )
            summary = json.loads(res.stdout)
            self.assertGreaterEqual(summary['devices_confirmed'], 2)

            doc = json.loads(json_path.read_text())
            dev_list = doc['devices'] if isinstance(doc, dict) else doc
            devs = {d['addr']: d for d in dev_list}
            self.assertIn('0211223344', devs)
            self.assertIn('0211223355', devs)
            self.assertTrue(devs['0211223344']['hid_unencrypted'])
            self.assertTrue(devs['0211223344']['mousejack_exposure'])
            self.assertEqual(devs['0211223344']['hid_vendor'], 'Logitech-Unifying')
            self.assertFalse(devs['0211223355']['hid_unencrypted'])
            self.assertFalse(devs['0211223355']['mousejack_exposure'])
            self.assertEqual(devs['0211223355']['hid_vendor'], 'Logitech-Unifying')


if __name__ == '__main__':
    unittest.main()
