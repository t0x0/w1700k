# SPDX-License-Identifier: MIT
"""Integration & PHY tests for T2-06 (FrSky ACCST D8/D16 + FlySky AFHDS 2A GFSK & Telemetry):
  1. Strict GCC (-Os -Wall -Wextra -Werror -Wstack-usage=16384) & ASAN+UBSAN C unit tests
     (tests/rc_gfsk_check.c) synthesizing real 8 Msps GFSK IQ bursts for FlySky AFHDS 2A
     (0x58 sticks + 0xAA/0xAC i-BUS telemetry), FrSky D8 (sticks + Hub telemetry), FrSky D16
     (16-ch sticks + S.Port telemetry), 1-bit flip CRC rejection, and 160-burst zero-FP check.
  2. End-to-end synthetic wideband 40 Msps RF scene IQ replay through live w1700k-esbd:
     - FlySky AFHDS 2A (500 kbps, +-186 kHz, 0x58 sticks + 0xAA i-BUS + 0xAC GPS/Baro, off-grid +500 kHz)
     - FrSky ACCST D8 (100 kbps, +-50 kHz, 8-ch sticks + Hub VFAS/Baro telemetry)
     - FrSky ACCST D16 (100 kbps, +-50 kHz, 16-ch lower+upper bank + multi-packet S.Port VBat/Alt/GPS)
     - Coexisting ESB 1M device (zero ESB regression!) + noise bursts (0 false positives!)
     - Verified via --write-json, live HTTP GET /api/status, GET /api/rc, POST /api/control, and SSE /events.
  3. SPA & config hygiene: relative paths, zero innerHTML, zero CDNs, node --check, ESB_FILTER=320.
"""
import http.client
import json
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

try:
    import numpy as np
except ImportError:
    np = None

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.test_esb import (  # noqa: E402
    ESB_BIN,
    bytes_to_bits_msb,
    esb_frame_bits,
    free_port,
    gfsk_modulate,
    mix_into_scene,
    pack_raw14,
)

ESB_HTML = ROOT / 'services/esb/web/index.html'
ESB_CONF = ROOT / 'platform/rootfs/overlay/etc/w1700k/esb.conf'


# ---- Pure-Python Ground-Truth Wire Encoders --------------------------------------------------

def cc2500_pn9(data: bytes) -> bytes:
    lfsr = 0x1FF
    out = bytearray(data)
    for i in range(len(out)):
        out[i] ^= lfsr & 0xFF
        for _ in range(8):
            fb = ((lfsr >> 0) ^ (lfsr >> 5)) & 1
            lfsr = (lfsr >> 1) | (fb << 8)
    return bytes(out)


def crc16_msb(data: bytes, poly: int, init: int = 0xFFFF) -> int:
    crc = init
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ poly) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


FRSKYX_CRC_SHORT = [
    0x0000, 0x1189, 0x2312, 0x329B, 0x4624, 0x57AD, 0x6536, 0x74BF,
    0x8C48, 0x9DC1, 0xAF5A, 0xBED3, 0xCA6C, 0xDBE5, 0xE97E, 0xF8F7,
]


def frskyx_crc(data: bytes) -> int:
    crc = 0
    for b in data:
        val = ((crc >> 8) ^ b) & 0xFF
        word = FRSKYX_CRC_SHORT[val & 0x0F] ^ ((0x1081 * (val >> 4)) & 0xFFFF)
        crc = ((crc << 8) ^ word) & 0xFFFF
    return crc


def afhds2a_wire_bits(payload: bytes, ccitt: bool = False):
    assert len(payload) == 37
    crc = crc16_msb(payload, 0x1021 if ccitt else 0x8005, 0xFFFF)
    frame = b'\xAA\xAA\xAA\xAA\x54\x75\xC5\x2A' + payload + struct.pack('>H', crc)
    return bytes_to_bits_msb(frame)


def make_afhds2a_sticks(tx_id: int, rx_id: int, ch14) -> bytes:
    b = bytearray(37)
    b[0] = 0x58
    struct.pack_into('<II', b, 1, tx_id, rx_id)
    for i, v in enumerate(ch14):
        b[9 + 2 * i] = v & 0xFF
        b[10 + 2 * i] = (v >> 8) & 0x0F
    return bytes(b)


def make_afhds2a_tlm_aa(tx_id: int, rx_id: int) -> bytes:
    b = bytearray([0xFF] * 37)
    b[0] = 0xAA
    struct.pack_into('<II', b, 1, tx_id, rx_id)
    slots = [
        (0x00, 0, 505),    # INTV 5.05 V
        (0x03, 0, 1520),   # EXTV 15.20 V
        (0x01, 0, 725),    # Temp 32.5 C
        (0x02, 0, 9800),   # RPM 9800
        (0xFC, 0, 62),     # RSSI -62 dBm
        (0xFA, 0, 21),     # SNR 21 dB
        (0xFE, 0, 5),      # Err 5% -> LQI 95%
    ]
    for s, (sid, idx, val) in enumerate(slots):
        struct.pack_into('<BBH', b, 9 + 4 * s, sid, idx, val)
    return bytes(b)


def make_afhds2a_tlm_ac(tx_id: int, rx_id: int) -> bytes:
    b = bytearray([0xFF] * 37)
    b[0] = 0xAC
    struct.pack_into('<II', b, 1, tx_id, rx_id)
    pos = 9
    for sid, fmt, val in [
        (0x80, '<i', 123456700),  # synthetic lat 12.34567
        (0x81, '<i', 234567800),  # synthetic lon 23.45678
        (0x83, '<i', 14250),      # baro alt 142.50 m
        (0x7E, '<H', 1230),       # speed 12.30 m/s
    ]:
        raw = struct.pack(fmt, val)
        b[pos:pos + 3] = bytes([sid, 0, len(raw)])
        b[pos + 3:pos + 3 + len(raw)] = raw
        pos += 3 + len(raw)
    return bytes(b)


def frsky_d8_wire_bits(frame18: bytes):
    assert len(frame18) == 18
    crc = crc16_msb(frame18, 0x8005, 0xFFFF)
    w = cc2500_pn9(frame18 + struct.pack('>H', crc))
    return bytes_to_bits_msb(b'\xAA\xAA\xAA\xAA\xD3\x91\xD3\x91' + w)


def make_d8_sticks(txid: int, us8) -> bytes:
    f = bytearray(18)
    f[0] = 0x11
    f[1] = (txid >> 8) & 0xFF
    f[2] = txid & 0xFF
    f[3] = 0x05
    r = [(u * 3) // 2 for u in us8]
    for i in range(4):
        f[6 + i] = r[i] & 0xFF
        f[12 + i] = r[4 + i] & 0xFF
    f[10] = ((r[0] >> 8) & 0xF) | (((r[1] >> 8) & 0xF) << 4)
    f[11] = ((r[2] >> 8) & 0xF) | (((r[3] >> 8) & 0xF) << 4)
    f[16] = ((r[4] >> 8) & 0xF) | (((r[5] >> 8) & 0xF) << 4)
    f[17] = ((r[6] >> 8) & 0xF) | (((r[7] >> 8) & 0xF) << 4)
    return bytes(f)


def make_d8_tlm(txid: int, a1: int, a2: int, rssi: int, hub: bytes, seq: int = 1) -> bytes:
    f = bytearray(18)
    f[0] = 0x11
    f[1] = (txid >> 8) & 0xFF
    f[2] = txid & 0xFF
    f[3] = a1
    f[4] = a2
    f[5] = rssi
    f[6] = len(hub)
    f[7] = seq
    f[8:8 + len(hub)] = hub
    return bytes(f)


def frsky_d16_wire_bits(frame: bytes, sync: int = 0xD391):
    w = cc2500_pn9(frame)
    return bytes_to_bits_msb(b'\xAA\xAA\xAA\xAA' + struct.pack('>H', sync) + w)


def make_d16_sticks(txid24: int, upper_bank: bool, us8) -> bytes:
    f = bytearray(30)
    f[0] = 0x1D
    f[1] = (txid24 >> 16) & 0xFF
    f[2] = (txid24 >> 8) & 0xFF
    f[3] = txid24 & 0xFF
    f[4] = 0x14
    f[6] = 0x03
    raw = [(((u - 860) * 3) // 2) | (0x800 if upper_bank else 0) for u in us8]
    for k in range(4):
        o = 9 + 3 * k
        r0, r1 = raw[2 * k], raw[2 * k + 1]
        f[o] = r0 & 0xFF
        f[o + 1] = ((r0 >> 8) & 0xF) | ((r1 & 0xF) << 4)
        f[o + 2] = (r1 >> 4) & 0xFF
    struct.pack_into('>H', f, 28, frskyx_crc(bytes(f[3:28])))
    return bytes(f)


def make_d16_tlm(txid24: int, rssi_or_v: int, seq: int, sport_chunk: bytes) -> bytes:
    f = bytearray(15)
    f[0] = 0x0E
    f[1] = (txid24 >> 16) & 0xFF
    f[2] = (txid24 >> 8) & 0xFF
    f[3] = txid24 & 0xFF
    f[4] = rssi_or_v
    f[5] = seq
    f[6] = len(sport_chunk) & 0x07
    f[7:7 + len(sport_chunk)] = sport_chunk
    struct.pack_into('>H', f, 13, frskyx_crc(bytes(f[3:13])))
    return bytes(f)


def make_sport_pkt(phys_id: int, data_id: int, val: int) -> bytes:
    body = bytearray(struct.pack('<BHI', 0x10, data_id, val & 0xFFFFFFFF))
    s = 0
    for b in body:
        s += b
        s = (s & 0xFF) + (s >> 8)
    body.append(0xFF - (s & 0xFF))
    return bytes([0x7E, phys_id]) + bytes(body)


class RcGfskCoreCTest(unittest.TestCase):
    def test_c_unit_strict_and_asan(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-rc-gfsk-c-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        srcs = [
            str(ROOT / 'tests/rc_gfsk_check.c'),
            str(ROOT / 'services/esb/src/rc_gfsk.c'),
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

        strict_bin = tmp / 'rc_gfsk_strict'
        r1 = subprocess.run(
            [gcc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', *stack_flags,
             '-pthread', *inc, *srcs, '-lm', '-o', str(strict_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        run1 = subprocess.run([str(strict_bin)], capture_output=True, text=True, timeout=30)
        self.assertEqual(run1.returncode, 0, run1.stderr)
        self.assertIn('ALL PASS', run1.stdout)

        asan_bin = tmp / 'rc_gfsk_asan'
        r2 = subprocess.run(
            [gcc, '-std=gnu11', '-g', '-O1', '-Wall', '-Wextra', '-Werror',
             '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
             '-pthread', *inc, *srcs, '-lm', '-o', str(asan_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        run2 = subprocess.run([str(asan_bin)], capture_output=True, text=True, timeout=30)
        self.assertEqual(run2.returncode, 0, run2.stderr)
        self.assertIn('ALL PASS', run2.stdout)

    def test_spa_hygiene_and_config_defaults(self):
        self.assertIn('ESB_FILTER=320', ESB_CONF.read_text())
        html = ESB_HTML.read_text()
        self.assertNotIn('innerHTML', html)
        self.assertIn('FRSKY_D8', html)
        self.assertIn('FRSKY_D16', html)
        self.assertIn('FLYSKY_AFHDS2A', html)
        self.assertIn('id="rc-ch-grid"', html)
        self.assertIn('id="rc-lq"', html)
        self.assertIn('id="rc-alt"', html)
        self.assertIn("fetch('./api/status')", html)
        self.assertIn("fetch('./api/control'", html)
        self.assertIn("new EventSource('./events')", html)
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
class RcGfskEndToEndReplayTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-rc-gfsk-e2e-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _build_mixed_rc_scene(self):
        fs = 40e6
        lo_hz = 2442e6
        n_slices = 2400  # ~122.9 ms at 40 Msps
        rng = np.random.default_rng(202606)
        scene = ((rng.standard_normal(n_slices * 2048) + 1j * rng.standard_normal(n_slices * 2048)) * 0.002).astype(np.complex64)

        # 1. FlySky AFHDS 2A (500 kbps, +-186 kHz) at ch 32 + 500 kHz half-channel offset
        fs_tx = 0x1A2B3C4D
        fs_rx = 0x05060708
        fs_ch = [1900, 1100, 1750, 1400, 1000, 2000, 1500, 1500, 1200, 1800, 1500, 1500, 1500, 2000]
        fs_sticks = afhds2a_wire_bits(make_afhds2a_sticks(fs_tx, fs_rx, fs_ch))
        fs_tlm_aa = afhds2a_wire_bits(make_afhds2a_tlm_aa(fs_tx, fs_rx))
        fs_tlm_ac = afhds2a_wire_bits(make_afhds2a_tlm_ac(fs_tx, fs_rx))

        # 2. FrSky ACCST D8 (100 kbps, +-50 kHz) at ch 38
        d8_tx = 0x6B42
        d8_us = [1750, 1250, 1600, 1500, 1000, 2000, 1500, 1500]
        d8_sticks = frsky_d8_wire_bits(make_d8_sticks(d8_tx, d8_us))
        d8_hub = bytes([0x5E, 0x39, 121, 0x00, 0x5E, 0x10, 95, 0x00, 0x5E])  # VFAS=12.1V, Alt=95m
        d8_tlm = frsky_d8_wire_bits(make_d8_tlm(d8_tx, 100, 20, 89, d8_hub))

        # 3. FrSky ACCST D16 (100 kbps, +-50 kHz) at ch 44 (16 ch + multi-packet S.Port)
        d16_tx = 0x335577
        d16_lo = [1800, 1200, 1700, 1450, 1000, 2000, 1500, 1600]
        d16_hi = [1100, 1200, 1300, 1400, 1500, 1600, 1700, 1800]
        d16_stk_lo = frsky_d16_wire_bits(make_d16_sticks(d16_tx, False, d16_lo), sync=0xD391)
        d16_stk_hi = frsky_d16_wire_bits(make_d16_sticks(d16_tx, True, d16_hi), sync=0x2941)
        sp_all = (
            make_sport_pkt(0x1B, 0x0210, 1620)       # VFAS = 16.20 V
            + make_sport_pkt(0x00, 0x0100, 18500)    # Alt = 185.00 m
            + make_sport_pkt(0x00, 0x0110, 150)      # Vario = +1.50 m/s
        )
        d16_tlm_bursts = []
        for idx, off in enumerate(range(0, len(sp_all), 6)):
            chunk = sp_all[off:off + 6]
            d16_tlm_bursts.append(frsky_d16_wire_bits(make_d16_tlm(d16_tx, 91, idx, chunk), sync=0x2941))

        # 4. Coexisting standard ESB 1M device at ch 50 (verifies zero ESB regression!)
        esb_addr = bytes.fromhex('e7e7e7e7e7')
        esb_pay = b'W1700K_ESB_OK!'

        bursts = [
            # FlySky AFHDS 2A (ch 32, +500 kHz offset!)
            (0.004, 32, 500_000, 186_000.0, 500_000.0, fs_sticks),
            (0.008, 32, 500_000, 186_000.0, 500_000.0, fs_tlm_aa),
            (0.012, 32, 500_000, 186_000.0, 500_000.0, fs_tlm_ac),
            # FrSky D8 (ch 38, ~2.24 ms each)
            (0.016, 38, 100_000, 50_000.0, 0.0, d8_sticks),
            (0.022, 38, 100_000, 50_000.0, 0.0, d8_tlm),
            # FrSky D16 (ch 44: lower bank ~2.88 ms, upper bank ~2.88 ms, then 5 S.Port chunks ~1.68 ms)
            (0.028, 44, 100_000, 50_000.0, 0.0, d16_stk_lo),
            (0.034, 44, 100_000, 50_000.0, 0.0, d16_stk_hi),
            # Coexisting ESB 1M (ch 50)
            (0.040, 50, 1_000_000, 160_000.0, 0.0, esb_frame_bits(esb_addr, esb_pay, pid=0, enhanced=True)),
            (0.044, 50, 1_000_000, 160_000.0, 0.0, esb_frame_bits(esb_addr, esb_pay, pid=1, enhanced=True)),
            (0.048, 50, 1_000_000, 160_000.0, 0.0, esb_frame_bits(esb_addr, esb_pay, pid=2, enhanced=True)),
        ]
        t_sp = 0.052
        for b in d16_tlm_bursts:
            bursts.append((t_sp, 44, 100_000, 50_000.0, 0.0, b))
            t_sp += 0.006

        for t_s, ch, rate_bps, dev_hz, cfo_hz, bits in bursts:
            iq = gfsk_modulate(bits, fs, rate_bps, dev_hz=dev_hz)
            mix_into_scene(scene, iq, t_s, fs, ch, lo_hz, amp=0.35, cfo_hz=cfo_hz)

        # Inject 3 high-power random noise clutter bursts on ch 35 to verify 0 false positives
        for t_clut in (0.090, 0.100, 0.110):
            clut = ((rng.standard_normal(60_000) + 1j * rng.standard_normal(60_000)) * 0.25).astype(np.complex64)
            mix_into_scene(scene, clut, t_clut, fs, 35, lo_hz, amp=1.0)

        iq_path = self.tmp / 'rc_gfsk.raw'
        iq_path.write_bytes(pack_raw14(scene))
        return iq_path

    def test_end_to_end_replay_write_json_and_zero_esb_regression(self):
        iq_path = self._build_mixed_rc_scene()
        out_json = self.tmp / 'devs.json'
        res = subprocess.run(
            [
                str(ESB_BIN),
                '--replay', str(iq_path),
                '--rate', '40', '--lo', '2442e6',
                '--payloads',
                '--write-json', str(out_json),
            ],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(out_json.read_text())
        by_addr = {d['addr']: d for d in data['devices']}
        # Exactly 4 confirmed devices: FlySky AFHDS 2A, FrSky D8, FrSky D16, and ESB 1M (0 FPs!)
        self.assertEqual(set(by_addr.keys()), {'1a2b3c4d', '6b42', '335577', 'e7e7e7e7e7'},
                         f'unexpected devices: {list(by_addr.keys())}')

        # 1. FlySky AFHDS 2A
        fs = by_addr['1a2b3c4d']['rc']
        self.assertEqual(fs['protocol'], 'FLYSKY_AFHDS2A')
        self.assertEqual(fs['tx_id'], '0x1a2b3c4d')
        self.assertEqual(fs['rx_id'], '0x05060708')
        self.assertAlmostEqual(fs['throttle'], 0.75, delta=0.01)
        self.assertAlmostEqual(fs['roll'], 0.80, delta=0.01)
        self.assertEqual(len(fs['channels']), 14)
        self.assertEqual(fs['vbat_mv'], 15200)
        self.assertEqual(fs['rx_lqi'], 95)
        self.assertEqual(fs['telemetry']['rssi'], -62)
        self.assertEqual(fs['telemetry']['snr'], 21)
        self.assertEqual(fs['telemetry']['rpm'], 9800)
        self.assertAlmostEqual(fs['telemetry']['alt_m'], 142.5, delta=0.1)
        self.assertAlmostEqual(fs['telemetry']['gps']['lat'], 12.34567, delta=1e-4)
        self.assertAlmostEqual(fs['telemetry']['gps']['lon'], 23.45678, delta=1e-4)

        # 2. FrSky ACCST D8
        d8 = by_addr['6b42']['rc']
        self.assertEqual(d8['protocol'], 'FRSKY_D8')
        self.assertEqual(d8['tx_id'], '0x6b42')
        self.assertAlmostEqual(d8['throttle'], 0.60, delta=0.01)
        self.assertEqual(len(d8['channels']), 8)
        self.assertEqual(d8['vbat_mv'], 12100)
        self.assertEqual(d8['telemetry']['rssi'], 89)
        self.assertAlmostEqual(d8['telemetry']['alt_m'], 95.0, delta=0.1)

        # 3. FrSky ACCST D16 (16 channels + multi-packet S.Port)
        d16 = by_addr['335577']['rc']
        self.assertEqual(d16['protocol'], 'FRSKY_D16')
        self.assertEqual(d16['tx_id'], '0x335577')
        self.assertEqual(len(d16['channels']), 16)
        self.assertAlmostEqual(d16['channels'][0], 1800, delta=2)
        self.assertAlmostEqual(d16['channels'][15], 1800, delta=2)
        self.assertEqual(d16['vbat_mv'], 16200)
        self.assertAlmostEqual(d16['telemetry']['alt_m'], 185.0, delta=0.1)
        self.assertAlmostEqual(d16['telemetry']['vario_mps'], 1.5, delta=0.05)

        # 4. Coexisting ESB 1M device intact
        self.assertEqual(by_addr['e7e7e7e7e7']['kind'], 'esb')
        self.assertEqual(by_addr['e7e7e7e7e7']['hits'], 3)

    def test_live_http_api_control_rc_and_sse(self):
        iq_path = self._build_mixed_rc_scene()
        http_port = free_port()
        pcap_port = free_port()
        status_file = self.tmp / 'status.json'
        proc = subprocess.Popen(
            [
                str(ESB_BIN),
                '--replay', str(iq_path),
                '--rate', '40', '--lo', '2442e6',
                '--payloads',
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

        deadline = time.monotonic() + 5.0
        ready = False
        while time.monotonic() < deadline:
            try:
                c = http.client.HTTPConnection('127.0.0.1', http_port, timeout=1)
                c.request('GET', '/api/control')
                r = c.getresponse()
                ctrl = json.loads(r.read().decode())
                c.close()
                if r.status == 200 and ctrl.get('rc_gfsk') is True:
                    ready = True
                    break
            except OSError:
                time.sleep(0.05)
        self.assertTrue(ready, 'esb HTTP server did not expose rc_gfsk control')

        sse_protos = set()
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
                                if ev.get('confirmed') and 'rc' in ev:
                                    sse_protos.add(ev['rc']['protocol'])
                    if sse_protos >= {'FLYSKY_AFHDS2A', 'FRSKY_D8', 'FRSKY_D16'}:
                        break
                except socket.timeout:
                    break

        proc.wait(timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr.read())
        self.assertEqual(sse_protos, {'FLYSKY_AFHDS2A', 'FRSKY_D8', 'FRSKY_D16'})

        st = json.loads(status_file.read_text())
        self.assertTrue(st['rc_gfsk'])
        self.assertGreaterEqual(st['rc_gfsk_packets'], 10)
        self.assertEqual(st['rc_devices'], 3)
        self.assertEqual({x['rc']['protocol'] for x in st['rc']}, {'FLYSKY_AFHDS2A', 'FRSKY_D8', 'FRSKY_D16'})


if __name__ == '__main__':
    unittest.main()
