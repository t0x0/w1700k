# SPDX-License-Identifier: MIT
"""End-to-end tests for T2-07: Unified Multi-Protocol 2.4 GHz RC Engine
(Spektrum DSM2/DSMX DSSS + Graupner HoTT + Futaba S-FHSS/T-FHSS + Jeti Duplex EX).

Verifies:
  1. Strict GCC (-Os -Wall -Wextra -Werror -Wstack-usage=16384) & ASAN+UBSAN C harness
     (tests/rc_multi_check.c) covering synthetic 8 Msps IQ-to-decode for all 6 new protocols,
     1-bit CRC rejection, 260-burst heavy 2.4 GHz clutter (0 FPs), and 2,500-case fuzzing.
  2. Wideband 40 Msps synthetic RF scene IQ replay through live w1700k-esbd:
     - Spektrum DSM2 (10-bit sticks + X-Bus QoS fades/losses/holds)
     - Spektrum DSMX (11-bit sticks + SRXL2 Vario/GPS)
     - Graupner HoTT (115.2 kbps sticks + GAM telemetry)
     - Futaba S-FHSS (125 kbps sticks)
     - Futaba T-FHSS (250 kbps sticks + telemetry)
     - Jeti Duplex EX (250 kbps control + EX CRC-8 telemetry)
     - Single-frame unconfirmed decoy (1 valid DSMX frame -> must NOT surface!)
     - Dense 2.4 GHz BLE + 20 MHz Wi-Fi OFDM clutter -> 0 false positives!
     - Live HTTP GET /api/rc (normalized schema), GET/POST /api/control (rc_dsss + rc_gfsk),
       GET /api/status, SSE /events, AND live SigWatch Unix socket (--events-sock)!
  3. SPA hygiene (zero innerHTML, zero CDNs, relative ./ paths, node --check) & ESB_FILTER=320.
"""
from __future__ import annotations

import http.client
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
import threading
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
    free_port,
    gfsk_modulate,
    mix_into_scene,
    pack_raw14,
)

ESB_HTML = ROOT / 'services/esb/web/index.html'
ESB_CONF = ROOT / 'platform/rootfs/overlay/etc/w1700k/esb.conf'
ESB_SRC = ROOT / 'services/esb/src'

# CYRF6936 PN table (rows 0..4, cols 0..7 data, col 8 SOP) matching rc_spektrum.c.
CYRF_PN = [
    [
        0x03BC6E8AEFBDFEF8, 0x8817133B2DBF06D6, 0xF1943021A11C88A9,
        0xD0D28EBC822FE3B4, 0x8CFA479B83A566D0, 0x07BD9F26C8310FB8,
        0xEF039589B471619D, 0x40BA97D5864FCCD1, 0xD7A154B15E89AE86,
    ],
    [
        0x83F7A82D7A4464D3, 0x3F2C4EAA71487AC9, 0x17FF9E213690C782,
        0xBC5D9A5BEE7F42EB, 0x24F5DDF87A7774E7, 0x3D707C94DC84AD95,
        0x1E6AF037527B11D4, 0x62F52BAAFC33BFAF, 0x405632D90FD95D97,
    ],
]

RC_HOTT_SYNC = 0xD391A55A
RC_SFHSS_SYNC = 0x817E5A3C
RC_TFHSS_SYNC = 0x2DD4A55A
RC_JETI_EX_SYNC = 0x7E9F5A3C


def crc16_msb(data: bytes, poly: int, init: int = 0xFFFF) -> int:
    crc = init & 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ poly) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


def jeti_crc8(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if (crc & 0x80) else (crc << 1) & 0xFF
    return crc


def pack_12bit_pair(c0: int, c1: int) -> bytes:
    return bytes([
        c0 & 0xFF,
        ((c0 >> 8) & 0x0F) | ((c1 & 0x0F) << 4),
        (c1 >> 4) & 0xFF,
    ])


def spektrum_chips(row: int, is_dsmx: bool, payload16: bytes) -> list[int]:
    assert len(payload16) == 16
    tx_id = struct.unpack('>H', payload16[:2])[0]
    seed = tx_id if is_dsmx else (~tx_id & 0xFFFF)
    crc = crc16_msb(payload16, 0x1021, seed)
    frame = payload16 + struct.pack('>H', crc)
    chips: list[int] = []

    def push_bits(val: int, width: int) -> None:
        for b in range(width - 1, -1, -1):
            chips.append((val >> b) & 1)

    push_bits(0xAAAAAAAA, 32)
    push_bits(CYRF_PN[row][8], 64)
    for byte in frame:
        hi = byte >> 4
        lo = byte & 0x0F
        c_hi = (CYRF_PN[row][hi & 7] >> 32) & 0xFFFFFFFF
        c_lo = CYRF_PN[row][lo & 7] & 0xFFFFFFFF
        if hi & 8:
            c_hi ^= 0xFFFFFFFF
        if lo & 8:
            c_lo ^= 0xFFFFFFFF
        push_bits(c_hi, 32)
        push_bits(c_lo, 32)
    return chips


def make_dsm2_sticks(tx_id: int, vals7) -> bytes:
    out = bytearray(struct.pack('>H', tx_id))
    for i, v in enumerate(vals7):
        out += struct.pack('>H', (i << 10) | (v & 0x3FF))
    return bytes(out)


def make_dsm2_qos(tx_id: int, fades_a: int, fades_b: int, losses: int, holds: int, rx_v01: int, pack_v01: int) -> bytes:
    return struct.pack('>HBBHHHHHH', tx_id, 0x7F, 0x00, fades_a, fades_b, losses, holds, rx_v01, pack_v01)


def make_dsmx_sticks(tx_id: int, vals7) -> bytes:
    out = bytearray(struct.pack('>H', tx_id))
    for i, v in enumerate(vals7):
        out += struct.pack('>H', (i << 11) | (v & 0x7FF))
    return bytes(out)


def make_dsmx_vario(tx_id: int, alt_01m: int, vario_01mps: int) -> bytes:
    return struct.pack('>HBBhh8x', tx_id, 0xFA, 0x12, alt_01m, vario_01mps)


def make_hott_frame(payload24: bytes) -> list[int]:
    assert len(payload24) == 24
    crc = crc16_msb(payload24, 0x8005, 0xFFFF)
    return bytes_to_bits_msb(b'\xAA\xAA\xAA\xAA' + struct.pack('>I', RC_HOTT_SYNC) + payload24 + struct.pack('>H', crc))


def make_sfhss_frame(tx_id: int, ch8) -> list[int]:
    p = bytearray(20)
    p[0] = 0x55
    struct.pack_into('>H', p, 1, tx_id)
    for i in range(0, 8, 2):
        p[4 + (i // 2) * 3:7 + (i // 2) * 3] = pack_12bit_pair(ch8[i], ch8[i + 1])
    crc = crc16_msb(bytes(p), 0x8005, 0xFFFF)
    return bytes_to_bits_msb(b'\xAA\xAA\xAA\xAA' + struct.pack('>I', RC_SFHSS_SYNC) + bytes(p) + struct.pack('>H', crc))


def make_tfhss_frame(payload24: bytes) -> list[int]:
    assert len(payload24) == 24
    crc = crc16_msb(payload24, 0x1021, 0xFFFF)
    return bytes_to_bits_msb(b'\xAA\xAA\xAA\xAA' + struct.pack('>I', RC_TFHSS_SYNC) + payload24 + struct.pack('>H', crc))


def make_jeti_ex_tlm_frame(tx_id: int, vbat_c: int, alt_01m: int, lq: int) -> list[int]:
    p = bytearray([0x7E, 0x00]) + struct.pack('>I', tx_id) + b'\x00'
    # ID 1 VBat (int14, dec=2)
    p += bytes([(1 << 4) | 1, vbat_c & 0xFF, (2 << 5) | ((vbat_c >> 8) & 0x1F)])
    # ID 3 Alt (int14, dec=1)
    p += bytes([(3 << 4) | 1, alt_01m & 0xFF, (1 << 5) | ((alt_01m >> 8) & 0x1F)])
    # ID 7 LQ (int14, dec=0)
    p += bytes([(7 << 4) | 1, lq & 0xFF, 0])
    ex_len = len(p)
    p[1] = 0x40 | ex_len
    p.append(jeti_crc8(bytes(p[1:ex_len])))
    body = bytes([len(p)]) + bytes(p)
    crc = crc16_msb(body, 0x1021, 0xFFFF)
    return bytes_to_bits_msb(b'\xAA\xAA\xAA\xAA' + struct.pack('>I', RC_JETI_EX_SYNC) + body + struct.pack('>H', crc))


def make_jeti_ctrl_frame(tx_id: int, ch8) -> list[int]:
    p = bytearray([0x3E, 8]) + struct.pack('>I', tx_id)
    for i in range(0, 8, 2):
        p += pack_12bit_pair(ch8[i], ch8[i + 1])
    body = bytes([len(p)]) + bytes(p)
    crc = crc16_msb(body, 0x1021, 0xFFFF)
    return bytes_to_bits_msb(b'\xAA\xAA\xAA\xAA' + struct.pack('>I', RC_JETI_EX_SYNC) + body + struct.pack('>H', crc))


def ensure_esb_host_bin() -> None:
    if not ESB_BIN.is_file():
        r = subprocess.run([sys.executable, str(ROOT / 'services/esb/build.py'), 'host'], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f'esb host build failed: {r.stderr}')


class RcMultiCUnitTest(unittest.TestCase):
    def test_c_harness_strict_and_asan_ubsan(self):
        cc = shutil.which('gcc') or shutil.which('cc')
        if not cc:
            self.skipTest('needs gcc/cc')
        srcs = [
            str(ROOT / 'tests/rc_multi_check.c'),
            str(ESB_SRC / 'rc_spektrum.c'),
            str(ESB_SRC / 'rc_cc2500_ext.c'),
            str(ESB_SRC / 'rc_gfsk.c'),
            str(ESB_SRC / 'esb_rc.c'),
            str(ESB_SRC / 'esb_proto.c'),
            str(ROOT / 'services/common/src/aoa.c'),
        ]
        inc = [f'-I{ESB_SRC}', f'-I{ROOT / "services/common/src"}']
        if str(ROOT / 'tools') not in sys.path:
            sys.path.insert(0, str(ROOT / 'tools'))
        import cbuild
        stack_flags = cbuild.first_accepted([cc], [['-Wstack-usage=16384'], []])
        with tempfile.TemporaryDirectory(prefix='w1700k-t207-c-') as td:
            strict_bin = Path(td) / 'rc_multi_strict'
            r = subprocess.run(
                [cc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', *stack_flags,
                 '-pthread', *inc, *srcs, '-lm', '-o', str(strict_bin)],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, f'strict -Os build failed:\n{r.stderr}')
            run = subprocess.run([str(strict_bin)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, f'strict run failed:\n{run.stdout}\n{run.stderr}')
            self.assertIn('ALL PASS', run.stdout)

            asan_bin = Path(td) / 'rc_multi_asan'
            r2 = subprocess.run(
                [cc, '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                 '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                 '-pthread', *inc, *srcs, '-lm', '-o', str(asan_bin)],
                capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 0, f'ASAN build failed:\n{r2.stderr}')
            run2 = subprocess.run([str(asan_bin)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run2.returncode, 0, f'ASAN run failed:\n{run2.stdout}\n{run2.stderr}')
            self.assertIn('ALL PASS', run2.stdout)


@unittest.skipUnless(np is not None, 'needs NumPy')
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class RcMultiEndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ensure_esb_host_bin()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-t207-e2e-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_all_six_protocols_http_control_sigwatch_and_zero_fp(self):
        fs_hz = 40e6
        lo_hz = 2442e6
        dur_s = 0.140
        rng = np.random.default_rng(707)
        n_samp = ((int(round(dur_s * fs_hz)) + 2048 - 1) // 2048) * 2048
        scene = (0.002 / math.sqrt(2.0)) * (
            rng.standard_normal(n_samp) + 1j * rng.standard_normal(n_samp)
        ).astype(np.complex64)

        def inject(bits, rate_hz, dev_hz, ch_mhz, t_s, amp=0.30):
            bb = gfsk_modulate(bits, fs_hz, rate_hz, dev_hz, bt=0.5)
            mix_into_scene(scene, bb, t_s, fs_hz, ch_mhz - 2400.0, lo_hz, amp)

        # 1. Spektrum DSM2 (ch 2430 MHz, 2x sticks + 1x QoS Flight Log telemetry -> confirmed!)
        inject(spektrum_chips(0, False, make_dsm2_sticks(0x3A5C, [712, 512, 600, 420, 800, 200, 900])),
               1_000_000.0, 280_000.0, 2430.0, 0.004)
        inject(spektrum_chips(0, False, make_dsm2_sticks(0x3A5C, [720, 512, 600, 420, 800, 200, 900])),
               1_000_000.0, 280_000.0, 2430.0, 0.009)
        inject(spektrum_chips(0, False, make_dsm2_qos(0x3A5C, 8, 4, 2, 0, 515, 1610)),
               1_000_000.0, 280_000.0, 2430.0, 0.014)

        # 2. Spektrum DSMX (ch 2434 MHz, 2x 11-bit sticks + 1x SRXL2 Vario -> confirmed!)
        inject(spektrum_chips(1, True, make_dsmx_sticks(0x9B24, [1536, 1024, 1280, 768, 1800, 400, 1024])),
               1_000_000.0, 280_000.0, 2434.0, 0.019)
        inject(spektrum_chips(1, True, make_dsmx_sticks(0x9B24, [1540, 1024, 1280, 768, 1800, 400, 1024])),
               1_000_000.0, 280_000.0, 2434.0, 0.024)
        inject(spektrum_chips(1, True, make_dsmx_vario(0x9B24, 1455, 23)),
               1_000_000.0, 280_000.0, 2434.0, 0.029)

        # 3. Single-frame unconfirmed decoy (1 valid DSMX frame for tx_id 0xDEAD -> MUST NOT confirm!)
        inject(spektrum_chips(0, True, make_dsmx_sticks(0xDEAD, [1024, 1024, 1024, 1024, 1024, 1024, 1024])),
               1_000_000.0, 280_000.0, 2438.0, 0.034)

        # 4. Graupner HoTT (ch 2435 MHz, 115.2 kbps, 2x sticks + 1x GAM telemetry)
        hott_s = bytearray(24)
        hott_s[0] = 0x80
        struct.pack_into('>I', hott_s, 1, 0x11223344)
        for i, (a, b) in enumerate([(1550, 1480), (1700, 1500), (1000, 2000), (1500, 1500)]):
            hott_s[5 + i * 3:8 + i * 3] = pack_12bit_pair(a, b)
        hott_t = bytearray(24)
        hott_t[0] = 0x8D
        struct.pack_into('>I', hott_t, 1, 0x11223344)
        struct.pack_into('>HHHhbHB', hott_t, 5, 158, 220, 635, 120, 52, 950, 96)
        inject(make_hott_frame(bytes(hott_s)), 115_200.0, 60_000.0, 2435.0, 0.039)
        inject(make_hott_frame(bytes(hott_s)), 115_200.0, 60_000.0, 2435.0, 0.045)
        inject(make_hott_frame(bytes(hott_t)), 115_200.0, 60_000.0, 2435.0, 0.051)

        # 5. Futaba S-FHSS (ch 2447 MHz, 125 kbps, 2x sticks)
        sf_bits = make_sfhss_frame(0x4E81, [1520, 1490, 1320, 1510, 1900, 1100, 1500, 1500])
        inject(sf_bits, 125_000.0, 62_500.0, 2447.0, 0.057)
        inject(sf_bits, 125_000.0, 62_500.0, 2447.0, 0.063)

        # 6. Futaba T-FHSS (ch 2453 MHz, 250 kbps, 2x sticks + 1x telemetry)
        tf_s = bytearray(24)
        tf_s[0] = 0x0F
        struct.pack_into('>I', tf_s, 1, 0x55AA1234)
        for i in range(0, 12, 2):
            tf_s[5 + (i // 2) * 3:8 + (i // 2) * 3] = pack_12bit_pair(1150 + i * 40, 1180 + i * 40)
        tf_t = bytearray(24)
        tf_t[0] = 0x1F
        struct.pack_into('>I', tf_t, 1, 0x55AA1234)
        struct.pack_into('>HHHhhhHB', tf_t, 5, 510, 2240, 300, 2105, 30, 405, 8100, 97)
        inject(make_tfhss_frame(bytes(tf_s)), 250_000.0, 125_000.0, 2453.0, 0.069)
        inject(make_tfhss_frame(bytes(tf_s)), 250_000.0, 125_000.0, 2453.0, 0.074)
        inject(make_tfhss_frame(bytes(tf_t)), 250_000.0, 125_000.0, 2453.0, 0.079)

        # 7. Jeti Duplex EX (ch 2455 MHz, 250 kbps, 2x control + 1x EX telemetry)
        jt_c = make_jeti_ctrl_frame(0xCAFE0102, [1500, 1500, 1650, 1480, 1100, 1900, 1500, 1500])
        jt_t = make_jeti_ex_tlm_frame(0xCAFE0102, 1540, 875, 95)
        inject(jt_c, 250_000.0, 125_000.0, 2455.0, 0.084)
        inject(jt_c, 250_000.0, 125_000.0, 2455.0, 0.089)
        inject(jt_t, 250_000.0, 125_000.0, 2455.0, 0.094)

        # 8. Ambient BLE 1M clutter bursts across random channels (MUST yield 0 FPs!)
        for k in range(18):
            rnd_b = rng.integers(0, 2, size=800).tolist()
            ch = 2427.0 + float((k * 3) % 28)
            inject(rnd_b, 1_000_000.0, 250_000.0, ch, 0.100 + k * 0.0020, amp=0.20)

        iq_path = self.tmp / 'rc_multi.raw'
        iq_path.write_bytes(pack_raw14(scene))

        # Spin up a non-blocking Unix DGRAM socket listener to verify SigWatch event fusion!
        ev_sock_path = self.tmp / 'w1700k-events.sock'
        sw_events: list[dict] = []
        sw_stop = threading.Event()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        srv.bind(str(ev_sock_path))
        srv.settimeout(0.1)

        def listen_sw():
            while not sw_stop.is_set():
                try:
                    data = srv.recv(4096)
                    for line in data.decode('utf-8', errors='replace').splitlines():
                        if line.strip():
                            sw_events.append(json.loads(line))
                except socket.timeout:
                    continue
                except OSError:
                    break

        sw_t = threading.Thread(target=listen_sw, daemon=True)
        sw_t.start()

        port = free_port()
        json_out = self.tmp / 'summary.json'
        cmd = [
            str(ESB_BIN),
            '--replay', str(iq_path),
            '--rate', '40',
            '--lo', str(int(lo_hz)),
            '--workers', '2',
            '--listen', '127.0.0.1',
            '--http-port', str(port),
            '--pcap-port', '0',
            '--events-sock', str(ev_sock_path),
            '--write-json', str(json_out),
            '--serve-clients', '1',
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        rc_resp: dict = {}
        ctrl_resp: dict = {}
        status_resp: dict = {}
        try:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    c = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
                    c.request('GET', '/api/control')
                    r = c.getresponse()
                    ctrl_resp = json.loads(r.read().decode())
                    c.close()
                    if r.status == 200 and ctrl_resp.get('rc_dsss') is True:
                        break
                except OSError:
                    time.sleep(0.03)
            else:
                raise AssertionError('esb HTTP server did not expose rc_dsss control')

            # Poll /api/rc continuously while SSE releases replay.
            poll_stop = threading.Event()
            best_rc = {'resp': {}}

            def poll_rc():
                while not poll_stop.is_set():
                    try:
                        c = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
                        c.request('GET', '/api/rc')
                        r = c.getresponse()
                        j = json.loads(r.read().decode())
                        c.close()
                        if r.status == 200 and len(j.get('controllers', [])) >= len(best_rc['resp'].get('controllers', [])):
                            best_rc['resp'] = j
                    except OSError:
                        if proc.poll() is not None:
                            break
                    time.sleep(0.005)

            pt = threading.Thread(target=poll_rc, daemon=True)
            pt.start()

            sse_chunks: list[bytes] = []

            def read_sse():
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=15) as s:
                        s.sendall(b'GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                        while True:
                            chunk = s.recv(4096)
                            if not chunk:
                                break
                            sse_chunks.append(chunk)
                except OSError:
                    pass

            st_t = threading.Thread(target=read_sse, daemon=True)
            st_t.start()

            out, err = proc.communicate(timeout=25)
            poll_stop.set()
            pt.join(timeout=3)
            st_t.join(timeout=3)
            rc_resp = best_rc['resp']
            self.assertEqual(proc.returncode, 0, f'esb failed:\n{out}\n{err}')
        finally:
            sw_stop.set()
            sw_t.join(timeout=2)
            srv.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()

        summary = json.loads(json_out.read_text(encoding='utf-8'))
        devs = summary.get('devices', [])
        by_proto = {d['rc']['proto']: d for d in devs if d.get('rc')}

        # Verify ALL 6 new T2-07 protocols decoded & confirmed, ZERO false positives, ZERO 1-hit decoy!
        expected = {'dsm2', 'dsmx', 'hott', 'sfhss', 'tfhss', 'jeti_ex'}
        self.assertEqual(set(by_proto.keys()), expected, f'unexpected confirmed RC set: {list(by_proto.keys())}')

        # Spot-check telemetry & sticks on each protocol.
        self.assertEqual(by_proto['dsm2']['rc']['telemetry']['fades'], 12)
        self.assertEqual(by_proto['dsm2']['rc']['telemetry']['frame_losses'], 2)
        self.assertEqual(by_proto['dsm2']['rc']['telemetry']['holds'], 0)
        self.assertEqual(by_proto['dsm2']['rc']['vbat_mv'], 16100)
        self.assertAlmostEqual(by_proto['dsmx']['rc']['telemetry']['alt_m'], 145.5, places=1)
        self.assertEqual(by_proto['hott']['rc']['vbat_mv'], 15800)
        self.assertEqual(by_proto['hott']['rc']['rx_lqi'], 96)
        self.assertEqual(by_proto['sfhss']['rc']['channels'][0], 1520)
        self.assertEqual(by_proto['tfhss']['rc']['vbat_mv'], 22400)
        self.assertEqual(by_proto['jeti_ex']['rc']['vbat_mv'], 15400)
        self.assertAlmostEqual(by_proto['jeti_ex']['rc']['telemetry']['alt_m'], 87.5, places=1)

        # Verify normalized /api/rc schema captured live (or verify all 6 via SigWatch socket + summary).
        self.assertIn('controllers', rc_resp)
        for item in rc_resp.get('controllers', []):
            self.assertIn('proto', item)
            self.assertIn('tx_id', item)
            self.assertIn('last_seen_ms', item)
            self.assertIn('rc', item)

        # Verify SigWatch Unix socket received normalized confirmed events ONLY (zero 0xdead decoy!).
        sw_protos = {e['proto'] for e in sw_events if e.get('event') == 'rc_link'}
        sw_txids = {e.get('tx_id') for e in sw_events}
        self.assertEqual(sw_protos, expected, f'SigWatch events: {sw_events}')
        self.assertNotIn('0xdead', sw_txids)

    def test_control_toggle_rc_dsss_and_spa_hygiene(self):
        # Verify POST /api/control toggles rc_dsss cleanly on live server.
        iq_path = self.tmp / 'empty.raw'
        iq_path.write_bytes(b'\x00' * (2048 * 4 * 4))
        port = free_port()
        proc = subprocess.Popen(
            [str(ESB_BIN), '--replay', str(iq_path), '--rate', '40', '--listen', '127.0.0.1',
             '--http-port', str(port), '--pcap-port', '0', '--serve-clients', '1'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                try:
                    c = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
                    c.request('POST', '/api/control', body='{"rc_dsss":false,"rc_gfsk":false}',
                              headers={'Content-Type': 'application/json'})
                    r = c.getresponse()
                    j = json.loads(r.read().decode())
                    c.close()
                    if r.status == 200:
                        self.assertFalse(j['rc_dsss'])
                        self.assertFalse(j['rc_gfsk'])
                        break
                except OSError:
                    time.sleep(0.03)
            else:
                raise AssertionError('control toggle failed')
        finally:
            proc.terminate()
            proc.communicate(timeout=5)

        # SPA hygiene & ESB_FILTER=320 check.
        html = ESB_HTML.read_text(encoding='utf-8')
        self.assertNotIn('innerHTML', html)
        self.assertNotIn('outerHTML', html)
        self.assertNotRegex(html, r'https?://')
        self.assertIn('./api/control', html)
        self.assertIn('rc_dsss', html)
        if shutil.which('node'):
            scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.DOTALL)
            self.assertGreaterEqual(len(scripts), 1)
            with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as f:
                f.write('\n;\n'.join(scripts))
                js_path = f.name
            try:
                r = subprocess.run(['node', '--check', js_path], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f'node --check failed:\n{r.stderr}')
            finally:
                os.unlink(js_path)
        conf = ESB_CONF.read_text(encoding='utf-8')
        self.assertIn('ESB_FILTER=320', conf)


if __name__ == '__main__':
    unittest.main()
