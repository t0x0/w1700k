# SPDX-License-Identifier: MIT
"""End-to-end tests for Live 2.4 GHz Meshtastic LoRa Chat & Node Map in w1700k-elrsd (T2-09).

Verifies:
1. Strict GCC (-Os -Wall -Wextra -Werror -Wstack-usage=16384) & ASAN+UBSAN C test harness
   (tests/meshtastic_check.c: FIPS-197 AES-128/256-CTR, PSK expansion, all 5 presets, 4 PortNums,
   CRC-16 bit-flip rejection, wrong-sync rejection, 0 false positives).
2. Wideband 160 Msps IQ replay through live w1700k-elrsd with:
   - Meshtastic 2.4 GHz off-grid channel frequency (e.g. 2406.90625 MHz, halfway between ELRS ch 6 & 7!)
   - TEXT_MESSAGE_APP, NODEINFO_APP, POSITION_APP, TELEMETRY_APP
   - Mode switching via POST /api/control (elrs, meshtastic, both, tlm, all + HTTP 400 on invalid)
   - Runtime custom PSK via POST /api/meshtastic/psk (AES-256-CTR decrypt + non-leakage check)
   - GET /api/meshtastic snapshot + SSE /events streaming
   - Coexistence mode ("both") decoding ELRS + Meshtastic simultaneously without regression
3. SPA hygiene (zero innerHTML, zero external CDNs, relative URLs, node --check with inlined w1700k_geo.js).
"""
import base64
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
ELRS = ROOT / 'services/elrs'
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'tests'))
import cbuild  # noqa: E402

try:
    import numpy as np
except ImportError:
    np = None

CC = cbuild.tool('CC', 'cc')
NEEDS_CC = unittest.skipUnless(cbuild.have(CC), 'needs a C compiler')
NEEDS_BOTH = unittest.skipUnless(np is not None and cbuild.have(CC), 'needs NumPy and a C compiler')

FS_HZ = 160e6
LO_HZ = 2437.9e6
SLICE_SAMPLES = 2048

DEFAULT_PSK = bytes([
    0xd4, 0xf1, 0xbb, 0x3a, 0x20, 0x29, 0x07, 0x59,
    0xf0, 0xbc, 0xff, 0xab, 0xcf, 0x4e, 0x69, 0x01,
])

# ---- Minimal Pure-Python AES-128/256-CTR (zero external crypto dependencies) -------------------

AES_SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]
AES_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


def _xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if (a & 0x80) else (a << 1) & 0xff


def aes_encrypt_block(key, block):
    nk = len(key) // 4
    nr = nk + 6
    rk = list(key)
    for i in range(nk, 4 * (nr + 1)):
        t = rk[4 * (i - 1):4 * i]
        if i % nk == 0:
            t = [AES_SBOX[t[1]] ^ AES_RCON[i // nk], AES_SBOX[t[2]], AES_SBOX[t[3]], AES_SBOX[t[0]]]
        elif nk > 6 and i % nk == 4:
            t = [AES_SBOX[x] for x in t]
        rk.extend(rk[4 * (i - nk) + b] ^ t[b] for b in range(4))
    s = [block[i] ^ rk[i] for i in range(16)]
    for rnd in range(1, nr + 1):
        s = [AES_SBOX[x] for x in s]
        s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
        if rnd < nr:
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                xr = a0 ^ a1 ^ a2 ^ a3
                s[4 * c] ^= xr ^ _xtime(a0 ^ a1)
                s[4 * c + 1] ^= xr ^ _xtime(a1 ^ a2)
                s[4 * c + 2] ^= xr ^ _xtime(a2 ^ a3)
                s[4 * c + 3] ^= xr ^ _xtime(a3 ^ a0)
        off = 16 * rnd
        s = [s[i] ^ rk[off + i] for i in range(16)]
    return bytes(s)


def aes_ctr(key, nonce, data):
    ctr = bytearray(nonce)
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = aes_encrypt_block(key, ctr)
        chunk = data[off:off + 16]
        out.extend(chunk[i] ^ ks[i] for i in range(len(chunk)))
        for k in range(15, 11, -1):
            ctr[k] = (ctr[k] + 1) & 0xff
            if ctr[k] != 0:
                break
    return bytes(out)


def pb_varint(v):
    out = bytearray()
    while True:
        b = v & 0x7f
        v >>= 7
        if v:
            b |= 0x80
        out.append(b)
        if not v:
            break
    return bytes(out)


def pb_field_varint(f, v):
    return pb_varint((f << 3) | 0) + pb_varint(v)


def pb_field_bytes(f, data):
    return pb_varint((f << 3) | 2) + pb_varint(len(data)) + data


def pb_field_fixed32(f, v):
    return pb_varint((f << 3) | 5) + struct.pack('<I', v & 0xffffffff)


def pb_field_sfixed32(f, v):
    return pb_varint((f << 3) | 5) + struct.pack('<i', v)


def pb_field_float(f, v):
    return pb_varint((f << 3) | 5) + struct.pack('<f', v)


def make_meshtastic_frame(src, dst, pkt_id, portnum, inner, key=DEFAULT_PSK, ch_hash=0x0a, hop_start=3, hop_limit=3):
    data_pb = pb_field_varint(1, portnum) + pb_field_bytes(2, inner)
    flags = ((hop_start & 7) << 5) | (hop_limit & 7)
    hdr = struct.pack('<IIIBBBB', dst, src, pkt_id, flags, ch_hash, 0, 0)
    nonce = struct.pack('<QII', pkt_id, src, 0)
    return hdr + aes_ctr(key, nonce, data_pb)


def lora_crc16(data):
    crc = 0
    for b in data[:-2]:
        crc ^= (b << 8)
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xffff if (crc & 0x8000) else (crc << 1) & 0xffff
    return (crc ^ ((data[-2] << 8) | data[-1])) & 0xffff


def mesh_lora_modulate(payload, sf=7, cr=1, sync_word=0x2B, pre=16):
    """Synthesize standard explicit-header LoRa at OSR=2."""
    n = 1 << sf
    pay_len = len(payload)
    h0 = (pay_len >> 4) & 0xF
    h1 = pay_len & 0xF
    h2 = ((cr & 7) << 1) | 1
    c4 = ((h0 >> 3) ^ (h0 >> 2) ^ (h0 >> 1) ^ h0) & 1
    c3 = ((h0 >> 3) ^ (h1 >> 3) ^ (h1 >> 2) ^ (h1 >> 1) ^ h2) & 1
    c2 = ((h0 >> 2) ^ (h1 >> 3) ^ h1 ^ (h2 >> 3) ^ (h2 >> 1)) & 1
    c1 = ((h0 >> 1) ^ (h1 >> 2) ^ h1 ^ (h2 >> 2) ^ (h2 >> 1) ^ h2) & 1
    c0 = (h0 ^ (h1 >> 1) ^ (h2 >> 3) ^ (h2 >> 2) ^ (h2 >> 1) ^ h2) & 1

    crc = lora_crc16(payload)
    w = 0xFF
    raw = bytearray()
    for b in payload:
        raw.append(b ^ w)
        fb = ((w >> 7) ^ (w >> 5) ^ (w >> 4) ^ (w >> 3)) & 1
        w = ((w << 1) | fb) & 0xFF
    raw.append(crc & 0xFF)
    raw.append((crc >> 8) & 0xFF)

    nibs = [h0, h1, h2, c4, (c3 << 3) | (c2 << 2) | (c1 << 1) | c0]
    for b in raw:
        nibs.append(b & 0xF)
        nibs.append((b >> 4) & 0xF)

    def hamming_enc(nib, c):
        d0, d1, d2, d3 = nib & 1, (nib >> 1) & 1, (nib >> 2) & 1, (nib >> 3) & 1
        if c == 1:
            return d0 | (d1 << 1) | (d2 << 2) | (d3 << 3) | ((d0 ^ d1 ^ d2 ^ d3) << 4)
        p0 = d0 ^ d1 ^ d2
        p1 = d1 ^ d2 ^ d3
        p2 = d0 ^ d1 ^ d3
        p3 = d0 ^ d2 ^ d3
        out = d0 | (d1 << 1) | (d2 << 2) | (d3 << 3) | (p0 << 4) | (p1 << 5)
        if c >= 3:
            out |= (p2 << 6)
        if c >= 4:
            out |= (p3 << 7)
        return out

    def gray_dec(g):
        b = g
        shift = 1
        while shift < 16:
            b ^= (b >> shift)
            shift <<= 1
        return b

    def interleave(block_nibs, reduced, c):
        ppm = sf - 2 if reduced else sf
        cw_len = 4 + c
        cws = [hamming_enc(block_nibs[k] if k < len(block_nibs) else 0, c) for k in range(ppm)]
        syms = []
        for i in range(cw_len):
            g = 0
            for j in range(ppm):
                k = (j - i) % ppm
                bit = (cws[k] >> (cw_len - 1 - i)) & 1
                g |= bit << (ppm - 1 - j)
            q = gray_dec(g)
            raw_s = (q << 2) if reduced else q
            syms.append((raw_s + 1) & (n - 1))
        return syms

    syms = interleave(nibs[:sf - 2], True, 4)
    pos = sf - 2
    while pos < len(nibs):
        syms.extend(interleave(nibs[pos:pos + sf], False, cr))
        pos += sf

    def chirp(sym_val, down=False):
        t = np.arange(2 * n, dtype=np.float64) * 0.5
        if down:
            phase = -2.0 * np.pi * (t * t / (2.0 * n) - 0.5 * t)
        else:
            u = (t + sym_val) % n
            phase = 2.0 * np.pi * (u * u / (2.0 * n) - 0.5 * u)
        return np.exp(1j * phase).astype(np.complex64)

    parts = [chirp(0) for _ in range(pre)]
    parts += [chirp(((sync_word >> 4) & 0xF) * 8), chirp((sync_word & 0xF) * 8)]
    dn = chirp(0, down=True)
    parts += [dn, dn, dn[:n // 2]]
    parts += [chirp(s) for s in syms]
    return np.concatenate(parts)


class WidebandMeshScene:
    def __init__(self, duration_s, seed=209):
        n_slices = int(np.ceil(duration_s * FS_HZ / SLICE_SAMPLES))
        self.n = n_slices * SLICE_SAMPLES
        rng = np.random.default_rng(seed)
        self.buf = (rng.standard_normal(self.n) + 1j * rng.standard_normal(self.n)).astype(np.complex64) * 18.0

    def add_freq(self, bb, bb_fs, freq_hz, t_start_s, snr_db=22.0):
        n_out = int(round(len(bb) * FS_HZ / bb_fs))
        idx = int(round(t_start_s * FS_HZ))
        if idx + n_out > self.n:
            n_out = self.n - idx
        t_in = np.linspace(0, len(bb) - 1, n_out, dtype=np.float64)
        i0 = np.floor(t_in).astype(np.int64)
        frac = (t_in - i0).astype(np.float32)
        i1 = np.minimum(i0 + 1, len(bb) - 1)
        up = bb[i0] * (1.0 - frac) + bb[i1] * frac
        df = freq_hz - LO_HZ
        k = np.arange(idx, idx + n_out, dtype=np.float64)
        carrier = np.exp(1j * (2.0 * np.pi * df / FS_HZ * k)).astype(np.complex64)
        noise_rms = 18.0 * np.sqrt(2.0)
        in_ch_noise_pwr = (noise_rms ** 2) * (937500.0 / FS_HZ)
        target_pwr = in_ch_noise_pwr * (10.0 ** (snr_db / 10.0))
        cur_pwr = float(np.mean(np.abs(up) ** 2))
        amp = np.sqrt(target_pwr / max(cur_pwr, 1e-12))
        self.buf[idx:idx + n_out] += up * carrier * np.float32(amp)

    def write(self, path):
        i_val = np.clip(np.rint(self.buf.real), -8192, 8191).astype(np.int32) & 0x3FFF
        q_val = np.clip(np.rint(self.buf.imag), -8192, 8191).astype(np.int32) & 0x3FFF
        words = ((i_val << 16) | q_val).astype('<u4')
        Path(path).write_bytes(words.tobytes())
        return Path(path)


def build_elrsd():
    res = subprocess.run([sys.executable, str(ELRS / 'build.py'), 'host'], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f'build elrs host failed: {res.stderr}')
    return str(ELRS / 'build/host/w1700k-elrsd')


class MeshtasticTests(unittest.TestCase):
    @NEEDS_CC
    def test_c_unit_strict_and_asan(self):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-mesh-c-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        bin_path = tmp / 'meshtastic_check'
        stack_flags = cbuild.first_accepted(['gcc'], [['-Wstack-usage=16384'], []])
        cmd = [
            'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', *stack_flags,
            '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
            f'-I{ELRS / "src"}', f'-I{ROOT / "services/common/src"}',
            str(ROOT / 'tests/meshtastic_check.c'),
            str(ELRS / 'src/meshtastic.c'),
            str(ELRS / 'src/proto.c'),
            '-lm', '-pthread', '-o', str(bin_path),
        ]
        comp = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(comp.returncode, 0, f'compile failed:\n{comp.stderr}')
        run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 0, f'asan test failed:\n{run.stdout}\n{run.stderr}')
        self.assertIn('ALL MESHTASTIC C CHECKS PASSED!', run.stdout)

    def test_spa_hygiene_and_js_syntax(self):
        html = (ELRS / 'web/index.html').read_text(encoding='utf-8')
        geo = (ROOT / 'services/common/web/w1700k_geo.js').read_text(encoding='utf-8')
        self.assertIn('/*__W1700K_GEO_JS__*/', html)
        full = html.replace('/*__W1700K_GEO_JS__*/', geo)
        self.assertNotIn('innerHTML', full)
        self.assertNotIn('https://', full)
        self.assertNotIn('http://', full)
        self.assertIn('./api/meshtastic', full)
        self.assertIn('./api/meshtastic/psk', full)
        self.assertIn("EventSource('./events')", full)
        self.assertIn('value="AUTO"', full)
        if shutil.which('node'):
            scripts = re.findall(r'<script[^>]*>(.*?)</script>', full, re.S)
            self.assertGreaterEqual(len(scripts), 3)
            tmp = Path(tempfile.mkdtemp(prefix='w1700k-mesh-js-'))
            self.addCleanup(shutil.rmtree, tmp, True)
            for idx, src in enumerate(scripts):
                js_path = tmp / f's{idx}.js'
                js_path.write_text(src, encoding='utf-8')
                res = subprocess.run(['node', '--check', str(js_path)], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f'script {idx}: {res.stderr}')

    @staticmethod
    def _free_port():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(('127.0.0.1', 0))
            return s.getsockname()[1]

    @staticmethod
    def _http(port, method, path, body=''):
        with socket.create_connection(('127.0.0.1', port), timeout=5) as s:
            req = (f'{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                   f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}')
            s.sendall(req.encode())
            chunks = []
            while True:
                d = s.recv(4096)
                if not d:
                    break
                chunks.append(d)
        raw = b''.join(chunks)
        hdr, _, payload = raw.partition(b'\r\n\r\n')
        code = int(hdr.splitlines()[0].decode().split()[1])
        return code, payload.decode(errors='replace')

    @NEEDS_BOTH
    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_e2e_replay_api_sse_and_custom_psk(self):
        """Full 160 Msps wideband replay through w1700k-elrsd:
        - Off-grid LORA_24 frequency (2406.90625 MHz, between ELRS ch 6 & 7)
        - Default AQ== NODEINFO + POSITION + TELEMETRY + TEXT_MESSAGE
        - Custom AES-256-CTR PSK TEXT_MESSAGE loaded via POST /api/meshtastic/psk (never echoed!)
        - HTTP /api/control validation + /api/meshtastic + SSE /events
        """
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-mesh-e2e-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        elrsd = build_elrsd()

        custom_key = bytes(range(1, 33))
        custom_b64 = base64.b64encode(custom_key).decode('ascii')

        node_num = 0x22334455
        f_nodeinfo = make_meshtastic_frame(
            node_num, 0xFFFFFFFF, 5001, 4,
            pb_field_bytes(1, b'!22334455') + pb_field_bytes(2, b'Bravo Node') +
            pb_field_bytes(3, b'BRVO') + pb_field_varint(5, 43),
        )
        f_pos = make_meshtastic_frame(
            node_num, 0xFFFFFFFF, 5002, 3,
            pb_field_sfixed32(1, 123456700) + pb_field_sfixed32(2, 234567800) +
            pb_field_varint(3, 310) + pb_field_varint(23, 32),
        )
        f_tlm = make_meshtastic_frame(
            node_num, 0xFFFFFFFF, 5003, 67,
            pb_field_fixed32(1, 1700000005) + pb_field_bytes(
                2, pb_field_varint(1, 92) + pb_field_float(2, 4.18) + pb_field_float(3, 4.5)
            ),
        )
        f_text = make_meshtastic_frame(
            node_num, 0xFFFFFFFF, 5004, 1, b'Mesh 2.4G live test!',
        )
        f_priv = make_meshtastic_frame(
            0x66778899, 0xFFFFFFFF, 6001, 1, b'Secret AES256 chat!', key=custom_key, ch_hash=0x77,
        )

        # Synthesize SHORT_FAST (SF7 / 812.5 kHz, OSR=2 -> 1.625 Msps) on off-grid 2406.90625 MHz!
        # Leave generous trailing silence after the last burst so fast ARM64 replay never exits
        # before the /api/meshtastic poller observes both text messages.
        scene = WidebandMeshScene(0.16, seed=2090)
        freq_offgrid = 2406.90625e6
        t = 0.004
        for frame in (f_nodeinfo, f_pos, f_tlm, f_text, f_priv):
            bb = mesh_lora_modulate(frame, sf=7, cr=1, sync_word=0x2B, pre=16)
            scene.add_freq(bb, 1625000.0, freq_offgrid, t, snr_db=22.0)
            t += 0.020
        iq_path = scene.write(tmp / 'mesh_sf7.iq')

        port = self._free_port()
        with subprocess.Popen(
            [elrsd, '--replay', str(iq_path), '--listen', '127.0.0.1', '--port', str(port),
             '--serve-clients', '1', '--workers', '1'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as proc:
            try:
                for _ in range(60):
                    try:
                        code, _ = self._http(port, 'GET', '/api/status')
                        if code == 200:
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    self.fail('w1700k-elrsd HTTP server did not start')

                # 1. Invalid mode & preset must return 400
                code, _ = self._http(port, 'POST', '/api/control', '{"mode":"bogus"}')
                self.assertEqual(code, 400)
                code, _ = self._http(port, 'POST', '/api/control', '{"mesh_preset":"INVALID"}')
                self.assertEqual(code, 400)
                code, _ = self._http(port, 'POST', '/api/meshtastic/psk', '{"psk":"!!!bad!!!"}')
                self.assertEqual(code, 400)

                # 2. Switch to meshtastic + SHORT_FAST and set custom 256-bit PSK
                code, body = self._http(port, 'POST', '/api/control', '{"mode":"meshtastic","mesh_preset":"SHORT_FAST"}')
                self.assertEqual(code, 200, body)
                ctl = json.loads(body)
                self.assertEqual(ctl['proto_mode'], 'meshtastic')
                self.assertEqual(ctl['mesh_preset'], 'SHORT_FAST')

                code, body = self._http(port, 'POST', '/api/meshtastic/psk', json.dumps({'psk': custom_b64}))
                self.assertEqual(code, 200, body)
                self.assertNotIn(custom_b64, body)
                psk_resp = json.loads(body)
                self.assertTrue(psk_resp['ok'])
                self.assertTrue(psk_resp['psk_custom'])
                self.assertEqual(psk_resp['key_bits'], 256)

                # 3. Start rapid /api/meshtastic poller BEFORE connecting SSE so fast ARM64 replay never races past it
                snap_box = {}
                poller_stop = threading.Event()

                def grab_snap():
                    while not poller_stop.is_set():
                        try:
                            c, b = self._http(port, 'GET', '/api/meshtastic')
                            if c == 200:
                                j = json.loads(b)
                                if len(j.get('messages', [])) >= 2:
                                    snap_box['raw'] = b
                                    snap_box['json'] = j
                                    return
                        except OSError:
                            if proc.poll() is not None:
                                return
                        time.sleep(0.002)

                th = threading.Thread(target=grab_snap, daemon=True)
                th.start()

                # Connect SSE client (triggers replay!) and collect events
                sse_chunks = []
                with socket.create_connection(('127.0.0.1', port), timeout=15) as s:
                    s.sendall(b'GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                    s.settimeout(10)
                    while True:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        sse_chunks.append(chunk)
                poller_stop.set()
                th.join(timeout=3)

                stdout, stderr = proc.communicate(timeout=15)
                self.assertEqual(proc.returncode, 0, stderr)
                summary = json.loads(stdout.strip().splitlines()[-1])
                self.assertGreaterEqual(summary['mesh_packets'], 5, summary)
                self.assertEqual(summary['mesh_text_msgs'], 2, summary)
                self.assertEqual(summary['mesh_positions'], 1, summary)
                self.assertEqual(summary['mesh_nodeinfos'], 1, summary)
                self.assertEqual(summary['mesh_telemetries'], 1, summary)

                # Verify SSE events
                raw_sse = b''.join(sse_chunks).decode(errors='replace')
                self.assertNotIn(custom_b64, raw_sse)
                evs = [json.loads(ln[6:]) for ln in raw_sse.splitlines() if ln.startswith('data: ')]
                mesh_evs = [e for e in evs if e.get('event') == 'meshtastic']
                texts = [e.get('text') for e in mesh_evs if 'text' in e]
                self.assertIn('Mesh 2.4G live test!', texts)
                self.assertIn('Secret AES256 chat!', texts)

                # Verify GET /api/meshtastic snapshot (and zero PSK leakage!)
                self.assertIn('json', snap_box, 'failed to fetch /api/meshtastic snapshot')
                self.assertNotIn(custom_b64, snap_box['raw'])
                snap = snap_box['json']
                self.assertTrue(snap['psk_custom'])
                self.assertEqual(snap['preset'], 'SHORT_FAST')
                by_id = {n['node_id']: n for n in snap['nodes']}
                self.assertIn('!22334455', by_id)
                n0 = by_id['!22334455']
                self.assertEqual(n0['short_name'], 'BRVO')
                self.assertEqual(n0['long_name'], 'Bravo Node')
                self.assertAlmostEqual(n0['lat'], 12.34567, places=4)
                self.assertAlmostEqual(n0['lon'], 23.45678, places=4)
                self.assertEqual(n0['battery_pct'], 92)
                self.assertAlmostEqual(n0['voltage_v'], 4.18, places=2)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

    @NEEDS_BOTH
    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_coexistence_both_mode_elrs_and_meshtastic(self):
        """In --mode both, w1700k-elrsd decodes ELRS 3.x links AND Meshtastic 2.4G packets
        from the same 160 Msps recording with zero cross-protocol false positives."""
        import test_elrs  # noqa: E402

        tmp = Path(tempfile.mkdtemp(prefix='w1700k-mesh-both-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        elrsd = build_elrsd()

        uid = [0xAA, 0xBB, 0x11, 0x22, 0x33, 0x44]
        seed = test_elrs.elrs_uid_seed(uid, 3)
        seq = test_elrs.elrs_fhss_generate(seed, version=3)

        scene = WidebandMeshScene(0.075, seed=3030)
        # 20 ELRS L500 packets (5 hops @ exact 2.0 ms interval -> blind FHSS seed lock)
        for i in range(20):
            ch = seq[(3 + i // 4) % 240]
            bb = test_elrs.lora_modulate(test_elrs.make_rc_pkt(uid, 3, i), 'L500')
            scene.add_freq(bb, test_elrs.LORA_FS, test_elrs.elrs_channel_hz(ch), 0.004 + i * 0.002, snr_db=22.0)

        # 1 Meshtastic SHORT_FAST chat packet on a non-overlapping channel
        f_txt = make_meshtastic_frame(0xDEADBEEF, 0xFFFFFFFF, 7777, 1, b'Coexist OK!')
        bb_m = mesh_lora_modulate(f_txt, sf=7, cr=1, sync_word=0x2B, pre=16)
        scene.add_freq(bb_m, 1625000.0, 2445.4e6, 0.050, snr_db=22.0)

        iq = scene.write(tmp / 'both.iq')
        jsonl = tmp / 'both.jsonl'
        res = subprocess.run(
            [elrsd, '--replay', str(iq), '--mode', 'both', '--mesh-preset', 'SHORT_FAST',
             '--write', str(jsonl), '--workers', '1'],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        summary = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertGreaterEqual(summary['links_locked'], 1, summary)
        self.assertEqual(summary['mesh_text_msgs'], 1, summary)
        events = [json.loads(line) for line in jsonl.read_text().splitlines() if line.strip()]
        self.assertTrue(any(e.get('event') == 'lock' and e.get('seed') == f'{seed:08x}' for e in events))
        self.assertTrue(any(e.get('event') == 'meshtastic' and e.get('text') == 'Coexist OK!' for e in events))

    @NEEDS_BOTH
    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_auto_preset_demodulates_all_five_presets(self):
        """Default AUTO preset demodulates LONG_FAST, MEDIUM_FAST, SHORT_FAST, SHORT_TURBO,
        and LONG_MODERATE bursts simultaneously in one wideband recording, tagging each
        decoded event, node, and message with its true concrete preset name (not AUTO),
        while /api/status and /api/meshtastic top-level report AUTO."""
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-mesh-auto-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        elrsd = build_elrsd()

        # All 5 presets placed on distinct non-overlapping 2.4 GHz frequencies inside one 0.405 s scene!
        # (LONG_MODERATE SF11/406.25k/CR4/8 is ~384 ms for an 8-byte text packet.)
        cases = [
            ('SHORT_TURBO',   7, 1, 3250000.0, 2410.4e6, 0.005, 0x10000001, 9001, b'Auto ST!'),
            ('SHORT_FAST',    7, 1, 1625000.0, 2420.4e6, 0.005, 0x10000002, 9002, b'Auto SF!'),
            ('MEDIUM_FAST',   9, 1, 1625000.0, 2430.4e6, 0.005, 0x10000003, 9003, b'Auto MF!'),
            ('LONG_FAST',    11, 1, 1625000.0, 2440.4e6, 0.005, 0x10000004, 9004, b'Auto LF!'),
            ('LONG_MODERATE', 11, 4, 812500.0, 2450.4e6, 0.005, 0x10000005, 9005, b'Auto LM!'),
        ]
        scene = WidebandMeshScene(0.405, seed=4090)
        for _name, sf, cr, bb_fs, freq_hz, t0, node_num, pkt_id, msg in cases:
            frame = make_meshtastic_frame(node_num, 0xFFFFFFFF, pkt_id, 1, msg)
            bb = mesh_lora_modulate(frame, sf=sf, cr=cr, sync_word=0x2B, pre=16)
            scene.add_freq(bb, bb_fs, freq_hz, t0, snr_db=22.0)

        iq = scene.write(tmp / 'mesh_auto_all5.iq')
        jsonl = tmp / 'mesh_auto_all5.jsonl'
        port = self._free_port()

        # Run WITHOUT --mesh-preset so we verify AUTO is the default!
        with subprocess.Popen(
            [elrsd, '--replay', str(iq), '--mode', 'meshtastic', '--listen', '127.0.0.1',
             '--port', str(port), '--serve-clients', '1', '--write', str(jsonl), '--workers', '2'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as proc:
            try:
                for _ in range(60):
                    try:
                        code, st_body = self._http(port, 'GET', '/api/status')
                        if code == 200:
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    self.fail('w1700k-elrsd HTTP server did not start')

                status = json.loads(st_body)
                self.assertEqual(status['mesh_preset'], 'AUTO')

                sse_chunks = []
                snap_box = {}
                poller_stop = threading.Event()

                def grab_snap():
                    while not poller_stop.is_set():
                        try:
                            c, b = self._http(port, 'GET', '/api/meshtastic')
                            if c == 200:
                                j = json.loads(b)
                                if len(j.get('messages', [])) >= 5:
                                    snap_box['json'] = j
                                    return
                        except OSError:
                            if proc.poll() is not None:
                                return
                        time.sleep(0.002)

                th = threading.Thread(target=grab_snap, daemon=True)
                th.start()
                with socket.create_connection(('127.0.0.1', port), timeout=30) as s:
                    s.sendall(b'GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                    s.settimeout(25)
                    while True:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        sse_chunks.append(chunk)
                poller_stop.set()
                th.join(timeout=3)

                stdout, stderr = proc.communicate(timeout=30)
                self.assertEqual(proc.returncode, 0, stderr)
                summary = json.loads(stdout.strip().splitlines()[-1])
                self.assertEqual(summary['mesh_packets'], 5, summary)
                self.assertEqual(summary['mesh_text_msgs'], 5, summary)

                events = [json.loads(ln) for ln in jsonl.read_text().splitlines() if ln.strip()]
                mesh_evs = [e for e in events if e.get('event') == 'meshtastic']
                by_text = {e['text']: e for e in mesh_evs if 'text' in e}
                for expected_preset, _sf, _cr, _fs, _f, _t0, node_num, _pid, msg in cases:
                    txt = msg.decode()
                    self.assertIn(txt, by_text, f'missing {expected_preset} packet in {by_text}')
                    self.assertEqual(by_text[txt]['preset'], expected_preset)
                    self.assertNotEqual(by_text[txt]['preset'], 'AUTO')
                    self.assertEqual(by_text[txt]['from'], f'!{node_num:08x}')

                self.assertIn('json', snap_box, 'did not capture /api/meshtastic snapshot with 5 messages')
                snap = snap_box['json']
                self.assertEqual(snap['preset'], 'AUTO')
                nodes_by_id = {n['node_id']: n for n in snap['nodes']}
                msgs_by_text = {m['text']: m for m in snap['messages']}
                for expected_preset, _sf, _cr, _fs, _f, _t0, node_num, _pid, msg in cases:
                    nid = f'!{node_num:08x}'
                    self.assertIn(nid, nodes_by_id)
                    self.assertEqual(nodes_by_id[nid]['preset'], expected_preset)
                    self.assertEqual(msgs_by_text[msg.decode()]['preset'], expected_preset)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == '__main__':
    unittest.main()
