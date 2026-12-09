# SPDX-License-Identifier: MIT
"""End-to-end tests for Encrypted Digital FPV & Modern SX1280 RC RF Link Classifier (T2-16).

Verifies:
1. Strict GCC (-Os -Wall -Wextra -Werror -Wstack-usage=16384) & ASAN+UBSAN C harnesses:
   - tests/fpv_links_check.c (DJI O3/O4 20/40 MHz + 1.4 MHz C2 pairing, BW adaptation,
     Walksnail, HDZero 20/27 MHz vs Analog FPV, AoA reuse, 0 FP on 250+ clutter/noise,
     rollback-safe JSON truncation)
   - tests/rc_classifier_check.c (TBS Tracer 250 Hz, ImmersionRC Ghost 250/500 Hz,
     FrSky ACCESS/Twin 150 Hz, FlySky AFHDS 3 300 Hz duplex, >=16 crystal-locked hops /
     >=6 ch / >=400 ms gate, 0 FP on 20s @ 900 bursts/s live-ambient 2.4 GHz Poisson
     BLE/BT/Wi-Fi clutter + 15s adversarial homogeneous clutter, real RC link inside
     600 bursts/s clutter, AoA reuse, rollback-safe JSON truncation)
2. Live wideband 160 Msps IQ replay & HTTP/SSE E2E through w1700k-droneidd:
   - DJI O3/O4 20 MHz OFDM + 1.4 MHz FHSS C2 uplink -> GET /api/links + SSE rf_links
   - DJI O3/O4 40 MHz OFDM -> bw_mhz == 40
   - HDZero 20 MHz low-PAPR continuous vs Analog FPV narrowband FM
   - Pure AWGN + Wi-Fi clutter -> 0 false positives
3. Live wideband 160 Msps IQ replay & HTTP E2E through w1700k-elrsd:
   - TBS Tracer 250 Hz FLRC, ImmersionRC Ghost 500 Hz, FrSky ACCESS 150 Hz,
     FlySky AFHDS 3 300 Hz duplex -> GET /api/links
   - Pure AWGN + 3-channel BLE adv + Wi-Fi clutter -> 0 false positives
4. SPA hygiene (zero innerHTML, zero external CDNs, relative ./api/links, node --check).
"""
from __future__ import annotations

import http.client
import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DID_DIR = ROOT / 'services/droneid'
ELRS_DIR = ROOT / 'services/elrs'
DID_BIN = DID_DIR / 'build/host/w1700k-droneidd'
ELRS_BIN = ELRS_DIR / 'build/host/w1700k-elrsd'
GEO_JS = ROOT / 'services/common/web/w1700k_geo.js'

sys.path.insert(0, str(ROOT / 'tools'))
import cbuild  # noqa: E402

try:
    import numpy as np
except ImportError:
    np = None

CC = cbuild.tool('CC', 'cc')
NEEDS_CC = unittest.skipUnless(cbuild.have(CC), 'needs a C compiler')
NEEDS_BOTH = unittest.skipUnless(np is not None and cbuild.have(CC), 'needs NumPy and a C compiler')

FS_HZ = 160e6
SLICE_SAMPLES = 2048


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def pack_raw14(iq: 'np.ndarray') -> bytes:
    vi = np.clip(np.round(iq.real * 8191.0), -8192, 8191).astype(np.int32) & 0x3FFF
    vq = np.clip(np.round(iq.imag * 8191.0), -8192, 8191).astype(np.int32) & 0x3FFF
    words = (vi.astype(np.uint32) << 16) | vq.astype(np.uint32)
    return words.tobytes()


def synth_flat_ofdm_burst(n_samp: int, bw_hz: float, fs_hz: float, rng: 'np.ndarray') -> 'np.ndarray':
    """Synthesize a crisp flat-top wideband OFDM burst (high PAPR ~8-10 dB, flat passband)."""
    n_fft = 1
    while n_fft < n_samp:
        n_fft <<= 1
    spec = np.zeros(n_fft, dtype=np.complex64)
    half_bins = max(1, int(round(0.5 * bw_hz / fs_hz * n_fft)))
    qpsk = np.array([1 + 1j, 1 - 1j, -1 + 1j, -1 - 1j], dtype=np.complex64) / np.sqrt(2.0)
    idx_pos = np.arange(1, half_bins + 1)
    idx_neg = n_fft - idx_pos
    spec[idx_pos] = qpsk[rng.integers(0, 4, size=len(idx_pos))]
    spec[idx_neg] = qpsk[rng.integers(0, 4, size=len(idx_neg))]
    td = np.fft.ifft(spec)[:n_samp].astype(np.complex64)
    rms = np.sqrt(np.mean(np.abs(td) ** 2)) + 1e-12
    return td / rms


def synth_low_papr_wideband(n_samp: int, bw_hz: float, fs_hz: float, rng) -> 'np.ndarray':
    """Synthesize a continuous constant-envelope / low-PAPR wideband carrier (HDZero-like)."""
    # Smooth Gaussian-shaped continuous-phase FSK/CPM across bw_hz (clean low sidelobes, constant envelope).
    sps = max(6, int(round(fs_hz / (0.65 * bw_hz))))
    n_sym = (n_samp + sps - 1) // sps + 4
    levels = rng.uniform(-0.55 * bw_hz, 0.55 * bw_hz, size=n_sym)
    inst_f = np.repeat(levels, sps)
    # Smooth frequency trajectory with a short Gaussian pulse to eliminate hard-step sinc sidelobes.
    k = np.linspace(-2.0, 2.0, sps)
    ker = np.exp(-0.5 * k * k)
    ker /= np.sum(ker)
    inst_f = np.convolve(inst_f, ker, mode='same')[:n_samp]
    phase = 2.0 * math.pi * np.cumsum(inst_f) / fs_hz
    return np.exp(1j * phase).astype(np.complex64)


def synth_analog_fpv(n_samp: int, fs_hz: float) -> 'np.ndarray':
    """Synthesize a continuous analog NTSC/PAL FM FPV carrier (peaked carrier core + FM video sidebands)."""
    t = np.arange(n_samp, dtype=np.float64) / fs_hz
    # Video FM: strong carrier core (sync/porch dwell) with +/- 3.5 MHz modulated video deviations.
    h_phase = (t * 15734.0) % 1.0
    # 25% of line is sync/blanking near carrier center; active video modulates +/- 2.5 MHz smoothly.
    dev = np.where(h_phase < 0.30, 0.0, 2.5e6 * np.sin(2.0 * math.pi * 1.2e6 * t))
    phase = 2.0 * math.pi * np.cumsum(dev) / fs_hz
    return np.exp(1j * phase).astype(np.complex64)


def synth_bandlimited_burst(n_samp: int, bw_hz: float, fs_hz: float, rng) -> 'np.ndarray':
    """Synthesize a smooth bandlimited constant-envelope GFSK/FLRC-like burst of exact occupied BW."""
    # Generate frequency-domain flat spectrum shaped with raised-cosine skirts for accurate -6 dB BW.
    n_fft = 1
    while n_fft < max(n_samp, 512):
        n_fft <<= 1
    freqs = np.fft.fftfreq(n_fft, d=1.0 / fs_hz)
    mask = np.abs(freqs) <= (0.5 * bw_hz)
    spec = np.zeros(n_fft, dtype=np.complex64)
    ph = rng.uniform(0.0, 2.0 * math.pi, size=int(np.sum(mask)))
    spec[mask] = np.exp(1j * ph).astype(np.complex64)
    td = np.fft.ifft(spec)[:n_samp].astype(np.complex64)
    rms = np.sqrt(np.mean(np.abs(td) ** 2)) + 1e-12
    return td / rms


def mix_at(scene: 'np.ndarray', burst: 'np.ndarray', start_s: float, fs_hz: float,
           freq_hz: float, lo_hz: float, amp: float) -> None:
    i0 = int(round(start_s * fs_hz))
    i1 = min(len(scene), i0 + len(burst))
    if i0 < 0 or i0 >= len(scene):
        return
    seg = burst[:i1 - i0]
    t = np.arange(i0, i1, dtype=np.float64) / fs_hz
    mix = np.exp(1j * 2.0 * math.pi * (freq_hz - lo_hz) * t).astype(np.complex64)
    scene[i0:i1] += (amp * seg * mix).astype(np.complex64)


def ensure_host_binaries() -> None:
    for script, target in [(DID_DIR / 'build.py', DID_BIN), (ELRS_DIR / 'build.py', ELRS_BIN)]:
        if not target.is_file():
            r = subprocess.run([sys.executable, str(script), 'host'], capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f'{script} failed: {r.stderr}')


def http_get_json(port: int, path: str) -> tuple[int, dict]:
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    c.request('GET', path)
    r = c.getresponse()
    raw = r.read().decode('utf-8', errors='replace')
    code = r.status
    c.close()
    return code, json.loads(raw)


def http_post_json(port: int, path: str, payload: dict) -> tuple[int, dict]:
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
    c.request('POST', path, body=json.dumps(payload), headers={'Content-Type': 'application/json'})
    r = c.getresponse()
    raw = r.read().decode('utf-8', errors='replace')
    code = r.status
    c.close()
    return code, json.loads(raw)


def run_replay_and_query_links(bin_path: Path, iq_path: Path, extra_args: list[str],
                               capture_sse: bool = False) -> tuple[dict, dict, list[dict]]:
    """Run daemon in --replay --serve-clients 1 mode, read SSE + GET /api/links after completion."""
    port = free_port()
    cmd = [
        str(bin_path), '--replay', str(iq_path),
        '--listen', '127.0.0.1', '--port', str(port),
        '--serve-clients', '1', *extra_args,
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    sse_events: list[dict] = []
    links_resp: dict = {}
    status_resp: dict = {}

    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                code, status_resp = http_get_json(port, '/api/status')
                if code == 200:
                    break
            except OSError:
                time.sleep(0.04)
        else:
            raise AssertionError('HTTP server did not start')

        # Start rapid /api/links poller BEFORE connecting SSE so we never miss a fast replay!
        poller_stop = threading.Event()
        best_links = {'resp': {}}

        def poll_links():
            while not poller_stop.is_set():
                try:
                    c, j = http_get_json(port, '/api/links')
                    if c == 200:
                        if not best_links['resp'] or len(j.get('links', [])) >= len(best_links['resp'].get('links', [])):
                            best_links['resp'] = j
                except OSError:
                    if proc.poll() is not None:
                        break
                time.sleep(0.003)

        pt = threading.Thread(target=poll_links, daemon=True)
        pt.start()

        # Connect SSE client to release --serve-clients 1 and capture events.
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

        t = threading.Thread(target=read_sse, daemon=True)
        t.start()

        out, err = proc.communicate(timeout=25)
        poller_stop.set()
        pt.join(timeout=3)
        t.join(timeout=3)
        links_resp = best_links['resp']
        if proc.returncode != 0:
            raise AssertionError(f'{bin_path.name} failed ({proc.returncode}): {err}')
        summary = json.loads(out.strip().splitlines()[-1])

        sse_text = b''.join(sse_chunks).decode('utf-8', errors='replace')
        for line in sse_text.splitlines():
            if line.startswith('data: '):
                try:
                    sse_events.append(json.loads(line[6:]))
                except json.JSONDecodeError:
                    pass
        return summary, links_resp, sse_events
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


@NEEDS_CC
class CHarnessAsanUbsanTest(unittest.TestCase):
    def _compile_and_run(self, src_test: Path, srcs: list[Path], includes: list[Path]) -> None:
        with tempfile.TemporaryDirectory(prefix='w1700k-t216-c-') as td:
            exe = Path(td) / src_test.stem
            cc = shutil.which('gcc') or CC
            stack_flags = cbuild.first_accepted([cc], [['-Wstack-usage=16384'], []])
            flags = [
                cc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                *stack_flags, '-fsanitize=address,undefined',
                '-fno-omit-frame-pointer', '-pthread',
            ]
            for inc in includes:
                flags.append(f'-I{inc}')
            flags += [str(src_test), *[str(s) for s in srcs], '-lm', '-o', str(exe)]
            r = subprocess.run(flags, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f'compile failed:\n{r.stderr}')
            run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, f'harness failed:\n{run.stdout}\n{run.stderr}')
            self.assertIn('ALL PASS', run.stdout)

    def test_fpv_links_check_asan_ubsan(self):
        self._compile_and_run(
            ROOT / 'tests/fpv_links_check.c',
            [DID_DIR / 'src/fpv_links.c', ROOT / 'services/common/src/aoa.c'],
            [DID_DIR / 'src', ROOT / 'services/common/src'],
        )

    def test_rc_classifier_check_asan_ubsan(self):
        self._compile_and_run(
            ROOT / 'tests/rc_classifier_check.c',
            [ELRS_DIR / 'src/rc_classifier.c', ROOT / 'services/common/src/aoa.c'],
            [ELRS_DIR / 'src', ROOT / 'services/common/src'],
        )


@NEEDS_BOTH
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class DroneidFpvLinksE2ETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ensure_host_binaries()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-fpv-e2e-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _make_scene(self, dur_s: float, seed: int) -> tuple['np.ndarray', object]:
        rng = np.random.default_rng(seed)
        n = ((int(round(dur_s * FS_HZ)) + SLICE_SAMPLES - 1) // SLICE_SAMPLES) * SLICE_SAMPLES
        scene = (0.003 / math.sqrt(2.0)) * (
            rng.standard_normal(n) + 1j * rng.standard_normal(n)
        ).astype(np.complex64)
        return scene, rng

    def test_dji_o3_o4_20mhz_plus_c2_and_sse(self):
        lo = 5785e6
        scene, rng = self._make_scene(0.080, seed=101)
        # 20 MHz flat-top OFDM bursts at 5769 MHz (60% duty across 80 ms).
        burst20 = synth_flat_ofdm_burst(int(round(0.0012 * FS_HZ)), 19.2e6, FS_HZ, rng)
        for k in range(36):
            mix_at(scene, burst20, 0.002 + k * 0.002, FS_HZ, 5769e6, lo, 0.14)
        # 1.4 MHz FHSS C2 uplink hops across 6 channels.
        c2_freqs = [5730e6, 5746e6, 5760e6, 5798e6, 5814e6, 5832e6]
        c2_burst = synth_bandlimited_burst(int(round(0.0006 * FS_HZ)), 1.4e6, FS_HZ, rng)
        for k in range(28):
            mix_at(scene, c2_burst, 0.0025 + k * 0.0024, FS_HZ, c2_freqs[k % 6], lo, 0.10)

        iq = self.tmp / 'o3_20m_c2.iq'
        iq.write_bytes(pack_raw14(scene))
        summary, links_j, sse = run_replay_and_query_links(
            DID_BIN, iq, ['--band', '1', '--rate', '160', '--lo', str(int(lo))], capture_sse=True
        )
        self.assertGreaterEqual(summary['fpv_links_active'], 1)
        self.assertFalse(links_j.get('truncated', True))
        fams = {l['family']: l for l in links_j.get('links', [])}
        self.assertIn('dji_o3_o4', fams, links_j)
        o3 = fams['dji_o3_o4']
        self.assertTrue(o3['encrypted'])
        self.assertEqual(o3['bw_mhz'], 20)
        self.assertEqual(o3['direction'], 'duplex')
        self.assertIn('c2_freq_mhz', o3)
        self.assertLessEqual(len(o3['rssi_timeline']), 32)
        rf_ev = [e for e in sse if e.get('event') == 'rf_links']
        self.assertGreaterEqual(len(rf_ev), 1, f'expected rf_links SSE event, got {sse}')

    def test_dji_o3_o4_40mhz(self):
        lo = 5785e6
        scene, rng = self._make_scene(0.080, seed=102)
        burst40 = synth_flat_ofdm_burst(int(round(0.0014 * FS_HZ)), 38.5e6, FS_HZ, rng)
        for k in range(36):
            mix_at(scene, burst40, 0.002 + k * 0.002, FS_HZ, 5785e6, lo, 0.16)
        iq = self.tmp / 'o4_40m.iq'
        iq.write_bytes(pack_raw14(scene))
        summary, links_j, _ = run_replay_and_query_links(
            DID_BIN, iq, ['--band', '1', '--rate', '160', '--lo', str(int(lo))]
        )
        self.assertGreaterEqual(summary['fpv_links_active'], 1)
        fams = {l['family']: l for l in links_j.get('links', [])}
        self.assertIn('dji_o3_o4', fams, links_j)
        self.assertEqual(fams['dji_o3_o4']['bw_mhz'], 40)
        self.assertTrue(fams['dji_o3_o4']['encrypted'])

    def test_walksnail_20mhz_iq(self):
        lo = 5785e6
        scene, rng = self._make_scene(0.080, seed=106)
        # Walksnail Avatar 20 MHz TDD OFDM on Raceband R2 (5732 MHz, R3), no 1.4 MHz C2 uplink.
        burst20 = synth_flat_ofdm_burst(int(round(0.0011 * FS_HZ)), 19.2e6, FS_HZ, rng)
        for k in range(36):
            mix_at(scene, burst20, 0.002 + k * 0.002, FS_HZ, 5732e6, lo, 0.14)
        iq = self.tmp / 'walksnail_20m.iq'
        iq.write_bytes(pack_raw14(scene))
        summary, links_j, _ = run_replay_and_query_links(
            DID_BIN, iq, ['--band', '1', '--rate', '160', '--lo', str(int(lo))]
        )
        self.assertGreaterEqual(summary['fpv_links_active'], 1)
        fams = {l['family']: l for l in links_j.get('links', [])}
        self.assertIn('walksnail', fams, links_j)
        self.assertTrue(fams['walksnail']['encrypted'])
        self.assertEqual(fams['walksnail']['bw_mhz'], 20)
        self.assertEqual(fams['walksnail']['direction'], 'downlink')

    def test_hdzero_vs_analog_fpv_iq(self):
        lo = 5785e6
        # HDZero continuous low-PAPR 20 MHz on Raceband R4 (5769 MHz).
        scene, rng = self._make_scene(0.080, seed=103)
        hdz = synth_low_papr_wideband(len(scene), 19.0e6, FS_HZ, rng)
        mix_at(scene, hdz, 0.0, FS_HZ, 5769e6, lo, 0.14)
        iq_h = self.tmp / 'hdzero.iq'
        iq_h.write_bytes(pack_raw14(scene))
        _, links_h, _ = run_replay_and_query_links(
            DID_BIN, iq_h, ['--band', '1', '--rate', '160', '--lo', str(int(lo))]
        )
        fams_h = {l['family']: l for l in links_h.get('links', [])}
        self.assertIn('hdzero', fams_h, links_h)
        self.assertFalse(fams_h['hdzero']['encrypted'])

        # Analog FPV continuous narrowband FM on Raceband R5 (5806 MHz).
        scene_a, _ = self._make_scene(0.080, seed=104)
        ana = synth_analog_fpv(len(scene_a), FS_HZ)
        mix_at(scene_a, ana, 0.0, FS_HZ, 5806e6, lo, 0.14)
        iq_a = self.tmp / 'analog.iq'
        iq_a.write_bytes(pack_raw14(scene_a))
        _, links_a, _ = run_replay_and_query_links(
            DID_BIN, iq_a, ['--band', '1', '--rate', '160', '--lo', str(int(lo))]
        )
        fams_a = {l['family']: l for l in links_a.get('links', [])}
        self.assertIn('analog_fpv', fams_a, links_a)
        self.assertFalse(fams_a['analog_fpv']['encrypted'])

    def test_noise_only_zero_false_positives(self):
        lo = 5785e6
        scene, _ = self._make_scene(0.015, seed=105)
        iq = self.tmp / 'noise5g.iq'
        iq.write_bytes(pack_raw14(scene))
        summary, links_j, _ = run_replay_and_query_links(
            DID_BIN, iq, ['--band', '1', '--rate', '160', '--lo', str(int(lo))]
        )
        self.assertEqual(summary['fpv_links_active'], 0)
        self.assertEqual(links_j.get('links', []), [])

    def test_band0_ambient_wifi_and_ble_zero_false_positives(self):
        # Reproduce live 2.4 GHz indoor clutter (#473): Wi-Fi Ch 1/6 OFDM (~20-30% duty,
        # fluctuating 10-20 MHz apparent width) + dense ~2,500/s BLE 1-2 MHz bursts -> 0 FPs!
        lo = 2442e6
        scene, rng = self._make_scene(0.100, seed=107)
        wf20 = synth_flat_ofdm_burst(int(round(0.0012 * FS_HZ)), 19.2e6, FS_HZ, rng)
        wf12 = synth_flat_ofdm_burst(int(round(0.0010 * FS_HZ)), 12.6e6, FS_HZ, rng)
        # Wi-Fi Ch 1 (2412 MHz) ~20% duty & Ch 6 (2437 MHz) ~28% duty.
        for k in range(18):
            b = wf12 if (k % 3 == 0) else wf20
            mix_at(scene, b, 0.002 + k * 0.0052, FS_HZ, 2412e6, lo, 0.13)
        for k in range(22):
            mix_at(scene, wf20, 0.001 + k * 0.0043, FS_HZ, 2437e6, lo, 0.14)
        # Dense ~2,500/s BLE bursts across 2402-2480 MHz (250 bursts over 100 ms).
        ble_b = synth_bandlimited_burst(int(round(0.0005 * FS_HZ)), 1.4e6, FS_HZ, rng)
        for k in range(250):
            f_hz = [2402e6, 2426e6, 2480e6][k % 3] if (k % 3 == 0) else (2404e6 + ((k * 7) % 74) * 1e6)
            mix_at(scene, ble_b, 0.0005 + k * 0.00039, FS_HZ, f_hz, lo, float(rng.uniform(0.07, 0.14)))
        iq = self.tmp / 'band0_ambient_clutter.iq'
        iq.write_bytes(pack_raw14(scene))
        summary, links_j, _ = run_replay_and_query_links(
            DID_BIN, iq, ['--band', '0', '--rate', '160', '--lo', str(int(lo))]
        )
        self.assertEqual(summary['fpv_links_active'], 0, links_j)
        self.assertEqual(links_j.get('links', []), [])


@NEEDS_BOTH
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class ElrsRcClassifierE2ETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ensure_host_binaries()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-rc-e2e-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _make_scene(self, dur_s: float, seed: int, fs_hz: float = 40e6) -> tuple['np.ndarray', object]:
        rng = np.random.default_rng(seed)
        n = ((int(round(dur_s * fs_hz)) + SLICE_SAMPLES - 1) // SLICE_SAMPLES) * SLICE_SAMPLES
        scene = (0.0025 / math.sqrt(2.0)) * (
            rng.standard_normal(n) + 1j * rng.standard_normal(n)
        ).astype(np.complex64)
        return scene, rng

    def _run_rc_scene(self, scene: 'np.ndarray', name: str, rate_mhz: int = 40) -> tuple[dict, dict]:
        iq = self.tmp / f'{name}.iq'
        iq.write_bytes(pack_raw14(scene))
        summary, links_j, _ = run_replay_and_query_links(
            ELRS_BIN, iq, ['--workers', '2', '--rate', str(rate_mhz), '--lo', '2437900000']
        )
        return summary, links_j

    def test_tbs_tracer_250hz_iq_e2e(self):
        fs = 40e6
        lo = 2437.9e6
        scene, rng = self._make_scene(0.480, seed=201, fs_hz=fs)
        burst = synth_bandlimited_burst(int(round(0.0014 * fs)), 1.30e6, fs, rng)
        for k in range(116):
            ch = 22 + ((k * 5) % 30)
            mix_at(scene, burst, 0.004 + k * 0.004, fs, 2400.4e6 + ch * 1e6, lo, 0.14)
        summary, links_j = self._run_rc_scene(scene, 'tracer', rate_mhz=40)
        self.assertGreaterEqual(summary['rc_classified_links'], 1)
        self.assertFalse(links_j.get('truncated', True))
        fams = {l['family']: l for l in links_j.get('links', [])}
        self.assertIn('tbs_tracer', fams, links_j)
        tr = fams['tbs_tracer']
        self.assertTrue(tr['encrypted'])
        self.assertGreaterEqual(tr['hops_confirmed'], 16)
        self.assertGreaterEqual(tr['channels_seen'], 6)
        self.assertAlmostEqual(tr['hop_hz'], 250.0, delta=15.0)

    def test_irc_ghost_500hz_iq_e2e(self):
        fs = 40e6
        lo = 2437.9e6
        scene, rng = self._make_scene(0.470, seed=202, fs_hz=fs)
        burst = synth_bandlimited_burst(int(round(0.00075 * fs)), 812.5e3, fs, rng)
        for k in range(228):
            ch = 22 + ((k * 7) % 30)
            mix_at(scene, burst, 0.004 + k * 0.002, fs, 2400.4e6 + ch * 1e6, lo, 0.14)
        summary, links_j = self._run_rc_scene(scene, 'ghost500', rate_mhz=40)
        self.assertGreaterEqual(summary['rc_classified_links'], 1)
        fams = {l['family']: l for l in links_j.get('links', [])}
        self.assertIn('irc_ghost', fams, links_j)
        self.assertAlmostEqual(fams['irc_ghost']['hop_hz'], 500.0, delta=25.0)

    def test_frsky_access_150hz_iq_e2e(self):
        fs = 40e6
        lo = 2437.9e6
        scene, rng = self._make_scene(0.490, seed=203, fs_hz=fs)
        burst = synth_bandlimited_burst(int(round(0.0012 * fs)), 620e3, fs, rng)
        for k in range(72):
            ch = 22 + ((k * 5) % 30)
            mix_at(scene, burst, 0.004 + k * 0.006667, fs, 2400.4e6 + ch * 1e6, lo, 0.14)
        summary, links_j = self._run_rc_scene(scene, 'access150', rate_mhz=40)
        self.assertGreaterEqual(summary['rc_classified_links'], 1)
        fams = {l['family']: l for l in links_j.get('links', [])}
        self.assertIn('frsky_access', fams, links_j)

    def test_flysky_afhds3_300hz_duplex_iq_e2e(self):
        fs = 40e6
        lo = 2437.9e6
        scene, rng = self._make_scene(0.480, seed=204, fs_hz=fs)
        ul = synth_bandlimited_burst(int(round(0.00085 * fs)), 1.00e6, fs, rng)
        dl = synth_bandlimited_burst(int(round(0.00060 * fs)), 1.00e6, fs, rng)
        for k in range(140):
            ch = 22 + ((k * 7) % 30)
            t0 = 0.004 + k * 0.003333
            mix_at(scene, ul, t0, fs, 2400.4e6 + ch * 1e6, lo, 0.14)
            mix_at(scene, dl, t0 + 0.0017, fs, 2400.4e6 + ch * 1e6, lo, 0.10)
        summary, links_j = self._run_rc_scene(scene, 'afhds3', rate_mhz=40)
        self.assertGreaterEqual(summary['rc_classified_links'], 1)
        fams = {l['family']: l for l in links_j.get('links', [])}
        self.assertIn('flysky_afhds3', fams, links_j)
        self.assertTrue(fams['flysky_afhds3']['duplex'])

    def test_noise_and_ble_3ch_zero_false_positives(self):
        fs = 40e6
        lo = 2437.9e6
        scene, rng = self._make_scene(0.550, seed=205, fs_hz=fs)
        # Dense ambient 2.4 GHz BLE/BT Poisson clutter (~650 bursts/s across 0.55 s = ~350 bursts,
        # 840 kHz / 0.48 ms GFSK on BLE Ch 38 (ch 26) + random channels) + 20 MHz Wi-Fi -> 0 FPs!
        ble_b = synth_bandlimited_burst(int(round(0.00048 * fs)), 840e3, fs, rng)
        t = 0.002
        while t < 0.545:
            ch = 26 if rng.random() < 0.35 else int(rng.integers(21, 55))
            amp = float(rng.uniform(0.06, 0.16))
            mix_at(scene, ble_b, t, fs, 2400.4e6 + ch * 1e6, lo, amp)
            t += float(rng.exponential(1.0 / 650.0))
        wf_b = synth_flat_ofdm_burst(int(round(0.0012 * fs)), 19.5e6, fs, rng)
        for k in range(5):
            mix_at(scene, wf_b, 0.050 + k * 0.100, fs, 2437e6, lo, 0.15)
        summary, links_j = self._run_rc_scene(scene, 'clutter2g4', rate_mhz=40)
        self.assertEqual(summary['rc_classified_links'], 0)
        self.assertEqual(links_j.get('links', []), [])


class SpaHygieneAndSyntaxTest(unittest.TestCase):
    def _check_spa(self, html_path: Path) -> None:
        text = html_path.read_text(encoding='utf-8')
        self.assertNotIn('innerHTML', text, f'{html_path.name} must not use innerHTML')
        self.assertNotIn('outerHTML', text, f'{html_path.name} must not use outerHTML')
        self.assertNotRegex(text, r'https?://', f'{html_path.name} must have zero external URLs/CDNs')
        self.assertIn('./api/links', text, f'{html_path.name} must fetch relative ./api/links')
        if shutil.which('node'):
            geo = GEO_JS.read_text(encoding='utf-8') if GEO_JS.is_file() else ''
            expanded = text.replace('/*__W1700K_GEO_JS__*/', geo)
            scripts = re.findall(r'<script[^>]*>(.*?)</script>', expanded, re.DOTALL)
            self.assertGreaterEqual(len(scripts), 1)
            with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as f:
                f.write('\n;\n'.join(scripts))
                js_path = f.name
            try:
                r = subprocess.run(['node', '--check', js_path], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f'node --check failed for {html_path.name}:\n{r.stderr}')
            finally:
                os.unlink(js_path)

    def test_droneid_spa(self):
        self._check_spa(DID_DIR / 'web/index.html')

    def test_elrs_spa(self):
        self._check_spa(ELRS_DIR / 'web/index.html')


if __name__ == '__main__':
    unittest.main()
