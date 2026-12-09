# SPDX-License-Identifier: MIT
"""Unit & integration tests for T2-03 Click-and-Listen Waterfall Audio Demodulator & RF Sonifier."""
import json
import math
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
SPEC_DIR = ROOT / 'services/spectrum'
SPEC_BIN = SPEC_DIR / 'build/host/w1700k-specd'
CHECK_SRC = ROOT / 'tests/audio_demod_check.c'


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def http_json(url, method='GET', payload=None, raw_body=None):
    if raw_body is not None:
        data = raw_body.encode()
    elif payload is not None:
        data = json.dumps(payload).encode()
    else:
        data = None
    headers = {'Content-Type': 'application/json'} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class WaterfallAudioTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.check_call([sys.executable, str(SPEC_DIR / 'build.py'), 'host'])

    def test_c_dsp_harness_under_asan_ubsan(self):
        """Compile and run tests/audio_demod_check.c under ASAN + UBSAN."""
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / 'audio_demod_check'
            cmd = [
                'gcc',
                '-std=gnu11', '-Os', '-g',
                '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined',
                '-fno-omit-frame-pointer',
                f'-I{SPEC_DIR / "src"}',
                f'-I{ROOT / "services/common/src"}',
                f'-I{ROOT / "services/common/third_party/kissfft"}',
                f'-I{ROOT / "include"}',
                f'-I{ROOT / "include/uapi"}',
                f'-I{ROOT / "firmware"}',
                str(CHECK_SRC),
                str(SPEC_DIR / 'src/audio_demod.c'),
                str(SPEC_DIR / 'src/spec_dsp.c'),
                str(ROOT / 'services/common/third_party/kissfft/kiss_fft.c'),
                '-lm', '-lpthread',
                '-o', str(exe),
            ]
            subprocess.check_call(cmd)
            out = subprocess.check_output([str(exe)], text=True, timeout=60)
            self.assertIn('ALL audio_demod_check TESTS PASSED', out)

    def test_spa_hygiene_and_js_syntax(self):
        """Verify zero-CDN, zero-innerHTML, relative ./api/audio URLs, and valid JS."""
        html = (SPEC_DIR / 'web/index.html').read_text()
        self.assertNotIn('innerHTML', html)
        self.assertNotIn('http://', html)
        self.assertNotIn('https://', html)
        self.assertIn('./api/audio', html)
        self.assertIn('./api/audio/pcm', html)
        self.assertIn('AudioWorkletProcessor', html)
        self.assertIn('createBufferSource', html)
        scripts = re.findall(r'<script>(.*?)</script>', html, re.S)
        self.assertEqual(len(scripts), 1)
        if shutil.which('node'):
            with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as tf:
                tf.write(scripts[0])
                tf_path = Path(tf.name)
            try:
                subprocess.check_call(['node', '--check', str(tf_path)])
            finally:
                tf_path.unlink(missing_ok=True)

    def test_live_http_audio_api_validation_and_pcm_streaming(self):
        """Verify /api/audio GET/POST validation, live /api/audio/pcm streaming, squelch & disconnect."""
        port = free_port()
        proc = subprocess.Popen(
            [str(SPEC_BIN), '--demo', '--listen', '127.0.0.1', '--port', str(port),
             '--bands', '2g4', '--rate', '15', '--avg', '2'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            base = f'http://127.0.0.1:{port}'
            st = None
            for _ in range(40):
                try:
                    code, st = http_json(base + '/api/audio')
                    if code == 200:
                        break
                except Exception:
                    time.sleep(0.05)
            self.assertIsNotNone(st)

            # Verify full /api/audio schema & idle zero-overhead defaults
            for key in ('enabled', 'freq_mhz', 'offset_hz', 'mode', 'bw_hz',
                        'squelch_db', 'squelch_open', 'rssi_db', 'agc',
                        'deemph_us', 'sample_rate', 'clients', 'frames_out', 'drops'):
                self.assertIn(key, st)
            self.assertFalse(st['enabled'])
            self.assertEqual(st['sample_rate'], 48000)
            self.assertEqual(st['clients'], 0)
            self.assertEqual(st['frames_out'], 0)

            # Strict 400 validation checks (must not mutate state on error)
            for bad_body in (
                'not json',
                '{"mode":"am"',
                '{"mode":"bogus"}',
                '{"freq_mhz":NaN}',
                '{"freq_mhz":Infinity}',
                '{"freq_mhz":100.0}',
                '{"freq_mhz":3500.0}',
                '{"freq_mhz":-5.0}',
                '{"bw_hz":0}',
                '{"bw_hz":999999}',
                '{"deemph_us":60}',
                '{"deemph_us":75.5}',
                '{"squelch_db":50}',
                '{"gain":-1.0}',
                '{"enabled":"yes"}',
                '{"agc":123}',
                '{"mode":"am","freq_mhz":9999.0}',
            ):
                code, err = http_json(base + '/api/audio', 'POST', raw_body=bad_body)
                self.assertEqual(code, 400, f'expected 400 for {bad_body}, got {code}: {err}')
                self.assertFalse(err.get('ok', True))

            # State remained untouched after all rejected POSTs
            _, st_after = http_json(base + '/api/audio')
            self.assertEqual(st_after['mode'], 'nbfm')
            self.assertFalse(st_after['enabled'])

            # Valid mode switches across 2.4 / 5 / 6 GHz
            for mode, freq in (('am', 2437.0), ('wbfm', 5745.0), ('usb', 6185.0),
                               ('lsb', 2437.0), ('cw', 2437.0), ('sonify', 2437.0)):
                code, ok = http_json(base + '/api/audio', 'POST', {
                    'mode': mode, 'freq_mhz': freq, 'deemph_us': 75, 'agc': True,
                })
                self.assertEqual(code, 200)
                self.assertTrue(ok['ok'])
                self.assertEqual(ok['mode'], mode)
                self.assertAlmostEqual(ok['freq_mhz'], freq, places=3)

            # Enable audio on strong demo AP (2437 MHz Ch 6) with open squelch & CW mode
            code, ok = http_json(base + '/api/audio', 'POST', {
                'enabled': True, 'freq_mhz': 2437.0, 'mode': 'cw',
                'bw_hz': 500, 'squelch_db': -110.0, 'gain': 1.0,
            })
            self.assertEqual(code, 200)
            self.assertTrue(ok['enabled'])

            # Stream raw int16_t LE 48 kHz mono PCM from GET /api/audio/pcm (no SSE viewer!)
            with urllib.request.urlopen(base + '/api/audio/pcm', timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                ctype = resp.headers.get('Content-Type', '')
                self.assertIn('audio/L16', ctype)
                self.assertIn('rate=48000', ctype)
                self.assertIn('channels=1', ctype)

                # Read >= 160 ms of PCM (15,360 bytes = 7,680 int16 samples)
                pcm_bytes = bytearray()
                deadline = time.monotonic() + 4.0
                while len(pcm_bytes) < 15360 and time.monotonic() < deadline:
                    chunk = resp.read(3840)
                    if not chunk:
                        break
                    pcm_bytes.extend(chunk)
                self.assertGreaterEqual(len(pcm_bytes), 15360)

                _, live_st = http_json(base + '/api/audio')
                self.assertEqual(live_st['clients'], 1)
                self.assertGreaterEqual(live_st['frames_out'], 4)
                self.assertTrue(live_st['squelch_open'])
                self.assertGreater(live_st['rssi_db'], -90.0)

                # Confirm non-silent active audio samples in second half of buffer
                usable = (len(pcm_bytes) // 2) * 2
                samples = struct.unpack('<' + 'h' * (usable // 2), pcm_bytes[:usable])
                tail = samples[len(samples) // 2:]
                rms_open = math.sqrt(sum(x * x for x in tail) / len(tail)) / 32768.0
                self.assertGreater(rms_open, 0.02, f'expected audible PCM when squelch open, got rms={rms_open}')

                # Raise squelch above carrier -> must close and mute cleanly
                code, sq_res = http_json(base + '/api/audio', 'POST', {'squelch_db': -1.0})
                self.assertEqual(code, 200)
                time.sleep(0.15)
                # Drain any queued pre-mute bytes, then read fresh muted window
                _ = resp.read(15360)
                muted_bytes = resp.read(7680)
                mu = (len(muted_bytes) // 2) * 2
                m_samples = struct.unpack('<' + 'h' * (mu // 2), muted_bytes[:mu])
                rms_muted = math.sqrt(sum(x * x for x in m_samples) / len(m_samples)) / 32768.0
                self.assertLess(rms_muted, 0.005, f'expected muted PCM when squelch closed, got rms={rms_muted}')

            # After disconnect: clients must drop to 0 and frames_out must stop advancing
            deadline = time.monotonic() + 3.0
            st_disc = None
            while time.monotonic() < deadline:
                _, st_disc = http_json(base + '/api/audio')
                if st_disc['clients'] == 0:
                    break
                time.sleep(0.05)
            self.assertEqual(st_disc['clients'], 0, 'audio PCM client leaked after disconnect')
            f0 = st_disc['frames_out']
            time.sleep(0.15)
            _, st_idle = http_json(base + '/api/audio')
            self.assertEqual(st_idle['frames_out'], f0, 'audio demod kept running with 0 clients')

            # Confirm sweeper returned to idle (0% CPU)
            deadline = time.monotonic() + 2.0
            spec_st = None
            while time.monotonic() < deadline:
                _, spec_st = http_json(base + '/api/status')
                if spec_st['state'] == 'idle':
                    break
                time.sleep(0.05)
            self.assertEqual(spec_st['state'], 'idle')

            # Listener cap guard: max 4 concurrent /api/audio/pcm clients, 5th gets 503
            conns = []
            try:
                for _ in range(4):
                    conns.append(urllib.request.urlopen(base + '/api/audio/pcm', timeout=5))
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(base + '/api/audio/pcm', timeout=5)
                self.assertEqual(ctx.exception.code, 503)
                ctx.exception.close()
            finally:
                for c in conns:
                    c.close()
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                _, st_end = http_json(base + '/api/audio')
                if st_end['clients'] == 0:
                    break
                time.sleep(0.05)
            self.assertEqual(st_end['clients'], 0)
        finally:
            proc.terminate()
            rc = proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
        self.assertEqual(rc, 0)


if __name__ == '__main__':
    unittest.main()
