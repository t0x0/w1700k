# SPDX-License-Identifier: MIT
"""Unit & E2E tests for T2-20 2.4 & 5.8 GHz Wireless Audio / Lavalier RF Coordinator."""
import json
from pathlib import Path
import re
import shutil
import socket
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
CHECK_SRC = ROOT / 'tests/micmon_check.c'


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
class MicmonCoordinatorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.check_call([sys.executable, str(SPEC_DIR / 'build.py'), 'host'])

    def test_c_micmon_harness_under_asan_ubsan(self):
        """Compile and run tests/micmon_check.c under strict GCC + ASAN + UBSAN."""
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / 'micmon_check'
            cmd = [
                'gcc',
                '-std=gnu11', '-Os', '-g',
                '-Wall', '-Wextra', '-Werror',
                '-Wstack-usage=16384',
                '-fsanitize=address,undefined',
                '-fno-omit-frame-pointer',
                f'-I{SPEC_DIR / "src"}',
                f'-I{ROOT / "services/common/src"}',
                f'-I{ROOT / "services/common/third_party/kissfft"}',
                f'-I{ROOT / "include"}',
                f'-I{ROOT / "include/uapi"}',
                f'-I{ROOT / "firmware"}',
                str(CHECK_SRC),
                str(SPEC_DIR / 'src/micmon.c'),
                str(SPEC_DIR / 'src/spec_dsp.c'),
                str(ROOT / 'services/common/third_party/kissfft/kiss_fft.c'),
                '-lm', '-lpthread',
                '-o', str(exe),
            ]
            subprocess.check_call(cmd)
            out = subprocess.check_output([str(exe), '--dump-caps'], text=True, timeout=60)
            self.assertIn('ALL micmon_check TESTS PASSED', out)
            cap_lines = [ln for ln in out.splitlines() if ln.startswith('CAP=')]
            self.assertGreaterEqual(len(cap_lines), 10)
            for ln in cap_lines:
                cap_part, json_part = ln.split(' JSON=', 1)
                cap_val = int(cap_part.split('=', 1)[1])
                parsed = json.loads(json_part)
                self.assertIn('truncated', parsed)
                if cap_val <= 4096:
                    self.assertTrue(parsed['truncated'])
                elif cap_val == 32768:
                    self.assertFalse(parsed['truncated'])
                    self.assertEqual(parsed['stats']['mics_active'], 32)

    def test_spa_micmon_hygiene_and_js_syntax(self):
        """Verify zero-CDN, zero-innerHTML, relative ./api/micmon, WebAudio chime & valid JS."""
        html = (SPEC_DIR / 'web/index.html').read_text()
        self.assertNotIn('innerHTML', html)
        self.assertNotIn('http://', html)
        self.assertNotIn('https://', html)
        self.assertIn('./api/micmon', html)
        self.assertIn('Mic Coordinator', html)
        self.assertIn('createOscillator', html)
        self.assertIn('Alert Chime: Muted', html)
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

    def test_live_demo_micmon_api_validation_and_coordination(self):
        """Verify /api/micmon GET/POST validation, dual-band demo coordination, reset & idle."""
        port = free_port()
        proc = subprocess.Popen(
            [str(SPEC_BIN), '--demo', '--listen', '127.0.0.1', '--port', str(port),
             '--bands', '2g4', '--rate', '20', '--avg', '1'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            base = f'http://127.0.0.1:{port}'
            st = None
            for _ in range(40):
                try:
                    code, st = http_json(base + '/api/micmon')
                    if code == 200:
                        break
                except Exception:
                    time.sleep(0.05)
            self.assertIsNotNone(st)

            # Default disabled state: 0% overhead, sweeper stays idle
            for key in ('enabled', 'band', 'band_2g4', 'band_5g8', 'thresholds',
                        'wifi_channels', 'clean_zones', 'mics', 'alerts', 'stats', 'truncated'):
                self.assertIn(key, st)
            self.assertFalse(st['enabled'])
            self.assertFalse(st['truncated'])
            self.assertEqual(st['stats']['sweeps_2g4'], 0)
            self.assertEqual(st['stats']['sweeps_5g8'], 0)
            _, sp0 = http_json(base + '/api/status')
            self.assertEqual(sp0['state'], 'idle')

            # Strict HTTP 400 validation checks (must not mutate state on error)
            for bad_body in (
                'not json',
                '{"enabled":true',
                '{"enabled":"yes"}',
                '{"band":"9ghz"}',
                '{"band":24}',
                '{"snr_warn_db":NaN}',
                '{"snr_warn_db":Infinity}',
                '{"snr_warn_db":1.0}',
                '{"snr_warn_db":99.0}',
                '{"fade_warn_db":-5.0}',
                '{"fade_warn_db":60.0}',
                '{"collision_warn_pct":1.0}',
                '{"collision_warn_pct":99.0}',
                '{"reset":"true"}',
                '{"enabled":true,"band":"bogus"}',
                '{"enabled":true} trailing',
                '{"enabled":true,"x":[1,2}',
            ):
                code, err = http_json(base + '/api/micmon', 'POST', raw_body=bad_body)
                self.assertEqual(code, 400, f'expected 400 for {bad_body}, got {code}: {err}')
                self.assertFalse(err.get('ok', True))

            # State remained untouched after all rejected POSTs
            _, st_after = http_json(base + '/api/micmon')
            self.assertFalse(st_after['enabled'])
            self.assertEqual(st_after['band'], 'both')

            # Enable dual-band Production Mode (wakes sweeper & enables Band 0 + Band 1)
            code, ok = http_json(base + '/api/micmon', 'POST', {
                'enabled': True,
                'band': 'both',
                'snr_warn_db': 15.0,
                'fade_warn_db': 12.0,
                'collision_warn_pct': 25.0,
            })
            self.assertEqual(code, 200)
            self.assertTrue(ok['ok'])
            self.assertTrue(ok['enabled'])
            self.assertTrue(ok['band_2g4'])
            self.assertTrue(ok['band_5g8'])

            # Wait for dual-band sweeps to accumulate
            snap = None
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                code, snap = http_json(base + '/api/micmon')
                self.assertEqual(code, 200)
                if snap['stats']['sweeps_2g4'] >= 6 and snap['stats']['sweeps_5g8'] >= 6:
                    break
                time.sleep(0.1)
            self.assertIsNotNone(snap)
            self.assertGreaterEqual(snap['stats']['sweeps_2g4'], 6)
            self.assertGreaterEqual(snap['stats']['sweeps_5g8'], 6)
            self.assertFalse(snap['truncated'])

            # Verify 2.4G + 5.8G Wi-Fi/BLE channels populated and demo congested APs flagged
            ch_by_label = {c['label']: c for c in snap['wifi_channels']}
            self.assertEqual(len(snap['wifi_channels']), 22)
            for req_lbl in ('Ch 1', 'Ch 6', 'Ch 11', 'BLE 37', 'BLE 38', 'BLE 39',
                            'Ch 149', 'Ch 153', 'Ch 157', 'Ch 161', 'Ch 165', 'ISM 5855'):
                self.assertIn(req_lbl, ch_by_label)
            self.assertGreaterEqual(ch_by_label['Ch 6']['collision_pct'], 60.0)
            self.assertGreaterEqual(ch_by_label['Ch 149']['collision_pct'], 60.0)

            # Verify Clean-Channel Advisor ranks quiet zones above congested Ch 6 / Ch 149
            zones = snap['clean_zones']
            self.assertGreaterEqual(len(zones), 2)
            scores = [z['score'] for z in zones]
            self.assertEqual(scores, sorted(scores, reverse=True))
            self.assertGreaterEqual(zones[0]['score'], 75)
            self.assertGreater(abs(zones[0]['freq_mhz'] - 2437.0), 8.0)
            self.assertGreater(abs(zones[0]['freq_mhz'] - 5745.0), 8.0)

            # Verify reset clears accumulated stats cleanly
            code, r_ok = http_json(base + '/api/micmon', 'POST', {'enabled': False, 'reset': True})
            self.assertEqual(code, 200)
            self.assertFalse(r_ok['enabled'])
            _, st_reset = http_json(base + '/api/micmon')
            self.assertEqual(st_reset['stats']['sweeps_2g4'], 0)
            self.assertEqual(st_reset['stats']['sweeps_5g8'], 0)
            self.assertEqual(st_reset['mics'], [])

            # Confirm sweeper returns to zero-CPU idle once disabled
            deadline = time.monotonic() + 3.0
            sp_idle = None
            while time.monotonic() < deadline:
                _, sp_idle = http_json(base + '/api/status')
                if sp_idle['state'] == 'idle':
                    break
                time.sleep(0.05)
            self.assertEqual(sp_idle['state'], 'idle')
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
