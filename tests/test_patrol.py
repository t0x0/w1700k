# SPDX-License-Identifier: MIT
"""Integration & security tests for T1-08 (Single-Radio Patrol Mode Mission Scheduler):
  1. Strict GCC (-Os -Wall -Wextra -Werror -Wstack-usage=16384) & ASAN+UBSAN C unit tests
     (tests/patrol_check.c).
  2. Live w1700k-hubd Patrol Mode state machine:
     - Built-in missions (counter-uas, ism-audit, full-sweep) + --missions override (tx rejected)
     - Strict API validation (400 on tx/sdr/dwell bounds/unknown, 405 on wrong method, 409 when idle)
     - Real-time slot rotation with single-radio handoff (stop prev -> start next)
     - Companion service launch (sniffer + sigwatch) and PKG-01 missing-service graceful skip
     - Sticky dwell live trigger from /run/w1700k-droneid/status.json, hold past base dwell, and release
     - POST /api/patrol/next immediate slot advance & cycle increment
     - Manual override safety: GPS toggle preserves Patrol, radio service /api/action auto-stops Patrol
     - Zero-CDN Hub SPA Patrol Mode panel, relative ./api/patrol paths, and node --check JS syntax
"""
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
HUB_HTML = ROOT / 'services/hub/web/index.html'


class PatrolCoreCTest(unittest.TestCase):
    def test_c_unit_strict_and_asan(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-patrol-c-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        srcs = [
            str(ROOT / 'tests/patrol_check.c'),
            str(ROOT / 'services/hub/src/patrol.c'),
        ]
        inc = [f'-I{ROOT / "services/hub/src"}']

        if str(ROOT / 'tools') not in sys.path:
            sys.path.insert(0, str(ROOT / 'tools'))
        import cbuild
        stack_flags = cbuild.first_accepted([gcc], [['-Wstack-usage=16384'], []])

        strict_bin = tmp / 'patrol_check_strict'
        r1 = subprocess.run(
            [gcc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', *stack_flags,
             *inc, *srcs, '-lm', '-o', str(strict_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        run1 = subprocess.run([str(strict_bin)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run1.returncode, 0, run1.stderr)
        self.assertIn('ALL PASS', run1.stdout)

        asan_bin = tmp / 'patrol_check_asan'
        r2 = subprocess.run(
            [gcc, '-std=gnu11', '-g', '-O1', '-Wall', '-Wextra', '-Werror',
             '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
             *inc, *srcs, '-lm', '-o', str(asan_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        run2 = subprocess.run([str(asan_bin)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run2.returncode, 0, run2.stderr)
        self.assertIn('ALL PASS', run2.stdout)


@unittest.skipUnless(HUB_BIN.is_file(), f'build {HUB_BIN} first (uv run services/hub/build.py host)')
class PatrolLiveHubTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-patrol-hub-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.log = self.tmp / 'actions.log'
        self.log.write_text('')
        self.state_file = self.tmp / 'state.json'
        self.status_file = self.tmp / 'hub-status.json'
        self.port_file = self.tmp / 'port'
        self.missions_file = self.tmp / 'missions.json'

        # Custom missions.json with one valid profile and one forbidden tx profile (must be ignored)
        self.missions_file.write_text(json.dumps({
            'missions': [
                {
                    'id': 'forbidden-tx',
                    'name': 'Bad TX',
                    'slots': [{'service': 'tx', 'dwell_s': 10}],
                },
                {
                    'id': 'lab-quick',
                    'name': 'Lab Quick Sweep',
                    'description': 'Custom test profile',
                    'slots': [
                        {'service': 'droneid', 'dwell_s': 5, 'sticky_max_s': 12, 'sticky_idle_s': 3},
                        {'service': 'fpv', 'dwell_s': 5, 'sticky_max_s': 10},
                        {'service': 'elrs', 'dwell_s': 5, 'sticky_max_s': 0},
                    ],
                },
            ],
        }))

        self.run_dirs = {}
        self.scripts = {}
        # Intentionally leave 'fpv' uninstalled (missing script) to verify PKG-01 skip_missing!
        all_svcs = (
            'sniffer', 'sigwatch', 'gpsview', 'spectrum', 'radar',
            'elrs', 'esb', 'esb-video', 'droneid', 'ddc', 'fpv', 'sdr',
        )
        for name in all_svcs:
            rdir = self.tmp / f'run-{name}'
            rdir.mkdir()
            (rdir / 'hold').write_text('')
            self.run_dirs[name] = rdir
            sc = self.tmp / f'ctl-{name}'
            self.scripts[name] = sc
            if name == 'fpv':
                continue  # missing executable wrapper
            sc.write_text(
                '#!/bin/sh\n'
                f'echo "{name}:$*" >> "{self.log}"\n'
                'case "$1" in\n'
                f'  start) rm -f "{rdir}/hold"; : > "{rdir}/wanted"; echo "started {name}" ;;\n'
                f'  stop)  rm -f "{rdir}/wanted" "{rdir}/status.json"; : > "{rdir}/hold"; echo "stopped {name}" ;;\n'
                '  *)     exit 2 ;;\n'
                'esac\n'
            )
            sc.chmod(0o755)

        self.gps_script = self.tmp / 'ctl-gps'
        self.gps_script.write_text(
            '#!/bin/sh\n'
            f'echo "gps:$*" >> "{self.log}"\n'
            'case "$1" in\n'
            '  status) echo "gps=on"; echo "start=on"; echo "port=on" ;;\n'
            '  on|off) echo "gps=$1" ;;\n'
            '  *) exit 2 ;;\n'
            'esac\n'
        )
        self.gps_script.chmod(0o755)

        self.proc = subprocess.Popen(
            [
                str(HUB_BIN),
                '--listen', '127.0.0.1', '--port', '0',
                '--state', str(self.state_file),
                '--status', str(self.status_file),
                '--port-file', str(self.port_file),
                '--missions', str(self.missions_file),
                '--gps-script', str(self.gps_script),
                '--sniffer-script', str(self.scripts['sniffer']), '--sniffer-run', str(self.run_dirs['sniffer']),
                '--sigwatch-script', str(self.scripts['sigwatch']), '--sigwatch-run', str(self.run_dirs['sigwatch']),
                '--gpsview-script', str(self.scripts['gpsview']), '--gpsview-run', str(self.run_dirs['gpsview']),
                '--spectrum-script', str(self.scripts['spectrum']), '--spectrum-run', str(self.run_dirs['spectrum']),
                '--radar-script', str(self.scripts['radar']), '--radar-run', str(self.run_dirs['radar']),
                '--elrs-script', str(self.scripts['elrs']), '--elrs-run', str(self.run_dirs['elrs']),
                '--esb-script', str(self.scripts['esb']), '--esb-run', str(self.run_dirs['esb']),
                '--esb-video-script', str(self.scripts['esb-video']), '--esb-video-run', str(self.run_dirs['esb-video']),
                '--droneid-script', str(self.scripts['droneid']), '--droneid-run', str(self.run_dirs['droneid']),
                '--ddc-script', str(self.scripts['ddc']), '--ddc-run', str(self.run_dirs['ddc']),
                '--fpv-script', str(self.scripts['fpv']), '--fpv-run', str(self.run_dirs['fpv']),
                '--sdr-script', str(self.scripts['sdr']), '--sdr-run', str(self.run_dirs['sdr']),
                '--tx-script', str(self.tmp / 'no-tx'), '--tx-run', str(self.tmp / 'run-tx'),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(self._stop_hub)
        deadline = time.monotonic() + 5.0
        while not self.port_file.is_file() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(self.port_file.is_file(), 'hub did not write port file')
        self.port = int(self.port_file.read_text().strip())

    def _stop_hub(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2)
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()

    def req(self, method, path, payload=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        body = json.dumps(payload).encode() if payload is not None else b''
        hdrs = {'Content-Type': 'application/json'} if payload is not None else {}
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, json.loads(raw.decode())

    def wait_until(self, predicate, timeout=8.0, step=0.1):
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            last = predicate()
            if last:
                return last
            time.sleep(step)
        return last

    def test_missions_validation_and_spa(self):
        code, st = self.req('GET', '/api/patrol')
        self.assertEqual(code, 200)
        self.assertFalse(st['active'])
        self.assertEqual(st['state'], 'idle')
        ids = [m['id'] for m in st['missions']]
        self.assertEqual(ids, ['counter-uas', 'ism-audit', 'full-sweep', 'lab-quick'])
        self.assertNotIn('forbidden-tx', ids)

        # Missing fpv wrapper is marked installed=False in counter-uas
        cuas = st['missions'][0]
        fpv_slot = [s for s in cuas['slots'] if s['service'] == 'fpv'][0]
        self.assertFalse(fpv_slot['installed'])

        # Strict validation rejections
        for bad in (
            {},
            {'mission': 'no-such-mission'},
            {'slots': [{'service': 'tx', 'dwell_s': 10}]},
            {'slots': [{'service': 'sdr', 'dwell_s': 10}]},
            {'slots': [{'service': 'elrs', 'dwell_s': 4}]},
            {'slots': [{'service': 'elrs', 'dwell_s': 3601}]},
            {'slots': [{'service': 'elrs', 'dwell_s': 10, 'sticky_max_s': 601}]},
            {'slots': [{'service': 'fpv', 'dwell_s': 10}]},  # uninstalled only
            {'slots': []},
        ):
            c, d = self.req('POST', '/api/patrol/start', bad)
            self.assertEqual(c, 400, f'{bad} -> {c} {d}')
            self.assertFalse(d['ok'])

        # Method guards & idle next guard
        c, _ = self.req('POST', '/api/patrol', {})
        self.assertEqual(c, 405)
        c, _ = self.req('GET', '/api/patrol/start')
        self.assertEqual(c, 405)
        c, _ = self.req('POST', '/api/patrol/next')
        self.assertEqual(c, 409)

        # Zero-CDN SPA checks & node --check
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        conn.request('GET', '/')
        resp = conn.getresponse()
        html = resp.read().decode()
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertIn('id="patrol-panel"', html)
        self.assertIn('./api/patrol/start', html)
        self.assertIn('./api/patrol/stop', html)
        self.assertIn('./api/patrol/next', html)
        self.assertNotRegex(html, r'https?://(cdn\.|unpkg\.|cdnjs\.|fonts\.googleapis)')
        if shutil.which('node'):
            m = re.search(r'<script>(.*)</script>', html, re.S)
            self.assertIsNotNone(m)
            js_file = self.tmp / 'hub_spa.js'
            js_file.write_text(m.group(1))
            nr = subprocess.run(['node', '--check', str(js_file)], capture_output=True, text=True)
            self.assertEqual(nr.returncode, 0, nr.stderr)

    def test_live_sticky_dwell_rotation_skip_and_manual_override(self):
        # 1. Start lab-quick: droneid (5s, sticky_max=12, idle=3) -> fpv (missing!) -> elrs (5s, sticky=0)
        code, res = self.req('POST', '/api/patrol/start', {'mission': 'lab-quick'})
        self.assertEqual(code, 200, res)
        self.assertTrue(res['ok'])
        self.assertEqual(res['current_service'], 'droneid')

        # Wait for transition to finish and droneid to become active
        st = self.wait_until(lambda: (
            d if (d := self.req('GET', '/api/patrol')[1])['state'] == 'active' else None
        ), timeout=3.0)
        self.assertIsNotNone(st)
        self.assertEqual(st['current_service'], 'droneid')
        self.assertIn('droneid:start', self.log.read_text().splitlines())

        # 2. Trigger sticky dwell around t=3.2s (3.2 + 3.0 = 6.2s > 5.0s base dwell!)
        time.sleep(3.2)
        (self.run_dirs['droneid'] / 'status.json').write_text(
            json.dumps({'state': 'running', 'drones_active': 1, 'packets': 42})
        )
        st = self.wait_until(lambda: (
            d if (d := self.req('GET', '/api/patrol')[1])['sticky_active'] else None
        ), timeout=2.5)
        self.assertIsNotNone(st, 'sticky dwell did not engage on active drone contact')
        self.assertTrue(st['sticky_active'])
        self.assertGreaterEqual(st['sticky_extended_s'], 1)
        self.assertIn('droneid active=1', st['sticky_detail'])

        # Confirm slot is STILL droneid past the original 5s base dwell!
        time.sleep(1.5)
        _, st_hold = self.req('GET', '/api/patrol')
        self.assertEqual(st_hold['current_service'], 'droneid')
        self.assertTrue(st_hold['sticky_active'])

        # 3. Clear drone contact -> wait for 3s idle release -> should skip missing fpv and rotate to elrs
        (self.run_dirs['droneid'] / 'status.json').write_text(
            json.dumps({'state': 'running', 'drones_active': 0, 'packets': 42})
        )
        st_rot = self.wait_until(lambda: (
            d if (d := self.req('GET', '/api/patrol')[1])['current_service'] == 'elrs'
            and d['state'] == 'active' else None
        ), timeout=6.0)
        self.assertIsNotNone(st_rot, 'patrol did not release sticky dwell and rotate to elrs')
        reasons = [ev['reason'] for ev in st_rot['timeline']]
        self.assertIn('sticky_extend', reasons)
        self.assertIn('sticky_release', reasons)
        self.assertIn('skip_missing', reasons)

        # Verify single-radio ordering: droneid:stop ran BEFORE elrs:start
        lines = self.log.read_text().splitlines()
        self.assertIn('droneid:stop', lines)
        self.assertIn('elrs:start', lines)
        self.assertLess(lines.index('droneid:stop'), lines.index('elrs:start'))

        # 4. Immediate next slot via POST /api/patrol/next wraps back to droneid (cycle 2)
        c, nxt = self.req('POST', '/api/patrol/next')
        self.assertEqual(c, 200, nxt)
        self.assertEqual(nxt['current_service'], 'droneid')
        self.assertEqual(nxt['cycle'], 2)
        st_c2 = self.wait_until(lambda: (
            d if (d := self.req('GET', '/api/patrol')[1])['state'] == 'active'
            and d['current_service'] == 'droneid' else None
        ), timeout=3.0)
        self.assertIsNotNone(st_c2)

        # 5. Non-radio GPS action must NOT stop Patrol Mode
        c, gres = self.req('POST', '/api/action', {'service': 'gps', 'action': 'on'})
        self.assertEqual(c, 200, gres)
        _, st_after_gps = self.req('GET', '/api/patrol')
        self.assertTrue(st_after_gps['active'], 'non-radio GPS action must not stop Patrol Mode')

        # 6. Manual radio action MUST cleanly auto-stop Patrol Mode so Patrol never fights operator
        c, ares = self.req('POST', '/api/action', {'service': 'esb', 'action': 'start'})
        self.assertEqual(c, 200, ares)
        self.assertTrue(ares['ok'])
        _, st_after_manual = self.req('GET', '/api/patrol')
        self.assertFalse(st_after_manual['active'])
        self.assertEqual(st_after_manual['state'], 'idle')
        self.assertEqual(st_after_manual['timeline'][-1]['reason'], 'manual_stop')
        self.assertIn('esb start', st_after_manual['timeline'][-1]['detail'])

    def test_counter_uas_companion_and_stop_current(self):
        self.log.write_text('')
        c, res = self.req('POST', '/api/patrol/start', {'mission': 'counter-uas'})
        self.assertEqual(c, 200, res)
        st = self.wait_until(lambda: (
            d if (d := self.req('GET', '/api/patrol')[1])['state'] == 'active' else None
        ), timeout=3.0)
        self.assertIsNotNone(st)
        self.assertEqual(st['current_service'], 'sniffer')
        self.assertEqual(st['current_companion'], 'sigwatch')
        lines = self.log.read_text().splitlines()
        self.assertIn('sniffer:start', lines)
        self.assertIn('sigwatch:start', lines)
        self.assertLess(lines.index('sniffer:start'), lines.index('sigwatch:start'))

        # Stop patrol with stop_current=true stops sniffer without touching sigwatch/gps
        c, sres = self.req('POST', '/api/patrol/stop', {'stop_current': True})
        self.assertEqual(c, 200, sres)
        self.assertTrue(sres['stopped'])
        stopped_ok = self.wait_until(lambda: 'sniffer:stop' in self.log.read_text().splitlines(), timeout=2.0)
        self.assertTrue(stopped_ok)
        self.assertNotIn('sigwatch:stop', self.log.read_text().splitlines())

        # Custom ad-hoc slots via POST /api/patrol/start + SigWatch ALERT sticky dwell
        c, cres = self.req('POST', '/api/patrol/start', {
            'name': 'Ad-Hoc SigWatch',
            'slots': [
                {'service': 'sniffer', 'companion': 'sigwatch', 'dwell_s': 5, 'sticky_max_s': 20, 'sticky_idle_s': 4},
                {'service': 'spectrum', 'dwell_s': 5, 'sticky_max_s': 0},
            ],
        })
        self.assertEqual(c, 200, cres)
        self.assertEqual(cres['mission_id'], 'custom')
        self.assertEqual(cres['mission_name'], 'Ad-Hoc SigWatch')
        st = self.wait_until(lambda: (
            d if (d := self.req('GET', '/api/patrol')[1])['state'] == 'active' else None
        ), timeout=3.0)
        self.assertIsNotNone(st)

        # Write SigWatch ALERT at t=2s -> 2+4=6s > 5s dwell -> sticky_active engages!
        time.sleep(2.0)
        (self.run_dirs['sigwatch'] / 'status.json').write_text(
            json.dumps({'state': 'running', 'threat_level': 'ALERT', 'threat_score': 75, 'alerts': 2})
        )
        st_sw = self.wait_until(lambda: (
            d if (d := self.req('GET', '/api/patrol')[1])['sticky_active'] else None
        ), timeout=2.5)
        self.assertIsNotNone(st_sw, 'sigwatch ALERT did not trigger sticky dwell on sniffer slot')
        self.assertIn('sigwatch ALERT', st_sw['sticky_detail'])

        c, _ = self.req('POST', '/api/patrol/stop', {})
        self.assertEqual(c, 200)


if __name__ == '__main__':
    unittest.main()
