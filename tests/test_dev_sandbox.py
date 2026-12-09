#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""End-to-end integration tests for T1-12 Hardware-Free Local Multi-Service Dev Sandbox
(tools/dev_sandbox.py).

Verifies:
  1. CLI --help, argument validation, PEP 723 / stdlib-only / zero-shell=True hygiene,
     and clear missing-binary error reporting.
  2. End-to-end --smoke --json across all real host-built daemons (w1700k-hubd,
     w1700k-radard --demo, w1700k-ddcd --synth-tone-hz, w1700k-meshd, w1700k-sigwatchd,
     w1700k-esb-videod, w1700k-gpsd), plus --mock-gps fallback and --mesh-nodes 2 cluster.
  3. Single-radio mutual exclusion in mock service wrappers (both direct CLI and via
     Hub POST /api/action), companion service semantics, and live /api/captures burst capture.
  4. Clean SIGTERM teardown with zero orphan/zombie child processes and temp run dir cleanup.
  5. Zero NAND / rootfs footprint (services/manifest.json & tools/pkg_manager.py validate).
"""
from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SANDBOX_SCRIPT = ROOT / 'tools/dev_sandbox.py'
MANIFEST_PATH = ROOT / 'services/manifest.json'
PKG_MANAGER = ROOT / 'tools/pkg_manager.py'


def _load_sandbox_module():
    spec = importlib.util.spec_from_file_location('dev_sandbox', SANDBOX_SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _pid_alive(pid: int) -> bool:
    """Return True if PID exists and is not a zombie."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    stat_path = Path(f'/proc/{pid}/stat')
    if stat_path.is_file():
        try:
            txt = stat_path.read_text(encoding='utf-8', errors='replace')
            rparen = txt.rfind(')')
            if rparen > 0:
                state = txt[rparen + 2:rparen + 3]
                if state == 'Z':
                    return True  # Treat zombie as still-present failure!
        except OSError:
            pass
    return True


class DevSandboxCliAndHygieneTest(unittest.TestCase):
    def test_help_and_executable_pep723_header(self):
        self.assertTrue(SANDBOX_SCRIPT.is_file())
        self.assertTrue(os.access(SANDBOX_SCRIPT, os.X_OK), 'tools/dev_sandbox.py must be executable')
        src = SANDBOX_SCRIPT.read_text(encoding='utf-8')
        self.assertTrue(src.startswith('#!/usr/bin/env -S uv run --script\n'))
        self.assertIn('# /// script', src)
        self.assertIn('# dependencies = []', src)

        tree = ast.parse(src, filename=str(SANDBOX_SCRIPT))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == 'shell':
                        self.assertFalse(
                            isinstance(kw.value, ast.Constant) and kw.value.value is True,
                            'tools/dev_sandbox.py must never pass shell=True',
                        )

        res = subprocess.run([sys.executable, str(SANDBOX_SCRIPT), '--help'], capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 0, res.stderr)
        for flag in ('--listen', '--port', '--mesh-nodes', '--synth-tone-hz', '--build', '--smoke', '--json'):
            self.assertIn(flag, res.stdout)

    def test_argument_validation_and_loopback_default(self):
        mod = _load_sandbox_module()
        parser = mod.build_arg_parser()
        defaults = parser.parse_args([])
        self.assertEqual(defaults.listen, '127.0.0.1')
        self.assertEqual(defaults.mesh_nodes, 1)

        bad_ip = subprocess.run(
            [sys.executable, str(SANDBOX_SCRIPT), '--listen', 'not-an-ip', '--smoke'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(bad_ip.returncode, 0)

        bad_nodes = subprocess.run(
            [sys.executable, str(SANDBOX_SCRIPT), '--mesh-nodes', '9', '--smoke'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(bad_nodes.returncode, 0)

    def test_missing_binary_reports_clear_error_without_build(self):
        mod = _load_sandbox_module()
        orig = dict(mod.REQUIRED_DAEMONS)
        try:
            mod.REQUIRED_DAEMONS['hub'] = (
                ROOT / 'services/hub/build/host/does-not-exist-hubd',
                ROOT / 'services/hub/build.py',
            )
            with self.assertRaises(FileNotFoundError) as ctx:
                mod.ensure_host_binaries(auto_build=False)
            msg = str(ctx.exception)
            self.assertIn('Missing required host-built daemon binaries', msg)
            self.assertIn('--build', msg)
            self.assertIn('services/hub/build.py host', msg)
        finally:
            mod.REQUIRED_DAEMONS.clear()
            mod.REQUIRED_DAEMONS.update(orig)

    def test_auto_build_invokes_build_script_for_missing_binary(self):
        mod = _load_sandbox_module()
        orig = dict(mod.REQUIRED_DAEMONS)
        orig_run = mod.subprocess.run
        called: list[list[str]] = []
        with tempfile.TemporaryDirectory(prefix='w1700k-sbx-autobuild-') as td:
            fake_bin = Path(td) / 'w1700k-hubd'

            def fake_run(cmd, **kwargs):
                called.append(list(cmd))
                fake_bin.write_bytes(b'stub')
                return subprocess.CompletedProcess(cmd, 0)

            try:
                for name, (_path, script) in orig.items():
                    if name == 'hub':
                        mod.REQUIRED_DAEMONS[name] = (fake_bin, script)
                    else:
                        existing = Path(td) / f'existing-{name}'
                        existing.write_bytes(b'stub')
                        mod.REQUIRED_DAEMONS[name] = (existing, script)
                mod.subprocess.run = fake_run
                resolved = mod.ensure_host_binaries(auto_build=True, include_gps=False)
                self.assertEqual(resolved['hub'], fake_bin)
                self.assertEqual(len(called), 1)
                self.assertEqual(called[0][-2:], [str(ROOT / 'services/hub/build.py'), 'host'])
            finally:
                mod.subprocess.run = orig_run
                mod.REQUIRED_DAEMONS.clear()
                mod.REQUIRED_DAEMONS.update(orig)

    def test_zero_nand_footprint_and_manifest_valid(self):
        manifest_text = MANIFEST_PATH.read_text(encoding='utf-8')
        self.assertNotIn('dev_sandbox', manifest_text, 'host-only dev_sandbox.py must not be in services/manifest.json')
        res = subprocess.run([sys.executable, str(PKG_MANAGER), 'validate'], capture_output=True, text=True, timeout=15)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class DevSandboxEndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        mod = _load_sandbox_module()
        mod.ensure_host_binaries(auto_build=True, include_gps=True)

    def test_smoke_json_single_node_end_to_end(self):
        res = subprocess.run(
            [sys.executable, str(SANDBOX_SCRIPT), '--smoke', '--json'],
            capture_output=True, text=True, timeout=45,
        )
        self.assertEqual(res.returncode, 0, f'smoke failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}')
        report = json.loads(res.stdout)
        self.assertTrue(report['ok'], json.dumps(report, indent=2))
        self.assertEqual(report['failed'], 0)
        self.assertEqual(report['mesh_nodes'], 1)

        by_name = {c['name']: c for c in report['checks']}
        expected = {
            'hub_spa',
            'hub_api_status',
            'hub_api_services',
            'hub_api_captures',
            'hub_api_mesh_state',
            'svc_sigwatch_spa',
            'svc_sigwatch_audit',
            'svc_radar_spa',
            'svc_radar_status',
            'svc_ddc_spa',
            'svc_ddc_status',
            'svc_esb_video_spa',
            'svc_esb_video_snapshot',
            'svc_gpsview_spa',
            'svc_gpsview_status',
        }
        self.assertTrue(expected.issubset(by_name.keys()))
        for name in expected:
            self.assertTrue(by_name[name]['ok'], f'{name} failed: {by_name[name]}')
            self.assertEqual(by_name[name]['status'], 200)
        self.assertIn('self=sbx-1', by_name['hub_api_mesh_state']['detail'])
        self.assertIn('passive_only=True', by_name['svc_sigwatch_audit']['detail'])
        self.assertIn('lat=37.0, lon=-122.0', by_name['svc_gpsview_status']['detail'])

    def test_smoke_json_two_node_mesh_cluster(self):
        res = subprocess.run(
            [sys.executable, str(SANDBOX_SCRIPT), '--smoke', '--mesh-nodes', '2', '--json'],
            capture_output=True, text=True, timeout=45,
        )
        self.assertEqual(res.returncode, 0, f'2-node smoke failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}')
        report = json.loads(res.stdout)
        self.assertTrue(report['ok'], json.dumps(report, indent=2))
        self.assertEqual(report['mesh_nodes'], 2)
        by_name = {c['name']: c for c in report['checks']}
        self.assertIn('cluster_size=2', by_name['hub_api_mesh_state']['detail'])
        self.assertIn('leader=sbx-1', by_name['hub_api_mesh_state']['detail'])

    def test_smoke_json_mock_gps_fallback(self):
        res = subprocess.run(
            [sys.executable, str(SANDBOX_SCRIPT), '--smoke', '--mock-gps', '--json'],
            capture_output=True, text=True, timeout=45,
        )
        self.assertEqual(res.returncode, 0, f'mock-gps smoke failed:\n{res.stdout}\n{res.stderr}')
        report = json.loads(res.stdout)
        self.assertTrue(report['ok'], json.dumps(report, indent=2))
        by_name = {c['name']: c for c in report['checks']}
        self.assertTrue(by_name['svc_gpsview_status']['ok'])
        self.assertIn('lat=37.0, lon=-122.0', by_name['svc_gpsview_status']['detail'])

    def test_single_radio_mutual_exclusion_wrappers_and_hub_actions(self):
        mod = _load_sandbox_module()
        with mod.DevSandbox(listen='127.0.0.1', hub_port=0, mesh_nodes=1) as sb:
            hub_port = sb.ports['hub']

            def svc_status(svc: str) -> tuple[int, dict]:
                r = subprocess.run([str(sb.scripts[svc]), 'status'], capture_output=True, text=True, timeout=5)
                return r.returncode, json.loads(r.stdout)

            def wanted_radio_owners() -> list[str]:
                active = []
                for svc in mod.RADIO_OWNERS:
                    rc, st = svc_status(svc)
                    if rc == 0 and st['wanted'] and not st['held']:
                        active.append(svc)
                return active

            # Initial state: sniffer owns the radio
            self.assertEqual(wanted_radio_owners(), ['sniffer'])

            # Start elrs via Hub POST /api/action -> must preempt sniffer
            code, _, body = mod.http_request('127.0.0.1', hub_port, 'POST', '/api/action', {'service': 'elrs', 'action': 'start'})
            self.assertEqual(code, 200, body)
            self.assertEqual(wanted_radio_owners(), ['elrs'])
            rc_snif, st_snif = svc_status('sniffer')
            self.assertEqual(rc_snif, 1)
            self.assertTrue(st_snif['held'])
            self.assertEqual(st_snif['active_radio_owner'], 'elrs')

            # Start esb via Hub POST /api/action -> must preempt elrs
            code, _, body = mod.http_request('127.0.0.1', hub_port, 'POST', '/api/action', {'service': 'esb', 'action': 'start'})
            self.assertEqual(code, 200, body)
            self.assertEqual(wanted_radio_owners(), ['esb'])

            # Independent service gpsview stop/start must NOT disturb radio owner esb
            code, _, body = mod.http_request('127.0.0.1', hub_port, 'POST', '/api/action', {'service': 'gpsview', 'action': 'stop'})
            self.assertEqual(code, 200, body)
            self.assertEqual(wanted_radio_owners(), ['esb'])
            code, _, body = mod.http_request('127.0.0.1', hub_port, 'POST', '/api/action', {'service': 'gpsview', 'action': 'start'})
            self.assertEqual(code, 200, body)
            self.assertEqual(wanted_radio_owners(), ['esb'])

            # Companion sigwatch start -> ensures parent sniffer owns radio (preempting esb)
            code, _, body = mod.http_request('127.0.0.1', hub_port, 'POST', '/api/action', {'service': 'sigwatch', 'action': 'start'})
            self.assertEqual(code, 200, body)
            self.assertEqual(wanted_radio_owners(), ['sniffer'])

            # Companion sigwatch stop -> leaves sniffer owning the radio
            code, _, body = mod.http_request('127.0.0.1', hub_port, 'POST', '/api/action', {'service': 'sigwatch', 'action': 'stop'})
            self.assertEqual(code, 200, body)
            self.assertEqual(wanted_radio_owners(), ['sniffer'])

            # Stop sniffer -> releases radio cleanly (session becomes null)
            code, _, body = mod.http_request('127.0.0.1', hub_port, 'POST', '/api/action', {'service': 'sniffer', 'action': 'stop'})
            self.assertEqual(code, 200, body)
            self.assertEqual(wanted_radio_owners(), [])
            _, st_after = svc_status('sniffer')
            self.assertIsNone(st_after['active_radio_owner'])

            # Exercise Hub /api/captures burst capture against synthetic sniffer PCAPng feed
            code, _, body = mod.http_request(
                '127.0.0.1', hub_port, 'POST', '/api/captures/start',
                {'source': 'sniffer', 'duration_s': 10, 'max_mb': 1, 'label': 'sandbox_ci'},
            )
            self.assertEqual(code, 200, body)
            fname = json.loads(body.decode('utf-8'))['filename']
            deadline = time.monotonic() + 3.0
            written = 0
            while time.monotonic() < deadline:
                _, _, craw = mod.http_request('127.0.0.1', hub_port, 'GET', '/api/captures')
                cap = json.loads(craw.decode('utf-8'))
                written = int(cap['active'].get('bytes_written', 0))
                if written > 64:
                    break
                time.sleep(0.05)
            self.assertGreater(written, 64, 'expected synthetic sniffer PCAPng bytes in RAM capture')
            code, _, sbody = mod.http_request('127.0.0.1', hub_port, 'POST', '/api/captures/stop')
            self.assertEqual(code, 200, sbody)
            self.assertTrue((sb.captures_dir / fname).is_file())
            self.assertEqual((sb.captures_dir / fname).read_bytes()[:4], b'\x0a\x0d\x0d\x0a')

            # Verify SigWatch tri-band Wi-Fi PCAPng + passive BLE PTY + ESB HID fusion live
            deadline = time.monotonic() + 4.0
            sw_st = {}
            while time.monotonic() < deadline:
                _, _, sraw = mod.http_request('127.0.0.1', hub_port, 'GET', '/svc/sigwatch/api/status')
                sw_st = json.loads(sraw.decode('utf-8'))
                if sw_st.get('wifi_connected') and sw_st.get('ble_connected') and sw_st.get('ble_advs', 0) >= 1:
                    break
                time.sleep(0.05)
            self.assertTrue(sw_st.get('wifi_connected'), sw_st)
            self.assertTrue(sw_st.get('ble_connected'), sw_st)
            self.assertGreaterEqual(sw_st.get('wifi_2g', 0), 1)
            self.assertGreaterEqual(sw_st.get('wifi_5g', 0), 1)
            self.assertGreaterEqual(sw_st.get('wifi_6g', 0), 1)
            self.assertGreaterEqual(sw_st.get('ble_advs', 0), 1)

    def test_clean_sigterm_teardown_zero_orphans_and_temp_dir_removed(self):
        proc = subprocess.Popen(
            [sys.executable, str(SANDBOX_SCRIPT), '--port', '0', '--mesh-nodes', '2', '--json'],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        info = None
        try:
            # Read multi-line JSON startup object printed once all daemons are ready
            buf = ''
            deadline = time.monotonic() + 20.0
            assert proc.stdout is not None
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    err = proc.stderr.read() if proc.stderr else ''
                    self.fail(f'dev_sandbox exited prematurely rc={proc.returncode}: {err}')
                line = proc.stdout.readline()
                if not line:
                    time.sleep(0.02)
                    continue
                buf += line
                if buf.strip().endswith('}'):
                    try:
                        info = json.loads(buf)
                        break
                    except json.JSONDecodeError:
                        pass
            self.assertIsNotNone(info, f'did not receive startup JSON; got: {buf!r}')
            pids = info['pids']
            run_dir = Path(info['run_dir'])
            self.assertGreaterEqual(len(pids), 6)
            self.assertTrue(run_dir.is_dir())
            for name, pid in pids.items():
                self.assertTrue(_pid_alive(pid), f'expected {name} pid={pid} alive while running')

            # Send SIGTERM and confirm graceful exit + zero orphan processes + temp dir cleanup
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=10)
            self.assertEqual(rc, 0, f'expected clean exit 0 on SIGTERM, got {rc}')

            # Allow kernel a brief moment to finalize process reaping
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                still_alive = {n: p for n, p in pids.items() if _pid_alive(p)}
                if not still_alive:
                    break
                time.sleep(0.05)
            still_alive = {n: p for n, p in pids.items() if _pid_alive(p)}
            self.assertEqual(still_alive, {}, f'orphan/zombie daemon processes survived SIGTERM: {still_alive}')
            self.assertFalse(run_dir.exists(), f'temp run_dir was not removed: {run_dir}')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()


if __name__ == '__main__':
    unittest.main()
