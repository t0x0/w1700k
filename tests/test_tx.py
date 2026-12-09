# SPDX-License-Identifier: MIT
"""Unit tests for the full-duplex 3-band TX SDR service (services/tx/)."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
TX_DIR = ROOT / 'services/tx'
OVERLAY = ROOT / 'platform/rootfs/overlay'
TX_SCRIPT = OVERLAY / 'usr/sbin/w1700k-tx'


class TxServiceTests(unittest.TestCase):
    def test_overlay_and_defaults_are_safe(self):
        script = TX_SCRIPT
        conf = OVERLAY / 'etc/w1700k/tx.conf'
        self.assertTrue(script.is_file())
        self.assertTrue(os.access(script, os.X_OK))
        text = conf.read_text()
        self.assertIn('TX_ENABLE=0', text)
        self.assertIn('TX_MODE=loopback', text)

    def test_inittab_wires_tx_run(self):
        inittab = (OVERLAY / 'etc/inittab').read_text()
        self.assertIn('::respawn:/usr/sbin/w1700k-tx run', inittab)

    def test_w1700k_tx_shell_syntax(self):
        res = subprocess.run(['sh', '-n', str(TX_SCRIPT)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    @unittest.skipUnless(sys.platform == 'linux', 'POSIX /dev/null + /proc shell test')
    def test_w1700k_tx_stop_ownership_gating(self):
        """w1700k-tx stop skips `w1700k-txd stop` unless TX was running or owned state.json."""
        with tempfile.TemporaryDirectory(prefix='w1700k-tx-stop-') as td:
            root = Path(td)
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            run_dir = root / 'run'
            state_file = root / 'state.json'
            txd_log = root / 'txd.log'
            pid_file = root / 'txd.pid'

            fake_txd = bin_dir / 'w1700k-txd'
            fake_txd.write_text(f'#!/bin/sh\necho "$*" >> "{txd_log}"\n')
            fake_txd.chmod(0o755)

            fake_pidof = bin_dir / 'pidof'
            fake_pidof.write_text(
                '#!/bin/sh\n'
                'for arg in "$@"; do\n'
                f'  if [ "$arg" = "w1700k-txd" ] || [ "$arg" = "{fake_txd}" ]; then\n'
                f'    if [ -r "{pid_file}" ]; then\n'
                f'      p=$(cat "{pid_file}")\n'
                '      if [ -n "$p" ] && [ -r "/proc/$p/stat" ]; then\n'
                '        st=$(awk \'{print $3}\' "/proc/$p/stat" 2>/dev/null)\n'
                '        if [ "$st" != "Z" ] && [ "$st" != "X" ]; then\n'
                '          echo "$p"\n'
                '          exit 0\n'
                '        fi\n'
                '      fi\n'
                '    fi\n'
                '  fi\n'
                'done\n'
                'exit 1\n'
            )
            fake_pidof.chmod(0o755)

            env = dict(os.environ)
            env['PATH'] = f'{bin_dir}:{env.get("PATH", "")}'
            env['W1700K_TX_RUN'] = str(run_dir)
            env['W1700K_STATE'] = str(state_file)
            env['W1700K_DEVICE'] = '/dev/null'
            env['W1700K_TXD'] = str(fake_txd)

            def run_stop():
                return subprocess.run(
                    ['sh', str(TX_SCRIPT), 'stop'],
                    env=env, capture_output=True, text=True, timeout=10,
                )

            # 1. TX not running and no state file -> MUST skip `w1700k-txd stop`
            run_dir.mkdir(exist_ok=True)
            (run_dir / 'wanted').write_text('')
            (run_dir / 'status.json').write_text('{"state":"running"}\n')
            res = run_stop()
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((run_dir / 'hold').is_file())
            self.assertFalse((run_dir / 'wanted').exists())
            self.assertFalse((run_dir / 'status.json').exists())
            self.assertFalse(txd_log.exists(), 'idle stop must NOT invoke w1700k-txd stop')

            # 2. TX not running and state belongs to another service -> MUST skip and keep state
            state_file.write_text('{"session":"sniffer","pid":99999}\n')
            res = run_stop()
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(txd_log.exists(), 'must NOT invoke w1700k-txd stop for non-TX state')
            self.assertTrue(state_file.is_file(), 'must NOT delete non-TX state file')

            # 3. TX not running, stale state has "session":"tx" -> MUST invoke `w1700k-txd stop` & remove state
            state_file.write_text('{"session":"tx","pid":99999}\n')
            res = run_stop()
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(txd_log.is_file(), 'TX-owned state must invoke w1700k-txd stop')
            self.assertEqual(txd_log.read_text().strip().splitlines(), ['stop'])
            self.assertFalse(state_file.exists(), 'TX state file must be cleared after stop')
            txd_log.unlink()

            # 4. w1700k-txd WAS running (no state file) -> kills daemon AND invokes `w1700k-txd stop`
            proc = subprocess.Popen(['sleep', '30'])
            reaper = threading.Thread(target=proc.wait, daemon=True)
            reaper.start()
            try:
                pid_file.write_text(str(proc.pid))
                res = run_stop()
                self.assertEqual(res.returncode, 0, res.stderr)
                reaper.join(timeout=5)
                self.assertIsNotNone(proc.poll(), 'running daemon must be terminated')
                self.assertTrue(txd_log.is_file(), 'running TX daemon must invoke w1700k-txd stop')
                self.assertEqual(txd_log.read_text().strip().splitlines(), ['stop'])
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                pid_file.unlink(missing_ok=True)
                txd_log.unlink(missing_ok=True)

            # 5. w1700k-txd WAS running, but radio is held by another service -> kills daemon, skips HW stop
            state_file.write_text('{"session":"sniffer","pid":99999}\n')
            proc2 = subprocess.Popen(['sleep', '30'])
            reaper2 = threading.Thread(target=proc2.wait, daemon=True)
            reaper2.start()
            try:
                pid_file.write_text(str(proc2.pid))
                res = run_stop()
                self.assertEqual(res.returncode, 0, res.stderr)
                reaper2.join(timeout=5)
                self.assertIsNotNone(proc2.poll())
                self.assertFalse(txd_log.exists(), 'must NOT touch hardware when another service holds radio')
            finally:
                if proc2.poll() is None:
                    proc2.kill()
                    proc2.wait(timeout=5)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux GCC + ASan/UBSan C unit test')
    def test_tx_stop_hal_c_unit_tests(self):
        """Strict GCC (-Os -Wall -Wextra -Werror) + ASan/UBSan C tests for w1700k-txd stop & ensure_radio_up."""
        cc = shutil.which('gcc') or shutil.which('cc')
        self.assertIsNotNone(cc, 'needs gcc/cc')
        gen_dir = TX_DIR / 'build/gen'
        with tempfile.TemporaryDirectory(prefix='w1700k-tx-stop-c-') as td:
            td_path = Path(td)
            inc_gen = gen_dir
            if not (gen_dir / 'dsp_tx_blob.h').is_file() or not (gen_dir / 'wm_helper_blob.h').is_file():
                inc_gen = td_path / 'gen'
                inc_gen.mkdir()
                (inc_gen / 'dsp_tx_blob.h').write_text('static const uint32_t dsp_tx_blob[] = { 0u };\n')
                (inc_gen / 'wm_helper_blob.h').write_text('static const uint32_t wm_helper_blob[] = { 0u };\n')

            common_inc = [
                f'-I{inc_gen}',
                f'-I{TX_DIR / "src"}',
                f'-I{ROOT / "services/common/src"}',
                f'-I{ROOT / "include"}',
                f'-I{ROOT / "include/uapi"}',
                f'-I{ROOT / "firmware"}',
            ]
            srcs = [
                str(ROOT / 'tests/tx_stop_check.c'),
                str(ROOT / 'services/common/src/radio.c'),
            ]

            # 1. Strict GCC -Os -Wall -Wextra -Werror build & run
            exe_os = td_path / 'tx_stop_check_os'
            build_os = subprocess.run(
                [cc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-pthread',
                 *common_inc, *srcs, '-lm', '-o', str(exe_os)],
                capture_output=True, text=True,
            )
            self.assertEqual(build_os.returncode, 0, build_os.stderr)
            run_os = subprocess.run([str(exe_os)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run_os.returncode, 0, run_os.stderr + run_os.stdout)
            self.assertIn('ALL tx_stop_check TESTS PASSED', run_os.stdout)

            # 2. Fatal ASan + UBSan build & run
            exe_asan = td_path / 'tx_stop_check_asan'
            build_asan = subprocess.run(
                [cc, '-std=gnu11', '-O1', '-g',
                 '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                 '-fno-omit-frame-pointer',
                 '-Wall', '-Wextra', '-Werror', '-pthread',
                 *common_inc, *srcs, '-lm', '-o', str(exe_asan)],
                capture_output=True, text=True,
            )
            self.assertEqual(build_asan.returncode, 0, build_asan.stderr)
            env = dict(os.environ)
            env['ASAN_OPTIONS'] = 'detect_leaks=1:halt_on_error=1'
            env['UBSAN_OPTIONS'] = 'halt_on_error=1:print_stacktrace=1'
            run_asan = subprocess.run([str(exe_asan)], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(run_asan.returncode, 0, run_asan.stderr + run_asan.stdout)
            self.assertIn('ALL tx_stop_check TESTS PASSED', run_asan.stdout)

    def test_dsp_and_wm_blobs_fit_in_tcm_and_sram(self):
        dsp_bin = TX_DIR / 'build/gen/dsp_tx.bin'
        wm_bin = TX_DIR / 'build/gen/wm_helper.bin'
        if not dsp_bin.is_file() or not wm_bin.is_file():
            self.skipTest('services/tx blobs not built yet')
        self.assertGreater(dsp_bin.stat().st_size, 1024)
        self.assertLessEqual(dsp_bin.stat().st_size, 65536)
        self.assertGreater(wm_bin.stat().st_size, 64)
        self.assertLessEqual(wm_bin.stat().st_size, 1024)

    def test_host_binary_usage(self):
        binary = TX_DIR / 'build/host/w1700k-txd'
        if not binary.is_file():
            self.skipTest('services/tx host binary not built yet')
        res = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)
        self.assertIn('w1700k-txd', res.stderr)
        self.assertIn('autocal', res.stderr)
        self.assertIn('serve', res.stderr)


if __name__ == '__main__':
    unittest.main()
