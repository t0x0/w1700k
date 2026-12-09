# SPDX-License-Identifier: MIT
"""End-to-end verification tests for T3-08: AN7581 8-Core NPU Q15 DDC Coprocessor.

Verifies:
  1. Real RV32IMAC bare-metal firmware compile (firmware/npu/build.py):
     - zero warnings, raw size < 16 KiB, ELF32 soft-float ABI, ZERO FP instructions.
  2. Dual-optimization GCC (-Os -Wstack-usage=16384 AND -O3) + fatal ASAN+UBSAN
     compilation & execution of tests/npu_ddc_check.c (hazard guard, Q15 NCO SFDR,
     MT7996 sign, /2 /4 /8 /16 accuracy & alias rejection, 8-hart concurrent ring).
  3. Silicon & packaging safety invariants:
     - &npu { status = "disabled"; } remains untouched in default DTS.
     - include/hw/ unique macro hygiene passes tools/check_hw_names.py.
     - Default SquashFS package profile headroom stays <= 5,500,000 B.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
NPU_BUILD = ROOT / 'firmware/npu/build.py'
DTS_PATH = ROOT / 'platform/linux/dts/an7581-w1700k-sdr.dts'
CHECK_C = ROOT / 'tests/npu_ddc_check.c'
BRIDGE_C = ROOT / 'services/common/src/npu_ddc.c'


def _has_rv32imac_toolchain() -> bool:
    fw_dir = str(ROOT / 'firmware')
    if fw_dir not in sys.path:
        sys.path.insert(0, fw_dir)
    try:
        import toolchain as fw_toolchain
        fw_toolchain.find_tools(
            ('clang', 'ld.lld', 'llvm-objcopy'),
            architectures=(('rv32imac_zicsr', 'ilp32'),),
        )
        return True
    except (SystemExit, Exception):
        return False


class NpuDdcFirmwareTest(unittest.TestCase):
    @unittest.skipUnless(_has_rv32imac_toolchain(), 'needs RV32IMAC clang/lld/llvm-objcopy or zig (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_rv32imac_firmware_builds_compact_and_zero_fp(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-npu-fw-') as tmp:
            out_dir = Path(tmp)
            r = subprocess.run(
                [sys.executable, str(NPU_BUILD), '--out', str(out_dir)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(r.returncode, 0, f'stdout={r.stdout}\nstderr={r.stderr}')
            fw_bin = out_dir / 'w1700k_npu_ddc.bin'
            fw_elf = out_dir / 'w1700k_npu_ddc.elf'
            fw_json = out_dir / 'npu_firmware.json'
            self.assertTrue(fw_bin.is_file())
            self.assertTrue(fw_elf.is_file())
            self.assertTrue(fw_json.is_file())

            raw_size = fw_bin.stat().st_size
            self.assertGreater(raw_size, 0)
            self.assertLess(raw_size, 16384, f'raw firmware {raw_size} B >= 16 KiB budget')

            meta = json.loads(fw_json.read_text(encoding='utf-8'))
            self.assertEqual(meta['arch'], 'rv32imac_zicsr')
            self.assertEqual(meta['abi'], 'ilp32')
            self.assertEqual(meta['size'], raw_size)
            self.assertEqual(meta['audit']['float_abi'], 0)
            self.assertEqual(meta['audit']['fp_instructions'], 0)
            self.assertGreater(meta['audit']['insn_count'], 100)


class NpuDdcCHarnessTest(unittest.TestCase):
    def _compile_and_run(self, opt_flags: list[str], label: str):
        cc = shutil.which('gcc') or shutil.which('cc')
        if not cc:
            self.skipTest('no host C compiler available')
        with tempfile.TemporaryDirectory(prefix=f'w1700k-npu-{label}-') as tmp:
            exe = Path(tmp) / f'npu_ddc_check_{label}'
            cmd = [
                cc, '-std=c11', *opt_flags,
                '-Wall', '-Wextra', '-Werror',
                f'-I{ROOT / "include"}',
                f'-I{ROOT / "services/common/src"}',
                str(CHECK_C), str(BRIDGE_C),
                '-pthread', '-lm',
                '-o', str(exe),
            ]
            c = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            self.assertEqual(c.returncode, 0, f'{label} compile failed:\n{c.stderr}')
            env = dict(os.environ)
            env.pop('W1700K_NPU_ENABLE', None)
            r = subprocess.run([str(exe)], capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(r.returncode, 0, f'{label} run failed:\n{r.stdout}\n{r.stderr}')
            self.assertIn('ALL T3-08 NPU DDC CHECKS PASSED!', r.stdout)

    def test_gcc_os_stack_usage_and_werror(self):
        cc = shutil.which('gcc') or shutil.which('cc')
        if not cc:
            self.skipTest('no host C compiler available')
        if str(ROOT / 'tools') not in sys.path:
            sys.path.insert(0, str(ROOT / 'tools'))
        import cbuild
        stack_flags = cbuild.first_accepted([cc], [['-Wstack-usage=16384'], []])
        self._compile_and_run(['-Os', *stack_flags], 'os')

    def test_gcc_o3_and_werror(self):
        self._compile_and_run(['-O3'], 'o3')

    def test_fatal_asan_ubsan(self):
        self._compile_and_run(
            ['-O1', '-g', '-fsanitize=address,undefined', '-fno-sanitize-recover=all'],
            'asan_ubsan',
        )


class NpuDdcSafetyAndPackagingTest(unittest.TestCase):
    def test_dts_keeps_npu_disabled_by_default(self):
        dts = DTS_PATH.read_text(encoding='utf-8')
        m = re.search(r'(?ms)^&npu\s*\{(.*?)^\};', dts)
        self.assertIsNotNone(m, '&npu node missing from default DTS')
        self.assertRegex(m.group(1), r'status\s*=\s*"disabled"\s*;')

    def test_hw_headers_unique_names(self):
        r = subprocess.run(
            [sys.executable, str(ROOT / 'tools/check_hw_names.py')],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_pkg_manager_default_headroom_untouched(self):
        r = subprocess.run(
            [sys.executable, str(ROOT / 'tools/pkg_manager.py'), 'validate'],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

        manifest = json.loads((ROOT / 'services/manifest.json').read_text(encoding='utf-8'))
        by_id = {p['id']: p for p in manifest['packages']}
        default_pkgs = [p for p in manifest['packages'] if p.get('default_selected')]
        total = sum(p['est_squashfs_bytes'] for p in default_pkgs)
        self.assertLessEqual(total, 5_500_000, f'default profile {total} B exceeds 5,500,000 B')
        self.assertIn('base', by_id)


if __name__ == '__main__':
    unittest.main()
