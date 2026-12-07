# SPDX-License-Identifier: MIT
"""End-to-end verification tests for T3-10: Authorized Shielded-Lab RF Compliance
Testbed (--with-tx) & Separate Dual-Boot mt76/hostapd Lab Image Recipe.

Verifies:
  1. FCC Part 15.407 (Types 0-5 incl. LFM chirp) & ETSI EN 301 893 (Types 1-6
     incl. staggered PRI & LFM chirp) DFS radar pulse timing (PW, PRI, count,
     SNR) directly on synthesized cs16 & MT7996 raw14 IQ + SigMF v1.2 metadata.
  2. Adjacent-channel blocker waveforms (CW, OFDM, AWGN) spectral offset,
     victim-channel isolation, and Nyquist bounds checking.
  3. Fail-closed shielded-chamber RF safety interlocks (--mode cabled refused
     with exit code 2 and zero files written unless --i-confirm-shielded-chamber
     AND --attenuation-db >= 30 AND safe TX power bounds are met).
  4. Separate dual-boot platform/lab-ap/ recipe validator, overlay generation,
     sh -n syntax check, fail-closed lab-ap-ctl authorization gate, zero-NAND
     tmpfs isolation, 0 B default SDR rootfs impact (pkg_manager.py validate),
     and zero-private-data hygiene.
"""
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
COMPLIANCE_SCRIPT = ROOT / 'tools/lab_compliance.py'
LAB_AP_SCRIPT = ROOT / 'platform/lab-ap/build_lab_ap.py'
LAB_AP_DIR = ROOT / 'platform/lab-ap'
RECEIVER_CFG = ROOT / 'platform/linux/receiver.config'


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lc = _load_module('lab_compliance', COMPLIANCE_SCRIPT)


class DfsComplianceWaveformTest(unittest.TestCase):
    def test_fcc_and_etsi_dfs_profiles_exact_timing_and_sigmf(self):
        cases = [
            ('fcc-type0', 'cs16', lc.DEFAULT_DSP_TX_RATE_HZ, 6),
            ('fcc-type2', 'raw14', lc.DEFAULT_DSP_TX_RATE_HZ, 8),
            ('fcc-type4', 'cs16', 40_000_000.0, 6),
            ('fcc-type5', 'cs16', lc.DEFAULT_DSP_TX_RATE_HZ, 3),
            ('etsi-type1', 'raw14', lc.DEFAULT_DSP_TX_RATE_HZ, 5),
            ('etsi-type4', 'cs16', lc.DEFAULT_DSP_TX_RATE_HZ, 4),
            ('etsi-type5', 'cs16', lc.DEFAULT_DSP_TX_RATE_HZ, 5),
            ('etsi-type6', 'raw14', lc.DEFAULT_DSP_TX_RATE_HZ, 6),
        ]
        with tempfile.TemporaryDirectory(prefix='w1700k-t310-dfs-') as tmp:
            for profile, fmt, fs_hz, pulses in cases:
                with self.subTest(profile=profile, fmt=fmt, fs=fs_hz):
                    out_dir = Path(tmp) / f'{profile}_{fmt}'
                    r = subprocess.run(
                        [
                            sys.executable, str(COMPLIANCE_SCRIPT), 'dfs',
                            '--profile', profile,
                            '--sample-rate-hz', str(fs_hz),
                            '--pulses', str(pulses),
                            '--format', fmt,
                            '--mode', 'loopback',
                            '--out-dir', str(out_dir),
                            '--json',
                        ],
                        capture_output=True, text=True, timeout=60,
                    )
                    self.assertEqual(r.returncode, 0, f'stderr={r.stderr}\nstdout={r.stdout}')
                    audit = json.loads(r.stdout)
                    ver = audit['verification']
                    self.assertTrue(ver['passed'], f'DFS verify failed: {ver}')
                    self.assertEqual(ver['pulses_detected'], pulses)
                    self.assertLessEqual(ver['max_pw_err_us'], ver['tolerance_us'])
                    self.assertLessEqual(ver['max_pri_err_us'], ver['tolerance_us'])
                    self.assertGreaterEqual(ver['snr_db'], 40.0)
                    self.assertFalse(audit['safety']['external_rf_enabled'])
                    self.assertTrue(audit['safety']['epa_off'])

                    iq_path = Path(audit['iq_file'])
                    meta_path = Path(audit['sigmf_meta_file'])
                    self.assertTrue(iq_path.is_file())
                    self.assertTrue(meta_path.is_file())
                    sigmf = json.loads(meta_path.read_text(encoding='utf-8'))
                    self.assertEqual(sigmf['global']['core:version'], '1.2.0')
                    self.assertEqual(sigmf['global']['core:sample_rate'], fs_hz)
                    self.assertEqual(
                        sigmf['global']['core:datatype'],
                        'ci16_le' if fmt == 'cs16' else 'ru32_le',
                    )
                    sha512 = sigmf['global']['core:sha512']
                    self.assertIsInstance(sha512, str)
                    self.assertRegex(sha512, r'^[0-9a-f]{128}$')
                    self.assertEqual(sha512, hashlib.sha512(iq_path.read_bytes()).hexdigest())
                    self.assertEqual(len(sigmf['annotations']), pulses)
                    total_samples = iq_path.stat().st_size // 4
                    for ann in sigmf['annotations']:
                        self.assertLessEqual(ann['core:sample_start'] + ann['core:sample_count'], total_samples)

    def test_fcc_type5_lfm_chirp_frequency_sweep(self):
        # Verify instantaneous frequency sweeps linearly from -B/2 to +B/2 across the 70 us pulse.
        fs_hz = 20_000_000.0
        si, sq, meta = lc.generate_dfs_waveform(
            'fcc-type5', sample_rate_hz=fs_hz, pw_us=60.0, pri_us=200.0,
            pulses=1, chirp_bw_mhz=8.0, lead_us=10.0, tail_us=10.0,
        )
        ann = meta['annotations'][0]
        s0 = ann['core:sample_start']
        plen = ann['core:sample_count']

        def inst_freq_mhz(idx: int) -> float:
            # Phase advance between sample idx and idx + 1: arg(x[n+1] * conj(x[n]))
            re = si[idx + 1] * si[idx] + sq[idx + 1] * sq[idx]
            im = sq[idx + 1] * si[idx] - si[idx + 1] * sq[idx]
            return (math.atan2(im, re) / (2.0 * math.pi)) * fs_hz * 1e-6

        f_start = inst_freq_mhz(s0 + 10)
        f_mid = inst_freq_mhz(s0 + plen // 2)
        f_end = inst_freq_mhz(s0 + plen - 12)
        self.assertLess(f_start, -3.5)
        self.assertAlmostEqual(f_mid, 0.0, delta=0.25)
        self.assertGreater(f_end, +3.5)


class BlockerComplianceWaveformTest(unittest.TestCase):
    def test_cw_ofdm_awgn_blockers_offset_and_victim_isolation(self):
        cases = [
            ('cw', +20.0, 0.0, 80_000_000.0, 'cs16', 0.70),
            ('ofdm', -20.0, 14.0, 80_000_000.0, 'cs16', 0.70),
            ('ofdm', +20.0, 20.0, 80_000_000.0, 'raw14', 0.10),
            ('awgn', +20.0, 12.0, 80_000_000.0, 'raw14', 0.70),
        ]
        with tempfile.TemporaryDirectory(prefix='w1700k-t310-blk-') as tmp:
            for idx, (wf, off_mhz, bw_mhz, fs_hz, fmt, amp) in enumerate(cases):
                with self.subTest(waveform=wf, offset=off_mhz, bw=bw_mhz, fmt=fmt, amp=amp):
                    out_dir = Path(tmp) / f'{idx}_{wf}_{fmt}'
                    r = subprocess.run(
                        [
                            sys.executable, str(COMPLIANCE_SCRIPT), 'blocker',
                            '--waveform', wf,
                            '--offset-mhz', str(off_mhz),
                            '--bw-mhz', str(bw_mhz),
                            '--sample-rate-hz', str(fs_hz),
                            '--samples', '4096',
                            '--amplitude', str(amp),
                            '--format', fmt,
                            '--out-dir', str(out_dir),
                            '--json',
                        ],
                        capture_output=True, text=True, timeout=60,
                    )
                    self.assertEqual(r.returncode, 0, f'stderr={r.stderr}\nstdout={r.stdout}')
                    audit = json.loads(r.stdout)
                    ver = audit['verification']
                    self.assertTrue(ver['passed'], f'blocker verify failed: {ver}')
                    self.assertGreaterEqual(ver['victim_isolation_db'], 25.0)
                    self.assertEqual(audit['safety']['mode'], 'dry-run')

    def test_blocker_rejects_nyquist_overflow_and_zero_bw(self):
        with self.assertRaises(ValueError):
            lc.generate_blocker_waveform('cw', offset_mhz=45.0, sample_rate_hz=80_000_000.0)
        with tempfile.TemporaryDirectory(prefix='w1700k-t310-bw0-') as tmp:
            for wf in ('ofdm', 'awgn'):
                with self.subTest(waveform=wf):
                    out_dir = Path(tmp) / wf
                    r = subprocess.run(
                        [
                            sys.executable, str(COMPLIANCE_SCRIPT), 'blocker',
                            '--waveform', wf,
                            '--offset-mhz', '20',
                            '--bw-mhz', '0',
                            '--samples', '512',
                            '--out-dir', str(out_dir),
                        ],
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(r.returncode, 2, r.stderr)
                    self.assertFalse(out_dir.exists())


class ShieldedChamberInterlockTest(unittest.TestCase):
    def _run_cabled(self, out_dir: Path, extra_args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                sys.executable, str(COMPLIANCE_SCRIPT), 'dfs',
                '--profile', 'fcc-type0',
                '--pulses', '2',
                '--pri-us', '200',
                '--mode', 'cabled',
                '--out-dir', str(out_dir),
                *extra_args,
            ],
            capture_output=True, text=True, timeout=30,
        )

    def test_cabled_mode_fails_closed_without_confirmation_or_attenuation(self):
        refusal_cases = [
            ('no_confirm_no_atten', []),
            ('confirm_no_atten', ['--i-confirm-shielded-chamber']),
            ('atten_only_no_confirm', ['--attenuation-db', '40']),
            ('atten_too_low', ['--i-confirm-shielded-chamber', '--attenuation-db', '29.9']),
            ('atten_negative', ['--i-confirm-shielded-chamber', '--attenuation-db', '-10']),
            ('atten_nan', ['--i-confirm-shielded-chamber', '--attenuation-db', 'nan']),
            ('tx_power_too_high', ['--i-confirm-shielded-chamber', '--attenuation-db', '40', '--tx-power-dbm', '5']),
            ('delivered_too_high', ['--i-confirm-shielded-chamber', '--attenuation-db', '30', '--tx-power-dbm', '0.5']),
        ]
        with tempfile.TemporaryDirectory(prefix='w1700k-t310-refuse-') as tmp:
            for label, extra in refusal_cases:
                with self.subTest(case=label):
                    out_dir = Path(tmp) / label
                    r = self._run_cabled(out_dir, extra)
                    self.assertEqual(r.returncode, 2, f'{label} should refuse with exit 2: {r.stderr}')
                    self.assertIn('REFUSED:', r.stderr)
                    self.assertFalse(out_dir.exists(), f'{label} must write zero output files on refusal')

    def test_rejects_path_traversal_name_and_non_finite_params(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-t310-bad-') as tmp:
            out_dir = Path(tmp) / 'out'
            bad_invocations = [
                ['dfs', '--profile', 'fcc-type0', '--pulses', '2', '--pri-us', '200', '--name', '../escape'],
                ['dfs', '--profile', 'fcc-type0', '--pulses', '2', '--pri-us', '200', '--center-freq-mhz', 'nan'],
                ['dfs', '--profile', 'fcc-type0', '--pulses', '2', '--pri-us', '200', '--mode', 'dry-run', '--attenuation-db', 'nan'],
                ['dfs', '--profile', 'fcc-type0', '--pulses', '2', '--pri-us', '200', '--mode', 'loopback', '--attenuation-db', 'inf'],
                ['blocker', '--waveform', 'cw', '--offset-mhz', 'inf', '--samples', '512'],
            ]
            for argv in bad_invocations:
                with self.subTest(argv=argv):
                    r = subprocess.run(
                        [sys.executable, str(COMPLIANCE_SCRIPT), *argv, '--out-dir', str(out_dir)],
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(r.returncode, 2, r.stderr)
                    self.assertFalse(out_dir.exists())

    def test_cabled_mode_succeeds_with_explicit_confirmation_and_safe_bounds(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-t310-cabled-') as tmp:
            out_dir = Path(tmp) / 'ok'
            r = self._run_cabled(
                out_dir,
                ['--i-confirm-shielded-chamber', '--attenuation-db', '40', '--tx-power-dbm', '-10', '--json'],
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            audit = json.loads(r.stdout)
            self.assertEqual(audit['safety']['mode'], 'cabled')
            self.assertTrue(audit['safety']['shielded_chamber_confirmed'])
            self.assertEqual(audit['safety']['attenuation_db'], 40.0)
            self.assertEqual(audit['safety']['delivered_power_dbm'], -50.0)


class SeparateLabApRecipeTest(unittest.TestCase):
    def test_lab_ap_check_and_overlay_generation(self):
        r_chk = subprocess.run(
            [sys.executable, str(LAB_AP_SCRIPT), '--check', '--json'],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(r_chk.returncode, 0, r_chk.stdout + r_chk.stderr)
        report = json.loads(r_chk.stdout)
        self.assertTrue(report['ok'], report['errors'])
        self.assertEqual(report['default_sdr_rootfs_delta_bytes'], 0)
        self.assertLessEqual(report['projected_bytes'], 7_618_560)

        with tempfile.TemporaryDirectory(prefix='w1700k-t310-labap-') as tmp:
            out_dir = Path(tmp) / 'overlay'
            r_gen = subprocess.run(
                [sys.executable, str(LAB_AP_SCRIPT), '--output', str(out_dir), '--json'],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r_gen.returncode, 0, r_gen.stdout + r_gen.stderr)

            ctl = out_dir / 'usr/sbin/lab-ap-ctl'
            self.assertTrue(ctl.is_file())
            self.assertTrue((out_dir / 'etc/lab-ap/hostapd-wpa2-wpa3-pmf.conf').is_file())
            self.assertTrue((out_dir / 'etc/lab-ap/hostapd-eap-lab.conf').is_file())
            self.assertTrue((out_dir / 'etc/lab-ap/dnsmasq-lab.conf').is_file())
            self.assertTrue((out_dir / 'kernel-lab-ap.fragment').is_file())
            self.assertTrue((out_dir / 'lab-ap-manifest.json').is_file())

            sh_bin = shutil.which('sh')
            if sh_bin:
                r_sh = subprocess.run([sh_bin, '-n', str(ctl)], capture_output=True, text=True)
                self.assertEqual(r_sh.returncode, 0, r_sh.stderr)

                # lab-ap-ctl verify succeeds against generated configs, while start refuses without auth.
                env = dict(
                    os.environ,
                    LAB_CONF_DIR=str(out_dir / 'etc/lab-ap'),
                    LAB_RUN_DIR=str(Path(tmp) / 'run'),
                    LAB_WORK_DIR=str(Path(tmp) / 'work'),
                    LAB_AP_AUTHORIZED='0',
                )
                r_ver = subprocess.run([sh_bin, str(ctl), 'verify'], capture_output=True, text=True, env=env)
                self.assertEqual(r_ver.returncode, 0, r_ver.stderr)
                r_start = subprocess.run([sh_bin, str(ctl), 'start'], capture_output=True, text=True, env=env)
                self.assertNotEqual(r_start.returncode, 0)
                self.assertIn('REFUSED', r_start.stderr)

            # build_lab_ap.py must refuse writing into default SDR platform/rootfs or platform/linux.
            for forbidden in (ROOT / 'platform/rootfs/lab-ap-forbidden', ROOT / 'platform/linux/lab-ap-forbidden'):
                r_forbid = subprocess.run(
                    [sys.executable, str(LAB_AP_SCRIPT), '--output', str(forbidden)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r_forbid.returncode, 2, r_forbid.stderr)
                self.assertIn('REFUSED', r_forbid.stderr)
                self.assertFalse(forbidden.exists())

    def test_zero_impact_on_default_sdr_rootfs_and_zero_private_data(self):
        # 1. Default Linux SDR kernel config remains WLAN-free & bridge-free.
        rcv = RECEIVER_CFG.read_text(encoding='utf-8')
        self.assertIn('# CONFIG_WLAN is not set', rcv)
        self.assertNotIn('CONFIG_MT7996E=', rcv)

        # 2. Default SquashFS manifest stays <= 5,500,000 B and validates cleanly.
        r_pkg = subprocess.run(
            [sys.executable, str(ROOT / 'tools/pkg_manager.py'), 'validate'],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(r_pkg.returncode, 0, r_pkg.stdout + r_pkg.stderr)
        manifest = json.loads((ROOT / 'services/manifest.json').read_text(encoding='utf-8'))
        default_total = sum(p['est_squashfs_bytes'] for p in manifest['packages'] if p.get('default_selected'))
        self.assertLessEqual(default_total, 5_500_000)

        # 3. Zero private MACs (only RFC 7042 02:00:00:* permitted) across T3-10 files.
        mac_re = re.compile(r'\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b')
        for p in [COMPLIANCE_SCRIPT, *sorted(LAB_AP_DIR.glob('*'))]:
            if not p.is_file():
                continue
            text = p.read_text(encoding='utf-8')
            for mac in mac_re.findall(text):
                self.assertTrue(
                    mac.lower().startswith('02:00:00:'),
                    f'{p.relative_to(ROOT)} contains non-documentation MAC {mac}',
                )


if __name__ == '__main__':
    unittest.main()
