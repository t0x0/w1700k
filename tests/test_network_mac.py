# SPDX-License-Identifier: MIT
"""Unit tests for deterministic per-unit MAC assignment in w1700k-network."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
NET_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-network'


class DeterministicMacNetworkScriptTest(unittest.TestCase):
    def _run_network(self, td: Path, *, cal_blob=None, serial_txt=None, extra_conf=''):
        sys_net = td / 'sys-net'
        for ifn in ('eth0', 'eth1', 'eth2', 'lan3', 'lan4'):
            d = sys_net / ifn
            d.mkdir(parents=True)
            (d / 'address').write_text('de:ad:be:ef:00:01\n', encoding='utf-8')

        mtd_dir = td / 'dev'
        mtd_dir.mkdir()
        proc_mtd = td / 'proc-mtd'
        if cal_blob is not None:
            proc_mtd.write_text('dev:    size   erasesize  name\nmtd2: 00200000 00020000 "calibration"\n',
                                encoding='utf-8')
            (mtd_dir / 'mtd2ro').write_bytes(cal_blob)
        else:
            proc_mtd.write_text('dev:    size   erasesize  name\n', encoding='utf-8')

        ser_file = td / 'serial-number'
        if serial_txt is not None:
            ser_file.write_text(serial_txt, encoding='utf-8')

        conf = td / 'network.conf'
        conf.write_text('NET_MODE=auto\n' + extra_conf, encoding='utf-8')

        fake_netd = td / 'w1700k-netd'
        fake_netd.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        fake_netd.chmod(0o755)

        ip_log = td / 'ip.log'
        fake_ip = td / 'ip'
        fake_ip.write_text(f'#!/bin/sh\necho "$*" >> "{ip_log}"\nexit 0\n', encoding='utf-8')
        fake_ip.chmod(0o755)

        env = dict(
            os.environ,
            W1700K_NETWORK_CONF=str(conf),
            W1700K_NETD=str(fake_netd),
            W1700K_PROC_MTD=str(proc_mtd),
            W1700K_MTD_DIR=str(mtd_dir),
            W1700K_SERIAL_FILE=str(ser_file),
            W1700K_SYS_NET=str(sys_net),
            W1700K_IP_BIN=str(fake_ip),
        )
        res = subprocess.run(['sh', str(NET_SCRIPT)], capture_output=True, text=True, env=env)
        lines = ip_log.read_text(encoding='utf-8').splitlines() if ip_log.is_file() else []
        return res, lines

    def test_factory_lan_mac_and_msb_wraparound_ordering(self):
        sh_chk = subprocess.run(['sh', '-n', str(NET_SCRIPT)], capture_output=True, text=True)
        self.assertEqual((sh_chk.returncode, sh_chk.stderr), (0, ''))

        with tempfile.TemporaryDirectory(prefix='w1700k-mac-cal-') as td:
            blob = b'manufacturer=Sim\x00lan_mac=02:11:22:FF:FF:FE\x00serial_number=SIM-0001\x00'
            res, lines = self._run_network(Path(td), cal_blob=blob)
            self.assertEqual(res.returncode, 0, res.stderr)

            mac_cmds = [ln for ln in lines if ' address ' in ln]
            self.assertEqual(mac_cmds, [
                'link set dev eth0 address 02:11:22:ff:ff:fe',
                'link set dev eth1 address 02:11:22:00:00:00',
                'link set dev eth2 address 02:11:22:00:00:01',
                'link set dev lan3 address 02:11:22:ff:ff:fe',
                'link set dev lan4 address 02:11:22:ff:ff:ff',
            ])
            # All MAC assignments MUST happen BEFORE bringing eth0 UP
            first_up = next(i for i, ln in enumerate(lines) if ln.endswith(' up'))
            last_mac = max(i for i, ln in enumerate(lines) if ' address ' in ln)
            self.assertLess(last_mac, first_up)

    def test_serial_fallback_deterministic_locally_administered_unicast(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-mac-ser-') as td:
            # Multicast lan_mac must be ignored -> falls back to serial_number SHA-256
            blob = b'lan_mac=01:02:03:04:05:06\x00serial_number=SIM-UNIT-99\x00'
            res1, lines1 = self._run_network(Path(td), cal_blob=blob)
            self.assertEqual(res1.returncode, 0, res1.stderr)
            macs1 = [ln for ln in lines1 if ' address ' in ln]
            self.assertEqual(len(macs1), 5)

            # Check first octet is locally-administered unicast (bit 0 == 0, bit 1 == 1)
            eth0_mac = macs1[0].split()[-1]
            b0 = int(eth0_mac.split(':')[0], 16)
            self.assertEqual(b0 & 0x03, 0x02, f'expected locally administered unicast MAC, got {eth0_mac}')
            # All 5 interfaces share the exact same 3 MSBs
            msbs = {ln.split()[-1][:8] for ln in macs1}
            self.assertEqual(len(msbs), 1)

        with tempfile.TemporaryDirectory(prefix='w1700k-mac-ser2-') as td2:
            res2, lines2 = self._run_network(Path(td2), serial_txt='SIM-UNIT-99\n')
            self.assertEqual(res2.returncode, 0, res2.stderr)
            macs2 = [ln for ln in lines2 if ' address ' in ln]
            self.assertEqual(macs1, macs2)

    def test_missing_calibration_and_serial_is_safe_noop(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-mac-none-') as td:
            res, lines = self._run_network(Path(td))
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(any(' address ' in ln for ln in lines))


if __name__ == '__main__':
    unittest.main()
