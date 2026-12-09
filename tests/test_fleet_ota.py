# SPDX-License-Identifier: MIT
"""Unit tests for tools/fleet_ota.py TC-20 per-node provision safety gates and rolling OTA logic."""
from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load_fleet_ota():
    spec = importlib.util.spec_from_file_location('fleet_ota_mod', ROOT / 'tools/fleet_ota.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fo = _load_fleet_ota()


class FleetOtaSafetyAndOrderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-fota-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _make_node_scratch(
        self,
        name: str,
        auth_bytes: bytes,
        net_bytes: bytes,
        *,
        symlink_net: bool = False,
    ) -> tuple[Path, Path]:
        sc = self.tmp / name
        prov = sc / 'provision'
        sqtools = sc / 'sqtools'
        prov.mkdir(parents=True)
        sqtools.mkdir(parents=True)
        img = prov / 'rootfs-10.77.0.1.squashfs'
        img.write_bytes(b'hsqs_' + name.encode('utf-8'))

        ex_auth = self.tmp / f'{name}_auth'
        ex_net = self.tmp / f'{name}_net'
        ex_auth.write_bytes(auth_bytes)
        ex_net.write_bytes(net_bytes)

        un = sqtools / 'unsquashfs'
        if symlink_net:
            net_cmd = 'ln -s /etc/passwd "$dest/etc/w1700k/network.conf"\n'
        else:
            net_cmd = f'cp "{ex_net}" "$dest/etc/w1700k/network.conf"\n'
        un.write_text(
            '#!/bin/sh\n'
            'dest=""\n'
            'while [ $# -gt 0 ]; do\n'
            '  if [ "$1" = "-d" ]; then dest="$2"; shift 2; continue; fi\n'
            '  shift\n'
            'done\n'
            'mkdir -p "$dest/root/.ssh" "$dest/etc/w1700k"\n'
            f'cp "{ex_auth}" "$dest/root/.ssh/authorized_keys"\n'
            + net_cmd +
            'exit 0\n',
            encoding='utf-8',
            newline='\n',
        )
        un.chmod(0o755)
        return sc, img

    def test_build_rolling_order_filters_offline_unpaired_and_deduplicates(self):
        raw = {
            'order': [
                {'node_id': 'ldr', 'ip': '10.77.0.1', 'http_port': 80, 'is_leader': True, 'paired': True, 'online': True},
                {'node_id': 'fol1', 'ip': '10.77.0.2', 'http_port': 80, 'is_leader': False, 'paired': True, 'online': True},
                {'node_id': 'fol1', 'ip': '10.77.0.2', 'http_port': 80, 'is_leader': False, 'paired': True, 'online': True},
                {'node_id': 'dup_ip', 'ip': '10.77.0.2', 'http_port': 80, 'is_leader': False, 'paired': True, 'online': True},
                {'node_id': 'off1', 'ip': '10.77.0.3', 'http_port': 80, 'is_leader': False, 'paired': True, 'online': False},
                {'node_id': 'unp1', 'ip': '10.77.0.4', 'http_port': 80, 'is_leader': False, 'paired': False, 'online': True},
                {'node_id': 'fol2', 'ip': '10.77.0.5', 'http_port': 80, 'is_leader': False, 'paired': True, 'online': True},
            ]
        }
        order = fo.build_rolling_order(raw)
        self.assertEqual([n['node_id'] for n in order], ['fol1', 'fol2', 'ldr'])
        self.assertEqual([n['step'] for n in order], [1, 2, 3])

    def test_parse_node_scratch_specs_and_resolution_modes(self):
        mapping = fo.parse_node_scratch_specs([
            '10.77.0.2=/tmp/sc-fol',
            'ldr1=/tmp/sc-ldr',
        ])
        self.assertEqual(mapping['10.77.0.2'], Path('/tmp/sc-fol'))
        self.assertEqual(mapping['ldr1'], Path('/tmp/sc-ldr'))

        with self.assertRaises(ValueError):
            fo.parse_node_scratch_specs(['badspec_no_equals'])
        with self.assertRaises(ValueError):
            fo.parse_node_scratch_specs(['bad/key=/tmp/x'])

        # 1. Explicit --node-scratch override wins over --scratch template
        n1 = {'node_id': 'fol1', 'ip': '10.77.0.2'}
        sc1, img1 = fo.resolve_node_sandbox_scratch(n1, None, Path('/tmp/sc-{ip}'), mapping)
        self.assertEqual(sc1, Path('/tmp/sc-fol').resolve())
        self.assertEqual(img1, sc1 / fo.SANDBOX_IMAGE_REL)

        # 2. {ip} and {node_id} templates expand per node
        n2 = {'node_id': 'fol2', 'ip': '10.77.0.3'}
        sc2, img2 = fo.resolve_node_sandbox_scratch(n2, None, Path('/tmp/sc-{ip}-{node_id}'), None)
        self.assertEqual(sc2, Path('/tmp/sc-10.77.0.3-fol2').resolve())
        self.assertEqual(img2, sc2 / fo.SANDBOX_IMAGE_REL)

        # 3. Auto-detection of <scratch>/<ip> subdirectory
        base_sc = self.tmp / 'fleet_base'
        sub_img = base_sc / '10.77.0.3' / fo.SANDBOX_IMAGE_REL
        sub_img.parent.mkdir(parents=True)
        sub_img.write_bytes(b'hsqs')
        sc3, img3 = fo.resolve_node_sandbox_scratch(n2, None, base_sc, None)
        self.assertEqual(sc3, (base_sc / '10.77.0.3').resolve())
        self.assertEqual(img3, sub_img.resolve())

    def test_run_rolling_ota_aborts_on_leaderless_or_split_brain(self):
        img = self.tmp / 'fake.squashfs'
        img.write_bytes(b'hsqs')
        # Leaderless cluster -> SAFETY ABORT
        res0 = fo.run_rolling_ota(
            plan=[{'node_id': 'f1', 'ip': '10.77.0.2', 'is_leader': False}],
            leader_spec='10.77.0.1:80',
            image=img,
            stage_fn=lambda *a: None,
        )
        self.assertFalse(res0['ok'])
        self.assertIn('expected exactly 1 cluster leader', res0['error'])

        # 2-leader split-brain -> SAFETY ABORT
        res2 = fo.run_rolling_ota(
            plan=[
                {'node_id': 'l1', 'ip': '10.77.0.1', 'is_leader': True},
                {'node_id': 'l2', 'ip': '10.77.0.2', 'is_leader': True},
            ],
            leader_spec='10.77.0.1:80',
            image=img,
            stage_fn=lambda *a: None,
        )
        self.assertFalse(res2['ok'])
        self.assertIn('found 2', res2['error'])

    @unittest.skipUnless(os.name == 'posix', 'fake sqtools use POSIX shell scripts')
    def test_tc20_heterogeneous_single_scratch_aborts_before_staging_node1(self):
        auth = b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestFleetKey test@example\n'
        net_ldr = b'EXPORT_ADDRESS=10.77.0.1/24\n'
        net_fol = b'EXPORT_ADDRESS=10.77.0.2/24\n'
        # Single scratch baked only for leader (10.77.0.1)
        sc_shared, _ = self._make_node_scratch('shared', auth, net_ldr)

        plan = [
            {'node_id': 'ldr1', 'ip': '10.77.0.1', 'is_leader': True},
            {'node_id': 'fol1', 'ip': '10.77.0.2', 'is_leader': False},
        ]
        live_by_ip = {
            '10.77.0.1': f'{hashlib.sha256(auth).hexdigest()}  /root/.ssh/authorized_keys\n'
                         f'{hashlib.sha256(net_ldr).hexdigest()}  /etc/w1700k/network.conf\n',
            '10.77.0.2': f'{hashlib.sha256(auth).hexdigest()}  /root/.ssh/authorized_keys\n'
                         f'{hashlib.sha256(net_fol).hexdigest()}  /etc/w1700k/network.conf\n',
        }
        staged_nodes = []

        def fake_ssh(ip, key, remote_cmd, timeout=30):
            return subprocess.CompletedProcess([], 0, stdout=live_by_ip[ip], stderr='')

        with mock.patch.object(fo.sys, 'platform', 'linux'), \
                mock.patch.object(fo, '_ssh_cmd', side_effect=fake_ssh):
            res = fo.run_rolling_ota(
                plan=plan,
                leader_spec='10.77.0.1:80',
                image=None,
                scratch=sc_shared,
                stage_fn=lambda n, img, k: staged_nodes.append(n['node_id']),
                verify_fn=lambda n, k, t: (True, 'ok'),
                confirm_fn=lambda n, k: None,
                rejoin_fn=lambda l, n, t: True,
                provision_check_fn=fo.verify_node_provision_match,
            )
        self.assertFalse(res['ok'])
        self.assertEqual(staged_nodes, [], 'Node 1 MUST NOT be staged when any node fails TC-20 credential gate')
        self.assertEqual(res['aborted_node'], 'fol1')
        self.assertIn('SAFETY ABORT: refusing to stage mismatched provisioned file(s)', res['error'])

    @unittest.skipUnless(os.name == 'posix', 'fake sqtools use POSIX shell scripts')
    def test_tc20_per_node_scratch_and_paperclip_lower_auth_succeeds(self):
        auth = b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestFleetKey test@example\n'
        net_ldr = b'EXPORT_ADDRESS=10.77.0.1/24\n'
        net_fol = b'EXPORT_ADDRESS=10.77.0.2/24\n'
        sc_ldr, _ = self._make_node_scratch('sc_ldr', auth, net_ldr)
        sc_fol, _ = self._make_node_scratch('sc_fol', auth, net_fol)

        plan = [
            {'node_id': 'ldr1', 'ip': '10.77.0.1', 'is_leader': True},
            {'node_id': 'fol1', 'ip': '10.77.0.2', 'is_leader': False},
        ]
        # Follower has active paperclip keyslot -> probe returns /.lower/root/.ssh/authorized_keys
        live_by_ip = {
            '10.77.0.1': f'{hashlib.sha256(auth).hexdigest()}  /root/.ssh/authorized_keys\n'
                         f'{hashlib.sha256(net_ldr).hexdigest()}  /etc/w1700k/network.conf\n',
            '10.77.0.2': f'{hashlib.sha256(auth).hexdigest()}  /.lower/root/.ssh/authorized_keys\n'
                         f'{hashlib.sha256(net_fol).hexdigest()}  /etc/w1700k/network.conf\n',
        }
        staged_order = []

        def fake_ssh(ip, key, remote_cmd, timeout=30):
            return subprocess.CompletedProcess([], 0, stdout=live_by_ip[ip], stderr='')

        with mock.patch.object(fo.sys, 'platform', 'linux'), \
                mock.patch.object(fo, '_ssh_cmd', side_effect=fake_ssh):
            res = fo.run_rolling_ota(
                plan=plan,
                leader_spec='10.77.0.1:80',
                image=None,
                node_scratches={'10.77.0.1': sc_ldr, '10.77.0.2': sc_fol},
                stage_fn=lambda n, img, k: staged_order.append((n['node_id'], n.get('_scratch'))),
                verify_fn=lambda n, k, t: (True, 'ok'),
                confirm_fn=lambda n, k: None,
                rejoin_fn=lambda l, n, t: True,
                provision_check_fn=fo.verify_node_provision_match,
            )
        self.assertTrue(res['ok'], res.get('error'))
        self.assertEqual([x[0] for x in staged_order], ['fol1', 'ldr1'])
        self.assertEqual(staged_order[0][1], str(sc_fol.resolve()))
        self.assertEqual(staged_order[1][1], str(sc_ldr.resolve()))

    @unittest.skipUnless(os.name == 'posix', 'fake sqtools use POSIX shell scripts')
    def test_tc20_rejects_symlink_inside_squashfs_image(self):
        auth = b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestFleetKey test@example\n'
        net = b'EXPORT_ADDRESS=10.77.0.1/24\n'
        sc, img = self._make_node_scratch('sym_sc', auth, net, symlink_net=True)
        with mock.patch.object(fo.sys, 'platform', 'linux'):
            ok, msg = fo.verify_node_provision_match({'node_id': 'ldr1', 'ip': '10.77.0.1'}, img, sc, None)
        self.assertFalse(ok)
        self.assertIn('symlink component forbidden', msg)

    def test_leader_rejoin_requires_online_peer_in_multinode_cluster(self):
        leader_node = {'node_id': 'ldr1', 'ip': '10.77.0.1', 'is_leader': True, '_cluster_size': 2}
        # First poll: leader sees 0 online peers (isolated!); second poll: 1 online paired peer -> rejoined!
        states = [
            {'self': {'node_id': 'ldr1'}, 'peers': [{'node_id': 'fol1', 'paired': True, 'online': False}]},
            {'self': {'node_id': 'ldr1'}, 'peers': [{'node_id': 'fol1', 'paired': True, 'online': True}]},
        ]
        calls = []

        def fake_get(host, port, path):
            calls.append((host, port, path))
            return states.pop(0)

        with mock.patch.object(fo, 'http_get_json', side_effect=fake_get), \
                mock.patch.object(fo.time, 'sleep', return_value=None):
            ok = fo._default_wait_rejoin('10.77.0.1:80', leader_node, timeout=30)
        self.assertTrue(ok)
        self.assertEqual(len(calls), 2)

    def test_reboot_disconnect_rc255_is_tolerated_in_default_stage(self):
        node = {'node_id': 'fol1', 'ip': '10.77.0.2', 'is_leader': False}
        sc = self.tmp / 'sc_reb'
        img = sc / fo.SANDBOX_IMAGE_REL
        img.parent.mkdir(parents=True)
        img.write_bytes(b'hsqs')
        node['_scratch'] = str(sc)

        ssh_calls = []

        def fake_ssh(ip, key, cmd, timeout=30):
            ssh_calls.append(cmd)
            if 'boot_id' in cmd:
                return subprocess.CompletedProcess([], 0, stdout='boot-uuid-1\n', stderr='')
            if 'reboot' in cmd:
                return subprocess.CompletedProcess([], 255, stdout='', stderr='Connection closed by remote host')
            return subprocess.CompletedProcess([], 0, stdout='', stderr='')

        with mock.patch.object(fo, 'verify_node_provision_match', return_value=(True, 'ok')), \
                mock.patch.object(fo, '_ssh_cmd', side_effect=fake_ssh), \
                mock.patch.object(fo.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, stdout='ok', stderr='')):
            fo._default_stage_and_reboot(node, img, None)
        self.assertEqual(node['_pre_boot_id'], 'boot-uuid-1')
        self.assertTrue(any('reboot' in c for c in ssh_calls))

    def test_main_rejects_non_positive_timeout(self):
        with mock.patch('sys.stdout'), mock.patch('sys.stderr'):
            rc = fo.main(['--dry-run', '--timeout', '0'])
        self.assertEqual(rc, 1)

    @unittest.skipUnless(os.name == 'posix', 'fake sqtools use POSIX shell scripts')
    def test_resumable_partial_rollout_when_follower_already_confirmed(self):
        auth = b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestFleetKey test@example\n'
        net_ldr = b'EXPORT_ADDRESS=10.77.0.1/24\n'
        net_fol = b'EXPORT_ADDRESS=10.77.0.2/24\n'
        sc_ldr, img_ldr = self._make_node_scratch('resume_ldr', auth, net_ldr)
        sc_fol, img_fol = self._make_node_scratch('resume_fol', auth, net_fol)
        sha_ldr = hashlib.sha256(img_ldr.read_bytes()).hexdigest()
        sha_fol = hashlib.sha256(img_fol.read_bytes()).hexdigest()

        plan = [
            {'node_id': 'ldr1', 'ip': '10.77.0.1', 'is_leader': True},
            {'node_id': 'fol1', 'ip': '10.77.0.2', 'is_leader': False},
        ]
        live_prov = {
            '10.77.0.1': f'{hashlib.sha256(auth).hexdigest()}  /root/.ssh/authorized_keys\n'
                         f'{hashlib.sha256(net_ldr).hexdigest()}  /etc/w1700k/network.conf\n',
            '10.77.0.2': f'{hashlib.sha256(auth).hexdigest()}  /root/.ssh/authorized_keys\n'
                         f'{hashlib.sha256(net_fol).hexdigest()}  /etc/w1700k/network.conf\n',
        }
        ssh_log: list[tuple[str, str]] = []
        ldr_rebooted = {'done': False}

        def fake_ssh(ip, key, cmd, timeout=30):
            ssh_log.append((ip, cmd))
            if 'sha256sum "$auth"' in cmd:
                return subprocess.CompletedProcess([], 0, stdout=live_prov[ip], stderr='')
            if 'boot_id' in cmd:
                if ip == '10.77.0.2':
                    return subprocess.CompletedProcess([], 0, stdout='fol-boot-1\n', stderr='')
                bid = 'ldr-boot-2\n' if ldr_rebooted['done'] else 'ldr-boot-1\n'
                return subprocess.CompletedProcess([], 0, stdout=bid, stderr='')
            if 'reboot' in cmd:
                if ip == '10.77.0.1':
                    ldr_rebooted['done'] = True
                return subprocess.CompletedProcess([], 255, stdout='', stderr='')
            if 'verify-storage' in cmd:
                if ip == '10.77.0.2':
                    # On real hardware, un-rebooted already-confirmed nodes have erase_completed > 0
                    # from durable UBIFS mounts, so fresh-boot verify-storage MUST fail if called!
                    return subprocess.CompletedProcess(
                        [], 1, stdout='', stderr='W1700K_STORAGE_FAILED: erase_completed is 1\n'
                    )
                return subprocess.CompletedProcess(
                    [], 0, stdout='W1700K_STORAGE_READY\nerase_completed=0\nprogram_completed=0\n', stderr=''
                )
            if 'W1700K_STEADY_STORAGE_OK' in cmd:
                return subprocess.CompletedProcess(
                    [], 0,
                    stdout='erase_completed=1\nprogram_completed=10\nmarkbad_completed=0\nremap_publications=0\nW1700K_STEADY_STORAGE_OK\n',
                    stderr='',
                )
            if '/dev/ubi0_3' in cmd:
                sha = sha_fol if ip == '10.77.0.2' else sha_ldr
                return subprocess.CompletedProcess([], 0, stdout=f'{sha}  -\n', stderr='')
            if cmd == 'system-update status':
                sha = sha_fol if ip == '10.77.0.2' else sha_ldr
                return subprocess.CompletedProcess([], 0, stdout=f'running={sha}\nstaged=\n', stderr='')
            if cmd == 'system-update confirm':
                if ip == '10.77.0.2':
                    return subprocess.CompletedProcess([], 1, stdout='', stderr='system-update: nothing is staged\n')
                return subprocess.CompletedProcess([], 0, stdout='confirmed\n', stderr='')
            return subprocess.CompletedProcess([], 0, stdout='', stderr='')

        real_subproc_run = subprocess.run

        def fake_subproc_run(cmd, **kwargs):
            if not any('sandbox_deploy.py' in str(a) for a in cmd):
                return real_subproc_run(cmd, **kwargs)
            ip_arg = cmd[cmd.index('--ip') + 1]
            if ip_arg == '10.77.0.2':
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=f'Unit 10.77.0.2 is already running and confirmed on {sha_fol}.\n', stderr=''
                )
            return subprocess.CompletedProcess(cmd, 0, stdout='Staged (skipping reboot due to --no-reboot).\n', stderr='')

        with mock.patch.object(fo.sys, 'platform', 'linux'), \
                mock.patch.object(fo, '_ssh_cmd', side_effect=fake_ssh), \
                mock.patch.object(fo.subprocess, 'run', side_effect=fake_subproc_run), \
                mock.patch.object(fo.time, 'sleep', return_value=None):
            res = fo.run_rolling_ota(
                plan=plan,
                leader_spec='10.77.0.1:80',
                image=None,
                node_scratches={'10.77.0.1': sc_ldr, '10.77.0.2': sc_fol},
                rejoin_fn=lambda l, n, t: True,
            )
        self.assertTrue(res['ok'], res.get('error'))
        self.assertEqual(res['completed'], ['fol1', 'ldr1'])
        fol_cmds = [c for ip, c in ssh_log if ip == '10.77.0.2']
        ldr_cmds = [c for ip, c in ssh_log if ip == '10.77.0.1']
        # Follower already confirmed -> NO redundant reboot, NO fresh-boot verify-storage, NO failing confirm;
        # steady-state storage health + /dev/ubi0_3 SHA-256 WERE checked cleanly with erase=1, program=10!
        self.assertFalse(any('reboot' in c for c in fol_cmds))
        self.assertFalse(any('verify-storage' in c for c in fol_cmds))
        self.assertTrue(any('W1700K_STEADY_STORAGE_OK' in c for c in fol_cmds))
        self.assertNotIn('system-update confirm', fol_cmds)
        self.assertTrue(any('/dev/ubi0_3' in c for c in fol_cmds))
        # Leader needed upgrade -> rebooted, fresh-boot verify-storage checked, AND confirmed
        self.assertTrue(any('reboot' in c for c in ldr_cmds))
        self.assertTrue(any('verify-storage' in c for c in ldr_cmds))
        self.assertIn('system-update confirm', ldr_cmds)

    def test_parse_steady_storage_ok_allows_durable_writes_but_rejects_markbad(self):
        ok, _ = fo.parse_steady_storage_ok(
            'erase_completed=3\nprogram_completed=30\nmarkbad_completed=0\nremap_publications=0\nW1700K_STEADY_STORAGE_OK\n'
        )
        self.assertTrue(ok)
        ok_bad, msg_bad = fo.parse_steady_storage_ok(
            'erase_completed=1\nprogram_completed=10\nmarkbad_completed=1\nremap_publications=0\nW1700K_STEADY_STORAGE_OK\n'
        )
        self.assertFalse(ok_bad)
        self.assertIn('markbad_completed=1', msg_bad)
        ok_remap, msg_remap = fo.parse_steady_storage_ok(
            'erase_completed=1\nprogram_completed=10\nmarkbad_completed=0\nremap_publications=1\nW1700K_STEADY_STORAGE_OK\n'
        )
        self.assertFalse(ok_remap)
        self.assertIn('remap_publications=1', msg_remap)
        ok_no_remap, _ = fo.parse_steady_storage_ok(
            'erase_completed=1\nprogram_completed=10\nmarkbad_completed=0\nW1700K_STEADY_STORAGE_OK\n'
        )
        self.assertFalse(ok_no_remap)
        ok_missing, _ = fo.parse_steady_storage_ok('markbad_completed=0\nremap_publications=0\n')
        self.assertFalse(ok_missing)

    @unittest.skipUnless(os.name == 'posix', 'POSIX sh test')
    def test_steady_storage_cmd_fails_under_posix_sh_when_durable_mounted(self):
        mounts_bad = self.tmp / 'mounts_bad'
        mounts_bad.write_text(
            'overlay / overlay rw 0 0\n'
            '/dev/loop0 /.lower squashfs ro,relatime 0 0\n'
            'ubi1:durable /durable ubifs rw,relatime 0 0\n',
            encoding='utf-8',
        )
        counters = self.tmp / 'counters'
        counters.write_text(
            'erase_completed=1\nprogram_completed=10\nmarkbad_completed=0\nremap_publications=0\n',
            encoding='utf-8',
        )
        # Parameterize /proc/mounts and /sys/kernel/sdr_bmt/counters in STEADY_STORAGE_CMD and execute under real /bin/sh
        cmd_bad = (
            fo.STEADY_STORAGE_CMD
            .replace('/proc/mounts', str(mounts_bad))
            .replace('/sys/kernel/sdr_bmt/counters', str(counters))
            .replace('/sys/class/mtd/mtd[0-9]*', str(self.tmp / 'nomtd*'))
        )
        r_bad = subprocess.run(['sh', '-c', cmd_bad], capture_output=True, text=True)
        self.assertNotEqual(r_bad.returncode, 0, 'STEADY_STORAGE_CMD must fail when /durable is mounted!')
        self.assertNotIn('W1700K_STEADY_STORAGE_OK', r_bad.stdout)

        mounts_ok = self.tmp / 'mounts_ok'
        mounts_ok.write_text(
            'overlay / overlay rw 0 0\n'
            '/dev/loop0 /.lower squashfs ro,relatime 0 0\n',
            encoding='utf-8',
        )
        cmd_ok = (
            fo.STEADY_STORAGE_CMD
            .replace('/proc/mounts', str(mounts_ok))
            .replace('/sys/kernel/sdr_bmt/counters', str(counters))
            .replace('/sys/class/mtd/mtd[0-9]*', str(self.tmp / 'nomtd*'))
        )
        r_ok = subprocess.run(['sh', '-c', cmd_ok], capture_output=True, text=True)
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
        ok, _ = fo.parse_steady_storage_ok(r_ok.stdout)
        self.assertTrue(ok)

    def test_resolve_default_ssh_key_env_and_workspace_discovery(self):
        fake_env_key = self.tmp / 'env_id_ed25519'
        fake_env_key.write_text('dummy-key\n', encoding='utf-8')
        with mock.patch.dict(os.environ, {'W1700K_SSH_KEY': str(fake_env_key)}):
            self.assertEqual(fo.resolve_default_ssh_key(None), str(fake_env_key))

        fake_root = self.tmp / 'repo_root'
        parent_key = self.tmp / '.ssh/id_ed25519'
        parent_key.parent.mkdir(parents=True)
        parent_key.write_text('dummy-parent-key\n', encoding='utf-8')
        fake_root.mkdir()
        with mock.patch.dict(os.environ, {'W1700K_SSH_KEY': ''}), \
                mock.patch.object(fo, 'ROOT', fake_root):
            self.assertEqual(fo.resolve_default_ssh_key(None), str(parent_key))

    def test_tc20_unsquashfs_delegates_to_docker_on_non_linux_and_missing_local_tool(self):
        import json as _json

        img = self.tmp / 'rootfs-10.77.0.1.squashfs'
        img.write_bytes(b'hsqsFLEET')
        auth_sha = hashlib.sha256(b'ssh-ed25519 AAAA test\n').hexdigest()
        net_sha = hashlib.sha256(b'EXPORT_ADDRESS=10.77.0.1/24\n').hexdigest()

        bmod = mock.MagicMock()
        bmod.engine.return_value = '/fake/docker'
        bmod._find_engine.return_value = '/fake/docker'
        bmod.ensure_image.return_value = 'w1700k-sdr-build:abc123def456'
        bmod.container_user_args.return_value = []
        bmod.container_env.return_value = {'PATH': '/fake'}
        bmod.Failed = RuntimeError

        ok_res = subprocess.CompletedProcess(
            ['/fake/docker'], 0,
            stdout=_json.dumps({
                '/root/.ssh/authorized_keys': auth_sha,
                '/etc/w1700k/network.conf': net_sha,
            }),
            stderr='',
        )

        # 1. On macOS/Windows, automatically delegates unsquashfs to Docker (read-only mount)
        for plat in ('darwin', 'win32'):
            with mock.patch.object(fo.sys, 'platform', plat), \
                    mock.patch.object(fo, '_load_build_mod', return_value=bmod), \
                    mock.patch.object(fo.subprocess, 'run', return_value=ok_res) as m_run:
                hashes = fo.extract_image_provision_hashes(img)
            self.assertEqual(hashes['/root/.ssh/authorized_keys'], auth_sha)
            self.assertEqual(hashes['/etc/w1700k/network.conf'], net_sha)
            cmd = m_run.call_args[0][0]
            self.assertEqual(cmd[0], '/fake/docker')
            self.assertIn(f'{img.resolve().parent}:/work/img:ro', cmd)

        # 2. On Linux when local unsquashfs is missing and Docker is available, delegates to Docker
        with mock.patch.object(fo.sys, 'platform', 'linux'), \
                mock.patch.object(fo, '_find_local_unsquashfs', return_value=None), \
                mock.patch.object(fo, '_load_build_mod', return_value=bmod), \
                mock.patch.object(fo.subprocess, 'run', return_value=ok_res) as m_run:
            hashes = fo.extract_image_provision_hashes(img)
        self.assertEqual(hashes['/etc/w1700k/network.conf'], net_sha)
        self.assertEqual(m_run.call_args[0][0][0], '/fake/docker')

        # 3. Symlink rejection inside container propagates as fail-closed SAFETY ABORT
        sym_res = subprocess.CompletedProcess(
            ['/fake/docker'], 1, stdout='',
            stderr='SAFETY ABORT: symlink component forbidden for /etc/w1700k/network.conf inside SquashFS image\n',
        )
        with mock.patch.object(fo.sys, 'platform', 'darwin'), \
                mock.patch.object(fo, '_load_build_mod', return_value=bmod), \
                mock.patch.object(fo.subprocess, 'run', return_value=sym_res):
            with self.assertRaisesRegex(RuntimeError, 'symlink component forbidden'):
                fo.extract_image_provision_hashes(img)

        # 4. Missing Docker on macOS fails closed
        bmod_missing = mock.MagicMock()
        bmod_missing.Failed = RuntimeError
        bmod_missing.engine.side_effect = RuntimeError('neither docker nor podman is here')
        with mock.patch.object(fo.sys, 'platform', 'darwin'), \
                mock.patch.object(fo, '_load_build_mod', return_value=bmod_missing):
            with self.assertRaisesRegex(RuntimeError, 'SAFETY ABORT:.*neither docker nor podman'):
                fo.extract_image_provision_hashes(img)


if __name__ == '__main__':
    unittest.main()
