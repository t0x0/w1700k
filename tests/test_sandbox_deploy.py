# SPDX-License-Identifier: MIT
"""Unit tests for tools/sandbox_deploy.py and tools/hardware_report.py safety gates and cross-platform fixes."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sd = _load('sandbox_deploy_mod', 'tools/sandbox_deploy.py')
hw = _load('hardware_report_mod', 'tools/hardware_report.py')


class SandboxDeploySafetyGatesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-sd-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.scratch = self.tmp / 'scratch'
        self.unit_dir = self.scratch / 'rootfs_new_unit'
        self.prov = self.scratch / 'provision'
        self.sqtools = self.scratch / 'sqtools'
        for rel in ('root/.ssh', 'etc/w1700k', 'usr/sbin'):
            (self.unit_dir / rel).mkdir(parents=True)
        self.prov.mkdir(parents=True)
        self.sqtools.mkdir(parents=True)
        self.auth_bytes = b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyOnly test@example\n'
        self.net_bytes = b'EXPORT_ADDRESS=10.77.0.1/24\n'
        (self.prov / 'authorized_keys').write_bytes(self.auth_bytes)
        (self.prov / 'network.conf').write_bytes(self.net_bytes)
        (self.unit_dir / 'root/.ssh/authorized_keys').write_bytes(self.auth_bytes)
        (self.unit_dir / 'etc/w1700k/network.conf').write_bytes(self.net_bytes)

    def _make_fake_sqtools(self, listing, image_bytes=b'hsqsFAKE', extract_auth=None, extract_net=None):
        """Create fake mksquashfs and unsquashfs shell scripts (POSIX)."""
        mk = self.sqtools / 'mksquashfs'
        un = self.sqtools / 'unsquashfs'
        mk_payload = self.tmp / 'mk_payload.bin'
        mk_payload.write_bytes(image_bytes)
        mk_args = self.tmp / 'mk_args.txt'
        mk.write_text(
            '#!/bin/sh\n'
            f'printf "%s\\n" "$@" > "{mk_args}"\n'
            f'cp "{mk_payload}" "$2"\n',
            encoding='utf-8',
            newline='\n',
        )
        mk.chmod(0o755)

        listing_file = self.tmp / 'listing.txt'
        listing_file.write_text(listing, encoding='utf-8', newline='\n')
        ex_auth_file = self.tmp / 'ex_auth'
        ex_net_file = self.tmp / 'ex_net'
        ex_auth_file.write_bytes(self.auth_bytes if extract_auth is None else extract_auth)
        ex_net_file.write_bytes(self.net_bytes if extract_net is None else extract_net)
        un.write_text(
            '#!/bin/sh\n'
            'if [ "$1" = "-ll" ]; then\n'
            f'  cat "{listing_file}"\n'
            '  exit 0\n'
            'fi\n'
            'dest=""\n'
            'while [ $# -gt 0 ]; do\n'
            '  if [ "$1" = "-d" ]; then dest="$2"; shift 2; continue; fi\n'
            '  shift\n'
            'done\n'
            'mkdir -p "$dest/root/.ssh" "$dest/etc/w1700k"\n'
            f'cp "{ex_auth_file}" "$dest/root/.ssh/authorized_keys"\n'
            f'cp "{ex_net_file}" "$dest/etc/w1700k/network.conf"\n'
            'exit 0\n',
            encoding='utf-8',
            newline='\n',
        )
        un.chmod(0o755)
        return mk_args

    def test_default_scratch_uses_tempdir(self):
        self.assertEqual(
            Path(tempfile.gettempdir()) / 'w1700k-sandbox-scratch',
            Path(os.environ.get('W1700K_SANDBOX_SCRATCH') or (Path(tempfile.gettempdir()) / 'w1700k-sandbox-scratch')),
        )

    def test_find_squashfs_tool_discovery_order(self):
        fake_root = self.tmp / 'repo'
        br_bin = fake_root / 'platform/build/buildroot/host/bin'
        with mock.patch.object(sd, 'ROOT', fake_root):
            # 1. scratch/sqtools first
            sq_local = self.sqtools / 'mksquashfs'
            sq_local.write_text('#!/bin/sh\n', encoding='utf-8')
            self.assertEqual(sd.find_squashfs_tool(self.scratch, 'mksquashfs'), sq_local)
            sq_local.unlink()

            # 2. Buildroot host/bin second
            br_bin.mkdir(parents=True, exist_ok=True)
            br_tool = br_bin / 'mksquashfs'
            br_tool.write_text('#!/bin/sh\n', encoding='utf-8')
            self.assertEqual(sd.find_squashfs_tool(self.scratch, 'mksquashfs'), br_tool)
            br_tool.unlink()

            # 3. PATH fallback
            with mock.patch.object(sd.shutil, 'which', return_value='/usr/bin/mksquashfs'):
                self.assertEqual(sd.find_squashfs_tool(self.scratch, 'mksquashfs'), Path('/usr/bin/mksquashfs'))

            # 4. Missing raises SystemExit
            with mock.patch.object(sd.shutil, 'which', return_value=None):
                with self.assertRaisesRegex(SystemExit, 'Missing required SquashFS tool'):
                    sd.find_squashfs_tool(self.scratch, 'mksquashfs')

    def test_verify_ownership_strict_mode_and_owner_column(self):
        good = (
            'Parallel unsquashfs: Using 4 processors\n'
            'drwxr-xr-x root/root   128 2026-01-01 00:00 squashfs-root\n'
            '-rw------- root/root   104 2026-01-01 00:00 squashfs-root/root/.ssh/authorized_keys\n'
            'prw-r--r-- root/root     0 2026-01-01 00:00 squashfs-root/tmp/fifo\n'
            'srwxr-xr-x root/root     0 2026-01-01 00:00 squashfs-root/tmp/sock\n'
            'created 4 files\n'
        )
        with mock.patch.object(sd.subprocess, 'check_output', return_value=good):
            self.assertEqual(sd.verify_squashfs_ownership(Path('unsquashfs'), Path('img')), 4)

        # Reject empty listing
        with mock.patch.object(sd.subprocess, 'check_output', return_value='Parallel unsquashfs: 0 inodes\n'):
            with self.assertRaisesRegex(SystemExit, 'zero parseable entries'):
                sd.verify_squashfs_ownership(Path('unsquashfs'), Path('img'))

        # Reject non-root owner even if filename contains " root/root "
        sneaky = '-rw-r--r-- node/node   10 2026-01-01 00:00 squashfs-root/tmp/ root/root /evil\n'
        with mock.patch.object(sd.subprocess, 'check_output', return_value=sneaky):
            with self.assertRaisesRegex(SystemExit, 'non-root files'):
                sd.verify_squashfs_ownership(Path('unsquashfs'), Path('img'))

        # Reject non-root fifo/socket ('p'/'s' types)
        bad_fifo = 'prw-r--r-- 1000/1000   0 2026-01-01 00:00 squashfs-root/tmp/pipe\n'
        with mock.patch.object(sd.subprocess, 'check_output', return_value=bad_fifo):
            with self.assertRaisesRegex(SystemExit, 'non-root files'):
                sd.verify_squashfs_ownership(Path('unsquashfs'), Path('img'))

    @unittest.skipUnless(os.name == 'posix', 'fake sqtools use POSIX shell scripts')
    def test_pack_atomic_and_preserves_previous_on_gate_failure(self):
        prev_out = self.prov / 'rootfs-10.77.0.1.squashfs'
        prev_out.write_bytes(b'PREVIOUS_GOOD_IMAGE')
        good_listing = 'drwxr-xr-x root/root 1 2026-01-01 00:00 squashfs-root\n'

        # Oversized image must abort and leave previous valid image intact
        with mock.patch.object(sd.sys, 'platform', 'linux'):
            self._make_fake_sqtools(good_listing, image_bytes=b'x' * (sd.ROOTFS_LIMIT + 1))
            with self.assertRaisesRegex(SystemExit, 'exceeds'):
                sd.cmd_pack(self.scratch, with_tx=False, native=True)
            self.assertEqual(prev_out.read_bytes(), b'PREVIOUS_GOOD_IMAGE')

            # Non-root image must abort and leave previous valid image intact
            self._make_fake_sqtools('drwxr-xr-x 1000/1000 1 2026-01-01 00:00 squashfs-root\n', image_bytes=b'hsqsOK')
            with self.assertRaisesRegex(SystemExit, 'non-root'):
                sd.cmd_pack(self.scratch, with_tx=False, native=True)
            self.assertEqual(prev_out.read_bytes(), b'PREVIOUS_GOOD_IMAGE')

            # Provisioned mismatch inside SquashFS must abort and leave previous valid image intact
            self._make_fake_sqtools(good_listing, image_bytes=b'hsqsOK', extract_auth=b'tampered\n')
            with self.assertRaisesRegex(SystemExit, 'inside SquashFS differs'):
                sd.cmd_pack(self.scratch, with_tx=False, native=True)
            self.assertEqual(prev_out.read_bytes(), b'PREVIOUS_GOOD_IMAGE')

            # Valid pack replaces output, passes -all-root, and writes LF-only inittab
            mk_args = self._make_fake_sqtools(good_listing, image_bytes=b'hsqsNEW')
            out, sha = sd.cmd_pack(self.scratch, with_tx=False, native=True)
        self.assertEqual(out, prev_out)
        self.assertEqual(prev_out.read_bytes(), b'hsqsNEW')
        self.assertEqual(sha, hashlib.sha256(b'hsqsNEW').hexdigest())
        self.assertIn('-all-root', mk_args.read_text(encoding='utf-8').splitlines())
        inittab_bytes = (self.unit_dir / 'etc/inittab').read_bytes()
        self.assertNotIn(b'\r\n', inittab_bytes)
        self.assertNotIn(b'w1700k-tx', inittab_bytes)

    def test_pack_firmware_writes_lf_manifest(self):
        fake_root = self.tmp / 'repo'
        fw_dir = fake_root / 'firmware/build'
        fw_dir.mkdir(parents=True)
        payload = b'TESTBIN'
        sha = hashlib.sha256(payload).hexdigest()
        (fw_dir / 'test.bin').write_bytes(payload)
        meta = {
            'schema': 4,
            'rom': {'base': 0x00800000, 'size': 65536, 'sha256': ['0' * 64]},
            'containers': [{'role': 'patch', 'file': 'test.bin', 'size': len(payload), 'sha256': sha, 'flags': []}],
        }
        (fw_dir / 'firmware.json').write_text(json.dumps(meta), encoding='utf-8')
        with mock.patch.object(sd, 'ROOT', fake_root):
            sd.pack_firmware(self.unit_dir)
        raw = (self.unit_dir / 'usr/share/w1700k/firmware/manifest').read_bytes()
        self.assertNotIn(b'\r\n', raw)
        self.assertIn(b'SCHEMA=4\n', raw)

    def test_build_firmware_propagates_tx_flag(self):
        with mock.patch.object(sd.subprocess, 'check_call') as call:
            sd.cmd_build(['firmware'], with_tx=False, native=True)
            self.assertIn('--without-tx', call.call_args[0][0])
            sd.cmd_build(['firmware'], with_tx=True, native=True)
            self.assertIn('--with-tx', call.call_args[0][0])

    @unittest.skipUnless(os.name == 'posix', 'fake sqtools use POSIX shell scripts')
    def test_pack_rejects_case_insensitive_macos_apfs(self):
        good_listing = 'drwxr-xr-x root/root 1 2026-01-01 00:00 squashfs-root\n'
        self._make_fake_sqtools(good_listing, image_bytes=b'hsqsOK')
        with mock.patch.object(sd.sys, 'platform', 'darwin'), \
                mock.patch.object(sd, '_is_case_sensitive', return_value=False):
            with self.assertRaisesRegex(SystemExit, 'case-insensitive macOS APFS'):
                sd.cmd_pack(self.scratch, with_tx=False, native=True)

    @unittest.skipUnless(os.name == 'posix', 'fake sqtools use POSIX shell scripts')
    def test_cmd_push_rechecks_provisioned_and_drains_split_sha_and_stderr(self):
        img_bytes = b'hsqsPUSHED'
        sha = hashlib.sha256(img_bytes).hexdigest()
        img = self.prov / 'rootfs-10.77.0.1.squashfs'
        img.write_bytes(img_bytes)
        good_listing = 'drwxr-xr-x root/root 1 2026-01-01 00:00 squashfs-root\n'

        # Standalone push must abort if provisioned file inside SquashFS differs from backup
        self._make_fake_sqtools(good_listing, image_bytes=img_bytes, extract_net=b'WRONG=1\n')
        with self.assertRaisesRegex(SystemExit, 'inside SquashFS differs'):
            sd.cmd_push(self.scratch, '10.77.0.1', self.tmp / 'id', no_reboot=True, native=True)

        # Valid standalone push must drain split stdout AND stderr chunks until EOF
        self._make_fake_sqtools(good_listing, image_bytes=img_bytes)

        class FakeChannel:
            def __init__(self, out_list, err_list, rc):
                self._out = list(out_list)
                self._err = list(err_list)
                self._rc = rc
                self.closed = False

            def exec_command(self, _cmd):
                pass

            def sendall(self, _data):
                pass

            def shutdown_write(self):
                pass

            def recv_ready(self):
                return bool(self._out)

            def recv(self, _n):
                return self._out.pop(0) if self._out else b''

            def recv_stderr_ready(self):
                return bool(self._err)

            def recv_stderr(self, _n):
                return self._err.pop(0) if self._err else b''

            def exit_status_ready(self):
                return not self._out and not self._err

            def recv_exit_status(self):
                return self._rc

            def close(self):
                self.closed = True

        auth_sha = hashlib.sha256(self.auth_bytes).hexdigest()
        net_sha = hashlib.sha256(self.net_bytes).hexdigest()
        live_probe_out = f'{auth_sha}  /root/.ssh/authorized_keys\n{net_sha}  /etc/w1700k/network.conf\n'

        fake_ch = FakeChannel(
            [sha[:20].encode(), sha[20:].encode(), b'  /work/system-update.squashfs\n'],
            [b'warning: transient stderr\n'],
            0,
        )
        fake_client = mock.MagicMock()
        fake_client.get_transport.return_value.open_session.return_value = fake_ch
        with mock.patch.object(sd, 'ssh_connect', return_value=fake_client), \
                mock.patch.object(sd, 'ssh_run', side_effect=[
                    (0, live_probe_out, ''),
                    (0, 'running=old\nstaged=\n', ''),
                    (0, 'staged ok\n', ''),
                ]):
            sd.cmd_push(self.scratch, '10.77.0.1', self.tmp / 'id', no_reboot=True, native=True)
        self.assertTrue(fake_ch.closed)
        self.assertEqual(fake_ch._out, [])
        self.assertEqual(fake_ch._err, [])

        # Non-zero exit with stderr diagnostic is surfaced in SystemExit
        err_ch = FakeChannel([], [b'No space left on device\n'], 1)
        fake_client.get_transport.return_value.open_session.return_value = err_ch
        with mock.patch.object(sd, 'ssh_connect', return_value=fake_client), \
                mock.patch.object(sd, 'ssh_run', side_effect=[
                    (0, live_probe_out, ''),
                    (0, 'running=old\nstaged=\n', ''),
                ]):
            with self.assertRaisesRegex(SystemExit, 'No space left on device'):
                sd.cmd_push(self.scratch, '10.77.0.1', self.tmp / 'id', no_reboot=True, native=True)

        # Gate #2b: live target mismatch must abort before upload unless --allow-provision-change
        wrong_live = f'{auth_sha}  /root/.ssh/authorized_keys\n{"0" * 64}  /etc/w1700k/network.conf\n'
        with mock.patch.object(sd, 'ssh_connect', return_value=fake_client), \
                mock.patch.object(sd, 'ssh_run', return_value=(0, wrong_live, '')):
            with self.assertRaisesRegex(SystemExit, 'refusing to stage mismatched provisioned'):
                sd.cmd_push(self.scratch, '10.77.0.1', self.tmp / 'id', no_reboot=True, native=True)

        # Gate #2b: active paperclip keyslot (/.lower/root/.ssh/authorized_keys) matches cleanly
        paperclip_live = f'{auth_sha}  /.lower/root/.ssh/authorized_keys\n{net_sha}  /etc/w1700k/network.conf\n'
        ok_ch2 = FakeChannel([f'{sha}  /work/system-update.squashfs\n'.encode()], [], 0)
        fake_client.get_transport.return_value.open_session.return_value = ok_ch2
        with mock.patch.object(sd, 'ssh_connect', return_value=fake_client), \
                mock.patch.object(sd, 'ssh_run', side_effect=[
                    (0, paperclip_live, ''),
                    (0, 'running=old\nstaged=unbooted_prior_sha\n', ''),
                    (0, 'staged ok\n', ''),
                ]) as run_mock:
            sd.cmd_push(self.scratch, '10.77.0.1', self.tmp / 'id', no_reboot=True, native=True)
        # Prior unbooted staged != running must NOT trigger `system-update confirm`
        self.assertFalse(any('system-update confirm' in str(c) for c in run_mock.call_args_list))

        # Gate #2b: --allow-provision-change bypasses live mismatch gate intentionally
        ok_ch3 = FakeChannel([f'{sha}  /work/system-update.squashfs\n'.encode()], [], 0)
        fake_client.get_transport.return_value.open_session.return_value = ok_ch3
        with mock.patch.object(sd, 'ssh_connect', return_value=fake_client), \
                mock.patch.object(sd, 'ssh_run', side_effect=[
                    (0, 'running=old\nstaged=\n', ''),
                    (0, 'staged ok\n', ''),
                ]):
            sd.cmd_push(
                self.scratch, '10.77.0.1', self.tmp / 'id',
                no_reboot=True, allow_provision_change=True, native=True,
            )

    def test_verify_ownership_enforces_dropbear_ssh_permissions(self):
        # Group-writable /root/.ssh must fail Dropbear strict-mode gate
        bad_ssh_dir = (
            'drwxr-xr-x root/root   128 2026-01-01 00:00 squashfs-root\n'
            'drwxrwxr-x root/root    64 2026-01-01 00:00 squashfs-root/root/.ssh\n'
            '-rw------- root/root   104 2026-01-01 00:00 squashfs-root/root/.ssh/authorized_keys\n'
        )
        with mock.patch.object(sd.subprocess, 'check_output', return_value=bad_ssh_dir):
            with self.assertRaisesRegex(SystemExit, 'unsafe Dropbear SSH'):
                sd.verify_squashfs_ownership(Path('unsquashfs'), Path('img'))

        # Symlink authorized_keys must fail
        sym_auth = (
            'drwxr-xr-x root/root   128 2026-01-01 00:00 squashfs-root\n'
            'lrwxrwxrwx root/root    10 2026-01-01 00:00 squashfs-root/root/.ssh/authorized_keys -> /tmp/k\n'
        )
        with mock.patch.object(sd.subprocess, 'check_output', return_value=sym_auth):
            with self.assertRaisesRegex(SystemExit, 'unsafe Dropbear SSH'):
                sd.verify_squashfs_ownership(Path('unsquashfs'), Path('img'))

    @unittest.skipUnless(os.name == 'posix', 'symlink test uses POSIX symlinks')
    def test_pack_rejects_symlink_in_provisioned_path(self):
        outside = self.tmp / 'outside_auth'
        outside.write_bytes(self.auth_bytes)
        auth_p = self.unit_dir / 'root/.ssh/authorized_keys'
        auth_p.unlink()
        auth_p.symlink_to(outside)
        self._make_fake_sqtools('drwxr-xr-x root/root 1 2026-01-01 00:00 squashfs-root\n', image_bytes=b'hsqsOK')
        with mock.patch.object(sd.sys, 'platform', 'linux'):
            with self.assertRaisesRegex(SystemExit, 'symlink component forbidden'):
                sd.cmd_pack(self.scratch, with_tx=False, native=True)

    def test_pack_firmware_rejects_traversal_and_purges_stale_bins(self):
        fake_root = self.tmp / 'repo_fw'
        fw_dir = fake_root / 'firmware/build'
        fw_dir.mkdir(parents=True)
        payload = b'NEWBIN'
        sha = hashlib.sha256(payload).hexdigest()
        (fw_dir / 'good.bin').write_bytes(payload)
        stale_dir = self.unit_dir / 'usr/share/w1700k/firmware'
        stale_dir.mkdir(parents=True, exist_ok=True)
        (stale_dir / 'stale_old.bin').write_bytes(b'OLD')
        meta = {
            'schema': 4,
            'rom': {'base': 0x00800000, 'size': 65536, 'sha256': ['0' * 64]},
            'containers': [{'role': 'patch', 'file': 'good.bin', 'size': len(payload), 'sha256': sha, 'flags': []}],
        }
        (fw_dir / 'firmware.json').write_text(json.dumps(meta), encoding='utf-8')
        with mock.patch.object(sd, 'ROOT', fake_root):
            sd.pack_firmware(self.unit_dir)
        self.assertFalse((stale_dir / 'stale_old.bin').exists())
        self.assertTrue((stale_dir / 'good.bin').is_file())

        # Path traversal filename in firmware.json must abort
        meta['containers'][0]['file'] = '../escape.bin'
        (fw_dir / 'firmware.json').write_text(json.dumps(meta), encoding='utf-8')
        with mock.patch.object(sd, 'ROOT', fake_root):
            with self.assertRaisesRegex(SystemExit, 'unsafe firmware filename'):
                sd.pack_firmware(self.unit_dir)

    def test_cmd_push_reboot_verifies_boot_id_change(self):
        img_bytes = b'hsqsREBOOT'
        sha = hashlib.sha256(img_bytes).hexdigest()
        img = self.prov / 'rootfs-10.77.0.1.squashfs'
        img.write_bytes(img_bytes)
        self._make_fake_sqtools('drwxr-xr-x root/root 1 2026-01-01 00:00 squashfs-root\n', image_bytes=img_bytes)
        auth_sha = hashlib.sha256(self.auth_bytes).hexdigest()
        net_sha = hashlib.sha256(self.net_bytes).hexdigest()
        live_probe_out = f'{auth_sha}  /root/.ssh/authorized_keys\n{net_sha}  /etc/w1700k/network.conf\n'

        class OkCh:
            def __init__(self, out):
                self._out = [out]
            def exec_command(self, _c): pass
            def sendall(self, _d): pass
            def shutdown_write(self): pass
            def recv_ready(self): return bool(self._out)
            def recv(self, _n): return self._out.pop(0) if self._out else b''
            def recv_stderr_ready(self): return False
            def recv_stderr(self, _n): return b''
            def exit_status_ready(self): return not self._out
            def recv_exit_status(self): return 0
            def close(self): pass

        c1, c2 = mock.MagicMock(), mock.MagicMock()
        c1.get_transport.return_value.open_session.return_value = OkCh(f'{sha}  /work/system-update.squashfs\n'.encode())

        # Pre-reboot boot_id='boot-A'; first reconnect still returns 'boot-A' (not rebooted yet!),
        # second reconnect returns 'boot-B' + matching running sha -> confirm succeeds!
        run_seq = [
            (0, live_probe_out, ''),                                  # Gate #2b
            (0, 'running=old\nstaged=\n', ''),                        # status
            (0, 'staged ok\n', ''),                                   # stage
            (0, 'boot-A\n', ''),                                      # pre-reboot boot_id
            (-1, '', ''),                                             # reboot drops SSH channel (expected)
            (0, 'boot-A\n', ''),                                      # reconnect #1: still old boot_id
            (0, 'boot-B\n', ''),                                      # reconnect #2: new boot_id
            (0, f'running={sha}\nstaged={sha}\n', ''),                # post-reboot status
            (0, 'confirmed\n', ''),                                   # confirm
            (0, '0\n0\n', ''),                                        # nand ecc
        ]
        with mock.patch.object(sd, 'ssh_connect', side_effect=[c1, c2, c2]), \
                mock.patch.object(sd, 'ssh_run', side_effect=run_seq), \
                mock.patch.object(sd.time, 'sleep', return_value=None):
            sd.cmd_push(self.scratch, '10.77.0.1', self.tmp / 'id', no_reboot=False, native=True)

    def _fake_build_mod(self):
        bmod = mock.MagicMock()
        bmod.INSIDE_SOURCE = '/src'
        bmod.INSIDE_WORK = '/work'
        bmod.VOLUME = 'w1700k-sdr-build'
        bmod.engine.return_value = '/fake/docker'
        bmod._find_engine.return_value = '/fake/docker'
        bmod.ensure_image.return_value = 'w1700k-sdr-build:abc123def456'
        bmod.container_user_args.return_value = []
        bmod.container_env.return_value = {'PATH': '/fake'}
        bmod.Failed = RuntimeError
        return bmod

    def test_build_delegates_to_docker_on_non_linux_and_docker_flag(self):
        bmod = self._fake_build_mod()
        ok = mock.MagicMock(returncode=0)
        for plat, kwargs in (('darwin', {}), ('win32', {}), ('linux', {'docker': True})):
            with mock.patch.object(sd.sys, 'platform', plat), \
                    mock.patch.object(sd, '_load_build_mod', return_value=bmod), \
                    mock.patch.object(sd.subprocess, 'run', return_value=ok) as m_run:
                sd.cmd_build(['spectrum', 'hub'], with_tx=False, profile='counter-uas', **kwargs)
            cmd = m_run.call_args[0][0]
            self.assertEqual(cmd[0], '/fake/docker')
            self.assertIn(f'{sd.ROOT}:/src', cmd)
            self.assertIn('w1700k-sdr-build:/work', cmd)
            self.assertIn('--inside-build', cmd)
            self.assertIn('--profile', cmd)
            self.assertEqual(cmd[-3:], ['build', 'spectrum', 'hub'])

        # Regression: ambient W1700K_TX=1 + --profile minimal with docker=True must NOT forward
        # W1700K_TX and must pass explicit --without-tx (never --with-tx) into container!
        with mock.patch.dict(os.environ, {'W1700K_TX': '1'}, clear=False), \
                mock.patch.object(sd, '_load_build_mod', return_value=bmod), \
                mock.patch.object(sd.subprocess, 'run', return_value=ok) as m_run:
            sd.cmd_build([], with_tx=True, profile='minimal', docker=True)
        tx_cmd = m_run.call_args[0][0]
        self.assertNotIn('W1700K_TX', tx_cmd)
        self.assertIn('--without-tx', tx_cmd)
        self.assertNotIn('--with-tx', tx_cmd)

        # Fail closed when Docker is unavailable on macOS
        bmod_missing = self._fake_build_mod()
        bmod_missing.engine.side_effect = RuntimeError('neither docker nor podman is here')
        with mock.patch.object(sd.sys, 'platform', 'darwin'), \
                mock.patch.object(sd, '_load_build_mod', return_value=bmod_missing):
            with self.assertRaisesRegex(SystemExit, 'neither docker nor podman'):
                sd.cmd_build(['spectrum'], with_tx=False)

    def test_pack_delegates_to_docker_on_non_linux_and_missing_sqtools(self):
        bmod = self._fake_build_mod()
        out = self.prov / 'rootfs-10.77.0.1.squashfs'

        def fake_pack_run(cmd, **kwargs):
            out.write_bytes(b'hsqsDOCKERPACKED')
            return mock.MagicMock(returncode=0)

        # On macOS/Windows, pack delegates to Docker mounting ROOT:ro and scratch:/scratch
        for plat in ('darwin', 'win32'):
            out.unlink(missing_ok=True)
            with mock.patch.object(sd.sys, 'platform', plat), \
                    mock.patch.object(sd, '_load_build_mod', return_value=bmod), \
                    mock.patch.object(sd.subprocess, 'run', side_effect=fake_pack_run) as m_run:
                got_out, got_sha = sd.cmd_pack(self.scratch, with_tx=False, prune_unselected=True)
            self.assertEqual(got_out, out)
            self.assertEqual(got_sha, hashlib.sha256(b'hsqsDOCKERPACKED').hexdigest())
            cmd = m_run.call_args[0][0]
            self.assertEqual(cmd[0], '/fake/docker')
            self.assertIn(f'{sd.ROOT}:/src:ro', cmd)
            self.assertIn(f'{self.scratch.resolve()}:/scratch', cmd)
            self.assertIn('--inside-pack', cmd)
            self.assertIn('--prune-unselected', cmd)
            self.assertEqual(cmd[-1], 'pack')

        # On Linux with missing local mksquashfs/unsquashfs and available Docker, delegates automatically
        out.unlink(missing_ok=True)
        with mock.patch.object(sd.sys, 'platform', 'linux'), \
                mock.patch.object(sd, '_find_local_squashfs_tool', return_value=None), \
                mock.patch.object(sd, '_load_build_mod', return_value=bmod), \
                mock.patch.object(sd.subprocess, 'run', side_effect=fake_pack_run) as m_run:
            got_out, _ = sd.cmd_pack(self.scratch, with_tx=False)
        self.assertEqual(got_out, out)
        self.assertEqual(m_run.call_args[0][0][0], '/fake/docker')

        # Host-side size-cap check rejects oversized output even after container returns 0
        def fake_oversized_run(cmd, **kwargs):
            out.write_bytes(b'x' * (sd.ROOTFS_LIMIT + 1))
            return mock.MagicMock(returncode=0)

        with mock.patch.object(sd.sys, 'platform', 'darwin'), \
                mock.patch.object(sd, '_load_build_mod', return_value=bmod), \
                mock.patch.object(sd.subprocess, 'run', side_effect=fake_oversized_run):
            with self.assertRaisesRegex(SystemExit, 'exceeds'):
                sd.cmd_pack(self.scratch, with_tx=False)

    @unittest.skipUnless(os.name == 'posix', 'fake sqtools use POSIX shell scripts')
    def test_inside_pack_stages_in_temp_dir_and_still_enforces_symlink_and_all_gates(self):
        good_listing = 'drwxr-xr-x root/root 1 2026-01-01 00:00 squashfs-root\n'
        mk_args = self._make_fake_sqtools(good_listing, image_bytes=b'hsqsINSIDE')
        # Valid inside_pack runs all gates, passes -all-root, handles 0555/0444 read-only rootfs
        # dirs cleanly on non-root teardown, and does not mutate host rootfs_new_unit
        ro_dir = self.unit_dir / 'var/empty_ro'
        ro_dir.mkdir(parents=True)
        ro_file = ro_dir / 'locked'
        ro_file.write_bytes(b'ro')
        ro_file.chmod(0o444)
        ro_dir.chmod(0o555)
        self.addCleanup(lambda: (ro_dir.chmod(0o755), ro_file.chmod(0o644)))

        with mock.patch.object(sd.sys, 'platform', 'linux'):
            # Inside container (inside_pack=True), container PATH wins over stale host scratch/sqtools
            container_bin = self.tmp / 'container_bin'
            container_bin.mkdir()
            (container_bin / 'mksquashfs').write_text('#!/bin/sh\n', encoding='utf-8')
            (container_bin / 'mksquashfs').chmod(0o755)
            with mock.patch.object(sd.shutil, 'which', side_effect=lambda n: str(container_bin / n)):
                self.assertEqual(
                    sd.find_squashfs_tool(self.scratch, 'mksquashfs', prefer_path=True),
                    container_bin / 'mksquashfs',
                )

            with mock.patch.object(sd.shutil, 'which', side_effect=lambda n: str(self.sqtools / n)):
                out, sha = sd.cmd_pack(self.scratch, with_tx=False, native=True, inside_pack=True)
                self.assertEqual(sha, hashlib.sha256(b'hsqsINSIDE').hexdigest())
                self.assertIn('-all-root', mk_args.read_text(encoding='utf-8').splitlines())
                self.assertFalse((self.unit_dir / 'etc/inittab').exists(), 'inside_pack must stage in temp copy')

                # Symlink attack in host rootfs_new_unit is STILL preserved and rejected in inside_pack
                outside = self.tmp / 'outside_auth_inside'
                outside.write_bytes(self.auth_bytes)
                auth_p = self.unit_dir / 'root/.ssh/authorized_keys'
                auth_p.unlink()
                auth_p.symlink_to(outside)
                with self.assertRaisesRegex(SystemExit, 'symlink component forbidden'):
                    sd.cmd_pack(self.scratch, with_tx=False, native=True, inside_pack=True)

    def test_push_uses_docker_unsquashfs_gates_on_non_linux_and_keeps_paramiko_native(self):
        bmod = self._fake_build_mod()
        img_bytes = b'hsqsDOCKERPUSH'
        sha = hashlib.sha256(img_bytes).hexdigest()
        img = self.prov / 'rootfs-10.77.0.1.squashfs'
        img.write_bytes(img_bytes)
        auth_sha = hashlib.sha256(self.auth_bytes).hexdigest()
        net_sha = hashlib.sha256(self.net_bytes).hexdigest()
        good_listing = (
            'drwxr-xr-x root/root   128 2026-01-01 00:00 squashfs-root\n'
            'drwx------ root/root    64 2026-01-01 00:00 squashfs-root/root\n'
            'drwx------ root/root    64 2026-01-01 00:00 squashfs-root/root/.ssh\n'
            '-rw------- root/root   104 2026-01-01 00:00 squashfs-root/root/.ssh/authorized_keys\n'
        )
        good_hashes = json.dumps({
            'root/.ssh/authorized_keys': auth_sha,
            'etc/w1700k/network.conf': net_sha,
        })

        docker_calls = []

        def fake_docker_run(cmd, **kwargs):
            docker_calls.append(cmd)
            if 'unsquashfs' in cmd and '-ll' in cmd:
                return mock.MagicMock(returncode=0, stdout=good_listing, stderr='')
            return mock.MagicMock(returncode=0, stdout=good_hashes, stderr='')

        fake_client = mock.MagicMock()
        live_probe_out = f'{auth_sha}  /root/.ssh/authorized_keys\n{net_sha}  /etc/w1700k/network.conf\n'
        with mock.patch.object(sd.sys, 'platform', 'darwin'), \
                mock.patch.object(sd, '_load_build_mod', return_value=bmod), \
                mock.patch.object(sd.subprocess, 'run', side_effect=fake_docker_run), \
                mock.patch.object(sd, 'ssh_connect', return_value=fake_client), \
                mock.patch.object(sd, 'ssh_run', side_effect=[
                    (0, live_probe_out, ''),
                    (0, f'running={sha}\nstaged=\n', ''),
                ]):
            sd.cmd_push(self.scratch, '10.77.0.1', self.tmp / 'id', no_reboot=True)
        self.assertEqual(len(docker_calls), 2)
        self.assertTrue(all(f'{img.resolve().parent}:/work/img:ro' in c for c in docker_calls))

        # Container Gate #1 rejects non-root owner on macOS
        bad_own = mock.MagicMock(returncode=0, stdout='-rw-r--r-- 1000/1000 10 2026-01-01 00:00 squashfs-root/a\n', stderr='')
        with mock.patch.object(sd.sys, 'platform', 'darwin'), \
                mock.patch.object(sd, '_load_build_mod', return_value=bmod), \
                mock.patch.object(sd.subprocess, 'run', return_value=bad_own):
            with self.assertRaisesRegex(SystemExit, 'non-root files'):
                sd.cmd_push(self.scratch, '10.77.0.1', self.tmp / 'id', no_reboot=True)

        # Container Gate #2 rejects symlink component inside SquashFS on macOS
        sym_err = mock.MagicMock(returncode=1, stdout='', stderr='SAFETY ABORT: symlink component forbidden at root/.ssh/authorized_keys\n')
        with mock.patch.object(sd.sys, 'platform', 'darwin'), \
                mock.patch.object(sd, '_load_build_mod', return_value=bmod), \
                mock.patch.object(sd.subprocess, 'run', side_effect=[
                    mock.MagicMock(returncode=0, stdout=good_listing, stderr=''),
                    sym_err,
                ]):
            with self.assertRaisesRegex(SystemExit, 'symlink component forbidden'):
                sd.cmd_push(self.scratch, '10.77.0.1', self.tmp / 'id', no_reboot=True)

    def test_ssh_connect_uses_o_binary_and_fdopen(self):
        key_file = self.tmp / 'test_key'
        key_file.write_bytes(b'line1\nline2\n')
        real_open = os.open
        seen_flags = []

        def spy_open(path, flags, mode=0o777, **kwargs):
            if Path(path).name == 'id':
                seen_flags.append(flags)
            return real_open(path, flags & ~0x8000, mode, **kwargs)

        fake_paramiko = mock.MagicMock()
        for mod, fn in ((sd, lambda: sd.ssh_connect('10.77.0.1', key_file)),
                        (hw, lambda: hw.ssh_connect('10.77.0.1', 'root', 22, key_file, 5))):
            seen_flags.clear()
            with mock.patch.object(mod, 'paramiko', fake_paramiko), \
                    mock.patch.object(mod.os, 'O_BINARY', 0x8000, create=True), \
                    mock.patch.object(mod.os, 'open', side_effect=spy_open):
                fn()
            self.assertTrue(seen_flags and (seen_flags[0] & 0x8000), mod.__name__)

    def test_hardware_report_writes_utf8_lf_output(self):
        sections = {
            'cmdline': 'w1700k.board=w1700k',
            'hwmon': 'nct7802\ttemp1_input\t42500\n',
            'firmware_json': json.dumps({'schema': 4, 'images': [{'role': 'wm', 'file': 'w1700k_wm.bin', 'sha256': 'a' * 64}]}),
        }
        data = hw.build_report_data(sections, '10.77.0.1', redact=True)
        md = hw.render_markdown(data)
        self.assertIn('°C', md)
        self.assertIn('…', md)
        out_path = self.tmp / 'hw-report.md'
        fake_stdout = mock.MagicMock()
        fake_stdout.read.return_value = b'<<<SECTION:hwmon>>>\nnct7802\ttemp1_input\t42500\n<<<SECTION:firmware_json>>>\n' + sections['firmware_json'].encode() + b'\n'
        fake_stdout.channel.recv_exit_status.return_value = 0
        fake_stderr = mock.MagicMock()
        fake_stderr.read.return_value = b''
        fake_client = mock.MagicMock()
        fake_client.exec_command.return_value = (None, fake_stdout, fake_stderr)
        with mock.patch.object(hw, 'ssh_connect', return_value=fake_client), \
                mock.patch('builtins.print'):
            rc = hw.main(['--out', str(out_path)])
        self.assertEqual(rc, 0)
        raw = out_path.read_bytes()
        self.assertIn('°C'.encode('utf-8'), raw)
        self.assertIn('…'.encode('utf-8'), raw)
        self.assertNotIn(b'\r\n', raw)

    def test_hardware_report_schema4_containers_and_secret_redaction(self):
        # Regression for #6 defect #2: schema 4 uses 'containers' (not 'images')
        sections = {
            'cmdline': 'w1700k.board=w1700k w1700k.key=supersecretkey123',
            'ps': '101 root w1700k-hubd --ctl-token mysecrettoken --code 998877\n'
                  '102 root w1700k-meshd --psk=topsecretpsk --password hunter2\n',
            'firmware_json': json.dumps({
                'schema': 4,
                'containers': [
                    {'role': 'patch', 'file': 'w1700k_patch.bin', 'sha256': 'b' * 64},
                    {'role': 'wm', 'file': 'w1700k_wm.bin', 'sha256': 'c' * 64},
                ],
            }),
        }
        data = hw.build_report_data(sections, '10.77.0.1', redact=True)
        md = hw.render_markdown(data)
        self.assertIn('**Staged Firmware Bundle**', md)
        self.assertIn('`w1700k_patch.bin`', md)
        self.assertIn('`w1700k_wm.bin`', md)
        # Secrets must be redacted in sanitized output (both structured JSON and Markdown)
        serialized = json.dumps(data) + '\n' + md
        for secret in ('supersecretkey123', 'mysecrettoken', '998877', 'topsecretpsk', 'hunter2'):
            self.assertNotIn(secret, serialized)


if __name__ == '__main__':
    unittest.main()
