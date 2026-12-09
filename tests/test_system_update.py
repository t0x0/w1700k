# SPDX-License-Identifier: MIT
"""The unit's own system-update (platform/rootfs/overlay/usr/sbin/system-update), run as it is but
for where it looks: durable storage and the flash are directories, and durable storage can be
made to refuse, as it does while another program has it open, or to lose power part-way.

What is held to here: nothing is decided on a read that was not made, a confirmation cannot be
half undone by a power cut, and cancelling does not quietly keep what the loader already wrote."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/system-update'
OLD_ROOT, NEW_ROOT = b'hsqs the root that runs', b'hsqs the root to come'
OLD_FIT = b'\xd0\x0d\xfe\xedW1700K SDR system\0old kernel' + bytes(range(256))
NEW_FIT = b'\xd0\x0d\xfe\xedW1700K SDR system\0new kernel' + bytes(range(256))
RECOVERY_FIT = b'\xd0\x0d\xfe\xedW1700K SDR system recovery\0ram' + bytes(range(256))
LOADER = b'\xd0\x0d\xfe\xed' + b'W1700K SDR second ARM loader' + b'\0staged-fit 1\0' + bytes(range(256)) * 4

OVERRIDES = '''
installed() { :; }
loader_applies() { :; }
loader_starts_second() { :; }
loader_applies_fit() { [ ! -e "@D@/no-fit-loader" ]; }
partition() { echo "@D@/dev/mtd5ro"; }
volume() { [ "$1" = fit ] && echo "@D@/dev/ubi0_2" || echo "@D@/dev/ubi0_1"; }
loader_note() { cat "@D@/notes/$1" 2>/dev/null || :; }
second_loader() { cat "@D@/second" 2>/dev/null || :; }
'''

# durable-run: the command, unless this call is one of those listed in `refuse` (durable storage
# is open elsewhere). Every call is counted.
DURABLE_RUN = '''#!/bin/sh
d=@D@
n=$(($(cat $d/calls 2>/dev/null || echo 0) + 1))
echo $n > $d/calls
if grep -qx "$n" $d/refuse 2>/dev/null || grep -qx all $d/refuse 2>/dev/null; then
	echo "durable-open: durable is already open" >&2
	exit 1
fi
echo "durable-open: /durable mounted from mtd7"
"$@"
'''

# sync: with `cut` there, the power goes at this point: the shell that called it gets no further.
SYNC = '''#!/bin/sh
[ ! -e @D@/cut ] || kill -9 $PPID
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Unit(unittest.TestCase):
    def setUp(self):
        self.dir = d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        for name in ('durable', 'dev', 'notes', 'sys/mtd/mtd5', 'sys/ubi/ubi0_1', 'sys/ubi/ubi0_2', 'work', 'bin'):
            (d / name).mkdir(parents=True)
        (d / 'dev/ubi0_1').write_bytes(OLD_ROOT)
        (d / 'dev/ubi0_2').write_bytes(OLD_FIT)
        (d / 'sys/mtd/mtd5/size').write_text('786432\n')
        (d / 'sys/ubi/ubi0_1/reserved_ebs').write_text('30\n')
        (d / 'sys/ubi/ubi0_1/usable_eb_size').write_text('126976\n')
        (d / 'sys/ubi/ubi0_2/reserved_ebs').write_text('128\n')
        (d / 'sys/ubi/ubi0_2/usable_eb_size').write_text('126976\n')
        text = SCRIPT.read_text()
        for old, new in (('. /etc/w1700k/storage.conf\n', ''),
                         ('/usr/sbin/durable-run', f'{d}/durable-run'),
                         ('STAGED=/durable/update', f'STAGED={d}/durable/update'),
                         ('df -k /durable', f'df -k {d}/durable'),
                         ('/sys/class/mtd', f'{d}/sys/mtd'), ('/sys/class/ubi', f'{d}/sys/ubi'),
                         ('\t\tsleep 1\n', '\t\tsleep 0\n'),
                         ('case ${1:-} in\nstatus)', OVERRIDES.replace('@D@', str(d)) + 'case ${1:-} in\nstatus)')):
            self.assertIn(old, text)
            text = text.replace(old, new)
        (d / 'system-update').write_text(text)
        for name, body in (('durable-run', DURABLE_RUN), ('bin/sync', SYNC)):
            (d / name).write_text(body.replace('@D@', str(d)))
            (d / name).chmod(0o755)
        self.staged = d / 'durable/update'

    def update(self, *arguments):
        return subprocess.run(['sh', str(self.dir / 'system-update'), *map(str, arguments)], capture_output=True, text=True,
                              env=dict(os.environ, PATH=f'{self.dir}/bin:{os.environ["PATH"]}'))

    def stage(self, verb='stage', data=NEW_ROOT):
        path = self.dir / 'work/image'
        path.write_bytes(data)
        return self.update(verb, path, digest(data))

    def refuse(self, *calls):
        """Durable storage is open elsewhere for these calls of durable-run, counted from the next."""
        (self.dir / 'calls').unlink(missing_ok=True)
        (self.dir / 'refuse').write_text(''.join(f'{call}\n' for call in calls))

    def state(self):
        result = self.update('status')
        self.assertEqual(result.returncode, 0, result.stderr)
        return dict(line.split('=', 1) for line in result.stdout.splitlines())

    def written(self, root=True, loader=False, fit=False):
        """The reboot: the loader wrote what was staged, and it runs."""
        if root:
            (self.dir / 'dev/ubi0_1').write_bytes(NEW_ROOT)
            (self.dir / 'notes/update_tried').write_text(digest(NEW_ROOT))
        if fit:
            (self.dir / 'dev/ubi0_2').write_bytes(NEW_FIT)
            (self.dir / 'notes/fit_tried').write_text(digest(NEW_FIT))
        if loader:
            (self.dir / 'second').write_text(digest(LOADER))
            (self.dir / 'notes/loader_booted').write_text(digest(LOADER))

    def request(self):
        path = self.staged / 'request'
        return path.read_text() if path.exists() else None


class Staging(Unit):
    def test_a_root_staged_is_a_request_written_last_with_both_roots_beside_it(self):
        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.request(), f'update_new={digest(NEW_ROOT)}\nupdate_old={digest(OLD_ROOT)}\n')
        self.assertEqual((self.staged / 'rootfs.new').read_bytes(), NEW_ROOT)
        self.assertEqual((self.staged / 'rootfs.old').read_bytes(), OLD_ROOT)
        self.assertEqual((self.state()['staged'], self.state()['previous']), (digest(NEW_ROOT), digest(OLD_ROOT)))

    def test_what_is_not_a_root_is_not_staged_as_one(self):
        for what, image in (('a second loader', LOADER), ('some file', b'not an image at all')):
            with self.subTest(what):
                result = self.stage(data=image)
                self.assertEqual(result.returncode, 1)
                self.assertIn('is not a SquashFS root', result.stderr)
                self.assertIsNone(self.request())

    def test_a_loader_staged_beside_a_root_keeps_the_roots_request(self):
        self.stage()
        self.assertEqual(self.stage('stage-loader', LOADER).returncode, 0)
        self.assertEqual(self.request(), f'update_new={digest(NEW_ROOT)}\nupdate_old={digest(OLD_ROOT)}\n'
                                         f'loader_new={digest(LOADER)}\n')
        self.assertEqual(self.state()['loader_staged'], digest(LOADER))

    def test_rollback_space_check_uses_running_root_size_not_double_new_size(self):
        # Running root is 3 MiB, new root is 1 MiB, durable has 3.5 MiB free:
        # 2 * new + 1 MiB = 3 MiB would falsely pass, while new + old + 1 MiB = 5 MiB must fail.
        old_big = b'hsqs' + (b'O' * (3 * 1024 * 1024 - 4))
        new_small = b'hsqs' + (b'N' * (1 * 1024 * 1024 - 4))
        (self.dir / 'dev/ubi0_1').write_bytes(old_big)
        (self.dir / 'sys/ubi/ubi0_1/data_bytes').write_text(f'{len(old_big)}\n')
        (self.dir / 'sys/ubi/ubi0_1/reserved_ebs').write_text('60\n')
        fake_df = self.dir / 'bin/df'
        fake_df.write_text('#!/bin/sh\necho "Filesystem 1K-blocks Used Available Use% Mounted"\necho "ubi 10000 6416 3584 64% /durable"\n')
        fake_df.chmod(0o755)
        res = self.stage(data=new_small)
        self.assertEqual(res.returncode, 1)
        self.assertIn(f'need {len(new_small) + len(old_big) + 1048576}', res.stderr)
        self.assertIsNone(self.request())
        # With --no-rollback, only new + 1 MiB (2 MiB) is needed, so staging succeeds.
        path = self.dir / 'work/image'
        path.write_bytes(new_small)
        res_nr = self.update('stage', '--no-rollback', path, digest(new_small))
        self.assertEqual(res_nr.returncode, 0, res_nr.stderr)
        self.assertTrue((self.staged / 'rootfs.new').is_file())
        self.assertFalse((self.staged / 'rootfs.old').exists())
        self.assertIn('update_no_rollback=1\n', self.request())
        self.assertEqual(self.state()['no_rollback'], '1')

    def test_unconfirmed_no_rollback_root_can_be_cancelled_and_replaced(self):
        path = self.dir / 'work/image'
        path.write_bytes(NEW_ROOT)
        self.assertEqual(self.update('stage', '--no-rollback', path, digest(NEW_ROOT)).returncode, 0)
        self.written()
        # Staging another root directly gives an accurate --no-rollback error (not claiming reboot rolls back)
        newer = b'hsqs a newer root'
        res_stage = self.stage(data=newer)
        self.assertEqual(res_stage.returncode, 1)
        self.assertIn('--no-rollback', res_stage.stderr)
        self.assertNotIn('previous root is put back', res_stage.stderr)
        # Cancelling clears the unconfirmed --no-rollback request so a replacement can be staged cleanly
        res_cancel = self.update('cancel')
        self.assertEqual(res_cancel.returncode, 0, res_cancel.stderr)
        self.assertFalse(self.staged.exists())
        self.assertEqual(self.stage(data=newer).returncode, 0)


class ReadsThatWereNotMade(Unit):
    """Durable storage is open elsewhere now and then: the reset button's service and the tools
    that keep a key or a setting open it, each for a moment."""

    def test_storage_that_is_busy_for_a_moment_is_waited_for(self):
        self.stage()
        self.written()
        self.refuse(1, 2, 3)
        result = self.update('confirm')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'settled on root {digest(NEW_ROOT)}', result.stdout)

    def test_storage_that_stays_closed_decides_nothing(self):
        self.stage()
        self.stage('stage-loader', LOADER)
        self.written(loader=True)
        before = self.request()
        self.refuse('all')
        for verb in ('confirm', 'cancel', 'status'):
            with self.subTest(verb):
                result = self.update(verb)
                self.assertEqual(result.returncode, 1)
                self.assertIn('durable storage could not be read (durable-open: durable is already open); nothing was decided',
                              result.stderr)
                self.assertNotIn('settled', result.stdout + result.stderr)
                self.assertNotIn('staged=', result.stdout, 'not "nothing is staged": no answer')
        self.assertEqual(self.request(), before)

    def test_a_confirmation_is_of_the_request_that_was_read_or_of_none(self):
        """It was two reads, the root's and the loader's. With the first refused and the second
        not, the loader alone was confirmed and the root's request went with it, never compared
        with what runs."""
        self.stage()
        self.stage('stage-loader', LOADER)
        self.written(root=False, loader=True)       # the loader came up; the root is not the staged one
        for refused in ((), (1,), (2,), (1, 2)):
            with self.subTest(refused=refused):
                self.refuse(*refused)
                result = self.update('confirm')
                self.assertEqual(result.returncode, 1)
                self.assertIn(f'the staged root is {digest(NEW_ROOT)}, and {digest(OLD_ROOT)} runs', result.stderr)
                self.assertIn('update_new=', self.request())


class Confirming(Unit):
    def test_confirmed_what_was_staged_is_forgotten(self):
        self.stage()
        self.written()
        self.assertEqual(self.update('confirm').returncode, 0)
        self.assertFalse(self.staged.exists())
        self.assertEqual(self.update('confirm').returncode, 1, 'and there is nothing more to confirm')

    def test_a_root_that_does_not_run_or_a_loader_that_did_not_start_is_not_confirmed(self):
        self.stage()
        self.assertIn('runs', self.update('confirm').stderr)
        self.written()
        self.stage('stage-loader', LOADER)
        self.assertIn('did not start this boot', self.update('confirm').stderr)
        self.assertIsNotNone(self.request())

    def test_the_power_going_while_it_forgets_leaves_no_request(self):
        """The loader acts on the request. It goes first and is written out before the images
        do: removed in whatever order the directory gave them, a cut could leave the request
        with a root already confirmed, and the next boot put the old root back."""
        self.stage()
        self.stage('stage-loader', LOADER)
        self.written(loader=True)
        (self.dir / 'cut').touch()
        self.assertNotEqual(self.update('confirm').returncode, 0)
        (self.dir / 'cut').unlink()
        self.assertIsNone(self.request(), 'whatever else is left')
        self.assertTrue((self.staged / 'rootfs.old').exists(), 'the cut came before the rest was removed')
        state = self.state()
        self.assertEqual((state['staged'], state['loader_staged']), ('', ''))
        self.assertEqual(self.stage(data=NEW_ROOT).stdout.strip(), 'system-update: this root already runs')


class Cancelling(Unit):
    def test_what_is_staged_and_not_written_is_forgotten(self):
        self.stage()
        self.stage('stage-loader', LOADER)
        result = self.update('cancel')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.staged.exists())

    def test_a_root_the_loader_has_written_is_not_kept_by_cancelling(self):
        self.stage()
        self.written()
        result = self.update('cancel')
        self.assertEqual(result.returncode, 1)
        self.assertIn(f'not cancelled: the staged root {digest(NEW_ROOT)} is written and runs, unconfirmed. Restart the unit '
                      'and the previous root is put back, or confirm it', result.stderr)
        self.assertIsNotNone(self.request(), 'the next boot still finds it unconfirmed')

    def test_nor_a_loader(self):
        self.stage('stage-loader', LOADER)
        self.written(root=False, loader=True)
        result = self.update('cancel')
        self.assertEqual(result.returncode, 1)
        self.assertIn('is written to loader-b, unconfirmed. Restart the unit and the first loader removes it, or confirm it',
                      result.stderr)
        self.assertIsNotNone(self.request())

    def test_one_the_loader_put_back_is_cancelled_as_before(self):
        self.stage()
        (self.dir / 'notes/update_tried').write_text(digest(NEW_ROOT))
        (self.dir / 'notes/update_failed').write_text(digest(NEW_ROOT))    # written, did not read back, undone
        self.assertEqual(self.state()['failed'], digest(NEW_ROOT))
        self.assertEqual(self.update('cancel').returncode, 0)
        self.assertFalse(self.staged.exists())

    def test_nor_is_another_staged_over_it(self):
        """The root that runs unconfirmed would become the one to go back to."""
        newer = b'hsqs a root newer still'
        self.stage()
        self.written()
        before = self.request()
        result = self.stage(data=newer)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f'not staged: the staged root {digest(NEW_ROOT)} is written and runs, unconfirmed', result.stderr)
        self.assertEqual(self.request(), before)
        self.assertEqual(self.stage('stage-loader', LOADER).returncode, 0, 'a loader beside it is another matter')
        self.written(root=False, loader=True)
        self.assertIn('written to loader-b, unconfirmed', self.stage('stage-loader', LOADER + b'2').stderr)
        self.assertEqual(self.update('confirm').returncode, 0)
        self.assertEqual(self.stage(data=newer).returncode, 0, 'confirmed, the next is staged')

    def test_staging_reads_what_is_staged_and_does_not_go_on_without(self):
        self.stage()
        self.written()
        self.refuse('all')
        result = self.stage(data=b'hsqs another')
        self.assertEqual(result.returncode, 1)
        self.assertIn('durable storage could not be read', result.stderr)

    def test_with_nothing_staged_there_is_nothing_to_cancel_and_that_is_fine(self):
        result = self.update('cancel')
        self.assertEqual((result.returncode, result.stdout.strip()), (0, 'system-update: nothing is staged'))


class StagedFit(Unit):
    def test_stage_fit_with_rollback_and_confirm(self):
        r = self.stage('stage-fit', NEW_FIT)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.staged / 'fit.new').read_bytes(), NEW_FIT)
        self.assertEqual((self.staged / 'fit.old').read_bytes(), OLD_FIT)
        st = self.state()
        self.assertEqual(st['fit_running'], digest(OLD_FIT))
        self.assertEqual(st['fit_staged'], digest(NEW_FIT))
        self.assertEqual(st['fit_previous'], digest(OLD_FIT))
        self.assertEqual(st['loader_fit'], 'applies')
        # Cannot confirm before reboot
        self.assertEqual(self.update('confirm').returncode, 1)
        # After loader writes fit, confirm succeeds
        self.written(root=False, fit=True)
        rc = self.update('confirm')
        self.assertEqual(rc.returncode, 0, rc.stderr)
        self.assertIn(f'fit {digest(NEW_FIT)}', rc.stdout)
        self.assertFalse(self.staged.exists())

    def test_stage_fit_no_rollback_and_cancel_replace(self):
        p = self.dir / 'work/fit.itb'
        p.write_bytes(NEW_FIT)
        r = self.update('stage-fit', '--no-rollback', p, digest(NEW_FIT))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.staged / 'fit.new').is_file())
        self.assertFalse((self.staged / 'fit.old').exists())
        self.assertEqual(self.state()['fit_no_rollback'], '1')
        self.written(root=False, fit=True)
        # Cancel allowed on unconfirmed --no-rollback fit
        self.assertEqual(self.update('cancel').returncode, 0)
        self.assertFalse(self.staged.exists())

    def test_stage_fit_rejects_non_system_fit_images(self):
        for label, data, needle in (
            ('squashfs', NEW_ROOT, 'not a FIT image'),
            ('loader-b', LOADER, 'not a system FIT'),
            ('recovery', RECOVERY_FIT, 'recovery FIT'),
        ):
            with self.subTest(label):
                r = self.stage('stage-fit', data)
                self.assertEqual(r.returncode, 1)
                self.assertIn(needle, r.stderr)
                self.assertIsNone(self.request())

    def test_stage_fit_requires_capable_loader_or_staged_loader_b(self):
        (self.dir / 'no-fit-loader').write_text('')
        self.assertEqual(self.state()['loader_fit'], 'unsupported')
        # Refused alone when running loader lacks staged-fit 1
        r = self.stage('stage-fit', NEW_FIT)
        self.assertEqual(r.returncode, 1)
        self.assertIn('does not apply staged FIT updates', r.stderr)
        # Allowed once a staged-fit-capable loader-b is staged alongside it!
        self.assertEqual(self.stage('stage-loader', LOADER).returncode, 0)
        r2 = self.stage('stage-fit', NEW_FIT)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        # Staging rootfs afterwards preserves ALL THREE entries in request!
        self.assertEqual(self.stage('stage', NEW_ROOT).returncode, 0)
        req = self.request()
        self.assertIn(f'loader_new={digest(LOADER)}\n', req)
        self.assertIn(f'fit_new={digest(NEW_FIT)}\n', req)
        self.assertIn(f'update_new={digest(NEW_ROOT)}\n', req)
        # Confirm verifies ALL THREE hashes
        self.written(root=True, fit=True, loader=True)
        rc = self.update('confirm')
        self.assertEqual(rc.returncode, 0, rc.stderr)
        self.assertIn(digest(NEW_FIT), rc.stdout)
        self.assertIn(digest(NEW_ROOT), rc.stdout)
        self.assertIn(digest(LOADER), rc.stdout)

    def test_stage_fit_low_headroom_fails_cleanly_with_actionable_message(self):
        fake_df = self.dir / 'bin/df'
        fake_df.write_text('#!/bin/sh\necho "Filesystem 1K-blocks Used Available Use% Mounted"\necho "ubi 10000 9800 200 98% /durable"\n')
        fake_df.chmod(0o755)
        r = self.stage('stage-fit', NEW_FIT)
        self.assertEqual(r.returncode, 1)
        self.assertIn('524288', r.stderr)
        self.assertFalse((self.staged / 'fit.new').exists())


if __name__ == '__main__':
    unittest.main()
