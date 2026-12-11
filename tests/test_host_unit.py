# SPDX-License-Identifier: MIT
"""The ssh transport (unit.py): it must never hand the caller's stdin to ssh, and batched client
runs travel as one script and one tar.

ssh makes an inherited stdin non-blocking; in `w1700k serve` that stdin is the request pipe,
and the next empty read then ends the session as if the web server had closed it.
"""
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'host'))
from w1700k import config, unit  # noqa: E402
from w1700k.unit import Step, StepResult  # noqa: E402


class ControlDirectory(unittest.TestCase):
    """Whoever can put a socket where ssh looks for its control master is whom ssh talks to in the
    unit's place: the directory is this user's alone, or it is not used."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        patches = [mock.patch.object(unit.tempfile, 'tempdir', str(self.tmp)),
                   mock.patch.dict(os.environ, {}, clear=False), mock.patch.object(unit.atexit, 'register')]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        os.environ.pop('XDG_RUNTIME_DIR', None)
        self.named = self.tmp / f'w1700k-{os.getuid()}'

    def test_the_sessions_runtime_directory_when_it_is_private(self):
        runtime = self.tmp / 'run'
        runtime.mkdir(mode=0o700)
        os.environ['XDG_RUNTIME_DIR'] = str(runtime)
        self.assertEqual(unit._control_dir(), runtime)
        runtime.chmod(0o755)
        self.assertEqual(unit._control_dir(), self.named, 'one others can look into is not taken on its word')

    def test_without_one_a_directory_of_our_own_is_made_closed(self):
        self.assertEqual(unit._control_dir(), self.named)
        self.assertEqual(self.named.stat().st_mode & 0o777, 0o700)
        self.assertEqual(unit._control_dir(), self.named, 'and used again')

    def test_a_directory_somebody_made_first_under_that_name_is_not_used(self):
        for what, make in {'open to others': lambda: self.named.mkdir(mode=0o777) or self.named.chmod(0o777),
                           'a link to elsewhere': lambda: self.named.symlink_to(self.tmp),
                           'a file': lambda: self.named.write_text('')}.items():
            with self.subTest(what):
                make()
                chosen = unit._control_dir()
                self.assertNotEqual(chosen, self.named)
                self.assertTrue(chosen.name.startswith('w1700k-ssh-'), chosen)
                self.assertEqual(chosen.stat().st_mode & 0o777, 0o700, 'a fresh one, ours alone')
                unit.atexit.register.assert_called_with(shutil.rmtree, chosen, ignore_errors=True)
                if self.named.is_symlink() or self.named.is_file():
                    self.named.unlink()
                else:
                    self.named.rmdir()


class StdinTest(unittest.TestCase):
    def setUp(self):
        self.unit = unit.Unit(config.parse({}).unit)

    def run_with(self, **kwargs):
        done = subprocess.CompletedProcess([], 0, b'', b'')
        with mock.patch.object(unit.subprocess, 'run', return_value=done) as run:
            self.unit.run('true', **kwargs)
        return run.call_args.kwargs

    def test_no_input_reads_dev_null(self):
        kwargs = self.run_with()
        self.assertIs(kwargs.get('stdin'), subprocess.DEVNULL)
        self.assertNotIn('input', kwargs)

    def test_input_is_piped(self):
        kwargs = self.run_with(input=b'script')
        self.assertEqual(kwargs.get('input'), b'script')
        self.assertNotIn('stdin', kwargs)


class Batch(unittest.TestCase):
    def test_script_and_archive(self):
        steps = [Step(('/usr/sbin/mt7996-probe', '--out', unit.OUT, '--note', 'ab cd')), Step(('true',))]
        script = unit.batch_script(steps, '/tmp/b-$$')
        self.assertIn('"$d"/000.bin', script)
        self.assertIn("'ab cd'", script)
        self.assertIn('tar cf - .', script)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w') as tar:
            for name, data in (('./000.rc', b'0\n'), ('./000.out', b'{}'), ('./000.bin', b'\x01\x02')):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        results = unit.parse_batch(buf.getvalue(), 2)
        self.assertEqual(results[0], StepResult(0, b'{}', b'', b'\x01\x02'))
        self.assertIsNone(results[1])
        with self.assertRaises(unit.UnitError):
            unit.parse_batch(b'not a tar', 1)

    def test_batch_runs_locally(self):
        """The generated script under a real sh, with stand-in clients."""
        steps = [Step(('sh', '-c', 'echo hi; printf data > "$0"', unit.OUT)), Step(('false',)), Step(('true',))]
        script = unit.batch_script(steps, '/tmp/w1700k-test-$$')
        out = subprocess.run(['sh', '-s'], input=script.encode(), capture_output=True, check=True).stdout
        first, second, third = unit.parse_batch(out, 3)
        self.assertEqual((first.exit, first.stdout, first.data), (0, b'hi\n', b'data'))
        self.assertNotEqual(second.exit, 0)
        self.assertIsNone(third)


class Configuration(unittest.TestCase):
    def test_link_mbps(self):
        """export.link_mbps: the link's capacity where it is less than the port's speed."""
        self.assertIsNone(config.parse({}).export.link_mbps)
        self.assertEqual(config.parse({'export': {'link_mbps': 7000}}).export.link_mbps, 7000)
        for bad in (0, -1, 2.5, '5000', True):
            with self.assertRaises(config.ConfigError):
                config.parse({'export': {'link_mbps': bad}})

    def test_packing(self):
        """export.packing: set by hand; absent or null: automatic."""
        self.assertIsNone(config.parse({}).export.packing)
        self.assertIsNone(config.parse({'export': {'packing': None}}).export.packing)
        for name in config.PACKINGS:
            self.assertEqual(config.parse({'export': {'packing': name}}).export.packing, name)
        for bad in ('auto', 'FULL', 28, True):
            with self.assertRaises(config.ConfigError):
                config.parse({'export': {'packing': bad}})

    def test_piece(self):
        """export.piece: a slice's bytes per datagram; absent or null: whole slices."""
        self.assertIsNone(config.parse({}).export.piece)
        self.assertEqual(config.parse({'export': {'piece': 1456}}).export.piece, 1456)
        for bad in (0, 255, 8193, True, '1456'):
            with self.assertRaises(config.ConfigError):
                config.parse({'export': {'piece': bad}})

    def test_firmware_dir(self):
        """firmware_dir: absent, the repo's build (not explicit); null, the unit's own set; a string, that\n        directory and explicitly so (it is never replaced by the unit's set)."""
        absent = config.parse({})
        self.assertEqual((absent.firmware_dir, absent.firmware_dir_explicit), (config.DEFAULT_FIRMWARE_DIR, False))
        null = config.parse({'firmware_dir': None})
        self.assertEqual((null.firmware_dir, null.firmware_dir_explicit), (None, False))
        local = config.parse({'firmware_dir': '~/fw'})
        self.assertEqual((local.firmware_dir, local.firmware_dir_explicit), (Path('~/fw').expanduser(), True))
        spelled = config.parse({'firmware_dir': str(config.DEFAULT_FIRMWARE_DIR)})
        self.assertTrue(spelled.firmware_dir_explicit, 'spelling out the default path is still saying it')
        for bad in (5, True, 1.5, ['a'], {'a': 1}, '', '  '):
            with self.assertRaisesRegex(config.ConfigError, 'firmware_dir'):
                config.parse({'firmware_dir': bad})

    def test_eeprom_null_is_the_unit_calibration_and_other_types_are_refused(self):
        self.assertIsNone(config.parse({'eeprom': None}).eeprom)
        self.assertEqual(config.parse({'eeprom': '~/e.bin'}).eeprom, Path('~/e.bin').expanduser())
        for bad in (5, False, ['a']):
            with self.assertRaisesRegex(config.ConfigError, 'eeprom'):
                config.parse({'eeprom': bad})
        both = config.parse({'eeprom': None, 'firmware_dir': None})
        self.assertEqual((both.eeprom, both.firmware_dir), (None, None))

    def test_a_config_file_with_null_firmware_dir_loads_and_round_trips_through_replace(self):
        import dataclasses
        import json as jsonlib
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config.json'
            path.write_text(jsonlib.dumps({'firmware_dir': None, 'eeprom': None}))
            cfg = config.load(path)
        self.assertIsNone(cfg.firmware_dir)
        self.assertIsNone(dataclasses.replace(cfg, unknown_rom=True).firmware_dir)
        self.assertEqual(config.Config().firmware_dir, config.DEFAULT_FIRMWARE_DIR, 'the bare dataclass default as before')
        self.assertFalse(config.Config().firmware_dir_explicit)


if __name__ == '__main__':
    unittest.main()
