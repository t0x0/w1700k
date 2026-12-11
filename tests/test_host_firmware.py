# SPDX-License-Identifier: MIT
"""firmware.json, schema 4 (firmware/build.py: our ROM patch, WM, DSP image and WA in download order, and
the ROM they are written for), as the host reads it; where the RISC-V toolchain is installed, the built set itself."""
import hashlib
import importlib.util
import json
import shlex
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

import host_fake
from host_fake import ROOT
from w1700k import firmware, radio
from w1700k.unit import UnitError

TOOLS = all(shutil.which(t) for t in ('clang', 'ld.lld', 'llvm-objcopy'))


class Manifest(unittest.TestCase):
    def setUp(self):
        self.tmp = host_fake.temp_dir()
        self.dir = Path(self.tmp.name)
        self.manifest = host_fake.make_firmware(self.dir)

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse(self):
        fw = firmware.load(self.dir)
        self.assertEqual([c.role for c in fw.containers], ['patch', 'wm', 'dsp', 'wa'])
        self.assertEqual([c.path for c in fw.containers],
                         [self.dir / name for name in ('w1700k_rom_patch.bin', 'w1700k_wm.bin', 'w1700k_dsp.bin',
                                                        'w1700k_wa.bin')])
        self.assertEqual([c.flags for c in fw.containers], [(), (), ('--dsp',), ('--wa',)])
        self.assertEqual(fw.containers[1].data(), b'wm' * 64)
        self.assertEqual((fw.rom.base, fw.rom.size, fw.rom.sha256),
                         (0x00800000, 0x10000, (hashlib.sha256(host_fake.ROM).hexdigest(),)))
        (self.dir / 'w1700k_wm.bin').write_bytes(b'changed')
        with self.assertRaisesRegex(firmware.FirmwareError, 'does not match firmware.json'):
            fw.containers[1].data()

    def test_refusals(self):
        containers = self.manifest['containers']
        rom = self.manifest['rom']
        bad = [dict(self.manifest, schema=1), dict(self.manifest, schema=3), {'containers': containers}, [],
               {k: v for k, v in self.manifest.items() if k != 'rom'},
               dict(self.manifest, rom=dict(rom, sha256=[])), dict(self.manifest, rom=dict(rom, sha256=['00'])),
               dict(self.manifest, rom=dict(rom, size=1000)), dict(self.manifest, rom=dict(rom, base='0x800000')),
               dict(self.manifest, rom=[]),
               dict(self.manifest, containers=containers[::-1]),
               dict(self.manifest, containers=containers[:2]),
               dict(self.manifest, containers=containers + [dict(containers[0], role='dsp')]),
               dict(self.manifest, containers=[c for c in containers if c['role'] != 'dsp']),
               dict(self.manifest, containers=[dict(containers[0], file='../x.bin')] + containers[1:]),
               dict(self.manifest, containers=[dict(containers[0], size='64')] + containers[1:]),
               dict(self.manifest, containers=[dict(containers[0], sha256='00')] + containers[1:]),
               dict(self.manifest, containers=[{'role': 'patch'}] + containers[1:]),
               dict(self.manifest, containers=None)]
        for manifest in bad:
            with self.assertRaises(firmware.FirmwareError, msg=json.dumps(manifest)[:120]):
                firmware.parse(manifest, self.dir)

    def test_missing_or_unreadable(self):
        with host_fake.temp_dir() as empty:
            with self.assertRaisesRegex(firmware.FirmwareError, 'uv run build.py firmware'):
                firmware.load(empty)
        (self.dir / 'firmware.json').write_text('{')
        with self.assertRaises(firmware.FirmwareError):
            firmware.load(self.dir)


@unittest.skipUnless(TOOLS, 'clang, ld.lld and llvm-objcopy are needed to build the firmware')
class Built(unittest.TestCase):
    def test_the_build_is_what_the_host_reads(self):
        sys.path.insert(0, str(ROOT / 'firmware'))
        spec = importlib.util.spec_from_file_location('firmware_build', ROOT / 'firmware' / 'build.py')
        build = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(build)
        self.assertEqual(build.SCHEMA, firmware.SCHEMA)
        with host_fake.temp_dir() as tmp:
            build.build(Path(tmp))
            fw = firmware.load(tmp)
            self.assertEqual([(c.role, c.path.name, c.flags) for c in fw.containers],
                             [('patch', 'w1700k_rom_patch.bin', ()), ('wm', 'w1700k_wm.bin', ()),
                              ('dsp', 'w1700k_dsp.bin', ('--dsp',)), ('wa', 'w1700k_wa.bin', ('--wa',))])
            self.assertEqual((fw.rom.base, fw.rom.size), (0x00800000, 0x10000), 'the part of the ROM a host may read')
            self.assertEqual(len(fw.rom.sha256), 1)
            for c in fw.containers:
                self.assertEqual(len(c.data()), c.size)


class UnitFirmware(unittest.TestCase):
    """radio.Radio.unit_firmware: the set installed in the unit's root, read and checked over the unit's shell."""
    def setUp(self):
        self.tmp = host_fake.temp_dir()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.manifest = host_fake.make_firmware(self.dir)
        self.unit = host_fake.FakeUnit()
        self.radio = radio.Radio(self.unit, warn=lambda text: None)
        self.where = radio.UNIT_FW_DIR
        self.install()

    def install(self, where=None):
        where = where or self.where
        self.unit.files[f'{where}/firmware.json'] = (self.dir / 'firmware.json').read_bytes()
        for entry in self.manifest['containers']:
            self.unit.files[f'{where}/{entry["file"]}'] = (self.dir / entry['file']).read_bytes()

    def listing(self, text):
        """Make the unit's sha256sum say `text`, whatever its files are."""
        real = self.unit.run

        def run(command, **options):
            if command.startswith('sha256sum'):
                return self.unit._done(text.encode())
            return real(command, **options)
        patch = mock.patch.object(self.unit, 'run', run)
        patch.start()
        self.addCleanup(patch.stop)

    def test_the_set_as_installed_is_the_set_with_its_directory(self):
        fw = self.radio.unit_firmware()
        self.assertEqual(fw.remote_dir, radio.UNIT_FW_DIR)
        self.assertEqual([c.role for c in fw.containers], ['patch', 'wm', 'dsp', 'wa'])
        self.assertEqual([c.path.parent for c in fw.containers], [Path(radio.UNIT_FW_DIR)] * 4)
        self.assertEqual(fw.rom.sha256, (hashlib.sha256(host_fake.ROM).hexdigest(),))

    def test_another_directory_is_used_whole(self):
        self.install('/tmp/other-fw')
        fw = self.radio.unit_firmware('/tmp/other-fw')
        self.assertEqual((fw.remote_dir, fw.containers[1].path), ('/tmp/other-fw', Path('/tmp/other-fw/w1700k_wm.bin')))
        self.assertIn('sha256sum /tmp/other-fw/*.bin 2>/dev/null; true', self.unit.log)

    def test_a_directory_is_quoted_for_the_unit_shell(self):
        for where in ('/tmp/a;reboot', '/tmp/$(reboot)', '/tmp/a`reboot`', "/tmp/it's", '/tmp/a|b&c>d'):
            with self.subTest(where):
                self.unit.log.clear()
                self.install(where)
                self.radio.unit_firmware(where)
                commands = [c for c in self.unit.log if isinstance(c, str) and c.startswith('sha256sum')]
                self.assertEqual(len(commands), 1)
                glob = commands[0].split(' 2>', 1)[0]
                self.assertEqual(shlex.split(glob), ['sha256sum', where + '/*.bin'], 'one word: the directory, whole')
                self.assertEqual(shlex.split(glob.rsplit('/*.bin', 1)[0])[1], where, 'the glob stays outside the quotes')

    def test_a_directory_with_a_space_is_read_whole_and_still_checked_by_digest(self):
        self.install('/tmp/other fw')
        fw = self.radio.unit_firmware('/tmp/other fw')
        self.assertEqual((fw.remote_dir, fw.containers[1].path), ('/tmp/other fw', Path('/tmp/other fw/w1700k_wm.bin')))
        self.unit.files['/tmp/other fw/w1700k_wm.bin'] = b'tampered'
        with self.assertRaisesRegex(firmware.FirmwareError, 'other fw/w1700k_wm.bin on unit does not match firmware.json'):
            self.radio.unit_firmware('/tmp/other fw')

    def test_a_trailing_slash_and_the_binary_mode_star_do_not_change_the_answer(self):
        self.assertEqual(self.radio.unit_firmware(radio.UNIT_FW_DIR + '/').remote_dir, radio.UNIT_FW_DIR)
        self.assertEqual(self.radio.unit_firmware(radio.UNIT_FW_DIR + '///').remote_dir, radio.UNIT_FW_DIR)
        good = {i.path.name: i.sha256 for i in firmware.load(self.dir).containers}
        self.listing(''.join(f'{d} *{radio.UNIT_FW_DIR}/{n}\n' for n, d in good.items()))
        self.assertEqual(self.radio.unit_firmware().remote_dir, radio.UNIT_FW_DIR)

    def test_what_the_units_sha256sum_may_say(self):
        good = {i.path.name: i.sha256 for i in firmware.load(self.dir).containers}
        names = list(good)
        ok = ''.join(f'{good[n]}  {radio.UNIT_FW_DIR}/{n}\n' for n in names)
        self.listing(ok)
        self.radio.unit_firmware()
        self.listing(ok.replace('\n', '\r\n'))              # CRLF: splitlines and split() cope
        self.radio.unit_firmware()
        self.listing('\n\n' + ok + '\nsha256sum: /x: No such file\n   \n')   # noise lines carry no digest
        self.radio.unit_firmware()
        self.listing('')
        with self.assertRaisesRegex(firmware.FirmwareError, 'does not match firmware.json'):
            self.radio.unit_firmware()
        self.listing(ok.upper())
        with self.assertRaisesRegex(firmware.FirmwareError, 'does not match firmware.json'):
            self.radio.unit_firmware()
        for what, text in {
                'a digest of nothing': f'{"0" * 64}  {radio.UNIT_FW_DIR}/{names[0]}\n' + ok.split('\n', 1)[1],
                'a short digest': ok.replace(good[names[0]], good[names[0]][:-1]),
                'a long digest': ok.replace(good[names[0]], good[names[0]] + '0'),
                'a path of another directory': ok.replace(radio.UNIT_FW_DIR, '/tmp'),
                'a bare name': ok.replace(radio.UNIT_FW_DIR + '/', ''),
                'one image missing': ok.split('\n', 1)[1],
                'one line with extra columns': ok.replace('  ', '  x  ', 1),
                'garbage': 'Segmentation fault\n'}.items():
            with self.subTest(what):
                self.listing(text)
                with self.assertRaisesRegex(firmware.FirmwareError, 'does not match firmware.json|not found'):
                    self.radio.unit_firmware()

    def test_the_manifest_may_be_wrong_in_every_way_and_none_is_a_crash(self):
        path = f'{radio.UNIT_FW_DIR}/firmware.json'
        good = json.loads(self.unit.files[path])
        for what, raw in {'empty': b'', 'whitespace': b'  \n', 'json null': b'null', 'a number': b'7', 'a list': b'[]',
                          'a string': b'"x"', 'truncated': self.unit.files[path][:-5], 'not utf-8': b'\xc3(',
                          'a BOM': b'\xef\xbb\xbf' + self.unit.files[path], 'NaN': b'{"schema": NaN}',
                          'old schema': json.dumps(dict(good, schema=3)).encode(),
                          'no containers': json.dumps(dict(good, containers=[])).encode(),
                          'no rom': json.dumps({k: v for k, v in good.items() if k != 'rom'}).encode(),
                          'traversal': json.dumps(dict(good, containers=[dict(good['containers'][0], file='../w.bin')]
                                                       + good['containers'][1:])).encode()}.items():
            with self.subTest(what):
                self.unit.files[path] = raw
                with self.assertRaises(firmware.FirmwareError):
                    self.radio.unit_firmware()

    def test_a_missing_manifest_says_where_and_what_to_do(self):
        del self.unit.files[f'{radio.UNIT_FW_DIR}/firmware.json']
        with self.assertRaisesRegex(firmware.FirmwareError, f'{radio.UNIT_FW_DIR}/firmware.json not found on unit.*uv run build.py firmware'):
            self.radio.unit_firmware()

    def test_a_unit_that_fails_is_a_unit_error_and_is_not_swallowed(self):
        with mock.patch.object(self.unit, 'read', side_effect=UnitError('cannot read x')):
            with self.assertRaises(UnitError):
                self.radio.unit_firmware()
        real = self.unit.run

        def run(command, **options):
            if command.startswith('sha256sum'):
                raise UnitError('ssh: connection reset')
            return real(command, **options)
        with mock.patch.object(self.unit, 'run', run):
            with self.assertRaisesRegex(UnitError, 'connection reset'):
                self.radio.unit_firmware()

    def test_download_takes_the_units_directory_or_the_staging_one(self):
        self.install()
        fw = self.radio.unit_firmware()
        self.radio.download(fw.containers, fw.rom, remote_dir=fw.remote_dir)
        self.assertEqual([d for d in self.unit.device.downloads if len(d) > 1 or d[0].endswith('.bin')][:1], [('w1700k_rom_patch.bin',)])
        self.assertTrue(all(Path(c[2]).parent == Path(radio.UNIT_FW_DIR) for c in self.unit.log
                            if isinstance(c, list) and '--i-understand' in c))
        # No remote_dir: the staging directory, as before.
        local = firmware.load(self.dir)
        self.radio.stage(local.containers)
        self.unit.log.clear()
        self.radio.download(local.containers, local.rom)
        self.assertTrue(all(Path(c[2]).parent == Path(radio.FW_DIR) for c in self.unit.log
                            if isinstance(c, list) and '--i-understand' in c))


if __name__ == '__main__':
    unittest.main()
