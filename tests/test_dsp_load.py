# SPDX-License-Identifier: MIT
"""tools/dsp/load.py: loads a research DSP container in place of the set's own DSP image.

Whichever way the rest of the set is found (a local build, or the set installed on the unit when
`firmware_dir` is null or the repo has no build), the research container is what the DSP core gets.
The run either does that or stops, saying why, with nothing downloaded: never a TypeError, and never
the stock DSP image loaded in the research image's place.
"""
import importlib.util
import json
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

import host_fake
from host_fake import ROOT
from w1700k import config, firmware, radio

LOAD = ROOT / 'tools' / 'dsp' / 'load.py'
RESEARCH = 'research_dsp.bin'


def load_module():
    spec = importlib.util.spec_from_file_location('dsp_load_under_test', LOAD)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ResearchLoad(unittest.TestCase):
    def setUp(self):
        self.tmp = host_fake.temp_dir()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.config = host_fake.make_config(self.dir)
        (self.dir / RESEARCH).write_bytes(b'research' * 32)
        self.unit = host_fake.FakeUnit()
        self.dev = self.unit.device
        self.module = load_module()
        self.original_load = firmware.load

    def tearDown(self):
        self.assertIs(firmware.load, self.original_load, 'the process-wide loader is put back')

    def install_unit_firmware(self):
        manifest = json.loads((self.dir / 'firmware.json').read_text())
        self.unit.files[f'{radio.UNIT_FW_DIR}/firmware.json'] = json.dumps(manifest).encode()
        for entry in manifest['containers']:
            self.unit.files[f'{radio.UNIT_FW_DIR}/{entry["file"]}'] = (self.dir / entry['file']).read_bytes()

    def run_main(self, cfg):
        wm = mock.MagicMock()
        wm.return_value.__enter__.return_value.session.streaming.return_value = False
        wm.return_value.__enter__.return_value.run.side_effect = [[7], [0], [1], [0x44535031], [0x44535031], [1]]
        with mock.patch.object(sys, 'argv', ['load.py', '--config', 'unused', '--container', str(self.dir / RESEARCH)]), \
                mock.patch.object(self.module.config, 'load', return_value=cfg), \
                mock.patch.object(self.module, 'Unit', return_value=self.unit), \
                mock.patch.object(self.module, 'Wm', wm), mock.patch.object(self.module, 'healthy'), \
                mock.patch.object(self.module, 'emit'):
            self.module.main()

    def downloaded(self):
        return [d for d in self.dev.downloads if d[0].endswith('.bin')]

    def assertResearchOrStopped(self, cfg):
        try:
            self.run_main(cfg)
        except (RuntimeError, SystemExit) as exc:   # incl. FirmwareError, UnitError, parser.error naming firmware_dir
            self.assertNotIsInstance(exc, (TypeError, AttributeError, KeyError), repr(exc))
            self.assertNotEqual(getattr(exc, 'code', 2), 0, 'a refusal is not a success')
            self.assertEqual(self.downloaded(), [], f'stopped ({exc}) with nothing downloaded')
            return str(exc)
        names = [d[0] for d in self.downloaded()]
        self.assertIn(RESEARCH, names)
        self.assertNotIn('w1700k_dsp.bin', names, 'the stock DSP image is not loaded beside the research one')
        self.assertEqual(names.count(RESEARCH), 1)
        return None

    def test_a_local_set_loads_the_research_container_in_place_of_the_dsp_image(self):
        self.assertIsNone(self.assertResearchOrStopped(self.config))
        self.assertEqual([d for d in self.downloaded()],
                         [('w1700k_rom_patch.bin',), ('w1700k_wm.bin',), (RESEARCH, '--dsp'), ('w1700k_wa.bin', '--wa')])

    def test_a_null_firmware_dir_is_not_a_crash_and_not_a_silent_stock_load(self):
        self.install_unit_firmware()
        self.assertResearchOrStopped(replace(self.config, firmware_dir=None, firmware_dir_explicit=False))

    def test_a_default_dir_without_a_build_is_not_a_crash_and_not_a_silent_stock_load(self):
        self.install_unit_firmware()
        empty = self.dir / 'no-build'
        empty.mkdir()
        with mock.patch.object(config, 'DEFAULT_FIRMWARE_DIR', empty):
            self.assertResearchOrStopped(replace(self.config, firmware_dir=empty, firmware_dir_explicit=False))

    def test_an_explicit_dir_without_a_set_stops_with_the_build_hint(self):
        self.install_unit_firmware()
        empty = self.dir / 'explicit-empty'
        empty.mkdir()
        message = self.assertResearchOrStopped(replace(self.config, firmware_dir=empty, firmware_dir_explicit=True))
        self.assertIn('uv run build.py firmware', message)


if __name__ == '__main__':
    unittest.main()
