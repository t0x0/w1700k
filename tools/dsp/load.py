#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Load a DMA test DSP container through PDA and perform normal RX bring-up.

Viewer/capture must be stopped first. All changes are volatile. Restoring the
normal firmware set before restarting the viewer removes the test program.
"""
import argparse
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for p in (str(HERE), str(ROOT / 'host')):
    if p not in sys.path:
        sys.path.insert(0, p)

from w1700k import config, firmware, rf  # noqa: E402
from w1700k.controller import Controller  # noqa: E402
from w1700k.unit import Unit  # noqa: E402
from w1700k.wm import Wm  # noqa: E402
from common import emit, healthy  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    parser.add_argument('--container', type=Path, required=True)
    args = parser.parse_args()
    cfg = config.load(args.config)
    if cfg.firmware_dir is None:
        # The research set mixes a local DSP image with the built set, staged together from this host.
        parser.error('needs a local firmware build: set "firmware_dir" in the configuration '
                     '(or leave it unset) and run uv run build.py firmware')
    unit = Unit(cfg.unit)
    with Wm(unit) as w:
        healthy(w)
        if w.session.streaming():
            raise RuntimeError('stop the viewer and stream first')
    data = args.container.read_bytes()
    dsp = firmware.Image('dsp', args.container, len(data), hashlib.sha256(data).hexdigest(), ('--dsp',))
    normal = firmware.load(cfg.firmware_dir)
    base = normal.containers
    # The set's own DSP image (occupancy) gives way to the test image for this load.
    base = tuple(c for c in base if c.role != 'dsp')
    images = base[:2] + (dsp,) + base[2:]
    emit(event='load_research_firmware', dsp_bytes=len(data), dsp_sha256=dsp.sha256)
    # Scope the test container to this controller. The production manifest and
    # its strict validation remain unchanged, and the unit-installed fallback is
    # never taken: the set is always the local one with the test DSP image.
    controller = Controller(cfg, emit=lambda event: emit(**event), unit=unit)
    controller._firmware = lambda: firmware.Firmware(images, normal.rom)
    try:
        controller.attach()
        controller.load(0)
    finally:
        controller._close_ctl()
    with Wm(unit) as w:
        healthy(w)
        for address, expected in ((0x81020010, 7), (0x81020014, 0),
                                  (0x86c00010, 1), (0x86c00014, 0x44535031),
                                  (0x86200000, 0x44535031), (0x86200028, 1)):
            emit(event='before_read', address=hex(address))
            value = w.run([rf.r32(address)])[0]
            healthy(w)
            emit(event='read', address=hex(address), value=hex(value))
            if value != expected:
                raise RuntimeError('DSP startup check failed; do not access further DSP memory')
    emit(event='dsp_started', band=0)


if __name__ == '__main__':
    main()
