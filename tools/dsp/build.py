#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Build the DMA helper and idle DSP test image with LLVM; no hardware access.

On non-Linux hosts (macOS/Windows) or with `--docker`, automatically delegates to the
`w1700k-sdr-build` Linux container unless `--native` is explicitly passed.
"""
import argparse
import importlib.util
import json
import platform
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def _load_build_mod():
    spec = importlib.util.spec_from_file_location('w1700k_top_build', ROOT / 'build.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_in_container(out_dir):
    bmod = _load_build_mod()
    try:
        tool = bmod.engine()
        tag = bmod.ensure_image(tool, stream=sys.stderr)
    except bmod.Failed as exc:
        raise SystemExit(f'tools/dsp/build.py: {exc}') from exc
    out_dir = Path(out_dir)
    out_abs = out_dir.resolve()
    out_abs.mkdir(parents=True, exist_ok=True)
    cmd = [
        tool, 'run', '--rm', '--init',
        '-v', f'{ROOT}:/src:ro',
        '-v', f'{out_abs}:/out',
        *bmod.container_user_args(tool),
        tag, 'python3', '/src/tools/dsp/build.py', '--native', '--out', '/out',
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace',
                         env=bmod.container_env(tool))
    if res.returncode:
        detail = (res.stderr or res.stdout or '').strip()
        raise SystemExit(f'tools/dsp/build.py: container build failed ({res.returncode}): {detail}')
    if res.stderr:
        print(res.stderr, end='', file=sys.stderr)
    payload = json.loads(res.stdout)
    for key in ('image', 'container'):
        if key in payload:
            payload[key] = str(out_dir / Path(payload[key]).name)
    print(json.dumps(payload))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=HERE / 'build')
    where = parser.add_mutually_exclusive_group()
    where.add_argument('--docker', action='store_true', help='build inside the Linux container')
    where.add_argument('--native', action='store_true', help='build directly on this host without a container')
    args = parser.parse_args(argv)
    if args.docker or (not args.native and platform.system() != 'Linux'):
        _build_in_container(args.out)
        return
    args.out.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(ROOT / 'firmware'))
    import container
    import toolchain
    tools = toolchain.find_tools(
        ('clang', 'ld.lld', 'llvm-objcopy'),
        architectures=(('rv32imaf_zicsr_zifencei', 'ilp32f'), ('rv32im_zicsr_zifencei', 'ilp32')),
    )
    flags = toolchain.adapt_cflags(
        ['--target=riscv32', '-march=rv32imaf_zicsr_zifencei', '-mabi=ilp32f',
         '-O3', '-ffreestanding', '-fno-builtin', '-nostdlib', '-mno-relax',
         '-msmall-data-limit=0', '-fno-pic', '-fno-unwind-tables',
         '-ffp-contract=fast', '-Wall', '-Wextra', '-Werror'],
        tools['zig'],
    )
    objects = []
    for source in ('start.S',):
        obj = args.out / (source + '.o')
        subprocess.run([*tools['clang'], *flags, '-c', str(HERE / source), '-o', str(obj)], check=True)
        objects.append(str(obj))
    script = args.out / 'dsp.ld'
    script.write_text('''ENTRY(_start)
SECTIONS {
 . = 0; .text : { KEEP(*(.text.entry)) *(.text .text.*) *(.rodata .rodata.* .srodata .srodata.*) }
 ASSERT(SIZEOF(.text) <= 65536, "ITCM overflow")
 .data : { *(.data .data.* .sdata .sdata.*) }
 .bss : { *(.bss .bss.* .sbss .sbss.*) *(COMMON) }
 ASSERT(SIZEOF(.data) == 0 && SIZEOF(.bss) == 0, "unsupported data/BSS")
 /DISCARD/ : { *(.comment) *(.riscv.attributes) *(.note .note.*) }
}
''', encoding='utf-8', newline='\n')
    elf, raw = args.out / 'dsp.elf', args.out / 'dsp.bin'
    subprocess.run([*tools['ld.lld'], '-T', str(script), '--no-relax', '-o', str(elf), *objects], check=True)
    subprocess.run([*tools['llvm-objcopy'], '-O', 'binary', '-j', '.text', str(elf), str(raw)], check=True)
    wm_flags = toolchain.adapt_cflags(
        ['--target=riscv32', '-march=rv32im_zicsr_zifencei',
         '-mabi=ilp32', '-O2', '-ffreestanding', '-fno-builtin', '-nostdlib',
         '-mno-relax', '-msmall-data-limit=0', '-fno-pic', '-Wall', '-Wextra', '-Werror'],
        tools['zig'],
    )
    for stem, entry in (('wm-dma', 'dma_trial'),):
        wm_obj, wm_elf, wm_raw = (args.out / name for name in (stem+'.o', stem+'.elf', stem+'.bin'))
        subprocess.run([*tools['clang'], *wm_flags,
                        '-c', str(HERE/(stem+'.c')), '-o', str(wm_obj)], check=True)
        subprocess.run([*tools['ld.lld'], '-Ttext=0x00934000', '-e', entry, '--no-relax',
                        '-o', str(wm_elf), str(wm_obj)], check=True)
        subprocess.run([*tools['llvm-objcopy'], '-O', 'binary', '-j', '.text', str(wm_elf), str(wm_raw)], check=True)
        assert 0 < wm_raw.stat().st_size <= 2048
    regions = []
    for band in range(3):
        base = 0x86000000 + (band << 22)
        regions.extend(((base, raw.read_bytes(), container.FEATURE_ENCRYPT),
                        (base+0x200000, bytes(4096), container.FEATURE_ENCRYPT)))
    image = args.out / 'w1700k_dma_test.bin'
    image.write_bytes(container.ram_container(regions, 'dma-test01', '20261014000000'))
    decoded = container.read_ram_container(image.read_bytes())
    assert [(a, len(b)) for a, b, _ in decoded] == [
        (a, (len(b)+15) & ~15) for a, b, _ in regions]
    print(json.dumps({'image': str(raw), 'bytes': raw.stat().st_size,
                      'container': str(image), 'hardware_validated': False}))

if __name__ == '__main__':
    main()
