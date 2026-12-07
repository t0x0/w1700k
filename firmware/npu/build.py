#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Build the AN7581 8-core RV32IMAC Q15 DDC coprocessor firmware.

    python3 firmware/npu/build.py [--out firmware/npu/build]

Produces:
  - w1700k_npu_ddc.bin  (bare-metal RV32IMAC raw image, strictly < 16 KiB)
  - w1700k_npu_ddc.elf  (linked ELF32 for disassembly / verification)
  - npu_firmware.json   (SHA-256, raw byte size, ISA & zero-FP audit metadata)

Verification gates enforced on every build:
  1. Compiles with -march=rv32imac_zicsr -mabi=ilp32 -Wall -Wextra -Werror.
  2. Raw image size is strictly < 16,384 bytes (16 KiB).
  3. ELF header confirms soft-float ABI (EF_RISCV_FLOAT_ABI == 0),
     .riscv.attributes confirms no F/D ISA extensions, exact instruction-stream
     decode of .text confirms ZERO RV32F/RV32D/RV32FC/RV32DC opcodes or FP CSRs,
     and llvm-objdump -d (when installed) independently confirms zero FP mnemonics.
"""
import argparse
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIRMWARE_DIR = HERE.parent
REPO_ROOT = FIRMWARE_DIR.parent
sys.path.insert(0, str(FIRMWARE_DIR))

import toolchain  # noqa: E402

ARCH = 'rv32imac_zicsr'
ABI = 'ilp32'
ARCHITECTURES = ((ARCH, ABI),)
MAX_RAW_BYTES = 16384

CFLAGS = [
    '--target=riscv32',
    f'-march={ARCH}',
    f'-mabi={ABI}',
    '-Os',
    '-ffreestanding',
    '-fno-builtin',
    '-nostdlib',
    '-mno-relax',
    '-msmall-data-limit=0',
    '-fno-pic',
    '-fno-unwind-tables',
    '-fno-asynchronous-unwind-tables',
    '-Wall',
    '-Wextra',
    '-Werror',
]

# Standard 32-bit RV32F / RV32D major opcodes (bits [6:0]).
RV32_FP_OPCODES = frozenset({0x07, 0x27, 0x43, 0x47, 0x4b, 0x4f, 0x53})
# Floating-point CSR addresses (fflags, frm, fcsr).
RV32_FP_CSRS = frozenset({0x001, 0x002, 0x003})

# RV32F / RV32D floating-point mnemonics for optional llvm-objdump cross-check.
FP_MNEMONIC_RE = re.compile(
    r'^\s*[0-9a-f]+:\s+(?:[0-9a-f]{2,8}\s+)+'
    r'(?:c\.)?(?:flw|fsw|fld|fsd|fmadd|fmsub|fnmadd|fnmsub|'
    r'fadd|fsub|fmul|fdiv|fsqrt|fsgnj|fmin|fmax|fcvt|fmv|feq|flt|fle|fclass)\b',
    re.IGNORECASE,
)


def _find_uv_cached_zig():
    """Resolve zig binary from uv's offline cache when neither clang nor zig is on PATH."""
    uv = shutil.which('uv')
    if not uv:
        return None
    r = subprocess.run(
        [uv, 'run', '--offline', '--with', 'ziglang', 'python', '-c',
         'import os, ziglang; print(os.path.join(os.path.dirname(ziglang.__file__), "zig"))'],
        capture_output=True, text=True, encoding='utf-8', errors='replace',
    )
    if r.returncode != 0:
        return None
    zig_bin = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ''
    return zig_bin if zig_bin and Path(zig_bin).is_file() else None


def find_npu_tools():
    """Find RV32IMAC clang/ld.lld/llvm-objcopy via firmware/toolchain.py."""
    need = ('clang', 'ld.lld', 'llvm-objcopy')
    try:
        tools = toolchain.find_tools(need, ARCHITECTURES)
    except SystemExit:
        if shutil.which('clang'):
            raise
        zig_bin = _find_uv_cached_zig()
        if not zig_bin:
            raise
        tools = {
            'clang': [zig_bin, 'cc'],
            'ld.lld': [zig_bin, 'ld.lld'],
            'llvm-objcopy': [zig_bin, 'objcopy'],
            'zig': True,
        }
    objdump = shutil.which('llvm-objdump')
    tools['llvm-objdump'] = [objdump] if objdump else None
    return tools


def _elf32_sections(elf: bytes) -> dict[str, tuple[int, int, int, int]]:
    """Return {name: (sh_type, sh_addr, sh_offset, sh_size)} for an ELF32 LE binary."""
    shoff = struct.unpack_from('<I', elf, 0x20)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', elf, 0x2e)
    headers = [struct.unpack_from('<IIIIIIIIII', elf, shoff + i * shentsize) for i in range(shnum)]
    strtab = headers[shstrndx][4]
    out = {}
    for h in headers:
        end = elf.index(b'\0', strtab + h[0])
        name = elf[strtab + h[0]:end].decode('ascii', 'replace')
        out[name] = (h[1], h[3], h[4], h[5])
    return out


def _decode_text_check_no_fp(text: bytes, base_addr: int) -> dict:
    """Walk every 16-bit RVC and 32-bit RV32 instruction in .text and reject all FP ops."""
    off = 0
    n = len(text)
    insns_16 = 0
    insns_32 = 0
    fp_hits = []
    while off + 2 <= n:
        half = struct.unpack_from('<H', text, off)[0]
        if (half & 0x3) != 0x3:
            # 16-bit compressed (RVC) instruction.
            q = half & 0x3
            funct3 = (half >> 13) & 0x7
            # Quadrant 0: C.FLD(1), C.FLW(3), C.FSD(5), C.FSW(7)
            # Quadrant 2: C.FLDSP(1), C.FLWSP(3), C.FSDSP(5), C.FSWSP(7)
            if q in (0, 2) and funct3 in (1, 3, 5, 7):
                fp_hits.append(f'0x{base_addr + off:08x}: RVC FP half=0x{half:04x}')
            insns_16 += 1
            off += 2
        else:
            if off + 4 > n:
                raise SystemExit(f'truncated 32-bit instruction at .text+0x{off:x}')
            word = struct.unpack_from('<I', text, off)[0]
            opcode = word & 0x7f
            if opcode in RV32_FP_OPCODES:
                fp_hits.append(f'0x{base_addr + off:08x}: RV32 FP word=0x{word:08x} opc=0x{opcode:02x}')
            elif opcode == 0x73:
                funct3 = (word >> 12) & 0x7
                csr = (word >> 20) & 0xfff
                if funct3 in (1, 2, 3, 5, 6, 7) and csr in RV32_FP_CSRS:
                    fp_hits.append(f'0x{base_addr + off:08x}: FP CSR 0x{csr:03x} word=0x{word:08x}')
            insns_32 += 1
            off += 4
    if fp_hits:
        raise SystemExit('forbidden floating-point instructions in RV32IMAC .text:\n' + '\n'.join(fp_hits[:10]))
    if insns_16 + insns_32 == 0:
        raise SystemExit('.text section decoded 0 instructions')
    return {
        'insns_16': insns_16,
        'insns_32': insns_32,
        'insn_count': insns_16 + insns_32,
        'fp_instructions': 0,
    }


def _extract_riscv_arch_attr(elf: bytes, sections: dict) -> str:
    """Extract Tag_RISCV_arch string from .riscv.attributes if present."""
    if '.riscv.attributes' not in sections:
        return ''
    _, _, ofs, sz = sections['.riscv.attributes']
    blob = elf[ofs:ofs + sz]
    m = re.search(rb'rv32[a-z0-9_]+', blob)
    return m.group(0).decode('ascii') if m else ''


def verify_elf_rv32imac_no_fp(elf_path: Path, objdump_cmd) -> dict:
    """Verify ELF32 RISC-V soft-float ABI, ISA attributes, and zero FP instructions."""
    elf = elf_path.read_bytes()
    if len(elf) < 52 or elf[:4] != b'\x7fELF':
        raise SystemExit(f'{elf_path}: not a valid ELF file')
    ei_class, ei_data = elf[4], elf[5]
    e_machine = struct.unpack_from('<H', elf, 18)[0]
    e_flags = struct.unpack_from('<I', elf, 36)[0]
    if ei_class != 1 or ei_data != 1 or e_machine != 243:
        raise SystemExit(f'{elf_path}: expected ELF32 LE RISC-V (243), got class={ei_class} machine={e_machine}')
    float_abi = (e_flags >> 1) & 0x3
    if float_abi != 0:
        raise SystemExit(f'{elf_path}: non-zero EF_RISCV_FLOAT_ABI ({float_abi}); FPU ABI forbidden on AN7581 NPU')

    sections = _elf32_sections(elf)
    if '.text' not in sections:
        raise SystemExit(f'{elf_path}: missing .text section')
    _, text_addr, text_off, text_size = sections['.text']
    decoded = _decode_text_check_no_fp(elf[text_off:text_off + text_size], text_addr)

    isa_attr = _extract_riscv_arch_attr(elf, sections)
    if isa_attr:
        if re.search(r'(?:^rv32[^_]*[fd]|_[fd]\d)', isa_attr):
            raise SystemExit(f'{elf_path}: Tag_RISCV_arch includes forbidden F/D extension: {isa_attr}')

    objdump_verified = False
    if objdump_cmd:
        dis = subprocess.run(
            [*objdump_cmd, '-d', str(elf_path)],
            capture_output=True, text=True, encoding='utf-8', errors='replace', check=True,
        )
        fp_hits = [line.strip() for line in dis.stdout.splitlines() if FP_MNEMONIC_RE.match(line)]
        if fp_hits:
            raise SystemExit('llvm-objdump found forbidden FP instructions:\n' + '\n'.join(fp_hits[:10]))
        objdump_verified = True

    return {
        'e_flags': e_flags,
        'float_abi': float_abi,
        'rvc': bool(e_flags & 1),
        'isa_attr': isa_attr,
        'objdump_verified': objdump_verified,
        **decoded,
    }


def build(out_dir: Path) -> dict:
    tools = find_npu_tools()
    flags = toolchain.adapt_cflags(CFLAGS, tools['zig']) + [
        f'-I{REPO_ROOT / "include"}',
        f'-I{HERE}',
    ]
    out_dir.mkdir(parents=True, exist_ok=True)
    elf_out = out_dir / 'w1700k_npu_ddc.elf'
    bin_out = out_dir / 'w1700k_npu_ddc.bin'

    with tempfile.TemporaryDirectory(prefix='w1700k-npu-') as tmp:
        tmp_path = Path(tmp)
        objs = []
        for src in ('crt0.S', 'main.c'):
            obj = tmp_path / f'{src}.o'
            subprocess.run(
                [*tools['clang'], *flags, '-c', str(HERE / src), '-o', str(obj)],
                check=True,
            )
            objs.append(str(obj))

        subprocess.run(
            [*tools['ld.lld'], '-T', str(HERE / 'npu.ld'), '--no-relax', '-o', str(elf_out), *objs],
            check=True,
        )
        subprocess.run(
            [*tools['llvm-objcopy'], '-O', 'binary', str(elf_out), str(bin_out)],
            check=True,
        )

    raw = bin_out.read_bytes()
    if len(raw) == 0 or len(raw) >= MAX_RAW_BYTES:
        raise SystemExit(f'w1700k_npu_ddc.bin size {len(raw)} B out of bounds (must be 1..{MAX_RAW_BYTES - 1} B)')

    audit = verify_elf_rv32imac_no_fp(elf_out, tools['llvm-objdump'])
    manifest = {
        'file': bin_out.name,
        'elf': elf_out.name,
        'arch': ARCH,
        'abi': ABI,
        'entry': '0x84000000',
        'size': len(raw),
        'max_bytes': MAX_RAW_BYTES,
        'sha256': hashlib.sha256(raw).hexdigest(),
        'audit': audit,
    }
    (out_dir / 'npu_firmware.json').write_text(
        json.dumps(manifest, indent=2) + '\n', encoding='utf-8', newline='\n'
    )
    return manifest


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--out', type=Path, default=HERE / 'build')
    args = ap.parse_args(argv)
    manifest = build(args.out.resolve())
    a = manifest['audit']
    print(
        f"{manifest['file']:<24} {manifest['size']:>6} B  "
        f"({a['insn_count']} RV32IMAC insns [{a['insns_16']} RVC, {a['insns_32']} RV32], 0 FP)  "
        f"{manifest['sha256']}"
    )
    return 0


if __name__ == '__main__':
    sys.exit(main())
