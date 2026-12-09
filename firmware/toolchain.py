# SPDX-License-Identifier: MIT
"""RISC-V LLVM toolchain discovery for firmware builds.

Prefers system clang / ld.lld / llvm-objcopy when installed; falls back to
`zig cc` / `zig ld.lld` / `zig objcopy` (via `zig` on PATH or `python -m ziglang`)
so the firmware can be rebuilt in environments without a standalone LLVM package.
"""
import importlib.util
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

_ZIG_MCPU = {
    'rv32ima_zicsr': 'generic_rv32+m+a+zicsr',
    'rv32imac_zicsr': 'generic_rv32+m+a+c+zicsr',
    'rv32imac_zicsr_zifencei': 'generic_rv32+m+a+c+zicsr+zifencei',
    'rv32im_zicsr_zifencei': 'generic_rv32+m+zicsr+zifencei',
    'rv32imaf_zicsr_zifencei': 'generic_rv32+m+a+f+zicsr+zifencei',
    'rv32imc': 'generic_rv32+m+c',
}
DEFAULT_ARCHITECTURES = (('rv32ima_zicsr', 'ilp32'), ('rv32imaf_zicsr_zifencei', 'ilp32f'))
_PROBE_CACHE = {}


def _zig_prefix():
    if os.environ.get('W1700K_NO_ZIG') == '1':
        return None
    zig = shutil.which('zig')
    if zig:
        return [zig]
    if importlib.util.find_spec('ziglang') is not None:
        return [sys.executable, '-m', 'ziglang']
    return None


def probe_clang(clang_cmd, is_zig, architectures=DEFAULT_ARCHITECTURES):
    """Return None if `clang_cmd` compiles all `architectures`, else (march, version, stderr)."""
    exe = Path(clang_cmd[0])
    try:
        mtime = exe.stat().st_mtime_ns
    except OSError:
        mtime = None
    key = (tuple(clang_cmd), mtime, bool(is_zig), tuple(architectures))
    if key in _PROBE_CACHE:
        return _PROBE_CACHE[key]
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp, 'probe.c')
        obj = Path(tmp, 'probe.o')
        src.write_text('int _probe(void) { return 0; }\n', encoding='utf-8', newline='\n')
        for march, mabi in architectures:
            flags = adapt_cflags(['--target=riscv32', f'-march={march}', f'-mabi={mabi}'], is_zig)
            probe = subprocess.run([*clang_cmd, *flags, '-c', str(src), '-o', str(obj)],
                                   capture_output=True, text=True, encoding='utf-8', errors='replace')
            if probe.returncode:
                ver = subprocess.run([*clang_cmd, '--version'], capture_output=True, text=True,
                                     encoding='utf-8', errors='replace').stdout.splitlines()[:1]
                result = (march, ''.join(ver), probe.stderr.strip())
                _PROBE_CACHE[key] = result
                return result
    _PROBE_CACHE[key] = None
    return None


def _clang_error(clang_cmd, failure):
    march, version, stderr = failure
    return (f'firmware/build.py: the firmware needs clang 17 or newer, with its RISC-V target, and '
            f'{" ".join(clang_cmd)} ({version or "which does not say its version"}) '
            f'does not compile for {march}:\n{stderr}')


def find_tools(need=('clang', 'ld.lld', 'llvm-objcopy'), architectures=DEFAULT_ARCHITECTURES):
    """Return {'clang': [...], 'ld.lld': [...], 'llvm-objcopy': [...], 'zig': bool}.

    Falls back to `zig` / `ziglang` both when system LLVM tools are missing AND when system
    `clang` cannot compile the required RV32 architectures (e.g. Apple clang or Debian clang-14).
    """
    sys_tools = {t: shutil.which(t) for t in need}
    if all(sys_tools.values()):
        if 'clang' in need and architectures:
            failure = probe_clang([sys_tools['clang']], False, architectures)
            if failure is not None:
                zig = _zig_prefix()
                if zig:
                    return _zig_tools(zig, need)
                raise SystemExit(_clang_error([sys_tools['clang']], failure))
        res = {t: [p] for t, p in sys_tools.items()}
        res['zig'] = False
        return res
    zig = _zig_prefix()
    if zig:
        return _zig_tools(zig, need)
    if 'clang' in need and sys_tools.get('clang') and architectures:
        failure = probe_clang([sys_tools['clang']], False, architectures)
        if failure is not None:
            raise SystemExit(_clang_error([sys_tools['clang']], failure))
    missing = [t for t, p in sys_tools.items() if not p]
    raise SystemExit('the firmware build needs ' + ', '.join(missing) + ' (or zig / ziglang)')


def _zig_tools(zig, need):
    mapping = {
        'clang': [*zig, 'cc'],
        'ld.lld': [*zig, 'ld.lld'],
        'llvm-objcopy': [*zig, 'objcopy'],
        'llvm-objdump': [*zig, 'objdump'],
    }
    res = {t: mapping[t] for t in need}
    res['zig'] = True
    return res


def adapt_cflags(flags, is_zig):
    """Translate clang --target=riscv32 -march=... flags for `zig cc` when using zig."""
    if not is_zig:
        return list(flags)
    out = []
    for f in flags:
        if f == '--target=riscv32':
            out += ['-target', 'riscv32-freestanding']
        elif f.startswith('-march='):
            arch = f[len('-march='):]
            if arch not in _ZIG_MCPU:
                raise SystemExit(f'toolchain: unsupported -march={arch} for zig cc')
            out.append(f'-mcpu={_ZIG_MCPU[arch]}')
        else:
            out.append(f)
    return out


def has_text_relocations(elf_bytes):
    """True if an ELF32 object contains a .rel.text or .rela.text relocation section."""
    shoff, = struct.unpack_from('<I', elf_bytes, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', elf_bytes, 0x2e)
    headers = [struct.unpack_from('<IIIIIIIIII', elf_bytes, shoff + i * shentsize) for i in range(shnum)]
    strtab = headers[shstrndx][4]
    for h in headers:
        end = elf_bytes.index(b'\0', strtab + h[0])
        name = elf_bytes[strtab + h[0]:end].decode('ascii', 'replace')
        if name in ('.rel.text', '.rela.text') and h[5]:
            return True
    return False
