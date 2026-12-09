#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Build the W1700K WireGuard VPN Control Binary (w1700k-wgd).

    uv run services/wireguard/build.py host     # for this machine (build/host/)
    uv run services/wireguard/build.py unit     # for the unit: static, stripped aarch64 musl (build/unit/)
    uv run services/wireguard/build.py clean

Zero external dependencies: embeds RFC 7748 Curve25519 keygen, strict config
validation, and Linux RTNETLINK + Generic Netlink WireGuard control.
"""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import cbuild                                  # noqa: E402

NAME = 'w1700k-wgd'
SOURCES = ('wg_crypto.c', 'wg_conf.c', 'wg_nat.c', 'wg_netlink.c', 'main.c')
CFLAGS = ('-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
          '-fno-strict-aliasing', '-ffunction-sections', '-fdata-sections')
UNIT_CFLAGS = ('-mcpu=cortex-a53',)
CROSS_DEFAULT = ROOT / 'platform/build/buildroot/host/bin/aarch64-buildroot-linux-musl-'


def build(kind):
    """Build w1700k-wgd for 'host' or 'unit'; returns its path."""
    out = HERE / 'build' / kind
    if kind == 'unit':
        compiler, extra = cbuild.cross_compiler(CROSS_DEFAULT, UNIT_CFLAGS)
        ldflags = ['-static', *cbuild.gc_sections_ldflags(kind), '-s']
    else:
        compiler, extra, ldflags = cbuild.tool('CC', 'cc'), [], cbuild.gc_sections_ldflags(kind)

    flags = [
        *CFLAGS, *extra,
        f'-I{HERE / "src"}',
        *cbuild.words('CFLAGS'),
    ]
    sources = [HERE / 'src' / name for name in SOURCES]
    objects = cbuild.compile_all(compiler, flags, sources, out / 'obj')
    binary = out / cbuild.exe_name(NAME, kind)
    cbuild.link(compiler, [*ldflags, *cbuild.words('LDFLAGS')], objects, [], binary)
    return binary


def main(argv=None):
    ap = argparse.ArgumentParser(description='Build w1700k-wgd')
    ap.add_argument('targets', nargs='*', default=['host'], choices=('host', 'unit', 'clean'))
    args = ap.parse_args(argv)
    for target in args.targets:
        if target == 'clean':
            cbuild.rmtree(HERE / 'build')
        else:
            binary = build(target)
            print(f'wireguard: {binary.relative_to(ROOT)}')


if __name__ == '__main__':
    main()
