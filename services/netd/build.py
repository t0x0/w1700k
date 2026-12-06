#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Build the W1700K network supervisor daemon (w1700k-netd).

    uv run services/netd/build.py host     # for this machine (build/host/)
    uv run services/netd/build.py unit     # for the unit: static, aarch64 musl (build/unit/)
    uv run services/netd/build.py clean

Zero external dependencies. Pure C11 DHCP-client-first + fallback supervisor + mDNS/LLMNR responder.
"""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import cbuild                                  # noqa: E402

NAME = 'w1700k-netd'
SOURCES = ('main.c', 'conf.c', 'fsm.c', 'dhcp_wire.c', 'mdns.c', 'netlink.c')
CFLAGS = ('-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-fno-strict-aliasing',
          '-ffunction-sections', '-fdata-sections')
UNIT_CFLAGS = ('-mcpu=cortex-a53',)
CROSS_DEFAULT = ROOT / 'platform/build/buildroot/host/bin/aarch64-buildroot-linux-musl-'


def build(kind):
    """Build w1700k-netd for 'host' or 'unit'; returns the built binary path."""
    out = HERE / 'build' / kind
    if kind == 'unit':
        compiler, extra = cbuild.cross_compiler(CROSS_DEFAULT, UNIT_CFLAGS)
        ldflags = ['-static', *cbuild.gc_sections_ldflags(kind), '-s']
    else:
        compiler, extra, ldflags = cbuild.tool('CC', 'cc'), [], []
    flags = [*CFLAGS, *extra, *cbuild.words('CFLAGS')]
    sources = [HERE / 'src' / name for name in SOURCES]
    objects = cbuild.compile_all(compiler, flags, sources, out / 'obj')
    target = out / cbuild.exe_name(NAME, kind)
    cbuild.link(compiler, [*ldflags, *cbuild.words('LDFLAGS')], objects, [], target)
    return target


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('what', nargs='*', metavar='WHAT', help='host (the default), unit, clean')
    args = parser.parse_args(argv)
    for what in args.what:
        if what not in ('host', 'unit', 'clean'):
            parser.error(f'{what}: host, unit or clean')
    try:
        for what in args.what or ['host']:
            if what == 'clean':
                cbuild.rmtree(HERE / 'build')
            else:
                print(f'netd: {build(what).relative_to(ROOT)}')
    except cbuild.BuildFailed as error:
        print(f'netd: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
