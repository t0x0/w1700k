#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Build the ESB 2.4 GHz Video Transmitter Monitor daemon (w1700k-esb-videod).

    uv run services/esb-video/build.py host     # for this machine (build/host/)
    uv run services/esb-video/build.py unit     # for the unit: static linux/arm64 (build/unit/)
    uv run services/esb-video/build.py clean

Compiles the Go HTTP/MJPEG/SSE server with the pre-built Angular SPA embedded from
services/esb-video/cmd/esb-monitor/static/ (pure Go stdlib, CGO_ENABLED=0).
When `upx` is available, `unit` binaries are LZMA-compressed so the SquashFS rootfs
fits comfortably inside the unit's staged OTA update margin.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import cbuild                                  # noqa: E402

NAME = 'w1700k-esb-videod'


def _input_digest(kind, go, upx):
    """Content digest over go.mod, go.sum, Go sources, embedded SPA assets, and build flags."""
    hasher = hashlib.sha256()
    for part in (kind, str(go or ''), str(upx or ''), os.environ.get('GOFLAGS', ''), '-trimpath', '-ldflags=-s -w'):
        hasher.update(part.encode('utf-8'))
        hasher.update(b'\0')
    inputs = set()
    for fixed in ('go.mod', 'go.sum'):
        p = HERE / fixed
        if p.is_file():
            inputs.add(p)
    for p in HERE.rglob('*.go'):
        if p.is_file() and 'build' not in p.relative_to(HERE).parts:
            inputs.add(p)
    static_dir = HERE / 'cmd/esb-monitor/static'
    if static_dir.is_dir():
        for p in static_dir.rglob('*'):
            if p.is_file():
                inputs.add(p)
    for p in sorted(inputs, key=lambda x: x.relative_to(HERE).as_posix()):
        rel = p.relative_to(HERE).as_posix()
        hasher.update(rel.encode('utf-8'))
        hasher.update(b'\0')
        hasher.update(p.read_bytes())
        hasher.update(b'\0')
    return hasher.hexdigest()


def build(kind):
    """Build w1700k-esb-videod for 'host' or 'unit'; returns its path."""
    out_dir = HERE / 'build' / kind
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / cbuild.exe_name(NAME, kind)
    go = shutil.which('go')
    if not go:
        raise RuntimeError('go toolchain not found in PATH')
    upx = shutil.which('upx') if kind == 'unit' else None
    stamp_path = out.with_name(out.name + '.stamp')
    digest = _input_digest(kind, go, upx)
    if out.is_file() and stamp_path.is_file() and stamp_path.read_text(encoding='utf-8').strip() == digest:
        return out
    env = dict(os.environ)
    env['CGO_ENABLED'] = '0'
    if kind == 'unit':
        env['GOOS'] = 'linux'
        env['GOARCH'] = 'arm64'
    cmd = [go, 'build', '-trimpath', '-ldflags=-s -w', '-o', str(out), './cmd/esb-monitor']
    res = subprocess.run(cmd, cwd=HERE, env=env)
    if res.returncode != 0:
        raise RuntimeError(f'go build ({kind}) failed with status {res.returncode}')
    if upx:
        upx_res = subprocess.run([upx, '--best', '--lzma', '-q', str(out)],
                                 capture_output=True, text=True, encoding='utf-8', errors='replace')
        if upx_res.returncode != 0:
            out.unlink(missing_ok=True)
            raise RuntimeError(f'upx failed ({upx_res.returncode}): {(upx_res.stderr or upx_res.stdout).strip()}')
    stamp_path.write_text(digest + '\n', encoding='utf-8', newline='\n')
    return out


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
                print(f'esb-video: {build(what).relative_to(ROOT)}')
    except RuntimeError as error:
        print(f'esb-video: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
