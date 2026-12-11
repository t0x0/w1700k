# SPDX-License-Identifier: MIT
"""Protocol compliance, DSP FFT accuracy & adversarial tests for IIOD in w1700k-ddcd.

Implements a strict libiio v0.25 network backend client (TCP :30431) using only the
Python standard library and validates:
  1. VERSION (enforcing libiio iiod_client_get_version() >= 8 bytes after second dot
     including '\\n', i.e. 7-char tag "%u.%u.%-7.7s\\n"), HELP, TIMEOUT, ZPRINT,
     GETTRIG, SETTRIG, EXIT, and /api/status `iiod` telemetry.
  2. PRINT: exact `<len>\\n<xml>\\n` framing, valid XML, `ad9361-phy` + `cf-ad9361-lpc`
     devices, `scan-element` format `le:s16/16>>0`, and full `iio_info` attribute walk.
  3. READ / WRITE: libiio `\\r\\n` command lines, `strlen+1` NUL-terminated WRITE
     payloads, bulk-read `-38` (-ENOSYS), error codes `-2`/`-13`/`-22`, payload
     draining on unknown/read-only attrs, and connection close on `len > 4096`.
  4. Concurrent Control + Buffer TCP sockets (`SET BUFFERS_COUNT`, `OPEN`, `READBUF`,
     `CLOSE`): exact multi-chunk READBUF framing (`<len>\\n<mask_8hex>\\n<raw>` with
     NO stray trailing `\\n` verified by immediate `TIMEOUT 5000\\r\\n` -> `0\\n`),
     pure-Python radix-2 FFT peak accuracy on CS16 samples, channel masks `0x3`,
     `0x1`, `0x2`, mid-stream frequency/rate/gain updates, `-16` (-EBUSY) exclusion.
  5. READBUF `-110` (-ETIMEDOUT), buffer release on abrupt client disconnect, and
     clean SIGTERM shutdown (`rc == 0`) with idle + streaming clients connected.
  6. Adversarial inputs: 1-byte fragmented TCP writes, invalid masks, CYCLIC
     rejection, zero/oversized/unaligned counts, overlong command lines.

Honors `W1700K_DDCD_BIN=/path/to/w1700k-ddcd` so host ASan/UBSan builds can be tested
directly without rebuilding. Also exposes `run_live_unit_check(host, port)` for live
hardware validation against `w1700k.local:30431`.
"""
import json
import math
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DDC_BIN = ROOT / 'services/ddc/build/host/w1700k-ddcd'

# POSIX errno values (Linux)
ENOENT = 2
EINTR = 4
EBADF = 9
EACCES = 13
EBUSY = 16
EINVAL = 22
ENOSYS = 38
ETIMEDOUT = 110


def http_req(port, method, path, body=b''):
    hdrs = f'{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n'
    if body:
        hdrs += f'Content-Type: application/json\r\nContent-Length: {len(body)}\r\n'
    hdrs += '\r\n'
    with socket.create_connection(('127.0.0.1', port), timeout=5) as s:
        s.sendall(hdrs.encode() + body)
        chunks = []
        while True:
            d = s.recv(65536)
            if not d:
                break
            chunks.append(d)
    raw = b''.join(chunks)
    head, _, rbody = raw.partition(b'\r\n\r\n')
    status = int(head.decode('latin-1').split('\r\n')[0].split()[1])
    return status, rbody


def _fft_radix2(x):
    """Iterative Cooley-Tukey radix-2 complex FFT (pure Python, len(x) power of 2)."""
    n = len(x)
    if n == 0 or (n & (n - 1)) != 0:
        raise ValueError(f'FFT length must be power of 2, got {n}')
    a = list(x)
    # Bit-reversal permutation
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            a[i], a[j] = a[j], a[i]
    length = 2
    while length <= n:
        ang = -2.0 * math.pi / length
        wlen = complex(math.cos(ang), math.sin(ang))
        half = length >> 1
        for i in range(0, n, length):
            w = 1.0 + 0.0j
            for k in range(half):
                u = a[i + k]
                v = a[i + k + half] * w
                a[i + k] = u + v
                a[i + k + half] = u - v
                w *= wlen
        length <<= 1
    return a


def estimate_complex_tone_hz(raw_cs16, fs_hz, skip_samples=128):
    """Return (peak_freq_hz, snr_db) from interleaved LE int16 I/Q bytes."""
    n_total = len(raw_cs16) // 4
    vals = struct.unpack(f'<{n_total * 2}h', raw_cs16)
    usable = n_total - skip_samples
    n_fft = 1 << (usable.bit_length() - 1)
    if n_fft < 256:
        raise ValueError(f'need >= 256 usable complex samples, got {usable}')
    offset = skip_samples
    sig = []
    for k in range(n_fft):
        win = 0.5 - 0.5 * math.cos(2.0 * math.pi * k / (n_fft - 1))
        si = vals[2 * (offset + k)]
        sq = vals[2 * (offset + k) + 1]
        sig.append(complex(si * win, sq * win))
    spec = _fft_radix2(sig)
    mags = [abs(c) for c in spec]
    peak_idx = max(range(n_fft), key=lambda idx: mags[idx])
    peak_mag = mags[peak_idx]
    # Compute median magnitude excluding +/-3 bins around peak
    bg = sorted(
        mags[i] for i in range(n_fft)
        if min((i - peak_idx) % n_fft, (peak_idx - i) % n_fft) > 3
    )
    med = bg[len(bg) // 2] if bg else 1e-12
    snr_db = 20.0 * math.log10((peak_mag + 1e-12) / (med + 1e-12))
    signed_bin = peak_idx if peak_idx < n_fft // 2 else peak_idx - n_fft
    return signed_bin * (fs_hz / n_fft), snr_db


def estimate_real_tone_hz(raw_s16, fs_hz, skip_samples=128):
    """Return (abs_peak_freq_hz, snr_db) from single-channel LE int16 bytes."""
    n_total = len(raw_s16) // 2
    vals = struct.unpack(f'<{n_total}h', raw_s16)
    usable = n_total - skip_samples
    n_fft = 1 << (usable.bit_length() - 1)
    if n_fft < 256:
        raise ValueError(f'need >= 256 usable real samples, got {usable}')
    sig = []
    for k in range(n_fft):
        win = 0.5 - 0.5 * math.cos(2.0 * math.pi * k / (n_fft - 1))
        sig.append(complex(vals[skip_samples + k] * win, 0.0))
    spec = _fft_radix2(sig)
    # Positive half [0 .. n_fft // 2]
    half = n_fft // 2
    mags = [abs(spec[i]) for i in range(half + 1)]
    peak_idx = max(range(1, half), key=lambda idx: mags[idx])
    peak_mag = mags[peak_idx]
    bg = sorted(mags[i] for i in range(1, half) if abs(i - peak_idx) > 3)
    med = bg[len(bg) // 2] if bg else 1e-12
    snr_db = 20.0 * math.log10((peak_mag + 1e-12) / (med + 1e-12))
    return peak_idx * (fs_hz / n_fft), snr_db


class ProtocolError(AssertionError):
    """Raised when the IIOD server violates libiio v0.25 wire framing."""


class StrictIiodClient:
    """Strict libiio v0.25 network protocol client over TCP."""

    def __init__(self, host, port, timeout=5.0):
        self.host = host
        self.port = port
        self.default_timeout = timeout
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._buf = bytearray()

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def abort_rst(self):
        """Close socket abruptly with TCP RST (SO_LINGER=1,0) without EXIT/CLOSE."""
        if self.sock is not None:
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            except OSError:
                pass
            self.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def send_raw(self, data):
        self.sock.sendall(data)

    def send_cmd(self, cmd):
        """libiio v0.25 sends commands terminated by CRLF."""
        self.sock.sendall((cmd + '\r\n').encode('ascii'))

    def recv_line(self, timeout=None):
        """Read a single '\\n'-terminated line (including trailing '\\n')."""
        self.sock.settimeout(self.default_timeout if timeout is None else timeout)
        while True:
            nl = self._buf.find(b'\n')
            if nl >= 0:
                line = bytes(self._buf[:nl + 1])
                del self._buf[:nl + 1]
                return line
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError(f'EOF before newline (buffered={bytes(self._buf)!r})')
            self._buf.extend(chunk)

    def recv_exact(self, n, timeout=None):
        """Read exactly `n` bytes from stream."""
        self.sock.settimeout(self.default_timeout if timeout is None else timeout)
        while len(self._buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise EOFError(f'EOF after {len(self._buf)}/{n} bytes')
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def recv_until_eof(self, timeout=None):
        """Drain remaining bytes until clean peer close."""
        self.sock.settimeout(self.default_timeout if timeout is None else timeout)
        out = bytearray(self._buf)
        self._buf.clear()
        while True:
            chunk = self.sock.recv(65536)
            if not chunk:
                break
            out.extend(chunk)
        return bytes(out)

    def read_int_reply(self, timeout=None):
        line = self.recv_line(timeout=timeout)
        text = line.decode('ascii', errors='replace')
        if not re.fullmatch(r'-?[0-9]+\n', text):
            raise ProtocolError(f'expected integer reply line, got {line!r}')
        return int(text[:-1])

    def version(self):
        """Enforce libiio v0.25 iiod_client_get_version() exact parsing rules.

        libiio iiod-client.c parses `<major>.<minor>.<tag>\\n` and checks:
            if (buf + ret < ptr + 8) return -EIO;
        where `ptr` points immediately after the second dot and `ret` includes '\\n'.
        Thus the tag plus '\\n' MUST be at least 8 bytes (tag >= 7 chars, e.g.
        `"%u.%u.%-7.7s\\n"`).
        """
        self.send_cmd('VERSION')
        raw = self.recv_line()
        text = raw.decode('ascii', errors='replace')
        dot1 = text.find('.')
        if dot1 <= 0:
            raise ProtocolError(f'VERSION missing first dot: {raw!r}')
        dot2 = text.find('.', dot1 + 1)
        if dot2 <= dot1 + 1:
            raise ProtocolError(f'VERSION missing second dot: {raw!r}')
        maj_s = text[:dot1]
        min_s = text[dot1 + 1:dot2]
        if not (maj_s.isdigit() and min_s.isdigit()):
            raise ProtocolError(f'VERSION non-numeric major/minor: {raw!r}')
        rest = raw[dot2 + 1:]  # includes trailing '\n'
        if not rest.endswith(b'\n'):
            raise ProtocolError(f'VERSION missing trailing newline: {raw!r}')
        if len(rest) < 8:
            raise ProtocolError(
                f'VERSION fails libiio iiod_client_get_version() check: '
                f'need >= 8 bytes after second dot incl. \\n (tag >= 7 chars), '
                f'got {len(rest)} bytes in {raw!r}'
            )
        tag = rest[:-1].decode('ascii')
        return int(maj_s), int(min_s), tag, raw

    def timeout_cmd(self, ms):
        self.send_cmd(f'TIMEOUT {ms}')
        return self.read_int_reply()

    def zprint(self):
        self.send_cmd('ZPRINT')
        return self.read_int_reply()

    def print_xml(self):
        """PRINT -> `<len>\\n<xml>\\n` where len == len(xml_bytes)."""
        self.send_cmd('PRINT')
        length = self.read_int_reply()
        if length <= 0:
            raise ProtocolError(f'PRINT returned non-positive length {length}')
        xml_bytes = self.recv_exact(length)
        trailer = self.recv_exact(1)
        if trailer != b'\n':
            raise ProtocolError(f'PRINT missing trailing \\n after {length} bytes: got {trailer!r}')
        xml_str = xml_bytes.decode('utf-8')
        root = ET.fromstring(xml_str)
        return xml_str, root

    @staticmethod
    def _attr_cmd(verb, dev, attr=None, kind=None, chn=None, extra=None):
        parts = [verb, dev]
        if kind in ('INPUT', 'OUTPUT'):
            if chn is None:
                raise ValueError('chn required for INPUT/OUTPUT')
            parts.extend([kind, chn])
        elif kind in ('DEBUG', 'BUFFER'):
            parts.append(kind)
        elif kind is not None:
            raise ValueError(f'unknown attr kind: {kind}')
        if attr is not None:
            parts.append(attr)
        if extra is not None:
            parts.append(str(extra))
        return ' '.join(parts)

    def read_attr(self, dev, attr=None, kind=None, chn=None):
        cmd = self._attr_cmd('READ', dev, attr=attr, kind=kind, chn=chn)
        self.send_cmd(cmd)
        rc = self.read_int_reply()
        if rc < 0:
            return rc, None
        val_bytes = self.recv_exact(rc)
        trailer = self.recv_exact(1)
        if trailer != b'\n':
            raise ProtocolError(f'READ {cmd!r}: expected trailing \\n after {rc} bytes, got {trailer!r}')
        return rc, val_bytes.decode('utf-8')

    def write_attr(self, dev, attr, value, kind=None, chn=None, nul_terminate=True):
        if isinstance(value, str):
            payload = value.encode('utf-8') + (b'\x00' if nul_terminate else b'')
        else:
            payload = bytes(value)
        cmd = self._attr_cmd('WRITE', dev, attr=attr, kind=kind, chn=chn, extra=len(payload))
        self.send_raw((cmd + '\r\n').encode('ascii') + payload)
        return self.read_int_reply()

    def gettrig(self, dev):
        self.send_cmd(f'GETTRIG {dev}')
        return self.read_int_reply()

    def settrig(self, dev, trig=None):
        self.send_cmd(f'SETTRIG {dev}' if trig is None else f'SETTRIG {dev} {trig}')
        return self.read_int_reply()

    def set_buffers_count(self, dev, count):
        self.send_cmd(f'SET {dev} BUFFERS_COUNT {count}')
        return self.read_int_reply()

    def open_buf(self, dev, samples_count, mask_hex, cyclic=False):
        cmd = f'OPEN {dev} {samples_count} {mask_hex}'
        if cyclic:
            cmd += ' CYCLIC'
        self.send_cmd(cmd)
        return self.read_int_reply()

    def close_buf(self, dev):
        self.send_cmd(f'CLOSE {dev}')
        return self.read_int_reply()

    def readbuf(self, dev, bytes_count, timeout=None):
        """Strict libiio v0.25 READBUF chunk reader (NO trailing newline after raw bytes).

        Returns `(rc_or_total_bytes, mask_hex, raw_bytes, chunk_sizes)`.
        On error/timeout mid-stream, `rc_or_total_bytes` is the negative errno.
        """
        self.send_cmd(f'READBUF {dev} {bytes_count}')
        if bytes_count <= 0:
            rc = self.read_int_reply(timeout=timeout)
            return rc, None, b'', []
        out = bytearray()
        mask_hex = None
        chunks = []
        first = True
        while len(out) < bytes_count:
            rc = self.read_int_reply(timeout=timeout)
            if rc <= 0:
                return rc, mask_hex, bytes(out), chunks
            if first:
                mask_line = self.recv_line(timeout=timeout)
                mask_text = mask_line.decode('ascii', errors='replace')
                if not re.fullmatch(r'[0-9a-fA-F]{8}\n', mask_text):
                    raise ProtocolError(f'READBUF invalid 8-hex mask line: {mask_line!r}')
                mask_hex = mask_text[:-1].lower()
                first = False
            if len(out) + rc > bytes_count:
                raise ProtocolError(
                    f'READBUF chunk {rc} overshoots requested {bytes_count} (already have {len(out)})'
                )
            data = self.recv_exact(rc, timeout=timeout)
            out.extend(data)
            chunks.append(rc)
        return len(out), mask_hex, bytes(out), chunks

    def exit_cmd(self):
        self.send_cmd('EXIT')
        leftover = self.recv_until_eof()
        if leftover:
            raise ProtocolError(f'unexpected trailing bytes after EXIT: {leftover!r}')


def walk_xml_attrs(client, xml_root):
    """Perform a full `iio_info`-style READ walk over every attribute declared in PRINT XML."""
    results = []
    for dev in xml_root.findall('device'):
        dev_id = dev.attrib['id']
        for attr in dev.findall('attribute'):
            name = attr.attrib['name']
            rc, val = client.read_attr(dev_id, name)
            results.append((dev_id, None, None, name, rc, val))
        for attr in dev.findall('debug-attribute'):
            name = attr.attrib['name']
            rc, val = client.read_attr(dev_id, name, kind='DEBUG')
            results.append((dev_id, 'DEBUG', None, name, rc, val))
        for attr in dev.findall('buffer-attribute'):
            name = attr.attrib['name']
            rc, val = client.read_attr(dev_id, name, kind='BUFFER')
            results.append((dev_id, 'BUFFER', None, name, rc, val))
        for chn in dev.findall('channel'):
            chn_id = chn.attrib['id']
            kind = 'OUTPUT' if chn.attrib['type'] == 'output' else 'INPUT'
            for attr in chn.findall('attribute'):
                name = attr.attrib['name']
                rc, val = client.read_attr(dev_id, name, kind=kind, chn=chn_id)
                results.append((dev_id, kind, chn_id, name, rc, val))
    return results


def _resolve_ddcd_bin():
    env_bin = os.environ.get('W1700K_DDCD_BIN', '').strip()
    if env_bin:
        return Path(env_bin), True
    return DEFAULT_DDC_BIN, False


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class DdcIiodProtocolTest(unittest.TestCase):
    ddcd_bin = DEFAULT_DDC_BIN

    @classmethod
    def setUpClass(cls):
        bin_path, from_env = _resolve_ddcd_bin()
        if not from_env:
            r = subprocess.run([sys.executable, str(ROOT / 'services/ddc/build.py'), 'host'],
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise AssertionError('ddc host build failed:\n' + r.stderr)
        if not bin_path.is_file():
            raise AssertionError(f'w1700k-ddcd binary not found: {bin_path}')
        cls.ddcd_bin = bin_path

    def _start_ddcd(self, *extra_args):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-iiod-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        port_file = tmp / 'http.port'
        status_file = tmp / 'status.json'
        proc = subprocess.Popen(
            [str(self.ddcd_bin), '--listen', '127.0.0.1', '--http-port', '0',
             '--vfo-base-port', '0', '--rtltcp-port', '0', '--iiod-port', '0',
             '--rate', '80', '--lo', '2442e6',
             '--port-file', str(port_file), '--status', str(status_file),
             *extra_args],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        self.addCleanup(self._stop_proc, proc)
        deadline = time.monotonic() + 5.0
        http_port = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err = proc.stderr.read().decode('utf-8', errors='replace') if proc.stderr else ''
                raise AssertionError(f'w1700k-ddcd exited early rc={proc.returncode}:\n{err}')
            if port_file.is_file():
                txt = port_file.read_text().strip()
                if txt.isdigit() and int(txt) > 0:
                    http_port = int(txt)
                    break
            time.sleep(0.05)
        if http_port is None:
            raise AssertionError('w1700k-ddcd did not bind HTTP port')
        code, raw = http_req(http_port, 'GET', '/api/status')
        self.assertEqual(code, 200)
        st = json.loads(raw)
        self.assertIn('iiod', st, 'missing `iiod` section in /api/status')
        iiod_port = st['iiod']['port']
        self.assertGreater(iiod_port, 0, f'expected ephemeral iiod.port > 0, got {st["iiod"]}')
        return proc, http_port, iiod_port, tmp

    @staticmethod
    def _stop_proc(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        if proc.stderr:
            proc.stderr.close()

    def test_basic_commands_version_and_status(self):
        _, http_port, iiod_port, _ = self._start_ddcd('--synth-tone-hz', '5000000')

        # 1. HELP + EXIT on a dedicated socket (deterministic EOF after HELP)
        with StrictIiodClient('127.0.0.1', iiod_port) as c:
            c.send_cmd('HELP')
            c.send_cmd('EXIT')
            help_bytes = c.recv_until_eof()
        help_txt = help_bytes.decode('ascii')
        self.assertTrue(help_txt.endswith('\n'))
        for kw in ('HELP', 'VERSION', 'PRINT', 'READ', 'WRITE', 'OPEN', 'CLOSE', 'READBUF', 'TIMEOUT', 'EXIT'):
            self.assertIn(kw, help_txt)

        # 2. VERSION (strict libiio >= 8 bytes after 2nd dot), ZPRINT, TIMEOUT, GETTRIG, SETTRIG, unknown, EXIT
        with StrictIiodClient('127.0.0.1', iiod_port) as c:
            major, minor, tag, raw_ver = c.version()
            self.assertEqual(major, 0, raw_ver)
            self.assertGreaterEqual(minor, 25, raw_ver)
            self.assertGreaterEqual(len(tag), 7, raw_ver)

            # ZPRINT must return a negative errno so libiio >= 0.24 falls back to PRINT
            zrc = c.zprint()
            self.assertLess(zrc, 0, f'ZPRINT must return negative errno, got {zrc}')

            # TIMEOUT validation
            self.assertEqual(c.timeout_cmd(5000), 0)
            self.assertEqual(c.timeout_cmd(0), 0)
            self.assertEqual(c.timeout_cmd(-1), -EINVAL)
            self.assertEqual(c.timeout_cmd('abc'), -EINVAL)
            c.send_cmd('TIMEOUT')
            self.assertEqual(c.read_int_reply(), -EINVAL)
            self.assertEqual(c.timeout_cmd(5000), 0)

            # GETTRIG / SETTRIG
            self.assertEqual(c.gettrig('iio:device0'), -ENOENT)
            self.assertEqual(c.gettrig('iio:device1'), -ENOENT)
            self.assertEqual(c.gettrig('no-such-dev'), -ENOENT)
            c.send_cmd('GETTRIG')
            self.assertEqual(c.read_int_reply(), -EINVAL)

            self.assertEqual(c.settrig('iio:device0'), 0)
            self.assertEqual(c.settrig('iio:device1'), 0)
            self.assertEqual(c.settrig('iio:device1', 'trigger0'), -ENOENT)
            self.assertEqual(c.settrig('no-such-dev'), -ENOENT)
            c.send_cmd('SETTRIG')
            self.assertEqual(c.read_int_reply(), -EINVAL)

            # Unknown command & extra args on 0-arg commands -> -EINVAL, socket stays clean
            for bad_cmd in ('NOT_A_REAL_CMD 123', 'VERSION extra', 'HELP extra', 'ZPRINT extra', 'EXIT extra'):
                c.send_cmd(bad_cmd)
                self.assertEqual(c.read_int_reply(), -EINVAL, f'cmd={bad_cmd!r}')
            self.assertEqual(c.timeout_cmd(5000), 0)

            # Check /api/status while client is connected
            code, raw = http_req(http_port, 'GET', '/api/status')
            self.assertEqual(code, 200)
            iio_st = json.loads(raw)['iiod']
            for field in (
                'port', 'clients', 'streaming', 'center_hz', 'sample_rate_hz',
                'decim', 'rf_bandwidth_hz', 'gain_control_mode', 'hardwaregain_db',
                'cmds_rx', 'bytes_tx', 'drops',
            ):
                self.assertIn(field, iio_st)
            self.assertEqual(iio_st['port'], iiod_port)
            self.assertGreaterEqual(iio_st['clients'], 1)
            self.assertFalse(iio_st['streaming'])
            self.assertGreater(iio_st['cmds_rx'], 5)

            c.exit_cmd()

    def test_print_xml_and_full_iio_info_walk(self):
        _, _, iiod_port, _ = self._start_ddcd('--synth-tone-hz', '5000000')

        with StrictIiodClient('127.0.0.1', iiod_port) as c:
            xml_str, root = c.print_xml()
            self.assertIn('<!DOCTYPE context', xml_str)
            self.assertEqual(root.tag, 'context')

            devs = {d.attrib['id']: d for d in root.findall('device')}
            self.assertIn('iio:device0', devs)
            self.assertIn('iio:device1', devs)
            self.assertEqual(devs['iio:device0'].attrib.get('name'), 'ad9361-phy')
            self.assertEqual(devs['iio:device1'].attrib.get('name'), 'cf-ad9361-lpc')

            # Verify cf-ad9361-lpc scan elements: exact le:s16/16>>0
            lpc = devs['iio:device1']
            lpc_chns = {ch.attrib['id']: ch for ch in lpc.findall('channel')}
            self.assertIn('voltage0', lpc_chns)
            self.assertIn('voltage1', lpc_chns)
            for idx, ch_id in enumerate(('voltage0', 'voltage1')):
                ch = lpc_chns[ch_id]
                self.assertEqual(ch.attrib.get('type'), 'input')
                se = ch.find('scan-element')
                self.assertIsNotNone(se, f'{ch_id} missing scan-element')
                self.assertEqual(se.attrib.get('index'), str(idx))
                self.assertEqual(se.attrib.get('format'), 'le:s16/16>>0')

            # Verify ad9361-phy key channels
            phy = devs['iio:device0']
            phy_chns = {(ch.attrib['id'], ch.attrib['type']): ch for ch in phy.findall('channel')}
            self.assertIn(('altvoltage0', 'output'), phy_chns)
            self.assertEqual(phy_chns[('altvoltage0', 'output')].attrib.get('name'), 'RX_LO')
            self.assertIn(('voltage0', 'input'), phy_chns)

            # Full iio_info walk: EVERY attribute declared in XML must read back cleanly
            walked = walk_xml_attrs(c, root)
            self.assertGreaterEqual(len(walked), 15)
            for dev_id, kind, chn_id, attr_name, rc, val in walked:
                self.assertGreaterEqual(
                    rc, 0,
                    f'XML attr READ failed: dev={dev_id} kind={kind} chn={chn_id} attr={attr_name} rc={rc}',
                )
                self.assertIsNotNone(val)
                self.assertGreater(len(val), 0, f'empty value for {dev_id}.{attr_name}')

            # Also verify device lookup by name (`ad9361-phy`, `cf-ad9361-lpc`) and channel name (`RX_LO`)
            rc_freq, val_freq = c.read_attr('ad9361-phy', 'frequency', kind='OUTPUT', chn='altvoltage0')
            self.assertGreater(rc_freq, 0)
            self.assertEqual(int(val_freq), 2_442_000_000)

            rc_lo_name, val_lo_name = c.read_attr('ad9361-phy', 'frequency', kind='OUTPUT', chn='RX_LO')
            self.assertGreater(rc_lo_name, 0)
            self.assertEqual(int(val_lo_name), 2_442_000_000)

            rc_lpc_fs, val_lpc_fs = c.read_attr('cf-ad9361-lpc', 'sampling_frequency')
            self.assertGreater(rc_lpc_fs, 0)
            self.assertGreater(int(val_lpc_fs), 0)

            # Confirm zero framing drift after full walk
            self.assertEqual(c.timeout_cmd(5000), 0)
            c.exit_cmd()

    def test_read_write_attrs_bulk_errors_and_drain(self):
        _, http_port, iiod_port, _ = self._start_ddcd('--synth-tone-hz', '5000000')

        with StrictIiodClient('127.0.0.1', iiod_port) as c:
            # 1. Bulk-read probes must return -38 (-ENOSYS) so libiio falls back to per-attr reads
            for args in (
                ('iio:device0', None, None, None),
                ('iio:device0', None, 'DEBUG', None),
                ('iio:device0', None, 'BUFFER', None),
                ('iio:device0', None, 'INPUT', 'voltage0'),
                ('iio:device0', None, 'OUTPUT', 'altvoltage0'),
                ('iio:device1', None, None, None),
            ):
                rc, val = c.read_attr(*args)
                self.assertEqual(rc, -ENOSYS, f'bulk read {args} expected -ENOSYS, got {rc}')
                self.assertIsNone(val)

            # 2. WRITE with libiio strlen+1 NUL-terminated payloads -> reply == exact payload length
            #    (a) RX_LO frequency within NCO range (2445 MHz)
            payload_str = '2445000000'
            rc = c.write_attr('ad9361-phy', 'frequency', payload_str, kind='OUTPUT', chn='altvoltage0', nul_terminate=True)
            self.assertEqual(rc, len(payload_str) + 1)
            _, val = c.read_attr('iio:device0', 'frequency', kind='OUTPUT', chn='altvoltage0')
            self.assertEqual(int(val), 2_445_000_000)

            #    (b) Non-NUL payload also accepted
            rc = c.write_attr('ad9361-phy', 'frequency', '2446000000', kind='OUTPUT', chn='altvoltage0', nul_terminate=False)
            self.assertEqual(rc, len('2446000000'))
            _, val = c.read_attr('iio:device0', 'frequency', kind='OUTPUT', chn='altvoltage0')
            self.assertEqual(int(val), 2_446_000_000)

            #    (c) sampling_frequency synchronized between ad9361-phy and cf-ad9361-lpc
            rc = c.write_attr('ad9361-phy', 'sampling_frequency', '5000000', kind='INPUT', chn='voltage0')
            self.assertEqual(rc, len('5000000') + 1)
            _, phy_fs = c.read_attr('ad9361-phy', 'sampling_frequency', kind='INPUT', chn='voltage0')
            _, lpc_fs = c.read_attr('cf-ad9361-lpc', 'sampling_frequency')
            _, lpc_ch_fs = c.read_attr('cf-ad9361-lpc', 'sampling_frequency', kind='INPUT', chn='voltage0')
            self.assertEqual(int(phy_fs), 5_000_000)
            self.assertEqual(int(lpc_fs), 5_000_000)
            self.assertEqual(int(lpc_ch_fs), 5_000_000)

            # Write from cf-ad9361-lpc -> ad9361-phy reflects change
            rc = c.write_attr('cf-ad9361-lpc', 'sampling_frequency', '10000000')
            self.assertEqual(rc, len('10000000') + 1)
            _, phy_fs2 = c.read_attr('ad9361-phy', 'sampling_frequency', kind='INPUT', chn='voltage0')
            self.assertEqual(int(phy_fs2), 10_000_000)

            #    (d) gain_control_mode & hardwaregain (plain numeric + optional " dB" suffix)
            for mode in ('manual', 'fast_attack', 'slow_attack', 'manual'):
                rc = c.write_attr('ad9361-phy', 'gain_control_mode', mode, kind='INPUT', chn='voltage0')
                self.assertEqual(rc, len(mode) + 1)
                _, got_mode = c.read_attr('ad9361-phy', 'gain_control_mode', kind='INPUT', chn='voltage0')
                self.assertEqual(got_mode, mode)

            rc = c.write_attr('ad9361-phy', 'hardwaregain', '24', kind='INPUT', chn='voltage0')
            self.assertEqual(rc, len('24') + 1)
            _, got_gain = c.read_attr('ad9361-phy', 'hardwaregain', kind='INPUT', chn='voltage0')
            self.assertAlmostEqual(float(got_gain.split()[0]), 24.0, places=2)

            rc = c.write_attr('ad9361-phy', 'hardwaregain', '18 dB', kind='INPUT', chn='voltage0')
            self.assertEqual(rc, len('18 dB') + 1)
            _, got_gain2 = c.read_attr('ad9361-phy', 'hardwaregain', kind='INPUT', chn='voltage0')
            self.assertAlmostEqual(float(got_gain2.split()[0]), 18.0, places=2)

            #    (e) rf_bandwidth, xo_correction, filter_fir_en, powerdown
            rc = c.write_attr('ad9361-phy', 'rf_bandwidth', '4000000', kind='INPUT', chn='voltage0')
            self.assertEqual(rc, len('4000000') + 1)
            _, got_bw = c.read_attr('ad9361-phy', 'rf_bandwidth', kind='INPUT', chn='voltage0')
            self.assertEqual(int(got_bw), 4_000_000)

            rc = c.write_attr('ad9361-phy', 'xo_correction', '-125')
            self.assertEqual(rc, len('-125') + 1)
            _, got_xo = c.read_attr('ad9361-phy', 'xo_correction')
            self.assertEqual(int(got_xo), -125)

            #    (e2) filter_fir_en, powerdown, tracking flags
            for dev_name, kind, chn, attr, val_s in (
                ('ad9361-phy', 'OUTPUT', 'altvoltage0', 'powerdown', '0'),
                ('ad9361-phy', None, None, 'filter_fir_en', '1'),
                ('ad9361-phy', 'INPUT', 'voltage0', 'filter_fir_en', '0'),
                ('ad9361-phy', 'INPUT', 'voltage0', 'quadrature_tracking_en', '1'),
                ('ad9361-phy', 'INPUT', 'voltage0', 'rf_dc_offset_tracking_en', '1'),
                ('ad9361-phy', 'INPUT', 'voltage0', 'bb_dc_offset_tracking_en', '1'),
            ):
                rc = c.write_attr(dev_name, attr, val_s, kind=kind, chn=chn)
                self.assertEqual(rc, len(val_s) + 1, f'write {dev_name}.{attr}')
                _, got = c.read_attr(dev_name, attr, kind=kind, chn=chn)
                self.assertEqual(got, val_s, f'readback {dev_name}.{attr}')

            #    (e3) Active-band LO retune (outside +/-0.45*fs_in = +/-36 MHz NCO window, still in 2.4 GHz)
            rc = c.write_attr('ad9361-phy', 'frequency', '2402000000', kind='OUTPUT', chn='altvoltage0')
            self.assertEqual(rc, len('2402000000') + 1)
            _, got_f_retune = c.read_attr('ad9361-phy', 'frequency', kind='OUTPUT', chn='altvoltage0')
            self.assertEqual(int(got_f_retune), 2_402_000_000)
            # Restore frequency to 2446 MHz for status check below
            rc = c.write_attr('ad9361-phy', 'frequency', '2446000000', kind='OUTPUT', chn='altvoltage0')
            self.assertEqual(rc, len('2446000000') + 1)

            #    (f) Verify /api/status mirrors updates
            _, raw = http_req(http_port, 'GET', '/api/status')
            iio_st = json.loads(raw)['iiod']
            self.assertEqual(iio_st['center_hz'], 2_446_000_000)
            self.assertEqual(iio_st['sample_rate_hz'], 10_000_000)
            self.assertEqual(iio_st['gain_control_mode'], 'manual')
            self.assertAlmostEqual(iio_st['hardwaregain_db'], 18.0, places=1)

            # 3. Error codes: -2 (-ENOENT), -13 (-EACCES), -22 (-EINVAL)
            self.assertEqual(c.read_attr('no-such-dev', 'frequency')[0], -ENOENT)
            self.assertEqual(c.read_attr('iio:device0', 'no_such_attr')[0], -ENOENT)
            self.assertEqual(c.read_attr('iio:device0', 'frequency', kind='INPUT', chn='altvoltage0')[0], -ENOENT)
            self.assertEqual(c.read_attr('iio:device0', 'frequency', kind='OUTPUT', chn='voltage99')[0], -ENOENT)

            # Out-of-band frequency (5.25 GHz on 2.4 GHz band) -> -EINVAL
            self.assertEqual(
                c.write_attr('ad9361-phy', 'frequency', '5250000000', kind='OUTPUT', chn='altvoltage0'),
                -EINVAL,
            )
            # Invalid gain_control_mode / out-of-range hardwaregain -> -EINVAL
            self.assertEqual(
                c.write_attr('ad9361-phy', 'gain_control_mode', 'turbo_mode', kind='INPUT', chn='voltage0'),
                -EINVAL,
            )
            self.assertEqual(
                c.write_attr('ad9361-phy', 'hardwaregain', '999', kind='INPUT', chn='voltage0'),
                -EINVAL,
            )

            # 4. Payload drain verification on unknown dev/attr and read-only attrs:
            #    Server MUST consume all `<len>` bytes before replying so the next command parses cleanly!
            rc_unk_dev = c.write_attr('no-such-dev', 'foo', '0123456789abcdef', nul_terminate=True)
            self.assertEqual(rc_unk_dev, -ENOENT)
            self.assertEqual(c.timeout_cmd(5000), 0)

            rc_unk_attr = c.write_attr('iio:device0', 'unknown_attr', 'PAYLOAD_MUST_BE_DRAINED', nul_terminate=True)
            self.assertEqual(rc_unk_attr, -ENOENT)
            self.assertEqual(c.timeout_cmd(5000), 0)

            rc_ro = c.write_attr('iio:device0', 'w1700k_band', '5G_SHOULD_FAIL', nul_terminate=True)
            self.assertEqual(rc_ro, -EACCES)
            self.assertEqual(c.timeout_cmd(5000), 0)

            rc_ro2 = c.write_attr('ad9361-phy', 'frequency_available', '[1 1 2]', kind='OUTPUT', chn='altvoltage0')
            self.assertEqual(rc_ro2, -EACCES)
            self.assertEqual(c.timeout_cmd(5000), 0)

            # Zero-length WRITE -> -EINVAL, connection remains alive
            rc_zero = c.write_attr('iio:device0', 'xo_correction', b'', nul_terminate=False)
            self.assertEqual(rc_zero, -EINVAL)
            self.assertEqual(c.timeout_cmd(5000), 0)

            c.exit_cmd()

        # 5. Oversized WRITE (`len > 4096`): server replies `-22\n` and MUST close the connection
        with StrictIiodClient('127.0.0.1', iiod_port) as c:
            c.send_raw(b'WRITE iio:device0 xo_correction 4097\r\n' + b'A' * 64)
            rc = c.read_int_reply()
            self.assertEqual(rc, -EINVAL)
            # Server must close the socket immediately to prevent desync
            leftover = c.recv_until_eof(timeout=3.0)
            self.assertEqual(leftover, b'')

    def test_concurrent_streaming_fft_masks_and_midstream_retune(self):
        # Synthetic CW tone at +5.0 MHz relative to LO=2442 MHz -> RF = 2447 MHz
        _, http_port, iiod_port, _ = self._start_ddcd('--synth-tone-hz', '5000000')

        with StrictIiodClient('127.0.0.1', iiod_port) as ctrl, \
             StrictIiodClient('127.0.0.1', iiod_port) as buf:
            # Configure via control socket: fs = 5 Msps (decim 16), RX_LO = 2446 MHz (+4 MHz offset)
            # -> RF tone at 2447 MHz lands at +1.0 MHz in baseband!
            self.assertGreater(ctrl.write_attr('ad9361-phy', 'sampling_frequency', '5000000',
                                               kind='INPUT', chn='voltage0'), 0)
            self.assertGreater(ctrl.write_attr('ad9361-phy', 'frequency', '2446000000',
                                               kind='OUTPUT', chn='altvoltage0'), 0)

            # libiio calls SET BUFFERS_COUNT before OPEN
            self.assertEqual(buf.set_buffers_count('iio:device1', 4), 0)
            self.assertEqual(buf.open_buf('iio:device1', 2048, '00000003'), 0)

            # Second concurrent OPEN must be rejected with -EBUSY (-16)
            self.assertEqual(ctrl.open_buf('iio:device1', 1024, '00000003'), -EBUSY)

            # Status shows streaming=true and 2 connected clients
            _, raw_st = http_req(http_port, 'GET', '/api/status')
            iio_st = json.loads(raw_st)['iiod']
            self.assertTrue(iio_st['streaming'])
            self.assertEqual(iio_st['clients'], 2)

            # Read 2 blocks of 2048 CS16 samples (8192 bytes each); 1st settles filter, 2nd for FFT
            for _ in range(2):
                n, mask, raw_iq, chunks = buf.readbuf('iio:device1', 8192)
                self.assertEqual(n, 8192)
                self.assertEqual(mask, '00000003')
                self.assertEqual(len(raw_iq), 8192)
                self.assertTrue(all(c > 0 and c % 4 == 0 for c in chunks), f'unaligned chunks: {chunks}')
                # Verify NO stray trailing '\n' after READBUF payload!
                self.assertEqual(buf.timeout_cmd(5000), 0)

            peak_hz, snr_db = estimate_complex_tone_hz(raw_iq, fs_hz=5_000_000.0)
            self.assertAlmostEqual(peak_hz, 1_000_000.0, delta=15_000.0,
                                   msg=f'expected +1.0 MHz tone, got {peak_hz:.1f} Hz (SNR={snr_db:.1f} dB)')
            self.assertGreater(snr_db, 35.0)

            # Mid-stream retune via control socket: RX_LO = 2448 MHz (+6 MHz offset)
            # -> RF tone at 2447 MHz moves to -1.0 MHz in baseband!
            self.assertGreater(ctrl.write_attr('ad9361-phy', 'frequency', '2448000000',
                                               kind='OUTPUT', chn='altvoltage0'), 0)
            self.assertGreater(ctrl.write_attr('ad9361-phy', 'gain_control_mode', 'manual',
                                               kind='INPUT', chn='voltage0'), 0)
            self.assertGreater(ctrl.write_attr('ad9361-phy', 'hardwaregain', '26',
                                               kind='INPUT', chn='voltage0'), 0)

            # Flush transient buffers then verify new -1.0 MHz peak
            got_shifted = False
            last_peak = None
            for _ in range(6):
                n, mask, raw_iq2, _ = buf.readbuf('iio:device1', 8192)
                self.assertEqual(n, 8192)
                self.assertEqual(mask, '00000003')
                self.assertEqual(buf.timeout_cmd(5000), 0)
                peak2, snr2 = estimate_complex_tone_hz(raw_iq2, fs_hz=5_000_000.0)
                last_peak = (peak2, snr2)
                if abs(peak2 - (-1_000_000.0)) < 15_000.0 and snr2 > 35.0:
                    got_shifted = True
                    break
            self.assertTrue(got_shifted, f'mid-stream retune did not shift tone to -1.0 MHz: last={last_peak}')

            # Mid-stream sample rate change via control socket: 10 Msps (decim 8)
            self.assertGreater(ctrl.write_attr('ad9361-phy', 'sampling_frequency', '10000000',
                                               kind='INPUT', chn='voltage0'), 0)
            got_10m = False
            last_10m = None
            for _ in range(6):
                n, mask, raw_iq3, _ = buf.readbuf('iio:device1', 8192)
                self.assertEqual(n, 8192)
                self.assertEqual(buf.timeout_cmd(5000), 0)
                peak3, snr3 = estimate_complex_tone_hz(raw_iq3, fs_hz=10_000_000.0)
                last_10m = (peak3, snr3)
                if abs(peak3 - (-1_000_000.0)) < 25_000.0 and snr3 > 35.0:
                    got_10m = True
                    break
            self.assertTrue(got_10m, f'mid-stream 10 Msps rate change peak mismatch: last={last_10m}')

            # Verify bytes_tx > 0 in /api/status
            _, raw_st2 = http_req(http_port, 'GET', '/api/status')
            self.assertGreater(json.loads(raw_st2)['iiod']['bytes_tx'], 8192)

            # CLOSE buffer; second CLOSE must return -EBADF (-9)
            self.assertEqual(buf.close_buf('iio:device1'), 0)
            self.assertEqual(buf.close_buf('iio:device1'), -EBADF)

            # Single-channel masks 0x1 (I-only) and 0x2 (Q-only)
            self.assertGreater(ctrl.write_attr('ad9361-phy', 'sampling_frequency', '5000000',
                                               kind='INPUT', chn='voltage0'), 0)
            self.assertGreater(ctrl.write_attr('ad9361-phy', 'frequency', '2446000000',
                                               kind='OUTPUT', chn='altvoltage0'), 0)

            for mask_hex in ('00000001', '00000002'):
                self.assertEqual(buf.open_buf('iio:device1', 2048, mask_hex), 0)
                for _ in range(3):
                    n, got_mask, raw_1ch, chunks = buf.readbuf('iio:device1', 4096)
                    self.assertEqual(n, 4096)
                    self.assertEqual(got_mask, mask_hex)
                    self.assertTrue(all(ch > 0 and ch % 2 == 0 for ch in chunks), f'unaligned chunks: {chunks}')
                    self.assertEqual(buf.timeout_cmd(5000), 0)
                f_abs, snr_real = estimate_real_tone_hz(raw_1ch, fs_hz=5_000_000.0)
                self.assertAlmostEqual(f_abs, 1_000_000.0, delta=15_000.0,
                                       msg=f'mask {mask_hex} expected |1.0 MHz|, got {f_abs:.1f} Hz (SNR={snr_real:.1f} dB)')
                self.assertGreater(snr_real, 30.0)
                self.assertEqual(buf.close_buf('iio:device1'), 0)

            buf.exit_cmd()
            ctrl.exit_cmd()

    def test_readbuf_timeout_abrupt_disconnect_and_sigterm(self):
        # 1. Deterministic READBUF timeout (-110 -ETIMEDOUT) using an empty 0-byte --input-file
        #    (no samples ever arrive -> pthread_cond_timedwait hits client's timeout_ms cleanly)
        tmp_empty = Path(tempfile.mkdtemp(prefix='w1700k-iiod-empty-'))
        self.addCleanup(shutil.rmtree, tmp_empty, True)
        empty_iq = tmp_empty / 'empty.ci16'
        empty_iq.write_bytes(b'')

        _, _, empty_iiod_port, _ = self._start_ddcd('--input-file', str(empty_iq))
        with StrictIiodClient('127.0.0.1', empty_iiod_port) as c:
            self.assertEqual(c.timeout_cmd(150), 0)
            self.assertEqual(c.open_buf('iio:device1', 512, '00000003'), 0)
            t0 = time.monotonic()
            rc, mask, data, _ = c.readbuf('iio:device1', 2048, timeout=3.0)
            dt = time.monotonic() - t0
            self.assertEqual(rc, -ETIMEDOUT, f'expected -ETIMEDOUT (-110), got {rc}')
            self.assertIsNone(mask)
            self.assertEqual(data, b'')
            self.assertGreaterEqual(dt, 0.10)
            self.assertLess(dt, 2.5)
            # Socket must remain healthy after timeout
            self.assertEqual(c.timeout_cmd(5000), 0)
            self.assertEqual(c.close_buf('iio:device1'), 0)
            c.exit_cmd()

        # 2. Abrupt disconnect mid-READBUF releases buffer immediately for next client
        proc, _, synth_iiod_port, _ = self._start_ddcd('--synth-tone-hz', '5000000')
        c1 = StrictIiodClient('127.0.0.1', synth_iiod_port)
        self.assertEqual(c1.open_buf('iio:device1', 1024, '00000003'), 0)
        # Start a large READBUF and immediately drop the socket with RST without CLOSE
        c1.send_cmd('READBUF iio:device1 262144')
        c1.recv_line()  # receive at least the first chunk header so server is actively streaming
        c1.abort_rst()

        # Client 2 must be able to acquire the buffer cleanly right away
        acquired = False
        deadline = time.monotonic() + 3.0
        with StrictIiodClient('127.0.0.1', synth_iiod_port) as c2:
            while time.monotonic() < deadline:
                rc = c2.open_buf('iio:device1', 1024, '00000003')
                if rc == 0:
                    acquired = True
                    break
                self.assertEqual(rc, -EBUSY)
                time.sleep(0.05)
            self.assertTrue(acquired, 'buffer was not released after abrupt client disconnect')
            n, mask, raw_iq, _ = c2.readbuf('iio:device1', 4096)
            self.assertEqual(n, 4096)
            self.assertEqual(mask, '00000003')
            self.assertEqual(c2.timeout_cmd(5000), 0)

            # 3. Clean SIGTERM exit (rc == 0) within 5 s while idle + open-buffer clients are connected
            idle_c = StrictIiodClient('127.0.0.1', synth_iiod_port)
            self.addCleanup(idle_c.close)
            self.assertEqual(idle_c.timeout_cmd(0), 0)  # infinite timeout on idle client
            t_term = time.monotonic()
            proc.terminate()
            rc_exit = proc.wait(timeout=5.0)
            self.assertEqual(rc_exit, 0, f'expected clean SIGTERM rc=0, got {rc_exit}')
            self.assertLess(time.monotonic() - t_term, 4.5)

    def test_adversarial_inputs_and_fragmented_tcp(self):
        _, _, iiod_port, _ = self._start_ddcd('--synth-tone-hz', '5000000')

        # 1. Fragmented 1-byte-at-a-time TCP writes for commands and WRITE payloads
        with StrictIiodClient('127.0.0.1', iiod_port) as c:
            for b in b'VERSION\r\n':
                c.send_raw(bytes([b]))
                time.sleep(0.002)
            raw_ver = c.recv_line()
            self.assertTrue(raw_ver.startswith(b'0.25.'))

            frag_cmd = b'WRITE iio:device0 xo_correction 4\r\n321\x00'
            for i in range(0, len(frag_cmd), 3):
                c.send_raw(frag_cmd[i:i + 3])
                time.sleep(0.002)
            self.assertEqual(c.read_int_reply(), 4)
            _, got_xo = c.read_attr('iio:device0', 'xo_correction')
            self.assertEqual(int(got_xo), 321)

            # 2. OPEN rejections: non-buffer device, CYCLIC, zero/oversized counts, invalid masks
            self.assertLess(c.open_buf('iio:device0', 1024, '00000003'), 0)
            self.assertEqual(c.open_buf('no-such-dev', 1024, '00000003'), -ENOENT)
            self.assertEqual(c.open_buf('iio:device1', 1024, '00000003', cyclic=True), -EINVAL)
            self.assertEqual(c.open_buf('iio:device1', 0, '00000003'), -EINVAL)
            self.assertEqual(c.open_buf('iio:device1', 2_000_000, '00000003'), -EINVAL)
            for bad_mask in ('0', '00000000', '4', '00000004', '0000000010', '0000000f', 'ffffffff', 'zzzz', '-1', '0x'):
                self.assertEqual(c.open_buf('iio:device1', 1024, bad_mask), -EINVAL, f'mask={bad_mask}')

            # Bare hex ('3'), 0x prefix ('0x3'), and leading-zero padded hex accepted
            for ok_mask in ('3', '0x3', '00000003', '0000000003'):
                self.assertEqual(c.open_buf('iio:device1', 512, ok_mask), 0, f'mask={ok_mask}')
                self.assertEqual(c.close_buf('iio:device1'), 0)

            # 3. SET BUFFERS_COUNT rejections
            self.assertEqual(c.set_buffers_count('iio:device1', 0), -EINVAL)
            self.assertEqual(c.set_buffers_count('iio:device1', 65), -EINVAL)
            self.assertEqual(c.set_buffers_count('iio:device1', -1), -EINVAL)
            self.assertEqual(c.set_buffers_count('iio:device1', 'abc'), -EINVAL)
            self.assertLess(c.set_buffers_count('iio:device0', 4), 0)
            self.assertEqual(c.set_buffers_count('no-such-dev', 4), -ENOENT)

            # 4. READBUF rejections: closed buffer (-EBADF), zero/unaligned/oversized/negative (-EINVAL)
            self.assertEqual(c.readbuf('iio:device1', 1024)[0], -EBADF)
            self.assertEqual(c.open_buf('iio:device1', 1024, '00000003'), 0)
            for bad_bytes in (0, 1, 2, 3, 6, 8 * 1024 * 1024, -4):
                self.assertEqual(c.readbuf('iio:device1', bad_bytes)[0], -EINVAL, f'bytes={bad_bytes}')
            self.assertEqual(c.timeout_cmd(5000), 0)
            self.assertEqual(c.close_buf('iio:device1'), 0)
            c.exit_cmd()

        # 5. Overlong command line (> 512 bytes) does not crash daemon; fresh connection still works
        with StrictIiodClient('127.0.0.1', iiod_port) as bad_c:
            try:
                bad_c.send_raw(b'READ ' + b'A' * 1200 + b'\r\n')
                # Server may reply -EINVAL or close connection cleanly
                line = bad_c.recv_line(timeout=2.0)
                self.assertTrue(line.startswith(b'-'), f'unexpected reply to overlong line: {line!r}')
            except (EOFError, ConnectionResetError, BrokenPipeError):
                pass

        with StrictIiodClient('127.0.0.1', iiod_port) as ok_c:
            major, minor, tag, _ = ok_c.version()
            self.assertEqual(major, 0)
            self.assertGreaterEqual(minor, 25)
            self.assertGreaterEqual(len(tag), 7)
            ok_c.exit_cmd()


def run_live_unit_check(host='w1700k.local', port=30431):
    """Run strict libiio v0.25 compliance & live RF streaming check against a real W1700K unit."""
    report = {'host': host, 'port': port}
    with StrictIiodClient(host, port, timeout=5.0) as ctrl, \
         StrictIiodClient(host, port, timeout=5.0) as buf:
        major, minor, tag, _ = ctrl.version()
        report['version'] = f'{major}.{minor}.{tag}'
        zrc = ctrl.zprint()
        if zrc >= 0:
            raise ProtocolError(f'ZPRINT expected negative errno, got {zrc}')
        report['zprint_rc'] = zrc

        _, root = ctrl.print_xml()
        walked = walk_xml_attrs(ctrl, root)
        failed = [w for w in walked if w[4] < 0]
        if failed:
            raise ProtocolError(f'XML attr READ failures: {failed}')
        report['xml_attrs_read'] = len(walked)

        # Save original settings
        _, orig_freq = ctrl.read_attr('ad9361-phy', 'frequency', kind='OUTPUT', chn='altvoltage0')
        _, orig_rate = ctrl.read_attr('ad9361-phy', 'sampling_frequency', kind='INPUT', chn='voltage0')
        _, orig_mode = ctrl.read_attr('ad9361-phy', 'gain_control_mode', kind='INPUT', chn='voltage0')
        report['orig'] = {'freq': orig_freq, 'rate': orig_rate, 'gain_mode': orig_mode}

        # Set 5 Msps and manual 20 dB gain, then stream real RF IQ
        ctrl.write_attr('ad9361-phy', 'sampling_frequency', '5000000', kind='INPUT', chn='voltage0')
        ctrl.write_attr('ad9361-phy', 'gain_control_mode', 'manual', kind='INPUT', chn='voltage0')
        ctrl.write_attr('ad9361-phy', 'hardwaregain', '20', kind='INPUT', chn='voltage0')

        if buf.set_buffers_count('iio:device1', 4) != 0:
            raise ProtocolError('SET BUFFERS_COUNT failed')
        if buf.open_buf('iio:device1', 4096, '00000003') != 0:
            raise ProtocolError('OPEN iio:device1 failed')
        n, mask, raw_iq, chunks = buf.readbuf('iio:device1', 16384)
        if n != 16384 or mask != '00000003':
            raise ProtocolError(f'READBUF failed: n={n} mask={mask}')
        if buf.timeout_cmd(5000) != 0:
            raise ProtocolError('framing drift after READBUF')

        vals = struct.unpack(f'<{len(raw_iq) // 2}h', raw_iq)
        rms = math.sqrt(sum(v * v for v in vals) / len(vals))
        report['rx_bytes'] = n
        report['rx_chunks'] = len(chunks)
        report['rx_rms'] = round(rms, 2)
        report['rx_nonzero'] = any(v != 0 for v in vals)

        # Mid-stream retune (+2 MHz) and capture again
        new_freq = str(int(orig_freq) + 2_000_000)
        rc_w = ctrl.write_attr('ad9361-phy', 'frequency', new_freq, kind='OUTPUT', chn='altvoltage0')
        if rc_w != len(new_freq) + 1:
            raise ProtocolError(f'mid-stream frequency WRITE failed: {rc_w}')
        n2, mask2, raw_iq2, _ = buf.readbuf('iio:device1', 8192)
        if n2 != 8192 or mask2 != '00000003' or buf.timeout_cmd(5000) != 0:
            raise ProtocolError(f'post-retune READBUF failed: n={n2} mask={mask2}')
        report['post_retune_bytes'] = n2

        # Restore original settings and close
        ctrl.write_attr('ad9361-phy', 'frequency', orig_freq, kind='OUTPUT', chn='altvoltage0')
        ctrl.write_attr('ad9361-phy', 'sampling_frequency', orig_rate, kind='INPUT', chn='voltage0')
        ctrl.write_attr('ad9361-phy', 'gain_control_mode', orig_mode, kind='INPUT', chn='voltage0')
        if buf.close_buf('iio:device1') != 0:
            raise ProtocolError('CLOSE failed')
        buf.exit_cmd()
        ctrl.exit_cmd()
    return report


if __name__ == '__main__':
    if len(sys.argv) >= 2 and sys.argv[1] == '--live':
        live_host = sys.argv[2] if len(sys.argv) >= 3 else 'w1700k.local'
        live_port = int(sys.argv[3]) if len(sys.argv) >= 4 else 30431
        print(json.dumps(run_live_unit_check(live_host, live_port), indent=2))
    else:
        unittest.main()
