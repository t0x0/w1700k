# SPDX-License-Identifier: MIT
"""Regression & concurrency tests for shared GPS daemon (`w1700k-gpsd`) ownership and fanout.

Verifies:
1. Single `w1700k-gpsd` owning a mock PTY UART simultaneously serving multiple concurrent
   NMEA consumers (TCP + Unix), raw stream consumers (TCP + Unix), HTTP `/api/status` & SSE.
2. Instant cached-epoch clean NMEA snapshot replay on connect (no `$PAIR*` or RTCM3 leak).
3. Slow/stalled consumer isolation & eviction (`dropped_slow_clients`) without blocking
   UART ingestion or healthy consumers.
4. Bidirectional `w1700k-port-link` over `raw.sock` (`0600`) alongside live NMEA consumers,
   while preserving exclusive `flock` semantics on non-GPS ports.
5. `gps_open()` mirror-first behavior (`unix:`, `tcp://`, `W1700K_GPS_MIRROR`,
   `W1700K_GPS_NMEA_UNIX`, `W1700K_GPS_NMEA_PORT`, `W1700K_GPS_NO_DIRECT=1`, direct fallback,
   and unchanged FIFO / non-HW PTY locking).
6. Four real host consumer daemons (`w1700k-sniffd`, `w1700k-droneidd`, `w1700k-elrsd`,
   `w1700k-esbd`) in `--gps-only` mode sharing one `w1700k-gpsd`, surviving daemon restart
   without stealing the UART, and reconnecting cleanly.
7. Overlay script tests (`w1700k-gps`, `w1700k-gpsview`, `w1700k-{sniffer,droneid,elrs,esb}`):
   POSIX syntax (`sh -n`), `GPSVIEW_ENABLE=auto`, zero boot-time `/durable` access,
   `w1700k-gps off` stopping `gpsview` before cutting power, `link` Unix bridge export, and
   `ensure_gpsd()` exporting `W1700K_GPS_NO_DIRECT=1`.
8. Host GCC `-Os -Wall -Wextra -Werror` + ASan/UBSan builds and aarch64 static musl
   cross-compile (`zig cc -target aarch64-linux-musl -mcpu=cortex_a53`).
"""
import functools
import http.client
import json
import os
import pty
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sniffer_build  # noqa: E402

GPSD_BIN = ROOT / 'services/gps/build/host/w1700k-gpsd'
SNIFFD_BIN = ROOT / 'services/sniffer/build/host/w1700k-sniffd'
DRONEID_BIN = ROOT / 'services/droneid/build/host/w1700k-droneidd'
ELRS_BIN = ROOT / 'services/elrs/build/host/w1700k-elrsd'
ESB_BIN = ROOT / 'services/esb/build/host/w1700k-esbd'
PORT_LINK_SRC = ROOT / 'kernel/w1700k_sdr/port_link.c'
OVERLAY_SBIN = ROOT / 'platform/rootfs/overlay/usr/sbin'
GPSVIEW_CONF = ROOT / 'platform/rootfs/overlay/etc/w1700k/gpsview.conf'

LINUX = sys.platform.startswith('linux') and sniffer_build.have_compiler()


def nmea(body: str) -> bytes:
    cs = functools.reduce(lambda a, b: a ^ b, body.encode('ascii'), 0)
    return f'${body}*{cs:02X}\r\n'.encode('ascii')


def rtcm3_frame(msg_type: int, extra_payload: bytes = b'\x11\x22\x33\x44') -> bytes:
    head = bytes([(msg_type >> 4) & 0xFF, (msg_type & 0x0F) << 4])
    payload = head + extra_payload
    plen = len(payload)
    hdr = bytes([0xD3, (plen >> 8) & 0x03, plen & 0xFF])
    frame = hdr + payload
    crc = 0
    for b in frame:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    crc &= 0xFFFFFF
    return frame + bytes([(crc >> 16) & 0xFF, (crc >> 8) & 0xFF, crc & 0xFF])


def make_epoch(sec: int = 0) -> bytes:
    """Synthetic NMEA 4.11 epoch at dummy test coordinates (12.5761 N, 123.7613 E)."""
    hh = (12 + sec // 3600) % 24
    mm = (sec // 60) % 60
    ss = sec % 60
    tod = f'{hh:02d}{mm:02d}{ss:02d}.000'
    return (
        nmea(f'GNGGA,{tod},1234.5678,N,12345.6789,E,2,12,0.80,42.5,M,-17.0,M,,')
        + nmea(f'GNRMC,{tod},A,1234.5678,N,12345.6789,E,0.10,90.0,221126,,,D,V')
        + nmea('GNGSA,A,3,01,02,03,04,05,06,07,08,,,,,1.40,0.80,1.10,1')
        + nmea(f'GNGST,{tod},0.85,1.10,0.75,30.0,0.70,0.60,1.20')
        + nmea('GPGSV,1,1,04,01,60,090,42,02,45,180,39,03,35,270,36,04,20,010,33,1')
    )


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def open_raw_pty():
    master_fd, slave_fd = pty.openpty()
    for fd in (master_fd, slave_fd):
        attrs = termios.tcgetattr(fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[3] = 0
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
    return master_fd, slave_fd, os.ttyname(slave_fd)


def recv_until(sock: socket.socket, needle: bytes, timeout: float = 3.0) -> bytes:
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = max(0.01, deadline - time.monotonic())
        r, _, _ = select.select([sock], [], [], min(0.1, rem))
        if not r:
            continue
        try:
            chunk = sock.recv(4096)
        except BlockingIOError:
            continue
        if not chunk:
            break
        buf.extend(chunk)
        if needle in buf:
            return bytes(buf)
    return bytes(buf)


def start_gpsd(gpsd_bin: Path, slave_path: str, tmp: Path,
               nmea_unix: Path, raw_unix: Path, raw_port: int, nmea_port: int):
    port_file = tmp / 'port'
    status_file = tmp / 'status.json'
    port_file.unlink(missing_ok=True)
    proc = subprocess.Popen(
        [
            str(gpsd_bin),
            '--listen', '127.0.0.1',
            '--port', '0',
            '--raw-port', str(raw_port),
            '--nmea-port', str(nmea_port),
            '--nmea-unix', str(nmea_unix),
            '--raw-unix', str(raw_unix),
            '--device', slave_path,
            '--baud', '921600',
            '--mode', 'waas',
            '--rate-ms', '1000',
            '--status', str(status_file),
            '--port-file', str(port_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 5.0
    http_port = 0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise AssertionError(f'w1700k-gpsd exited early ({proc.returncode}):\n{out}\n{err}')
        if port_file.is_file():
            txt = port_file.read_text().strip()
            if txt.isdigit() and int(txt) > 0 and nmea_unix.exists() and raw_unix.exists():
                http_port = int(txt)
                break
        time.sleep(0.02)
    if http_port <= 0:
        proc.kill()
        out, err = proc.communicate()
        raise AssertionError(f'w1700k-gpsd did not come up:\n{out}\n{err}')
    return proc, http_port, status_file


def stop_proc(proc: subprocess.Popen, sig=signal.SIGTERM, timeout: float = 5.0) -> int:
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream and not stream.closed:
            stream.close()
    return proc.returncode


def http_get_json(port: int, path: str = '/api/status') -> dict:
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        conn.request('GET', path)
        resp = conn.getresponse()
        body = resp.read()
        if resp.status != 200:
            raise AssertionError(f'HTTP {resp.status} for {path}: {body!r}')
        return json.loads(body)
    finally:
        conn.close()


def drain_pty(master_fd: int, duration: float = 0.25) -> bytes:
    seen = bytearray()
    end = time.monotonic() + duration
    while time.monotonic() < end:
        r, _, _ = select.select([master_fd], [], [], 0.02)
        if not r:
            continue
        chunk = os.read(master_fd, 4096)
        if not chunk:
            break
        seen.extend(chunk)
    return bytes(seen)


@unittest.skipUnless(LINUX and GPSD_BIN.is_file(), 'needs Linux + built w1700k-gpsd')
class GpsSharingConcurrencyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-gsh-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.master_fd, self.slave_fd, self.slave_path = open_raw_pty()
        self.addCleanup(self._close_pty)
        self.nmea_unix = self.tmp / 'nmea.sock'
        self.raw_unix = self.tmp / 'raw.sock'
        self.raw_port = free_port()
        self.nmea_port = free_port()
        self.proc, self.http_port, self.status_file = start_gpsd(
            GPSD_BIN, self.slave_path, self.tmp,
            self.nmea_unix, self.raw_unix, self.raw_port, self.nmea_port,
        )
        self.addCleanup(stop_proc, self.proc)
        drain_pty(self.master_fd, 0.25)

    def _close_pty(self):
        for fd in (self.master_fd, self.slave_fd):
            try:
                os.close(fd)
            except OSError:
                pass

    def _connect_unix(self, path: Path) -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(str(path))
        self.addCleanup(s.close)
        return s

    def _connect_tcp(self, port: int) -> socket.socket:
        s = socket.create_connection(('127.0.0.1', port), timeout=2.0)
        s.settimeout(2.0)
        self.addCleanup(s.close)
        return s

    def test_multi_consumer_concurrent_fanout_tcp_unix_raw_http_sse(self):
        # Root-only bidirectional raw.sock must be strictly 0600.
        self.assertEqual(stat.S_IMODE(self.raw_unix.stat().st_mode), 0o600)
        # Clean NMEA Unix socket must be group-accessible (not world-accessible).
        self.assertEqual(stat.S_IMODE(self.nmea_unix.stat().st_mode) & 0o007, 0)

        # Connect 4 NMEA consumers (2 TCP + 2 Unix), 2 raw consumers (1 TCP + 1 Unix), and 1 SSE client.
        nmea_tcp = [self._connect_tcp(self.nmea_port) for _ in range(2)]
        nmea_unix = [self._connect_unix(self.nmea_unix) for _ in range(2)]
        raw_tcp = self._connect_tcp(self.raw_port)
        raw_unix = self._connect_unix(self.raw_unix)
        sse_sock = self._connect_tcp(self.http_port)
        sse_sock.sendall(b'GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
        sse_hdr = recv_until(sse_sock, b'\r\n\r\n', timeout=2.0)
        self.assertIn(b'text/event-stream', sse_hdr)

        time.sleep(0.08)

        # Feed clean NMEA + $PAIRAGC + RTCM3 1074 binary frame.
        rtcm_pkt = rtcm3_frame(1074, b'\xaa\xbb\xcc\xdd')
        burst = make_epoch(10) + nmea('PAIRAGC,1000,5100,5110,5120,5130,0,4,1') + rtcm_pkt
        os.write(self.master_fd, burst)

        # All 4 NMEA clients get clean NMEA only (no $PAIRAGC, no 0xD3 RTCM3).
        for idx, s in enumerate(nmea_tcp + nmea_unix):
            rx = recv_until(s, b'$GPGSV,', timeout=2.0)
            self.assertIn(b'$GNGGA,120010.000,', rx, f'NMEA consumer {idx} missed GGA')
            self.assertIn(b'$GNRMC,120010.000,', rx, f'NMEA consumer {idx} missed RMC')
            self.assertNotIn(b'$PAIRAGC', rx, f'NMEA consumer {idx} leaked $PAIRAGC')
            self.assertNotIn(b'\xd3', rx, f'NMEA consumer {idx} leaked binary RTCM3')

        # Both raw consumers get NMEA + $PAIRAGC + exact RTCM3 frame.
        for label, s in (('raw_tcp', raw_tcp), ('raw_unix', raw_unix)):
            rx = recv_until(s, rtcm_pkt, timeout=2.0)
            self.assertIn(b'$GNGGA,120010.000,', rx, f'{label} missed GGA')
            self.assertIn(b'$PAIRAGC', rx, f'{label} missed $PAIRAGC')
            self.assertIn(rtcm_pkt, rx, f'{label} missed binary RTCM3')

        # SSE stream receives live telemetry data frame.
        sse_body = recv_until(sse_sock, b'"state":"fix"', timeout=3.0)
        self.assertIn(b'data:', sse_body)
        self.assertIn(b'"state":"fix"', sse_body)

        # HTTP /api/status and atomic status.json report accurate shared counts.
        st = http_get_json(self.http_port, '/api/status')
        p = st['port']
        self.assertTrue(p['shared'])
        self.assertEqual(p['nmea_clients'], 4)
        self.assertEqual(p['nmea_tcp_clients'], 2)
        self.assertEqual(p['nmea_unix_clients'], 2)
        self.assertEqual(p['raw_clients'], 2)
        self.assertGreaterEqual(p['sse_clients'], 1)
        self.assertEqual(p['dropped_slow_clients'], 0)
        self.assertEqual(p['nmea_unix'], str(self.nmea_unix))
        self.assertEqual(p['raw_unix'], str(self.raw_unix))

        # Wait briefly for status.json refresh and verify shared fields there too.
        deadline = time.monotonic() + 2.5
        sjson = {}
        while time.monotonic() < deadline:
            if self.status_file.is_file():
                sjson = json.loads(self.status_file.read_text())
                if sjson.get('nmea_clients') == 4:
                    break
            time.sleep(0.05)
        self.assertTrue(sjson.get('shared'))
        self.assertEqual(sjson.get('nmea_clients'), 4)
        self.assertEqual(sjson.get('nmea_tcp_clients'), 2)
        self.assertEqual(sjson.get('nmea_unix_clients'), 2)
        self.assertEqual(sjson.get('raw_clients'), 2)
        self.assertEqual(sjson.get('dropped_slow_clients'), 0)

        # Clean SIGTERM exits 0 and unlinks both Unix sockets.
        rc = stop_proc(self.proc, signal.SIGTERM)
        self.assertEqual(rc, 0)
        self.assertFalse(self.nmea_unix.exists(), 'nmea.sock must be unlinked on clean exit')
        self.assertFalse(self.raw_unix.exists(), 'raw.sock must be unlinked on clean exit')

    def test_instant_cached_epoch_snapshot_replay_and_no_pair_leak(self):
        # Feed one valid epoch + $PAIRAGC, then stop writing to PTY.
        os.write(self.master_fd, make_epoch(25) + nmea('PAIRAGC,2000,5100,5110,5120,5130,0,4,1'))
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if http_get_json(self.http_port)['fix']['valid']:
                break
            time.sleep(0.03)
        self.assertTrue(http_get_json(self.http_port)['fix']['valid'])

        # Newly connecting TCP and Unix clients get instant cached epoch replay without waiting for UART.
        c_tcp = self._connect_tcp(self.nmea_port)
        c_unix = self._connect_unix(self.nmea_unix)
        for label, s in (('tcp', c_tcp), ('unix', c_unix)):
            rx = recv_until(s, b'$GNGST,120025.000,', timeout=1.0)
            self.assertIn(b'$GNGGA,120025.000,', rx, f'{label} instant replay missing GGA')
            self.assertIn(b'$GNRMC,120025.000,', rx, f'{label} instant replay missing RMC')
            self.assertIn(b'$GNGSA,A,3,', rx, f'{label} instant replay missing GSA')
            self.assertIn(b'$GNGST,120025.000,', rx, f'{label} instant replay missing GST')
            self.assertNotIn(b'$PAIR', rx, f'{label} instant replay leaked $PAIR')

        # Mid-epoch consistency: advancing TOD with GGA(T+1) clears stale RMC/GST from epoch T.
        os.write(self.master_fd, nmea('GNGGA,120026.000,1234.5678,N,12345.6789,E,2,12,0.80,42.5,M,-17.0,M,,'))
        time.sleep(0.1)
        c_mid = self._connect_unix(self.nmea_unix)
        mid_rx = recv_until(c_mid, b'$GNGGA,120026.000,', timeout=1.0)
        self.assertIn(b'$GNGGA,120026.000,', mid_rx)
        self.assertNotIn(b'120025.000', mid_rx, 'stale prior-epoch RMC/GST must not mix with new epoch GGA')

    def test_slow_stalled_consumer_evicted_without_blocking_healthy_consumers(self):
        healthy_tcp = self._connect_tcp(self.nmea_port)
        healthy_unix = self._connect_unix(self.nmea_unix)

        # Stalled consumer: small receive buffer, never calls recv().
        stalled = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        stalled.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        stalled.connect(('127.0.0.1', self.nmea_port))
        self.addCleanup(stalled.close)
        time.sleep(0.05)

        st0 = http_get_json(self.http_port)
        self.assertEqual(st0['port']['nmea_clients'], 3)

        # Stream NMEA bursts while draining healthy clients; stalled client must overflow and be dropped.
        evicted = False
        healthy_tcp.setblocking(False)
        healthy_unix.setblocking(False)
        tcp_bytes = 0
        unix_bytes = 0
        burst = make_epoch(30) * 6  # ~2 KiB per burst
        for i in range(250):
            os.write(self.master_fd, burst)
            time.sleep(0.005)
            for s, is_tcp in ((healthy_tcp, True), (healthy_unix, False)):
                while True:
                    try:
                        chunk = s.recv(65536)
                        if not chunk:
                            self.fail('healthy consumer unexpectedly disconnected')
                        if is_tcp:
                            tcp_bytes += len(chunk)
                        else:
                            unix_bytes += len(chunk)
                    except BlockingIOError:
                        break
            if i % 10 == 9:
                st = http_get_json(self.http_port)
                if st['port']['dropped_slow_clients'] >= 1:
                    evicted = True
                    break

        self.assertTrue(evicted, 'stalled NMEA consumer was not evicted after buffer overflow')
        self.assertGreater(tcp_bytes, 40000)
        self.assertGreater(unix_bytes, 40000)

        # Verify healthy consumers still receive fresh sentences after stalled client eviction.
        marker = nmea('GNGGA,125959.000,1234.5678,N,12345.6789,E,2,12,0.80,42.5,M,-17.0,M,,')
        os.write(self.master_fd, marker)
        healthy_tcp.setblocking(True)
        healthy_unix.setblocking(True)
        healthy_tcp.settimeout(2.0)
        healthy_unix.settimeout(2.0)
        self.assertIn(b'125959.000', recv_until(healthy_tcp, b'125959.000', timeout=2.0))
        self.assertIn(b'125959.000', recv_until(healthy_unix, b'125959.000', timeout=2.0))

        st_end = http_get_json(self.http_port)
        self.assertGreaterEqual(st_end['port']['dropped_slow_clients'], 1)
        self.assertEqual(st_end['port']['nmea_clients'], 2)

    def test_bidirectional_port_link_over_raw_unix_alongside_consumers(self):
        link_bin = self.tmp / 'w1700k-port-link'
        res = subprocess.run(
            [*sniffer_build.CC, '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror',
             str(PORT_LINK_SRC), '-o', str(link_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        # Without W1700K_PORT_LINK_UNIX, port-link must still refuse a locked PTY (preserves EFR32/non-GPS lock).
        env_no_unix = {k: v for k, v in os.environ.items() if k != 'W1700K_PORT_LINK_UNIX'}
        refused = subprocess.run(
            [str(link_bin), '--port', self.slave_path, '--baud', '921600'],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env_no_unix, timeout=5,
        )
        self.assertEqual(refused.returncode, 1)
        self.assertIn('is being read by another program on the unit', refused.stderr)

        # With W1700K_PORT_LINK_UNIX pointing to raw.sock, port-link bridges bidirectionally while
        # a concurrent NMEA consumer keeps receiving fixes.
        nmea_sock = self._connect_unix(self.nmea_unix)
        env_unix = dict(env_no_unix, W1700K_PORT_LINK_UNIX=str(self.raw_unix))
        link_proc = subprocess.Popen(
            [str(link_bin), '--port', self.slave_path, '--baud', '921600'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_unix,
        )
        self.addCleanup(stop_proc, link_proc)
        time.sleep(0.08)

        # Host -> unit command via port-link stdin must reach the mock PTY master!
        cmd = nmea('PAIR021')
        link_proc.stdin.write(cmd)
        link_proc.stdin.flush()
        pty_rx = drain_pty(self.master_fd, 0.5)
        self.assertIn(b'$PAIR021*39', pty_rx)

        # Unit -> host response + NMEA epoch must reach BOTH port-link stdout and NMEA consumer!
        reply = nmea('PAIR021,AG3352Q_TEST,S,N,0,0,0') + make_epoch(40)
        os.write(self.master_fd, reply)

        # Read from port-link stdout.
        link_out = bytearray()
        end = time.monotonic() + 2.0
        while time.monotonic() < end and b'120040.000' not in link_out:
            r, _, _ = select.select([link_proc.stdout], [], [], 0.1)
            if r:
                chunk = os.read(link_proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                link_out.extend(chunk)
        self.assertIn(b'$PAIR021,AG3352Q_TEST', bytes(link_out))
        self.assertIn(b'$GNGGA,120040.000,', bytes(link_out))

        nmea_rx = recv_until(nmea_sock, b'120040.000', timeout=2.0)
        self.assertIn(b'$GNGGA,120040.000,', nmea_rx)
        self.assertNotIn(b'\xd3', nmea_rx)

        # Clean EOF on stdin terminates port-link cleanly without affecting gpsd.
        link_proc.stdin.close()
        self.assertEqual(link_proc.wait(timeout=5), 0, link_proc.stderr.read().decode(errors='ignore'))
        self.assertIsNone(self.proc.poll())


@unittest.skipUnless(
    LINUX and all(p.is_file() for p in (GPSD_BIN, SNIFFD_BIN, DRONEID_BIN, ELRS_BIN, ESB_BIN)),
    'needs Linux + built host binaries (gpsd, sniffd, droneidd, elrsd, esbd)',
)
class GpsOpenAndRealConsumersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-gcon-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.master_fd, self.slave_fd, self.slave_path = open_raw_pty()
        self.addCleanup(self._close_pty)

    def _close_pty(self):
        for fd in (self.master_fd, self.slave_fd):
            try:
                os.close(fd)
            except OSError:
                pass

    def _gps_open_check(self, target: str, baud: int = 921600, extra_env=None):
        env = dict(sniffer_build.ENV)
        for k in ('W1700K_GPS_HW_DEV', 'W1700K_GPS_MIRROR', 'W1700K_GPS_NMEA_UNIX',
                  'W1700K_GPS_NMEA_PORT', 'W1700K_GPS_NO_DIRECT'):
            env.pop(k, None)
        if extra_env:
            env.update(extra_env)
        proc = subprocess.Popen(
            [sniffer_build.gps_check(), '--open', target, str(baud)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=env,
        )
        said = proc.stdout.readline().strip()
        if said != 'open':
            proc.wait(timeout=5)
            for s in (proc.stdin, proc.stdout, proc.stderr):
                s.close()
            return None, said
        return proc, said

    def _release(self, proc):
        if proc is None:
            return
        proc.stdin.close()
        self.assertEqual(proc.wait(timeout=5), 0)
        proc.stdout.close()
        proc.stderr.close()

    def test_gps_open_mirror_first_explicit_endpoints_fallback_and_no_direct(self):
        nmea_unix = self.tmp / 'nmea.sock'
        raw_unix = self.tmp / 'raw.sock'
        raw_port = free_port()
        nmea_port = free_port()
        gpsd, http_port, _ = start_gpsd(
            GPSD_BIN, self.slave_path, self.tmp, nmea_unix, raw_unix, raw_port, nmea_port,
        )
        self.addCleanup(stop_proc, gpsd)
        drain_pty(self.master_fd, 0.2)

        # 1. Explicit unix: and tcp:// endpoints work directly; malformed ports rejected cleanly.
        p1, s1 = self._gps_open_check(f'unix:{nmea_unix}')
        self.assertEqual(s1, 'open')
        p2, s2 = self._gps_open_check(f'tcp://127.0.0.1:{nmea_port}')
        self.assertEqual(s2, 'open')
        for bad_spec in (f'tcp://127.0.0.1:+{nmea_port}', f'tcp://127.0.0.1: {nmea_port}', 'tcp://127.0.0.1:99999'):
            _, s_bad = self._gps_open_check(bad_spec)
            self.assertEqual(s_bad, 'Invalid argument', f'bad spec {bad_spec!r} should fail with EINVAL')

        # 2. Hardware UART target prefers shared Unix mirror FIRST (no EBUSY despite gpsd flock!).
        p3, s3 = self._gps_open_check(
            self.slave_path,
            extra_env={
                'W1700K_GPS_HW_DEV': self.slave_path,
                'W1700K_GPS_NMEA_UNIX': str(nmea_unix),
                'W1700K_GPS_NMEA_PORT': str(nmea_port),
            },
        )
        self.assertEqual(s3, 'open')

        # 3. Hardware UART target falls back to TCP mirror when Unix path is disabled/missing.
        p4, s4 = self._gps_open_check(
            self.slave_path,
            extra_env={
                'W1700K_GPS_HW_DEV': self.slave_path,
                'W1700K_GPS_NMEA_UNIX': '',
                'W1700K_GPS_NMEA_PORT': str(nmea_port),
            },
        )
        self.assertEqual(s4, 'open')

        # 4. Explicit W1700K_GPS_MIRROR override works.
        p5, s5 = self._gps_open_check(
            self.slave_path,
            extra_env={
                'W1700K_GPS_HW_DEV': self.slave_path,
                'W1700K_GPS_MIRROR': f'tcp://127.0.0.1:{nmea_port}',
            },
        )
        self.assertEqual(s5, 'open')

        time.sleep(0.08)
        st = http_get_json(http_port)
        self.assertEqual(st['port']['nmea_clients'], 5)
        self.assertEqual(st['port']['nmea_unix_clients'], 2)
        self.assertEqual(st['port']['nmea_tcp_clients'], 3)

        for p in (p1, p2, p3, p4, p5):
            self._release(p)

        # 5. Non-HW FIFO still opens directly and enforces exclusive flock (unaffected by gpsd).
        fifo = self.tmp / 'replay.fifo'
        os.mkfifo(fifo)
        pf1, sf1 = self._gps_open_check(str(fifo))
        self.assertEqual(sf1, 'open')
        _, sf2 = self._gps_open_check(str(fifo))
        self.assertEqual(sf2, 'Device or resource busy')
        self._release(pf1)

        # 6. Stop gpsd so hardware PTY is unlocked:
        #    - W1700K_GPS_NO_DIRECT=1 must REFUSE to steal the UART!
        #    - Without W1700K_GPS_NO_DIRECT, graceful fallback opens the PTY directly.
        self.assertEqual(stop_proc(gpsd, signal.SIGTERM), 0)

        dead_port = free_port()
        _, s_nodir = self._gps_open_check(
            self.slave_path,
            extra_env={
                'W1700K_GPS_HW_DEV': self.slave_path,
                'W1700K_GPS_NMEA_UNIX': str(nmea_unix),
                'W1700K_GPS_NMEA_PORT': str(dead_port),
                'W1700K_GPS_NO_DIRECT': '1',
            },
        )
        self.assertNotEqual(s_nodir, 'open')
        self.assertIn('Connection refused', s_nodir)

        p_fb, s_fb = self._gps_open_check(
            self.slave_path,
            extra_env={
                'W1700K_GPS_HW_DEV': self.slave_path,
                'W1700K_GPS_NMEA_UNIX': str(nmea_unix),
                'W1700K_GPS_NMEA_PORT': str(dead_port),
            },
        )
        self.assertEqual(s_fb, 'open')
        self._release(p_fb)

    def test_four_real_consumer_daemons_share_single_gpsd_and_survive_reconnect(self):
        nmea_unix = self.tmp / 'nmea.sock'
        raw_unix = self.tmp / 'raw.sock'
        raw_port = free_port()
        nmea_port = free_port()

        gpsd, http_port, _ = start_gpsd(
            GPSD_BIN, self.slave_path, self.tmp, nmea_unix, raw_unix, raw_port, nmea_port,
        )
        drain_pty(self.master_fd, 0.2)

        consumer_env = dict(
            os.environ,
            W1700K_GPS_HW_DEV=self.slave_path,
            W1700K_GPS_NMEA_UNIX=str(nmea_unix),
            W1700K_GPS_NMEA_PORT=str(nmea_port),
            W1700K_GPS_NO_DIRECT='1',
        )

        consumers = {}
        for name, binary in (
            ('sniffer', SNIFFD_BIN),
            ('droneid', DRONEID_BIN),
            ('elrs', ELRS_BIN),
            ('esb', ESB_BIN),
        ):
            out_path = self.tmp / f'{name}.out'
            err_path = self.tmp / f'{name}.err'
            out_f = out_path.open('w+')
            err_f = err_path.open('w+')
            self.addCleanup(out_f.close)
            self.addCleanup(err_f.close)
            proc = subprocess.Popen(
                [str(binary), '--gps-only', '--gps', self.slave_path, '--gps-baud', '921600'],
                stdout=out_f, stderr=err_f, env=consumer_env,
            )
            self.addCleanup(stop_proc, proc)
            consumers[name] = (proc, out_path, err_path)

        def last_status(name: str) -> dict:
            lines = [ln for ln in consumers[name][1].read_text().splitlines() if ln.strip().startswith('{')]
            return json.loads(lines[-1]) if lines else {}

        # Feed epochs until all 4 consumers report valid fixes simultaneously!
        deadline = time.monotonic() + 8.0
        sec = 100
        while time.monotonic() < deadline:
            os.write(self.master_fd, make_epoch(sec))
            sec += 1
            if all(last_status(n).get('receiver') == 'fix' and last_status(n).get('fixes', 0) >= 1
                   for n in consumers):
                break
            time.sleep(0.25)

        for name in consumers:
            st = last_status(name)
            self.assertEqual(st.get('receiver'), 'fix', f'{name} did not get fix: {st}\n{consumers[name][2].read_text()}')
            self.assertGreaterEqual(st.get('fixes', 0), 1, f'{name} fixes: {st}')

        gpsd_st = http_get_json(http_port)
        self.assertEqual(gpsd_st['port']['nmea_unix_clients'], 4)
        self.assertEqual(gpsd_st['port']['nmea_clients'], 4)

        # Restart resilience: stop w1700k-gpsd cleanly. Consumers must NOT steal the PTY or exit!
        self.assertEqual(stop_proc(gpsd, signal.SIGTERM), 0)
        self.assertFalse(nmea_unix.exists())
        # Wait briefly so consumers observe EOF on the closed mirror and flush any final gpsd1 status line.
        time.sleep(1.3)
        for name, (proc, _, err_path) in consumers.items():
            self.assertIsNone(proc.poll(), f'{name} crashed when gpsd stopped: {err_path.read_text()}')
        post_stop_fixes = {n: last_status(n).get('fixes', 0) for n in consumers}

        # Start a fresh w1700k-gpsd on the SAME PTY — must acquire flock cleanly (no consumer stole it!).
        gpsd2, http_port2, _ = start_gpsd(
            GPSD_BIN, self.slave_path, self.tmp, nmea_unix, raw_unix, raw_port, nmea_port,
        )
        self.addCleanup(stop_proc, gpsd2)
        drain_pty(self.master_fd, 0.2)

        st2 = http_get_json(http_port2)
        self.assertEqual(st2['port']['state'], 'connected', f'restarted gpsd failed to acquire PTY: {st2}')
        self.assertEqual(st2['port']['error'], '')

        # Feed fresh epochs; all 4 consumers must reconnect automatically to gpsd2 and advance fixes!
        deadline = time.monotonic() + 12.0
        st2_after = st2
        while time.monotonic() < deadline:
            os.write(self.master_fd, make_epoch(sec))
            sec += 1
            st2_after = http_get_json(http_port2)
            if (st2_after['port']['nmea_clients'] == 4 and
                    all(last_status(n).get('fixes', 0) >= post_stop_fixes[n] + 2 for n in consumers)):
                break
            time.sleep(0.3)

        for name in consumers:
            st = last_status(name)
            self.assertGreaterEqual(
                st.get('fixes', 0), post_stop_fixes[name] + 2,
                f'{name} failed to reconnect after gpsd restart: after_stop={post_stop_fixes[name]} now={st}',
            )

        self.assertEqual(st2_after['port']['nmea_clients'], 4, f'gpsd2 port={st2_after["port"]}')
        self.assertEqual(
            st2_after['port']['nmea_unix_clients'] + st2_after['port']['nmea_tcp_clients'], 4,
            f'gpsd2 port={st2_after["port"]}',
        )


class GpsOverlayScriptsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-gscr-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_all_gps_overlay_scripts_posix_syntax(self):
        for name in ('w1700k-gps', 'w1700k-gpsview', 'w1700k-sniffer',
                     'w1700k-droneid', 'w1700k-elrs', 'w1700k-esb'):
            script = OVERLAY_SBIN / name
            res = subprocess.run(['sh', '-n', str(script)], capture_output=True, text=True)
            self.assertEqual((res.returncode, res.stderr), (0, ''), f'{name} syntax error')

    def test_gpsview_auto_mode_zero_nand_and_stop_cleanup(self):
        self.assertIn('GPSVIEW_ENABLE=auto', GPSVIEW_CONF.read_text())

        run_dir = self.tmp / 'gv-run'
        conf = self.tmp / 'gpsview.conf'
        conf.write_text('GPSVIEW_ENABLE=auto\nGPSVIEW_PORT=57019\nGPSVIEW_RAW_PORT=57020\nGPSVIEW_NMEA_PORT=57021\n')
        net = self.tmp / 'network.conf'
        net.write_text('EXPORT_ADDRESS=10.77.0.1/24\n')
        args_log = self.tmp / 'gpsd-args.log'
        canary_log = self.tmp / 'durable-canary.log'

        mock_gps = self.tmp / 'mock-gps'
        mock_gps.write_text('#!/bin/sh\necho "gps=on"\necho "start=on"\necho "port=on"\n')
        mock_daemon = self.tmp / 'mock-gpsd'
        mock_daemon.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{args_log}"\nexit 0\n')
        canary_durable = self.tmp / 'durable-run'
        canary_durable.write_text(f'#!/bin/sh\necho CALLED >> "{canary_log}"\nexit 99\n')
        for p in (mock_gps, mock_daemon, canary_durable):
            p.chmod(0o755)

        env = dict(
            os.environ,
            PATH=f'{self.tmp}:{os.environ.get("PATH", "")}',
            W1700K_GPSVIEW_CONF=str(conf),
            W1700K_NETWORK_CONF=str(net),
            W1700K_GPSVIEW_RUN=str(run_dir),
            W1700K_GPS=str(mock_gps),
            W1700K_GPSVIEW_DAEMON=str(mock_daemon),
        )
        r = subprocess.run(['sh', str(OVERLAY_SBIN / 'w1700k-gpsview'), 'run'],
                           capture_output=True, text=True, env=env, timeout=5)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(canary_log.exists(), 'w1700k-gpsview run must never invoke durable-run')

        argv = args_log.read_text().splitlines()
        self.assertEqual(argv[argv.index('--nmea-unix') + 1], str(run_dir / 'nmea.sock'))
        self.assertEqual(argv[argv.index('--raw-unix') + 1], str(run_dir / 'raw.sock'))
        self.assertEqual(argv[argv.index('--nmea-port') + 1], '57021')

        # Stop removes stale runtime sockets & status.json, sets hold, clears wanted.
        (run_dir / 'status.json').write_text('{}')
        (run_dir / 'nmea.sock').write_text('')
        (run_dir / 'raw.sock').write_text('')
        (run_dir / 'wanted').write_text('')
        r_stop = subprocess.run(['sh', str(OVERLAY_SBIN / 'w1700k-gpsview'), 'stop'],
                                capture_output=True, text=True, env=env, timeout=5)
        self.assertEqual(r_stop.returncode, 0, r_stop.stderr)
        self.assertTrue((run_dir / 'hold').exists())
        self.assertFalse((run_dir / 'wanted').exists())
        self.assertFalse((run_dir / 'status.json').exists())
        self.assertFalse((run_dir / 'nmea.sock').exists())
        self.assertFalse((run_dir / 'raw.sock').exists())

    def test_w1700k_gps_on_off_link_coordination(self):
        calls_log = self.tmp / 'calls.log'
        level_file = self.tmp / 'level'
        level_file.write_text('off\n')
        port_status = self.tmp / 'port-status'
        port_status.write_bytes(b'okay\0')
        cmdline = self.tmp / 'cmdline'
        cmdline.write_text('console=ttyS0,115200 w1700k.gps=on\n')

        line = self.tmp / 'line'
        line.write_text(
            f'#!/bin/sh\necho "line $*" >> "{calls_log}"\n'
            f'[ "$1" = status ] || echo "$1" > "{level_file}"\n'
            f'echo "gps=$(cat "{level_file}")"\n'
        )
        gpsview = self.tmp / 'gpsview'
        gpsview.write_text(f'#!/bin/sh\necho "gpsview $*" >> "{calls_log}"\necho "noisy stdout"\n')
        link = self.tmp / 'link'
        link.write_text(
            f'#!/bin/sh\necho "link $* UNIX=${{W1700K_PORT_LINK_UNIX:-UNSET}}" >> "{calls_log}"\n'
        )
        for p in (line, gpsview, link):
            p.chmod(0o755)

        env = dict(
            os.environ,
            W1700K_GPS_LINE=str(line),
            W1700K_GPS_CMDLINE=str(cmdline),
            W1700K_GPS_RUN=str(self.tmp / 'gps-run'),
            W1700K_GPS_PORT_STATUS=str(port_status),
            W1700K_GPSVIEW=str(gpsview),
            W1700K_GPS_LINK=str(link),
        )
        env.pop('W1700K_GPS_RAW_UNIX', None)
        env.pop('W1700K_PORT_LINK_UNIX', None)

        # 1. `w1700k-gps on` drives line on, then starts gpsview; stdout stays clean.
        r_on = subprocess.run(['sh', str(OVERLAY_SBIN / 'w1700k-gps'), 'on'],
                              capture_output=True, text=True, env=env)
        self.assertEqual(r_on.returncode, 0, r_on.stderr)
        self.assertEqual(r_on.stdout.split(), ['gps=on', 'start=on'])

        # 2. `w1700k-gps link` exports W1700K_PORT_LINK_UNIX at 921600, omits at 115200.
        r_l921 = subprocess.run(['sh', str(OVERLAY_SBIN / 'w1700k-gps'), 'link'],
                                capture_output=True, text=True, env=env)
        self.assertEqual(r_l921.returncode, 0, r_l921.stderr)
        r_l115 = subprocess.run(['sh', str(OVERLAY_SBIN / 'w1700k-gps'), 'link', '--baud', '115200'],
                                capture_output=True, text=True, env=env)
        self.assertEqual(r_l115.returncode, 0, r_l115.stderr)

        # 3. `w1700k-gps off` stops gpsview BEFORE cutting power (`line off`).
        r_off = subprocess.run(['sh', str(OVERLAY_SBIN / 'w1700k-gps'), 'off'],
                               capture_output=True, text=True, env=env)
        self.assertEqual(r_off.returncode, 0, r_off.stderr)
        self.assertEqual(r_off.stdout.split(), ['gps=off', 'start=on'])

        calls = calls_log.read_text().splitlines()
        self.assertEqual(calls, [
            'line on',
            'gpsview start',
            'line status',
            'link --port /dev/ttyS2 --baud 921600 UNIX=/run/w1700k-gpsview/raw.sock',
            'line status',
            'link --port /dev/ttyS2 --baud 115200 UNIX=UNSET',
            'line status',
            'gpsview stop',
            'line off',
        ])

    def test_consumer_wrappers_ensure_gpsd_exports_no_direct_and_respects_hold(self):
        specs = (
            ('w1700k-sniffer', 'w1700k-sniffd', 'W1700K_SNIFFER_CONF', 'W1700K_SNIFFER_RUN', 'SNIFFER_ENABLE=1\n'),
            ('w1700k-droneid', 'w1700k-droneidd', 'W1700K_DRONEID_CONF', 'W1700K_DRONEID_RUN', 'DRONEID_ENABLE=1\n'),
            ('w1700k-elrs', 'w1700k-elrsd', 'W1700K_ELRS_CONF', 'W1700K_ELRS_RUN', 'ELRS_ENABLE=1\n'),
            ('w1700k-esb', 'w1700k-esbd', 'W1700K_ESB_CONF', 'W1700K_ESB_RUN', 'ESB_ENABLE=1\n'),
        )
        for script_name, daemon_name, conf_var, run_var, conf_body in specs:
            with self.subTest(script=script_name):
                case = self.tmp / script_name
                bin_dir = case / 'bin'
                bin_dir.mkdir(parents=True)
                gv_run = case / 'gv-run'
                gv_run.mkdir()
                gv_conf = case / 'gpsview.conf'
                gv_conf.write_text('GPSVIEW_ENABLE=auto\nGPSVIEW_NMEA_PORT=57121\n')
                svc_conf = case / 'svc.conf'
                svc_conf.write_text(conf_body)
                net_conf = case / 'net.conf'
                net_conf.write_text('EXPORT_ADDRESS=10.77.0.1/24\n')

                gv_calls = case / 'gv-calls.log'
                daemon_env_log = case / 'daemon-env.log'

                mock_gps = bin_dir / 'w1700k-gps'
                mock_gps.write_text('#!/bin/sh\necho "gps=on"\necho "start=on"\necho "port=on"\n')
                mock_gv = bin_dir / 'w1700k-gpsview'
                mock_gv.write_text(f'#!/bin/sh\necho "$*" >> "{gv_calls}"\n')
                mock_daemon = bin_dir / daemon_name
                mock_daemon.write_text(
                    '#!/bin/sh\n'
                    f'printf "NO_DIRECT=%s\\nNMEA_UNIX=%s\\nNMEA_PORT=%s\\n" '
                    f'"${{W1700K_GPS_NO_DIRECT:-UNSET}}" "${{W1700K_GPS_NMEA_UNIX:-UNSET}}" '
                    f'"${{W1700K_GPS_NMEA_PORT:-UNSET}}" > "{daemon_env_log}"\n'
                    'exit 0\n'
                )
                for p in (mock_gps, mock_gv, mock_daemon):
                    p.chmod(0o755)

                env = dict(
                    os.environ,
                    PATH=f'{bin_dir}:{os.environ.get("PATH", "")}',
                    W1700K_DEVICE='/dev/null',
                    W1700K_STATE=str(case / 'state.json'),
                    W1700K_NETWORK_CONF=str(net_conf),
                    W1700K_GPS=str(mock_gps),
                    W1700K_GPSVIEW=str(mock_gv),
                    W1700K_GPSVIEW_CONF=str(gv_conf),
                    W1700K_GPSVIEW_RUN=str(gv_run),
                    W1700K_GPS_WAIT_TICKS='1',
                    W1700K_MESH_SLICE='/nonexistent',
                    **{conf_var: str(svc_conf), run_var: str(case / 'svc-run')},
                )
                env.pop('W1700K_GPS_NO_DIRECT', None)
                env.pop('W1700K_GPS_NMEA_UNIX', None)
                env.pop('W1700K_GPS_NMEA_PORT', None)

                # Case A: GPS active + gpsview auto -> starts gpsview & exports NO_DIRECT=1 + conf port.
                r = subprocess.run(['sh', str(OVERLAY_SBIN / script_name), 'run'],
                                   capture_output=True, text=True, env=env, timeout=5)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(gv_calls.read_text().splitlines(), ['start'])
                env_out = daemon_env_log.read_text().splitlines()
                self.assertIn('NO_DIRECT=1', env_out)
                self.assertIn(f'NMEA_UNIX={gv_run / "nmea.sock"}', env_out)
                self.assertIn('NMEA_PORT=57121', env_out)

                # Case B: gpsview hold present (e.g. after `w1700k-gps off`) -> does NOT start gpsview,
                # but STILL exports NO_DIRECT=1 so consumer never steals /dev/ttyS2 before `w1700k-gps on`.
                gv_calls.unlink()
                (gv_run / 'hold').write_text('')
                r2 = subprocess.run(['sh', str(OVERLAY_SBIN / script_name), 'run'],
                                    capture_output=True, text=True, env=env, timeout=5)
                self.assertEqual(r2.returncode, 0, r2.stderr)
                self.assertFalse(gv_calls.exists())
                env_out2 = daemon_env_log.read_text().splitlines()
                self.assertIn('NO_DIRECT=1', env_out2)
                self.assertIn(f'NMEA_UNIX={gv_run / "nmea.sock"}', env_out2)

                # Case C: GPSVIEW_ENABLE=0 with no wanted -> leaves direct fallback enabled.
                (gv_run / 'hold').unlink()
                gv_conf.write_text('GPSVIEW_ENABLE=0\n')
                r3 = subprocess.run(['sh', str(OVERLAY_SBIN / script_name), 'run'],
                                    capture_output=True, text=True, env=env, timeout=5)
                self.assertEqual(r3.returncode, 0, r3.stderr)
                self.assertFalse(gv_calls.exists())
                env_out3 = daemon_env_log.read_text().splitlines()
                self.assertIn('NO_DIRECT=UNSET', env_out3)


@unittest.skipUnless(LINUX, 'needs Linux and GCC')
class GpsBuildMatrixTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-gbuild-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_gcc_os_werror_and_asan_ubsan_builds(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('gcc not found')

        # Generate embedded web_assets.c into temp dir without touching services/gps/build/.
        sys.path.insert(0, str(ROOT / 'services/gps'))
        import build as gps_build  # noqa: E402
        web_c = self.tmp / 'web_assets.c'
        web_c.write_text(gps_build.web_assets(ROOT / 'services/gps/web/index.html'), encoding='utf-8')

        gpsd_srcs = [
            str(ROOT / 'services/gps/src/parser.c'),
            str(ROOT / 'services/gps/src/rtk_solver.c'),
            str(ROOT / 'services/gps/src/main.c'),
            str(web_c),
        ]
        # 1. Strict GCC -Os -Wall -Wextra -Werror build of w1700k-gpsd
        res = subprocess.run(
            [gcc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-fno-strict-aliasing',
             f'-I{ROOT / "services/gps/src"}', *gpsd_srcs, '-lm', '-o', str(self.tmp / 'w1700k-gpsd-os')],
            capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, f'gpsd GCC -Os -Werror failed:\n{res.stderr}')

        # 2. ASan + UBSan build & live smoke of w1700k-gpsd
        gpsd_san = self.tmp / 'w1700k-gpsd-san'
        res_san = subprocess.run(
            [gcc, '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror', '-fno-strict-aliasing',
             '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
             f'-I{ROOT / "services/gps/src"}', *gpsd_srcs, '-lm', '-o', str(gpsd_san)],
            capture_output=True, text=True,
        )
        self.assertEqual(res_san.returncode, 0, f'gpsd ASan/UBSan build failed:\n{res_san.stderr}')

        # Quick ASan/UBSan runtime check: start, ingest epoch, connect Unix+TCP, clean SIGTERM (exit 0, zero sanitizer errors).
        master_fd, slave_fd, slave_path = open_raw_pty()
        try:
            nmea_unix = self.tmp / 'san-nmea.sock'
            raw_unix = self.tmp / 'san-raw.sock'
            proc, http_port, _ = start_gpsd(
                gpsd_san, slave_path, self.tmp, nmea_unix, raw_unix, free_port(), free_port(),
            )
            drain_pty(master_fd, 0.2)
            os.write(master_fd, make_epoch(55))
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect(str(nmea_unix))
                self.assertIn(b'$GNGGA,120055.000,', recv_until(s, b'120055.000', timeout=2.0))
            st = http_get_json(http_port)
            self.assertTrue(st['fix']['valid'])
            proc.send_signal(signal.SIGTERM)
            out, err = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 0, f'ASan/UBSan gpsd failed on exit:\n{out}\n{err}')
            self.assertNotIn('ERROR:', err)
            self.assertNotIn('runtime error:', err)
        finally:
            os.close(master_fd)
            os.close(slave_fd)

        # 3. Strict GCC -Os -Wall -Wextra -Werror build of w1700k-port-link and common/gps.c
        res_pl = subprocess.run(
            [gcc, '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror',
             str(PORT_LINK_SRC), '-o', str(self.tmp / 'w1700k-port-link-os')],
            capture_output=True, text=True,
        )
        self.assertEqual(res_pl.returncode, 0, f'port-link GCC -Os -Werror failed:\n{res_pl.stderr}')

        res_gc = subprocess.run(
            [gcc, '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror',
             f'-I{ROOT / "services/common/src"}', f'-I{ROOT / "services/common/third_party/minmea"}',
             '-c', str(ROOT / 'services/common/src/gps.c'), '-o', str(self.tmp / 'gps.o')],
            capture_output=True, text=True,
        )
        self.assertEqual(res_gc.returncode, 0, f'common/gps.c GCC -Os -Werror failed:\n{res_gc.stderr}')

    def test_aarch64_static_musl_zig_cross_compile(self):
        if not shutil.which('uv'):
            self.skipTest('uv not found')
        probe = subprocess.run(
            ['uv', 'run', '--offline', '--with', 'ziglang', 'python3', '-m', 'ziglang', 'version'],
            capture_output=True, text=True,
        )
        if probe.returncode != 0:
            self.skipTest(f'ziglang not cached offline: {probe.stderr.strip()}')

        sys.path.insert(0, str(ROOT / 'services/gps'))
        import build as gps_build  # noqa: E402
        web_c = self.tmp / 'web_assets.c'
        web_c.write_text(gps_build.web_assets(ROOT / 'services/gps/web/index.html'), encoding='utf-8')

        zig_cc = ['uv', 'run', '--offline', '--with', 'ziglang', 'python3', '-m', 'ziglang', 'cc',
                  '-target', 'aarch64-linux-musl', '-mcpu=cortex_a53']

        gpsd_unit = self.tmp / 'w1700k-gpsd-aarch64'
        res = subprocess.run(
            [*zig_cc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-fno-strict-aliasing', '-static',
             f'-I{ROOT / "services/gps/src"}',
             str(ROOT / 'services/gps/src/parser.c'),
             str(ROOT / 'services/gps/src/rtk_solver.c'),
             str(ROOT / 'services/gps/src/main.c'),
             str(web_c), '-lm', '-o', str(gpsd_unit)],
            capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, f'aarch64 gpsd build failed:\n{res.stderr}')

        pl_unit = self.tmp / 'w1700k-port-link-aarch64'
        res_pl = subprocess.run(
            [*zig_cc, '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror', '-static',
             str(PORT_LINK_SRC), '-o', str(pl_unit)],
            capture_output=True, text=True,
        )
        self.assertEqual(res_pl.returncode, 0, f'aarch64 port-link build failed:\n{res_pl.stderr}')

        # Verify ELF64 little-endian aarch64 (e_machine == 183) on both static binaries.
        for bin_path in (gpsd_unit, pl_unit):
            hdr = bin_path.read_bytes()[:20]
            self.assertEqual(hdr[:4], b'\x7fELF', f'{bin_path.name} is not ELF')
            self.assertEqual(hdr[4], 2, f'{bin_path.name} is not ELF64')
            e_machine = struct.unpack_from('<H', hdr, 18)[0]
            self.assertEqual(e_machine, 183, f'{bin_path.name} is not aarch64 (e_machine={e_machine})')


if __name__ == '__main__':
    unittest.main()
