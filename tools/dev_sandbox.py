#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Hardware-free local multi-service development sandbox for W1700K SDR (T1-12).

Launches a self-contained local multi-service environment on loopback (`127.0.0.1`
only by default) using real host-built daemons wired behind `w1700k-hubd`'s
single-origin `/svc/<id>/` reverse proxy, temporary `/work/captures` storage,
synthetic RF/GNSS/BLE feeds (zero private data), and mock service lifecycle
wrappers enforcing single-radio mutual exclusion:

  - w1700k-hubd         (Control Hub SPA + /svc/<id>/ reverse proxy + /api/captures)
  - w1700k-radard       (--demo coherent micro-Doppler CSI radar SPA)
  - w1700k-ddcd         (--synth-tone-hz 4-VFO narrowband DDC & rtl_tcp SPA)
  - w1700k-meshd        (1-node standalone or --mesh-nodes 2+ paired cluster)
  - w1700k-sigwatchd    (synthetic 802.11 PCAPng Open/WPA2/WPA3/PMF + passive BLE PTY)
  - w1700k-esb-videod   (synthetic ESB 4:2:0 JPEG stream over unix:// socket)
  - w1700k-gpsd         (synthetic AG3352Q PTY NMEA/RTCM3 at 37.0, -122.0; or mock HTTP)

Examples:
    uv run tools/dev_sandbox.py                        # interactive on http://127.0.0.1:8080/
    uv run tools/dev_sandbox.py --build                # auto-build missing host daemons first
    uv run tools/dev_sandbox.py --mesh-nodes 2         # paired 2-node local mesh cluster
    uv run tools/dev_sandbox.py --smoke --json         # CI end-to-end smoke check & teardown
"""
from __future__ import annotations

import argparse
import http.client
import http.server
import ipaddress
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

try:
    import pty
    import termios
    HAS_PTY = True
except ImportError:
    HAS_PTY = False

ROOT = Path(__file__).resolve().parents[1]

# Required host-built daemons and their per-service host build scripts.
REQUIRED_DAEMONS: dict[str, tuple[Path, Path]] = {
    'hub': (
        ROOT / 'services/hub/build/host/w1700k-hubd',
        ROOT / 'services/hub/build.py',
    ),
    'radar': (
        ROOT / 'services/radar/build/host/w1700k-radard',
        ROOT / 'services/radar/build.py',
    ),
    'ddc': (
        ROOT / 'services/ddc/build/host/w1700k-ddcd',
        ROOT / 'services/ddc/build.py',
    ),
    'mesh': (
        ROOT / 'services/mesh/build/host/w1700k-meshd',
        ROOT / 'services/mesh/build.py',
    ),
    'sigwatch': (
        ROOT / 'services/sigwatch/build/host/w1700k-sigwatchd',
        ROOT / 'services/sigwatch/build.py',
    ),
    'esb-video': (
        ROOT / 'services/esb-video/build/host/w1700k-esb-videod',
        ROOT / 'services/esb-video/build.py',
    ),
}

OPTIONAL_DAEMONS: dict[str, tuple[Path, Path]] = {
    'gps': (
        ROOT / 'services/gps/build/host/w1700k-gpsd',
        ROOT / 'services/gps/build.py',
    ),
}

# Service taxonomy matching services/manifest.json (RX-only default suite).
ALL_SERVICES: tuple[str, ...] = (
    'sniffer',
    'sigwatch',
    'gpsview',
    'spectrum',
    'radar',
    'elrs',
    'esb',
    'esb-video',
    'droneid',
    'ddc',
    'sdr',
)

RADIO_OWNERS: tuple[str, ...] = (
    'sniffer',
    'spectrum',
    'radar',
    'elrs',
    'esb',
    'droneid',
    'ddc',
    'sdr',
)

COMPANION_PARENTS: dict[str, str] = {
    'sigwatch': 'sniffer',
    'esb-video': 'esb',
}

# Synthetic coordinates (zero private data).
SYNTH_LAT = 37.0
SYNTH_LON = -122.0
SYNTH_ALT_M = 42.0


# ---------------------------------------------------------------------------
# Port & HTTP helpers
# ---------------------------------------------------------------------------

def allocate_free_tcp_ports(count: int, host: str = '127.0.0.1') -> list[int]:
    """Allocate `count` distinct free TCP ports on `host` by holding sockets briefly."""
    socks: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind((host, 0))
            socks.append(s)
            ports.append(s.getsockname()[1])
        return ports
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass


def allocate_free_udp_ports(count: int, host: str = '127.0.0.1') -> list[int]:
    """Allocate `count` distinct free UDP ports on `host`."""
    socks: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((host, 0))
            socks.append(s)
            ports.append(s.getsockname()[1])
        return ports
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass


def http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    body: bytes | dict[str, Any] | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    """Perform a simple stdlib HTTP/1.1 request against loopback."""
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        headers: dict[str, str] = {}
        payload: bytes | None = None
        if isinstance(body, dict):
            payload = json.dumps(body).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        elif body is not None:
            payload = body
            headers['Content-Type'] = 'application/json'
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def wait_for_port_file(path: Path, proc: subprocess.Popen[Any], name: str, timeout: float = 8.0) -> int:
    """Wait for a daemon's --port-file to appear with a positive port number."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f'{name} exited early (rc={proc.returncode}) before writing {path}')
        if path.is_file():
            txt = path.read_text(encoding='utf-8', errors='replace').strip()
            if txt.isdigit() and int(txt) > 0:
                return int(txt)
        time.sleep(0.025)
    raise TimeoutError(f'Timed out waiting for {name} port file {path}')


def wait_for_http_ready(
    host: str,
    port: int,
    path: str,
    proc: subprocess.Popen[Any],
    name: str,
    timeout: float = 8.0,
) -> None:
    """Wait until an HTTP daemon answers 200 on `path`."""
    deadline = time.monotonic() + timeout
    last_err: str | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f'{name} exited early (rc={proc.returncode}) while waiting for HTTP {path}')
        try:
            code, _, _ = http_request(host, port, 'GET', path, timeout=1.5)
            if code == 200:
                return
            last_err = f'HTTP {code}'
        except OSError as exc:
            last_err = str(exc)
        time.sleep(0.04)
    raise TimeoutError(f'Timed out waiting for {name} on {host}:{port}{path} ({last_err})')


# ---------------------------------------------------------------------------
# Synthetic packet & telemetry builders (100% synthetic, zero private data)
# ---------------------------------------------------------------------------

def _ppi_header(freq_mhz: int, rssi_dbm: int, lat: float | None = None, lon: float | None = None) -> bytes:
    common = struct.pack('<HHQHHHHBBbB', 2, 20, 0, 1, 12, freq_mhz, 0x00C0, 0, 0, rssi_dbm, 0x80)
    gps = b''
    if lat is not None and lon is not None:
        lat_f = int(round(lat * 1e7)) + 1800000000
        lon_f = int(round(lon * 1e7)) + 1800000000
        gbody = struct.pack('<BBHIIII', 2, 0, 20, 0x0007, 0x0002, lat_f, lon_f)
        gps = struct.pack('<HH', 30002, len(gbody)) + gbody
    total = 8 + len(common) + len(gps)
    return struct.pack('<BBHI', 0, 0, total, 105) + common + gps


def _pcapng_block(btype: int, body: bytes) -> bytes:
    pad = (-len(body)) & 3
    blen = 12 + len(body) + pad
    return struct.pack('<II', btype, blen) + body + (b'\x00' * pad) + struct.pack('<I', blen)


def _pcapng_preamble(linktype: int = 192) -> bytes:
    shb = _pcapng_block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
    idb = _pcapng_block(0x00000001, struct.pack('<HHI', linktype, 0, 262144))
    return shb + idb


def _pcapng_epb(pkt_bytes: bytes) -> bytes:
    body = struct.pack('<IIIII', 0, 0, 0, len(pkt_bytes), len(pkt_bytes)) + pkt_bytes
    return _pcapng_block(0x00000006, body)


def _build_rsn_ie(group_ciph: int, pw_types: list[int], akm_types: list[int], rsn_caps: int = 0) -> bytes:
    body = bytearray(struct.pack('<H', 1))
    body += bytes([0x00, 0x0F, 0xAC, group_ciph])
    body += struct.pack('<H', len(pw_types))
    for pw in pw_types:
        body += bytes([0x00, 0x0F, 0xAC, pw])
    body += struct.pack('<H', len(akm_types))
    for akm in akm_types:
        body += bytes([0x00, 0x0F, 0xAC, akm])
    body += struct.pack('<H', rsn_caps)
    return bytes([48, len(body)]) + bytes(body)


def _build_wifi_beacon(
    bssid: bytes,
    ssid: str,
    seq: int = 1,
    tsf_us: int = 10_000_000,
    beacon_int: int = 100,
    cap_info: int = 0x0411,
    extra_ies: bytes = b'',
) -> bytes:
    fc = 0x08 << 4  # Management Beacon
    hdr = struct.pack('<HH6s6s6sH', fc, 0, b'\xff' * 6, bssid, bssid, (seq & 0x0FFF) << 4)
    fixed = struct.pack('<QHH', tsf_us, beacon_int, cap_info)
    sb = ssid.encode('ascii')
    ies = bytes([0, len(sb)]) + sb + extra_ies
    return hdr + fixed + ies + b'\x00\x00\x00\x00'


def _build_wifi_probe_req(sa: bytes, ssid: str, seq: int = 1) -> bytes:
    fc = 0x04 << 4  # Management Probe Request
    hdr = struct.pack('<HH6s6s6sH', fc, 0, b'\xff' * 6, sa, b'\xff' * 6, (seq & 0x0FFF) << 4)
    sb = ssid.encode('ascii')
    ies = bytes([0, len(sb)]) + sb
    return hdr + ies + b'\x00\x00\x00\x00'


def build_synthetic_wifi_pcapng_blocks(seq: int = 1) -> list[bytes]:
    """Build synthetic 802.11 PCAPng EPBs covering Open, WPA2, WPA3-PMF, Transition, 6G, and Probe."""
    rsn_wpa2 = _build_rsn_ie(4, [4], [2], rsn_caps=0x0000)
    rsn_wpa3_pmf = _build_rsn_ie(4, [4], [8], rsn_caps=0x00C0)       # MFPR + MFPC
    rsn_transition = _build_rsn_ie(4, [4], [2, 8], rsn_caps=0x0080)  # MFPC

    frames = [
        # 2.4 GHz Open AP (ch 1)
        _ppi_header(2412, -56, SYNTH_LAT, SYNTH_LON) + _build_wifi_beacon(
            bytes.fromhex('020000000101'), 'TestAP-Open', seq=seq, cap_info=0x0401,
        ),
        # 2.4 GHz WPA2-PSK CCMP AP (ch 6)
        _ppi_header(2437, -61, SYNTH_LAT, SYNTH_LON) + _build_wifi_beacon(
            bytes.fromhex('020000000102'), 'TestAP-WPA2', seq=seq + 1, cap_info=0x0411, extra_ies=rsn_wpa2,
        ),
        # 5 GHz WPA3-SAE + PMF Required AP (ch 36)
        _ppi_header(5180, -52, SYNTH_LAT, SYNTH_LON) + _build_wifi_beacon(
            bytes.fromhex('020000000103'), 'TestAP-WPA3-PMF', seq=seq + 2, cap_info=0x0411, extra_ies=rsn_wpa3_pmf,
        ),
        # 2.4 GHz WPA2/WPA3-Transition + PMF Capable AP (ch 11)
        _ppi_header(2462, -65, SYNTH_LAT, SYNTH_LON) + _build_wifi_beacon(
            bytes.fromhex('020000000104'), 'TestAP-Transition', seq=seq + 3, cap_info=0x0411, extra_ies=rsn_transition,
        ),
        # 6 GHz WPA3-SAE + PMF Required AP
        _ppi_header(6135, -69, SYNTH_LAT, SYNTH_LON) + _build_wifi_beacon(
            bytes.fromhex('020000000105'), 'TestAP-6G-SAE', seq=seq + 4, cap_info=0x0411, extra_ies=rsn_wpa3_pmf,
        ),
        # Synthetic client probe request
        _ppi_header(2437, -67, SYNTH_LAT, SYNTH_LON) + _build_wifi_probe_req(
            bytes.fromhex('020000000201'), 'TestAP-WPA2', seq=seq + 5,
        ),
    ]
    return [_pcapng_epb(pkt) for pkt in frames]


def _bgapi_evt_legacy(mac_be: bytes, rssi_dbm: int, ad_bytes: bytes, addr_type: int = 0, ch: int = 37) -> bytes:
    mac_le = bytes(reversed(mac_be))
    body = struct.pack('<B6sBBbBB6sB', 0x03, mac_le, addr_type, 0xFF, rssi_dbm, ch, 0, b'\x00' * 6, len(ad_bytes)) + ad_bytes
    return bytes([0xA0 | (len(body) >> 8), len(body) & 0xFF, 0x05, 0x00]) + body


def build_synthetic_ble_events() -> list[bytes]:
    """Synthetic passive BLE advertising events using locally-administered 02:00:00:... MACs."""
    # Device 1: Synthetic BLE environmental beacon ("TestBLE-Sensor")
    name1 = b'TestBLE-Sensor'
    ad1 = bytes([2, 0x01, 0x06, len(name1) + 1, 0x09]) + name1
    # Device 2: Synthetic BLE lab beacon ("TestBLE-Beacon")
    name2 = b'TestBLE-Beacon'
    ad2 = bytes([2, 0x01, 0x06, len(name2) + 1, 0x09]) + name2
    return [
        _bgapi_evt_legacy(bytes.fromhex('020000000301'), -58, ad1, ch=37),
        _bgapi_evt_legacy(bytes.fromhex('020000000302'), -66, ad2, ch=38),
    ]


def build_synthetic_esb_video_pcap(base_ts: float = 2000.0) -> bytes:
    """Build a valid classic LE PCAP (DLT_USER0=147) with one complete 480x272 ESB 4:2:0 JPEG frame."""
    # 30 neutral 4:2:0 MCUs (120 bytes per row) x 17 rows = 480x272
    row = bytes([0x28, 0xA2, 0x8A, 0x00]) * 30
    scan = bytearray([0x5A, 0x5A, 0x5A, 0x5A, 0x45, 0xBA, 0x00, 0xFF, 0xF0, 0xC3])
    for r in range(17):
        if r > 0:
            scan += bytes([0xFF, 0xD0 + ((r - 1) % 8)])
        scan += row
    scan += bytes([0xFF, 0xD9])

    frames: list[bytes] = []
    total_pkts = (len(scan) + 30) // 31
    for i in range(total_pkts):
        chunk = bytearray(31)
        part = scan[i * 31:(i + 1) * 31]
        chunk[:len(part)] = part
        ch = 20 + (i % 5)
        pipe = 0xCC + (i & 3)
        # Synthetic 5-byte locally-administered ESB address 02:00:00:00:cc..cf
        hdr = bytes([
            0x01, ch, 0x05, 0x33, 0x00, 0xBA, 0xA1, 0x02,
            0x12, 0x34, 0x20, 0x00,
            0x02, 0x00, 0x00, 0x00, pipe, 0x00,
        ])
        frames.append(hdr + bytes([1 + (i % 254)]) + bytes(chunk))

    # Audio slot marker + trailing flush frame so EOI clears the 35 ms reorder window immediately
    aud_hdr = bytes([
        0x01, 20, 0x05, 0x33, 0x00, 0xBA, 0xA1, 0x02,
        0x12, 0x34, 0x20, 0x00,
        0x02, 0x00, 0x00, 0x00, 0xCC, 0x00,
    ])
    frames.append(aud_hdr + bytes([100, 0xA5, 0xA5, 0xA5, 0xA5]) + bytes(27))

    out = bytearray(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 147))
    step_s = 0.0005
    for idx, frame in enumerate(frames):
        ts = base_ts + idx * step_s
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        out += struct.pack('<IIII', sec, usec, len(frame), len(frame))
        out += frame

    # Trailing timestamp +1.0s to flush EOI cleanly
    tail = aud_hdr + bytes([200, 0xA5, 0xA5, 0xA5, 0xA5]) + bytes(27)
    out += struct.pack('<IIII', int(base_ts) + 1, 0, len(tail), len(tail)) + tail
    return bytes(out)


def _nmea(body: str) -> bytes:
    cs = 0
    for b in body.encode('ascii'):
        cs ^= b
    return f'${body}*{cs:02X}\r\n'.encode('ascii')


def _rtcm3_frame(msg_type: int, extra_payload: bytes = b'\x11\x22\x33\x44\x55\x66') -> bytes:
    head = bytes([(msg_type >> 4) & 0xFF, ((msg_type & 0x0F) << 4) | 0x00])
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


def build_synthetic_nmea_burst() -> bytes:
    """Synthetic AG3352Q NMEA 4.11 + RTCM3 1074 burst strictly at 37.0 N, 122.0 W."""
    return (
        _nmea('GNGGA,120000.000,3700.0000,N,12200.0000,W,2,10,0.85,42.0,M,-29.5,M,,')
        + _nmea('GNRMC,120000.000,A,3700.0000,N,12200.0000,W,0.10,90.0,061226,,,D,V')
        + _nmea('GNGSA,A,3,03,14,22,27,,,,,,,,,,1.40,0.85,1.12,1')
        + _nmea('GPGSV,1,1,04,03,65,120,44,14,45,210,40,22,30,300,36,27,50,045,42,1')
        + _nmea('GNGST,120000.000,0.80,1.10,0.75,45.0,0.70,0.60,1.25')
        + _nmea('GNEPE,0.90,1.40')
        + _rtcm3_frame(1074)
    )


# ---------------------------------------------------------------------------
# Background Synthetic Feed Servers (loopback TCP, Unix socket, POSIX PTY)
# ---------------------------------------------------------------------------

class MockSnifferPcapngServer:
    """Loopback TCP server streaming synthetic 802.11 PCAPng beacons & probes."""

    def __init__(self, host: str = '127.0.0.1') -> None:
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((host, 0))
        self.srv.listen(16)
        self.srv.settimeout(0.2)
        self.port: int = self.srv.getsockname()[1]
        self.stop_ev = threading.Event()
        self.thread = threading.Thread(target=self._accept_loop, name='mock-sniffer', daemon=True)
        self.thread.start()

    def _accept_loop(self) -> None:
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._serve_client, args=(conn,), daemon=True)
            t.start()

    def _serve_client(self, conn: socket.socket) -> None:
        try:
            conn.sendall(_pcapng_preamble(192))
            seq = 1
            while not self.stop_ev.is_set():
                for blk in build_synthetic_wifi_pcapng_blocks(seq=seq):
                    conn.sendall(blk)
                seq = (seq + 10) & 0x0FFF
                if self.stop_ev.wait(0.8):
                    break
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop_ev.set()
        try:
            self.srv.close()
        except OSError:
            pass
        self.thread.join(timeout=2.0)


class MockEsbStreamServer:
    """Streams synthetic ESB 4:2:0 JPEG PCAP over a Unix socket and loopback TCP."""

    def __init__(self, sock_path: Path, host: str = '127.0.0.1') -> None:
        self.sock_path = sock_path
        self.stop_ev = threading.Event()
        self.pcap_blob = build_synthetic_esb_video_pcap(base_ts=2000.0)
        self._frame_counter = 0

        if sock_path.exists():
            sock_path.unlink()
        self.unix_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.unix_srv.bind(str(sock_path))
        self.unix_srv.listen(8)
        self.unix_srv.settimeout(0.2)

        self.tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp_srv.bind((host, 0))
        self.tcp_srv.listen(8)
        self.tcp_srv.settimeout(0.2)
        self.tcp_port: int = self.tcp_srv.getsockname()[1]

        self.unix_thr = threading.Thread(
            target=self._accept_loop, args=(self.unix_srv,), name='mock-esb-unix', daemon=True,
        )
        self.tcp_thr = threading.Thread(
            target=self._accept_loop, args=(self.tcp_srv,), name='mock-esb-tcp', daemon=True,
        )
        self.unix_thr.start()
        self.tcp_thr.start()

    def _accept_loop(self, srv: socket.socket) -> None:
        while not self.stop_ev.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._serve_client, args=(conn,), daemon=True)
            t.start()

    def _serve_client(self, conn: socket.socket) -> None:
        try:
            # Send full header + first complete video frame immediately.
            conn.sendall(self.pcap_blob)
            # Periodically emit refreshed video frames (without repeating the 24-byte PCAP header).
            ts_base = 2003.0
            while not self.stop_ev.wait(1.5):
                nxt = build_synthetic_esb_video_pcap(base_ts=ts_base)
                conn.sendall(nxt[24:])
                ts_base += 2.0
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop_ev.set()
        for srv in (self.unix_srv, self.tcp_srv):
            try:
                srv.close()
            except OSError:
                pass
        self.unix_thr.join(timeout=2.0)
        self.tcp_thr.join(timeout=2.0)
        try:
            self.sock_path.unlink(missing_ok=True)
        except OSError:
            pass


class MockBgapiPty:
    """Synthetic EFR32MG21 BGAPI v6.2.0 passive BLE responder over a POSIX PTY."""

    def __init__(self) -> None:
        if not HAS_PTY:
            raise RuntimeError('POSIX PTY unavailable on this platform')
        self.master_fd, self.slave_fd = pty.openpty()
        for fd in (self.master_fd, self.slave_fd):
            attrs = termios.tcgetattr(fd)
            attrs[0] = 0
            attrs[1] = 0
            attrs[3] = 0
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
        self.slave_path = os.ttyname(self.slave_fd)
        self.stop_ev = threading.Event()
        self.events = build_synthetic_ble_events()
        self.thread = threading.Thread(target=self._run, name='mock-bgapi', daemon=True)
        self.thread.start()

    def _read_exact(self, n: int) -> bytes | None:
        buf = bytearray()
        while len(buf) < n and not self.stop_ev.is_set():
            r, _, _ = select.select([self.master_fd], [], [], 0.1)
            if not r:
                continue
            try:
                chunk = os.read(self.master_fd, n - len(buf))
            except OSError:
                return None
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf) if len(buf) == n else None

    def _send_resp(self, cls: int, cmd: int, payload: bytes) -> None:
        hdr = bytes([0x20 | (len(payload) >> 8), len(payload) & 0xFF, cls, cmd])
        os.write(self.master_fd, hdr + payload)

    def _run(self) -> None:
        started = False
        last_emit = 0.0
        while not self.stop_ev.is_set():
            r, _, _ = select.select([self.master_fd], [], [], 0.2)
            if r:
                hdr = self._read_exact(4)
                if not hdr:
                    break
                plen = ((hdr[0] & 7) << 8) | hdr[1]
                cls, cmd = hdr[2], hdr[3]
                body = self._read_exact(plen) if plen else b''
                if body is None:
                    break
                try:
                    if (cls, cmd) == (0x01, 0x00):  # system_hello
                        self._send_resp(cls, cmd, b'\x00\x00')
                    elif (cls, cmd) == (0x01, 0x1B):  # system_get_version
                        self._send_resp(cls, cmd, struct.pack('<HHHHHII', 0, 6, 2, 0, 212, 0, 0x1234))
                    elif (cls, cmd) in ((0x05, 0x05), (0x05, 0x06)):  # scanner_stop / set_params
                        self._send_resp(cls, cmd, b'\x00\x00')
                    elif (cls, cmd) == (0x05, 0x03):  # scanner_start
                        self._send_resp(cls, cmd, b'\x00\x00')
                        started = True
                        for ev in self.events:
                            os.write(self.master_fd, ev)
                        last_emit = time.monotonic()
                except OSError:
                    break
            if started and (time.monotonic() - last_emit) >= 1.5:
                try:
                    for ev in self.events:
                        os.write(self.master_fd, ev)
                    last_emit = time.monotonic()
                except OSError:
                    break

    def close(self) -> None:
        self.stop_ev.set()
        self.thread.join(timeout=2.0)
        for fd in (self.master_fd, self.slave_fd):
            try:
                os.close(fd)
            except OSError:
                pass


class MockGnssPty:
    """Synthetic AG3352Q NMEA/RTCM3/$PAIR emulator over a POSIX PTY for real w1700k-gpsd."""

    def __init__(self) -> None:
        if not HAS_PTY:
            raise RuntimeError('POSIX PTY unavailable on this platform')
        self.master_fd, self.slave_fd = pty.openpty()
        for fd in (self.master_fd, self.slave_fd):
            attrs = termios.tcgetattr(fd)
            attrs[0] = 0
            attrs[1] = 0
            attrs[3] = 0
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
        self.slave_path = os.ttyname(self.slave_fd)
        self.stop_ev = threading.Event()
        self._pair_buf = ''
        self.thread = threading.Thread(target=self._run, name='mock-gnss-pty', daemon=True)
        self.thread.start()

    def _ack_pair_commands(self, chunk: bytes) -> None:
        self._pair_buf += chunk.decode('ascii', errors='ignore')
        if len(self._pair_buf) > 16384:
            self._pair_buf = self._pair_buf[-4096:]
        while '\n' in self._pair_buf or '\r' in self._pair_buf:
            idx_n = self._pair_buf.find('\n')
            idx_r = self._pair_buf.find('\r')
            cut = min(i for i in (idx_n, idx_r) if i != -1)
            line = self._pair_buf[:cut].strip()
            self._pair_buf = self._pair_buf[cut + 1:]
            if line.startswith('$PAIR') and '*' in line:
                body = line[1:line.index('*')]
                cmd_str = body[4:].split(',')[0]
                if cmd_str.isdigit():
                    cmd_id = int(cmd_str)
                    os.write(self.master_fd, _nmea(f'PAIR001,{cmd_id},0'))
                    if cmd_id == 21:
                        os.write(self.master_fd, _nmea('PAIR021,AG3352Q_SANDBOX_SIM,S,N,0,0,0'))
                    elif cmd_id == 411:
                        os.write(self.master_fd, _nmea('PAIR411,1'))
                    elif cmd_id == 401:
                        os.write(self.master_fd, _nmea('PAIR401,2'))
                    elif cmd_id == 433:
                        os.write(self.master_fd, _nmea('PAIR433,-1'))
                    elif cmd_id == 435:
                        os.write(self.master_fd, _nmea('PAIR435,0'))
                    elif cmd_id == 437:
                        os.write(self.master_fd, _nmea('PAIR437,0'))
                    elif cmd_id == 51:
                        os.write(self.master_fd, _nmea('PAIR051,1000'))
                    elif cmd_id == 75:
                        os.write(self.master_fd, _nmea('PAIR075,1'))

    def _run(self) -> None:
        burst = build_synthetic_nmea_burst()
        last_tx = 0.0
        while not self.stop_ev.is_set():
            try:
                r, _, _ = select.select([self.master_fd], [], [], 0.1)
                if r:
                    chunk = os.read(self.master_fd, 4096)
                    if chunk:
                        self._ack_pair_commands(chunk)
                now = time.monotonic()
                if now - last_tx >= 0.8:
                    os.write(self.master_fd, burst)
                    last_tx = now
            except OSError:
                break

    def close(self) -> None:
        self.stop_ev.set()
        self.thread.join(timeout=2.0)
        for fd in (self.master_fd, self.slave_fd):
            try:
                os.close(fd)
            except OSError:
                pass


class MockGnssHttpServer:
    """Fallback synthetic GNSS HTTP & RTCM3 endpoint (used if --mock-gps or no w1700k-gpsd)."""

    def __init__(self, host: str = '127.0.0.1') -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                if self.path.startswith('/api/status'):
                    payload = json.dumps({
                        'state': 'fix',
                        'mode': 'waas',
                        'synthetic': True,
                        'fix': {
                            'valid': True,
                            'dims': 3,
                            'lat': SYNTH_LAT,
                            'lon': SYNTH_LON,
                            'alt_msl': SYNTH_ALT_M,
                            'have_alt': True,
                            'sats_used': 10,
                            'hdop': 0.85,
                            'utc_date': '2026-12-06',
                            'utc_time': '12:00:00',
                        },
                    }).encode('utf-8')
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                html = (
                    '<!doctype html><html><head><title>W1700K Sandbox GNSS Mock</title></head>'
                    '<body><h1>W1700K Sandbox GNSS Mock (37.0, -122.0)</h1></body></html>'
                ).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(html)))
                self.end_headers()
                self.wfile.write(html)

        self.httpd = http.server.ThreadingHTTPServer((host, 0), Handler)
        self.http_port: int = self.httpd.server_address[1]
        self.http_thr = threading.Thread(target=self.httpd.serve_forever, name='mock-gnss-http', daemon=True)
        self.http_thr.start()

        # Synthetic RTCM3 TCP stream for Hub /api/captures
        self.stop_ev = threading.Event()
        self.rtcm_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.rtcm_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.rtcm_srv.bind((host, 0))
        self.rtcm_srv.listen(8)
        self.rtcm_srv.settimeout(0.2)
        self.raw_port: int = self.rtcm_srv.getsockname()[1]
        self.rtcm_thr = threading.Thread(target=self._rtcm_loop, name='mock-gnss-rtcm', daemon=True)
        self.rtcm_thr.start()

    def _serve_rtcm_client(self, conn: socket.socket, pkt: bytes) -> None:
        try:
            conn.sendall(pkt)
            while not self.stop_ev.wait(1.0):
                conn.sendall(pkt)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _rtcm_loop(self) -> None:
        pkt = _rtcm3_frame(1074)
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.rtcm_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._serve_rtcm_client, args=(conn, pkt), daemon=True)
            t.start()

    def close(self) -> None:
        self.stop_ev.set()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.http_thr.join(timeout=2.0)
        try:
            self.rtcm_srv.close()
        except OSError:
            pass
        self.rtcm_thr.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Mock Service Lifecycle Wrappers (with strict single-radio mutual exclusion)
# ---------------------------------------------------------------------------

_WRAPPER_HELPER_CODE = '''#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Sandbox mock service lifecycle controller enforcing single-radio mutual exclusion."""
import fcntl
import json
import os
from pathlib import Path
import sys
import time

RADIO_OWNERS = ('sniffer', 'spectrum', 'radar', 'elrs', 'esb', 'droneid', 'ddc', 'sdr')
COMPANION_PARENTS = {'sigwatch': 'sniffer', 'esb-video': 'esb'}
ALL_SERVICES = (
    'sniffer', 'sigwatch', 'gpsview', 'spectrum', 'radar',
    'elrs', 'esb', 'esb-video', 'droneid', 'ddc', 'sdr',
)


def atomic_write_json(path: Path, data: dict) -> None:
    tmp = path.with_suffix(path.suffix + f'.{os.getpid()}.tmp')
    tmp.write_text(json.dumps(data, indent=2) + '\\n', encoding='utf-8')
    os.replace(tmp, path)


def read_owner(state_file: Path) -> str | None:
    if not state_file.is_file():
        return None
    try:
        data = json.loads(state_file.read_text(encoding='utf-8'))
        sess = data.get('session')
        return sess if isinstance(sess, str) and sess else None
    except Exception:
        return None


def write_radio_state(state_file: Path, session: str | None) -> None:
    state = {
        'sandbox': True,
        'loaded': True,
        'session': session,
        'band': 0,
        'rate_msps': 160 if session in ('sniffer', 'esb', 'elrs') else 80,
        'lo_hz': 2442000000,
        'synth_locked': [True, True, True],
        'updated_s': int(time.time()),
    }
    atomic_write_json(state_file, state)


def set_service_state(root: Path, svc: str, active: bool) -> None:
    rdir = root / f'run-{svc}'
    rdir.mkdir(parents=True, exist_ok=True)
    hold = rdir / 'hold'
    wanted = rdir / 'wanted'
    mock_status = rdir / 'mock-status.json'
    if active:
        hold.unlink(missing_ok=True)
        wanted.write_text(f'{int(time.time())}\\n', encoding='utf-8')
        atomic_write_json(mock_status, {
            'service': svc,
            'state': 'running',
            'radio_owner': svc in RADIO_OWNERS,
            'sandbox': True,
        })
    else:
        wanted.unlink(missing_ok=True)
        hold.write_text('stopped\\n', encoding='utf-8')
        mock_status.unlink(missing_ok=True)


def main() -> int:
    if len(sys.argv) < 4:
        print('usage: _ctl.py <run_root> <service> <start|stop|status>', file=sys.stderr)
        return 2
    root = Path(sys.argv[1])
    svc = sys.argv[2]
    cmd = sys.argv[3]
    if svc not in ALL_SERVICES:
        print(f'unknown service: {svc}', file=sys.stderr)
        return 2

    lock_path = root / '.radio.lock'
    state_file = root / 'w1700k-state.json'
    action_log = root / 'actions.log'

    with open(lock_path, 'a+', encoding='utf-8') as lock_f:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        if cmd == 'start':
            if svc in RADIO_OWNERS:
                for other in RADIO_OWNERS:
                    if other != svc:
                        set_service_state(root, other, False)
                set_service_state(root, svc, True)
                write_radio_state(state_file, svc)
            elif svc in COMPANION_PARENTS:
                parent = COMPANION_PARENTS[svc]
                cur_owner = read_owner(state_file)
                if cur_owner != parent:
                    for other in RADIO_OWNERS:
                        if other != parent:
                            set_service_state(root, other, False)
                    set_service_state(root, parent, True)
                    write_radio_state(state_file, parent)
                set_service_state(root, svc, True)
            else:
                set_service_state(root, svc, True)
            with open(action_log, 'a', encoding='utf-8') as lf:
                lf.write(f'{svc}:start\\n')
            print(f'started {svc}')
            return 0

        if cmd == 'stop':
            set_service_state(root, svc, False)
            if svc in RADIO_OWNERS and read_owner(state_file) == svc:
                write_radio_state(state_file, None)
            with open(action_log, 'a', encoding='utf-8') as lf:
                lf.write(f'{svc}:stop\\n')
            print(f'stopped {svc}')
            return 0

        if cmd == 'status':
            rdir = root / f'run-{svc}'
            wanted = (rdir / 'wanted').is_file()
            held = (rdir / 'hold').is_file()
            active = wanted and not held
            payload = {
                'service': svc,
                'state': 'running' if active else 'stopped',
                'wanted': wanted,
                'held': held,
                'radio_owner': svc in RADIO_OWNERS,
                'active_radio_owner': read_owner(state_file),
            }
            print(json.dumps(payload))
            return 0 if active else 1

        print(f'unsupported action: {cmd}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
'''


def create_mock_service_wrappers(run_dir: Path) -> tuple[dict[str, Path], dict[str, Path], Path, Path]:
    """Generate per-service mock wrapper executables plus GPS & EFR32 hardware toggle scripts."""
    bin_dir = run_dir / 'bin'
    bin_dir.mkdir(parents=True, exist_ok=True)
    ctl_py = bin_dir / '_ctl.py'
    ctl_py.write_text(_WRAPPER_HELPER_CODE, encoding='utf-8')
    ctl_py.chmod(0o755)

    scripts: dict[str, Path] = {}
    run_dirs: dict[str, Path] = {}
    py = sys.executable

    for svc in ALL_SERVICES:
        rdir = run_dir / f'run-{svc}'
        rdir.mkdir(parents=True, exist_ok=True)
        run_dirs[svc] = rdir

        # Initial default state: sniffer holds the radio; companions & gpsview are active.
        if svc in ('sniffer', 'sigwatch', 'gpsview', 'esb-video'):
            (rdir / 'wanted').write_text('sandbox\n', encoding='utf-8')
            (rdir / 'hold').unlink(missing_ok=True)
        else:
            (rdir / 'hold').write_text('stopped\n', encoding='utf-8')
            (rdir / 'wanted').unlink(missing_ok=True)

        sc = bin_dir / f'w1700k-{svc}'
        sc.write_text(
            f'#!{py}\n'
            'import os, sys\n'
            f'os.execv({py!r}, [{py!r}, {str(ctl_py)!r}, {str(run_dir)!r}, {svc!r}, *sys.argv[1:]])\n',
            encoding='utf-8',
        )
        sc.chmod(0o755)
        scripts[svc] = sc

    # Synthetic initial radio state (sniffer owns radio)
    state_file = run_dir / 'w1700k-state.json'
    state_file.write_text(
        json.dumps({
            'sandbox': True,
            'loaded': True,
            'session': 'sniffer',
            'band': 0,
            'rate_msps': 160,
            'lo_hz': 2442000000,
            'synth_locked': [True, True, True],
            'updated_s': int(time.time()),
        }, indent=2) + '\n',
        encoding='utf-8',
    )

    # Synthetic passive ESB HID status for SigWatch T1-15 audit fusion
    (run_dirs['esb'] / 'status.json').write_text(
        json.dumps({
            'state': 'idle',
            'sandbox': True,
            'hid_audit': {
                'hid_devices': 1,
                'unencrypted_devices': 1,
                'mousejack_exposed': 1,
                'devices': [
                    {
                        'addr': '02:00:00:00:04:01',
                        'vendor': 'Synthetic HID Test',
                        'encrypted': False,
                        'mousejack_exposed': True,
                    }
                ],
            },
        }, indent=2) + '\n',
        encoding='utf-8',
    )

    # Mock w1700k-gps hardware toggle script
    gps_state = run_dir / 'gps-hw.json'
    gps_state.write_text(json.dumps({'gps': 'on', 'start': 'on', 'port': 'on'}), encoding='utf-8')
    gps_script = bin_dir / 'w1700k-gps'
    gps_script.write_text(
        f'#!{py}\n'
        'import json, sys\n'
        f'from pathlib import Path\n'
        f'sf = Path({str(gps_state)!r})\n'
        'st = json.loads(sf.read_text(encoding="utf-8"))\n'
        'cmd = sys.argv[1] if len(sys.argv) > 1 else "status"\n'
        'keep = "--keep" in sys.argv[2:]\n'
        'if cmd == "status":\n'
        '    print(f"gps={st[\'gps\']}\\nstart={st[\'start\']}\\nport={st[\'port\']}")\n'
        'elif cmd == "on":\n'
        '    st["gps"] = "on"; st["port"] = "on"\n'
        '    if keep: st["start"] = "on"\n'
        '    sf.write_text(json.dumps(st), encoding="utf-8")\n'
        '    print(f"gps={st[\'gps\']}\\nstart={st[\'start\']}")\n'
        'elif cmd == "off":\n'
        '    st["gps"] = "off"; st["port"] = "off"\n'
        '    if keep: st["start"] = "off"\n'
        '    sf.write_text(json.dumps(st), encoding="utf-8")\n'
        '    print(f"gps={st[\'gps\']}\\nstart={st[\'start\']}")\n'
        'else:\n'
        '    sys.exit(2)\n',
        encoding='utf-8',
    )
    gps_script.chmod(0o755)

    # Mock w1700k-efr32 hardware toggle script
    efr32_state = run_dir / 'efr32-hw.json'
    efr32_state.write_text(json.dumps({'efr32': 'on', 'start': 'on', 'port': 'on'}), encoding='utf-8')
    efr32_script = bin_dir / 'w1700k-efr32'
    efr32_script.write_text(
        f'#!{py}\n'
        'import json, sys\n'
        'from pathlib import Path\n'
        f'sf = Path({str(efr32_state)!r})\n'
        'st = json.loads(sf.read_text(encoding="utf-8"))\n'
        'cmd = sys.argv[1] if len(sys.argv) > 1 else "status"\n'
        'keep = "--keep" in sys.argv[2:]\n'
        'if cmd == "status":\n'
        '    print(f"efr32={st[\'efr32\']}\\nstart={st[\'start\']}\\nport={st[\'port\']}")\n'
        'elif cmd == "on":\n'
        '    st["efr32"] = "on"; st["port"] = "on"\n'
        '    if keep: st["start"] = "on"\n'
        '    sf.write_text(json.dumps(st), encoding="utf-8")\n'
        '    print(f"efr32={st[\'efr32\']}\\nstart={st[\'start\']}")\n'
        'elif cmd == "off":\n'
        '    st["efr32"] = "off"; st["port"] = "off"\n'
        '    if keep: st["start"] = "off"\n'
        '    sf.write_text(json.dumps(st), encoding="utf-8")\n'
        '    print(f"efr32={st[\'efr32\']}\\nstart={st[\'start\']}")\n'
        'else:\n'
        '    sys.exit(2)\n',
        encoding='utf-8',
    )
    efr32_script.chmod(0o755)

    return scripts, run_dirs, gps_script, efr32_script


# ---------------------------------------------------------------------------
# Host binary verification & optional auto-build
# ---------------------------------------------------------------------------

def ensure_host_binaries(auto_build: bool = False, include_gps: bool = True) -> dict[str, Path]:
    """Verify required host binaries exist (building them if `auto_build` is True)."""
    missing_req: list[tuple[str, Path, Path]] = []
    for name, (bin_path, build_script) in REQUIRED_DAEMONS.items():
        if not bin_path.is_file():
            missing_req.append((name, bin_path, build_script))

    if missing_req:
        if not auto_build:
            lines = ['Missing required host-built daemon binaries:']
            for name, bin_path, build_script in missing_req:
                rel_bin = bin_path.relative_to(ROOT)
                rel_build = build_script.relative_to(ROOT)
                lines.append(f'  - {name}: {rel_bin}  (build with: uv run {rel_build} host)')
            lines.append('Re-run with --build to build all missing host daemons automatically.')
            raise FileNotFoundError('\n'.join(lines))
        for name, bin_path, build_script in missing_req:
            print(f'[sandbox] building host daemon: {name} ...', file=sys.stderr)
            subprocess.run([sys.executable, str(build_script), 'host'], check=True)
            if not bin_path.is_file():
                raise FileNotFoundError(
                    f'Host build script {build_script.relative_to(ROOT)} succeeded but did not produce '
                    f'{bin_path.relative_to(ROOT)}'
                )

    resolved: dict[str, Path] = {name: paths[0] for name, paths in REQUIRED_DAEMONS.items()}

    if include_gps:
        gps_bin, gps_build = OPTIONAL_DAEMONS['gps']
        if not gps_bin.is_file() and auto_build:
            print('[sandbox] building optional host daemon: gps ...', file=sys.stderr)
            res = subprocess.run([sys.executable, str(gps_build), 'host'], check=False)
            if res.returncode == 0 and gps_bin.is_file():
                resolved['gps'] = gps_bin
        elif gps_bin.is_file():
            resolved['gps'] = gps_bin

    return resolved


# ---------------------------------------------------------------------------
# Sandbox Orchestrator
# ---------------------------------------------------------------------------

class DevSandbox:
    """Manages the complete hardware-free local multi-service W1700K sandbox."""

    def __init__(
        self,
        *,
        listen: str = '127.0.0.1',
        hub_port: int = 0,
        mesh_nodes: int = 1,
        synth_tone_hz: float = 5_000_000.0,
        auto_build: bool = False,
        mock_gps: bool = False,
        run_dir: Path | None = None,
        keep_run_dir: bool = False,
    ) -> None:
        # Validate listen IPv4 strictly
        addr = ipaddress.IPv4Address(listen)
        self.listen = str(addr)
        self.hub_requested_port = hub_port
        self.mesh_nodes = mesh_nodes
        self.synth_tone_hz = synth_tone_hz
        self.auto_build = auto_build
        self.mock_gps = mock_gps
        self._external_run_dir = run_dir is not None
        self.keep_run_dir = keep_run_dir or self._external_run_dir
        self.run_dir: Path = run_dir if run_dir is not None else Path(tempfile.mkdtemp(prefix='w1700k-sandbox-'))

        self.procs: list[tuple[str, subprocess.Popen[Any]]] = []
        self.feeds: list[Any] = []
        self.ports: dict[str, int] = {}
        self.mesh_info: list[dict[str, Any]] = []
        self.scripts: dict[str, Path] = {}
        self.run_dirs: dict[str, Path] = {}
        self.captures_dir: Path = self.run_dir / 'work' / 'captures'
        self._closed = False

    def __enter__(self) -> 'DevSandbox':
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _spawn(self, name: str, argv: list[str]) -> subprocess.Popen[Any]:
        """Spawn a child daemon in its own process group (zero shell=True)."""
        log_dir = self.run_dir / 'logs'
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / f'{name}.log'
        log_fh = open(log_path, 'wb')
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
        finally:
            log_fh.close()
        self.procs.append((name, proc))
        return proc

    def start(self) -> dict[str, Any]:
        """Boot all synthetic feeds and real host-built daemons; returns endpoint summary."""
        try:
            return self._start_inner()
        except Exception:
            self.stop()
            raise

    def _start_inner(self) -> dict[str, Any]:
        bins = ensure_host_binaries(auto_build=self.auto_build, include_gps=not self.mock_gps)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.captures_dir.mkdir(parents=True, exist_ok=True)

        self.scripts, self.run_dirs, gps_script, efr32_script = create_mock_service_wrappers(self.run_dir)

        # Synthetic network state for Hub's network pill
        net_state_file = self.run_dir / 'net-state.json'
        net_state_file.write_text(
            json.dumps({
                'hostname': 'w1700k-sandbox',
                'mdns': 'w1700k-sandbox.local',
                'mode': 'sandbox',
                'eth1': {'ip': '127.0.0.1', 'link': True, 'speed_mbps': 1000, 'mtu': 1500, 'mode': 'loopback'},
                'lan3': {'ip': '127.0.0.1', 'link': True, 'speed_mbps': 1000, 'mtu': 1500, 'mode': 'loopback'},
            }, indent=2) + '\n',
            encoding='utf-8',
        )

        # 1. Start background synthetic RF/BLE/ESB feeds
        sniffer_feed = MockSnifferPcapngServer('127.0.0.1')
        self.feeds.append(sniffer_feed)
        self.ports['sniffer'] = sniffer_feed.port

        esb_sock = self.run_dir / 'esb.sock'
        esb_feed = MockEsbStreamServer(esb_sock, '127.0.0.1')
        self.feeds.append(esb_feed)
        self.ports['esb_pcap'] = esb_feed.tcp_port

        ble_pty: MockBgapiPty | None = None
        if HAS_PTY:
            ble_pty = MockBgapiPty()
            self.feeds.append(ble_pty)

        # Allocate distinct free loopback TCP ports for daemons without --port-file
        # (and pre-reserve an ephemeral Hub port when hub_requested_port == 0 so meshd advertises the real Hub port).
        radar_port, sigwatch_port, esbv_port = allocate_free_tcp_ports(3, '127.0.0.1')
        effective_hub_port = (
            self.hub_requested_port
            if self.hub_requested_port > 0
            else allocate_free_tcp_ports(1, self.listen)[0]
        )
        self.ports['radar'] = radar_port
        self.ports['sigwatch'] = sigwatch_port
        self.ports['esb-video'] = esbv_port

        # 2. Start GNSS: real w1700k-gpsd over virtual PTY, or fallback mock HTTP server
        if (not self.mock_gps) and HAS_PTY and 'gps' in bins:
            gnss_pty = MockGnssPty()
            self.feeds.append(gnss_pty)
            gps_raw_port, gps_nmea_port = allocate_free_tcp_ports(2, '127.0.0.1')
            gps_port_file = self.run_dir / 'gps.port'
            gps_proc = self._spawn('gpsd', [
                str(bins['gps']),
                '--listen', '127.0.0.1',
                '--port', '0',
                '--raw-port', str(gps_raw_port),
                '--nmea-port', str(gps_nmea_port),
                '--device', gnss_pty.slave_path,
                '--baud', '921600',
                '--mode', 'waas',
                '--rate-ms', '1000',
                '--status', str(self.run_dirs['gpsview'] / 'status.json'),
                '--port-file', str(gps_port_file),
            ])
            gps_http_port = wait_for_port_file(gps_port_file, gps_proc, 'w1700k-gpsd')
            self.ports['gpsview'] = gps_http_port
            self.ports['gpsview_raw'] = gps_raw_port
            self.ports['gpsview_nmea'] = gps_nmea_port
        else:
            gnss_http = MockGnssHttpServer('127.0.0.1')
            self.feeds.append(gnss_http)
            self.ports['gpsview'] = gnss_http.http_port
            self.ports['gpsview_raw'] = gnss_http.raw_port

        # 3. Start real w1700k-radard --demo
        radar_proc = self._spawn('radard', [
            str(bins['radar']),
            '--listen', '127.0.0.1',
            '--port', str(radar_port),
            '--demo',
            '--status', str(self.run_dirs['radar'] / 'status.json'),
            '--aoa-cal', str(self.run_dir / 'radar-aoa-cal.json'),
        ])

        # 4. Start real w1700k-ddcd --synth-tone-hz
        ddc_port_file = self.run_dir / 'ddc.port'
        ddc_proc = self._spawn('ddcd', [
            str(bins['ddc']),
            '--listen', '127.0.0.1',
            '--http-port', '0',
            '--vfo-base-port', '0',
            '--rtltcp-port', '0',
            '--synth-tone-hz', str(int(self.synth_tone_hz)),
            '--rate', '80',
            '--lo', '2442e6',
            '--decim', '16',
            '--format', 'cs16',
            '--status', str(self.run_dirs['ddc'] / 'status.json'),
            '--port-file', str(ddc_port_file),
        ])

        # 5. Start real w1700k-sigwatchd (synthetic 802.11 PCAPng + passive BLE PTY + ESB HID audit)
        sw_argv = [
            str(bins['sigwatch']),
            '--listen', '127.0.0.1',
            '--port', str(sigwatch_port),
            '--wifi-host', '127.0.0.1',
            '--wifi-port', str(sniffer_feed.port),
            '--no-dfs',
            '--rules', str(self.run_dir / 'sigwatch-rules.jsonl'),
            '--status', str(self.run_dirs['sigwatch'] / 'status.json'),
            '--esb-status', str(self.run_dirs['esb'] / 'status.json'),
        ]
        if ble_pty is not None:
            sw_argv += ['--ble-dev', ble_pty.slave_path, '--ble-baud', '115200']
        else:
            sw_argv += ['--no-ble']
        sw_proc = self._spawn('sigwatchd', sw_argv)

        # 6. Start real w1700k-esb-videod (fed by synthetic ESB unix socket)
        esbv_proc = self._spawn('esb-videod', [
            str(bins['esb-video']),
            '-source', f'unix://{esb_sock}',
            '-listen', f'127.0.0.1:{esbv_port}',
            '-status-file', str(self.run_dirs['esb-video'] / 'status.json'),
        ])

        # 7. Start real w1700k-meshd (1 node or multi-node loopback cluster)
        mesh_udp_ports = allocate_free_udp_ports(self.mesh_nodes, '127.0.0.1')
        role_script = self.run_dir / 'bin' / 'mesh-role-ctl'
        role_log = self.run_dir / 'mesh-roles.log'
        role_script.write_text(
            f'#!{sys.executable}\n'
            'import sys\n'
            f'with open({str(role_log)!r}, "a", encoding="utf-8") as fh:\n'
            '    fh.write(" ".join(sys.argv[1:]) + "\\n")\n',
            encoding='utf-8',
        )
        role_script.chmod(0o755)

        for idx in range(self.mesh_nodes):
            nid = f'sbx-{idx + 1}'
            mac = f'02:00:00:00:0a:{idx + 1:02x}'
            ndir = self.run_dir / f'mesh-{nid}'
            ndir.mkdir(parents=True, exist_ok=True)
            mport_file = ndir / 'http.port'
            peer_csv = ','.join(
                f'127.0.0.1:{p}' for j, p in enumerate(mesh_udp_ports) if j != idx
            )
            m_argv = [
                str(bins['mesh']),
                '--run-dir', str(ndir),
                '--node-id', nid,
                '--mac', mac,
                '--alias', f'Sandbox Unit {idx + 1}',
                '--advertise-ip', '127.0.0.1',
                '--hub-port', str(effective_hub_port),
                '--udp-bind', '127.0.0.1',
                '--udp-port', str(mesh_udp_ports[idx]),
                '--no-mcast',
                '--http-listen', '127.0.0.1',
                '--http-port', '0',
                '--http-port-file', str(mport_file),
                '--role-script', str(role_script),
                '--net-state', str(net_state_file),
                '--radio-state', str(self.run_dir / 'w1700k-state.json'),
                '--prio', str(200 - idx * 10),
                '--beacon-ms', '150',
                '--lease-ms', '900',
                '--stepdown-ms', '3000',
            ]
            if peer_csv:
                m_argv += ['--peers', peer_csv]
            mproc = self._spawn(f'meshd-{nid}', m_argv)
            m_http_port = wait_for_port_file(mport_file, mproc, f'w1700k-meshd ({nid})')
            self.mesh_info.append({
                'node_id': nid,
                'mac': mac,
                'dir': ndir,
                'udp_port': mesh_udp_ports[idx],
                'http_port': m_http_port,
                'state_file': ndir / 'state.json',
                'proc': mproc,
            })

        # Auto-pair mesh nodes when running multi-node cluster mode (--mesh-nodes >= 2)
        if self.mesh_nodes >= 2:
            self._pair_mesh_cluster()

        # Wait for backend daemons to finish binding and serving
        ddc_http_port = wait_for_port_file(ddc_port_file, ddc_proc, 'w1700k-ddcd')
        self.ports['ddc'] = ddc_http_port
        wait_for_http_ready('127.0.0.1', ddc_http_port, '/api/status', ddc_proc, 'w1700k-ddcd')
        _, _, ddc_raw = http_request('127.0.0.1', ddc_http_port, 'GET', '/api/status')
        ddc_status = json.loads(ddc_raw.decode('utf-8'))
        ddc_rtltcp_port = int(ddc_status.get('rtltcp', {}).get('port', 0))
        self.ports['ddc_rtltcp'] = ddc_rtltcp_port

        wait_for_http_ready('127.0.0.1', radar_port, '/api/status', radar_proc, 'w1700k-radard')
        wait_for_http_ready('127.0.0.1', sigwatch_port, '/api/status', sw_proc, 'w1700k-sigwatchd')
        wait_for_http_ready('127.0.0.1', esbv_port, '/api/health', esbv_proc, 'w1700k-esb-videod')

        # 8. Start real w1700k-hubd wired to all local daemons, proxy ports, captures & wrappers
        primary_mesh = self.mesh_info[0]
        self.ports['mesh'] = primary_mesh['http_port']
        hub_port_file = self.run_dir / 'hub.port'
        hub_status_file = self.run_dir / 'hub-status.json'
        hub_argv = [
            str(bins['hub']),
            '--listen', self.listen,
            '--port', str(effective_hub_port),
            '--state', str(self.run_dir / 'w1700k-state.json'),
            '--net-state', str(net_state_file),
            '--mesh-state', str(primary_mesh['state_file']),
            '--mesh-host', '127.0.0.1',
            '--mesh-port', str(primary_mesh['http_port']),
            '--status', str(hub_status_file),
            '--port-file', str(hub_port_file),
            '--captures-dir', str(self.captures_dir),
            '--gps-script', str(gps_script),
            '--efr32-script', str(efr32_script),
            '--sniffer-script', str(self.scripts['sniffer']),
            '--sniffer-run', str(self.run_dirs['sniffer']),
            '--sniffer-port', str(self.ports['sniffer']),
            '--sigwatch-script', str(self.scripts['sigwatch']),
            '--sigwatch-run', str(self.run_dirs['sigwatch']),
            '--sigwatch-port', str(self.ports['sigwatch']),
            '--gpsview-script', str(self.scripts['gpsview']),
            '--gpsview-run', str(self.run_dirs['gpsview']),
            '--gpsview-port', str(self.ports['gpsview']),
            '--gpsview-raw-port', str(self.ports['gpsview_raw']),
            '--spectrum-script', str(self.scripts['spectrum']),
            '--spectrum-run', str(self.run_dirs['spectrum']),
            '--spectrum-port', '0',
            '--radar-script', str(self.scripts['radar']),
            '--radar-run', str(self.run_dirs['radar']),
            '--radar-port', str(self.ports['radar']),
            '--elrs-script', str(self.scripts['elrs']),
            '--elrs-run', str(self.run_dirs['elrs']),
            '--elrs-port', '0',
            '--esb-script', str(self.scripts['esb']),
            '--esb-run', str(self.run_dirs['esb']),
            '--esb-pcap-port', str(self.ports['esb_pcap']),
            '--esb-http-port', '0',
            '--esb-video-script', str(self.scripts['esb-video']),
            '--esb-video-run', str(self.run_dirs['esb-video']),
            '--esb-video-port', str(self.ports['esb-video']),
            '--droneid-script', str(self.scripts['droneid']),
            '--droneid-run', str(self.run_dirs['droneid']),
            '--droneid-port', '0',
            '--ddc-script', str(self.scripts['ddc']),
            '--ddc-run', str(self.run_dirs['ddc']),
            '--ddc-port', str(self.ports['ddc']),
            '--ddc-rtltcp-port', str(ddc_rtltcp_port),
            '--sdr-script', str(self.scripts['sdr']),
            '--sdr-run', str(self.run_dirs['sdr']),
            '--sdr-port', '0',
        ]
        hub_proc = self._spawn('hubd', hub_argv)
        hub_port = wait_for_port_file(hub_port_file, hub_proc, 'w1700k-hubd')
        self.ports['hub'] = hub_port
        connect_host = '127.0.0.1' if self.listen == '0.0.0.0' else self.listen
        wait_for_http_ready(connect_host, hub_port, '/api/status', hub_proc, 'w1700k-hubd')

        return self.summary()

    def _pair_mesh_cluster(self) -> None:
        """Pair multi-node mesh cluster using HMAC-SHA256 pairing API and wait for convergence."""
        leader = self.mesh_info[0]
        code, _, raw = http_request('127.0.0.1', leader['http_port'], 'POST', '/api/pair/token', {})
        if code != 200:
            raise RuntimeError(f'mesh pair token request failed: HTTP {code}')
        token = json.loads(raw.decode('utf-8'))['token']
        for follower in self.mesh_info[1:]:
            fc, _, fraw = http_request(
                '127.0.0.1', follower['http_port'], 'POST', '/api/pair/join', {'token': token},
            )
            if fc != 200:
                raise RuntimeError(f'mesh join failed for {follower["node_id"]}: HTTP {fc} {fraw!r}')

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            _, _, sraw = http_request('127.0.0.1', leader['http_port'], 'GET', '/api/state')
            st = json.loads(sraw.decode('utf-8'))
            if st.get('cluster_size') == self.mesh_nodes and st.get('is_leader'):
                return
            time.sleep(0.05)
        raise TimeoutError(f'Mesh cluster failed to converge to {self.mesh_nodes} nodes')

    def summary(self) -> dict[str, Any]:
        """Return structured metadata describing running sandbox endpoints and PIDs."""
        connect_host = '127.0.0.1' if self.listen == '0.0.0.0' else self.listen
        base = f'http://{connect_host}:{self.ports["hub"]}'
        return {
            'listen': self.listen,
            'hub_port': self.ports['hub'],
            'hub_url': f'{base}/',
            'run_dir': str(self.run_dir),
            'captures_dir': str(self.captures_dir),
            'mesh_nodes': self.mesh_nodes,
            'ports': dict(self.ports),
            'proxied_urls': {
                'hub': f'{base}/',
                'sigwatch': f'{base}/svc/sigwatch/',
                'radar': f'{base}/svc/radar/',
                'ddc': f'{base}/svc/ddc/',
                'esb-video': f'{base}/svc/esb-video/',
                'gpsview': f'{base}/svc/gpsview/',
            },
            'pids': {name: proc.pid for name, proc in self.procs},
        }

    def run_smoke_checks(self, timeout_s: float = 8.0) -> dict[str, Any]:
        """Execute end-to-end HTTP smoke checks across Hub and all proxied daemons."""
        connect_host = '127.0.0.1' if self.listen == '0.0.0.0' else self.listen
        hub_port = self.ports['hub']
        results: list[dict[str, Any]] = []

        def check_once(name: str, path: str, validator: Any) -> dict[str, Any]:
            t0 = time.monotonic()
            try:
                code, headers, body = http_request(connect_host, hub_port, 'GET', path, timeout=5.0)
                ok, detail = validator(code, headers, body)
                return {
                    'name': name,
                    'path': path,
                    'status': code,
                    'ok': bool(ok),
                    'detail': detail,
                    'ms': round((time.monotonic() - t0) * 1000.0, 1),
                }
            except Exception as exc:
                return {
                    'name': name,
                    'path': path,
                    'status': 0,
                    'ok': False,
                    'detail': str(exc),
                    'ms': round((time.monotonic() - t0) * 1000.0, 1),
                }

        def check_eventually(name: str, path: str, validator: Any) -> dict[str, Any]:
            deadline = time.monotonic() + timeout_s
            last = check_once(name, path, validator)
            while not last['ok'] and time.monotonic() < deadline:
                time.sleep(0.08)
                last = check_once(name, path, validator)
            return last

        # 1. Hub SPA & Core APIs
        results.append(check_once(
            'hub_spa', '/',
            lambda c, _h, b: (
                c == 200 and b'w1700k SDR Control Hub' in b,
                f'{len(b)} B HTML' if c == 200 else f'HTTP {c}',
            ),
        ))

        def _val_hub_services(c: int, _h: dict[str, str], b: bytes) -> tuple[bool, str]:
            if c != 200:
                return False, f'HTTP {c}'
            d = json.loads(b.decode('utf-8'))
            svcs = d.get('services', [])
            ids = {s.get('id') for s in svcs}
            ok = len(svcs) >= 11 and {'sniffer', 'sigwatch', 'radar', 'ddc', 'esb-video'}.issubset(ids)
            return ok, f'{len(svcs)} services, active={d.get("active")}'

        results.append(check_once('hub_api_status', '/api/status', _val_hub_services))
        results.append(check_once('hub_api_services', '/api/services', _val_hub_services))

        def _val_captures(c: int, _h: dict[str, str], b: bytes) -> tuple[bool, str]:
            if c != 200:
                return False, f'HTTP {c}'
            d = json.loads(b.decode('utf-8'))
            ok = isinstance(d.get('files'), list) and d.get('limit_bytes', 0) > 0 and 'active' in d
            return ok, f'files={len(d.get("files", []))}, limit_bytes={d.get("limit_bytes")}'

        results.append(check_once('hub_api_captures', '/api/captures', _val_captures))

        def _val_mesh(c: int, _h: dict[str, str], b: bytes) -> tuple[bool, str]:
            if c != 200:
                return False, f'HTTP {c}'
            d = json.loads(b.decode('utf-8'))
            self_id = (d.get('self') or {}).get('node_id')
            leader_id = (d.get('leader') or {}).get('node_id')
            ok = (
                isinstance(self_id, str)
                and bool(self_id)
                and isinstance(leader_id, str)
                and bool(leader_id)
                and d.get('cluster_size') == self.mesh_nodes
                and bool(d.get('is_leader'))
            )
            return ok, (
                f'self={self_id}, leader={leader_id}, '
                f'cluster_size={d.get("cluster_size")}, is_leader={d.get("is_leader")}'
            )

        results.append(check_eventually('hub_api_mesh_state', '/api/mesh/state', _val_mesh))

        # 2. SigWatch SPA & Passive Security Posture Audit (/svc/sigwatch/)
        results.append(check_once(
            'svc_sigwatch_spa', '/svc/sigwatch/',
            lambda c, _h, b: (c == 200 and b'<html' in b.lower(), f'{len(b)} B HTML' if c == 200 else f'HTTP {c}'),
        ))

        def _val_sigwatch_audit(c: int, _h: dict[str, str], b: bytes) -> tuple[bool, str]:
            if c != 200:
                return False, f'HTTP {c}'
            d = json.loads(b.decode('utf-8'))
            summ = d.get('summary', {})
            audited = int(summ.get('audited_aps', 0))
            ok = (
                d.get('passive_only') is True
                and audited >= 4
                and int(summ.get('open', 0)) >= 1
                and int(summ.get('wpa2_psk', 0)) >= 1
                and int(summ.get('wpa3_sae', 0)) >= 1
                and int(summ.get('pmf_required', 0)) >= 1
            )
            return ok, (
                f'passive_only={d.get("passive_only")}, audited_aps={audited}, '
                f'open={summ.get("open")}, wpa2={summ.get("wpa2_psk")}, '
                f'wpa3={summ.get("wpa3_sae")}, pmf_req={summ.get("pmf_required")}'
            )

        results.append(check_eventually('svc_sigwatch_audit', '/svc/sigwatch/api/audit', _val_sigwatch_audit))

        # 3. Radar SPA & Status (/svc/radar/)
        results.append(check_once(
            'svc_radar_spa', '/svc/radar/',
            lambda c, _h, b: (c == 200 and b'<html' in b.lower(), f'{len(b)} B HTML' if c == 200 else f'HTTP {c}'),
        ))

        def _val_radar_status(c: int, _h: dict[str, str], b: bytes) -> tuple[bool, str]:
            if c != 200:
                return False, f'HTTP {c}'
            d = json.loads(b.decode('utf-8'))
            cfg = d.get('config') if isinstance(d.get('config'), dict) else {}
            ok = isinstance(d, dict) and d.get('state') == 'demo'
            return ok, f'state={d.get("state")}, band={cfg.get("band")}, ch={cfg.get("channel")}, dual_rx={cfg.get("dual_rx")}'

        results.append(check_eventually('svc_radar_status', '/svc/radar/api/status', _val_radar_status))

        # 4. DDC Exporter SPA & Status (/svc/ddc/)
        results.append(check_once(
            'svc_ddc_spa', '/svc/ddc/',
            lambda c, _h, b: (c == 200 and b'<html' in b.lower(), f'{len(b)} B HTML' if c == 200 else f'HTTP {c}'),
        ))

        def _val_ddc_status(c: int, _h: dict[str, str], b: bytes) -> tuple[bool, str]:
            if c != 200:
                return False, f'HTTP {c}'
            d = json.loads(b.decode('utf-8'))
            ok = d.get('state') == 'streaming' and d.get('mode') == 'synth' and len(d.get('vfos', [])) == 4
            return ok, f'state={d.get("state")}, mode={d.get("mode")}, vfos={len(d.get("vfos", []))}'

        results.append(check_eventually('svc_ddc_status', '/svc/ddc/api/status', _val_ddc_status))

        # 5. ESB Video Monitor SPA & Snapshot (/svc/esb-video/)
        results.append(check_once(
            'svc_esb_video_spa', '/svc/esb-video/',
            lambda c, _h, b: (c == 200 and b'<html' in b.lower(), f'{len(b)} B HTML' if c == 200 else f'HTTP {c}'),
        ))

        def _val_esb_video_snap(c: int, _h: dict[str, str], b: bytes) -> tuple[bool, str]:
            if c != 200:
                return False, f'HTTP {c}'
            d = json.loads(b.decode('utf-8'))
            src = d.get('source', {})
            devs = d.get('devices', [])
            vmap = d.get('video', {})
            frames = sum(int(v.get('frames_decoded', 0)) for v in vmap.values()) if isinstance(vmap, dict) else 0
            ok = bool(src.get('connected')) and len(devs) >= 1 and frames >= 1
            return ok, f'connected={src.get("connected")}, devices={len(devs)}, frames_decoded={frames}'

        results.append(check_eventually('svc_esb_video_snapshot', '/svc/esb-video/api/snapshot', _val_esb_video_snap))

        # 6. GNSS / GPS Viewer SPA & Status (/svc/gpsview/)
        results.append(check_once(
            'svc_gpsview_spa', '/svc/gpsview/',
            lambda c, _h, b: (c == 200 and b'<html' in b.lower(), f'{len(b)} B HTML' if c == 200 else f'HTTP {c}'),
        ))

        def _val_gps_status(c: int, _h: dict[str, str], b: bytes) -> tuple[bool, str]:
            if c != 200:
                return False, f'HTTP {c}'
            d = json.loads(b.decode('utf-8'))
            fix = d.get('fix', {})
            lat = fix.get('lat')
            lon = fix.get('lon')
            ok = bool(fix.get('valid')) and isinstance(lat, (int, float)) and abs(lat - SYNTH_LAT) < 0.01 and abs(lon - SYNTH_LON) < 0.01
            return ok, f'valid={fix.get("valid")}, lat={lat}, lon={lon}'

        results.append(check_eventually('svc_gpsview_status', '/svc/gpsview/api/status', _val_gps_status))

        passed = sum(1 for r in results if r['ok'])
        failed = len(results) - passed
        return {
            'ok': failed == 0,
            'passed': passed,
            'failed': failed,
            'total': len(results),
            'hub_url': self.summary()['hub_url'],
            'mesh_nodes': self.mesh_nodes,
            'checks': results,
        }

    def stop(self) -> None:
        """Cleanly tear down all background feeds, child process groups, and temp run dir."""
        if self._closed:
            return
        self._closed = True

        # 1. Stop synthetic feeds first so daemons see clean EOF/close
        for feed in reversed(self.feeds):
            try:
                feed.close()
            except Exception:
                pass
        self.feeds.clear()

        # 2. Terminate each child process group cleanly (SIGTERM -> wait -> SIGKILL)
        for _name, proc in reversed(self.procs):
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                except OSError:
                    try:
                        proc.terminate()
                    except OSError:
                        pass

        deadline = time.monotonic() + 3.0
        for _name, proc in reversed(self.procs):
            if proc.poll() is None:
                rem = max(0.05, deadline - time.monotonic())
                try:
                    proc.wait(timeout=rem)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except OSError:
                        try:
                            proc.kill()
                        except OSError:
                            pass
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
        self.procs.clear()

        # 3. Remove temporary run directory unless explicitly retained
        if not self.keep_run_dir and self.run_dir.exists():
            shutil.rmtree(self.run_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='dev_sandbox.py',
        description='Hardware-free local multi-service W1700K SDR dev sandbox & CI smoke runner.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        '--listen',
        default='127.0.0.1',
        help='IPv4 bind address for Control Hub (default: 127.0.0.1; never 0.0.0.0 unless explicitly requested)',
    )
    parser.add_argument(
        '--port',
        type=int,
        default=None,
        help='Control Hub HTTP port (default: 0 ephemeral in --smoke mode, 8080 in interactive mode)',
    )
    parser.add_argument(
        '--mesh-nodes',
        type=int,
        default=1,
        help='Number of local w1700k-meshd nodes to launch (1..4; 2+ auto-pairs into a cluster; default: 1)',
    )
    parser.add_argument(
        '--synth-tone-hz',
        type=float,
        default=5_000_000.0,
        help='Synthetic CW tone offset in Hz for w1700k-ddcd (default: 5000000)',
    )
    parser.add_argument(
        '--build',
        action='store_true',
        help='Automatically build any missing host daemon binaries before starting',
    )
    parser.add_argument(
        '--mock-gps',
        action='store_true',
        help='Use lightweight synthetic HTTP/RTCM3 GNSS mock instead of w1700k-gpsd over PTY',
    )
    parser.add_argument(
        '--run-dir',
        type=Path,
        default=None,
        help='Use an explicit run directory (retained on exit) instead of a temporary directory',
    )
    parser.add_argument(
        '--keep-run-dir',
        action='store_true',
        help='Keep the temporary run directory on exit for log inspection',
    )
    parser.add_argument(
        '--smoke',
        action='store_true',
        help='CI smoke mode: boot sandbox, verify Hub + proxied SPAs/APIs, print summary, and tear down cleanly',
    )
    parser.add_argument(
        '--json',
        action='store_true',
        help='Emit machine-readable JSON output (for --smoke or startup info)',
    )
    return parser


def _print_smoke_report(report: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, indent=2))
        return
    status_label = 'PASS' if report['ok'] else 'FAIL'
    print(f'W1700K Dev Sandbox Smoke: {status_label} ({report["passed"]}/{report["total"]} passed, mesh_nodes={report["mesh_nodes"]})')
    for item in report['checks']:
        tag = 'PASS' if item['ok'] else 'FAIL'
        print(f'  [{tag}] {item["name"]:<24} {item["path"]:<30} HTTP {item["status"]:<3} ({item["ms"]:>5.1f} ms)  {item["detail"]}')


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        ipaddress.IPv4Address(args.listen)
    except ipaddress.AddressValueError:
        parser.error(f'--listen must be a valid IPv4 address: {args.listen}')

    if args.mesh_nodes < 1 or args.mesh_nodes > 4:
        parser.error('--mesh-nodes must be between 1 and 4')

    if args.port is not None and (args.port < 0 or args.port > 65535):
        parser.error('--port must be between 0 and 65535')

    hub_port = args.port if args.port is not None else (0 if args.smoke else 8080)

    sandbox = DevSandbox(
        listen=args.listen,
        hub_port=hub_port,
        mesh_nodes=args.mesh_nodes,
        synth_tone_hz=args.synth_tone_hz,
        auto_build=args.build,
        mock_gps=args.mock_gps,
        run_dir=args.run_dir,
        keep_run_dir=args.keep_run_dir,
    )

    stop_event = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    prev_int = signal.signal(signal.SIGINT, _on_signal)
    prev_term = signal.signal(signal.SIGTERM, _on_signal)

    try:
        try:
            info = sandbox.start()
        except FileNotFoundError as exc:
            print(str(exc), file=sys.stderr)
            return 2

        if args.smoke:
            report = sandbox.run_smoke_checks()
            _print_smoke_report(report, as_json=args.json)
            return 0 if report['ok'] else 1

        if args.json:
            print(json.dumps(info, indent=2), flush=True)
        else:
            print(f'W1700K Dev Sandbox running at {info["hub_url"]}')
            print(f'  Run dir:    {info["run_dir"]}')
            print(f'  Captures:   {info["captures_dir"]}')
            print(f'  Mesh nodes: {info["mesh_nodes"]}')
            print('  Proxied SPAs:')
            for svc, url in info['proxied_urls'].items():
                print(f'    - {svc:<10} {url}')
            print('Press Ctrl-C to stop all daemons and clean up.', flush=True)

        while not stop_event.is_set():
            # Exit cleanly if the Hub itself died unexpectedly
            for name, proc in sandbox.procs:
                if name == 'hubd' and proc.poll() is not None:
                    print(f'[sandbox] hubd exited unexpectedly (rc={proc.returncode})', file=sys.stderr)
                    return 1
            stop_event.wait(0.25)
        return 0
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        sandbox.stop()


if __name__ == '__main__':
    sys.exit(main())
