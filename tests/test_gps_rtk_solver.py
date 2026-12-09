#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit, fuzz, E2E TCP+PTY, and 2-node mesh auto-discovery tests for On-Device Mesh RTK Solving."""

import json
import math
import os
import pty
import random
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GPS_DIR = ROOT / 'services/gps'
MESH_DIR = ROOT / 'services/mesh'

PI = math.pi
D2R = PI / 180.0
CLIGHT = 299792458.0
FREQ_L1 = 1575.42e6
FREQ_E1 = 1575.42e6
FREQ_B1I = 1561.098e6
LAMBDA_L1 = CLIGHT / FREQ_L1
LAMBDA_E1 = CLIGHT / FREQ_E1
LAMBDA_B1I = CLIGHT / FREQ_B1I
RANGE_MS = CLIGHT * 0.001
MU_GPS = 3.986005e14
MU_GAL = 3.986004418e14
MU_BDS = 3.986004418e14
OMGE = 7.2921151467e-5
OMGE_BDS = 7.2921150e-5
BDS_TO_GPS_S = 14.0
WGS84_A = 6378137.0
WGS84_F = 1.0 / 298.257223563
WGS84_E2 = WGS84_F * (2.0 - WGS84_F)


def lla_to_ecef(lat_deg, lon_deg, alt):
    lat = lat_deg * D2R
    lon = lon_deg * D2R
    sl, cl = math.sin(lat), math.cos(lat)
    N = WGS84_A / math.sqrt(1.0 - WGS84_E2 * sl * sl)
    return (
        (N + alt) * cl * math.cos(lon),
        (N + alt) * cl * math.sin(lon),
        (N * (1.0 - WGS84_E2) + alt) * sl,
    )


def enu_to_ecef_delta(lat_deg, lon_deg, de, dn, du):
    lat, lon = lat_deg * D2R, lon_deg * D2R
    sl, cl = math.sin(lat), math.cos(lat)
    slo, clo = math.sin(lon), math.cos(lon)
    return (
        -slo * de - sl * clo * dn + cl * clo * du,
        clo * de - sl * slo * dn + cl * slo * du,
        cl * dn + sl * du,
    )


def ecef_to_enu(lat_deg, lon_deg, d):
    lat, lon = lat_deg * D2R, lon_deg * D2R
    sl, cl = math.sin(lat), math.cos(lat)
    slo, clo = math.sin(lon), math.cos(lon)
    return (
        -slo * d[0] + clo * d[1],
        -sl * clo * d[0] - sl * slo * d[1] + cl * d[2],
        cl * clo * d[0] + cl * slo * d[1] + sl * d[2],
    )


def crc24q(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


class BitWriter:
    def __init__(self):
        self.bits = []

    def putu(self, val: int, n: int):
        for i in range(n - 1, -1, -1):
            self.bits.append((val >> i) & 1)

    def puts(self, val: int, n: int):
        mask = (1 << n) - 1
        self.putu(val & mask, n)

    def wrap_rtcm(self) -> bytes:
        nbytes = (len(self.bits) + 7) // 8
        pay = bytearray(nbytes)
        for idx, bit in enumerate(self.bits):
            if bit:
                pay[idx >> 3] |= 1 << (7 - (idx & 7))
        hdr = bytes([0xD3, (nbytes >> 8) & 0x03, nbytes & 0xFF])
        body = hdr + bytes(pay)
        c = crc24q(body)
        return body + bytes([(c >> 16) & 0xFF, (c >> 8) & 0xFF, c & 0xFF])


def encode_1005(stn_id: int, ecef) -> bytes:
    w = BitWriter()
    w.putu(1005, 12)
    w.putu(stn_id, 12)
    w.putu(0, 6)
    w.putu(1, 1)
    w.putu(0, 3)
    w.puts(round(ecef[0] * 10000.0), 38)
    w.putu(1, 1)
    w.putu(0, 1)
    w.puts(round(ecef[1] * 10000.0), 38)
    w.putu(0, 2)
    w.puts(round(ecef[2] * 10000.0), 38)
    return w.wrap_rtcm()


def encode_1019(e: dict) -> bytes:
    w = BitWriter()
    w.putu(1019, 12)
    w.putu(e['prn'], 6)
    w.putu(300, 10)
    w.putu(0, 4)
    w.putu(1, 2)
    w.puts(0, 14)
    w.putu(42, 8)
    w.putu(round(e['toe'] / 16.0), 16)
    w.puts(0, 8)
    w.puts(0, 16)
    w.puts(0, 22)
    w.putu(42, 10)
    w.puts(0, 16)
    w.puts(0, 16)
    w.puts(round(e['m0'] / (math.ldexp(1.0, -31) * PI)), 32)
    w.puts(0, 16)
    w.putu(round(e['e'] / math.ldexp(1.0, -33)), 32)
    w.puts(0, 16)
    w.putu(round(e['sqrt_a'] / math.ldexp(1.0, -19)), 32)
    w.putu(round(e['toe'] / 16.0), 16)
    w.puts(0, 16)
    w.puts(round(e['omg0'] / (math.ldexp(1.0, -31) * PI)), 32)
    w.puts(0, 16)
    w.puts(round(e['i0'] / (math.ldexp(1.0, -31) * PI)), 32)
    w.puts(0, 16)
    w.puts(round(e['omg'] / (math.ldexp(1.0, -31) * PI)), 32)
    w.puts(round(e['omgd'] / (math.ldexp(1.0, -43) * PI)), 24)
    w.puts(0, 8)
    w.putu(0, 6)
    w.putu(0, 2)
    return w.wrap_rtcm()


def encode_1046(e: dict) -> bytes:
    w = BitWriter()
    w.putu(1046, 12)
    w.putu(e['prn'], 6)
    w.putu(1200, 12)
    w.putu(77, 10)
    w.putu(0, 8)
    w.puts(0, 14)
    w.putu(round(e['toe'] / 60.0), 14)
    w.puts(0, 6)
    w.puts(0, 21)
    w.puts(0, 31)
    w.puts(0, 16)
    w.puts(0, 16)
    w.puts(round(e['m0'] / (math.ldexp(1.0, -31) * PI)), 32)
    w.puts(0, 16)
    w.putu(round(e['e'] / math.ldexp(1.0, -33)), 32)
    w.puts(0, 16)
    w.putu(round(e['sqrt_a'] / math.ldexp(1.0, -19)), 32)
    w.putu(round(e['toe'] / 60.0), 14)
    w.puts(0, 16)
    w.puts(round(e['omg0'] / (math.ldexp(1.0, -31) * PI)), 32)
    w.puts(0, 16)
    w.puts(round(e['i0'] / (math.ldexp(1.0, -31) * PI)), 32)
    w.puts(0, 16)
    w.puts(round(e['omg'] / (math.ldexp(1.0, -31) * PI)), 32)
    w.puts(round(e['omgd'] / (math.ldexp(1.0, -43) * PI)), 24)
    w.puts(0, 10)
    w.puts(0, 10)
    w.putu(0, 2)
    w.putu(0, 1)
    w.putu(0, 2)
    w.putu(0, 1)
    w.putu(0, 2)
    return w.wrap_rtcm()


def encode_1042(e: dict) -> bytes:
    w = BitWriter()
    w.putu(1042, 12)
    w.putu(e['prn'], 6)
    w.putu(1000, 13)
    w.putu(0, 4)
    w.puts(0, 14)
    w.putu(3, 5)
    w.putu(round(e['toe'] / 8.0), 17)
    w.puts(0, 11)
    w.puts(0, 22)
    w.puts(0, 24)
    w.putu(3, 5)
    w.puts(0, 18)
    w.puts(0, 16)
    w.puts(round(e['m0'] / (math.ldexp(1.0, -31) * PI)), 32)
    w.puts(0, 18)
    w.putu(round(e['e'] / math.ldexp(1.0, -33)), 32)
    w.puts(0, 18)
    w.putu(round(e['sqrt_a'] / math.ldexp(1.0, -19)), 32)
    w.putu(round(e['toe'] / 8.0), 17)
    w.puts(0, 18)
    w.puts(round(e['omg0'] / (math.ldexp(1.0, -31) * PI)), 32)
    w.puts(0, 18)
    w.puts(round(e['i0'] / (math.ldexp(1.0, -31) * PI)), 32)
    w.puts(0, 18)
    w.puts(round(e['omg'] / (math.ldexp(1.0, -31) * PI)), 32)
    w.puts(round(e['omgd'] / (math.ldexp(1.0, -43) * PI)), 24)
    w.puts(0, 10)
    w.puts(0, 10)
    w.putu(0, 1)
    return w.wrap_rtcm()


def sat_ecef_at(e: dict, t_tx: float):
    sys_name = e.get('sys', 'G')
    mu = MU_GPS if sys_name == 'G' else (MU_GAL if sys_name == 'E' else MU_BDS)
    omge = OMGE_BDS if sys_name == 'C' else OMGE
    t_sys = (t_tx - BDS_TO_GPS_S) % 604800.0 if sys_name == 'C' else t_tx % 604800.0
    tk = t_sys - e['toe']
    if tk > 302400.0:
        tk -= 604800.0
    elif tk < -302400.0:
        tk += 604800.0
    A = e['sqrt_a'] ** 2
    n = math.sqrt(mu / (A ** 3))
    M = e['m0'] + n * tk
    E = M
    for _ in range(15):
        E -= (E - e['e'] * math.sin(E) - M) / (1.0 - e['e'] * math.cos(E))
    nu = math.atan2(math.sqrt(1.0 - e['e'] ** 2) * math.sin(E), math.cos(E) - e['e'])
    u = nu + e['omg']
    r = A * (1.0 - e['e'] * math.cos(E))
    omk = e['omg0'] + (e['omgd'] - omge) * tk - omge * e['toe']
    xp, yp = r * math.cos(u), r * math.sin(u)
    return (
        xp * math.cos(omk) - yp * math.cos(e['i0']) * math.sin(omk),
        xp * math.sin(omk) + yp * math.cos(e['i0']) * math.cos(omk),
        yp * math.sin(e['i0']),
    )


def geodist(sat, rcv) -> float:
    dx, dy, dz = sat[0] - rcv[0], sat[1] - rcv[1], sat[2] - rcv[2]
    r = math.sqrt(dx * dx + dy * dy + dz * dz)
    return r + OMGE * (sat[0] * rcv[1] - sat[1] * rcv[0]) / CLIGHT


def build_constellation(base_lat, base_lon, base_ecef, tow0):
    target_els = [76.0, 22.0, 48.0, 24.0, 52.0, 23.0, 44.0, 28.0]
    ephs = []
    for i, tel_deg in enumerate(target_els):
        target_az = (i / 8.0) * 2.0 * PI
        target_el = tel_deg * D2R
        best_err = 1e9
        best = None
        for ir in range(36):
            for im in range(36):
                cand = {
                    'prn': i + 1,
                    'toe': tow0,
                    'sqrt_a': 5153.65,
                    'e': 0.004,
                    'i0': 55.0 * D2R,
                    'omg0': (ir * 10.0 - 180.0) * D2R,
                    'omg': 20.0 * D2R,
                    'm0': (im * 10.0 - 180.0) * D2R,
                    'omgd': -8.0e-9,
                }
                sat = sat_ecef_at(cand, tow0 - 0.07)
                d = (sat[0] - base_ecef[0], sat[1] - base_ecef[1], sat[2] - base_ecef[2])
                enu = ecef_to_enu(base_lat, base_lon, d)
                el = math.atan2(enu[2], math.hypot(enu[0], enu[1]))
                if el < 15.0 * D2R or el > 85.0 * D2R:
                    continue
                az = math.atan2(enu[0], enu[1]) % (2.0 * PI)
                daz = abs(math.atan2(math.sin(az - target_az), math.cos(az - target_az)))
                err = abs(el - target_el) + 0.6 * daz
                if err < best_err:
                    best_err = err
                    best = cand
        assert best is not None
        ephs.append(best)
    return ephs


def encode_msm7(stn_id: int, tow_s: float, prns, pr_m, cp_cyc, locks, include_cp=True,
                mtype: int = 1077, sys_name: str = 'G', mmb: int = 0) -> bytes:
    lam = LAMBDA_B1I if sys_name == 'C' else LAMBDA_L1
    tow_enc = (tow_s - BDS_TO_GPS_S) % 604800.0 if sys_name == 'C' else tow_s % 604800.0
    order = sorted(range(len(prns)), key=lambda idx: prns[idx])
    prns = [prns[i] for i in order]
    pr_m = [pr_m[i] for i in order]
    cp_cyc = [cp_cyc[i] for i in order]
    locks = [locks[i] for i in order]
    w = BitWriter()
    w.putu(mtype, 12)
    w.putu(stn_id, 12)
    w.putu(round(tow_enc * 1000.0), 30)
    w.putu(1 if mmb else 0, 1)
    w.putu(0, 3)
    w.putu(0, 7)
    w.putu(0, 2)
    w.putu(0, 2)
    w.putu(0, 1)
    w.putu(0, 3)
    sat_mask = 0
    for prn in prns:
        sat_mask |= 1 << (64 - prn)
    sig_mask = 1 << (32 - 2)
    w.putu(sat_mask, 64)
    w.putu(sig_mask, 32)
    for _ in prns:
        w.putu(1, 1)

    r_int, r_mod, rough_m = [], [], []
    for pr in pr_m:
        rms = pr / RANGE_MS
        ri = int(math.floor(rms))
        rm = int(math.floor((rms - ri) * 1024.0 + 0.5))
        if rm >= 1024:
            rm = 0
            ri += 1
        r_int.append(ri)
        r_mod.append(rm)
        rough_m.append((ri + rm * math.ldexp(1.0, -10)) * RANGE_MS)

    for ri in r_int:
        w.putu(ri, 8)
    for _ in prns:
        w.putu(0, 4)
    for rm in r_mod:
        w.putu(rm, 10)
    for _ in prns:
        w.puts(0, 14)

    pr_scale = RANGE_MS * math.ldexp(1.0, -29)
    cp_scale = RANGE_MS * math.ldexp(1.0, -31)
    for pr, rm in zip(pr_m, rough_m):
        w.puts(round((pr - rm) / pr_scale), 20)
    for cp, rm in zip(cp_cyc, rough_m):
        if include_cp:
            w.puts(round((cp * lam - rm) / cp_scale), 24)
        else:
            w.puts(-8388608, 24)  # MSM7 invalid phase sentinel
    for lk in locks:
        w.putu(lk, 10)
    for _ in prns:
        w.putu(0, 1)
    for _ in prns:
        w.putu(44 * 16, 10)
    for _ in prns:
        w.puts(0, 15)
    return w.wrap_rtcm()


def encode_msm_stub(mtype: int, stn_id: int, tow_s: float, mmb: int) -> bytes:
    w = BitWriter()
    w.putu(mtype, 12)
    w.putu(stn_id, 12)
    w.putu(round((tow_s % 604800.0) * 1000.0), 30)
    w.putu(1 if mmb else 0, 1)
    w.putu(0, 9)
    return w.wrap_rtcm()


def nmea_line(body: str) -> bytes:
    cs = 0
    for ch in body.encode('ascii'):
        cs ^= ch
    return f'${body}*{cs:02X}\r\n'.encode('ascii')


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def http_req(port: int, method: str, path: str, body: str = ''):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as s:
        req = (f'{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n'
               f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}')
        s.sendall(req.encode())
        chunks = []
        while True:
            d = s.recv(8192)
            if not d:
                break
            chunks.append(d)
    raw = b''.join(chunks)
    hdr, _, payload = raw.partition(b'\r\n\r\n')
    code = int(hdr.splitlines()[0].decode().split()[1])
    return code, payload.decode(errors='replace')


def build_gpsd() -> str:
    res = subprocess.run([sys.executable, str(GPS_DIR / 'build.py'), 'host'], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f'build gpsd failed: {res.stderr}')
    return str(GPS_DIR / 'build/host/w1700k-gpsd')


def build_meshd() -> str:
    res = subprocess.run([sys.executable, str(MESH_DIR / 'build.py'), 'host'], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f'build meshd failed: {res.stderr}')
    return str(MESH_DIR / 'build/host/w1700k-meshd')


def stop_proc(p: subprocess.Popen):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=5)
    for stream in (p.stdout, p.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


class FakePty:
    def __init__(self):
        self.master, self.slave = pty.openpty()
        attrs = termios.tcgetattr(self.slave)
        attrs[3] &= ~(termios.ECHO | termios.ICANON)
        termios.tcsetattr(self.slave, termios.TCSANOW, attrs)
        os.set_blocking(self.master, False)
        self.slave_name = os.ttyname(self.slave)
        self.rx_lines = []
        self._buf = bytearray()

    def write(self, data: bytes):
        os.write(self.master, data)

    def drain_pair_and_ack(self):
        while True:
            r, _, _ = select.select([self.master], [], [], 0)
            if not r:
                break
            try:
                chunk = os.read(self.master, 4096)
            except OSError:
                break
            if not chunk:
                break
            self._buf.extend(chunk)
        while b'\n' in self._buf:
            idx = self._buf.index(b'\n')
            ln = bytes(self._buf[:idx]).decode('ascii', errors='replace').strip()
            del self._buf[:idx + 1]
            if ln:
                self.rx_lines.append(ln)
                if ln.startswith('$PAIR') and '*' in ln:
                    body = ln[1:ln.index('*')]
                    cid = body.split(',')[0][4:]
                    if cid.isdigit():
                        self.write(nmea_line(f'PAIR001,{int(cid):03d},0'))

    def close(self):
        for fd in (self.master, self.slave):
            try:
                os.close(fd)
            except OSError:
                pass


class SyntheticRtkScenario:
    """Generates synchronized Base & Rover RTCM3 1005 + 1019 + 1077 frames for a known 3D baseline."""

    def __init__(self, de=12.345, dn=-6.789, du=1.234, seed=7001):
        self.base_lat, self.base_lon, self.base_alt = 10.0, 20.0, 100.0
        self.true_enu = (de, dn, du)
        self.base_ecef = lla_to_ecef(self.base_lat, self.base_lon, self.base_alt)
        d_ecef = enu_to_ecef_delta(self.base_lat, self.base_lon, de, dn, du)
        self.rover_ecef = tuple(self.base_ecef[k] + d_ecef[k] for k in range(3))
        self.tow0 = 250000.0
        self.ephs = build_constellation(self.base_lat, self.base_lon, self.base_ecef, self.tow0)
        self.ambs = [114, -237, 48, 309, -91, 17, -412, 85]
        self.rng = random.Random(seed)
        self.preamble = (
            nmea_line('GNGGA,120000.00,1000.0000,N,02000.0000,E,1,08,0.9,100.0,M,0.0,M,,') +
            encode_1005(42, self.base_ecef) +
            b''.join(encode_1019(e) for e in self.ephs)
        )

    def epoch_pair(self, ep: int, include_cp: bool = True):
        tow = self.tow0 + float(ep)
        prns = [e['prn'] for e in self.ephs]
        pr_b, cp_b, pr_r, cp_r, locks = [], [], [], [], []
        for i, e in enumerate(self.ephs):
            sat = sat_ecef_at(e, tow - 0.072)
            rb = geodist(sat, self.base_ecef)
            sat = sat_ecef_at(e, tow - rb / CLIGHT)
            rb = geodist(sat, self.base_ecef)
            rr = geodist(sat, self.rover_ecef)
            atm = 6.5 + 0.002 * ep
            clk_b = 1400.0 + 0.3 * ep
            clk_r = -900.0 - 0.2 * ep
            pr_b.append(rb + atm + clk_b + self.rng.gauss(0.0, 0.10))
            pr_r.append(rr + atm + clk_r + self.rng.gauss(0.0, 0.10))
            cp_b.append((rb + atm + clk_b + self.rng.gauss(0.0, 0.0015)) / LAMBDA_L1)
            cp_r.append((rr + atm + clk_r + self.rng.gauss(0.0, 0.0015)) / LAMBDA_L1 + self.ambs[i])
            locks.append(100 + ep)
        b_frame = encode_msm7(42, tow, prns, pr_b, cp_b, locks, include_cp=include_cp)
        r_frame = encode_msm7(0, tow, prns, pr_r, cp_r, locks, include_cp=include_cp)
        return b_frame, r_frame


class BaseRtcmServer:
    """Controllable local TCP server simulating a peer unit's :57020 RTCM3 Base stream."""

    def __init__(self, scenario: SyntheticRtkScenario):
        self.scenario = scenario
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(4)
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.clients = []
        self.lock = threading.Lock()
        self.connect_count = 0
        self.stop_ev = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                conn.sendall(self.scenario.preamble)
            except OSError:
                conn.close()
                continue
            with self.lock:
                self.connect_count += 1
                self.clients.append(conn)

    def broadcast(self, data: bytes):
        with self.lock:
            alive = []
            for c in self.clients:
                try:
                    c.sendall(data)
                    alive.append(c)
                except OSError:
                    try:
                        c.close()
                    except OSError:
                        pass
            self.clients = alive

    def drop_all_clients(self):
        with self.lock:
            for c in self.clients:
                try:
                    c.close()
                except OSError:
                    pass
            self.clients = []

    def close(self):
        self.stop_ev.set()
        self.drop_all_clients()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


class RtkSolverTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('gcc'), 'needs gcc')
    def test_c_unit_and_fuzz_asan_ubsan(self):
        """Compile and execute tests/rtk_solver_check.c under GCC -Os -Wall -Wextra -Werror + ASan + UBSan."""
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-rtk-c-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        bin_path = tmp / 'rtk_solver_check'
        cmd = [
            'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
            '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
            f'-I{GPS_DIR / "src"}',
            str(ROOT / 'tests/rtk_solver_check.c'),
            str(GPS_DIR / 'src/rtk_solver.c'),
            '-lm', '-o', str(bin_path),
        ]
        comp = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(comp.returncode, 0, comp.stderr)
        run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, f'{run.stdout}\n{run.stderr}')
        self.assertIn('ALL RTK SOLVER C CHECKS PASSED!', run.stdout)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_e2e_tcp_base_and_pty_rover_fixed_rtk_and_dgps(self):
        """End-to-end w1700k-gpsd: Base RTCM3 over TCP + Rover RTCM3 over PTY -> FIXED < 0.05 m & DGPS < 0.5 m."""
        gpsd = build_gpsd()
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-rtk-e2e-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        status_file = tmp / 'status.json'

        scen = SyntheticRtkScenario(de=12.345, dn=-6.789, du=1.234, seed=7101)
        srv = BaseRtcmServer(scen)
        self.addCleanup(srv.close)
        fpty = FakePty()
        self.addCleanup(fpty.close)
        http_port = free_port()

        proc = subprocess.Popen(
            [gpsd, '--listen', '127.0.0.1', '--port', str(http_port), '--raw-port', '0', '--nmea-port', '0',
             '--device', fpty.slave_name, '--mode', 'rtk_msm7',
             '--rtk-base', f'127.0.0.1:{srv.port}', '--status', str(status_file)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(stop_proc, proc)

        # Wait for HTTP + TCP base connection
        for _ in range(80):
            fpty.drain_pair_and_ack()
            try:
                code, body = http_req(http_port, 'GET', '/api/status')
                if code == 200 and json.loads(body)['rtk_solver']['link_state'] == 'CONNECTED':
                    break
            except OSError:
                pass
            time.sleep(0.05)
        else:
            self.fail('w1700k-gpsd did not connect to Base RTCM3 TCP server')

        # 1) Feed 2 code-only epochs first -> verify DGPS < 0.5 m
        for ep in (1, 2):
            b_m, r_m = scen.epoch_pair(ep, include_cp=False)
            srv.broadcast(b_m)
            time.sleep(0.03)
            fpty.write(r_m)
            fpty.drain_pair_and_ack()
            time.sleep(0.06)

        code, body = http_req(http_port, 'GET', '/api/status')
        self.assertEqual(code, 200)
        rs = json.loads(body)['rtk_solver']
        self.assertEqual(rs['status'], 'DGPS', rs)
        dgps_err = math.sqrt((rs['de_m'] - 12.345) ** 2 + (rs['dn_m'] - (-6.789)) ** 2 + (rs['du_m'] - 1.234) ** 2)
        self.assertLess(dgps_err, 0.50, rs)

        # 2) Feed 10 full carrier-phase MSM7 epochs -> verify FIXED < 0.05 m + ratio >= 3.0
        for ep in range(3, 13):
            b_m, r_m = scen.epoch_pair(ep, include_cp=True)
            srv.broadcast(b_m)
            time.sleep(0.02)
            fpty.write(r_m)
            fpty.drain_pair_and_ack()
            time.sleep(0.05)

        code, body = http_req(http_port, 'GET', '/api/status')
        self.assertEqual(code, 200)
        rs = json.loads(body)['rtk_solver']
        self.assertEqual(rs['status'], 'FIXED', rs)
        self.assertEqual(rs['fix_quality'], 4)
        self.assertGreaterEqual(rs['ratio'], 3.0)
        self.assertEqual(rs['common_sats'], 8)
        self.assertEqual(rs['phase_sats'], 8)
        fixed_err = math.sqrt((rs['de_m'] - 12.345) ** 2 + (rs['dn_m'] - (-6.789)) ** 2 + (rs['du_m'] - 1.234) ** 2)
        self.assertLess(fixed_err, 0.05, rs)

        # Verify rtk_scope plots the on-device RTK solution (source="rtk", Q4 points) when active
        full_st = json.loads(body)
        sc = full_st['rtk_scope']
        self.assertEqual(sc['source'], 'rtk', sc)
        self.assertGreaterEqual(sc['valid'], 5)
        self.assertEqual(sc['pts'][-1][4], 4)
        self.assertLess(sc['rms']['h2d_m'], 0.25)
        self.assertLess(math.hypot(sc['last']['dn_m'], sc['last']['de_m']), 0.02)

        # Verify Pin Current Fix as Ref (rtk_set_ref) pins the active RTK solution
        pcode, pbody = http_req(http_port, 'POST', '/api/control', '{"action":"rtk_set_ref"}')
        self.assertEqual(pcode, 200, pbody)
        pj = json.loads(pbody)
        self.assertAlmostEqual(pj['lat'], rs['lat'], delta=1e-6)
        self.assertAlmostEqual(pj['lon'], rs['lon'], delta=1e-6)

        # Verify SSE /events and status.json also publish rtk_solver FIXED
        with socket.create_connection(('127.0.0.1', http_port), timeout=5) as s:
            s.sendall(b'GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
            buf = b''
            while b'\n\n' not in buf:
                buf += s.recv(16384)
            line = [ln for ln in buf.decode(errors='replace').splitlines() if ln.startswith('data: ')][0]
            ev = json.loads(line[6:])
            self.assertEqual(ev['rtk_solver']['status'], 'FIXED')

        # Wait up to 1.2 s for status.json tick
        for _ in range(25):
            if status_file.exists():
                sj = json.loads(status_file.read_text())
                if sj.get('rtk_solver', {}).get('status') == 'FIXED':
                    break
            time.sleep(0.05)
        sj = json.loads(status_file.read_text())
        self.assertEqual(sj['rtk_solver']['status'], 'FIXED')
        self.assertAlmostEqual(sj['rtk_solver']['de_m'], 12.345, delta=0.05)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_mesh_auto_discovery_auto_msm7_reconnect_and_restore(self):
        """Mesh state auto-discovery switches WAAS -> rtk_msm7, reconnects on drop, and restores WAAS when stopped."""
        gpsd = build_gpsd()
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-rtk-auto-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        mesh_state = tmp / 'mesh-state.json'
        status_file = tmp / 'status.json'

        # Start with no RTK base in mesh state
        mesh_state.write_text(json.dumps({
            'self': {'node_id': 'rover01', 'ip': '10.77.0.2', 'rtk_base_active': False},
            'peers': [],
            'rtk': {'ok': True, 'enabled': False, 'base_node_id': 'rover01', 'base_ip': '10.77.0.2', 'rtcm3_port': 57020},
        }))

        scen = SyntheticRtkScenario(de=-5.432, dn=8.765, du=-0.987, seed=7202)
        srv = BaseRtcmServer(scen)
        self.addCleanup(srv.close)
        fpty = FakePty()
        self.addCleanup(fpty.close)
        http_port = free_port()

        proc = subprocess.Popen(
            [gpsd, '--listen', '127.0.0.1', '--port', str(http_port), '--raw-port', '0', '--nmea-port', '0',
             '--device', fpty.slave_name, '--mode', 'waas',
             '--mesh-state', str(mesh_state), '--status', str(status_file)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(stop_proc, proc)

        for _ in range(60):
            fpty.drain_pair_and_ack()
            try:
                code, body = http_req(http_port, 'GET', '/api/status')
                if code == 200:
                    break
            except OSError:
                pass
            time.sleep(0.05)
        st = json.loads(body)
        self.assertEqual(st['control']['mode'], 'waas')
        self.assertEqual(st['rtk_solver']['status'], 'IDLE')

        # Role-swap regression: stepping down from rtk_base -> waas before a peer becomes base
        # must NOT pin waas and block future auto-switch to rtk_msm7!
        code, _ = http_req(http_port, 'POST', '/api/control', '{"mode":"rtk_base"}')
        self.assertEqual(code, 200)
        code, _ = http_req(http_port, 'POST', '/api/control', '{"mode":"waas"}')
        self.assertEqual(code, 200)
        fpty.drain_pair_and_ack()

        # Now advertise peer base01 in mesh state!
        mesh_state.write_text(json.dumps({
            'self': {'node_id': 'rover01', 'ip': '10.77.0.2', 'rtk_base_active': False},
            'peers': [{'node_id': 'base01', 'ip': '127.0.0.1', 'paired': True, 'online': True, 'rtk_base_active': True}],
            'rtk': {'ok': True, 'enabled': True, 'auto_detected': True, 'auto_base_node_id': 'base01',
                    'base_node_id': 'base01', 'base_ip': '127.0.0.1', 'rtcm3_port': srv.port},
        }))

        # Wait for auto-discovery -> auto-switch to rtk_msm7 + TCP connect
        for _ in range(60):
            fpty.drain_pair_and_ack()
            code, body = http_req(http_port, 'GET', '/api/status')
            st = json.loads(body)
            if st['rtk_solver']['link_state'] == 'CONNECTED' and st['control']['mode'] == 'rtk_msm7':
                break
            time.sleep(0.05)
        else:
            self.fail(f'Auto-discovery did not connect & switch to rtk_msm7: {st}')

        self.assertEqual(st['rtk_solver']['source'], 'mesh')
        self.assertEqual(st['rtk_solver']['base_node_id'], 'base01')
        self.assertTrue(st['rtk_solver']['auto_switched_msm7'])
        for _ in range(40):
            fpty.drain_pair_and_ack()
            if any('PAIR432,1' in ln for ln in fpty.rx_lines):
                break
            time.sleep(0.05)
        self.assertTrue(any('PAIR432,1' in ln for ln in fpty.rx_lines), fpty.rx_lines)

        # Feed epochs -> FIXED
        for ep in range(1, 10):
            b_m, r_m = scen.epoch_pair(ep, include_cp=True)
            srv.broadcast(b_m)
            time.sleep(0.02)
            fpty.write(r_m)
            fpty.drain_pair_and_ack()
            time.sleep(0.04)
        rs = json.loads(http_req(http_port, 'GET', '/api/status')[1])['rtk_solver']
        self.assertEqual(rs['status'], 'FIXED', rs)
        err = math.sqrt((rs['de_m'] - (-5.432)) ** 2 + (rs['dn_m'] - 8.765) ** 2 + (rs['du_m'] - (-0.987)) ** 2)
        self.assertLess(err, 0.05, rs)

        # Simulate server drop -> verify clean auto-reconnect & re-convergence!
        prev_conns = srv.connect_count
        srv.drop_all_clients()
        for _ in range(60):
            fpty.drain_pair_and_ack()
            if srv.connect_count > prev_conns:
                break
            time.sleep(0.05)
        self.assertGreater(srv.connect_count, prev_conns, 'did not auto-reconnect after base drop')

        for ep in range(11, 20):
            b_m, r_m = scen.epoch_pair(ep, include_cp=True)
            srv.broadcast(b_m)
            time.sleep(0.02)
            fpty.write(r_m)
            fpty.drain_pair_and_ack()
            time.sleep(0.04)
        rs = json.loads(http_req(http_port, 'GET', '/api/status')[1])['rtk_solver']
        self.assertEqual(rs['status'], 'FIXED', rs)

        # Stop solving via POST /api/control -> must restore WAAS mode ($PAIR432,-1) with valid un-truncated JSON!
        fpty.rx_lines.clear()
        code, cbody = http_req(http_port, 'POST', '/api/control', '{"action":"rtk_solve","enabled":false}')
        self.assertEqual(code, 200, cbody)
        cj = json.loads(cbody)
        self.assertTrue(cj['ok'])
        for _ in range(30):
            fpty.drain_pair_and_ack()
            if any('PAIR432,-1' in ln for ln in fpty.rx_lines):
                break
            time.sleep(0.05)
        st = json.loads(http_req(http_port, 'GET', '/api/status')[1])
        self.assertEqual(st['control']['mode'], 'waas')
        self.assertEqual(st['rtk_solver']['status'], 'IDLE')
        self.assertFalse(st['rtk_solver']['auto_switched_msm7'])
        self.assertTrue(any('PAIR432,-1' in ln for ln in fpty.rx_lines), fpty.rx_lines)

        # Re-enable auto mesh, then manually pin WAAS via POST /api/control {"mode":"waas"}:
        # manual operator mode must NOT be overridden back to rtk_msm7 on subsequent poll ticks!
        code, cbody = http_req(http_port, 'POST', '/api/control', '{"action":"rtk_solve","enabled":true,"auto":true}')
        self.assertEqual(code, 200, cbody)
        for _ in range(40):
            fpty.drain_pair_and_ack()
            st = json.loads(http_req(http_port, 'GET', '/api/status')[1])
            if st['control']['mode'] == 'rtk_msm7':
                break
            time.sleep(0.05)
        self.assertEqual(st['control']['mode'], 'rtk_msm7')
        code, _ = http_req(http_port, 'POST', '/api/control', '{"mode":"waas"}')
        self.assertEqual(code, 200)
        time.sleep(0.35)
        st = json.loads(http_req(http_port, 'GET', '/api/status')[1])
        self.assertEqual(st['control']['mode'], 'waas')

    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_two_node_meshd_rtk_base_auto_advertisement_and_override(self):
        """Two live w1700k-meshd nodes: Node A has rtk_base in gps status.json -> Node B auto-discovers it
        in /api/rtk and state.json, while explicit POST /api/rtk overrides are preserved."""
        meshd = build_meshd()
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-mesh-rtk-'))
        self.addCleanup(shutil.rmtree, tmp, True)

        run_a, run_b = tmp / 'a', tmp / 'b'
        run_a.mkdir()
        run_b.mkdir()
        gps_a = tmp / 'gps_a.json'
        gps_b = tmp / 'gps_b.json'
        gps_a.write_text(json.dumps({
            'state': 'fix', 'mode': 'rtk_base', 'have_fix': True, 'lat': 10.0, 'lon': 20.0,
            'control': {'mode': 'rtk_base', 'hw_rtcm_mode': 2, 'hw_rtcm_1005': 1, 'hw_rtcm_ephem': 1},
        }))
        gps_b.write_text(json.dumps({
            'state': 'fix', 'mode': 'waas', 'have_fix': True, 'lat': 10.0001, 'lon': 20.0001,
            'control': {'mode': 'waas', 'hw_rtcm_mode': -1, 'hw_rtcm_1005': 0, 'hw_rtcm_ephem': 0},
        }))

        udp_a, udp_b = free_udp_port(), free_udp_port()
        http_a, http_b = free_port(), free_port()

        def spawn_node(run_dir, nid, mac, udp_p, peer_p, http_p, gps_path):
            return subprocess.Popen(
                [meshd, '--run-dir', str(run_dir), '--node-id', nid, '--mac', mac,
                 '--udp-bind', '127.0.0.1', '--udp-port', str(udp_p),
                 '--no-mcast', '--no-bcast', '--peers', f'127.0.0.1:{peer_p}',
                 '--http-listen', '127.0.0.1', '--http-port', str(http_p),
                 '--trust', 'open', '--allow-open-loopback', '--beacon-ms', '150',
                 '--gps-status', str(gps_path)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )

        pa = spawn_node(run_a, 'base01', '02:00:00:00:01:01', udp_a, udp_b, http_a, gps_a)
        pb = spawn_node(run_b, 'rover01', '02:00:00:00:01:02', udp_b, udp_a, http_b, gps_b)
        self.addCleanup(stop_proc, pa)
        self.addCleanup(stop_proc, pb)

        # Wait for Node B to receive Node A's MESH_FLAG_RTK_BASE beacon
        rtk_b = None
        for _ in range(60):
            try:
                code, body = http_req(http_b, 'GET', '/api/rtk')
                if code == 200:
                    j = json.loads(body)
                    if j.get('enabled') and j.get('auto_base_node_id') == 'base01':
                        rtk_b = j
                        break
            except OSError:
                pass
            time.sleep(0.05)
        self.assertIsNotNone(rtk_b, 'Node B did not auto-discover base01 RTK base from UDP beacons')
        self.assertTrue(rtk_b['auto_detected'])
        self.assertEqual(rtk_b['base_node_id'], 'base01')
        self.assertEqual(rtk_b['base_ip'], '127.0.0.1')
        self.assertEqual(rtk_b['rtcm3_port'], 57020)

        # Verify state.json on Node B also reflects rtk + peer rtk_base_active
        st_b = json.loads((run_b / 'state.json').read_text())
        self.assertTrue(st_b['rtk']['enabled'])
        self.assertEqual(st_b['rtk']['auto_base_node_id'], 'base01')
        self.assertEqual(st_b['rtk']['rtcm3_port'], 57020)
        self.assertTrue(any(p['node_id'] == 'base01' and p['rtk_base_active'] for p in st_b['peers']))

        # Explicit POST /api/rtk {"enabled":false} override must be preserved!
        code, body = http_req(http_b, 'POST', '/api/rtk', '{"enabled":false}')
        self.assertEqual(code, 200, body)
        self.assertFalse(json.loads(body)['enabled'])
        time.sleep(0.4)
        code, body = http_req(http_b, 'GET', '/api/rtk')
        j = json.loads(body)
        self.assertFalse(j['enabled'])
        self.assertEqual(j['auto_base_node_id'], 'base01')

        # If Node A's GPS becomes powered off / disconnected, Node A must clear rtk_base_active!
        gps_a.write_text(json.dumps({
            'state': 'off', 'mode': 'rtk_base', 'have_fix': False,
            'control': {'mode': 'rtk_base', 'hw_rtcm_mode': 2, 'hw_rtcm_1005': 1},
        }))
        for _ in range(60):
            st_a = json.loads((run_a / 'state.json').read_text())
            if not st_a['self']['rtk_base_active']:
                break
            time.sleep(0.05)
        self.assertFalse(st_a['self']['rtk_base_active'])

    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_security_loopback_rejection_and_invalid_endpoints(self):
        """When not bound to loopback (0.0.0.0), POST rtk_solve rejects 127.0.0.0/8, multicast, 0.0.0.0, bad ports,
        and rejects rover solving while local mode is rtk_base."""
        gpsd = build_gpsd()
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-rtk-sec-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        fpty = FakePty()
        self.addCleanup(fpty.close)
        http_port = free_port()

        proc = subprocess.Popen(
            [gpsd, '--listen', '0.0.0.0', '--port', str(http_port), '--raw-port', '0', '--nmea-port', '0',
             '--device', fpty.slave_name, '--mode', 'waas', '--mesh-state', str(tmp / 'absent.json')],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(stop_proc, proc)

        for _ in range(60):
            try:
                code, _ = http_req(http_port, 'GET', '/api/status')
                if code == 200:
                    break
            except OSError:
                time.sleep(0.05)

        for bad_base in (
            '127.0.0.1:57020',
            '127.1.2.3:57020',
            '0.0.0.0:57020',
            '224.0.0.1:57020',
            '255.255.255.255:57020',
            '10.77.0.2:0',
            '10.77.0.2:70000',
            'not-an-ip:57020',
        ):
            code, body = http_req(http_port, 'POST', '/api/control',
                                  json.dumps({'action': 'rtk_solve', 'enabled': True, 'base': bad_base}))
            self.assertEqual(code, 400, f'expected 400 for {bad_base}, got {code}: {body}')

        # Switch to rtk_base -> rover rtk_solve must be rejected with 400
        code, _ = http_req(http_port, 'POST', '/api/control', '{"mode":"rtk_base"}')
        self.assertEqual(code, 200)
        code, body = http_req(http_port, 'POST', '/api/control',
                              '{"action":"rtk_solve","enabled":true,"base":"10.77.0.2:57020"}')
        self.assertEqual(code, 400, body)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_uart_swfc_0x77_unescape_for_rtcm1005_and_raw_tcp(self):
        """AG3352Q UART0 escapes 0x11->77 EE, 0x13->77 EC, 0x77->77 88 (notably breaking 1005 length=0x13).
        Verify w1700k-gpsd unescapes across read() boundaries before both gnss_feed() and :57020 raw TCP."""
        gpsd = build_gpsd()
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-rtk-swfc-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        fpty = FakePty()
        self.addCleanup(fpty.close)
        http_port = free_port()
        raw_port = free_port()

        proc = subprocess.Popen(
            [gpsd, '--listen', '127.0.0.1', '--port', str(http_port),
             '--raw-port', str(raw_port), '--nmea-port', '0',
             '--device', fpty.slave_name, '--mode', 'rtk_base',
             '--mesh-state', str(tmp / 'absent.json')],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(stop_proc, proc)

        for _ in range(60):
            try:
                code, _ = http_req(http_port, 'GET', '/api/status')
                if code == 200:
                    break
            except OSError:
                time.sleep(0.05)

        raw_sock = socket.create_connection(('127.0.0.1', raw_port), timeout=2.0)
        raw_sock.settimeout(2.0)
        self.addCleanup(raw_sock.close)

        # Build a valid RTCM3 1005 frame (length = 19 = 0x13!) plus a 1019 ephemeris frame
        base_ecef = lla_to_ecef(37.422, -122.084, 30.0)
        f1005 = encode_1005(3335, base_ecef)
        self.assertEqual(f1005[2], 0x13, 'RTCM 1005 payload length must be 0x13 (XOFF)')
        ephs = build_constellation(37.422, -122.084, base_ecef, 100000.0)
        f1019 = encode_1019(ephs[0])
        # Also include raw 0x11, 0x13, 0x77 bytes in trailing marker to verify all 3 escape mappings
        plain = f1005 + f1019 + b'\x11\x13\x77'

        def swfc_escape(data: bytes) -> bytes:
            out = bytearray()
            for b in data:
                if b in (0x11, 0x13, 0x77):
                    out.append(0x77)
                    out.append((~b) & 0xff)
                else:
                    out.append(b)
            return bytes(out)

        escaped = swfc_escape(plain)
        # Verify 1005 header became D3 00 77 EC and split write right between 0x77 and 0xEC!
        self.assertEqual(escaped[:4], b'\xd3\x00\x77\xec')
        fpty.write(escaped[:3])
        time.sleep(0.02)
        fpty.write(escaped[3:])

        # Raw TCP client on :57020 must receive the exact unescaped bytes
        got = bytearray()
        deadline = time.monotonic() + 2.0
        while len(got) < len(plain) and time.monotonic() < deadline:
            chunk = raw_sock.recv(4096)
            if not chunk:
                break
            got.extend(chunk)
        self.assertEqual(bytes(got), plain)

        # Local parser must decode both 1005 and 1019 with 0 bad CRCs
        st = None
        for _ in range(40):
            st = json.loads(http_req(http_port, 'GET', '/api/status')[1])
            if st['rtcm']['frames'] >= 2:
                break
            time.sleep(0.05)
        self.assertEqual(st['rtcm']['bad_crc'], 0)
        self.assertEqual(st['rtcm']['frames'], 2)
        types = {t['type']: t['count'] for t in st['rtcm']['types']}
        self.assertEqual(types.get(1005), 1)
        self.assertEqual(types.get(1019), 1)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_e2e_mixed_gnss_galileo_beidou_fixed_rtk(self):
        """E2E w1700k-gpsd: 2 GPS + 3 GAL + 2 BDS (1019/1046/1042 + 1077->1087->1097->1127->1117)
        with inter-system biases -> DGPS < 0.5 m and LAMBDA FIXED < 0.01 m."""
        gpsd = build_gpsd()
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-rtk-mgnss-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        status_file = tmp / 'status.json'

        base_lat, base_lon, base_alt = 10.0, 20.0, 100.0
        true_enu = (14.250, -5.500, 1.750)
        base_ecef = lla_to_ecef(base_lat, base_lon, base_alt)
        d_ecef = enu_to_ecef_delta(base_lat, base_lon, *true_enu)
        rover_ecef = tuple(base_ecef[k] + d_ecef[k] for k in range(3))
        tow0 = 240000.0

        def pick_sats(sys_name, prns, els, azs, sqrt_a, inc_deg):
            toe = math.floor(((tow0 - BDS_TO_GPS_S) if sys_name == 'C' else tow0) / 8.0) * 8.0
            if sys_name == 'E':
                toe = math.floor(tow0 / 60.0) * 60.0
            out = []
            for prn, tel, taz in zip(prns, els, azs):
                best_err, best = 1e9, None
                for ir in range(36):
                    for im in range(36):
                        cand = {
                            'sys': sys_name, 'prn': prn, 'toe': toe, 'sqrt_a': sqrt_a,
                            'e': 0.003, 'i0': inc_deg * D2R,
                            'omg0': (ir * 10.0 - 180.0) * D2R, 'omg': 15.0 * D2R,
                            'm0': (im * 10.0 - 180.0) * D2R, 'omgd': -8.0e-9,
                        }
                        sat = sat_ecef_at(cand, tow0 - 0.08)
                        d = (sat[0] - base_ecef[0], sat[1] - base_ecef[1], sat[2] - base_ecef[2])
                        enu = ecef_to_enu(base_lat, base_lon, d)
                        el = math.atan2(enu[2], math.hypot(enu[0], enu[1]))
                        if el < 15.0 * D2R or el > 85.0 * D2R:
                            continue
                        az = math.atan2(enu[0], enu[1]) % (2.0 * PI)
                        daz = abs(math.atan2(math.sin(az - taz * D2R), math.cos(az - taz * D2R)))
                        err = abs(el - tel * D2R) + 0.6 * daz
                        if err < best_err:
                            best_err, best = err, cand
                assert best is not None
                out.append(best)
            return out

        g_ephs = pick_sats('G', [7, 22], [74.0, 26.0], [15.0, 195.0], 5153.65, 55.0)
        e_ephs = pick_sats('E', [4, 23, 31], [68.0, 30.0, 42.0], [65.0, 145.0, 295.0], 5440.6, 56.0)
        c_ephs = pick_sats('C', [12, 20], [62.0, 28.0], [240.0, 85.0], 5282.6, 55.0)
        g_ambs, e_ambs, c_ambs = [120, -245], [-88, 317, -163], [409, -72]
        rng = random.Random(9001)

        class MixedScenario:
            preamble = (
                encode_1005(33, base_ecef) +
                b''.join(encode_1019(e) for e in g_ephs) +
                b''.join(encode_1046(e) for e in e_ephs) +
                b''.join(encode_1042(e) for e in c_ephs)
            )

        def make_sys_obs(ephs, ambs, tow, isb_m, lam):
            pr_b, cp_b, pr_r, cp_r = [], [], [], []
            for e, amb in zip(ephs, ambs):
                sat = sat_ecef_at(e, tow - 0.08)
                rb0 = geodist(sat, base_ecef)
                sat = sat_ecef_at(e, tow - rb0 / CLIGHT)
                rb = geodist(sat, base_ecef)
                rr = geodist(sat, rover_ecef)
                pr_b.append(rb + 6.0 + 1200.0 + isb_m + rng.gauss(0.0, 0.08))
                pr_r.append(rr + 6.0 - 800.0 + rng.gauss(0.0, 0.08))
                cp_b.append((rb + 6.0 + 1200.0 + isb_m + rng.gauss(0.0, 0.001)) / lam)
                cp_r.append((rr + 6.0 - 800.0 + rng.gauss(0.0, 0.001)) / lam + amb)
            return pr_b, cp_b, pr_r, cp_r

        def epoch_frames(ep, include_cp):
            tow = tow0 + float(ep)
            lks = [100 + ep] * 3
            gp_b, gc_b, gp_r, gc_r = make_sys_obs(g_ephs, g_ambs, tow, 0.0, LAMBDA_L1)
            ep_b, ec_b, ep_r, ec_r = make_sys_obs(e_ephs, e_ambs, tow, 18.5, LAMBDA_E1)
            cpb, ccb, cpr, ccr = make_sys_obs(c_ephs, c_ambs, tow, -24.0, LAMBDA_B1I)
            b_chain = (
                encode_msm7(33, tow, [e['prn'] for e in g_ephs], gp_b, gc_b, lks[:2], include_cp, 1077, 'G', 1) +
                encode_msm_stub(1087, 33, tow, 1) +
                encode_msm7(33, tow, [e['prn'] for e in e_ephs], ep_b, ec_b, lks[:3], include_cp, 1097, 'E', 1) +
                encode_msm7(33, tow, [e['prn'] for e in c_ephs], cpb, ccb, lks[:2], include_cp, 1127, 'C', 1) +
                encode_msm_stub(1117, 33, tow, 0)
            )
            r_chain = (
                encode_msm7(0, tow, [e['prn'] for e in g_ephs], gp_r, gc_r, lks[:2], include_cp, 1077, 'G', 1) +
                encode_msm_stub(1087, 0, tow, 1) +
                encode_msm7(0, tow, [e['prn'] for e in e_ephs], ep_r, ec_r, lks[:3], include_cp, 1097, 'E', 1) +
                encode_msm7(0, tow, [e['prn'] for e in c_ephs], cpr, ccr, lks[:2], include_cp, 1127, 'C', 1) +
                encode_msm_stub(1117, 0, tow, 0)
            )
            return b_chain, r_chain

        srv = BaseRtcmServer(MixedScenario())
        self.addCleanup(srv.close)
        fpty = FakePty()
        self.addCleanup(fpty.close)
        http_port = free_port()

        proc = subprocess.Popen(
            [gpsd, '--listen', '127.0.0.1', '--port', str(http_port), '--raw-port', '0', '--nmea-port', '0',
             '--device', fpty.slave_name, '--mode', 'rtk_msm7',
             '--rtk-base', f'127.0.0.1:{srv.port}', '--status', str(status_file)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(stop_proc, proc)

        for _ in range(80):
            fpty.drain_pair_and_ack()
            try:
                code, body = http_req(http_port, 'GET', '/api/status')
                if code == 200 and json.loads(body)['rtk_solver']['link_state'] == 'CONNECTED':
                    break
            except OSError:
                pass
            time.sleep(0.05)
        else:
            self.fail('w1700k-gpsd did not connect to Base RTCM3 server')

        # 1) Code-only epoch -> DGPS < 0.5 m with 2 GPS + 3 GAL + 2 BDS
        b_m, r_m = epoch_frames(1, include_cp=False)
        srv.broadcast(b_m)
        time.sleep(0.03)
        fpty.write(r_m)
        fpty.drain_pair_and_ack()
        time.sleep(0.08)
        rs = json.loads(http_req(http_port, 'GET', '/api/status')[1])['rtk_solver']
        self.assertEqual(rs['status'], 'DGPS', rs)
        self.assertEqual(rs['common_sats'], 7, rs)
        self.assertEqual(rs['common_gps'], 2, rs)
        self.assertEqual(rs['common_gal'], 3, rs)
        self.assertEqual(rs['common_bds'], 2, rs)
        self.assertEqual(rs['eph_count'], 7, rs)
        dgps_err = math.sqrt((rs['de_m'] - true_enu[0]) ** 2 + (rs['dn_m'] - true_enu[1]) ** 2 + (rs['du_m'] - true_enu[2]) ** 2)
        self.assertLess(dgps_err, 0.50, rs)

        # 2) Carrier-phase epochs -> LAMBDA FIXED < 0.01 m
        for ep in range(2, 13):
            b_m, r_m = epoch_frames(ep, include_cp=True)
            srv.broadcast(b_m)
            time.sleep(0.02)
            fpty.write(r_m)
            fpty.drain_pair_and_ack()
            time.sleep(0.05)

        rs = json.loads(http_req(http_port, 'GET', '/api/status')[1])['rtk_solver']
        self.assertEqual(rs['status'], 'FIXED', rs)
        self.assertEqual(rs['fix_quality'], 4)
        self.assertGreaterEqual(rs['ratio'], 3.0)
        self.assertEqual(rs['common_sats'], 7)
        self.assertEqual(rs['phase_sats'], 7)
        fixed_err = math.sqrt((rs['de_m'] - true_enu[0]) ** 2 + (rs['dn_m'] - true_enu[1]) ** 2 + (rs['du_m'] - true_enu[2]) ** 2)
        self.assertLess(fixed_err, 0.01, rs)


if __name__ == '__main__':
    unittest.main()
