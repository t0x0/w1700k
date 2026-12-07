# SPDX-License-Identifier: MIT
"""End-to-end tests for OpenIPC / WFB-ng 5.8 GHz Digital HD FPV Live Player (w1700k-wfbd, T2-08).

Covers:
  1. C11 ASAN+UBSAN harness (`tests/wfb_check.c`): RFC 7539 ChaCha20-Poly1305 AEAD,
     RFC 6455 WebSocket accept key, GF(2^8) Cauchy RS FEC erasure recovery (8/12, 16/24, 32/64),
     encrypted WFB-ng key+data & wrong-key reject, H.264/H.265 RTP depacketization, fuzzing.
  2. SPA hygiene & JS syntax: zero CDNs, zero innerHTML/outerHTML/document.write, relative `./`
     URLs, valid JS syntax via `node --check`.
  3. Synthetic WFB-ng PCAPng stream (Radiotap + 802.11 MAC 57:42:... + RS FEC k=4/n=6 with 2
     dropped data shards + RTP H.264 SPS/PPS/FU-A IDR) fed via `--replay` AND live mock TCP
     `:57012`, verifying `/api/status`, SSE `/events`, binary WebSocket `/ws/video` Annex-B NAL
     delivery, Ping/Pong, and key non-leakage.
  4. `--demo` mode + Hub `/svc/wfb/` single-origin reverse proxy INCLUDING proxied WebSocket
     `/svc/wfb/ws/video` bidirectional tunnel & Hub `/api/services` integration.
  5. Overlay script `w1700k-wfb` POSIX syntax (`sh -n`) and `args` output.
"""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
WFB_DIR = ROOT / 'services/wfb'
WFB_BIN = WFB_DIR / 'build/host/w1700k-wfbd'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
WFB_HTML = WFB_DIR / 'web/index.html'
WFB_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-wfb'

# ---- Pure-Python GF(2^8) 0x11d Cauchy RS Encoder (matching services/wfb/src/wfb_fec.c) ----

_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_GF_INV = [0] * 256


def _init_gf():
    x = 1
    for i in range(255):
        _GF_EXP[i] = x
        _GF_EXP[i + 255] = x
        _GF_LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11d
    _GF_EXP[510] = _GF_EXP[0]
    _GF_EXP[511] = _GF_EXP[1]
    for i in range(1, 256):
        _GF_INV[i] = _GF_EXP[255 - _GF_LOG[i]]


_init_gf()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def rs_cauchy_encode(k: int, n: int, data_shards: list[bytes]) -> list[bytes]:
    assert len(data_shards) == k
    max_len = max(len(s) for s in data_shards)
    padded = [s + b'\x00' * (max_len - len(s)) for s in data_shards]
    parity = []
    for p in range(n - k):
        row = k + p
        out = bytearray(max_len)
        for j in range(k):
            coeff = _GF_INV[row ^ j]
            src = padded[j]
            for i in range(max_len):
                out[i] ^= _gf_mul(coeff, src[i])
        parity.append(bytes(out))
    return parity


# ---- Pure-Python Synthetic WFB-ng PCAPng Builder (Radiotap + 802.11 + WFB + RS FEC + RTP) ----

def _make_radiotap(freq_mhz: int = 5745, rssi_dbm: int = -52, noise_dbm: int = -95, rate_500k: int = 36) -> bytes:
    # Present: flags(1) | rate(2) | channel(3) | dbm_antsignal(5) | dbm_antnoise(6)
    present = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5) | (1 << 6)
    body = struct.pack('<BBHHbb', 0, rate_500k, freq_mhz, 0x0140, rssi_dbm, noise_dbm)
    hdr_len = 8 + len(body)
    return struct.pack('<BBHI', 0, 0, hdr_len, present) + body


def _make_80211_wfb(channel_id: int, wfb_payload: bytes) -> bytes:
    # 24-byte 802.11 Data header (type=2, subtype=0) with WFB-ng MAC 57:42:<be32 channel_id>
    mac = b'\x57\x42' + struct.pack('>I', channel_id)
    da = b'\xff\xff\xff\xff\xff\xff'
    hdr = struct.pack('<HH', 0x0008, 0) + da + mac + mac + struct.pack('<H', 0)
    return hdr + wfb_payload


def _pcapng_block(btype: int, body: bytes) -> bytes:
    pad = (-len(body)) & 3
    total = 12 + len(body) + pad
    return struct.pack('<II', btype, total) + body + (b'\x00' * pad) + struct.pack('<I', total)


def _make_rtp(seq: int, ts: int, marker: bool, payload: bytes) -> bytes:
    b1 = 96 | (0x80 if marker else 0)
    return struct.pack('>BBHII', 0x80, b1, seq & 0xffff, ts & 0xffffffff, 0x57464231) + payload


def _build_demo_sps_pps_idr() -> tuple[bytes, bytes, bytes]:
    # Minimal valid H.264 Baseline 128x96 SPS (avc1.42e01e), PPS, and 1500-byte IDR payload
    # Exact bit-packed SPS matching wfb_demo_build_sps:
    # profile=66, constr=0xe0, level=30, ue(0)=1, ue(0)=1, ue(2)=011, ue(1)=010, gaps=0,
    # ue(7)=0001000, ue(5)=00110, frame_mbs=1, direct_8x8=1, crop=0, vui=0, rbsp_stop=1
    bits = (
        f'{66:08b}{0xe0:08b}{30:08b}'
        '1' '1' '011' '010' '0' '0001000' '00110' '1' '1' '0' '0' '1'
    )
    bits += '0' * ((-len(bits)) & 7)
    sps = bytes([0x67]) + bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    pps = bytes([0x68, 0xce, 0x3c, 0x80])
    idr = bytes([0x65]) + bytes((i * 19 + 7) & 0xff for i in range(1499))
    return sps, pps, idr


def build_synthetic_wfb_pcapng(channel_id: int = 0x76696400, drop_indices: tuple[int, ...] = (0, 2)) -> bytes:
    """Build a complete PCAPng capture with WFB_PACKET_KEY + RS(4,6) WFB_PACKET_DATA (2 shards dropped)."""
    shb = _pcapng_block(0x0a0d0d0a, struct.pack('<IHHq', 0x1a2b3c4d, 1, 0, -1))
    idb = _pcapng_block(0x00000001, struct.pack('<HHI', 127, 0, 65535))  # DLT 127 Radiotap
    blocks = [shb, idb]

    def add_pkt(wfb_pl: bytes):
        raw = _make_radiotap() + _make_80211_wfb(channel_id, wfb_pl)
        epb_body = struct.pack('<IIIII', 0, 0, 0, len(raw), len(raw)) + raw
        blocks.append(_pcapng_block(0x00000006, epb_body))

    # 1. Plaintext WFB_PACKET_KEY (epoch=1, ch_id, fec_type=1, k=4, n=6)
    sess_data = struct.pack('>QIBBBB', 1, channel_id, 1, 4, 6, 0) + (b'\x00' * 32)
    key_pkt = bytes([0x02]) + (b'\x00' * 12) + sess_data
    add_pkt(key_pkt)

    # 2. Build 4 data shards: SPS, PPS, FU-A start, FU-A end
    sps, pps, idr = _build_demo_sps_pps_idr()
    rtp0 = _make_rtp(1, 9000, False, sps)
    rtp1 = _make_rtp(2, 9000, False, pps)
    fua_start = bytes([(idr[0] & 0xe0) | 28, 0x80 | (idr[0] & 0x1f)]) + idr[1:751]
    fua_end = bytes([(idr[0] & 0xe0) | 28, 0x40 | (idr[0] & 0x1f)]) + idr[751:]
    rtp2 = _make_rtp(3, 9000, False, fua_start)
    rtp3 = _make_rtp(4, 9000, True, fua_end)

    data_shards = [
        struct.pack('>BH', 0, len(rtp0)) + rtp0,
        struct.pack('>BH', 0, len(rtp1)) + rtp1,
        struct.pack('>BH', 0, len(rtp2)) + rtp2,
        struct.pack('>BH', 0, len(rtp3)) + rtp3,
    ]
    parity_shards = rs_cauchy_encode(4, 6, data_shards)
    all_shards = data_shards + parity_shards

    for frag_idx, shard in enumerate(all_shards):
        if frag_idx in drop_indices:
            continue
        data_nonce = (0 << 8) | frag_idx
        wfb_data = struct.pack('>BQ', 0x01, data_nonce) + shard
        add_pkt(wfb_data)

    return b''.join(blocks)


# ---- Minimal RFC 6455 WebSocket Client Helper (std lib only) ----

def ws_connect(host: str, port: int, path: str, timeout: float = 5.0) -> tuple[socket.socket, bytes]:
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    key = base64.b64encode(os.urandom(16)).decode('ascii')
    expected_accept = base64.b64encode(
        hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode('ascii')).digest()
    ).decode('ascii')
    req = (
        f'GET {path} HTTP/1.1\r\n'
        f'Host: {host}:{port}\r\n'
        f'Upgrade: websocket\r\n'
        f'Connection: Upgrade\r\n'
        f'Sec-WebSocket-Key: {key}\r\n'
        f'Sec-WebSocket-Version: 13\r\n\r\n'
    ).encode('ascii')
    sock.sendall(req)
    buf = b''
    while b'\r\n\r\n' not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError('EOF during WebSocket handshake')
        buf += chunk
    hdr_bytes, leftover = buf.split(b'\r\n\r\n', 1)
    hdr_text = hdr_bytes.decode('latin-1')
    if '101 Switching Protocols' not in hdr_text:
        sock.close()
        raise AssertionError(f'Expected 101 Switching Protocols, got: {hdr_text!r}')
    if f'Sec-WebSocket-Accept: {expected_accept}' not in hdr_text:
        sock.close()
        raise AssertionError(f'Bad Sec-WebSocket-Accept in: {hdr_text!r}')
    return sock, leftover


def ws_recv_frame(sock: socket.socket, buf: bytearray) -> tuple[int, bytes]:
    def ensure(n: int):
        while len(buf) < n:
            chunk = sock.recv(8192)
            if not chunk:
                raise EOFError('WebSocket closed')
            buf.extend(chunk)

    ensure(2)
    b0, b1 = buf[0], buf[1]
    opcode = b0 & 0x0f
    plen = b1 & 0x7f
    off = 2
    if plen == 126:
        ensure(4)
        plen = struct.unpack('>H', buf[2:4])[0]
        off = 4
    elif plen == 127:
        ensure(10)
        plen = struct.unpack('>Q', buf[2:10])[0]
        off = 10
    ensure(off + plen)
    payload = bytes(buf[off:off + plen])
    del buf[:off + plen]
    return opcode, payload


def ws_send_masked(sock: socket.socket, opcode: int, payload: bytes):
    mask = b'\x12\x34\x56\x78'
    assert len(payload) < 126
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    sock.sendall(bytes([0x80 | opcode, 0x80 | len(payload)]) + mask + masked)


def wait_port_file(path: Path, timeout: float = 5.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            txt = path.read_text().strip()
            if txt.isdigit() and int(txt) > 0:
                return int(txt)
        time.sleep(0.02)
    raise AssertionError(f'port file {path} was not written')


def http_req(port: int, method: str, path: str, body: bytes | None = None,
             headers: dict[str, str] | None = None, timeout: float = 5.0) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


class WfbUnitAndHygieneTest(unittest.TestCase):
    def test_c_harness_asan_ubsan(self):
        gcc = shutil.which('gcc')
        self.assertIsNotNone(gcc, 'gcc required for ASAN/UBSAN C harness')
        with tempfile.TemporaryDirectory(prefix='wfb-asan-') as td:
            exe = Path(td) / 'wfb_check'
            cmd = [
                gcc, '-std=gnu11', '-Os', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                f'-I{WFB_DIR / "src"}',
                str(ROOT / 'tests/wfb_check.c'),
                str(WFB_DIR / 'src/wfb_crypto.c'),
                str(WFB_DIR / 'src/wfb_fec.c'),
                str(WFB_DIR / 'src/wfb_video.c'),
                str(WFB_DIR / 'src/wfb_pcap.c'),
                str(WFB_DIR / 'src/wfb_proto.c'),
                '-o', str(exe),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True, check=False, timeout=30)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn('wfb_check: ALL PASSED', run.stdout)

    def test_spa_hygiene_zero_cdn_zero_innerhtml_and_node_check(self):
        html = WFB_HTML.read_text(encoding='utf-8')
        # Zero external CDNs
        self.assertNotRegex(html, r'https?://', 'SPA must have zero external URLs/CDNs')
        # Zero innerHTML / outerHTML / document.write
        self.assertNotIn('innerHTML', html)
        self.assertNotIn('outerHTML', html)
        self.assertNotIn('document.write', html)
        # Strictly relative URLs for :57031 and /svc/wfb/
        self.assertIn('./api/status', html)
        self.assertIn('./api/control', html)
        self.assertIn('./events', html)
        self.assertIn('./ws/video', html)
        # WebCodecs VideoDecoder + graceful fallback
        self.assertIn('VideoDecoder', html)
        self.assertIn('EncodedVideoChunk', html)

        node = shutil.which('node')
        if node:
            m = re.search(r'<script>(.*)</script>', html, re.S)
            self.assertIsNotNone(m)
            with tempfile.NamedTemporaryFile(suffix='.js', mode='w', delete=False, encoding='utf-8') as tf:
                tf.write(m.group(1))
                js_path = tf.name
            try:
                r = subprocess.run([node, '--check', js_path], capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 0, r.stderr)
            finally:
                os.unlink(js_path)

    def test_overlay_script_syntax_and_args(self):
        sh_res = subprocess.run(['sh', '-n', str(WFB_SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(sh_res.returncode, 0, sh_res.stderr)
        with tempfile.TemporaryDirectory(prefix='wfb-script-') as td:
            tmp = Path(td)
            conf = tmp / 'wfb.conf'
            keyf = tmp / 'gs.key'
            keyf.write_text('aa' * 32 + '\n', encoding='utf-8')
            conf.write_text(
                f'WFB_PORT=57031\n'
                f'WFB_CHANNEL_ID=0x76696400\n'
                f'WFB_KEY_FILE={keyf}\n',
                encoding='utf-8',
            )
            env = dict(os.environ, W1700K_WFB_CONF=str(conf), W1700K_WFB_RUN=str(tmp / 'run'),
                       W1700K_SNIFFER_CONF=str(tmp / 'missing.conf'),
                       W1700K_NETWORK_CONF=str(tmp / 'missing-net.conf'))
            r = subprocess.run(['sh', str(WFB_SCRIPT), 'args'], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            args = r.stdout.splitlines()
            self.assertEqual(args[args.index('--port') + 1], '57031')
            self.assertEqual(args[args.index('--sniffer-host') + 1], '127.0.0.1')
            self.assertEqual(args[args.index('--sniffer-port') + 1], '57012')
            self.assertEqual(args[args.index('--channel-id') + 1], '0x76696400')
            self.assertEqual(args[args.index('--key-file') + 1], str(keyf))


@unittest.skipUnless(WFB_BIN.is_file(), f'build {WFB_BIN} first (uv run services/wfb/build.py host)')
class WfbEndToEndTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-wfb-e2e-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            if p.stdout:
                p.stdout.close()
            if p.stderr:
                p.stderr.close()

    def _spawn(self, argv: list[str]) -> subprocess.Popen:
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.procs.append(p)
        return p

    def test_replay_pcapng_rs_fec_sse_and_ws_nal_delivery(self):
        pcap_path = self.tmp / 'wfb_stream.pcapng'
        pcap_path.write_bytes(build_synthetic_wfb_pcapng(channel_id=0x76696400, drop_indices=(0, 2)))
        port_file = self.tmp / 'port'
        status_file = self.tmp / 'status.json'

        self._spawn([
            str(WFB_BIN),
            '--listen', '127.0.0.1', '--port', '0',
            '--replay', str(pcap_path), '--loop',
            '--port-file', str(port_file),
            '--status', str(status_file),
        ])
        port = wait_port_file(port_file)

        # Wait until RS FEC has recovered dropped shards & H.264 SPS/PPS/IDR parsed
        deadline = time.monotonic() + 5.0
        st = {}
        while time.monotonic() < deadline:
            code, raw = http_req(port, 'GET', '/api/status')
            self.assertEqual(code, 200)
            st = json.loads(raw)
            if st.get('idr_count', 0) >= 1 and st.get('fec_recovered', 0) >= 2:
                break
            time.sleep(0.05)

        self.assertEqual(st['mode'], 'replay')
        self.assertEqual(st['active_channel_id'], 0x76696400)
        self.assertEqual(st['codec'], 'h264')
        self.assertEqual(st['codec_str'], 'avc1.42e01e')
        self.assertEqual(st['width'], 128)
        self.assertEqual(st['height'], 96)
        self.assertEqual(st['freq_mhz'], 5745)
        self.assertEqual(st['rssi_dbm'], -52)
        self.assertEqual(st['snr_db'], 43)
        self.assertEqual(st['fec_k'], 4)
        self.assertEqual(st['fec_n'], 6)
        self.assertGreaterEqual(st['fec_recovered'], 2)
        self.assertGreaterEqual(st['blocks_ok'], 1)
        self.assertTrue(st['has_sps'])
        self.assertTrue(st['has_pps'])

        # GET / returns SPA HTML
        code_h, html = http_req(port, 'GET', '/')
        self.assertEqual(code_h, 200)
        self.assertIn(b'VideoDecoder', html)

        # GET /events SSE delivers valid event: status JSON
        s_sse = socket.create_connection(('127.0.0.1', port), timeout=5.0)
        try:
            s_sse.sendall(b'GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
            data = b''
            t0 = time.monotonic()
            while b'event: status\ndata: ' not in data and time.monotonic() - t0 < 3.0:
                data += s_sse.recv(4096)
            self.assertIn(b'text/event-stream', data)
            m = re.search(rb'event: status\ndata: (\{.*\})\n', data)
            self.assertIsNotNone(m, data)
            ev_json = json.loads(m.group(1))
            self.assertEqual(ev_json['codec'], 'h264')
        finally:
            s_sse.close()

        # GET /ws/video delivers binary 'WFBV' Annex-B NAL frames & responds to Ping -> Pong
        ws, left = ws_connect('127.0.0.1', port, '/ws/video')
        buf = bytearray(left)
        try:
            seen_types = set()
            for _ in range(12):
                op, pl = ws_recv_frame(ws, buf)
                if op == 2:
                    self.assertEqual(pl[:4], b'WFBV')
                    self.assertEqual(pl[4], 1)  # H.264
                    self.assertEqual(pl[12:16], b'\x00\x00\x00\x01')
                    seen_types.add(pl[6])
                    if {7, 8, 5}.issubset(seen_types):
                        break
            self.assertTrue({7, 8, 5}.issubset(seen_types), f'Expected SPS/PPS/IDR, got {seen_types}')

            # Ping -> Pong check
            ws_send_masked(ws, 0x09, b'wfb-ping')
            got_pong = False
            for _ in range(30):
                op, pl = ws_recv_frame(ws, buf)
                if op == 0x0a and pl == b'wfb-ping':
                    got_pong = True
                    break
            self.assertTrue(got_pong, 'Expected WebSocket Pong reply')
        finally:
            ws.close()

    def test_live_mock_sniffer_tcp_and_key_non_leakage(self):
        # 1. Mock TCP :57012 sniffer streaming PCAPng live into w1700k-wfbd
        pcap_bytes = build_synthetic_wfb_pcapng(channel_id=0x76696400, drop_indices=(1, 3))
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_sock.bind(('127.0.0.1', 0))
        srv_sock.listen(2)
        sniffer_port = srv_sock.getsockname()[1]
        stop_ev = threading.Event()

        def mock_sniffer():
            srv_sock.settimeout(0.2)
            while not stop_ev.is_set():
                try:
                    conn, _ = srv_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.sendall(pcap_bytes)
                    while not stop_ev.is_set():
                        time.sleep(0.05)
                except OSError:
                    pass
                finally:
                    conn.close()

        t = threading.Thread(target=mock_sniffer, daemon=True)
        t.start()
        self.addCleanup(stop_ev.set)
        self.addCleanup(srv_sock.close)

        port_file = self.tmp / 'live-port'
        self._spawn([
            str(WFB_BIN),
            '--listen', '127.0.0.1', '--port', '0',
            '--sniffer-host', '127.0.0.1', '--sniffer-port', str(sniffer_port),
            '--port-file', str(port_file),
        ])
        port = wait_port_file(port_file)

        deadline = time.monotonic() + 5.0
        st = {}
        while time.monotonic() < deadline:
            _, raw = http_req(port, 'GET', '/api/status')
            st = json.loads(raw)
            if st.get('sniffer_connected') and st.get('idr_count', 0) >= 1:
                break
            time.sleep(0.05)

        self.assertTrue(st['sniffer_connected'])
        self.assertEqual(st['mode'], 'sniffer')
        self.assertGreaterEqual(st['fec_recovered'], 2)
        self.assertGreaterEqual(st['idr_count'], 1)

        # 2. Key non-leakage check: run instance with --key-file and confirm zero key bytes leak anywhere
        secret_hex = 'deedbeef11223344556677889900aabbccddeeff0123456789abcdef13572468'
        key_file = self.tmp / 'secret_gs.key'
        key_file.write_text(secret_hex + '\n', encoding='utf-8')
        key_file.chmod(0o600)
        kport_file = self.tmp / 'key-port'
        p_key = self._spawn([
            str(WFB_BIN),
            '--listen', '127.0.0.1', '--port', '0',
            '--sniffer-host', '127.0.0.1', '--sniffer-port', '1',
            '--key-file', str(key_file),
            '--port-file', str(kport_file),
        ])
        kport = wait_port_file(kport_file)
        code_s, raw_s = http_req(kport, 'GET', '/api/status')
        self.assertEqual(code_s, 200)
        ks = json.loads(raw_s)
        self.assertTrue(ks['key_configured'])
        self.assertNotIn(secret_hex.encode(), raw_s.lower())
        self.assertNotIn(b'deedbeef', raw_s.lower())
        _, html_k = http_req(kport, 'GET', '/')
        self.assertNotIn(b'deedbeef', html_k.lower())
        p_key.terminate()
        _, err_out = p_key.communicate(timeout=5)
        self.assertNotIn('deedbeef', err_out.lower())

    @unittest.skipUnless(HUB_BIN.is_file(), f'build {HUB_BIN} first (uv run services/hub/build.py host)')
    def test_demo_mode_and_hub_reverse_proxy_with_websocket(self):
        wfb_port_file = self.tmp / 'wfb-demo-port'
        wfb_run = self.tmp / 'wfb-run'
        wfb_run.mkdir()
        self._spawn([
            str(WFB_BIN),
            '--listen', '127.0.0.1', '--port', '0',
            '--demo',
            '--status', str(wfb_run / 'status.json'),
            '--port-file', str(wfb_port_file),
        ])
        wfb_port = wait_port_file(wfb_port_file)

        # Create executable stub wfb script so Hub exposes wfb card in /api/services
        wfb_stub = self.tmp / 'w1700k-wfb-stub'
        wfb_stub.write_text('#!/bin/sh\necho ok\n', encoding='utf-8')
        wfb_stub.chmod(0o755)

        hub_port_file = self.tmp / 'hub-port'
        self._spawn([
            str(HUB_BIN),
            '--listen', '127.0.0.1', '--port', '0',
            '--state', str(self.tmp / 'state.json'),
            '--status', str(self.tmp / 'hub-status.json'),
            '--port-file', str(hub_port_file),
            '--wfb-script', str(wfb_stub),
            '--wfb-run', str(wfb_run),
            '--wfb-port', str(wfb_port),
        ])
        hub_port = wait_port_file(hub_port_file)

        # Hub /api/services lists wfb
        code, raw = http_req(hub_port, 'GET', '/api/services')
        self.assertEqual(code, 200)
        svcs = {s['id']: s for s in json.loads(raw)['services']}
        self.assertIn('wfb', svcs)
        self.assertEqual(svcs['wfb']['spa_port'], wfb_port)

        # Proxied SPA GET /svc/wfb/ and status GET /svc/wfb/api/status
        code_h, html = http_req(hub_port, 'GET', '/svc/wfb/')
        self.assertEqual(code_h, 200)
        self.assertIn(b'WFB-ng 5.8 GHz HD FPV', html)

        deadline = time.monotonic() + 5.0
        st = {}
        while time.monotonic() < deadline:
            code_s, raw_s = http_req(hub_port, 'GET', '/svc/wfb/api/status')
            self.assertEqual(code_s, 200)
            st = json.loads(raw_s)
            if st.get('idr_count', 0) >= 1 and st.get('fec_recovered', 0) >= 2:
                break
            time.sleep(0.05)
        self.assertTrue(st['demo'])
        self.assertEqual(st['width'], 128)
        self.assertEqual(st['height'], 96)
        self.assertGreaterEqual(st['fec_recovered'], 2)

        # Proxied WebSocket upgrade THROUGH Hub: GET /svc/wfb/ws/video
        ws, left = ws_connect('127.0.0.1', hub_port, '/svc/wfb/ws/video')
        buf = bytearray(left)
        try:
            seen_types = set()
            for _ in range(15):
                op, pl = ws_recv_frame(ws, buf)
                if op == 2:
                    self.assertEqual(pl[:4], b'WFBV')
                    self.assertEqual(pl[12:16], b'\x00\x00\x00\x01')
                    seen_types.add(pl[6])
                    if {7, 8, 5}.issubset(seen_types):
                        break
            self.assertTrue({7, 8, 5}.issubset(seen_types), f'Proxied WS missing NALs: {seen_types}')

            # Verify bidirectional WS Ping -> Pong through Hub reverse proxy!
            ws_send_masked(ws, 0x09, b'hub-proxy-ping')
            got_pong = False
            for _ in range(40):
                op, pl = ws_recv_frame(ws, buf)
                if op == 0x0a and pl == b'hub-proxy-ping':
                    got_pong = True
                    break
            self.assertTrue(got_pong, 'Expected WebSocket Pong through Hub proxy')
        finally:
            ws.close()

        # Proxied POST /svc/wfb/api/control reset_stats & bad input rejection
        code_c, raw_c = http_req(
            hub_port, 'POST', '/svc/wfb/api/control',
            body=json.dumps({'reset_stats': True, 'codec': 'h264'}).encode(),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code_c, 200, raw_c)
        self.assertTrue(json.loads(raw_c)['ok'])

        code_bad, _ = http_req(
            hub_port, 'POST', '/svc/wfb/api/control',
            body=json.dumps({'codec': 'invalid_codec'}).encode(),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code_bad, 400)

        # Direct wfb HTTP hardening: combined large headers + Content-Length >= req buf returns 413
        big_hdr_req = (
            'POST /api/control HTTP/1.1\r\n'
            'Host: 127.0.0.1\r\n'
            'X-Pad: ' + ('A' * 3000) + '\r\n'
            'Content-Length: 1800\r\n\r\n'
        ).encode('ascii')
        s413 = socket.create_connection(('127.0.0.1', wfb_port), timeout=5.0)
        try:
            s413.sendall(big_hdr_req)
            resp413 = s413.recv(4096)
            self.assertIn(b'413 Payload Too Large', resp413)
        finally:
            s413.close()

        # Oversized WS client frame (plen=127) closes immediately without spinning
        ws_bad, _ = ws_connect('127.0.0.1', wfb_port, '/ws/video')
        try:
            ws_bad.sendall(bytes([0x82, 0x80 | 127, 0, 0, 0, 0, 0, 0, 0x10, 0x00, 1, 2, 3, 4]))
            ws_bad.settimeout(2.0)
            # Server must close socket promptly once protocol violation is parsed
            closed = False
            deadline_c = time.monotonic() + 2.0
            while time.monotonic() < deadline_c:
                try:
                    chunk = ws_bad.recv(4096)
                    if not chunk:
                        closed = True
                        break
                except OSError:
                    closed = True
                    break
            self.assertTrue(closed, 'Expected immediate WS close on plen==127 protocol violation')
        finally:
            ws_bad.close()

        # Non-string "codec" in POST /api/control must return 400
        code_ns, _ = http_req(
            wfb_port, 'POST', '/api/control',
            body=b'{"codec":123}',
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code_ns, 400)

        # Empty Content-Length: header must return 400
        s400 = socket.create_connection(('127.0.0.1', wfb_port), timeout=5.0)
        try:
            s400.sendall(b'POST /api/control HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length:\r\n\r\n')
            resp400 = s400.recv(4096)
            self.assertIn(b'400 Bad Request', resp400)
        finally:
            s400.close()

    def test_07_stalled_sse_client_evicted(self):
        """A stalled SSE/WS client that stops reading must be evicted after stall timeout."""
        port_file = self.tmp / 'wfb_stall.port'
        env = dict(os.environ, W1700K_WFB_STALL_MS='400')
        proc = subprocess.Popen(
            [str(WFB_BIN), '--listen', '127.0.0.1', '--port', '0', '--demo',
             '--port-file', str(port_file)],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            port = wait_port_file(port_file)
            # Connect a stalled WS client with tiny SO_RCVBUF set BEFORE connect() and never read after handshake
            stalled = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                stalled.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                stalled.settimeout(5.0)
                stalled.connect(('127.0.0.1', port))
                key = base64.b64encode(os.urandom(16)).decode('ascii')
                stalled.sendall((
                    f'GET /ws/video HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n'
                    f'Upgrade: websocket\r\nConnection: Upgrade\r\n'
                    f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n'
                ).encode('ascii'))
                # Wait for 101 handshake, then stop reading completely
                hdr = b''
                while b'\r\n\r\n' not in hdr:
                    chunk = stalled.recv(1024)
                    if not chunk:
                        break
                    hdr += chunk
                self.assertIn(b'101 Switching Protocols', hdr)
                evicted = False
                deadline = time.monotonic() + 12.0
                while time.monotonic() < deadline:
                    code, raw = http_req(port, 'GET', '/api/status')
                    if code == 200 and json.loads(raw)['ws_clients'] == 0:
                        evicted = True
                        break
                    time.sleep(0.1)
                self.assertTrue(evicted, 'Stalled WS client was not evicted after stall timeout')
            finally:
                stalled.close()
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == '__main__':
    unittest.main()
