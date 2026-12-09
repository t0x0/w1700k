#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""End-to-end tests for T2-19: Live Bluetooth LE Audio / Auracast BIS + LC3 Receiver (w1700k-auracastd)."""

import http.client
import json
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
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE_DIR = ROOT / 'services/auracast'
BIN = SERVICE_DIR / 'build/host/w1700k-auracastd'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
HTML = SERVICE_DIR / 'web/index.html'
WRAPPER = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-auracast'


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def http_req(port, method, path, body=None, headers=None, timeout=5.0):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        if body is not None and 'Content-Type' not in hdrs:
            hdrs['Content-Type'] = 'application/json'
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict(resp.getheaders()), data
    finally:
        conn.close()


def wait_http(port, path='/api/status', timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            st, _, _ = http_req(port, 'GET', path, timeout=1.0)
            if st == 200:
                return True
        except Exception:
            pass
        time.sleep(0.05)
    return False


@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build (use `uv run build.py check` with Docker on macOS/Windows)')
class AuracastTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(
            [sys.executable, str(SERVICE_DIR / 'build.py'), 'host'],
            cwd=str(ROOT), check=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            [sys.executable, str(ROOT / 'services/hub/build.py'), 'host'],
            cwd=str(ROOT), check=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert BIN.is_file(), f'missing {BIN}'
        assert HUB_BIN.is_file(), f'missing {HUB_BIN}'

    def test_01_c_asan_ubsan_harness(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / 'auracast_check'
            cmd = [
                'gcc', '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-fno-omit-frame-pointer',
                f'-I{SERVICE_DIR / "src"}',
                f'-I{ROOT / "include"}',
                str(ROOT / 'tests/auracast_check.c'),
                str(SERVICE_DIR / 'src/auracast_ble.c'),
                str(SERVICE_DIR / 'src/auracast_lc3.c'),
                '-lm', '-o', str(exe),
            ]
            r = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn('ALL PASS', run.stdout)

    def test_02_spa_hygiene_and_js_syntax(self):
        text = HTML.read_text(encoding='utf-8')
        # Zero external CDNs
        self.assertNotRegex(text, r'https?://')
        # Zero unsafe DOM sinks
        self.assertNotIn('innerHTML', text)
        self.assertNotIn('outerHTML', text)
        self.assertNotIn('document.write', text)
        # Muted by default
        self.assertIn('let audioEnabled = false;', text)
        self.assertIn('Muted (default)', text)
        # Strictly relative URLs for Hub /svc/auracast/ compatibility
        self.assertIn('./api/status', text)
        self.assertIn('./api/control', text)
        self.assertIn('./api/audio/pcm', text)
        self.assertIn('./events', text)
        self.assertNotRegex(text, r"fetch\(\s*['\"]/api/")
        self.assertNotRegex(text, r"EventSource\(\s*['\"]/events")
        # JS syntax check with node if available
        node = shutil.which('node')
        if node:
            m = re.search(r'<script>(.*?)</script>', text, re.DOTALL)
            self.assertIsNotNone(m)
            with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as tf:
                tf.write(m.group(1))
                tf_path = tf.name
            try:
                r = subprocess.run([node, '--check', tf_path], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
            finally:
                os.unlink(tf_path)

    def test_03_wrapper_script_syntax_and_args(self):
        r = subprocess.run(['sh', '-n', str(WRAPPER)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        txt = WRAPPER.read_text(encoding='utf-8')
        # Zero-NAND boot invariant
        self.assertNotIn('durable-run', txt)
        self.assertNotIn('/durable', txt)
        env = dict(os.environ)
        env['W1700K_AURACAST_CONF'] = str(ROOT / 'platform/rootfs/overlay/etc/w1700k/auracast.conf')
        env['W1700K_NETWORK_CONF'] = '/nonexistent'
        ar = subprocess.run(['sh', str(WRAPPER), 'args'], env=env, capture_output=True, text=True)
        self.assertEqual(ar.returncode, 0, ar.stderr)
        lines = ar.stdout.strip().splitlines()
        self.assertIn('--port', lines)
        self.assertIn('57032', lines)
        self.assertIn('--freq', lines)
        self.assertIn('2426', lines)
        self.assertIn('--channel', lines)
        self.assertIn('38', lines)

    def test_04_demo_mode_e2e_crypto_pcm_and_hardening(self):
        port = free_port()
        proc = subprocess.Popen(
            [str(BIN), '--demo', '--bind', '127.0.0.1', '--port', str(port)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertTrue(wait_http(port), 'w1700k-auracastd did not start')

            # Wait until both streams & PLC frames accumulate (> ~0.6s in demo cadence)
            status = {}
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                st, _, data = http_req(port, 'GET', '/api/status')
                self.assertEqual(st, 200)
                status = json.loads(data.decode())
                if (status.get('streams_count', 0) >= 2 and
                        status['stats']['lc3_frames'] >= 20 and
                        status['stats']['plc_frames'] >= 1):
                    break
                time.sleep(0.08)

            self.assertEqual(status['service'], 'w1700k-auracastd')
            self.assertEqual(status['mode'], 'demo')
            self.assertGreaterEqual(status['streams_count'], 2)
            self.assertGreater(status['stats']['ble_pkts_ok'], 20)
            self.assertGreater(status['stats']['lc3_frames'], 20)
            self.assertGreaterEqual(status['stats']['plc_frames'], 1)
            self.assertFalse(status['code_configured'])

            # GET / serves SPA
            st, hdrs, html = http_req(port, 'GET', '/')
            self.assertEqual(st, 200)
            self.assertIn('Auracast', html.decode())

            # GET /api/streams lists both Open and Encrypted (Locked)
            st, _, sdata = http_req(port, 'GET', '/api/streams')
            self.assertEqual(st, 200)
            streams = {s['broadcast_id']: s for s in json.loads(sdata.decode())['streams']}
            self.assertIn(0x1A2B3C, streams)
            self.assertIn(0x4D5E6F, streams)
            self.assertFalse(streams[0x1A2B3C]['encrypted'])
            self.assertTrue(streams[0x4D5E6F]['encrypted'])
            self.assertFalse(streams[0x4D5E6F]['unlocked'])

            # GET /events SSE streams status event
            with socket.create_connection(('127.0.0.1', port), timeout=3.0) as s:
                s.sendall(b'GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                buf = b''
                t0 = time.monotonic()
                while b'\n\n' not in buf and time.monotonic() - t0 < 2.0:
                    buf += s.recv(4096)
                self.assertIn(b'text/event-stream', buf)
                self.assertIn(b'event: status', buf)

            # GET /api/audio/pcm returns live non-silent s16le PCM
            with socket.create_connection(('127.0.0.1', port), timeout=3.0) as s:
                s.sendall(b'GET /api/audio/pcm HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                raw = b''
                t0 = time.monotonic()
                while len(raw) < 4096 and time.monotonic() - t0 < 2.0:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                hdr_part, _, pcm_part = raw.partition(b'\r\n\r\n')
                self.assertIn(b'audio/L16', hdr_part)
                self.assertIn(b'X-Audio-Format: s16le', hdr_part)
                self.assertGreater(len(pcm_part), 512)
                n_samps = len(pcm_part) // 2
                samples = struct.unpack(f'<{n_samps}h', pcm_part[:n_samps * 2])
                self.assertGreater(max(abs(v) for v in samples), 500)

            # Wrong Broadcast_Code does not unlock encrypted stream and NEVER leaks
            wrong_secret = 'WRONG-SECRET-99'
            st, _, cdata = http_req(port, 'POST', '/api/control',
                                    json.dumps({'broadcast_code': wrong_secret}))
            self.assertEqual(st, 200)
            self.assertNotIn(wrong_secret, cdata.decode())
            time.sleep(0.15)
            st, _, sdata = http_req(port, 'GET', '/api/streams')
            self.assertNotIn(wrong_secret, sdata.decode())
            streams = {s['broadcast_id']: s for s in json.loads(sdata.decode())['streams']}
            self.assertFalse(streams[0x4D5E6F]['unlocked'])

            # Correct Broadcast_Code unlocks encrypted stream and NEVER leaks
            real_secret = 'AURACAST-DEMO'
            st, _, cdata = http_req(port, 'POST', '/api/control',
                                    json.dumps({'broadcast_code': real_secret,
                                                'select_stream': 0x4D5E6F}))
            self.assertEqual(st, 200)
            self.assertNotIn(real_secret, cdata.decode())
            self.assertTrue(json.loads(cdata.decode())['code_configured'])

            unlocked = False
            deadline = time.monotonic() + 2.5
            while time.monotonic() < deadline:
                st, _, sdata = http_req(port, 'GET', '/api/status')
                self.assertNotIn(real_secret, sdata.decode())
                sj = json.loads(sdata.decode())
                by_id = {x['broadcast_id']: x for x in sj['streams']}
                if by_id.get(0x4D5E6F, {}).get('unlocked') and sj['stats']['decrypt_ok'] > 0:
                    unlocked = True
                    break
                time.sleep(0.05)
            self.assertTrue(unlocked, 'Encrypted demo stream did not unlock with AURACAST-DEMO')

            # Stream PCM from unlocked 24 kHz stream
            with socket.create_connection(('127.0.0.1', port), timeout=3.0) as s:
                s.sendall(b'GET /api/audio/pcm?stream=0x4D5E6F HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                raw = b''
                t0 = time.monotonic()
                while len(raw) < 2048 and time.monotonic() - t0 < 2.0:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                hdr_part, _, pcm_part = raw.partition(b'\r\n\r\n')
                self.assertIn(b'X-Audio-Sample-Rate: 24000', hdr_part)
                self.assertGreater(len(pcm_part), 256)

            # HTTP hardening: invalid JSON -> 400, chunked -> 501, oversized CL -> 413, dup CL -> 400
            st, _, _ = http_req(port, 'POST', '/api/control', 'not-json')
            self.assertEqual(st, 400)

            with socket.create_connection(('127.0.0.1', port), timeout=2.0) as s:
                s.sendall(b'POST /api/control HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n')
                resp = s.recv(1024)
                self.assertIn(b'501', resp)

            with socket.create_connection(('127.0.0.1', port), timeout=2.0) as s:
                s.sendall(b'POST /api/control HTTP/1.1\r\nHost: x\r\nContent-Length: 99999\r\n\r\n')
                resp = s.recv(1024)
                self.assertIn(b'413', resp)

            with socket.create_connection(('127.0.0.1', port), timeout=2.0) as s:
                s.sendall(b'POST /api/control HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}')
                resp = s.recv(1024)
                self.assertIn(b'400', resp)

            # Oversized broadcast_code (> 16 bytes) must be rejected with 400
            st, _, _ = http_req(port, 'POST', '/api/control',
                                json.dumps({'broadcast_code': '0123456789ABCDEFG'}))
            self.assertEqual(st, 400)

            # Escaped JSON keys inside broadcast_code string must NOT trigger clear_code/demo
            st, _, cdata = http_req(port, 'POST', '/api/control',
                                    json.dumps({'broadcast_code': '"demo":false'}))
            self.assertEqual(st, 200)
            cj = json.loads(cdata.decode())
            self.assertTrue(cj['code_configured'])
            self.assertTrue(cj['demo'])

            # Half-closed HTTP request (shutdown SHUT_WR immediately after send) must still return 200
            with socket.create_connection(('127.0.0.1', port), timeout=2.0) as s:
                s.sendall(b'GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                s.shutdown(socket.SHUT_WR)
                raw = b''
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                self.assertIn(b'200 OK', raw)
                self.assertIn(b'w1700k-auracastd', raw)
        finally:
            proc.terminate()
            _, stderr = proc.communicate(timeout=5)
            self.assertNotIn('AURACAST-DEMO', stderr)
            self.assertNotIn('WRONG-SECRET-99', stderr)

    def test_05_replay_iq_file_e2e(self):
        # Generate a genuine W17A BLE GFSK IQ replay file using the C modulator
        with tempfile.TemporaryDirectory() as td:
            gen_c = Path(td) / 'gen_iq.c'
            gen_bin = Path(td) / 'gen_iq'
            iq_file = Path(td) / 'capture.w17a'
            gen_c.write_text(r'''
#include "auracast_ble.h"
#include "auracast_lc3.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void write_rec(FILE *f, uint8_t ch, const int8_t *iq, uint32_t np) {
    fwrite("W17A", 1, 4, f);
    fwrite(&ch, 1, 1, f);
    fwrite(&np, 4, 1, f);
    fwrite(iq, 2, np, f);
}

int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "wb");
    struct auracast_biginfo big;
    memset(&big, 0, sizeof(big));
    big.valid = 1; big.seed_aa = 0x55112233u; big.num_bis = 1;
    big.iso_interval = 8; big.sdu_interval_us = 10000; big.max_sdu = 80;
    big.base_crc_init = 0x1234; big.phy = 1;
    big.bis_aa[0] = ble_derive_bis_aa(big.seed_aa, 1);

    uint8_t pdu[BLE_MAX_PDU_LEN], pkt[BLE_MAX_PKT_BYTES];
    int8_t *iq = malloc(16384 * 2);
    size_t plen = auracast_build_ext_adv_pdu(0x334455u, "Replay Hall A", 16000, 10000, 1, 48, &big, pdu, sizeof(pdu));
    size_t klen = auracast_ble_frame_packet(BLE_ADV_ACCESS_ADDR, 38, BLE_ADV_CRC_INIT, pdu, plen, pkt, sizeof(pkt));
    size_t np = auracast_gfsk_mod(pkt, klen, 4, iq, 16384);
    write_rec(f, 38, iq, (uint32_t)np);

    int16_t pcm[160];
    uint8_t lc3[48];
    for (int i = 0; i < 160; i++) pcm[i] = (int16_t)(sin(2.0 * 3.14159265 * 800.0 * i / 16000.0) * 18000.0);
    int llen = auracast_lc3_encode(16000, 10000, 1, pcm, 160, lc3, 48);
    uint32_t crc_init = ((uint32_t)big.base_crc_init << 8) | 1u;
    for (uint64_t seq = 0; seq < 6; seq++) {
        size_t bl = auracast_build_bis_pdu(&big, 1, seq, NULL, lc3, (size_t)llen, pdu, sizeof(pdu));
        klen = auracast_ble_frame_packet(big.bis_aa[0], 10, crc_init, pdu, bl, pkt, sizeof(pkt));
        np = auracast_gfsk_mod(pkt, klen, 4, iq, 16384);
        write_rec(f, 10, iq, (uint32_t)np);
    }
    free(iq);
    fclose(f);
    return 0;
}
''', encoding='utf-8')
            r = subprocess.run([
                'gcc', '-std=gnu11', '-O2', f'-I{SERVICE_DIR / "src"}', f'-I{ROOT / "include"}',
                str(gen_c), str(SERVICE_DIR / 'src/auracast_ble.c'),
                str(SERVICE_DIR / 'src/auracast_lc3.c'), '-lm', '-o', str(gen_bin),
            ], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            subprocess.run([str(gen_bin), str(iq_file)], check=True)

            port = free_port()
            proc = subprocess.Popen(
                [str(BIN), '--replay', str(iq_file), '--once', '--bind', '127.0.0.1', '--port', str(port)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                self.assertTrue(wait_http(port))
                ok = False
                deadline = time.monotonic() + 4.0
                while time.monotonic() < deadline:
                    st, _, data = http_req(port, 'GET', '/api/status')
                    self.assertEqual(st, 200)
                    sj = json.loads(data.decode())
                    by_id = {x['broadcast_id']: x for x in sj.get('streams', [])}
                    if (0x334455 in by_id and
                            by_id[0x334455]['name'] == 'Replay Hall A' and
                            sj['stats']['lc3_frames'] >= 6):
                        ok = True
                        break
                    time.sleep(0.05)
                self.assertTrue(ok, 'Replay IQ capture did not decode Replay Hall A stream')
            finally:
                proc.terminate()
                proc.communicate(timeout=5)

    def test_06_hub_reverse_proxy_and_dynamic_visibility(self):
        aura_port = free_port()
        hub_port = free_port()
        with tempfile.TemporaryDirectory() as td:
            mock_script = Path(td) / 'w1700k-auracast'
            mock_script.write_text('#!/bin/sh\necho \'{"state":"streaming"}\'\n', encoding='utf-8')
            mock_script.chmod(0o755)
            run_dir = Path(td) / 'run-aura'
            run_dir.mkdir()
            (run_dir / 'status.json').write_text(
                json.dumps({'state': 'streaming', 'port': aura_port, 'mode': 'demo'}),
                encoding='utf-8',
            )

            aura = subprocess.Popen(
                [str(BIN), '--demo', '--bind', '127.0.0.1', '--port', str(aura_port)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            hub = subprocess.Popen(
                [str(HUB_BIN), '--listen', '127.0.0.1', '--port', str(hub_port),
                 '--auracast-script', str(mock_script),
                 '--auracast-run', str(run_dir),
                 '--auracast-port', str(aura_port),
                 '--wfb-script', '/nonexistent-wfb',
                 '--tx-script', '/nonexistent-tx'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                self.assertTrue(wait_http(aura_port))
                self.assertTrue(wait_http(hub_port))

                # Hub /api/status lists auracast when wrapper is executable
                st, _, data = http_req(hub_port, 'GET', '/api/status')
                self.assertEqual(st, 200)
                svcs = {s['id']: s for s in json.loads(data.decode())['services']}
                self.assertIn('auracast', svcs)
                self.assertEqual(svcs['auracast']['spa_port'], aura_port)

                # Proxy SPA & API & live PCM through /svc/auracast/
                st, _, html = http_req(hub_port, 'GET', '/svc/auracast/')
                self.assertEqual(st, 200)
                self.assertIn('Auracast', html.decode())

                st, _, stj = http_req(hub_port, 'GET', '/svc/auracast/api/status')
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(stj.decode())['service'], 'w1700k-auracastd')

                with socket.create_connection(('127.0.0.1', hub_port), timeout=3.0) as s:
                    s.sendall(b'GET /svc/auracast/api/audio/pcm HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                    raw = b''
                    t0 = time.monotonic()
                    while len(raw) < 2048 and time.monotonic() - t0 < 2.5:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        raw += chunk
                    hdr_part, _, pcm_part = raw.partition(b'\r\n\r\n')
                    self.assertIn(b'audio/L16', hdr_part)
                    self.assertGreater(len(pcm_part), 256)
            finally:
                hub.terminate()
                aura.terminate()
                hub.communicate(timeout=5)
                aura.communicate(timeout=5)

        # Verify Hub hides auracast when wrapper is absent (default profile behavior)
        hub_port2 = free_port()
        hub2 = subprocess.Popen(
            [str(HUB_BIN), '--listen', '127.0.0.1', '--port', str(hub_port2),
             '--auracast-script', '/nonexistent-auracast',
             '--wfb-script', '/nonexistent-wfb',
             '--tx-script', '/nonexistent-tx'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            self.assertTrue(wait_http(hub_port2))
            st, _, data = http_req(hub_port2, 'GET', '/api/status')
            self.assertEqual(st, 200)
            svcs = {s['id']: s for s in json.loads(data.decode())['services']}
            self.assertNotIn('auracast', svcs)
        finally:
            hub2.terminate()
            hub2.communicate(timeout=5)

    def test_07_radio_busy_and_error_state_preserved(self):
        # 1. Single-radio ownership: when state.json is owned by another live service,
        # w1700k-auracastd must report radio-busy, NOT overwrite/delete state.json, and NOT flip to demo!
        with tempfile.TemporaryDirectory() as td:
            st_file = Path(td) / 'state.json'
            status_file = Path(td) / 'status.json'
            orig_state = json.dumps({'session': 'sniffer', 'pid': os.getpid()}) + '\n'
            st_file.write_text(orig_state, encoding='utf-8')
            port = free_port()
            proc = subprocess.Popen(
                [str(BIN), '--bind', '127.0.0.1', '--port', str(port),
                 '--device', str(Path(td) / 'missing-sdr'),
                 '--load-cmd', '',
                 '--state-file', str(st_file),
                 '--status', str(status_file)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                self.assertTrue(wait_http(port))
                deadline = time.monotonic() + 3.0
                sj = None
                while time.monotonic() < deadline:
                    st, _, data = http_req(port, 'GET', '/api/status')
                    if st == 200:
                        sj = json.loads(data.decode())
                        if sj.get('radio_state') == 'radio-busy':
                            break
                    time.sleep(0.05)
                self.assertIsNotNone(sj)
                self.assertEqual(sj['radio_state'], 'radio-busy')
                self.assertFalse(sj['demo'])
                self.assertEqual(st_file.read_text(encoding='utf-8'), orig_state)
            finally:
                proc.terminate()
                proc.communicate(timeout=5)
            # Another owner's state.json MUST remain untouched after exit
            self.assertTrue(st_file.exists())
            self.assertEqual(st_file.read_text(encoding='utf-8'), orig_state)

        # 2. Missing radio device must preserve error radio_state (never masked as "demo")
        with tempfile.TemporaryDirectory() as td:
            port = free_port()
            proc = subprocess.Popen(
                [str(BIN), '--bind', '127.0.0.1', '--port', str(port),
                 '--device', str(Path(td) / 'no-such-sdr'),
                 '--load-cmd', '',
                 '--state-file', str(Path(td) / 'state.json')],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                self.assertTrue(wait_http(port))
                deadline = time.monotonic() + 3.0
                sj = None
                while time.monotonic() < deadline:
                    st, _, data = http_req(port, 'GET', '/api/status')
                    if st == 200:
                        sj = json.loads(data.decode())
                        if sj.get('radio_state') not in ('starting', ''):
                            break
                    time.sleep(0.05)
                self.assertIsNotNone(sj)
                self.assertNotEqual(sj['radio_state'], 'demo')
                self.assertFalse(sj['demo'])
            finally:
                proc.terminate()
                proc.communicate(timeout=5)


if __name__ == '__main__':
    unittest.main()
