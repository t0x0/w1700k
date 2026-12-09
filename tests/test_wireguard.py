# SPDX-License-Identifier: MIT
"""Unit and E2E tests for the W1700K WireGuard VPN package & Hub configuration UI."""
import base64
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
WG_BUILD = ROOT / 'services/wireguard/build.py'
WG_BIN = ROOT / 'services/wireguard/build/host/w1700k-wgd'
WG_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-wireguard'
HUB_BUILD = ROOT / 'services/hub/build.py'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
HUB_HTML = ROOT / 'services/hub/web/index.html'
CC = shutil.which(os.environ.get('CC', 'gcc')) or shutil.which('cc')
NODE = shutil.which('node')


def _http_req(port, method, path, payload=None, raw_body=None, timeout=6):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        hdrs = {}
        body = None
        if raw_body is not None:
            body = raw_body.encode('utf-8') if isinstance(raw_body, str) else raw_body
            hdrs['Content-Type'] = 'application/json'
        elif payload is not None:
            body = json.dumps(payload).encode('utf-8')
            hdrs['Content-Type'] = 'application/json'
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def _wait_port_file(path, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            txt = path.read_text(encoding='utf-8').strip()
            if txt.isdigit() and int(txt) > 0:
                return int(txt)
        time.sleep(0.02)
    raise AssertionError(f'Timed out waiting for {path}')


@unittest.skipUnless(CC, 'no C compiler')
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build')
class WireGuardPackageAndHubTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = dict(os.environ, CC=CC, CFLAGS='-Os -Wall -Wextra -Werror -Wstack-usage=16384')
        subprocess.run([sys.executable, str(WG_BUILD), 'host'], check=True, env=env)
        subprocess.run([sys.executable, str(HUB_BUILD), 'host'], check=True, env=env)

    def test_rfc7748_x25519_test_vectors_and_keygen(self):
        """Verify RFC 7748 Section 6.1 Curve25519 basepoint scalar multiplication vectors."""
        # Alice's RFC 7748 Section 6.1 private -> public vector
        alice_priv = bytes.fromhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
        alice_pub = bytes.fromhex('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
        # Bob's RFC 7748 Section 6.1 private -> public vector
        bob_priv = bytes.fromhex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
        bob_pub = bytes.fromhex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')

        for priv, exp_pub in ((alice_priv, alice_pub), (bob_priv, bob_pub)):
            priv_b64 = base64.b64encode(priv).decode('ascii')
            r = subprocess.run([str(WG_BIN), 'pubkey'], input=priv_b64 + '\n',
                               capture_output=True, text=True, check=True)
            self.assertEqual(base64.b64decode(r.stdout.strip()), exp_pub)

        # genkey produces valid 32-byte base64 keypair whose pubkey matches pubkey subcommand
        r = subprocess.run([str(WG_BIN), 'genkey'], capture_output=True, text=True, check=True)
        kp = json.loads(r.stdout)
        self.assertTrue(kp['ok'])
        self.assertEqual(len(base64.b64decode(kp['private_key'])), 32)
        self.assertEqual(len(base64.b64decode(kp['public_key'])), 32)
        r2 = subprocess.run([str(WG_BIN), 'pubkey'], input=kp['private_key'] + '\n',
                            capture_output=True, text=True, check=True)
        self.assertEqual(r2.stdout.strip(), kp['public_key'])

        # genpsk produces 32-byte base64 key
        rp = subprocess.run([str(WG_BIN), 'genpsk'], capture_output=True, text=True, check=True)
        pk = json.loads(rp.stdout)
        self.assertTrue(pk['ok'])
        self.assertEqual(len(base64.b64decode(pk['preshared_key'])), 32)

    def test_wrapper_syntax_and_config_save_redaction_and_validation(self):
        sh_chk = subprocess.run(['sh', '-n', str(WG_SCRIPT)], capture_output=True, text=True)
        self.assertEqual((sh_chk.returncode, sh_chk.stderr), (0, ''))

        with tempfile.TemporaryDirectory(prefix='w1700k-wg-test-') as td:
            td = Path(td)
            conf = td / 'wireguard.conf'
            run_dir = td / 'run'
            env = dict(os.environ, W1700K_WG_CONF=str(conf), W1700K_WG_RUN=str(run_dir),
                       W1700K_WGD=str(WG_BIN), W1700K_WG_DURABLE_RUN='/nonexistent')

            # Generate keypair + PSK
            kp = json.loads(subprocess.check_output(['sh', str(WG_SCRIPT), 'genkey'], env=env, text=True))
            peer_kp = json.loads(subprocess.check_output(['sh', str(WG_SCRIPT), 'genkey'], env=env, text=True))
            psk = json.loads(subprocess.check_output(['sh', str(WG_SCRIPT), 'genpsk'], env=env, text=True))['preshared_key']

            # Save complete config via JSON
            payload = {
                'enabled': True,
                'interface': 'wg0',
                'address': '10.99.0.2/24',
                'listen_port': 51820,
                'mtu': 1420,
                'private_key': kp['private_key'],
                'peer_public_key': peer_kp['public_key'],
                'preshared_key': psk,
                'endpoint': '198.51.100.10:51820',
                'allowed_ips': '10.99.0.0/24, 192.0.2.0/24',
                'persistent_keepalive': 25,
                'forward_lan': True,
                'nat_lan': True,
                'apply': False,
            }
            r = subprocess.run(['sh', str(WG_SCRIPT), 'save'], input=json.dumps(payload),
                               capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            st = json.loads(r.stdout)
            self.assertTrue(st['ok'])
            self.assertTrue(st['enabled'])
            self.assertTrue(st['configured'])
            self.assertTrue(st['forward_lan'])
            self.assertTrue(st['nat_lan'])
            self.assertIn('ip_forward_active', st)
            self.assertIn('nat_supported', st)
            self.assertIn('nat_active', st)
            self.assertTrue(st['has_private_key'])
            self.assertTrue(st['has_preshared_key'])
            self.assertEqual(st['public_key'], kp['public_key'])
            self.assertEqual(st['peer_public_key'], peer_kp['public_key'])
            self.assertEqual(st['endpoint'], '198.51.100.10:51820')
            self.assertEqual(st['allowed_ips'], '10.99.0.0/24, 192.0.2.0/24')
            # Secrets MUST NOT leak in status JSON
            self.assertNotIn(kp['private_key'], r.stdout)
            self.assertNotIn(psk, r.stdout)
            # Config file MUST be mode 0600
            self.assertEqual(stat.S_IMODE(conf.stat().st_mode), 0o600)

            # Saving without private_key preserves existing key; clear_preshared_key clears PSK
            r2 = subprocess.run(
                ['sh', str(WG_SCRIPT), 'save'],
                input=json.dumps({'enabled': False, 'clear_preshared_key': True, 'apply': False}),
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr + r2.stdout)
            st2 = json.loads(r2.stdout)
            self.assertFalse(st2['enabled'])
            self.assertTrue(st2['has_private_key'])
            self.assertEqual(st2['public_key'], kp['public_key'])
            self.assertFalse(st2['has_preshared_key'])

            # Invalid inputs rejected strictly (including newline/whitespace injection in CIDR/endpoint)
            for bad in (
                {'interface': 'wg0;rm -rf /'},
                {'address': 'not-a-cidr'},
                {'address': '10.99.0.2/\n24'},
                {'address': '10.99.0.2/ 24'},
                {'private_key': 'too-short'},
                {'endpoint': 'bad-endpoint-no-port'},
                {'endpoint': '198.51.100.10:\n51820'},
                {'endpoint': '198.51.100.10: 51820'},
                {'allowed_ips': '999.0.0.1/24'},
                {'allowed_ips': '10.99.0.0/\n24'},
                {'mtu': 500},
                {'unknown_key': 1},
            ):
                rb = subprocess.run(['sh', str(WG_SCRIPT), 'save'], input=json.dumps(bad),
                                    capture_output=True, text=True, env=env)
                self.assertNotEqual(rb.returncode, 0, f'expected failure for {bad!r}')
                self.assertFalse(json.loads(rb.stdout)['ok'])

            # persist: false MUST skip durable-run while persist: true invokes it
            dur_log = td / 'durable.log'
            dur_spy = td / 'durable-spy.sh'
            dur_spy.write_text(f'#!/bin/sh\necho "$@" >> "{dur_log}"\n', encoding='utf-8')
            dur_spy.chmod(0o755)
            env_spy = dict(env, W1700K_WG_DURABLE_RUN=str(dur_spy))

            r_np = subprocess.run(
                ['sh', str(WG_SCRIPT), 'save'],
                input=json.dumps({'enabled': False, 'persist': False, 'apply': False}),
                capture_output=True, text=True, env=env_spy,
            )
            self.assertEqual(r_np.returncode, 0, r_np.stderr + r_np.stdout)
            self.assertFalse(dur_log.exists(), 'persist:false must not invoke durable-run')

            r_p = subprocess.run(
                ['sh', str(WG_SCRIPT), 'save'],
                input=json.dumps({'enabled': False, 'persist': True, 'apply': False}),
                capture_output=True, text=True, env=env_spy,
            )
            self.assertEqual(r_p.returncode, 0, r_p.stderr + r_p.stdout)
            self.assertTrue(dur_log.is_file(), 'persist:true must invoke durable-run')

    def test_hub_wireguard_api_endpoints_and_ui_hygiene(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-hub-wg-') as td:
            td = Path(td)
            conf = td / 'wireguard.conf'
            run_dir = td / 'wg-run'
            pf = td / 'hub.port'
            env = dict(os.environ, W1700K_WG_CONF=str(conf), W1700K_WG_RUN=str(run_dir),
                       W1700K_WGD=str(WG_BIN), W1700K_WG_DURABLE_RUN='/nonexistent')
            proc = subprocess.Popen(
                [
                    str(HUB_BIN), '--listen', '127.0.0.1', '--port', '0',
                    '--port-file', str(pf),
                    '--state', str(td / 'radio.json'),
                    '--net-dir', str(td / 'no-net'),
                    '--net-state', str(td / 'no-net.json'),
                    '--mesh-state', str(td / 'no-mesh.json'),
                    '--wireguard-script', str(WG_SCRIPT),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            try:
                port = _wait_port_file(pf)
                st, _, raw = _http_req(port, 'GET', '/api/wireguard')
                self.assertEqual(st, 200)
                d = json.loads(raw)
                self.assertTrue(d['ok'] and d['installed'])
                self.assertFalse(d['enabled'])

                # Generate keypair via Hub API
                st, _, raw = _http_req(port, 'POST', '/api/wireguard/genkey')
                self.assertEqual(st, 200)
                kp = json.loads(raw)
                self.assertTrue(kp['ok'])

                st, _, raw = _http_req(port, 'POST', '/api/wireguard/genkey')
                self.assertEqual(st, 200)
                peer_kp = json.loads(raw)

                # Save config via Hub API
                st, _, raw = _http_req(port, 'POST', '/api/wireguard', payload={
                    'enabled': True,
                    'interface': 'wg0',
                    'address': '10.99.0.2/24',
                    'private_key': kp['private_key'],
                    'peer_public_key': peer_kp['public_key'],
                    'endpoint': '198.51.100.10:51820',
                    'allowed_ips': '10.99.0.0/24',
                    'persistent_keepalive': 25,
                    'apply': False,
                })
                self.assertEqual(st, 200, raw)
                saved = json.loads(raw)
                self.assertTrue(saved['enabled'] and saved['configured'])
                self.assertEqual(saved['public_key'], kp['public_key'])
                self.assertNotIn(kp['private_key'].encode(), raw)

                # Invalid action rejected with 400
                st, _, _ = _http_req(port, 'POST', '/api/wireguard/action', payload={'action': 'rm -rf'})
                self.assertEqual(st, 400)
                # Newline injection in CIDR / endpoint rejected via Hub API with 400
                st, _, _ = _http_req(port, 'POST', '/api/wireguard', payload={'address': '10.99.0.2/\n24', 'apply': False})
                self.assertEqual(st, 400)
                st, _, _ = _http_req(port, 'POST', '/api/wireguard', payload={'endpoint': '198.51.100.10:\n51820', 'apply': False})
                self.assertEqual(st, 400)
                # Wrong method rejected with 405
                st, _, _ = _http_req(port, 'GET', '/api/wireguard/genkey')
                self.assertEqual(st, 405)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()

        # Verify Hub HTML contains WireGuard UI controls and passes node --check
        html = HUB_HTML.read_text(encoding='utf-8')
        for tok in ('id="wg-panel"', 'id="wg-enabled"', 'id="wg-forward-lan"', 'id="wg-nat-lan"',
                    'id="wg-endpoint"', 'id="wg-allowed"', 'id="btn-wg-genkey"',
                    'id="wg-privkey"', 'id="wg-pubkey"', './api/wireguard'):
            self.assertIn(tok, html)
        if NODE:
            scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.S)
            with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as f:
                f.write('\n'.join(scripts))
                js_path = Path(f.name)
            try:
                r = subprocess.run([NODE, '--check', str(js_path)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f'node --check failed:\n{r.stderr}')
            finally:
                js_path.unlink(missing_ok=True)

    def test_l3_forwarding_and_nftables_nat_batch_asan_ubsan(self):
        """Verify ip_forward toggle and nftables masquerade Netlink batch encoding under ASAN+UBSAN."""
        harness = r'''
#include "wg.h"
#include <assert.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    /* 1. ip_forward get/set against temp file via W1700K_WG_IP_FORWARD */
    char err[WG_ERR_MAX] = "";
    assert(wg_ip_forward_get() == 0);
    assert(wg_ip_forward_set(1, err, sizeof(err)) == 0);
    assert(wg_ip_forward_get() == 1);
    assert(wg_ip_forward_set(0, err, sizeof(err)) == 0);
    assert(wg_ip_forward_get() == 0);

    /* 2. nftables masquerade batch structure validation */
    uint8_t buf[2048] __attribute__((aligned(4)));
    assert(wg_nat_build_up_batch("wg0;bad", buf, sizeof(buf)) == 0);
    assert(wg_nat_build_up_batch("wg0", buf, 128) == 0);
    size_t blen = wg_nat_build_up_batch("wg0", buf, sizeof(buf));
    assert(blen > 0 && blen <= sizeof(buf));

    int count = 0;
    uint16_t types[8];
    unsigned int rem = (unsigned int)blen;
    for (struct nlmsghdr *h = (struct nlmsghdr *)(void *)buf;
         NLMSG_OK(h, rem);
         h = NLMSG_NEXT(h, rem)) {
        assert(count < 8);
        types[count++] = h->nlmsg_type;
    }
    assert(count == 5);
    assert(types[0] == NFNL_MSG_BATCH_BEGIN);
    assert(types[1] == ((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE));
    assert(types[2] == ((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN));
    assert(types[3] == ((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE));
    assert(types[4] == NFNL_MSG_BATCH_END);
    /* Verify table, chain, and expression names are present in wire payload */
    assert(memmem(buf, blen, "w1700k_wg", 10) != NULL);
    assert(memmem(buf, blen, "postrouting", 12) != NULL);
    assert(memmem(buf, blen, "masq", 5) != NULL);
    puts("WG_NAT_CHECK_OK");
    return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix='w1700k-wg-nat-') as td:
            td = Path(td)
            cfile = td / 'wg_nat_check.c'
            exe = td / 'wg_nat_check'
            ipf = td / 'ip_forward'
            ipf.write_text('0\n', encoding='utf-8')
            cfile.write_text(harness, encoding='utf-8')
            wg_src = ROOT / 'services/wireguard/src'
            cmd = [
                CC, '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                f'-I{wg_src}', str(cfile),
                str(wg_src / 'wg_nat.c'), str(wg_src / 'wg_conf.c'), str(wg_src / 'wg_crypto.c'),
                '-o', str(exe),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f'compile failed:\n{r.stderr}')
            env = dict(os.environ, W1700K_WG_IP_FORWARD=str(ipf))
            rr = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
            self.assertEqual(rr.returncode, 0, f'run failed:\n{rr.stderr}\n{rr.stdout}')
            self.assertIn('WG_NAT_CHECK_OK', rr.stdout)


if __name__ == '__main__':
    unittest.main()
