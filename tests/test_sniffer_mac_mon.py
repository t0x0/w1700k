# SPDX-License-Identifier: MIT
"""Unit tests for the tri-band hardware MAC monitor ring parser and w1700k-sniffer args."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SNIFFER_SRC = ROOT / 'services' / 'sniffer' / 'src'
COMMON_SRC = ROOT / 'services' / 'common' / 'src'
TESTS_DIR = ROOT / 'services' / 'sniffer' / 'tests'
SCRIPT = ROOT / 'platform' / 'rootfs' / 'overlay' / 'usr' / 'sbin' / 'w1700k-sniffer'


class MacMonTest(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'linux', 'Linux kernel headers / syscall APIs (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_record_parser_c(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp, 'mac_mon_check')
            cmd = [
                os.environ.get('CC', 'cc'),
                '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
                f'-I{SNIFFER_SRC}', f'-I{COMMON_SRC}',
                f'-I{ROOT / "include"}', f'-I{ROOT / "include" / "uapi"}', f'-I{ROOT / "firmware"}',
                str(TESTS_DIR / 'mac_mon_check.c'),
                str(SNIFFER_SRC / 'mac_mon.c'),
                str(SNIFFER_SRC / 'capture.c'),
                str(SNIFFER_SRC / 'crc.c'),
                str(COMMON_SRC / 'radio.c'),
                '-o', str(exe), '-lm',
            ]
            subprocess.run(cmd, check=True)
            out = subprocess.run([str(exe)], check=True, capture_output=True, text=True).stdout
            self.assertIn('mac_mon_check: ok', out)

    def test_sniffer_script_triband_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp, 'sniffer.conf')
            conf.write_text('SNIFFER_TRIBAND=1\nSNIFFER_MAC_DWELL_MS=120\nSNIFFER_GPS=0\n')
            env = dict(os.environ, W1700K_SNIFFER_CONF=str(conf), W1700K_NETWORK_CONF=str(Path(tmp, 'none')))
            out = subprocess.run([str(SCRIPT), 'args'], check=True, capture_output=True, text=True, env=env).stdout
            args = out.splitlines()
            self.assertIn('--triband', args)
            idx = args.index('--mac-dwell-ms')
            self.assertEqual(args[idx + 1], '120')

            conf.write_text('SNIFFER_TRIBAND=0\nSNIFFER_GPS=0\n')
            out = subprocess.run([str(SCRIPT), 'args'], check=True, capture_output=True, text=True, env=env).stdout
            self.assertNotIn('--triband', out.splitlines())

    @unittest.skipUnless(sys.platform == 'linux', 'Linux socket/server.c APIs (use `uv run build.py check` with Docker on macOS/Windows)')
    def test_server_unix_hijack_and_stop_under_flood(self):
        harness = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "server.h"

static volatile int g_stop_flood = 0;

static void *flood_peer(void *arg) {
    int fd = *(int *)arg;
    char zeros[4096];
    memset(zeros, 0, sizeof(zeros));
    while (!g_stop_flood) {
        if (send(fd, zeros, sizeof(zeros), MSG_NOSIGNAL) <= 0)
            break;
    }
    return NULL;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    const char *sock_path = argv[1];
    const uint8_t pre[] = { 'P', 'R', 'E', '!' };

    /* 1. Start primary server on ephemeral TCP port + AF_UNIX socket. */
    struct server *s1 = server_new("127.0.0.1", 0, pre, sizeof(pre), 65536);
    assert(s1 != NULL);
    assert(server_add_unix(s1, sock_path) == 0);
    assert(server_start(s1) == 0);
    int port = server_port(s1);
    assert(port > 0);

    /* 2. Start duplicate server on same TCP port + same AF_UNIX path.
     * Must NOT unlink/hijack sock_path, and stopping s2 must leave s1's sock_path live. */
    struct server *s2 = server_new("127.0.0.1", port, pre, sizeof(pre), 65536);
    assert(s2 != NULL);
    assert(server_add_unix(s2, sock_path) == 0);
    assert(server_start(s2) == 0);
    usleep(50000);
    server_stop(s2, 50);

    /* Verify s1's AF_UNIX socket is still alive and serves preamble. */
    int ufd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(ufd >= 0);
    struct sockaddr_un uaddr;
    memset(&uaddr, 0, sizeof(uaddr));
    uaddr.sun_family = AF_UNIX;
    strncpy(uaddr.sun_path, sock_path, sizeof(uaddr.sun_path) - 1);
    assert(connect(ufd, (struct sockaddr *)&uaddr, sizeof(uaddr)) == 0);
    uint8_t got[4] = {0};
    assert(read(ufd, got, 4) == 4 && memcmp(got, pre, 4) == 0);
    close(ufd);

    /* 3. Connect a TCP peer flooding bytes continuously; server_stop() must return promptly. */
    int tfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(tfd >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(connect(tfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    pthread_t th;
    assert(pthread_create(&th, NULL, flood_peer, &tfd) == 0);
    usleep(50000);
    server_stop(s1, 50);
    g_stop_flood = 1;
    shutdown(tfd, SHUT_RDWR);
    pthread_join(th, NULL);
    close(tfd);

    puts("server_hardening_check: ok");
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp, 'server_check.c')
            exe = Path(tmp, 'server_check')
            sock = Path(tmp, 'esb.sock')
            src.write_text(harness, encoding='utf-8')
            cmd = [
                os.environ.get('CC', 'cc'),
                '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror', '-pthread',
                f'-I{COMMON_SRC}',
                str(src), str(COMMON_SRC / 'server.c'),
                '-o', str(exe),
            ]
            subprocess.run(cmd, check=True)
            out = subprocess.run([str(exe), str(sock)], check=True, capture_output=True, text=True, timeout=10).stdout
            self.assertIn('server_hardening_check: ok', out)


if __name__ == '__main__':
    unittest.main()
