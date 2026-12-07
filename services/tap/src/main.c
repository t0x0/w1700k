// SPDX-License-Identifier: MIT
/*
 * w1700k-tapd: Inline 1G/10G L2 Network Tap & Passive LAN Recon Appliance (T2-21).
 *
 * Strictly passive (zero transmitted frames), zero /dev/w1700k-sdr contention.
 * Listens on :57033 (configurable) with DOM-only SPA, JSON APIs, SSE, and
 * RAM-bounded /work/captures/tap/ PCAPng ring recorder.
 */
#define _POSIX_C_SOURCE 200809L

#include "tap.h"
#include "tap_capture.h"
#include "tap_http.h"
#include "tap_parse.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static struct tap_app *g_app = NULL;

static void on_signal(int sig)
{
	(void)sig;
	if (g_app)
		atomic_store(&g_app->stop_flag, 1);
}

static void *capture_thread_fn(void *arg)
{
	struct tap_app *app = (struct tap_app *)arg;

	while (!atomic_load(&app->stop_flag)) {
		int virtual_mode;

		pthread_mutex_lock(&app->mu);
		virtual_mode = app->cap.demo_mode || app->cap.replay_mode;
		tap_capture_step(&app->cap, &app->inv, 0);
		pthread_mutex_unlock(&app->mu);

		struct timespec ts = {0, virtual_mode ? 50000000L : 5000000L};

		nanosleep(&ts, NULL);
	}
	return NULL;
}

static int usage(const char *argv0)
{
	fprintf(stderr,
		"usage: %s [--listen ADDR] [--port N] [--iface IF1,IF2]\n"
		"          [--captures-dir DIR] [--captures-cap-mb N] [--segment-mb N]\n"
		"          [--replay FILE.pcapng] [--demo] [--status PATH]\n",
		argv0);
	return 2;
}

static int parse_u64(const char *s, uint64_t *out)
{
	if (!s || !isdigit((unsigned char)s[0]))
		return -1;
	errno = 0;
	char *end = NULL;
	unsigned long long v = strtoull(s, &end, 10);

	if (errno == ERANGE || !end || *end != '\0')
		return -1;
	*out = (uint64_t)v;
	return 0;
}

int main(int argc, char **argv)
{
	const char *listen_addr = TAP_DEFAULT_LISTEN;
	int port = TAP_DEFAULT_PORT;
	char ifaces[128] = TAP_DEFAULT_IFACES;
	int ifaces_set = 0;
	const char *cap_dir = TAP_DEFAULT_CAP_DIR;
	uint64_t cap_mb = TAP_DEFAULT_CAP_MB;
	uint64_t seg_mb = TAP_DEFAULT_SEG_MB;
	const char *replay_path = NULL;
	const char *status_path = NULL;
	int demo_mode = 0;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];

		if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0)
			return usage(argv[0]);
		if (strcmp(a, "--demo") == 0) {
			demo_mode = 1;
			continue;
		}
		if (i + 1 >= argc)
			return usage(argv[0]);
		const char *v = argv[++i];

		if (strcmp(a, "--listen") == 0) {
			listen_addr = v;
		} else if (strcmp(a, "--port") == 0) {
			uint64_t p = 0;

			if (parse_u64(v, &p) != 0 || p > 65535u)
				return usage(argv[0]);
			port = (int)p;
		} else if (strcmp(a, "--iface") == 0 || strcmp(a, "--ifaces") == 0) {
			if (!ifaces_set) {
				snprintf(ifaces, sizeof(ifaces), "%s", v);
				ifaces_set = 1;
			} else {
				size_t cur = strlen(ifaces);

				snprintf(ifaces + cur, sizeof(ifaces) - cur, ",%s", v);
			}
		} else if (strcmp(a, "--captures-dir") == 0) {
			cap_dir = v;
		} else if (strcmp(a, "--captures-cap-mb") == 0) {
			if (parse_u64(v, &cap_mb) != 0 || cap_mb == 0u || cap_mb > TAP_MAX_CAP_MB)
				return usage(argv[0]);
		} else if (strcmp(a, "--segment-mb") == 0) {
			if (parse_u64(v, &seg_mb) != 0 || seg_mb == 0u || seg_mb > TAP_MAX_CAP_MB)
				return usage(argv[0]);
		} else if (strcmp(a, "--replay") == 0) {
			replay_path = v;
		} else if (strcmp(a, "--status") == 0) {
			status_path = v;
		} else {
			return usage(argv[0]);
		}
	}

	struct tap_app *app = calloc(1u, sizeof(*app));

	if (!app) {
		fprintf(stderr, "w1700k-tapd: out of memory\n");
		return 1;
	}

	if (tap_app_init(app, listen_addr, port, ifaces, cap_dir,
			 cap_mb * 1024u * 1024u, seg_mb * 1024u * 1024u,
			 demo_mode, replay_path, status_path) != 0) {
		fprintf(stderr, "w1700k-tapd: initialization failed (check --iface)\n");
		free(app);
		return 1;
	}

	/* If --replay is given, ingest PCAPng/PCAP synchronously before opening HTTP */
	if (replay_path && replay_path[0]) {
		int replayed = tap_pcapng_replay(replay_path, "replay", &app->inv, NULL);

		if (replayed < 0) {
			fprintf(stderr, "w1700k-tapd: failed to replay %s\n", replay_path);
			tap_app_destroy(app);
			free(app);
			return 1;
		}
		if (app->cap.iface_count > 0u) {
			app->cap.ifaces[0].rx_packets = app->inv.totals.frames;
			app->cap.ifaces[0].rx_bytes = app->inv.totals.bytes;
		}
	}

	g_app = app;
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	pthread_t cap_tid;
	int have_tid = (pthread_create(&cap_tid, NULL, capture_thread_fn, app) == 0);

	int rc = tap_http_serve(app);

	atomic_store(&app->stop_flag, 1);
	if (have_tid)
		pthread_join(cap_tid, NULL);

	tap_app_destroy(app);
	free(app);
	return (rc == 0) ? 0 : 1;
}
