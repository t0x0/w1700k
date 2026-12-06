// SPDX-License-Identifier: MIT
/*
 * Pure C11 unit tests for T1-05 (SigMF formatter/GPS parser + Hub RAM burst recorder):
 *   1. SigMF v1.x JSON formatter, schema, GeoJSON Point, escaping, truncation detection
 *   2. GPS status JSON parser (nested w1700k-gpsd + flat formats, range & validity checks)
 *   3. Filename/label sanitizer & path-traversal / symlink rejection
 *   4. Strict local source allowlist (zero SSRF)
 *   5. Hard 512 MiB cap enforcement & budget math
 *   6. Non-blocking capture state machine against local loopback TCP stream (cap cutoff, 409 guards, delete)
 */
#define _GNU_SOURCE
#include "captures.h"
#include "sigmf.h"

#include <arpa/inet.h>
#include <assert.h>
#include <math.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static uint64_t test_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static void test_sigmf_formatter_and_gps_parser(void)
{
	struct sigmf_meta_params p;
	char buf[8192];
	size_t len = 0;

	memset(&p, 0, sizeof(p));
	p.datatype = sigmf_native_ci16_datatype();
	p.sample_rate = 160e6;
	p.frequency = 5250e6;
	p.channels = 2;
	p.datetime = "2026-12-06T12:00:00.000000Z";
	p.gain = "agc \"high\"";
	p.packing = "raw";
	p.description = "Synthetic test\\capture";
	p.slices = 100;
	p.samples = 102400;
	p.lost = 1;
	p.overruns = 0;
	p.flattened = 99;
	p.full_scale = 8192;
	p.geo.valid = 1;
	p.geo.have_alt = 1;
	p.geo.lat = 37.0;
	p.geo.lon = -122.0;
	p.geo.alt = 42.5;

	assert(sigmf_format_meta_json(&p, buf, sizeof(buf), &len) == 0);
	assert(len > 100 && len == strlen(buf));
	assert(strstr(buf, "\"core:datatype\": \"ci16_le\"") != NULL ||
	       strstr(buf, "\"core:datatype\": \"ci16_be\"") != NULL);
	assert(strstr(buf, "\"core:version\": \"1.2.0\"") != NULL);
	assert(strstr(buf, "\"core:sample_rate\": 160000000.000") != NULL);
	assert(strstr(buf, "\"core:num_channels\": 2") != NULL);
	assert(strstr(buf, "\"core:hw\": \"W1700K / MT7996 SDR\"") != NULL);
	assert(strstr(buf, "\"core:recorder\": \"w1700k sdr-recv\"") != NULL);
	assert(strstr(buf, "\"core:frequency\": 5250000000.000") != NULL);
	assert(strstr(buf, "\"core:datetime\": \"2026-12-06T12:00:00.000000Z\"") != NULL);
	assert(strstr(buf, "\"core:geolocation\": {\"type\":\"Point\",\"coordinates\":[-122.0000000,37.0000000,42.500]}") != NULL);
	assert(strstr(buf, "\"w1700k:packing\": \"raw\"") != NULL);
	assert(strstr(buf, "\"w1700k:gain\": \"agc \\\"high\\\"\"") != NULL);
	assert(strstr(buf, "\"core:description\": \"Synthetic test\\\\capture\"") != NULL);
	assert(strstr(buf, "\"core:freq_lower_edge\": 5170000000.000") != NULL);
	assert(strstr(buf, "\"core:freq_upper_edge\": 5330000000.000") != NULL);

	/* Invalid / absent GPS fix must omit core:geolocation completely */
	p.geo.valid = 0;
	assert(sigmf_format_meta_json(&p, buf, sizeof(buf), &len) == 0);
	assert(strstr(buf, "core:geolocation") == NULL);

	/* Out-of-range coordinates even if valid=1 must omit core:geolocation */
	p.geo.valid = 1;
	p.geo.lat = 95.0;
	p.geo.lon = 0.0;
	assert(sigmf_format_meta_json(&p, buf, sizeof(buf), &len) == 0);
	assert(strstr(buf, "core:geolocation") == NULL);

	/* Buffer too small must return -1 cleanly */
	char tiny[128];

	p.geo.valid = 0;
	assert(sigmf_format_meta_json(&p, tiny, sizeof(tiny), &len) == -1);

	/* GPS JSON parser tests */
	struct sigmf_geo geo;
	char utc[64];

	const char *gpsd_ok =
		"{\"state\":\"fix\",\"fix\":{\"valid\":true,\"dims\":3,"
		"\"lat\":37.0000000,\"lon\":-122.0000000,\"alt_msl\":15.250,"
		"\"have_alt\":true,\"utc_date\":\"2026-12-06\",\"utc_time\":\"12:34:56\"}}";
	assert(sigmf_parse_gps_status_json(gpsd_ok, &geo, utc, sizeof(utc)) == 0);
	assert(geo.valid == 1 && geo.have_alt == 1);
	assert(fabs(geo.lat - 37.0) < 1e-6 && fabs(geo.lon - (-122.0)) < 1e-6 && fabs(geo.alt - 15.25) < 1e-3);
	assert(strcmp(utc, "2026-12-06T12:34:56Z") == 0);

	const char *gpsd_nofix =
		"{\"state\":\"searching\",\"fix\":{\"valid\":false,\"lat\":37.0,\"lon\":-122.0}}";
	assert(sigmf_parse_gps_status_json(gpsd_nofix, &geo, utc, sizeof(utc)) == -1);
	assert(geo.valid == 0);

	const char *gpsd_badcoord =
		"{\"fix\":{\"valid\":true,\"lat\":91.5,\"lon\":-122.0}}";
	assert(sigmf_parse_gps_status_json(gpsd_badcoord, &geo, utc, sizeof(utc)) == -1);

	const char *flat_ok = "{\"valid\":true,\"lat\":0.0,\"lon\":0.0,\"have_alt\":false}";
	assert(sigmf_parse_gps_status_json(flat_ok, &geo, utc, sizeof(utc)) == 0);
	assert(geo.valid == 1 && geo.have_alt == 0);

	/* Hub GPS parser matches identical synthetic inputs */
	struct hub_cap_gps_fix hfix;

	assert(hub_cap_parse_gps_json(gpsd_ok, &hfix) == 0);
	assert(hfix.valid == 1 && hfix.have_alt == 1 && fabs(hfix.lat - 37.0) < 1e-6);
	assert(hub_cap_parse_gps_json(gpsd_nofix, &hfix) == -1);
}

static void test_sanitizers_and_allowlist(void)
{
	assert(hub_cap_filename_valid("20261206-120000_sniffer.pcapng") == 1);
	assert(hub_cap_filename_valid("burst_01-a.sigmf-meta") == 1);
	assert(hub_cap_filename_valid("gps.rtcm3") == 1);

	const char *bad_names[] = {
		"", ".", "..", ".hidden", "../etc/passwd", "a/b.pcap", "a\\b.pcap",
		"foo..bar.pcap", "foo%2fbar", "foo%2e%2e", "space name.pcap",
		"semi;rm.pcap", "quote\"file.pcap", "ctl\nfile.pcap"
	};
	for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); i++)
		assert(hub_cap_filename_valid(bad_names[i]) == 0);

	char long_name[130];

	memset(long_name, 'a', 128);
	long_name[128] = '\0';
	assert(hub_cap_filename_valid(long_name) == 0);

	assert(hub_cap_label_valid("") == 1);
	assert(hub_cap_label_valid("field_test-01") == 1);
	assert(hub_cap_label_valid("bad.dot") == 0);
	assert(hub_cap_label_valid("bad/slash") == 0);
	assert(hub_cap_label_valid("bad space") == 0);
	assert(hub_cap_label_valid("012345678901234567890123456789012") == 0); /* 33 chars */

	struct hub_cap_ports ports = { 57012, 57014, 57020, 57019 };
	struct hub_cap_source_info si;

	assert(hub_cap_source_lookup("sniffer", &ports, &si) == 0 && si.port == 57012 && strcmp(si.ext, "pcapng") == 0);
	assert(hub_cap_source_lookup("esb", &ports, &si) == 0 && si.port == 57014 && strcmp(si.ext, "pcap") == 0);
	assert(hub_cap_source_lookup("gps_rtcm", &ports, &si) == 0 && si.port == 57020 && strcmp(si.ext, "rtcm3") == 0);
	assert(hub_cap_source_lookup("http://127.0.0.1:22", &ports, &si) == -1);
	assert(hub_cap_source_lookup("sdr", &ports, &si) == -1);
	assert(hub_cap_source_lookup("", &ports, &si) == -1);
}

static void test_cap_budget_and_hard_512mib_clamp(void)
{
	struct hub_capture_mgr m;
	struct hub_cap_ports ports = { 57012, 57014, 57020, 57019 };

	/* Hard clamp: requesting > 512 MiB must clamp to 512 MiB */
	hub_cap_init(&m, "/tmp/nonexistent-w1700k-cap", 1024ull * 1024ull * 1024ull, &ports);
	assert(m.limit_bytes == HUB_CAP_HARD_MAX_BYTES);
	hub_cap_cleanup(&m);

	uint64_t eff = 0;
	int hit_cap = 0;

	/* Full -> rejected */
	assert(hub_cap_compute_budget(1024 * 1024, HUB_CAP_HARD_MAX_BYTES, HUB_CAP_HARD_MAX_BYTES,
				      &eff, &hit_cap) == -1);
	/* Remaining 12 MiB < requested 64 MiB -> clamped to 12 MiB, hit_cap = 1 */
	assert(hub_cap_compute_budget(64ull * 1024 * 1024, 500ull * 1024 * 1024, HUB_CAP_HARD_MAX_BYTES,
				      &eff, &hit_cap) == 0);
	assert(eff == 12ull * 1024 * 1024 && hit_cap == 1);
	/* Remaining 412 MiB > requested 64 MiB -> eff = 64 MiB, hit_cap = 0 */
	assert(hub_cap_compute_budget(64ull * 1024 * 1024, 100ull * 1024 * 1024, HUB_CAP_HARD_MAX_BYTES,
				      &eff, &hit_cap) == 0);
	assert(eff == 64ull * 1024 * 1024 && hit_cap == 0);
}

static void test_capture_state_machine_and_symlink_guard(void)
{
	char tmpl[] = "/tmp/w1700k-cap-check-XXXXXX";
	char *dir = mkdtemp(tmpl);

	assert(dir != NULL);

	/* Create a symlink inside captures dir to verify symlink rejection */
	char link_path[256];

	snprintf(link_path, sizeof(link_path), "%s/evil.pcap", dir);
	assert(symlink("/etc/passwd", link_path) == 0);

	/* Bind a local loopback TCP listener acting as mock sniffer stream */
	int srv = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

	assert(srv >= 0);
	int one = 1;

	setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa.sin_port = 0;
	assert(bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0);
	assert(listen(srv, 4) == 0);
	socklen_t slen = sizeof(sa);

	assert(getsockname(srv, (struct sockaddr *)&sa, &slen) == 0);
	int port = (int)ntohs(sa.sin_port);

	struct hub_capture_mgr m;
	struct hub_cap_ports ports = { port, 0, 0, 0 };

	/* Set tiny 8192-byte cap to verify exact cap enforcement */
	hub_cap_init(&m, dir, 8192, &ports);

	/* Symlink must be ignored by scan_used and rejected by download/delete */
	uint64_t used = 999, fsize = 0;

	assert(hub_cap_scan_used(dir, &used) == 0 && used == 0);
	assert(hub_cap_open_download(&m, "evil.pcap", &fsize) == -403);
	char err[128];

	assert(hub_cap_delete_file(&m, "evil.pcap", err, sizeof(err)) == 403);
	assert(hub_cap_open_download(&m, "../etc/passwd", &fsize) == -400);
	assert(hub_cap_delete_file(&m, "../etc/passwd", err, sizeof(err)) == 400);

	/* Explicit negative duration_s / max_mb rejected with 400 */
	assert(hub_cap_start(&m, "sniffer", -5, 1, "neg", 0, test_now_ms(), err, sizeof(err)) == 400);
	assert(hub_cap_start(&m, "sniffer", 10, -10, "neg", 0, test_now_ms(), err, sizeof(err)) == 400);

	/* Start capture */
	uint64_t now = test_now_ms();

	assert(hub_cap_start(&m, "sniffer", 10, 1, "unit_cap", 0, now, err, sizeof(err)) == 200);
	assert(m.state == HUB_CAP_CONNECTING || m.state == HUB_CAP_RECORDING);
	char active_name[128];

	snprintf(active_name, sizeof(active_name), "%s", m.filename);

	/* Concurrent start rejected (409); deleting active file rejected (409) */
	assert(hub_cap_start(&m, "sniffer", 10, 1, "dup", 0, now, err, sizeof(err)) == 409);
	assert(hub_cap_delete_file(&m, active_name, err, sizeof(err)) == 409);

	/* Accept client and send 16384 bytes (2x cap) */
	int cli = accept(srv, NULL, NULL);

	assert(cli >= 0);
	uint8_t payload[4096];

	memset(payload, 0xA5, sizeof(payload));
	for (int k = 0; k < 4; k++) {
		ssize_t s = send(cli, payload, sizeof(payload), MSG_NOSIGNAL);

		assert(s == (ssize_t)sizeof(payload));
	}

	/* Pump state machine until cap cutoff */
	for (int step = 0; step < 50 && m.state != HUB_CAP_IDLE; step++) {
		short sev = 0, gev = 0;

		hub_cap_step(&m, test_now_ms(), &sev, &gev);
		if (m.state != HUB_CAP_IDLE)
			usleep(5000);
	}
	close(cli);
	close(srv);

	assert(m.state == HUB_CAP_IDLE);
	assert(strcmp(m.last_reason, "cap") == 0);
	assert(m.last_bytes == 8192);
	assert(hub_cap_scan_used(dir, &used) == 0 && used == 8192);

	/* Starting another capture now must fail with 507 (cap reached) */
	assert(hub_cap_start(&m, "sniffer", 10, 1, "full", 0, test_now_ms(), err, sizeof(err)) == 507);

	/* Download open succeeds with exact 8192 size */
	int dfd = hub_cap_open_download(&m, active_name, &fsize);

	assert(dfd >= 0 && fsize == 8192);
	close(dfd);

	/* Delete completed capture succeeds (200) and frees cap */
	assert(hub_cap_delete_file(&m, active_name, err, sizeof(err)) == 200);
	assert(hub_cap_scan_used(dir, &used) == 0 && used == 0);

	hub_cap_cleanup(&m);
	unlink(link_path);
	rmdir(dir);
}

int main(void)
{
	test_sigmf_formatter_and_gps_parser();
	test_sanitizers_and_allowlist();
	test_cap_budget_and_hard_512mib_clamp();
	test_capture_state_machine_and_symlink_guard();
	puts("captures_check: ALL PASS");
	return 0;
}
