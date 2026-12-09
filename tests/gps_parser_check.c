/* SPDX-License-Identifier: MIT
 * Unit tests for services/gps/src/parser.c (bugs 1-3 + AG3352Q telemetry safety).
 * Intended to be compiled with -fsanitize=address,undefined -fno-sanitize-recover=all.
 */
#define _GNU_SOURCE
#include "gpsd.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void feed_nmea(struct gnss_state *st, const char *body, uint64_t now_ms)
{
	char line[512];
	uint8_t cs = 0;

	for (const char *p = body; *p; p++)
		cs ^= (uint8_t)*p;
	int n = snprintf(line, sizeof(line), "$%s*%02X\r\n", body, (unsigned)cs);
	assert(n > 0 && (size_t)n < sizeof(line));
	gnss_feed(st, (const uint8_t *)line, (size_t)n, now_ms);
}

static int jam_done_calls = 0;
static int wf_sweep_calls = 0;
static int wf_last_band = -1;

static void on_jam_done_cb(void *ctx)
{
	(void)ctx;
	jam_done_calls++;
}

static void on_wf_sweep_cb(void *ctx, int band, const struct wf_sweep *sw)
{
	(void)ctx;
	assert(sw != NULL);
	wf_sweep_calls++;
	wf_last_band = band;
}

static void test_bug1_unlocked_date_and_clock_offset(void)
{
	struct gnss_state st;

	gnss_init(&st);

	/* Live AG3352Q unlocked sentences: GPS epoch 060180 (1980-01-06) + status V */
	feed_nmea(&st, "GNGGA,004426.012,,,,,0,00,,,M,,M,,", 1000);
	feed_nmea(&st, "GNRMC,004426.012,V,,,,,,,060180,,,N,V", 1000);
	feed_nmea(&st, "GNZDA,004426.012,06,01,1980,,", 1000);

	assert(st.have_fix == 0);
	assert(st.rmc_valid == 0);
	assert(strcmp(st.utc_date, "") == 0);
	assert(strcmp(st.utc_time, "") == 0);
	assert(st.have_clock_off == 0);
	assert(st.clock_off_ms == 0);

	/* Even if a corrupted RMC claims status 'A' with 060180 (1980), pivot rejects it */
	feed_nmea(&st, "GNRMC,004427.000,A,3746.4940,N,12225.1640,W,0.0,0.0,060180,,,A,V", 2000);
	assert(strcmp(st.utc_date, "") == 0);
	assert(st.have_clock_off == 0);

	/* Bogus ZDA year 2080 must also be rejected */
	feed_nmea(&st, "GNZDA,004427.000,06,01,2080,,", 2000);
	assert(strcmp(st.utc_date, "") == 0);
	assert(st.have_clock_off == 0);

	/* Real locked fix (2026-12-07) sets utc_date and computes clock offset */
	feed_nmea(&st, "GNGGA,123456.000,3746.4940,N,12225.1640,W,2,10,0.85,42.5,M,-29.5,M,,", 3000);
	feed_nmea(&st, "GNRMC,123456.000,A,3746.4940,N,12225.1640,W,0.50,180.5,071226,,,D,V", 3000);
	assert(st.have_fix == 1);
	assert(st.rmc_valid == 1);
	assert(strcmp(st.utc_date, "2026-12-07") == 0);
	assert(strcmp(st.utc_time, "12:34:56.000") == 0);
	assert(st.have_clock_off == 1);

	/* Valid ZDA in 2026 updates date while locked */
	feed_nmea(&st, "GNZDA,123457.000,08,12,2026,,", 4000);
	assert(strcmp(st.utc_date, "2026-12-08") == 0);
	assert(strcmp(st.utc_time, "12:34:57.000") == 0);

	/* Marginal indoor lock: valid GGA (quality=1) followed by RMC 'V' (060180)
	 * must NOT wipe have_fix or GGA position/time, while clearing utc_date/clock_off. */
	feed_nmea(&st, "GNGGA,123458.000,3746.4940,N,12225.1640,W,1,05,1.80,42.5,M,-29.5,M,,", 4500);
	feed_nmea(&st, "GNRMC,004428.012,V,,,,,,,060180,,,N,V", 4500);
	assert(st.rmc_valid == 0);
	assert(st.have_fix == 1);
	assert(st.fix_quality == 1);
	assert(st.have_clock_off == 0);
	assert(st.clock_off_ms == 0);
	assert(strcmp(st.utc_date, "") == 0);
	assert(strcmp(st.utc_time, "12:34:58.000") == 0);

	/* Full fix loss via GGA quality=0 + RMC 'V' clears have_fix, date, time, clock_off */
	feed_nmea(&st, "GNGGA,004428.012,,,,,0,00,,,M,,M,,", 5000);
	feed_nmea(&st, "GNRMC,004428.012,V,,,,,,,060180,,,N,V", 5000);
	assert(st.rmc_valid == 0);
	assert(st.have_fix == 0);
	assert(st.have_clock_off == 0);
	assert(st.clock_off_ms == 0);
	assert(strcmp(st.utc_date, "") == 0);
	assert(strcmp(st.utc_time, "") == 0);

	/* RMC-only fix (no valid GGA: fix_quality == 0) lost via RMC 'V' clears have_fix */
	feed_nmea(&st, "GNRMC,123459.000,A,3746.4940,N,12225.1640,W,0.10,90.0,071226,,,A,V", 5500);
	assert(st.have_fix == 1);
	assert(st.fix_quality == 0);
	feed_nmea(&st, "GNRMC,004429.012,V,,,,,,,060180,,,N,V", 5600);
	assert(st.have_fix == 0);
	assert(st.have_clock_off == 0);
	assert(strcmp(st.utc_date, "") == 0);

	/* Re-acquire fix then lose fix via GGA quality=0 */
	feed_nmea(&st, "GNGGA,123500.000,3746.4940,N,12225.1640,W,1,08,1.10,42.5,M,-29.5,M,,", 6000);
	feed_nmea(&st, "GNRMC,123500.000,A,3746.4940,N,12225.1640,W,0.10,90.0,071226,,,A,V", 6000);
	assert(st.have_clock_off == 1);
	assert(strcmp(st.utc_date, "2026-12-07") == 0);

	feed_nmea(&st, "GNGGA,123501.000,,,,,0,00,,,M,,M,,", 7000);
	assert(st.have_fix == 0);
	assert(st.have_clock_off == 0);
	assert(strcmp(st.utc_date, "") == 0);
}

static void test_bug2_gst_and_epe_sentinels(void)
{
	struct gnss_state st;

	gnss_init(&st);

	/* Live AG3352Q no-fix sentinel GST & EPE */
	feed_nmea(&st, "GNGGA,004426.012,,,,,0,00,,,M,,M,,", 1000);
	feed_nmea(&st, "GNGST,004426.012,0.000,99999,99999,0.0,99999,99999,99999", 1000);
	feed_nmea(&st, "GNEPE,9999000.00,9999000.00", 1000);
	feed_nmea(&st, "PAIREPE,9999000.00,9999000.00", 1000);
	assert(st.have_gst == 0);
	assert(st.have_epe == 0);

	/* Even small GST/EPE values must be rejected while unlocked (!have_fix) */
	feed_nmea(&st, "GNGST,004426.012,0.50,1.20,0.80,30.0,0.75,0.65,1.10", 1100);
	feed_nmea(&st, "GNEPE,1.20,1.80", 1100);
	assert(st.have_gst == 0);
	assert(st.have_epe == 0);

	/* Real fix + realistic GST/EPE values (1.2 m) => valid = 1 */
	feed_nmea(&st, "GNGGA,123456.000,3746.4940,N,12225.1640,W,2,10,0.85,42.5,M,-29.5,M,,", 2000);
	feed_nmea(&st, "GNGST,123456.000,0.90,1.20,0.80,45.0,0.75,0.65,1.35", 2000);
	feed_nmea(&st, "GNEPE,1.20,1.85", 2000);
	assert(st.have_gst == 1);
	assert(fabs(st.gst_maj - 1.20) < 1e-6);
	assert(fabs(st.gst_lat_sd - 0.75) < 1e-6);
	assert(st.have_epe == 1);
	assert(fabs(st.epe_h - 1.20) < 1e-6);
	assert(fabs(st.epe_v - 1.85) < 1e-6);

	/* Sentinel / negative / NaN values while fixed must clear valid flags */
	feed_nmea(&st, "GNGST,123457.000,0.90,99999,99999,0.0,99999,99999,99999", 2100);
	feed_nmea(&st, "GNEPE,9999000.00,9999000.00", 2100);
	assert(st.have_gst == 0);
	assert(st.have_epe == 0);

	feed_nmea(&st, "GNGST,123458.000,0.90,-1.0,0.80,45.0,0.75,0.65,1.35", 2200);
	feed_nmea(&st, "PAIREPE,-0.5,1.0", 2200);
	assert(st.have_gst == 0);
	assert(st.have_epe == 0);

	feed_nmea(&st, "GNGST,123459.000,0.90,nan,0.80,45.0,0.75,0.65,1.35", 2300);
	feed_nmea(&st, "GNEPE,inf,1.0", 2300);
	assert(st.have_gst == 0);
	assert(st.have_epe == 0);

	/* Restore valid GST/EPE, then verify fix loss (GGA quality=0) clears both */
	feed_nmea(&st, "GNGST,123500.000,0.80,1.10,0.70,20.0,0.60,0.55,1.05", 2400);
	feed_nmea(&st, "PAIREPE,0.95,1.40", 2400);
	assert(st.have_gst == 1);
	assert(st.have_epe == 1);

	feed_nmea(&st, "GNGGA,123501.000,,,,,0,00,,,M,,M,,", 2500);
	assert(st.have_fix == 0);
	assert(st.have_gst == 0);
	assert(st.have_epe == 0);
}

static void test_bug3_ag3352_pairjam_and_waterfall(void)
{
	struct gnss_state st;

	gnss_init(&st);
	jam_done_calls = 0;
	wf_sweep_calls = 0;
	wf_last_band = -1;
	st.on_jam_done = on_jam_done_cb;
	st.on_wf_sweep = on_wf_sweep_cb;

	/* 1. GLONASS G1 stride-5 with $PAIRJAM,4 heartbeats before & during scan */
	st.jam_want_scan = 1;
	st.jam_in_scan_mode = 1;
	st.jam_band = 1;
	feed_nmea(&st, "PAIRJAM,4", 1000);
	assert(st.jam_err == 0);
	assert(jam_done_calls == 0);

	/* Wrong-band trailing $PAIRJAM,1 (GPS L1 while waiting for GLONASS G1) must be ignored */
	feed_nmea(&st, "PAIRJAM,1,1,1573369900,10,410025,2046000,1", 1050);
	assert(st.jam_got_hdr == 0);
	assert(st.jam_band == 1);

	feed_nmea(&st, "PAIRJAM,1,1,1596022900,10,1195425,8334500,1", 1100);
	assert(st.jam_scanning == 1);
	assert(st.jam_band == 1);
	assert(st.jam_seq_stride == 5);
	assert(st.jam_got_hdr == 1);

	for (int sw = 0; sw < 10; sw++) {
		if (sw == 2 || sw == 5) {
			/* $PAIRJAM,4 tuning heartbeat must NOT abort scan or set jam_err */
			feed_nmea(&st, "PAIRJAM,4", 1200 + (uint64_t)sw * 100);
			assert(st.jam_scanning == 1);
			assert(st.jam_err == 0);
		}
		for (int ch = 0; ch < 5; ch++) {
			int seq = sw * 5 + ch + 1;
			char body[256];
			int v = (sw == 7 && ch == 1) ? 3200 : 400;
			snprintf(body, sizeof(body), "PAIRJAM,2,%d,%d,%d,%d,%d,%d",
				 seq, v, v, v, v, v);
			feed_nmea(&st, body, 1200 + (uint64_t)sw * 100 + (uint64_t)ch);
		}
	}
	assert(st.jam_scanning == 0);
	assert(st.jam_want_scan == 0);
	assert(st.jam_err == 0);
	assert(st.jam_sweeps_done == 10);
	assert(jam_done_calls == 1);
	assert(wf_sweep_calls == 1);
	assert(wf_last_band == 1);
	assert(st.wf[1].count == 1);
	assert(st.jam_peak == 3200);
	assert(st.jam_peak_db > 15.0);

	/* Trailing looping $PAIRJAM,1 after scan completion must NOT re-arm jam_scanning or wipe bins */
	feed_nmea(&st, "PAIRJAM,1,1,1596022900,10,1195425,8334500,1", 2500);
	assert(st.jam_scanning == 0);
	assert(st.jam_got_hdr == 0);
	assert(st.jam_peak == 3200);
	assert(st.jam_bin_count > 0);
	assert(jam_done_calls == 1);

	/* 2. Early $PAIRJAM,0 completion must call on_jam_done & record waterfall */
	st.jam_want_scan = 1;
	st.jam_band = 2;
	feed_nmea(&st, "PAIRJAM,1,1,1558100800,10,599445,4092000,1", 3000);
	assert(st.jam_band == 2);
	feed_nmea(&st, "PAIRJAM,2,1,500,500,500,2500,500", 3100);
	feed_nmea(&st, "PAIRJAM,0", 3200);
	assert(st.jam_scanning == 0);
	assert(st.jam_want_scan == 0);
	assert(st.jam_got_hdr == 0);
	assert(jam_done_calls == 2);
	assert(wf_sweep_calls == 2);
	assert(wf_last_band == 2);
	assert(st.wf[2].count == 1);

	/* 3. Stale $PAIRJAM,0 without active PAIRJAM,1 header must be ignored */
	feed_nmea(&st, "PAIRJAM,0", 3300);
	assert(jam_done_calls == 2);
	assert(wf_sweep_calls == 2);
}

static void test_bug4_nan_inf_bounds_and_gsa_talker_sysid(void)
{
	struct gnss_state st;

	gnss_init(&st);

	/* 1. Malformed NaN / Inf / out-of-range lat (>90) / minutes (>=60) must be rejected without UB */
	feed_nmea(&st, "GNGGA,120000.000,nan,N,inf,W,1,08,inf,nan,M,nan,M,,", 1000);
	assert(st.have_fix == 0);
	assert(isfinite(st.lat) && isfinite(st.lon) && isfinite(st.hdop));
	assert(st.have_alt == 0 && st.have_geoid == 0);

	feed_nmea(&st, "GNGGA,120001.000,9500.0000,N,12200.0000,W,1,08,1.0,10.0,M,0.0,M,,", 2000);
	assert(st.have_fix == 0); /* lat > 90 deg must be rejected */

	feed_nmea(&st, "GNGGA,120002.000,3765.0000,N,12200.0000,W,1,08,1.0,10.0,M,0.0,M,,", 3000);
	assert(st.have_fix == 0); /* minutes >= 60 must be rejected */

	feed_nmea(&st, "GNGGA,120003.000,1e20,N,1e20,W,1,08,1.0,10.0,M,0.0,M,,", 4000);
	assert(st.have_fix == 0); /* huge raw value must not trigger (int) overflow UB */

	feed_nmea(&st, "GNRMC,120004.000,A,3746.4940,N,12225.1640,W,nan,inf,010626,,,A", 5000);
	assert(st.have_fix == 1);
	assert(isfinite(st.speed_knots) && st.have_course == 0);

	feed_nmea(&st, "GNGSA,A,3,05,10,,,,,,,,,,,inf,nan,inf", 6000);
	assert(isfinite(st.pdop) && isfinite(st.hdop) && isfinite(st.vdop));

	/* 2. 18-field NMEA 4.00 GLGSA / GAGSA (no field 18 sys_id) must map talker prefix properly */
	feed_nmea(&st, "GLGSV,1,1,01,65,40,120,35", 7000);
	feed_nmea(&st, "GAGSV,1,1,01,11,50,200,32", 7010);
	feed_nmea(&st, "GLGSA,A,3,65,,,,,,,,,,,,2.0,1.2,1.6", 7020);
	feed_nmea(&st, "GAGSA,A,3,11,,,,,,,,,,,,2.0,1.2,1.6", 7030);

	assert(st.gsa[2].sys_id == 2 && st.gsa[2].count == 1 && st.gsa[2].prns[0] == 65);
	assert(st.gsa[3].sys_id == 3 && st.gsa[3].count == 1 && st.gsa[3].prns[0] == 11);
	int gl_used = 0, ga_used = 0;
	for (int i = 0; i < GPSD_MAX_SATS; i++) {
		if (!st.sats[i].active)
			continue;
		if (strcmp(st.sats[i].talker, "GL") == 0 && st.sats[i].prn == 65)
			gl_used = st.sats[i].used;
		if (strcmp(st.sats[i].talker, "GA") == 0 && st.sats[i].prn == 11)
			ga_used = st.sats[i].used;
	}
	assert(gl_used == 1);
	assert(ga_used == 1);
}

static int utc_fix_calls;
static int64_t utc_fix_last_ms;

static void on_test_utc_fix(void *ctx, int64_t utc_epoch_ms, int64_t off_ms)
{
	(void)ctx;
	(void)off_ms;
	utc_fix_calls++;
	utc_fix_last_ms = utc_epoch_ms;
}

static void test_clock_sync_hysteresis_and_utc_callback(void)
{
	int doubted = 0;
	int64_t by_ms = 0;

	/* Within +/-250 ms slack -> never set */
	assert(gnss_clock_should_set(&doubted, &by_ms, 0) == 0);
	assert(gnss_clock_should_set(&doubted, &by_ms, 250) == 0);
	assert(gnss_clock_should_set(&doubted, &by_ms, -250) == 0);
	assert(doubted == 0);

	/* Single large offset -> doubted only (must not jump on one corrupted sentence) */
	assert(gnss_clock_should_set(&doubted, &by_ms, 50000) == 0);
	assert(doubted == 1);

	/* Disagreeing second offset -> still doubted, updates reference */
	assert(gnss_clock_should_set(&doubted, &by_ms, 120000) == 0);
	assert(doubted == 1);

	/* Agreeing consecutive offset within 250 ms -> triggers clock set and clears doubt */
	assert(gnss_clock_should_set(&doubted, &by_ms, 120180) == 1);
	assert(doubted == 0);

	/* Negative offset (system clock ahead of UTC) also requires 2 agreeing fixes */
	assert(gnss_clock_should_set(&doubted, &by_ms, -90000) == 0);
	assert(gnss_clock_should_set(&doubted, &by_ms, -90100) == 1);
	assert(doubted == 0);

	/* Parser callback fires only on validated RMC UTC (>= 2024), never on void or 1980 epoch */
	struct gnss_state st;

	gnss_init(&st);
	utc_fix_calls = 0;
	utc_fix_last_ms = 0;
	st.on_utc_fix = on_test_utc_fix;

	feed_nmea(&st, "GNRMC,000010.000,V,,,,,,,060180,,,N", 1000);
	assert(utc_fix_calls == 0);
	feed_nmea(&st, "GNRMC,120000.000,A,3746.4940,N,12225.1640,W,0.0,0.0,060180,,,A", 2000);
	assert(utc_fix_calls == 0);
	feed_nmea(&st, "GNRMC,120005.250,A,3746.4940,N,12225.1640,W,0.0,0.0,010626,,,A", 3000);
	assert(utc_fix_calls == 1);
	assert(utc_fix_last_ms > 1704067200000ll);
}

int main(void)
{
	test_bug1_unlocked_date_and_clock_offset();
	test_bug2_gst_and_epe_sentinels();
	test_bug3_ag3352_pairjam_and_waterfall();
	test_bug4_nan_inf_bounds_and_gsa_talker_sysid();
	test_clock_sync_hysteresis_and_utc_callback();
	printf("GPS_PARSER_CHECK_OK\n");
	return 0;
}
