// SPDX-License-Identifier: MIT
/* Unit & stress test harness for Modern SX1280 RC Hop-Cadence Classifier (T2-16).
 * Compiled with -Os -Wall -Wextra -Werror -Wstack-usage=16384 and ASAN+UBSAN.
 */
#include <assert.h>
#include <complex.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aoa.h"
#include "rc_classifier.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static uint64_t rng_state = 0xd1b54a32d192ed03ull;

static uint64_t xorshift64(void)
{
	uint64_t x = rng_state;

	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	rng_state = x;
	return x;
}

static double rand_u01(void)
{
	return (double)(xorshift64() >> 11) * (1.0 / 9007199254740992.0);
}

static double rand_exp(double rate_hz)
{
	double u = rand_u01();

	if (u < 1e-12)
		u = 1e-12;
	return (-log(u) / rate_hz) * 1e6;
}

static void assert_valid_closed_json(const char *s, int expect_truncated)
{
	size_t n = strlen(s);

	assert(n >= 2);
	while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r'))
		n--;
	assert(n >= 2);
	assert(s[0] == '{');
	assert(s[n - 1] == '}');

	int depth_b = 0, depth_a = 0, in_str = 0, esc = 0;

	for (size_t i = 0; i < n; i++) {
		char c = s[i];

		if (in_str) {
			if (esc) {
				esc = 0;
			} else if (c == '\\') {
				esc = 1;
			} else if (c == '"') {
				in_str = 0;
			}
			continue;
		}
		if (c == '"')
			in_str = 1;
		else if (c == '{')
			depth_b++;
		else if (c == '}')
			depth_b--;
		else if (c == '[')
			depth_a++;
		else if (c == ']')
			depth_a--;
		assert(depth_b >= 0);
		assert(depth_a >= 0);
	}
	assert(!in_str);
	assert(depth_b == 0);
	assert(depth_a == 0);
	if (expect_truncated == 1)
		assert(strstr(s, "\"truncated\":true") != NULL || strcmp(s, "{}") == 0);
	else if (expect_truncated == 0)
		assert(strstr(s, "\"truncated\":false") != NULL);
}

static void feed_protocol(struct rc_classifier *rc, double t0_us, double period_us,
			  double dur_us, float bw_khz, enum rc_mod_hint mod,
			  int n_hops, int start_ch, int ch_step, int with_dl, int mt_shuffle)
{
	struct rc_burst_obs pending = { 0 };
	int have_pending = 0;

	for (int i = 0; i < n_hops; i++) {
		int ch = (start_ch + i * ch_step) % 80;
		double jitter = (rand_u01() - 0.5) * 50.0;
		double t_us = t0_us + (double)i * period_us + jitter;
		float rssi = -68.0f + (float)((rand_u01() - 0.5) * 4.0);
		struct rc_burst_obs ul = {
			.t_us = t_us,
			.time_ns = (uint64_t)(t_us * 1000.0),
			.dur_us = dur_us + (rand_u01() - 0.5) * 40.0,
			.channel = ch,
			.bw_khz = bw_khz + (float)((rand_u01() - 0.5) * 30.0),
			.rssi_db = rssi,
			.snr_db = 16.0f,
			.mod = mod,
		};

		if (mt_shuffle) {
			/* Swap adjacent pairs to simulate multi-worker out-of-order arrival. */
			if (have_pending) {
				rc_clf_feed_mt(rc, &ul);
				rc_clf_feed_mt(rc, &pending);
				have_pending = 0;
			} else {
				pending = ul;
				have_pending = 1;
			}
		} else {
			rc_clf_feed(rc, &ul);
		}
		if (with_dl) {
			struct rc_burst_obs dl = {
				.t_us = t_us + period_us * 0.52,
				.time_ns = (uint64_t)((t_us + period_us * 0.52) * 1000.0),
				.dur_us = dur_us * 0.75,
				.channel = ch,
				.bw_khz = bw_khz,
				.rssi_db = -72.0f,
				.snr_db = 13.0f,
				.mod = mod,
			};
			if (mt_shuffle)
				rc_clf_feed_mt(rc, &dl);
			else
				rc_clf_feed(rc, &dl);
		}
	}
	if (have_pending)
		rc_clf_feed_mt(rc, &pending);
	if (mt_shuffle)
		rc_clf_flush(rc);
}

static void test_all_four_rc_protocols(void)
{
	char *json = malloc(8192);

	assert(json != NULL);

	/* 1. TBS Tracer 2.4G: 250 Hz (4.0 ms), 1.4 ms burst, 1300 kHz FLRC. */
	{
		struct rc_classifier *rc = rc_clf_new(10000.0);

		assert(rc != NULL);
		/* 15 hops (56 ms < 400 ms and < 16 hops) MUST NOT confirm yet! */
		feed_protocol(rc, 10000.0, 4000.0, 1400.0, 1300.0f, RC_MOD_FLRC, 15, 5, 9, 0, 0);
		assert(rc_clf_active_count(rc) == 0);

		/* 60 hops (236 ms < 400 ms) MUST NOT confirm yet! */
		feed_protocol(rc, 10000.0 + 15 * 4000.0, 4000.0, 1400.0, 1300.0f, RC_MOD_FLRC, 45, 5 + 15 * 9, 9, 0, 0);
		assert(rc_clf_active_count(rc) == 0);

		/* Hops 60..120 (> 450 ms sustained) confirms TBS Tracer! */
		feed_protocol(rc, 10000.0 + 60 * 4000.0, 4000.0, 1400.0, 1300.0f, RC_MOD_FLRC, 60, 5 + 60 * 9, 9, 0, 0);
		assert(rc_clf_active_count(rc) == 1);
		rc_clf_json(rc, json, 8192);
		assert_valid_closed_json(json, 0);
		assert(strstr(json, "\"family\":\"tbs_tracer\"") != NULL);
		assert(strstr(json, "\"encrypted\":true") != NULL);
		assert(strstr(json, "\"modulation\":\"flrc\"") != NULL);

		/* Verify dual-RX AoA reuse via aoa.c (-22 deg bearing). */
		struct aoa_cal cal;

		aoa_cal_init(&cal);
		int last_ch = (5 + 119 * 9) % 80;
		double freq_hz = (2400.4 + (double)last_ch) * 1e6;
		double lam_mm = aoa_lambda_mm(freq_hz);
		double d_mm = cal.band[AOA_BAND_2G4].d_mm;
		double true_deg = -22.0;
		double phi = (2.0 * M_PI * d_mm / lam_mm) * sin(true_deg * M_PI / 180.0);
		float _Complex x0[128], x1[128];

		for (int i = 0; i < 128; i++) {
			double th = 0.23 * (double)i;
			float _Complex s = cosf((float)th) + I * sinf((float)th);

			x0[i] = s;
			x1[i] = s * (cosf((float)phi) + I * sinf((float)phi));
		}
		assert(rc_clf_feed_aoa_iq(rc, last_ch, x0, x1, 128) == 0);
		rc_clf_json(rc, json, 8192);
		assert(strstr(json, "\"aoa_valid\":true") != NULL);
		const char *ad = strstr(json, "\"aoa_deg\":");

		assert(ad != NULL);
		double meas_deg = strtod(ad + 10, NULL);

		assert(fabs(meas_deg - true_deg) < 1.5);
		rc_clf_free(rc);
	}

	/* 2. ImmersionRC Ghost 2.4G: 500 Hz (2.0 ms, 230 hops = 460 ms) & 250 Hz LoRa (115 hops = 460 ms). */
	{
		struct rc_classifier *rc = rc_clf_new(10000.0);

		feed_protocol(rc, 20000.0, 2000.0, 800.0, 812.5f, RC_MOD_FLRC, 230, 3, 11, 0, 1);
		assert(rc_clf_active_count(rc) == 1);
		rc_clf_json(rc, json, 8192);
		assert_valid_closed_json(json, 0);
		assert(strstr(json, "\"family\":\"irc_ghost\"") != NULL);
		rc_clf_free(rc);

		rc = rc_clf_new(10000.0);
		feed_protocol(rc, 20000.0, 4000.0, 1500.0, 812.5f, RC_MOD_LORA, 115, 7, 13, 0, 0);
		assert(rc_clf_active_count(rc) == 1);
		rc_clf_json(rc, json, 8192);
		assert_valid_closed_json(json, 0);
		assert(strstr(json, "\"family\":\"irc_ghost\"") != NULL);
		assert(strstr(json, "\"modulation\":\"lora\"") != NULL);
		rc_clf_free(rc);
	}

	/* 3. FrSky ACCESS / Twin: 150 Hz (6.67 ms, 72 hops = 480 ms), 650 kHz BW. */
	{
		struct rc_classifier *rc = rc_clf_new(10000.0);

		feed_protocol(rc, 30000.0, 6667.0, 1350.0, 650.0f, RC_MOD_GFSK, 72, 4, 7, 0, 0);
		assert(rc_clf_active_count(rc) == 1);
		rc_clf_json(rc, json, 8192);
		assert_valid_closed_json(json, 0);
		assert(strstr(json, "\"family\":\"frsky_access\"") != NULL);
		rc_clf_free(rc);
	}

	/* 4. FlySky AFHDS 3: 300 Hz (3.33 ms, 145 hops = 483 ms), 1000 kHz BW, symmetric UL/DL slots. */
	{
		struct rc_classifier *rc = rc_clf_new(10000.0);

		feed_protocol(rc, 40000.0, 3333.0, 900.0, 1000.0f, RC_MOD_FLRC, 145, 1, 17, 1, 0);
		assert(rc_clf_active_count(rc) == 1);
		rc_clf_json(rc, json, 8192);
		assert_valid_closed_json(json, 0);
		assert(strstr(json, "\"family\":\"flysky_afhds3\"") != NULL);
		assert(strstr(json, "\"duplex\":true") != NULL);
		rc_clf_free(rc);
	}

	free(json);
}

static void test_strict_gate_and_zero_false_positives(void)
{
	struct rc_classifier *rc = rc_clf_new(10000.0);

	assert(rc != NULL);

	/* 1. BLE advertising on ONLY 3 channels (ch 2, 26, 79) at 250 Hz over 600 ms:
	 *    MUST NEVER confirm (only 3 channels < 6 and all BLE adv!). */
	const int ble_ch[3] = { 2, 26, 79 };

	for (int i = 0; i < 160; i++) {
		struct rc_burst_obs ble = {
			.t_us = 1000.0 + i * 4000.0,
			.dur_us = 480.0,
			.channel = ble_ch[i % 3],
			.bw_khz = 840.0f,
			.rssi_db = -65.0f,
			.snr_db = 18.0f,
			.mod = RC_MOD_GFSK,
		};
		rc_clf_feed(rc, &ble);
	}
	assert(rc_clf_active_count(rc) == 0);

	/* 2. 5-channel periodic interferer (< RC_CLF_MIN_CHANNELS=6) over 600 ms -> 0 FPs! */
	const int five_ch[5] = { 5, 15, 25, 35, 45 };

	for (int i = 0; i < 160; i++) {
		struct rc_burst_obs f5 = {
			.t_us = 2000000.0 + i * 4000.0,
			.dur_us = 1400.0,
			.channel = five_ch[i % 5],
			.bw_khz = 1300.0f,
			.rssi_db = -62.0f,
			.snr_db = 18.0f,
			.mod = RC_MOD_FLRC,
		};
		rc_clf_feed(rc, &f5);
	}
	assert(rc_clf_active_count(rc) == 0);

	/* 3. High-density live-ambient 2.4 GHz Poisson BLE/BT/Wi-Fi clutter stress test:
	 *    20 simulated seconds at ~900 bursts/s (~18,000 bursts total), matching and
	 *    exceeding live indoor 2.4 GHz density (~532 bursts/s on 10.77.0.1), including:
	 *    - Heavy BLE Ch 37/38/39 (ch 2, 26, 79) @ 800-880 kHz, 0.44-0.54 ms
	 *    - Dense random BLE data / BT Classic across all 80 channels (mixed + tight RSSI)
	 *    - Narrowband 550-850 kHz / 0.7-1.5 ms random clutter
	 *    - Wideband Wi-Fi & broadband simultaneous splashes
	 *    MUST produce ZERO false positives at every instant across the full 20 seconds! */
	double t = 4000000.0;
	const double t_end = t + 20000000.0; /* 20.0 simulated seconds */
	int total_clutter = 0;
	int max_active = 0;

	while (t < t_end) {
		double u = rand_u01();

		if (u < 0.30) {
			/* BLE adv on Ch 37/38/39 (matches 2402/2426/2480 MHz clutter). */
			struct rc_burst_obs ble = {
				.t_us = t,
				.dur_us = 440.0 + rand_u01() * 100.0,
				.channel = ble_ch[xorshift64() % 3],
				.bw_khz = 805.0f + (float)(rand_u01() * 75.0),
				.rssi_db = -74.0f + (float)((rand_u01() - 0.5) * 14.0),
				.snr_db = 10.0f + (float)(rand_u01() * 12.0),
				.mod = RC_MOD_GFSK,
			};
			rc_clf_feed(rc, &ble);
		} else if (u < 0.72) {
			/* Dense BLE data / BT Classic 1M across all 80 channels (tight RSSI worst case). */
			struct rc_burst_obs bt = {
				.t_us = t,
				.dur_us = 430.0 + rand_u01() * 240.0,
				.channel = (int)(xorshift64() % 80),
				.bw_khz = 780.0f + (float)(rand_u01() * 140.0),
				.rssi_db = -68.0f + (float)((rand_u01() - 0.5) * 10.0),
				.snr_db = 9.0f + (float)(rand_u01() * 14.0),
				.mod = RC_MOD_UNKNOWN,
			};
			rc_clf_feed(rc, &bt);
		} else if (u < 0.90) {
			/* Narrowband FrSky/Ghost-like random Poisson clutter across all 80 channels. */
			struct rc_burst_obs nb = {
				.t_us = t,
				.dur_us = 680.0 + rand_u01() * 900.0,
				.channel = (int)(xorshift64() % 80),
				.bw_khz = 540.0f + (float)(rand_u01() * 340.0),
				.rssi_db = -72.0f + (float)((rand_u01() - 0.5) * 16.0),
				.snr_db = 8.0f + (float)(rand_u01() * 14.0),
				.mod = RC_MOD_UNKNOWN,
			};
			rc_clf_feed(rc, &nb);
		} else if (u < 0.95) {
			/* Wideband Wi-Fi burst (> 2 MHz BW): rejected by BW gate. */
			struct rc_burst_obs wf = {
				.t_us = t,
				.dur_us = 900.0 + rand_u01() * 1200.0,
				.channel = (int)(xorshift64() % 80),
				.bw_khz = 3500.0f + (float)(rand_u01() * 16500.0),
				.rssi_db = -60.0f,
				.snr_db = 20.0f,
				.mod = RC_MOD_UNKNOWN,
			};
			rc_clf_feed(rc, &wf);
		} else if (u < 0.98) {
			/* Long Meshtastic/Wi-Fi packet (> 2.65 ms): rejected by duration gate. */
			struct rc_burst_obs lng = {
				.t_us = t,
				.dur_us = 3500.0 + rand_u01() * 18000.0,
				.channel = (int)(xorshift64() % 80),
				.bw_khz = 812.5f,
				.rssi_db = -70.0f,
				.snr_db = 14.0f,
				.mod = RC_MOD_LORA,
			};
			rc_clf_feed(rc, &lng);
		} else {
			/* Broadband simultaneous splash across 6 channels. */
			for (int c = 0; c < 6; c++) {
				struct rc_burst_obs sp = {
					.t_us = t + c * 20.0,
					.dur_us = 1000.0,
					.channel = (10 + c * 7) % 80,
					.bw_khz = 950.0f,
					.rssi_db = -64.0f,
					.snr_db = 15.0f,
					.mod = RC_MOD_UNKNOWN,
				};
				rc_clf_feed(rc, &sp);
			}
		}

		total_clutter++;
		if ((total_clutter & 63) == 0) {
			rc_clf_expire(rc, t);
			int act = rc_clf_active_count(rc);

			if (act > max_active)
				max_active = act;
		}
		t += rand_exp(900.0);
	}
	assert(total_clutter >= 15000);
	assert(max_active == 0);
	assert(rc_clf_active_count(rc) == 0);

	/* 4. Adversarial worst-case homogeneous Poisson clutter: 800 bursts/s over 15 s where
	 *    EVERY burst has identical FrSky-like BW (650 kHz), dur (1200 us), and RSSI (-68 +/- 3 dBm)
	 *    across all 80 channels — only crystal-locked timing + OLS grid + Poisson fill gate
	 *    separates it from a real RC link -> MUST still yield ZERO false positives! */
	rc_clf_clear(rc);
	t = 100000.0;
	const double t_adv_end = t + 15000000.0;
	int adv_cnt = 0;

	while (t < t_adv_end) {
		struct rc_burst_obs adv = {
			.t_us = t,
			.dur_us = 1200.0 + (rand_u01() - 0.5) * 40.0,
			.channel = (int)(xorshift64() % 80),
			.bw_khz = 650.0f + (float)((rand_u01() - 0.5) * 30.0),
			.rssi_db = -68.0f + (float)((rand_u01() - 0.5) * 6.0),
			.snr_db = 15.0f,
			.mod = RC_MOD_GFSK,
		};
		rc_clf_feed(rc, &adv);
		adv_cnt++;
		if ((adv_cnt & 63) == 0) {
			rc_clf_expire(rc, t);
			assert(rc_clf_active_count(rc) == 0);
		}
		t += rand_exp(800.0);
	}
	assert(adv_cnt >= 10000);
	assert(rc_clf_active_count(rc) == 0);

	rc_clf_free(rc);
}

static void test_real_rc_link_inside_dense_clutter(void)
{
	/* Verify a real 250 Hz TBS Tracer link STILL confirms cleanly while embedded
	 * inside 600 bursts/s ambient 2.4 GHz BLE/BT Poisson clutter, with 0 clutter FPs! */
	struct rc_classifier *rc = rc_clf_new(10000.0);
	const int ble_ch[3] = { 2, 26, 79 };
	char *json = malloc(8192);

	assert(rc != NULL && json != NULL);

	double t_start = 100000.0;
	double t_end = t_start + 700000.0; /* 0.70 s */
	double t_rc = t_start + 5000.0;
	double t_clut = t_start + rand_exp(600.0);
	int rc_hop = 0;

	while (t_rc < t_end || t_clut < t_end) {
		if (t_rc <= t_clut && t_rc < t_end) {
			int ch = (7 + rc_hop * 9) % 80;
			struct rc_burst_obs obs = {
				.t_us = t_rc + (rand_u01() - 0.5) * 45.0,
				.time_ns = (uint64_t)(t_rc * 1000.0),
				.dur_us = 1400.0 + (rand_u01() - 0.5) * 35.0,
				.channel = ch,
				.bw_khz = 1300.0f + (float)((rand_u01() - 0.5) * 30.0),
				.rssi_db = -66.0f + (float)((rand_u01() - 0.5) * 4.0),
				.snr_db = 16.0f,
				.mod = RC_MOD_FLRC,
			};
			rc_clf_feed(rc, &obs);
			rc_hop++;
			t_rc = t_start + 5000.0 + (double)rc_hop * 4000.0;
		} else {
			int is_adv = (rand_u01() < 0.4);
			struct rc_burst_obs c = {
				.t_us = t_clut,
				.dur_us = 450.0 + rand_u01() * 140.0,
				.channel = is_adv ? ble_ch[xorshift64() % 3] : (int)(xorshift64() % 80),
				.bw_khz = 810.0f + (float)(rand_u01() * 90.0),
				.rssi_db = -72.0f + (float)((rand_u01() - 0.5) * 14.0),
				.snr_db = 11.0f + (float)(rand_u01() * 10.0),
				.mod = RC_MOD_GFSK,
			};
			rc_clf_feed(rc, &c);
			t_clut += rand_exp(600.0);
		}
	}

	assert(rc_clf_active_count(rc) == 1);
	rc_clf_json(rc, json, 8192);
	assert_valid_closed_json(json, 0);
	assert(strstr(json, "\"family\":\"tbs_tracer\"") != NULL);

	free(json);
	rc_clf_free(rc);
}

static void test_long_duration_pll_stability(void)
{
	/* 30 s continuous-tracking crystal-offset regression test (15,000 hops @ 500 Hz Ghost,
	 * +20 ppm crystal offset = 2000.04 us, +/-30 us jitter): verifies pivoted steady-state
	 * PLL stays rock-solid with active_links == 1, family == "irc_ghost", and 0 drops
	 * after initial confirmation (catches unpivoted anchor divergence past slot ~3200). */
	struct rc_classifier *rc = rc_clf_new(10000.0);
	char *json = malloc(8192);

	assert(rc != NULL && json != NULL);

	const double t0 = 50000.0;
	const double period_us = 2000.04; /* +20 ppm crystal offset */
	int confirmed_once = 0;

	for (int i = 0; i < 15000; i++) {
		double t_us = t0 + (double)i * period_us + (rand_u01() - 0.5) * 60.0;
		struct rc_burst_obs obs = {
			.t_us = t_us,
			.time_ns = (uint64_t)(t_us * 1000.0),
			.dur_us = 800.0 + (rand_u01() - 0.5) * 30.0,
			.channel = (3 + i * 11) % 80,
			.bw_khz = 812.5f + (float)((rand_u01() - 0.5) * 20.0),
			.rssi_db = -66.0f + (float)((rand_u01() - 0.5) * 3.0),
			.snr_db = 16.0f,
			.mod = RC_MOD_FLRC,
		};
		rc_clf_feed(rc, &obs);
		if ((i & 63) == 0)
			rc_clf_expire(rc, t_us);
		int act = rc_clf_active_count(rc);

		if (act == 1)
			confirmed_once = 1;
		if (confirmed_once)
			assert(act == 1);
	}
	assert(confirmed_once == 1);
	assert(rc_clf_active_count(rc) == 1);
	rc_clf_json(rc, json, 8192);
	assert_valid_closed_json(json, 0);
	assert(strstr(json, "\"family\":\"irc_ghost\"") != NULL);
	const char *hc = strstr(json, "\"hops_confirmed\":");

	assert(hc != NULL);
	long hops = strtol(hc + 17, NULL, 10);

	assert(hops >= 14950);

	free(json);
	rc_clf_free(rc);
}

static void test_json_truncation_rollback(void)
{
	struct rc_classifier *rc = rc_clf_new(10000.0);

	assert(rc != NULL);
	/* Populate 3 simultaneous confirmed sustained links (> 450 ms each). */
	feed_protocol(rc, 10000.0, 4000.0, 1400.0, 1300.0f, RC_MOD_FLRC, 120, 1, 5, 0, 0);
	feed_protocol(rc, 10500.0, 2000.0, 750.0, 812.5f, RC_MOD_FLRC, 235, 40, 3, 0, 0);
	feed_protocol(rc, 11200.0, 6667.0, 1300.0, 650.0f, RC_MOD_GFSK, 72, 20, 7, 0, 0);
	assert(rc_clf_active_count(rc) == 3);

	const size_t caps[] = { 48, 80, 128, 256, 384, 512, 768, 1024, 4096 };

	for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
		char *buf = malloc(caps[i]);

		assert(buf != NULL);
		size_t wr = rc_clf_json(rc, buf, caps[i]);

		assert(wr < caps[i]);
		assert_valid_closed_json(buf, caps[i] < 1200 ? 1 : 0);
		free(buf);
	}
	rc_clf_free(rc);
}

int main(void)
{
	test_all_four_rc_protocols();
	test_strict_gate_and_zero_false_positives();
	test_real_rc_link_inside_dense_clutter();
	test_long_duration_pll_stability();
	test_json_truncation_rollback();
	printf("rc_classifier_check: ALL PASS\n");
	return 0;
}
