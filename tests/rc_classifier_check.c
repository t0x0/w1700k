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
		double jitter = (rand_u01() - 0.5) * 40.0;
		double t_us = t0_us + (double)i * period_us + jitter;
		struct rc_burst_obs ul = {
			.t_us = t_us,
			.time_ns = (uint64_t)(t_us * 1000.0),
			.dur_us = dur_us,
			.channel = ch,
			.bw_khz = bw_khz,
			.rssi_db = -68.0f,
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
	char json[8192];

	/* 1. TBS Tracer 2.4G: 250 Hz (4.0 ms), 1.4 ms burst, 1300 kHz FLRC. */
	{
		struct rc_classifier *rc = rc_clf_new(10000.0);

		assert(rc != NULL);
		/* 7 hops must NOT confirm yet! */
		feed_protocol(rc, 10000.0, 4000.0, 1400.0, 1300.0f, RC_MOD_FLRC, 7, 5, 9, 0, 0);
		assert(rc_clf_active_count(rc) == 0);

		/* Hop 8..12 confirms TBS Tracer! */
		feed_protocol(rc, 10000.0 + 7 * 4000.0, 4000.0, 1400.0, 1300.0f, RC_MOD_FLRC, 5, 5 + 7 * 9, 9, 0, 0);
		assert(rc_clf_active_count(rc) == 1);
		rc_clf_json(rc, json, sizeof(json));
		assert_valid_closed_json(json, 0);
		assert(strstr(json, "\"family\":\"tbs_tracer\"") != NULL);
		assert(strstr(json, "\"encrypted\":true") != NULL);
		assert(strstr(json, "\"modulation\":\"flrc\"") != NULL);

		/* Verify dual-RX AoA reuse via aoa.c (-22 deg bearing). */
		struct aoa_cal cal;

		aoa_cal_init(&cal);
		int last_ch = (5 + 11 * 9) % 80;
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
		rc_clf_json(rc, json, sizeof(json));
		assert(strstr(json, "\"aoa_valid\":true") != NULL);
		const char *ad = strstr(json, "\"aoa_deg\":");

		assert(ad != NULL);
		double meas_deg = strtod(ad + 10, NULL);

		assert(fabs(meas_deg - true_deg) < 1.5);
		rc_clf_free(rc);
	}

	/* 2. ImmersionRC Ghost 2.4G: 500 Hz (2.0 ms) & 250 Hz LoRa (812.5 kHz). */
	{
		struct rc_classifier *rc = rc_clf_new(10000.0);

		feed_protocol(rc, 20000.0, 2000.0, 800.0, 812.5f, RC_MOD_FLRC, 14, 3, 11, 0, 1);
		assert(rc_clf_active_count(rc) == 1);
		rc_clf_json(rc, json, sizeof(json));
		assert_valid_closed_json(json, 0);
		assert(strstr(json, "\"family\":\"irc_ghost\"") != NULL);
		rc_clf_free(rc);

		rc = rc_clf_new(10000.0);
		feed_protocol(rc, 20000.0, 4000.0, 1500.0, 812.5f, RC_MOD_LORA, 14, 7, 13, 0, 0);
		assert(rc_clf_active_count(rc) == 1);
		rc_clf_json(rc, json, sizeof(json));
		assert_valid_closed_json(json, 0);
		assert(strstr(json, "\"family\":\"irc_ghost\"") != NULL);
		assert(strstr(json, "\"modulation\":\"lora\"") != NULL);
		rc_clf_free(rc);
	}

	/* 3. FrSky ACCESS / Twin: 150 Hz (6.67 ms), 650 kHz BW. */
	{
		struct rc_classifier *rc = rc_clf_new(10000.0);

		feed_protocol(rc, 30000.0, 6667.0, 1350.0, 650.0f, RC_MOD_GFSK, 14, 2, 7, 0, 0);
		assert(rc_clf_active_count(rc) == 1);
		rc_clf_json(rc, json, sizeof(json));
		assert_valid_closed_json(json, 0);
		assert(strstr(json, "\"family\":\"frsky_access\"") != NULL);
		rc_clf_free(rc);
	}

	/* 4. FlySky AFHDS 3: 300 Hz (3.33 ms), 1000 kHz BW, symmetric UL/DL slots. */
	{
		struct rc_classifier *rc = rc_clf_new(10000.0);

		feed_protocol(rc, 40000.0, 3333.0, 900.0, 1000.0f, RC_MOD_FLRC, 14, 1, 17, 1, 0);
		assert(rc_clf_active_count(rc) == 1);
		rc_clf_json(rc, json, sizeof(json));
		assert_valid_closed_json(json, 0);
		assert(strstr(json, "\"family\":\"flysky_afhds3\"") != NULL);
		assert(strstr(json, "\"duplex\":true") != NULL);
		rc_clf_free(rc);
	}
}

static void test_strict_gate_and_zero_false_positives(void)
{
	struct rc_classifier *rc = rc_clf_new(10000.0);

	assert(rc != NULL);

	/* 1. BLE advertising on ONLY 3 channels (2402, 2426, 2480 -> ch 2, 26, 79) at 250 Hz:
	 *    MUST NEVER confirm because distinct channels == 3 < 4! */
	const int ble_ch[3] = { 2, 26, 79 };

	for (int i = 0; i < 30; i++) {
		struct rc_burst_obs ble = {
			.t_us = 1000.0 + i * 4000.0,
			.dur_us = 900.0,
			.channel = ble_ch[i % 3],
			.bw_khz = 1000.0f,
			.rssi_db = -65.0f,
			.snr_db = 18.0f,
			.mod = RC_MOD_GFSK,
		};
		rc_clf_feed(rc, &ble);
	}
	assert(rc_clf_active_count(rc) == 0);

	/* 2. 300 random Wi-Fi/BLE/noise bursts + broadband splashes -> ZERO false positives! */
	double t = 500000.0;

	for (int i = 0; i < 300; i++) {
		int kind = i % 4;

		if (kind == 0) {
			/* Wideband Wi-Fi burst (> 2 MHz BW): rejected by BW gate. */
			struct rc_burst_obs wf = {
				.t_us = t,
				.dur_us = 1200.0,
				.channel = (int)(xorshift64() % 80),
				.bw_khz = 3500.0f + (float)(rand_u01() * 16500.0),
				.rssi_db = -60.0f,
				.snr_db = 20.0f,
				.mod = RC_MOD_UNKNOWN,
			};
			rc_clf_feed(rc, &wf);
			t += 500.0 + rand_u01() * 5000.0;
		} else if (kind == 1) {
			/* Broadband simultaneous splash across 6 channels at same timestamp. */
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
			t += 2200.0 + rand_u01() * 4000.0;
		} else if (kind == 2) {
			/* Long Meshtastic/Wi-Fi packet (> 2.65 ms): rejected by duration gate. */
			struct rc_burst_obs lng = {
				.t_us = t,
				.dur_us = 4000.0 + rand_u01() * 20000.0,
				.channel = (int)(xorshift64() % 80),
				.bw_khz = 812.5f,
				.rssi_db = -70.0f,
				.snr_db = 14.0f,
				.mod = RC_MOD_LORA,
			};
			rc_clf_feed(rc, &lng);
			t += 8000.0;
		} else {
			/* Random Poisson narrowband clutter across all 80 channels. */
			struct rc_burst_obs rnd = {
				.t_us = t,
				.dur_us = 400.0 + rand_u01() * 2000.0,
				.channel = (int)(xorshift64() % 80),
				.bw_khz = 500.0f + (float)(rand_u01() * 1200.0),
				.rssi_db = -82.0f + (float)(rand_u01() * 20.0),
				.snr_db = 6.0f + (float)(rand_u01() * 14.0),
				.mod = RC_MOD_UNKNOWN,
			};
			rc_clf_feed(rc, &rnd);
			t += 1000.0 + rand_u01() * 9000.0;
		}
	}
	assert(rc_clf_active_count(rc) == 0);

	rc_clf_free(rc);
}

static void test_json_truncation_rollback(void)
{
	struct rc_classifier *rc = rc_clf_new(10000.0);

	assert(rc != NULL);
	/* Populate 3 simultaneous confirmed links. */
	feed_protocol(rc, 10000.0, 4000.0, 1400.0, 1300.0f, RC_MOD_FLRC, 14, 1, 5, 0, 0);
	feed_protocol(rc, 10500.0, 2000.0, 750.0, 812.5f, RC_MOD_FLRC, 14, 40, 3, 0, 0);
	feed_protocol(rc, 11200.0, 6667.0, 1300.0, 650.0f, RC_MOD_GFSK, 14, 20, 7, 0, 0);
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
	test_json_truncation_rollback();
	printf("rc_classifier_check: ALL PASS\n");
	return 0;
}
