// SPDX-License-Identifier: MIT
/* Unit & stress test harness for Digital/Analog FPV RF Airspace Classifier (T2-16).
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
#include "fpv_links.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static uint64_t rng_state = 0x9e3779b97f4a7c15ull;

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

static void test_dji_o3_o4_and_bw_adaptation(void)
{
	struct fpv_links *fl = fpv_links_new(15000.0);
	char json[8192];

	assert(fl != NULL);

	/* Feed 1.4 MHz FHSS C2 uplink hops across 6 distinct 5.8 GHz channels. */
	const double c2_freqs[] = { 5730e6, 5748e6, 5762e6, 5781e6, 5796e6, 5814e6 };

	for (int i = 0; i < 8; i++) {
		struct fpv_obs c2 = {
			.center_hz = c2_freqs[i % 6],
			.bw_10db_hz = 1.4e6,
			.bw_3db_hz = 1.1e6,
			.rssi_db = -66.0f,
			.snr_db = 16.0f,
			.flat_frac = 0.72f,
			.peak_to_mean_db = 2.5f,
			.papr_db = 4.0f,
			.dur_us = 600.0,
			.t_us = 1000.0 + i * 2500.0,
			.time_ns = (uint64_t)(1000 + i * 2500) * 1000ull,
		};
		fpv_links_feed_obs(fl, &c2);
	}

	/* Feed 12 bursts of 20 MHz flat-top OFDM downlink at 5769 MHz -> should confirm as DJI O3/O4 duplex! */
	for (int i = 0; i < 12; i++) {
		struct fpv_obs dl = {
			.center_hz = 5769e6,
			.bw_10db_hz = 19.6e6,
			.bw_3db_hz = 16.5e6,
			.rssi_db = -58.0f + (float)(i % 3) * 0.5f,
			.snr_db = 22.0f,
			.flat_frac = 0.85f,
			.peak_to_mean_db = 2.2f,
			.papr_db = 8.4f,
			.dur_us = 1200.0,
			.t_us = 2000.0 + i * 2000.0,
			.time_ns = (uint64_t)(2000 + i * 2000) * 1000ull,
		};
		fpv_links_feed_obs(fl, &dl);
	}

	assert(fpv_links_active_count(fl) == 1);
	size_t n = fpv_links_json(fl, json, sizeof(json));

	assert(n > 0);
	assert_valid_closed_json(json, 0);
	assert(strstr(json, "\"family\":\"dji_o3_o4\"") != NULL);
	assert(strstr(json, "\"encrypted\":true") != NULL);
	assert(strstr(json, "\"bw_mhz\":20") != NULL);
	assert(strstr(json, "\"direction\":\"duplex\"") != NULL);
	assert(strstr(json, "\"c2_freq_mhz\":") != NULL);

	/* Now adapt BW dynamically to 40 MHz on the same link + test RSSI timeline bound (<= 32 pts).
	 * 3000 bursts at 2 ms spacing (6.0 s total, 60% duty) exceeds 32 x 150 ms timeline buckets. */
	for (int i = 0; i < 3000; i++) {
		struct fpv_obs dl = {
			.center_hz = 5769e6,
			.bw_10db_hz = 39.2e6,
			.bw_3db_hz = 34.0e6,
			.rssi_db = -55.0f - (float)(i % 5),
			.snr_db = 24.0f,
			.flat_frac = 0.86f,
			.peak_to_mean_db = 2.1f,
			.papr_db = 8.8f,
			.dur_us = 1200.0,
			.t_us = 30000.0 + (double)i * 2000.0,
		};
		fpv_links_feed_obs(fl, &dl);
	}
	fpv_links_json(fl, json, sizeof(json));
	assert_valid_closed_json(json, 0);
	assert(strstr(json, "\"bw_mhz\":40") != NULL);
	assert(strstr(json, "\"bw_prev_mhz\":20") != NULL);
	assert(strstr(json, "\"bw_adapted\":true") != NULL);

	/* Verify RSSI timeline has <= 32 entries. */
	const char *tl = strstr(json, "\"rssi_timeline\":[");

	assert(tl != NULL);
	int commas = 0;

	for (const char *p = tl; *p && *p != ']'; p++)
		if (*p == ',')
			commas++;
	assert(commas + 1 <= FPV_TIMELINE_MAX);

	/* Verify dual-RX AoA reuse via services/common/src/aoa.c (+30 deg bearing). */
	struct aoa_cal cal;

	aoa_cal_init(&cal);
	double freq_hz = 5769e6;
	double lam_mm = aoa_lambda_mm(freq_hz);
	double d_mm = cal.band[AOA_BAND_5G].d_mm;
	double true_deg = 30.0;
	double phi = (2.0 * M_PI * d_mm / lam_mm) * sin(true_deg * M_PI / 180.0);
	float _Complex x0[128], x1[128];

	for (int i = 0; i < 128; i++) {
		double th = 0.17 * (double)i;
		float _Complex s = cosf((float)th) + I * sinf((float)th);

		x0[i] = s;
		x1[i] = s * (cosf((float)phi) + I * sinf((float)phi));
	}
	assert(fpv_links_feed_aoa_iq(fl, 5769.0, x0, x1, 128) == 0);
	fpv_links_json(fl, json, sizeof(json));
	assert(strstr(json, "\"aoa_valid\":true") != NULL);
	const char *ad = strstr(json, "\"aoa_deg\":");

	assert(ad != NULL);
	double meas_deg = strtod(ad + 10, NULL);

	assert(fabs(meas_deg - true_deg) < 1.5);

	/* Verify SSE wrapper JSON is valid closed JSON too. */
	size_t sn = fpv_links_sse_json(fl, json, sizeof(json));

	assert(sn > 0);
	assert(strstr(json, "\"event\":\"rf_links\"") != NULL);
	assert_valid_closed_json(json, 0);

	fpv_links_free(fl);
}

static void test_walksnail_hdzero_analog_separation(void)
{
	struct fpv_links *fl = fpv_links_new(15000.0);
	char *json = malloc(16384);

	assert(fl != NULL && json != NULL);

	/* 1. Walksnail Avatar 20 MHz on Raceband R2 (5695 MHz): TDD OFDM (high PAPR, 55% duty, no C2). */
	for (int i = 0; i < 12; i++) {
		struct fpv_obs ws = {
			.center_hz = 5695e6,
			.bw_10db_hz = 19.2e6,
			.bw_3db_hz = 15.8e6,
			.rssi_db = -64.0f,
			.snr_db = 18.0f,
			.flat_frac = 0.82f,
			.peak_to_mean_db = 2.6f,
			.papr_db = 8.1f,
			.dur_us = 1100.0,
			.t_us = 1000.0 + i * 2000.0,
		};
		fpv_links_feed_obs(fl, &ws);
	}

	/* 2. HDZero 20 MHz on Raceband R4 (5769 MHz): continuous low-PAPR wideband carrier. */
	for (int i = 0; i < 12; i++) {
		struct fpv_obs hdz = {
			.center_hz = 5769e6,
			.bw_10db_hz = 18.8e6,
			.bw_3db_hz = 14.5e6,
			.rssi_db = -60.0f,
			.snr_db = 20.0f,
			.flat_frac = 0.72f,
			.peak_to_mean_db = 3.2f,
			.papr_db = 4.1f,
			.dur_us = 1000.0,
			.t_us = 1000.0 + i * 1000.0,
			.continuous = 1,
		};
		fpv_links_feed_obs(fl, &hdz);
	}

	/* 3. HDZero 27 MHz wide mode on Raceband R6 (5843 MHz). */
	for (int i = 0; i < 12; i++) {
		struct fpv_obs hdzw = {
			.center_hz = 5843e6,
			.bw_10db_hz = 26.8e6,
			.bw_3db_hz = 21.0e6,
			.rssi_db = -62.0f,
			.snr_db = 19.0f,
			.flat_frac = 0.70f,
			.peak_to_mean_db = 3.4f,
			.papr_db = 4.3f,
			.dur_us = 1000.0,
			.t_us = 1000.0 + i * 1000.0,
			.continuous = 1,
		};
		fpv_links_feed_obs(fl, &hdzw);
	}

	/* 4. Analog FPV on Raceband R8 (5917 MHz): continuous FM narrowband-core carrier. */
	for (int i = 0; i < 12; i++) {
		struct fpv_obs ana = {
			.center_hz = 5917e6,
			.bw_10db_hz = 10.5e6,
			.bw_3db_hz = 3.2e6,
			.rssi_db = -55.0f,
			.snr_db = 25.0f,
			.flat_frac = 0.34f,
			.peak_to_mean_db = 7.8f,
			.papr_db = 2.1f,
			.dur_us = 1000.0,
			.t_us = 1000.0 + i * 1000.0,
			.continuous = 1,
		};
		fpv_links_feed_obs(fl, &ana);
	}

	assert(fpv_links_active_count(fl) == 4);
	fpv_links_json(fl, json, 16384);
	assert_valid_closed_json(json, 0);
	assert(strstr(json, "\"family\":\"walksnail\",\"label\":\"Walksnail Avatar\",\"encrypted\":true") != NULL);
	assert(strstr(json, "\"family\":\"hdzero\",\"label\":\"HDZero\",\"encrypted\":false") != NULL);
	assert(strstr(json, "\"bw_mhz\":27") != NULL);
	assert(strstr(json, "\"family\":\"analog_fpv\",\"label\":\"Analog FPV\",\"encrypted\":false") != NULL);

	/* Rollback-safe JSON truncation checks across tight buffer sizes. */
	const size_t caps[] = { 48, 80, 128, 256, 420, 640, 960, 1400, 2048, 8192 };

	for (size_t ci = 0; ci < sizeof(caps) / sizeof(caps[0]); ci++) {
		char *small = malloc(caps[ci]);

		assert(small != NULL);
		size_t wr = fpv_links_json(fl, small, caps[ci]);

		assert(wr < caps[ci]);
		assert_valid_closed_json(small, caps[ci] < 1800 ? 1 : -1);
		free(small);
	}

	free(json);
	fpv_links_free(fl);
}

static void test_zero_false_positives_clutter_and_noise(void)
{
	struct fpv_links *fl = fpv_links_new(15000.0);

	assert(fl != NULL);

	/* 1. 250 random Wi-Fi beacons (sparse 102.4 ms cadence), BLE spikes, and random noise bursts. */
	for (int i = 0; i < 250; i++) {
		int kind = i % 3;

		if (kind == 0) {
			/* 2.4 GHz Wi-Fi ch 1/6/11 sparse beacons (1 ms every 102.4 ms -> ~1% duty). */
			const double wch[] = { 2412e6, 2437e6, 2462e6 };
			struct fpv_obs wf = {
				.center_hz = wch[i % 3],
				.bw_10db_hz = 19.0e6,
				.bw_3db_hz = 16.0e6,
				.rssi_db = -72.0f,
				.snr_db = 14.0f,
				.flat_frac = 0.80f,
				.peak_to_mean_db = 2.8f,
				.papr_db = 8.5f,
				.dur_us = 800.0,
				.t_us = (double)i * 102400.0,
			};
			fpv_links_feed_obs(fl, &wf);
		} else if (kind == 1) {
			/* 5 GHz Wi-Fi sparse beacons on 5180/5745/5805 MHz (~1% duty). */
			const double w5[] = { 5180e6, 5745e6, 5805e6 };
			struct fpv_obs wf5 = {
				.center_hz = w5[i % 3],
				.bw_10db_hz = 19.5e6,
				.bw_3db_hz = 16.0e6,
				.rssi_db = -70.0f,
				.snr_db = 15.0f,
				.flat_frac = 0.82f,
				.peak_to_mean_db = 2.6f,
				.papr_db = 8.4f,
				.dur_us = 900.0,
				.t_us = (double)i * 102400.0,
			};
			fpv_links_feed_obs(fl, &wf5);
		} else {
			/* Random BLE/noise spike at random frequency. */
			struct fpv_obs rnd = {
				.center_hz = 2402e6 + rand_u01() * 78e6,
				.bw_10db_hz = 0.6e6 + rand_u01() * 3.0e6,
				.bw_3db_hz = 0.5e6 + rand_u01() * 1.5e6,
				.rssi_db = -85.0f + (float)rand_u01() * 15.0f,
				.snr_db = 2.0f + (float)rand_u01() * 10.0f,
				.flat_frac = (float)rand_u01(),
				.peak_to_mean_db = 1.0f + (float)rand_u01() * 8.0f,
				.papr_db = 2.0f + (float)rand_u01() * 8.0f,
				.dur_us = 200.0 + rand_u01() * 800.0,
				.t_us = (double)i * 4500.0,
			};
			fpv_links_feed_obs(fl, &rnd);
		}
	}
	assert(fpv_links_active_count(fl) == 0);

	/* 2. 220 random exponential-noise FFT spectra through fpv_links_feed_spectrum(). */
	float p[256];

	for (int s = 0; s < 220; s++) {
		for (int b = 0; b < 256; b++) {
			double u = rand_u01();

			if (u < 1e-9)
				u = 1e-9;
			p[b] = (float)(-log(u) * 100.0);
		}
		fpv_links_feed_spectrum(fl, p, 256, 5785e6, 160e6,
					(double)s * 204.8, 0, 204.8, 1e-4f, 8.0f,
					0, 0.0f, 1, -95.0f, 0.0f, 0.0f);
	}
	assert(fpv_links_active_count(fl) == 0);

	fpv_links_free(fl);
}

static void test_band0_ambient_wifi_and_ble_clutter_zero_fp(void)
{
	/* Reproduces live 10.77.0.1 Band-0 ambient 2.4 GHz clutter (#473):
	 * - Wi-Fi Ch 1/6/11 OFDM @ 15-35% duty with fluctuating 10-20 MHz apparent BW
	 * - Dense ~2,800/s BLE/BT 1.0-2.2 MHz bursts across 2402-2480 MHz over 12 s
	 *   (including both mixed-RSSI and uniform-RSSI worst-case intervals)
	 * MUST yield ZERO false positives at every instant! */
	struct fpv_links *fl = fpv_links_new(15000.0);

	assert(fl != NULL);

	const double wifi_ch[3] = { 2412.17e6, 2437.0e6, 2462.0e6 };
	const double ble_adv[3] = { 2402.0e6, 2426.0e6, 2480.0e6 };
	const double t_end = 12000000.0; /* 12.0 simulated seconds */
	double t_ble = 1000.0;
	double t_wf = 1200.0;
	int ble_cnt = 0;
	int wf_cnt = 0;

	while (t_ble < t_end || t_wf < t_end) {
		if (t_ble <= t_wf && t_ble < t_end) {
			/* ~2,800/s BLE bursts: first 6 s mixed RSSI, next 6 s uniform RSSI worst case. */
			int is_adv = (rand_u01() < 0.30);
			double f_hz = is_adv ? ble_adv[xorshift64() % 3]
					     : (2404.0e6 + (double)(xorshift64() % 74) * 1.0e6);
			float rssi = t_ble < 6000000.0
					 ? (-78.0f + (float)((rand_u01() - 0.5) * 26.0))
					 : (-70.0f + (float)((rand_u01() - 0.5) * 4.0));
			struct fpv_obs ble = {
				.center_hz = f_hz,
				.bw_10db_hz = 1.0e6 + rand_u01() * 1.2e6,
				.bw_3db_hz = 0.8e6 + rand_u01() * 0.6e6,
				.rssi_db = rssi,
				.snr_db = 12.0f + (float)(rand_u01() * 10.0),
				.flat_frac = 0.70f,
				.peak_to_mean_db = 2.8f,
				.papr_db = 3.5f,
				.dur_us = 420.0 + rand_u01() * 350.0,
				.t_us = t_ble,
			};
			fpv_links_feed_obs(fl, &ble);
			ble_cnt++;
			t_ble += 357.0; /* ~2,800/s */
		} else {
			/* Wi-Fi Ch 1/6/11 @ 15-35% duty, varying 10-20 MHz apparent BW. */
			int ch_i = wf_cnt % 3;
			double bw = (wf_cnt % 5 == 0) ? 12.6e6 : 19.2e6;
			double dur = ch_i == 0 ? 1100.0 : (ch_i == 1 ? 2100.0 : 1500.0);
			struct fpv_obs wf = {
				.center_hz = wifi_ch[ch_i] + (rand_u01() - 0.5) * 0.8e6,
				.bw_10db_hz = bw,
				.bw_3db_hz = bw * 0.82,
				.rssi_db = -76.0f + (float)((rand_u01() - 0.5) * 4.0),
				.snr_db = 15.1f,
				.flat_frac = 0.82f,
				.peak_to_mean_db = 2.4f,
				.papr_db = 8.4f,
				.dur_us = dur,
				.t_us = t_wf,
			};
			fpv_links_feed_obs(fl, &wf);
			wf_cnt++;
			t_wf += 2200.0; /* ~15-35% duty per AP across 3 APs */
		}
		if (((ble_cnt + wf_cnt) & 255) == 0)
			assert(fpv_links_active_count(fl) == 0);
	}
	assert(ble_cnt >= 30000);
	assert(fpv_links_active_count(fl) == 0);

	/* Also verify light (40/s uniform-RSSI) BLE + 35% duty Wi-Fi Ch 1 AP -> still 0 FPs! */
	fpv_links_clear(fl);
	for (int i = 0; i < 400; i++) {
		double t = 1000.0 + (double)i * 25000.0; /* 40/s over 10 s */
		struct fpv_obs ble = {
			.center_hz = 2406.0e6 + (double)((i * 7) % 68) * 1.0e6,
			.bw_10db_hz = 1.4e6,
			.bw_3db_hz = 1.1e6,
			.rssi_db = -68.0f,
			.snr_db = 14.0f,
			.dur_us = 600.0,
			.t_us = t,
		};
		fpv_links_feed_obs(fl, &ble);
		for (int k = 0; k < 5; k++) {
			struct fpv_obs wf = {
				.center_hz = 2412.0e6,
				.bw_10db_hz = 19.2e6,
				.bw_3db_hz = 16.0e6,
				.rssi_db = -72.0f,
				.snr_db = 16.0f,
				.flat_frac = 0.84f,
				.peak_to_mean_db = 2.3f,
				.papr_db = 8.5f,
				.dur_us = 1700.0, /* 34% duty */
				.t_us = t + (double)k * 5000.0,
			};
			fpv_links_feed_obs(fl, &wf);
		}
		assert(fpv_links_active_count(fl) == 0);
	}

	/* Verify real Band-0 DJI O3/O4 paired with decoded DroneID STILL classifies cleanly! */
	fpv_links_note_droneid(fl, 2437.0e6, 11000000.0);
	for (int i = 0; i < 12; i++) {
		struct fpv_obs o3 = {
			.center_hz = 2437.0e6,
			.bw_10db_hz = 19.5e6,
			.bw_3db_hz = 16.2e6,
			.rssi_db = -60.0f,
			.snr_db = 20.0f,
			.flat_frac = 0.85f,
			.peak_to_mean_db = 2.2f,
			.papr_db = 8.5f,
			.dur_us = 1200.0,
			.t_us = 11001000.0 + (double)i * 2000.0,
		};
		fpv_links_feed_obs(fl, &o3);
	}
	assert(fpv_links_active_count(fl) == 1);

	fpv_links_free(fl);
}

int main(void)
{
	test_dji_o3_o4_and_bw_adaptation();
	test_walksnail_hdzero_analog_separation();
	test_zero_false_positives_clutter_and_noise();
	test_band0_ambient_wifi_and_ble_clutter_zero_fp();
	printf("fpv_links_check: ALL PASS\n");
	return 0;
}
