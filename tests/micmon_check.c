// SPDX-License-Identifier: MIT
/*
 * Deterministic ASAN+UBSAN unit tests for T2-20 Wireless Audio / Lavalier
 * RF Coordinator (services/spectrum/src/micmon.{h,c}).
 */
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "micmon.h"
#include "spectrum.h"

static char g_buf[32768];

static uint8_t db_to_q(float db)
{
	float v = (db - SPEC_MIN_DB) / SPEC_STEP_DB;

	if (v < 0.0f)
		return 0u;
	if (v > (float)SPEC_MAX_Q)
		return (uint8_t)SPEC_MAX_Q;
	return (uint8_t)lrintf(v);
}

static void init_frame(struct spec_frame *f, uint32_t band, uint32_t bins,
		       uint64_t ts_ms, float floor_db)
{
	const struct spec_band_plan *pl = spec_band_plan(band);

	assert(pl != NULL);
	memset(f, 0, sizeof(*f));
	f->band = band;
	f->ts_ms = ts_ms;
	f->start_mhz = pl->start_mhz;
	f->stop_mhz = pl->stop_mhz;
	f->bins = bins;
	f->fft_n = 256u;
	f->perf = 1;
	f->floor_db = floor_db;
	f->peak_db = floor_db;
	uint8_t fq = db_to_q(floor_db);

	for (uint32_t i = 0; i < bins; i++)
		f->q[i] = fq;
}

static void add_signal(struct spec_frame *f, double center_mhz, double bw_mhz,
		       float peak_db, int dc_notch)
{
	double bin_bw = (f->stop_mhz - f->start_mhz) / (double)f->bins;
	double lo = center_mhz - 0.5 * bw_mhz;
	double hi = center_mhz + 0.5 * bw_mhz;
	int mid = (int)floor((center_mhz - f->start_mhz) / bin_bw);

	for (uint32_t i = 0; i < f->bins; i++) {
		double fc = f->start_mhz + ((double)i + 0.5) * bin_bw;

		if (fc >= lo && fc <= hi) {
			float db = peak_db;

			if (dc_notch && (int)i == mid)
				db = f->floor_db + 3.0f; /* simulate 802.11 OFDM DC null */
			uint8_t q = db_to_q(db);

			if (q > f->q[i])
				f->q[i] = q;
			if (db > f->peak_db)
				f->peak_db = db;
		}
	}
}

/* Verify balanced braces/brackets/quotes and valid JSON structure. */
static void assert_balanced_json(const char *s, int len)
{
	assert(len > 2);
	assert(s[0] == '{');
	assert(s[len - 1] == '\n');
	assert(s[len - 2] == '}');

	int braces = 0, brackets = 0, in_str = 0;

	for (int i = 0; i < len; i++) {
		char c = s[i];

		if (in_str) {
			if (c == '\\') {
				assert(i + 1 < len);
				i++;
			} else if (c == '"') {
				in_str = 0;
			}
			continue;
		}
		if (c == '"')
			in_str = 1;
		else if (c == '{')
			braces++;
		else if (c == '}')
			braces--;
		else if (c == '[')
			brackets++;
		else if (c == ']')
			brackets--;
		assert(braces >= 0);
		assert(brackets >= 0);
	}
	assert(!in_str);
	assert(braces == 0);
	assert(brackets == 0);
}

static void test_disabled_and_config_validation(void)
{
	struct micmon *m = micmon_new();

	assert(m != NULL);
	assert(!micmon_is_enabled(m));

	struct spec_frame f;

	init_frame(&f, 0u, 154u, 1000ull, -95.0f);
	add_signal(&f, 2474.0, 1.5, -45.0f, 0);
	micmon_ingest_frame(m, &f);

	int n = micmon_build_json(m, g_buf, sizeof(g_buf));

	assert(n > 0);
	assert_balanced_json(g_buf, n);
	assert(strstr(g_buf, "\"enabled\":false") != NULL);
	assert(strstr(g_buf, "\"sweeps_2g4\":0") != NULL);
	assert(strstr(g_buf, "\"mics\":[]") != NULL);

	/* Reject invalid configs without mutating state. */
	struct micmon_config cfg;

	micmon_get_config(m, &cfg);
	cfg.enabled = 1;
	cfg.snr_warn_db = NAN;
	assert(micmon_configure(m, &cfg, 0) < 0);
	assert(!micmon_is_enabled(m));

	cfg.snr_warn_db = INFINITY;
	assert(micmon_configure(m, &cfg, 0) < 0);
	cfg.snr_warn_db = 1.0f;
	assert(micmon_configure(m, &cfg, 0) < 0);
	cfg.snr_warn_db = 15.0f;
	cfg.fade_warn_db = 60.0f;
	assert(micmon_configure(m, &cfg, 0) < 0);
	cfg.fade_warn_db = 12.0f;
	cfg.collision_warn_pct = 100.0f;
	assert(micmon_configure(m, &cfg, 0) < 0);
	cfg.collision_warn_pct = 25.0f;
	cfg.band = (enum micmon_band_mode)99;
	assert(micmon_configure(m, &cfg, 0) < 0);

	/* Valid config succeeds. */
	cfg.band = MICMON_BAND_BOTH;
	assert(micmon_configure(m, &cfg, 0) == 0);
	assert(micmon_is_enabled(m));

	micmon_free(m);
}

static void test_2g4_classification_wifi_reject_ble_reject_and_advisor(void)
{
	struct micmon *m = micmon_new();
	struct micmon_config cfg = {
		.enabled = 1,
		.band = MICMON_BAND_2G4,
		.snr_warn_db = 15.0f,
		.fade_warn_db = 12.0f,
		.collision_warn_pct = 25.0f,
	};

	assert(micmon_configure(m, &cfg, 0) == 0);

	struct spec_frame f;

	for (uint32_t sw = 0; sw < 14u; sw++) {
		init_frame(&f, 0u, 308u, 10000ull + sw * 200ull, -95.0f);
		/* Congested 20 MHz Wi-Fi OFDM AP on Ch 6 (2437 MHz) with DC null */
		add_signal(&f, 2437.0, 20.0, -42.0f, 1);
		/* Narrowband 1.5 MHz periodic wireless mic at 2474.0 MHz (10/14 sweeps) */
		if (sw % 4u != 3u)
			add_signal(&f, 2474.0, 1.5, -48.0f, 0);
		/* Sporadic single-sweep BLE spike at 2402.0 MHz (only sweep #1) */
		if (sw == 1u)
			add_signal(&f, 2402.0, 2.0, -52.0f, 0);
		micmon_ingest_frame(m, &f);
	}

	int n = micmon_build_json(m, g_buf, sizeof(g_buf));

	assert(n > 0);
	assert_balanced_json(g_buf, n);
	assert(strstr(g_buf, "\"truncated\":false") != NULL);
	assert(strstr(g_buf, "\"mics_active\":1") != NULL);
	assert(strstr(g_buf, "\"ble_spikes_rejected\":1") != NULL);

	/* Confirm mic at ~2474 MHz is present and healthy. */
	const char *mics = strstr(g_buf, "\"mics\":[");
	const char *alerts = strstr(g_buf, "\"alerts\":[");

	assert(mics != NULL && alerts != NULL && alerts > mics);
	const char *fstr = strstr(mics, "\"freq_mhz\":");

	assert(fstr != NULL && fstr < alerts);
	double mfreq = strtod(fstr + 11, NULL);

	assert(fabs(mfreq - 2474.0) < 0.8);
	assert(strstr(mics, "\"health\":\"good\"") != NULL);

	/* Confirm Ch 6 is congested. */
	const char *ch6 = strstr(g_buf, "\"label\":\"Ch 6\"");

	assert(ch6 != NULL);
	const char *st6 = strstr(ch6, "\"state\":\"congested\"");

	assert(st6 != NULL && (st6 - ch6) < 220);

	/* Confirm Clean-Channel Advisor top zone avoids congested Ch 6 (2427..2447 MHz). */
	const char *cz = strstr(g_buf, "\"clean_zones\":[");

	assert(cz != NULL);
	const char *czf = strstr(cz, "\"freq_mhz\":");
	const char *czs = strstr(cz, "\"score\":");

	assert(czf != NULL && czs != NULL);
	double top_freq = strtod(czf + 11, NULL);
	int top_score = atoi(czs + 8);

	assert(fabs(top_freq - 2437.0) > 10.0);
	assert(top_score >= 85);

	micmon_free(m);
}

static void test_5g8_band_coarse_and_fine(void)
{
	for (int pass = 0; pass < 2; pass++) {
		uint32_t bins = (pass == 0) ? 300u : 600u; /* perf=1 coarse + perf=3 fine */
		struct micmon *m = micmon_new();
		struct micmon_config cfg = {
			.enabled = 1,
			.band = MICMON_BAND_5G8,
			.snr_warn_db = 15.0f,
			.fade_warn_db = 12.0f,
			.collision_warn_pct = 25.0f,
		};

		assert(micmon_configure(m, &cfg, 0) == 0);
		struct spec_frame f;

		for (uint32_t sw = 0; sw < 10u; sw++) {
			init_frame(&f, 1u, bins, 20000ull + sw * 200ull, -96.0f);
			/* 20 MHz Wi-Fi AP on Ch 149 (5745 MHz) */
			add_signal(&f, 5745.0, 20.0, -44.0f, 1);
			/* Narrowband 5.8 GHz wireless mic at 5805 MHz (Ch 161) */
			add_signal(&f, 5805.0, 1.8, -50.0f, 0);
			micmon_ingest_frame(m, &f);
		}

		int n = micmon_build_json(m, g_buf, sizeof(g_buf));

		assert(n > 0);
		assert_balanced_json(g_buf, n);
		assert(strstr(g_buf, "\"mics_active\":1") != NULL);

		const char *mics = strstr(g_buf, "\"mics\":[");
		const char *fstr = strstr(mics, "\"freq_mhz\":");

		assert(fstr != NULL);
		double mfreq = strtod(fstr + 11, NULL);

		assert(fabs(mfreq - 5805.0) < 2.0);
		assert(strstr(mics, "\"band\":\"5g8\"") != NULL);

		const char *ch149 = strstr(g_buf, "\"label\":\"Ch 149\"");

		assert(ch149 != NULL);
		const char *st149 = strstr(ch149, "\"state\":\"congested\"");

		assert(st149 != NULL && (st149 - ch149) < 220);

		const char *cz = strstr(g_buf, "\"clean_zones\":[");
		const char *czf = strstr(cz, "\"freq_mhz\":");
		const char *czs = strstr(cz, "\"score\":");

		assert(czf != NULL && czs != NULL);
		double top_freq = strtod(czf + 11, NULL);
		int top_score = atoi(czs + 8);

		assert(fabs(top_freq - 5745.0) > 12.0);
		assert(top_score >= 85);

		micmon_free(m);
	}
}

static void test_pre_dropout_alerts_fade_collision_and_low_snr(void)
{
	struct micmon *m = micmon_new();
	struct micmon_config cfg = {
		.enabled = 1,
		.band = MICMON_BAND_2G4,
		.snr_warn_db = 15.0f,
		.fade_warn_db = 12.0f,
		.collision_warn_pct = 25.0f,
	};

	assert(micmon_configure(m, &cfg, 0) == 0);
	struct spec_frame f;

	/* 1. Multipath fade alert */
	for (uint32_t sw = 0; sw < 10u; sw++) {
		init_frame(&f, 0u, 308u, 30000ull + sw * 100ull, -95.0f);
		float pk = (sw < 5u) ? -45.0f : -71.0f; /* 26 dB fade depth */

		add_signal(&f, 2474.0, 1.5, pk, 0);
		micmon_ingest_frame(m, &f);
	}
	int n = micmon_build_json(m, g_buf, sizeof(g_buf));

	assert(n > 0);
	assert_balanced_json(g_buf, n);
	assert(strstr(g_buf, "\"code\":\"multipath_fade\"") != NULL);
	assert(strstr(g_buf, "\"severity\":\"critical\"") != NULL);

	/* 2. Reset and test co-channel Wi-Fi collision alert */
	micmon_reset(m);
	for (uint32_t sw = 0; sw < 12u; sw++) {
		init_frame(&f, 0u, 308u, 40000ull + sw * 100ull, -95.0f);
		if (sw < 6u) {
			/* Clean narrowband mic at 2437 MHz */
			add_signal(&f, 2437.0, 1.5, -48.0f, 0);
		} else {
			/* Co-channel 20 MHz Wi-Fi OFDM burst stomping 2437 MHz */
			add_signal(&f, 2437.0, 20.0, -44.0f, 1);
		}
		micmon_ingest_frame(m, &f);
	}
	n = micmon_build_json(m, g_buf, sizeof(g_buf));
	assert(n > 0);
	assert_balanced_json(g_buf, n);
	assert(strstr(g_buf, "\"mics_active\":1") != NULL);
	assert(strstr(g_buf, "\"code\":\"wifi_collision\"") != NULL);
	assert(strstr(g_buf, "\"severity\":\"critical\"") != NULL);

	/* 3. Reset and test low-SNR warning */
	micmon_reset(m);
	for (uint32_t sw = 0; sw < 6u; sw++) {
		init_frame(&f, 0u, 308u, 50000ull + sw * 100ull, -95.0f);
		add_signal(&f, 2468.0, 1.5, -83.5f, 0); /* 11.5 dB SNR < 15.0 dB */
		micmon_ingest_frame(m, &f);
	}
	n = micmon_build_json(m, g_buf, sizeof(g_buf));
	assert(n > 0);
	assert_balanced_json(g_buf, n);
	assert(strstr(g_buf, "\"code\":\"low_snr\"") != NULL);
	assert(strstr(g_buf, "\"severity\":\"warn\"") != NULL);

	/* 4. Regression: snr_warn_db = 4.0 must keep snr_db = 6.0 dB as "good" (never inverted crit) */
	cfg.snr_warn_db = 4.0f;
	assert(micmon_configure(m, &cfg, 1) == 0);
	for (uint32_t sw = 0; sw < 5u; sw++) {
		init_frame(&f, 0u, 308u, 52000ull + sw * 100ull, -95.0f);
		add_signal(&f, 2468.0, 1.5, -89.0f, 0); /* 6.0 dB SNR > 4.0 dB warn */
		micmon_ingest_frame(m, &f);
	}
	n = micmon_build_json(m, g_buf, sizeof(g_buf));
	assert(n > 0);
	assert_balanced_json(g_buf, n);
	assert(strstr(g_buf, "\"mics_active\":1") != NULL);
	assert(strstr(g_buf, "\"health\":\"good\"") != NULL);
	assert(strstr(g_buf, "\"alerts\":[]") != NULL);

	/* 5. Regression: confirmed mic turned OFF under sustained Wi-Fi must expire (no zombie) */
	cfg.snr_warn_db = 15.0f;
	assert(micmon_configure(m, &cfg, 1) == 0);
	for (uint32_t sw = 0; sw < 5u; sw++) {
		init_frame(&f, 0u, 308u, 60000ull + sw * 200ull, -95.0f);
		add_signal(&f, 2437.0, 1.5, -48.0f, 0);
		micmon_ingest_frame(m, &f);
	}
	/* 6 sweeps of Wi-Fi -> pre-dropout collision alert active while track still alive */
	for (uint32_t sw = 0; sw < 6u; sw++) {
		init_frame(&f, 0u, 308u, 61000ull + sw * 200ull, -95.0f);
		add_signal(&f, 2437.0, 20.0, -44.0f, 1);
		micmon_ingest_frame(m, &f);
	}
	n = micmon_build_json(m, g_buf, sizeof(g_buf));
	assert(n > 0 && strstr(g_buf, "\"mics_active\":1") != NULL);
	assert(strstr(g_buf, "\"code\":\"wifi_collision\"") != NULL);

	/* 100 more sweeps (200 s) of sustained Wi-Fi with mic OFF -> zombie must expire cleanly */
	for (uint32_t sw = 0; sw < 100u; sw++) {
		init_frame(&f, 0u, 308u, 63000ull + sw * 2000ull, -95.0f);
		add_signal(&f, 2437.0, 20.0, -44.0f, 1);
		micmon_ingest_frame(m, &f);
	}
	n = micmon_build_json(m, g_buf, sizeof(g_buf));
	assert(n > 0);
	assert_balanced_json(g_buf, n);
	assert(strstr(g_buf, "\"mics_active\":0") != NULL);
	assert(strstr(g_buf, "\"alerts\":[]") != NULL);

	/* 6. Regression: unconfirmed spikes under sustained Wi-Fi must expire & not leak slots */
	micmon_reset(m);
	for (uint32_t k = 0; k < 40u; k++) {
		/* Single-sweep spike inside Ch 6, then 8 sweeps of Ch 6 Wi-Fi */
		init_frame(&f, 0u, 308u, 300000ull + k * 2000ull, -95.0f);
		add_signal(&f, 2429.0 + (double)(k % 15u), 1.5, -50.0f, 0);
		micmon_ingest_frame(m, &f);
		for (uint32_t w = 0; w < 8u; w++) {
			init_frame(&f, 0u, 308u, 300000ull + k * 2000ull + (w + 1u) * 200ull, -95.0f);
			add_signal(&f, 2437.0, 20.0, -44.0f, 1);
			micmon_ingest_frame(m, &f);
		}
	}
	/* Real mic at 2474 MHz must still acquire a slot cleanly (zero starvation). */
	for (uint32_t sw = 0; sw < 5u; sw++) {
		init_frame(&f, 0u, 308u, 400000ull + sw * 200ull, -95.0f);
		add_signal(&f, 2437.0, 20.0, -44.0f, 1);
		add_signal(&f, 2474.0, 1.5, -48.0f, 0);
		micmon_ingest_frame(m, &f);
	}
	n = micmon_build_json(m, g_buf, sizeof(g_buf));
	assert(n > 0);
	assert_balanced_json(g_buf, n);
	assert(strstr(g_buf, "\"mics_active\":1") != NULL);
	assert(strstr(g_buf, "\"ble_spikes_rejected\":40") != NULL);

	micmon_free(m);
}

static void test_rollback_safe_json_and_table_cap(int dump_json)
{
	struct micmon *m = micmon_new();
	struct micmon_config cfg = {
		.enabled = 1,
		.band = MICMON_BAND_BOTH,
		.snr_warn_db = 15.0f,
		.fade_warn_db = 12.0f,
		.collision_warn_pct = 25.0f,
	};

	assert(micmon_configure(m, &cfg, 0) == 0);

	/* Inject 36 distinct narrowband mics across 2.4G + 5.8G -> table must cap cleanly at 32. */
	struct spec_frame f0, f1;

	for (uint32_t sw = 0; sw < 5u; sw++) {
		init_frame(&f0, 0u, 614u, 60000ull + sw * 100ull, -95.0f);
		for (uint32_t k = 0; k < 20u; k++)
			add_signal(&f0, 2404.0 + 4.0 * (double)k, 1.2, -50.0f - (float)(k % 5u), 0);
		micmon_ingest_frame(m, &f0);

		init_frame(&f1, 1u, 1200u, 60050ull + sw * 100ull, -96.0f);
		for (uint32_t k = 0; k < 16u; k++)
			add_signal(&f1, 5730.0 + 8.0 * (double)k, 1.5, -83.0f, 0); /* low SNR alerts too */
		micmon_ingest_frame(m, &f1);
	}

	/* Tiny invalid cap fails cleanly without overflow. */
	char tiny[16];

	assert(micmon_build_json(m, tiny, sizeof(tiny)) < 0);

	/* Every valid cap from 48 to 32768 must emit valid, balanced JSON! */
	static const size_t caps[] = {
		48u, 64u, 128u, 256u, 384u, 512u, 768u, 1024u, 1536u, 2048u, 4096u, 8192u, 32768u
	};

	for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
		size_t cap = caps[i];
		char *buf = malloc(cap + 8u);

		assert(buf != NULL);
		memset(buf, 0xA5, cap + 8u);
		int n = micmon_build_json(m, buf, cap);

		assert(n > 0);
		assert((size_t)n < cap);
		/* Verify canary bytes past cap were untouched. */
		for (size_t g = cap; g < cap + 8u; g++)
			assert((unsigned char)buf[g] == 0xA5u);
		assert_balanced_json(buf, n);
		if (cap <= 4096u)
			assert(strstr(buf, "\"truncated\":true") != NULL);
		else if (cap == 32768u) {
			assert(strstr(buf, "\"truncated\":false") != NULL);
			assert(strstr(buf, "\"mics_active\":32") != NULL);
		}
		if (dump_json)
			printf("CAP=%zu JSON=%s", cap, buf);
		free(buf);
	}

	micmon_free(m);
}

int main(int argc, char **argv)
{
	int dump_json = (argc > 1 && strcmp(argv[1], "--dump-caps") == 0);

	test_disabled_and_config_validation();
	test_2g4_classification_wifi_reject_ble_reject_and_advisor();
	test_5g8_band_coarse_and_fine();
	test_pre_dropout_alerts_fade_collision_and_low_snr();
	test_rollback_safe_json_and_table_cap(dump_json);
	puts("ALL micmon_check TESTS PASSED");
	return 0;
}
