// SPDX-License-Identifier: MIT
/* Unit tests for services/common/src/aoa.{h,c} (T1-09).
 * Build with: gcc -std=gnu11 -Os -Wall -Wextra -Werror -Wstack-usage=16384
 *             -fsanitize=address,undefined -fno-sanitize-recover=all
 *             -Iservices/common/src tests/aoa_check.c services/common/src/aoa.c -lm
 */
#define _GNU_SOURCE
#include <assert.h>
#include <complex.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "aoa.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static uint64_t rng_state = 0x9e3779b97f4a7c15ull;

static double rng_uniform(void)
{
	rng_state ^= rng_state >> 12;
	rng_state ^= rng_state << 25;
	rng_state ^= rng_state >> 27;
	uint64_t v = rng_state * 2685821657736338717ull;

	return ((double)(v >> 11) + 0.5) / 9007199254740992.0;
}

static double rng_normal(void)
{
	double u1 = rng_uniform();
	double u2 = rng_uniform();

	if (u1 < 1e-12)
		u1 = 1e-12;
	return sqrt(-2.0 * log(u1)) * cos(2.0 * M_PI * u2);
}

static void test_bearing_sweep_all_bands(void)
{
	static const double freqs[AOA_BAND_COUNT] = { 2440e6, 5180e6, 6135e6 };
	struct aoa_cal cal;

	aoa_cal_init(&cal);

	for (int band = 0; band < AOA_BAND_COUNT; band++) {
		double f_hz = freqs[band];
		double lam = aoa_lambda_mm(f_hz);
		/* Set exact lambda/2 spacing for this test frequency. */
		assert(aoa_cal_set_spacing(&cal, band, 0.5 * lam) == 0);

		for (int deg = -70; deg <= 70; deg += 10) {
			double theta_rad = (double)deg * (M_PI / 180.0);
			double dphi = 2.0 * M_PI * (cal.band[band].d_mm / lam) * sin(theta_rad);
			float _Complex x0[512], x1[512];
			float _Complex rot = (float)cos(dphi) + I * (float)sin(dphi);

			for (int n = 0; n < 512; n++) {
				/* Multi-tone / modulated complex baseband waveform */
				double ph = 0.13 * (double)n + 0.7 * sin(0.03 * (double)n);
				float _Complex s = (float)cos(ph) + I * (float)sin(ph);

				x0[n] = s;
				x1[n] = s * rot;
			}
			struct aoa_estimate est;

			assert(aoa_estimate_iq(x0, x1, 512, &cal, band, f_hz, &est) == 0);
			assert(est.valid == 1);
			assert(est.mirror_ambiguous == 1);
			assert(est.saturated == 0);
			assert(est.coherence > 0.999f && est.coherence <= 1.0f);
			assert(fabs((double)est.bearing_deg - (double)deg) < 0.05);
			double expected_mir = aoa_wrap_deg(180.0 - (double)deg);

			assert(fabs(aoa_wrap_deg((double)est.mirror_deg - expected_mir)) < 0.05);
			/* Verify physical mirror identity: sin(mirror) == sin(bearing) */
			assert(fabs(sin((double)est.mirror_deg * M_PI / 180.0) -
				    sin((double)est.bearing_deg * M_PI / 180.0)) < 1e-3);
		}
	}
}

static void test_coherence_clean_noisy_uncorrelated(void)
{
	struct aoa_cal cal;

	aoa_cal_init(&cal);
	float _Complex *x0 = malloc(1024 * sizeof(*x0));
	float _Complex *x1 = malloc(1024 * sizeof(*x1));
	const double dphi = 0.65;
	const float _Complex rot = (float)cos(dphi) + I * (float)sin(dphi);

	assert(x0 && x1);

	/* 1. Clean coherent signal -> coherence ~ 1.0 */
	for (int n = 0; n < 1024; n++) {
		float _Complex s = (float)cos(0.11 * n) + I * (float)sin(0.11 * n);

		x0[n] = s;
		x1[n] = s * rot;
	}
	struct aoa_estimate e_clean;

	assert(aoa_estimate_iq(x0, x1, 1024, &cal, AOA_BAND_2G4, 2440e6, &e_clean) == 0);
	assert(e_clean.coherence > 0.999f && e_clean.coherence <= 1.0f);

	/* 2. Moderate SNR (~6 dB) -> intermediate coherence in (0.4, 0.95) */
	for (int n = 0; n < 1024; n++) {
		float _Complex s = (float)cos(0.11 * n) + I * (float)sin(0.11 * n);
		float _Complex n0 = 0.5f * ((float)rng_normal() + I * (float)rng_normal());
		float _Complex n1 = 0.5f * ((float)rng_normal() + I * (float)rng_normal());

		x0[n] = s + n0;
		x1[n] = s * rot + n1;
	}
	struct aoa_estimate e_noisy;

	assert(aoa_estimate_iq(x0, x1, 1024, &cal, AOA_BAND_2G4, 2440e6, &e_noisy) == 0);
	assert(e_noisy.coherence >= 0.4f && e_noisy.coherence <= 0.95f);
	assert(fabs((double)e_noisy.raw_phase_rad - dphi) < 0.15);

	/* 3. Independent uncorrelated AWGN -> coherence near 0 (< 0.15) */
	for (int n = 0; n < 1024; n++) {
		x0[n] = (float)rng_normal() + I * (float)rng_normal();
		x1[n] = (float)rng_normal() + I * (float)rng_normal();
	}
	struct aoa_estimate e_uncorr;

	assert(aoa_estimate_iq(x0, x1, 1024, &cal, AOA_BAND_2G4, 2440e6, &e_uncorr) == 0);
	assert(e_uncorr.coherence >= 0.0f && e_uncorr.coherence < 0.15f);

	/* 4. Zero energy rejected */
	memset(x0, 0, 1024 * sizeof(*x0));
	struct aoa_estimate e_zero;

	assert(aoa_estimate_iq(x0, x1, 1024, &cal, AOA_BAND_2G4, 2440e6, &e_zero) != 0);
	assert(e_zero.valid == 0);
	free(x0);
	free(x1);
}

static void test_boresight_calibration_and_wrap_pi(void)
{
	struct aoa_cal cal;

	aoa_cal_init(&cal);
	double f_hz = 2440e6;
	double lam = aoa_lambda_mm(f_hz);

	assert(aoa_cal_set_spacing(&cal, AOA_BAND_2G4, 0.5 * lam) == 0);

	/* Cable phase offset near +170 deg so real emitter at +30 deg wraps across +pi to -100 deg! */
	double phi0 = 170.0 * (M_PI / 180.0);

	assert(aoa_calibrate_boresight(&cal, AOA_BAND_2G4, phi0) == 0);
	assert(cal.band[AOA_BAND_2G4].calibrated == 1);

	/* Boresight emitter (true 0 deg) arrives with raw phase = phi0 -> bearing = 0.0 deg */
	struct aoa_estimate e0;

	assert(aoa_estimate_phase(phi0, 0.99f, &cal, AOA_BAND_2G4, f_hz, &e0) == 0);
	assert(e0.calibrated == 1);
	assert(fabs((double)e0.bearing_deg) < 1e-3);
	assert(fabs((double)e0.cal_phase_deg) < 1e-3);

	/* Emitter at true +30 deg -> physical delta_phi = pi * sin(30) = +90 deg; raw = wrap(170+90) = -100 deg */
	double raw_plus30 = aoa_wrap_pi(phi0 + 90.0 * (M_PI / 180.0));

	assert(raw_plus30 < 0.0);	/* confirms wrap across +pi */
	struct aoa_estimate e30;

	assert(aoa_estimate_phase(raw_plus30, 0.98f, &cal, AOA_BAND_2G4, f_hz, &e30) == 0);
	assert(fabs((double)e30.cal_phase_deg - 90.0) < 0.05);
	assert(fabs((double)e30.bearing_deg - 30.0) < 0.05);

	/* Emitter at true -45 deg with phi0 near -175 deg wrapping across -pi */
	double phi0_neg = -175.0 * (M_PI / 180.0);

	assert(aoa_calibrate_boresight(&cal, AOA_BAND_2G4, phi0_neg) == 0);
	double phys_m45 = M_PI * sin(-45.0 * M_PI / 180.0);
	double raw_m45 = aoa_wrap_pi(phi0_neg + phys_m45);

	assert(raw_m45 > 0.0);		/* confirms wrap across -pi */
	struct aoa_estimate em45;

	assert(aoa_estimate_phase(raw_m45, 0.95f, &cal, AOA_BAND_2G4, f_hz, &em45) == 0);
	assert(fabs((double)em45.bearing_deg - (-45.0)) < 0.05);

	/* Reset clears calibration flag and phi0 while keeping spacing when reset_spacing=0 */
	assert(aoa_cal_reset_band(&cal, AOA_BAND_2G4, 0) == 0);
	assert(cal.band[AOA_BAND_2G4].calibrated == 0);
	assert(cal.band[AOA_BAND_2G4].phi0_rad == 0.0);
}

static void test_guards_and_saturation(void)
{
	struct aoa_cal cal;
	struct aoa_estimate est;

	aoa_cal_init(&cal);
	assert(aoa_cal_set_spacing(&cal, AOA_BAND_2G4, 0.0) != 0);
	assert(aoa_cal_set_spacing(&cal, AOA_BAND_2G4, -10.0) != 0);
	assert(aoa_cal_set_spacing(&cal, AOA_BAND_2G4, 0.5) != 0);
	assert(aoa_cal_set_spacing(&cal, AOA_BAND_2G4, 5000.0) != 0);
	assert(aoa_cal_set_spacing(&cal, AOA_BAND_2G4, NAN) != 0);
	assert(aoa_cal_set_spacing(&cal, AOA_BAND_2G4, INFINITY) != 0);
	assert(aoa_cal_set_spacing(&cal, -1, 60.0) != 0);
	assert(aoa_cal_set_spacing(&cal, 3, 60.0) != 0);

	assert(aoa_calibrate_boresight(&cal, AOA_BAND_2G4, NAN) != 0);
	assert(aoa_calibrate_boresight(&cal, 9, 0.1) != 0);

	assert(aoa_estimate_phase(0.0, 0.9f, &cal, AOA_BAND_2G4, 0.0, &est) != 0);
	assert(aoa_estimate_phase(0.0, 0.9f, &cal, AOA_BAND_2G4, -2.4e9, &est) != 0);
	assert(aoa_estimate_phase(0.0, 0.9f, &cal, AOA_BAND_2G4, NAN, &est) != 0);
	assert(aoa_estimate_phase(NAN, 0.9f, &cal, AOA_BAND_2G4, 2440e6, &est) != 0);
	assert(aoa_estimate_phase(0.0, 0.9f, &cal, -1, 2440e6, &est) != 0);

	/* Tight spacing d = lambda/4 with phi = 0.8*pi -> |arg| > 1 -> clamped to +90 deg & saturated=1 */
	double lam = aoa_lambda_mm(2440e6);

	assert(aoa_cal_set_spacing(&cal, AOA_BAND_2G4, 0.25 * lam) == 0);
	assert(aoa_estimate_phase(0.8 * M_PI, 0.9f, &cal, AOA_BAND_2G4, 2440e6, &est) == 0);
	assert(est.valid == 1);
	assert(est.saturated == 1);
	assert(fabs((double)est.bearing_deg - 90.0) < 1e-3);
	assert(aoa_estimate_phase(-0.8 * M_PI, 0.9f, &cal, AOA_BAND_2G4, 2440e6, &est) == 0);
	assert(est.saturated == 1);
	assert(fabs((double)est.bearing_deg - (-90.0)) < 1e-3);
}

static void test_json_and_atomic_file_roundtrip(void)
{
	struct aoa_cal c1, c2;

	aoa_cal_init(&c1);
	assert(aoa_cal_set_spacing(&c1, AOA_BAND_2G4, 58.5) == 0);
	assert(aoa_calibrate_boresight(&c1, AOA_BAND_2G4, 1.234567) == 0);
	assert(aoa_cal_set_spacing(&c1, AOA_BAND_5G, 29.0) == 0);
	assert(aoa_calibrate_boresight(&c1, AOA_BAND_5G, -2.5) == 0);

	char jbuf[1024];
	int n = aoa_cal_to_json(&c1, jbuf, sizeof(jbuf));

	assert(n > 20 && n < (int)sizeof(jbuf));
	assert(aoa_cal_from_json(&c2, jbuf) == 0);
	assert(fabs(c2.band[0].d_mm - 58.5) < 0.01);
	assert(fabs(c2.band[0].phi0_rad - 1.234567) < 1e-5);
	assert(c2.band[0].calibrated == 1);
	assert(fabs(c2.band[1].d_mm - 29.0) < 0.01);
	assert(fabs(c2.band[1].phi0_rad - (-2.5)) < 1e-5);
	assert(c2.band[1].calibrated == 1);
	assert(c2.band[2].calibrated == 0);

	/* Malformed JSON & out-of-range d_mm rejected */
	assert(aoa_cal_from_json(&c2, "not json") != 0);
	assert(aoa_cal_from_json(&c2, "{\"bands\":[]}") != 0);
	assert(aoa_cal_from_json(&c2, "{\"bands\":[{\"band\":0,\"d_mm\":-5}]}") != 0);
	assert(aoa_cal_from_json(&c2, "{\"bands\":[{\"band\":7,\"d_mm\":50}]}") != 0);
	assert(aoa_cal_from_json(&c2, "{\"bands\":[{\"band\":1e30,\"d_mm\":50}]}") != 0);
	assert(aoa_cal_from_json(&c2, "{\"bands\":[{\"band\":-1e30,\"d_mm\":50}]}") != 0);
	/* Escaped backslash before closing quote inside a string field must not confuse brace scan */
	assert(aoa_cal_from_json(&c2, "{\"bands\":[{\"note\":\"a\\\\\",\"band\":0,\"d_mm\":60.0,\"calibrated\":true}]}") == 0);
	assert(fabs(c2.band[0].d_mm - 60.0) < 0.01);
	assert(c2.band[0].calibrated == 1);

	/* Atomic file save + load + primary/fallback priority */
	char dir_tmpl[] = "/tmp/aoa_check_XXXXXX";
	char *dir = mkdtemp(dir_tmpl);

	assert(dir != NULL);
	char prim[256], fall[256];

	snprintf(prim, sizeof(prim), "%s/sub/cal.json", dir);
	snprintf(fall, sizeof(fall), "%s/etc_aoa.json", dir);

	assert(aoa_cal_save_atomic(&c1, fall) == 0);
	/* Primary missing -> falls back to fall (returns 2) */
	assert(aoa_cal_load(&c2, prim, fall) == 2);
	assert(fabs(c2.band[0].d_mm - 58.5) < 0.01);
	assert(c2.band[0].calibrated == 1);

	/* Save different value to primary (creating missing parent dir 'sub/') -> returns 1 */
	assert(aoa_cal_set_spacing(&c1, AOA_BAND_2G4, 63.25) == 0);
	assert(aoa_cal_save_atomic(&c1, prim) == 0);
	assert(aoa_cal_load(&c2, prim, fall) == 1);
	assert(fabs(c2.band[0].d_mm - 63.25) < 0.01);

	/* Both missing -> defaults (returns 0) */
	unlink(prim);
	unlink(fall);
	assert(aoa_cal_load(&c2, prim, fall) == 0);
	assert(c2.band[0].calibrated == 0);

	char sub[256];

	snprintf(sub, sizeof(sub), "%s/sub", dir);
	rmdir(sub);
	rmdir(dir);
}

static void test_circular_ema_smoother(void)
{
	struct aoa_smoother sm;
	struct aoa_cal cal;
	struct aoa_estimate est;

	aoa_cal_init(&cal);
	aoa_smoother_init(&sm, 0.25f);

	/* 1. Alternating +175 deg and -175 deg must average near +-180 deg, NOT 0 deg! */
	for (int i = 0; i < 40; i++) {
		float ph = (float)((i & 1) ? (175.0 * M_PI / 180.0) : (-175.0 * M_PI / 180.0));

		aoa_smoother_update(&sm, ph, 0.90f);
	}
	float raw_rad = 0.0f, coh = 0.0f;

	assert(aoa_smoother_get_phase(&sm, &raw_rad, &coh) == 0);
	assert(fabs(fabs((double)raw_rad) - M_PI) < 0.12);
	assert(coh > 0.85f && coh <= 0.95f);

	/* 2. Low-SNR jitter smoothing + instant re-projection after boresight calibration */
	aoa_smoother_reset(&sm);
	double f_hz = 2440e6;
	double lam = aoa_lambda_mm(f_hz);

	assert(aoa_cal_set_spacing(&cal, AOA_BAND_2G4, 0.5 * lam) == 0);
	double true_phi = M_PI * sin(25.0 * M_PI / 180.0);

	for (int i = 0; i < 80; i++) {
		double jitter = 0.18 * rng_normal();

		aoa_smoother_update(&sm, (float)(true_phi + jitter), 0.85f);
	}
	assert(aoa_smoother_estimate(&sm, &cal, AOA_BAND_2G4, f_hz, &est) == 0);
	assert(est.valid == 1);
	assert(fabs((double)est.bearing_deg - 25.0) < 3.0);

	/* Calibrate 0 deg boresight to the smoothed phase -> bearing immediately snaps to 0.0 deg */
	assert(aoa_smoother_get_phase(&sm, &raw_rad, &coh) == 0);
	assert(aoa_calibrate_boresight(&cal, AOA_BAND_2G4, (double)raw_rad) == 0);
	assert(aoa_smoother_estimate(&sm, &cal, AOA_BAND_2G4, f_hz, &est) == 0);
	assert(fabs((double)est.bearing_deg) < 0.05);
}

int main(void)
{
	test_bearing_sweep_all_bands();
	test_coherence_clean_noisy_uncorrelated();
	test_boresight_calibration_and_wrap_pi();
	test_guards_and_saturation();
	test_json_and_atomic_file_roundtrip();
	test_circular_ema_smoother();
	puts("aoa_check: ALL PASS");
	return 0;
}
