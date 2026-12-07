/* SPDX-License-Identifier: MIT
 * Fatal ASAN+UBSAN unit test harness for closed-loop on-die loopback RF self-test (T3-06).
 *
 * Verifies:
 *   1. Hard 'LPBK' safety interlock fail-closed rejection across all invalid states.
 *   2. Exact Hann-windowed FFT CW SNR, IMRR (injected image / I/Q imbalance), LO leakage
 *      (injected DC offset), and passband flatness across swept multi-tones.
 *   3. End-to-end synthetic ESB GFSK packet mod -> loopback -> demod (0 BER) + impairment fail.
 *   4. End-to-end synthetic LoRa SF7/BW812.5kHz (ELRS L150) mod -> loopback -> demod (0 BER) + impairment fail.
 *   5. Full 3-band synthetic selftest runner & JSON serialization.
 */
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "selftest.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static uint64_t rng_s = 0x123456789abcdef0ull;
static double rand_gauss(void)
{
	rng_s ^= rng_s >> 12;
	rng_s ^= rng_s << 25;
	rng_s ^= rng_s >> 27;
	double u1 = (double)((rng_s * 0x2545f4914f6cdd1dull) >> 11) / 9007199254740992.0;
	rng_s ^= rng_s >> 12;
	rng_s ^= rng_s << 25;
	rng_s ^= rng_s >> 27;
	double u2 = (double)((rng_s * 0x2545f4914f6cdd1dull) >> 11) / 9007199254740992.0;
	if (u1 < 1e-12) u1 = 1e-12;
	return sqrt(-2.0 * log(u1)) * cos(2.0 * M_PI * u2);
}

static void test_lpbk_safety_guard(void)
{
	char err[128];

	/* NULL state must fail closed */
	assert(selftest_guard_verify(NULL, err, sizeof(err)) != 0);
	assert(err[0] != '\0');

	/* Valid loopback-only state must pass */
	struct selftest_guard_state ok = {
		.tx_mode = SELFTEST_TX_MODE_LOOPBACK,
		.allow_antenna = 0,
		.epa_enabled = 0,
		.wm_unlock_word = SELFTEST_LPBK_MAGIC,
	};
	assert(selftest_guard_verify(&ok, err, sizeof(err)) == 0);
	assert(err[0] == '\0');

	/* Antenna mode MUST be rejected */
	struct selftest_guard_state bad = ok;
	bad.tx_mode = SELFTEST_TX_MODE_ANTENNA;
	assert(selftest_guard_verify(&bad, err, sizeof(err)) != 0);

	/* Digital mode MUST be rejected (not loopback) */
	bad = ok;
	bad.tx_mode = SELFTEST_TX_MODE_DIGITAL;
	assert(selftest_guard_verify(&bad, err, sizeof(err)) != 0);

	/* Unknown mode MUST be rejected */
	bad = ok;
	bad.tx_mode = 99;
	assert(selftest_guard_verify(&bad, err, sizeof(err)) != 0);

	/* allow_antenna flag MUST be rejected */
	bad = ok;
	bad.allow_antenna = 1;
	assert(selftest_guard_verify(&bad, err, sizeof(err)) != 0);

	/* epa_enabled MUST be rejected */
	bad = ok;
	bad.epa_enabled = 1;
	assert(selftest_guard_verify(&bad, err, sizeof(err)) != 0);

	/* Wrong WM unlock words ('UNLK', 0, random) MUST be rejected */
	bad = ok;
	bad.wm_unlock_word = 0u;
	assert(selftest_guard_verify(&bad, err, sizeof(err)) != 0);

	bad = ok;
	bad.wm_unlock_word = 0x4b4c4e55u; /* 'UNLK' */
	assert(selftest_guard_verify(&bad, err, sizeof(err)) != 0);

	bad = ok;
	bad.wm_unlock_word = 0xdeadbeefu;
	assert(selftest_guard_verify(&bad, err, sizeof(err)) != 0);

	printf("[PASS] test_lpbk_safety_guard\n");
}

static void test_cw_snr_imrr_lo_metrology(void)
{
	const size_t n = 8192u;
	const double fs = 40.0e6;
	const double f_tone = 1.25e6; /* exact bin 256 */
	float *iq = calloc(2u * n, sizeof(float));
	assert(iq != NULL);

	/* Case 1: Known -35.0 dBc image + -30.0 dBc DC/LO + exact 40.0 dB SNR */
	const double amp = 0.6;
	const double img_amp = amp * pow(10.0, -35.0 / 20.0);
	const double dc_amp = amp * pow(10.0, -30.0 / 20.0);
	/* Complex noise power sigma_c^2 = 2 * sigma_1d^2 = amp^2 * 10^(-40/10) */
	const double sigma_1d = amp * pow(10.0, -40.0 / 20.0) / sqrt(2.0);
	for (size_t i = 0; i < n; i++) {
		double ph = 2.0 * M_PI * f_tone * (double)i / fs;
		double re = amp * cos(ph) + img_amp * cos(-ph) + dc_amp + sigma_1d * rand_gauss();
		double im = amp * sin(ph) + img_amp * sin(-ph) + sigma_1d * rand_gauss();
		iq[2 * i] = (float)re;
		iq[2 * i + 1] = (float)im;
	}
	struct selftest_cw_metrics m = { 0 };
	assert(selftest_analyze_cw_f32(iq, n, fs, f_tone, &m) == 0);
	assert(fabs(m.imrr_db - 35.0) < 0.4);
	assert(fabs(m.lo_leakage_db - (-30.0)) < 0.4);
	assert(fabs(m.cw_snr_db - 40.0) < 1.0);

	/* Case 2: Known I/Q gain imbalance eps = 0.20 (theoretical IMRR = 20*log10(1.10/0.10) = 20.83 dB)
	 * + strong DC offset -12.0 dBc + low 20.0 dB SNR */
	const double eps = 0.20;
	const double dc2 = amp * pow(10.0, -12.0 / 20.0);
	const double sig2 = amp * pow(10.0, -20.0 / 20.0) / sqrt(2.0);
	for (size_t i = 0; i < n; i++) {
		double ph = 2.0 * M_PI * f_tone * (double)i / fs;
		double xi = amp * cos(ph);
		double xq = amp * sin(ph) * (1.0 + eps);
		iq[2 * i] = (float)(xi + dc2 + sig2 * rand_gauss());
		iq[2 * i + 1] = (float)(xq + sig2 * rand_gauss());
	}
	assert(selftest_analyze_cw_f32(iq, n, fs, f_tone, &m) == 0);
	double expected_imrr = 20.0 * log10((1.0 + eps * 0.5) / (eps * 0.5));
	assert(fabs(m.imrr_db - expected_imrr) < 0.6);
	assert(fabs(m.lo_leakage_db - (-12.0 - 20.0 * log10(1.0 + eps * 0.5))) < 0.8);
	assert(fabs(m.cw_snr_db - 20.0) < 1.2);

	/* Invalid arguments must fail cleanly */
	assert(selftest_analyze_cw_f32(iq, 1000u, fs, f_tone, &m) != 0); /* non-pow2 */
	assert(selftest_analyze_cw_f32(iq, n, fs, 0.0, &m) != 0);        /* DC tone */

	free(iq);
	printf("[PASS] test_cw_snr_imrr_lo_metrology\n");
}

static void test_passband_flatness(void)
{
	const size_t n = 8192u;
	const double fs = 40.0e6;
	const double freqs[5] = { -6.0e6, -3.0e6, 1.0e6, 3.0e6, 6.0e6 };
	float *iq = calloc(2u * n, sizeof(float));
	assert(iq != NULL);

	/* Perfectly flat 5-tone comb -> flatness ~0.0 dB */
	for (size_t i = 0; i < n; i++) {
		double sr = 0.0, si = 0.0;
		for (size_t k = 0; k < 5; k++) {
			double ph = 2.0 * M_PI * freqs[k] * (double)i / fs;
			sr += 0.15 * cos(ph);
			si += 0.15 * sin(ph);
		}
		iq[2 * i] = (float)sr;
		iq[2 * i + 1] = (float)si;
	}
	double mags[5] = { 0 }, flat = 99.0;
	assert(selftest_analyze_multitone_f32(iq, n, fs, freqs, 5u, mags, &flat) == 0);
	assert(flat < 0.1);

	/* Deliberate 5.5 dB passband tilt -> flatness ~5.5 dB */
	const double tilts_db[5] = { -5.5, -2.0, 0.0, -1.5, -4.0 };
	for (size_t i = 0; i < n; i++) {
		double sr = 0.0, si = 0.0;
		for (size_t k = 0; k < 5; k++) {
			double a = 0.15 * pow(10.0, tilts_db[k] / 20.0);
			double ph = 2.0 * M_PI * freqs[k] * (double)i / fs;
			sr += a * cos(ph);
			si += a * sin(ph);
		}
		iq[2 * i] = (float)sr;
		iq[2 * i + 1] = (float)si;
	}
	assert(selftest_analyze_multitone_f32(iq, n, fs, freqs, 5u, mags, &flat) == 0);
	assert(fabs(flat - 5.5) < 0.15);

	free(iq);
	printf("[PASS] test_passband_flatness\n");
}

static void test_esb_loopback_and_impairment(void)
{
	const double fs = 40.0e6;
	const double br = 1.0e6;
	const double dev = 160.0e3;
	const double if_hz = 1.0e6;

	uint8_t bits[SELFTEST_ESB_TOTAL_BITS + 16];
	size_t nb = selftest_esb_build_bits(SELFTEST_ESB_ADDR, SELFTEST_ESB_PAYLOAD,
					    SELFTEST_ESB_PAYLOAD_LEN, 1u, 1u, bits, sizeof(bits));
	assert(nb == SELFTEST_ESB_TOTAL_BITS);

	const size_t max_s = 16384u;
	float *iq = calloc(2u * max_s, sizeof(float));
	uint32_t *raw = calloc(max_s, sizeof(uint32_t));
	float *rt = calloc(2u * max_s, sizeof(float));
	assert(iq && raw && rt);

	size_t ns = selftest_esb_modulate_f32(bits, nb, fs, br, dev, if_hz, 0.35f, iq, max_s);
	assert(ns > nb * 40u);

	/* Round-trip through MT7996 raw14 packing + unpacking */
	selftest_pack_raw14(iq, ns, raw);
	selftest_unpack_raw14(raw, ns, rt);

	struct selftest_esb_result res;
	assert(selftest_esb_demod_f32(rt, ns, fs, br, if_hz,
				      SELFTEST_ESB_ADDR, SELFTEST_ESB_PAYLOAD,
				      SELFTEST_ESB_PAYLOAD_LEN, 1u, 1u, &res) == 0);
	assert(res.decode_ok == 1);
	assert(res.crc_ok == 1);
	assert(res.bit_errors == 0);
	assert(res.ber == 0.0);
	assert(memcmp(res.addr, SELFTEST_ESB_ADDR, SELFTEST_ESB_ADDR_LEN) == 0);
	assert(memcmp(res.payload, SELFTEST_ESB_PAYLOAD, SELFTEST_ESB_PAYLOAD_LEN) == 0);

	/* Corrupt 3 payload bits without recomputing CRC -> must fail CRC & report BER > 0 */
	bits[8u + 40u + 9u + 8u] ^= 1u;
	bits[8u + 40u + 9u + 24u] ^= 1u;
	bits[8u + 40u + 9u + 40u] ^= 1u;
	ns = selftest_esb_modulate_f32(bits, nb, fs, br, dev, if_hz, 0.35f, iq, max_s);
	assert(selftest_esb_demod_f32(iq, ns, fs, br, if_hz,
				      SELFTEST_ESB_ADDR, SELFTEST_ESB_PAYLOAD,
				      SELFTEST_ESB_PAYLOAD_LEN, 1u, 1u, &res) == 0);
	assert(res.decode_ok == 0);
	assert(res.crc_ok == 0);
	assert(res.bit_errors == 3);
	assert(res.ber > 0.0);

	free(iq); free(raw); free(rt);
	printf("[PASS] test_esb_loopback_and_impairment\n");
}

static void test_lora_loopback_and_impairment(void)
{
	const double fs = 40.0e6;
	const double if_hz = -600.0e3;
	uint8_t ota[SELFTEST_LORA_OTA_BYTES];
	uint8_t dec_ota[SELFTEST_LORA_OTA_BYTES];
	uint16_t syms[SELFTEST_LORA_N_SYMS];

	selftest_lora_build_elrs_sync(SELFTEST_ELRS_UID, ota);
	selftest_lora_encode_symbols(ota, syms);
	selftest_lora_decode_symbols(syms, dec_ota);
	assert(memcmp(ota, dec_ota, SELFTEST_LORA_OTA_BYTES) == 0);

	const size_t n_scene = 320000u;
	float *scene = calloc(2u * n_scene, sizeof(float));
	float *burst = calloc(2u * 260000u, sizeof(float));
	assert(scene && burst);

	size_t blen = selftest_lora_modulate_f32(syms, SELFTEST_LORA_N_SYMS,
						 SELFTEST_LORA_SF, SELFTEST_LORA_N_PRE,
						 SELFTEST_LORA_SYNC_WORD,
						 fs, SELFTEST_LORA_BW_HZ, if_hz,
						 0.30f, burst, 260000u);
	assert(blen > 200000u && blen < 260000u);

	const size_t offset = 20000u;
	for (size_t i = 0; i < blen; i++) {
		scene[2 * (offset + i)]     = burst[2 * i] + (float)(0.002 * rand_gauss());
		scene[2 * (offset + i) + 1] = burst[2 * i + 1] + (float)(0.002 * rand_gauss());
	}

	struct selftest_lora_result lres;
	assert(selftest_lora_demod_f32(scene, n_scene, fs, SELFTEST_LORA_BW_HZ, if_hz,
				       SELFTEST_LORA_SF, SELFTEST_LORA_N_PRE,
				       SELFTEST_LORA_SYNC_WORD,
				       syms, SELFTEST_LORA_N_SYMS, ota, SELFTEST_ELRS_UID, &lres) == 0);
	assert(lres.sync_ok == 1);
	assert(lres.crc_ok == 1);
	assert(lres.symbol_errors == 0);
	assert(lres.bit_errors == 0);
	assert(lres.ber == 0.0);
	assert(lres.decode_ok == 1);
	assert(memcmp(lres.ota, ota, SELFTEST_LORA_OTA_BYTES) == 0);

	/* Corrupt 6 symbols -> must fail decode & report bit errors */
	uint16_t bad_syms[SELFTEST_LORA_N_SYMS];
	memcpy(bad_syms, syms, sizeof(syms));
	for (size_t s = 0; s < 6u; s++)
		bad_syms[8u + s] = (uint16_t)((bad_syms[8u + s] + 41u) & 127u);
	memset(scene, 0, 2u * n_scene * sizeof(float));
	blen = selftest_lora_modulate_f32(bad_syms, SELFTEST_LORA_N_SYMS,
					  SELFTEST_LORA_SF, SELFTEST_LORA_N_PRE,
					  SELFTEST_LORA_SYNC_WORD,
					  fs, SELFTEST_LORA_BW_HZ, if_hz,
					  0.30f, burst, 260000u);
	for (size_t i = 0; i < blen; i++) {
		scene[2 * (offset + i)]     = burst[2 * i];
		scene[2 * (offset + i) + 1] = burst[2 * i + 1];
	}
	assert(selftest_lora_demod_f32(scene, n_scene, fs, SELFTEST_LORA_BW_HZ, if_hz,
				       SELFTEST_LORA_SF, SELFTEST_LORA_N_PRE,
				       SELFTEST_LORA_SYNC_WORD,
				       syms, SELFTEST_LORA_N_SYMS, ota, SELFTEST_ELRS_UID, &lres) == 0);
	assert(lres.decode_ok == 0);
	assert(lres.symbol_errors >= 6);
	assert(lres.bit_errors > 0);
	assert(lres.ber > 0.0);

	free(scene); free(burst);
	printf("[PASS] test_lora_loopback_and_impairment\n");
}

static void test_full_synthetic_bands_and_impairments(void)
{
	struct selftest_guard_state g = {
		.tx_mode = SELFTEST_TX_MODE_LOOPBACK,
		.allow_antenna = 0,
		.epa_enabled = 0,
		.wm_unlock_word = SELFTEST_LPBK_MAGIC,
	};
	struct selftest_limits lim = selftest_default_limits();
	char err[160];

	struct selftest_report rep;
	memset(&rep, 0, sizeof(rep));
	rep.ok = 1;
	rep.pass = 1;
	rep.synthetic = 1;
	rep.lpbk_guard_verified = 1;
	rep.epa_off = 1;
	rep.limits = lim;
	snprintf(rep.tx_mode, sizeof(rep.tx_mode), "loopback");

	for (uint32_t b = 0; b < 3u; b++) {
		struct selftest_band_result *br = &rep.bands[b];
		assert(selftest_run_synthetic_band(b, &g, &lim, SELFTEST_IMPAIR_NONE,
						   NULL, br, err, sizeof(err)) == 0);
		assert(br->pass == 1);
		assert(br->lpbk_guard_verified == 1);
		assert(br->epa_off == 1);
		assert(br->esb_decode_ok == 1 && br->esb_ber == 0.0);
		assert(br->lora_decode_ok == 1 && br->lora_ber == 0.0);
		rep.n_bands++;
	}

	char *json = malloc(8192u);
	assert(json != NULL);
	assert(selftest_format_json(&rep, json, 8192u) > 0);
	assert(strstr(json, "\"lpbk_guard_verified\":true") != NULL);
	assert(strstr(json, "\"epa_off\":true") != NULL);
	assert(strstr(json, "\"pass\":true") != NULL);
	assert(strstr(json, "\"cw_snr_db\":") != NULL);
	assert(strstr(json, "\"imrr_db\":") != NULL);
	assert(strstr(json, "\"lo_leakage_db\":") != NULL);
	assert(strstr(json, "\"flatness_db\":") != NULL);
	assert(strstr(json, "\"esb_decode_ok\":true") != NULL);
	assert(strstr(json, "\"lora_decode_ok\":true") != NULL);
	free(json);

	/* Every deliberate impairment MUST fail pass evaluation */
	enum selftest_impairment imps[] = {
		SELFTEST_IMPAIR_IQ,
		SELFTEST_IMPAIR_DC,
		SELFTEST_IMPAIR_NOISE,
		SELFTEST_IMPAIR_FLATNESS,
		SELFTEST_IMPAIR_ESB_CORRUPT,
		SELFTEST_IMPAIR_LORA_CORRUPT,
	};
	for (size_t i = 0; i < sizeof(imps) / sizeof(imps[0]); i++) {
		struct selftest_band_result br;
		assert(selftest_run_synthetic_band(0u, &g, &lim, imps[i], NULL, &br, err, sizeof(err)) == 0);
		assert(br.pass == 0);
		assert(br.fail_reason[0] != '\0');
	}

	/* Guard violation MUST fail closed before running synthetic test */
	struct selftest_guard_state bad_g = g;
	bad_g.tx_mode = SELFTEST_TX_MODE_ANTENNA;
	struct selftest_band_result br;
	assert(selftest_run_synthetic_band(0u, &bad_g, &lim, SELFTEST_IMPAIR_NONE, NULL, &br, err, sizeof(err)) != 0);
	assert(br.pass == 0);
	assert(br.lpbk_guard_verified == 0);
	assert(br.epa_off == 0);

	printf("[PASS] test_full_synthetic_bands_and_impairments\n");
}

static void test_nan_and_nonfinite_fail_closed(void)
{
	struct selftest_limits lim = selftest_default_limits();
	struct selftest_band_result base = {
		.band = 0u,
		.freq_mhz = 2442.0,
		.cw_snr_db = 55.0,
		.imrr_db = 50.0,
		.lo_leakage_db = -45.0,
		.flatness_db = 0.5,
		.esb_decode_ok = 1,
		.esb_crc_ok = 1,
		.esb_bit_errors = 0,
		.esb_total_bits = 201,
		.esb_ber = 0.0,
		.lora_decode_ok = 1,
		.lora_crc_ok = 1,
		.lora_symbol_errors = 0,
		.lora_bit_errors = 0,
		.lora_total_bits = 64,
		.lora_ber = 0.0,
		.lpbk_guard_verified = 1,
		.epa_off = 1,
	};
	selftest_evaluate_band(&base, &lim);
	assert(base.pass == 1);

	/* Every single metric set to NAN or +/-INFINITY MUST fail closed (pass == 0) */
	double bad_vals[3] = { (double)NAN, (double)INFINITY, -(double)INFINITY };
	for (int v = 0; v < 3; v++) {
		double bv = bad_vals[v];
		struct selftest_band_result r;

		r = base; r.cw_snr_db = bv;
		selftest_evaluate_band(&r, &lim);
		assert(r.pass == 0 && strstr(r.fail_reason, "non-finite") != NULL);

		r = base; r.imrr_db = bv;
		selftest_evaluate_band(&r, &lim);
		assert(r.pass == 0);

		r = base; r.lo_leakage_db = bv;
		selftest_evaluate_band(&r, &lim);
		assert(r.pass == 0);

		r = base; r.flatness_db = bv;
		selftest_evaluate_band(&r, &lim);
		assert(r.pass == 0);

		r = base; r.esb_ber = bv;
		selftest_evaluate_band(&r, &lim);
		assert(r.pass == 0);

		r = base; r.lora_ber = bv;
		selftest_evaluate_band(&r, &lim);
		assert(r.pass == 0);
	}

	/* selftest_format_json MUST never emit invalid JSON tokens ("nan" / "inf") */
	struct selftest_report rep;
	memset(&rep, 0, sizeof(rep));
	rep.ok = 1;
	rep.pass = 0;
	rep.limits = lim;
	rep.n_bands = 1;
	rep.bands[0] = base;
	rep.bands[0].cw_snr_db = (double)NAN;
	rep.bands[0].imrr_db = (double)INFINITY;
	selftest_evaluate_band(&rep.bands[0], &lim);
	char *jbuf = malloc(4096u);
	assert(jbuf != NULL);
	assert(selftest_format_json(&rep, jbuf, 4096u) > 0);
	assert(strstr(jbuf, "nan") == NULL && strstr(jbuf, "NaN") == NULL);
	assert(strstr(jbuf, "inf") == NULL && strstr(jbuf, "Inf") == NULL);
	free(jbuf);

	/* Non-finite IQ rejected cleanly by CW & multitone analyzers; pack_raw14 has zero UB */
	const size_t n = 256u;
	float *iq = calloc(2u * n, sizeof(float));
	uint32_t *raw = calloc(n, sizeof(uint32_t));
	assert(iq && raw);
	iq[10] = NAN;
	iq[11] = INFINITY;
	iq[12] = -INFINITY;
	struct selftest_cw_metrics cw = { 0 };
	assert(selftest_analyze_cw_f32(iq, n, 40.0e6, 1.25e6, &cw) != 0);
	double f1 = 1.25e6, flat = 0.0;
	assert(selftest_analyze_multitone_f32(iq, n, 40.0e6, &f1, 1u, NULL, &flat) != 0);
	selftest_pack_raw14(iq, n, raw);
	assert(raw[5] == 0u);
	free(iq);
	free(raw);

	printf("[PASS] test_nan_and_nonfinite_fail_closed\n");
}

int main(void)
{
	test_lpbk_safety_guard();
	test_cw_snr_imrr_lo_metrology();
	test_passband_flatness();
	test_esb_loopback_and_impairment();
	test_lora_loopback_and_impairment();
	test_full_synthetic_bands_and_impairments();
	test_nan_and_nonfinite_fail_closed();
	printf("ALL tx_selftest_check TESTS PASSED\n");
	return 0;
}
