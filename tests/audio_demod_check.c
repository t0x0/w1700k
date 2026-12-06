// SPDX-License-Identifier: MIT
/*
 * Deterministic DSP unit test harness for services/spectrum/src/audio_demod.{h,c} (T2-03).
 * Intended to run under GCC/Clang ASAN + UBSAN.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audio_demod.h"
#include "hw/mt7996/iq_format.h"
#include "spectrum.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define TWO_PI (2.0 * M_PI)

/* Goertzel single-bin DFT magnitude (normalized to sample count) at target frequency f_hz. */
static double tone_mag(const int16_t *pcm, size_t n, double f_hz, double fs_hz)
{
	double re = 0.0, im = 0.0;
	double w = TWO_PI * (f_hz / fs_hz);

	for (size_t i = 0; i < n; i++) {
		double x = (double)pcm[i] / 32768.0;
		double ang = w * (double)i;

		re += x * cos(ang);
		im += x * sin(ang);
	}
	return 2.0 * hypot(re, im) / (double)n;
}

static double pcm_rms(const int16_t *pcm, size_t n)
{
	double acc = 0.0;

	for (size_t i = 0; i < n; i++) {
		double x = (double)pcm[i] / 32768.0;

		acc += x * x;
	}
	return n ? sqrt(acc / (double)n) : 0.0;
}

static double pcm_mean_abs(const int16_t *pcm, size_t n)
{
	double acc = 0.0;

	for (size_t i = 0; i < n; i++)
		acc += fabs((double)pcm[i]) / 32768.0;
	return n ? (acc / (double)n) : 0.0;
}

static uint32_t g_rng = 0x12345678u;

static float rand_sym(void)
{
	uint32_t x = g_rng;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	g_rng = x;
	return (float)(x & 0xffffu) * (1.0f / 32768.0f) - 1.0f;
}

/* Stream-generate and demodulate N_OUT audio samples in chunks so RAM stays tiny even at 320 Msps. */
static size_t synth_and_demod(struct audio_demod *d, double fs_hz, double duration_s,
			      void (*gen_fn)(double t, void *ctx, float *out_i, float *out_q),
			      void *ctx, int use_words, int16_t *out_pcm, size_t out_cap)
{
	const size_t blk = 4096u;
	float *cf = malloc(blk * 2u * sizeof(float));
	uint32_t *words = use_words ? malloc(blk * sizeof(uint32_t)) : NULL;

	assert(cf != NULL);
	if (use_words)
		assert(words != NULL);

	size_t total_in = (size_t)llround(fs_hz * duration_s);
	size_t produced = 0u;

	for (size_t base = 0; base < total_in && produced < out_cap; base += blk) {
		size_t take = total_in - base;

		if (take > blk)
			take = blk;
		for (size_t k = 0; k < take; k++) {
			double t = (double)(base + k) / fs_hz;
			float si = 0.0f, sq = 0.0f;

			gen_fn(t, ctx, &si, &sq);
			if (use_words) {
				int ii = (int)lrintf(si * (float)MT7996_IQ_MAX);
				int qq = (int)lrintf(sq * (float)MT7996_IQ_MAX);

				if (ii > MT7996_IQ_MAX) ii = MT7996_IQ_MAX;
				else if (ii < MT7996_IQ_MIN) ii = MT7996_IQ_MIN;
				if (qq > MT7996_IQ_MAX) qq = MT7996_IQ_MAX;
				else if (qq < MT7996_IQ_MIN) qq = MT7996_IQ_MIN;
				words[k] = MT7996_IQ_WORD(ii, qq);
			} else {
				cf[2u * k] = si;
				cf[2u * k + 1u] = sq;
			}
		}
		size_t got = use_words
			? audio_demod_process_words(d, words, take, out_pcm + produced, out_cap - produced)
			: audio_demod_process_cf32(d, cf, take, out_pcm + produced, out_cap - produced);
		produced += got;
	}
	free(words);
	free(cf);
	return produced;
}

/* ---- Generators ---- */

struct am_ctx {
	double f_off;
	double f_mod;
	double amp;
	double mod_idx;
};

static void gen_am(double t, void *arg, float *oi, float *oq)
{
	const struct am_ctx *c = arg;
	double env = c->amp * (1.0 + c->mod_idx * cos(TWO_PI * c->f_mod * t));
	double ph = TWO_PI * c->f_off * t;

	*oi = (float)(env * cos(ph));
	*oq = (float)(env * sin(ph));
}

struct fm_ctx {
	double f_off;
	double f_mod;
	double dev_hz;
	double amp;
};

static void gen_fm(double t, void *arg, float *oi, float *oq)
{
	const struct fm_ctx *c = arg;
	double beta = c->dev_hz / c->f_mod;
	double ph = TWO_PI * c->f_off * t + beta * sin(TWO_PI * c->f_mod * t);

	*oi = (float)(c->amp * cos(ph));
	*oq = (float)(c->amp * sin(ph));
}

struct tone_ctx {
	double f_hz;
	double amp;
};

static void gen_complex_tone(double t, void *arg, float *oi, float *oq)
{
	const struct tone_ctx *c = arg;
	double ph = TWO_PI * c->f_hz * t;

	*oi = (float)(c->amp * cos(ph));
	*oq = (float)(c->amp * sin(ph));
}

struct pulse_ctx {
	double f_off;
	double pri_s;
	double pw_s;
	double pulse_amp;
	double noise_amp;
};

static void gen_pulse(double t, void *arg, float *oi, float *oq)
{
	const struct pulse_ctx *c = arg;
	double ni = c->noise_amp * rand_sym();
	double nq = c->noise_amp * rand_sym();
	double in_pri = fmod(t, c->pri_s);

	if (c->pulse_amp > 0.0 && in_pri < c->pw_s) {
		double ph = TWO_PI * c->f_off * t;

		ni += c->pulse_amp * cos(ph);
		nq += c->pulse_amp * sin(ph);
	}
	*oi = (float)ni;
	*oq = (float)nq;
}

/* ---- Tests ---- */

static void test_am_recovery(void)
{
	struct audio_demod *d = audio_demod_new();

	assert(d != NULL);
	/* Test at 20 Msps with packed MT7996 14-bit words and +3.2 MHz offset. */
	double fs = 20e6;
	double f_off = 3.2e6;
	struct audio_params p = {
		.mode = AUDIO_MODE_AM,
		.bw_hz = 10000.0,
		.squelch_db = -100.0f,
		.agc = 1,
		.deemph_us = 0,
		.gain = 1.0f,
	};
	assert(audio_demod_configure(d, fs, f_off, &p) == 0);

	int16_t pcm[4096];
	struct am_ctx ctx = { .f_off = f_off, .f_mod = 1000.0, .amp = 0.25, .mod_idx = 0.6 };
	size_t n = synth_and_demod(d, fs, 0.08, gen_am, &ctx, 1, pcm, 4096);

	assert(n >= 3200u);
	/* Skip initial 20 ms filter/AGC/DC-blocker settling. */
	const int16_t *steady = pcm + 960;
	size_t sn = n - 960u;
	double m_1k = tone_mag(steady, sn, 1000.0, AUDIO_SAMPLE_RATE);
	double m_off1 = tone_mag(steady, sn, 400.0, AUDIO_SAMPLE_RATE);
	double m_off2 = tone_mag(steady, sn, 2600.0, AUDIO_SAMPLE_RATE);
	double snr_db = 20.0 * log10(m_1k / (fmax(m_off1, m_off2) + 1e-9));

	printf("[PASS] AM 1 kHz recovery @ 20 Msps (words): mag=%.3f snr=%.1f dB\n", m_1k, snr_db);
	assert(m_1k > 0.15);
	assert(snr_db > 25.0);
	audio_demod_free(d);
}

static void test_nbfm_and_deemph(void)
{
	struct audio_demod *d = audio_demod_new();

	assert(d != NULL);
	double fs = 20e6;
	double f_off = -2.4e6;
	struct audio_params p = {
		.mode = AUDIO_MODE_NBFM,
		.bw_hz = 12500.0,
		.squelch_db = -100.0f,
		.agc = 0,
		.deemph_us = 0,
		.gain = 0.8f,
	};
	assert(audio_demod_configure(d, fs, f_off, &p) == 0);

	int16_t pcm[4096];
	struct fm_ctx ctx = { .f_off = f_off, .f_mod = 1000.0, .dev_hz = 4000.0, .amp = 0.30 };
	size_t n = synth_and_demod(d, fs, 0.08, gen_fm, &ctx, 0, pcm, 4096);

	assert(n >= 3200u);
	const int16_t *steady = pcm + 960;
	size_t sn = n - 960u;
	double m_1k = tone_mag(steady, sn, 1000.0, AUDIO_SAMPLE_RATE);
	double m_sp = tone_mag(steady, sn, 2700.0, AUDIO_SAMPLE_RATE);
	double snr_db = 20.0 * log10(m_1k / (m_sp + 1e-9));

	printf("[PASS] NBFM 1 kHz recovery @ 20 Msps: mag=%.3f snr=%.1f dB\n", m_1k, snr_db);
	assert(m_1k > 0.25);
	assert(snr_db > 25.0);

	/* Verify 75 us de-emphasis attenuates 3 kHz tone relative to 0 us. */
	p.deemph_us = 75;
	assert(audio_demod_configure(d, fs, f_off, &p) == 0);
	audio_demod_reset(d);
	ctx.f_mod = 3000.0;
	size_t n_de = synth_and_demod(d, fs, 0.08, gen_fm, &ctx, 0, pcm, 4096);
	double m_3k_de = tone_mag(pcm + 960, n_de - 960u, 3000.0, AUDIO_SAMPLE_RATE);

	p.deemph_us = 0;
	assert(audio_demod_configure(d, fs, f_off, &p) == 0);
	audio_demod_reset(d);
	size_t n_flat = synth_and_demod(d, fs, 0.08, gen_fm, &ctx, 0, pcm, 4096);
	double m_3k_flat = tone_mag(pcm + 960, n_flat - 960u, 3000.0, AUDIO_SAMPLE_RATE);
	double att_db = 20.0 * log10((m_3k_flat + 1e-9) / (m_3k_de + 1e-9));

	printf("[PASS] NBFM 75us de-emphasis @ 3 kHz: atten=%.1f dB\n", att_db);
	assert(att_db > 3.5 && att_db < 10.0);
	audio_demod_free(d);
}

static void test_wbfm_recovery(void)
{
	struct audio_demod *d = audio_demod_new();

	assert(d != NULL);
	double fs = 40e6;
	double f_off = 5.5e6;
	struct audio_params p = {
		.mode = AUDIO_MODE_WBFM,
		.bw_hz = 180000.0,
		.squelch_db = -100.0f,
		.agc = 0,
		.deemph_us = 75,
		.gain = 0.8f,
	};
	assert(audio_demod_configure(d, fs, f_off, &p) == 0);

	int16_t pcm[4096];
	struct fm_ctx ctx = { .f_off = f_off, .f_mod = 1000.0, .dev_hz = 60000.0, .amp = 0.35 };
	size_t n = synth_and_demod(d, fs, 0.06, gen_fm, &ctx, 0, pcm, 4096);

	assert(n >= 2400u);
	const int16_t *steady = pcm + 600;
	size_t sn = n - 600u;
	double m_1k = tone_mag(steady, sn, 1000.0, AUDIO_SAMPLE_RATE);
	double m_off = tone_mag(steady, sn, 3100.0, AUDIO_SAMPLE_RATE);
	double snr_db = 20.0 * log10(m_1k / (m_off + 1e-9));

	printf("[PASS] WBFM 1 kHz recovery @ 40 Msps: mag=%.3f snr=%.1f dB\n", m_1k, snr_db);
	assert(m_1k > 0.25);
	assert(snr_db > 25.0);
	audio_demod_free(d);
}

static void test_ssb_selectivity(void)
{
	struct audio_demod *d = audio_demod_new();

	assert(d != NULL);
	double fs = 20e6;
	double f_off = 1.8e6;
	struct audio_params p = {
		.mode = AUDIO_MODE_USB,
		.bw_hz = 2800.0,
		.squelch_db = -120.0f,
		.agc = 0,
		.deemph_us = 0,
		.gain = 1.0f,
	};
	int16_t pcm[4096];

	/* +1000 Hz tone: USB passes, LSB rejects */
	struct tone_ctx usb_sig = { .f_hz = f_off + 1000.0, .amp = 0.4 };

	p.mode = AUDIO_MODE_USB;
	assert(audio_demod_configure(d, fs, f_off, &p) == 0);
	size_t n1 = synth_and_demod(d, fs, 0.08, gen_complex_tone, &usb_sig, 0, pcm, 4096);
	double usb_want = tone_mag(pcm + 960, n1 - 960u, 1000.0, AUDIO_SAMPLE_RATE);

	p.mode = AUDIO_MODE_LSB;
	assert(audio_demod_configure(d, fs, f_off, &p) == 0);
	size_t n2 = synth_and_demod(d, fs, 0.08, gen_complex_tone, &usb_sig, 0, pcm, 4096);
	double lsb_rej = tone_mag(pcm + 960, n2 - 960u, 1000.0, AUDIO_SAMPLE_RATE);
	double rej_usb_db = 20.0 * log10((usb_want + 1e-9) / (lsb_rej + 1e-9));

	/* -1000 Hz tone: LSB passes, USB rejects */
	struct tone_ctx lsb_sig = { .f_hz = f_off - 1000.0, .amp = 0.4 };

	p.mode = AUDIO_MODE_LSB;
	assert(audio_demod_configure(d, fs, f_off, &p) == 0);
	size_t n3 = synth_and_demod(d, fs, 0.08, gen_complex_tone, &lsb_sig, 0, pcm, 4096);
	double lsb_want = tone_mag(pcm + 960, n3 - 960u, 1000.0, AUDIO_SAMPLE_RATE);

	p.mode = AUDIO_MODE_USB;
	assert(audio_demod_configure(d, fs, f_off, &p) == 0);
	size_t n4 = synth_and_demod(d, fs, 0.08, gen_complex_tone, &lsb_sig, 0, pcm, 4096);
	double usb_rej = tone_mag(pcm + 960, n4 - 960u, 1000.0, AUDIO_SAMPLE_RATE);
	double rej_lsb_db = 20.0 * log10((lsb_want + 1e-9) / (usb_rej + 1e-9));

	printf("[PASS] SSB Weaver selectivity: USB_rej=%.1f dB, LSB_rej=%.1f dB\n", rej_usb_db, rej_lsb_db);
	assert(usb_want > 0.25);
	assert(lsb_want > 0.25);
	assert(rej_usb_db > 35.0);
	assert(rej_lsb_db > 35.0);
	audio_demod_free(d);
}

static void test_cw_bfo_and_high_rates(void)
{
	struct audio_demod *d = audio_demod_new();

	assert(d != NULL);
	/* Test CW BFO 700 Hz recovery @ 80 Msps (and configure check @ 160 / 320 Msps). */
	double fs = 80e6;
	double f_off = -11.0e6;
	struct audio_params p = {
		.mode = AUDIO_MODE_CW,
		.bw_hz = 500.0,
		.squelch_db = -100.0f,
		.agc = 0,
		.deemph_us = 0,
		.gain = 1.0f,
	};
	assert(audio_demod_configure(d, fs, f_off, &p) == 0);

	int16_t pcm[4096];
	struct tone_ctx cw_sig = { .f_hz = f_off, .amp = 0.4 };
	size_t n = synth_and_demod(d, fs, 0.05, gen_complex_tone, &cw_sig, 0, pcm, 4096);

	assert(n >= 2000u);
	double m_700 = tone_mag(pcm + 600, n - 600u, 700.0, AUDIO_SAMPLE_RATE);
	double m_other = tone_mag(pcm + 600, n - 600u, 1500.0, AUDIO_SAMPLE_RATE);
	double snr_db = 20.0 * log10(m_700 / (m_other + 1e-9));

	printf("[PASS] CW 700 Hz BFO @ 80 Msps: mag=%.3f snr=%.1f dB\n", m_700, snr_db);
	assert(m_700 > 0.25);
	assert(snr_db > 25.0);

	/* Also verify 160 Msps and 320 Msps decimation pipelines produce clean audio samples. */
	const double hi_rates[2] = { 160e6, 320e6 };

	for (int r = 0; r < 2; r++) {
		double rfs = hi_rates[r];
		double roff = 0.15 * rfs;

		assert(audio_demod_configure(d, rfs, roff, &p) == 0);
		struct tone_ctx sig = { .f_hz = roff, .amp = 0.4 };
		size_t got = synth_and_demod(d, rfs, 0.015, gen_complex_tone, &sig, 0, pcm, 4096);

		assert(got >= 600u);
		double rms = pcm_rms(pcm + 200, got - 200u);

		printf("[PASS] CW @ %.0f Msps: samples=%zu rms=%.3f\n", rfs * 1e-6, got, rms);
		assert(rms > 0.10);
	}
	audio_demod_free(d);
}

static void test_sonifier_pulse_detection(void)
{
	struct audio_demod *d = audio_demod_new();

	assert(d != NULL);
	double fs = 20e6;
	double f_off = 1.0e6;
	struct audio_params p = {
		.mode = AUDIO_MODE_SONIFY,
		.bw_hz = 25000.0,
		.squelch_db = -120.0f,
		.agc = 0,
		.deemph_us = 0,
		.gain = 1.0f,
	};
	assert(audio_demod_configure(d, fs, f_off, &p) == 0);

	int16_t pcm[4096];
	/* 1) Pure low noise baseline (no RF pulses) */
	struct pulse_ctx quiet = { .f_off = f_off, .pri_s = 0.010, .pw_s = 0.0, .pulse_amp = 0.0, .noise_amp = 0.004 };
	size_t nq = synth_and_demod(d, fs, 0.05, gen_pulse, &quiet, 0, pcm, 4096);
	double rms_quiet = pcm_rms(pcm + 480, nq - 480u);

	/* 2) 50 us RF radar pulses at 100 Hz PRI (10 ms) */
	struct pulse_ctx pulsed = { .f_off = f_off, .pri_s = 0.010, .pw_s = 0.00005, .pulse_amp = 0.35, .noise_amp = 0.004 };
	size_t np = synth_and_demod(d, fs, 0.05, gen_pulse, &pulsed, 0, pcm, 4096);
	double rms_pulsed = pcm_rms(pcm + 240, np - 240u);

	printf("[PASS] RF Sonifier: quiet_rms=%.4f pulsed_rms=%.4f ratio=%.1fx\n",
	       rms_quiet, rms_pulsed, rms_pulsed / (rms_quiet + 1e-9));
	assert(rms_pulsed > 0.15);
	assert(rms_pulsed > rms_quiet * 5.0);
	audio_demod_free(d);
}

static void test_squelch_gating(void)
{
	struct audio_demod *d = audio_demod_new();

	assert(d != NULL);
	double fs = 20e6;
	double f_off = 0.0;
	struct audio_params p = {
		.mode = AUDIO_MODE_CW,
		.bw_hz = 1000.0,
		.squelch_db = -35.0f,
		.agc = 0,
		.deemph_us = 0,
		.gain = 1.0f,
	};
	assert(audio_demod_configure(d, fs, f_off, &p) == 0);

	int16_t pcm[4096];
	/* Weak noise (-60 dBFS) below -35 dB squelch -> must stay closed & mute to zero */
	struct pulse_ctx weak = { .f_off = 0.0, .pri_s = 1.0, .pw_s = 0.0, .pulse_amp = 0.0, .noise_amp = 0.002 };
	size_t nw = synth_and_demod(d, fs, 0.04, gen_pulse, &weak, 0, pcm, 4096);
	struct audio_telemetry t_closed;

	audio_demod_telemetry(d, &t_closed);
	double tail_abs = pcm_mean_abs(pcm + nw - 480u, 480u);

	assert(t_closed.squelch_open == 0);
	assert(tail_abs < 1e-4);

	/* Strong carrier (-8 dBFS) above -35 dB squelch -> must open cleanly */
	struct tone_ctx strong = { .f_hz = 0.0, .amp = 0.4 };
	size_t ns = synth_and_demod(d, fs, 0.04, gen_complex_tone, &strong, 0, pcm, 4096);
	struct audio_telemetry t_open;

	audio_demod_telemetry(d, &t_open);
	double open_rms = pcm_rms(pcm + ns - 480u, 480u);

	printf("[PASS] Squelch gating: closed_rssi=%.1f (tail=%.5f), open_rssi=%.1f (rms=%.3f)\n",
	       t_closed.rssi_db, tail_abs, t_open.rssi_db, open_rms);
	assert(t_open.squelch_open == 1);
	assert(t_open.rssi_db > -20.0f);
	assert(open_rms > 0.20);
	audio_demod_free(d);
}

static void test_validation_and_snapshot_bridge(void)
{
	struct audio_demod *d = audio_demod_new();

	assert(d != NULL);
	struct audio_params good = {
		.mode = AUDIO_MODE_NBFM,
		.bw_hz = 12500.0,
		.squelch_db = -80.0f,
		.agc = 1,
		.deemph_us = 75,
		.gain = 1.0f,
	};
	assert(audio_demod_configure(d, 160e6, -11e6, &good) == 0);

	/* OOB Nyquist offset & invalid parameters must all return -1 */
	assert(audio_demod_configure(d, 160e6, 80e6, &good) == -1);
	assert(audio_demod_configure(d, 160e6, -80e6, &good) == -1);
	assert(audio_demod_configure(d, 160e6, NAN, &good) == -1);
	assert(audio_demod_configure(d, 160e6, INFINITY, &good) == -1);
	assert(audio_demod_configure(d, 10000.0, 0.0, &good) == -1);

	struct audio_params bad = good;

	bad.mode = (enum audio_mode)99;
	assert(audio_demod_configure(d, 160e6, 0.0, &bad) == -1);
	bad = good; bad.bw_hz = 0.0;
	assert(audio_demod_configure(d, 160e6, 0.0, &bad) == -1);
	bad = good; bad.bw_hz = 500000.0;
	assert(audio_demod_configure(d, 160e6, 0.0, &bad) == -1);
	bad = good; bad.deemph_us = 60;
	assert(audio_demod_configure(d, 160e6, 0.0, &bad) == -1);
	bad = good; bad.gain = -0.5f;
	assert(audio_demod_configure(d, 160e6, 0.0, &bad) == -1);
	bad = good; bad.squelch_db = NAN;
	assert(audio_demod_configure(d, 160e6, 0.0, &bad) == -1);

	/* Band lookup bounds */
	assert(audio_freq_band(2437.0) == 0);
	assert(audio_freq_band(5745.0) == 1);
	assert(audio_freq_band(6185.0) == 2);
	assert(audio_freq_band(100.0) == -1);
	assert(audio_freq_band(3500.0) == -1);
	assert(audio_freq_band(9000.0) == -1);
	assert(audio_freq_band(NAN) == -1);

	/* Snapshot ingestion + 20 ms frame rendering (ICAP0 2048-word burst) */
	uint32_t snap[2048];
	double fs = 160e6;
	double off = -11e6;

	for (uint32_t i = 0; i < 2048; i++) {
		double ph = TWO_PI * off * ((double)i / fs);
		int ii = (int)lrintf(2500.0 * cos(ph));
		int qq = (int)lrintf(2500.0 * sin(ph));

		snap[i] = MT7996_IQ_WORD(ii, qq);
	}
	good.mode = AUDIO_MODE_CW;
	good.bw_hz = 500.0;
	assert(audio_demod_configure(d, fs, off, &good) == 0);
	audio_demod_ingest_snapshot(d, snap, 2048, fs, off);

	struct audio_telemetry tel;

	audio_demod_telemetry(d, &tel);
	assert(tel.squelch_open == 1);
	assert(tel.rssi_db > -25.0f);

	int16_t frame[AUDIO_FRAME_SAMPLES];
	size_t got = audio_demod_render_frame(d, frame, AUDIO_FRAME_SAMPLES);

	assert(got == AUDIO_FRAME_SAMPLES);
	double m_700 = tone_mag(frame + 240, AUDIO_FRAME_SAMPLES - 240u, 700.0, AUDIO_SAMPLE_RATE);

	printf("[PASS] Validation + ICAP0 snapshot bridge: rssi=%.1f dBFS, cw700=%.3f\n",
	       tel.rssi_db, m_700);
	assert(m_700 > 0.15);
	audio_demod_free(d);
}

int main(void)
{
	test_am_recovery();
	test_nbfm_and_deemph();
	test_wbfm_recovery();
	test_ssb_selectivity();
	test_cw_bfo_and_high_rates();
	test_sonifier_pulse_detection();
	test_squelch_gating();
	test_validation_and_snapshot_bridge();
	printf("ALL audio_demod_check TESTS PASSED\n");
	return 0;
}
