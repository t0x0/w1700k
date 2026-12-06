// SPDX-License-Identifier: MIT
/*
 * Lightweight narrowband waterfall audio demodulator & RF sonifier (T2-03).
 *
 * Zero external dependencies; reuses services/common/src/ddc_taps.h for
 * 47-tap (-63.6 dB) half-band decimation and MT7996 14-bit IQ unpacking.
 */
#define _GNU_SOURCE
#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "audio_demod.h"
#include "ddc_taps.h"
#include "hw/mt7996/iq_format.h"
#include "spectrum.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define AUDIO_TWO_PI       (2.0 * M_PI)
#define AUDIO_HB_RING      32u
#define AUDIO_HB_MASK      (AUDIO_HB_RING - 1u)
#define AUDIO_IF_FIR_TAPS  31u
#define AUDIO_IF_FIR_RING  32u
#define AUDIO_IF_FIR_MASK  (AUDIO_IF_FIR_RING - 1u)
#define AUDIO_CH_FIR_TAPS  127u
#define AUDIO_CH_FIR_RING  128u
#define AUDIO_CH_FIR_MASK  (AUDIO_CH_FIR_RING - 1u)
#define AUDIO_LP_FIR_TAPS  31u
#define AUDIO_LP_FIR_RING  32u
#define AUDIO_LP_FIR_MASK  (AUDIO_LP_FIR_RING - 1u)
#define AUDIO_PCM_Q_CAP    2048u
#define AUDIO_PCM_Q_MASK   (AUDIO_PCM_Q_CAP - 1u)

struct audio_hb {
	float ev_i[AUDIO_HB_RING];
	float ev_q[AUDIO_HB_RING];
	float od_i[AUDIO_HB_RING];
	float od_q[AUDIO_HB_RING];
	float hold_i;
	float hold_q;
	uint32_t pos;
	int have_even;
};

struct audio_demod {
	int configured;
	double fs_in;
	double offset_hz;
	struct audio_params p;

	/* Stage 1: Input NCO (phase-continuous complex down-conversion) */
	double nco_phase;
	double nco_omega;
	float nco_osc_i;
	float nco_osc_q;
	float nco_step_i;
	float nco_step_q;
	uint32_t nco_renorm;

	/* Stage 2: 3rd-order unsigned-wrap CIC decimator (R_cic) */
	uint32_t r_cic;
	uint32_t cic_cnt;
	float cic_scale;
	uint64_t cic_int_i[3];
	uint64_t cic_int_q[3];
	uint64_t cic_comb_i[3];
	uint64_t cic_comb_q[3];

	/* Stage 3: 47-tap Half-Band FIR (/2 -> ~200 kHz IF) */
	int use_hb;
	struct audio_hb hb;
	double fs_if;

	/* Stage 4a: WBFM IF complex LPF (optional when bw < 160 kHz) + discriminator */
	int wbfm_use_lpf;
	float wbfm_lpf_taps[AUDIO_IF_FIR_TAPS];
	float wbfm_lpf_i[AUDIO_IF_FIR_RING];
	float wbfm_lpf_q[AUDIO_IF_FIR_RING];
	uint32_t wbfm_lpf_pos;
	float fm_prev_i;
	float fm_prev_q;
	int fm_has_prev;

	/* Stage 4b: IF anti-alias FIR + fractional linear resampler (fs_if -> 48 kHz) */
	float if_taps[AUDIO_IF_FIR_TAPS];
	float if_ring_i[AUDIO_IF_FIR_RING];
	float if_ring_q[AUDIO_IF_FIR_RING];
	uint32_t if_pos;
	double resamp_step;
	double resamp_pos;
	float resamp_prev_i;
	float resamp_prev_q;
	int resamp_has_prev;

	/* Stage 5: 48 kHz narrowband channel FIR + Weaver / BFO oscillator */
	uint32_t ch_taps_n;
	float ch_taps[AUDIO_CH_FIR_TAPS];
	float ch_ring_i[AUDIO_CH_FIR_RING];
	float ch_ring_q[AUDIO_CH_FIR_RING];
	uint32_t ch_pos;

	/* Weaver / BFO oscillator @ 48 kHz */
	double lo2_phase;
	double lo2_omega;
	float lo2_osc_i;
	float lo2_osc_q;
	float lo2_step_i;
	float lo2_step_q;
	uint32_t lo2_renorm;

	/* Post-demod audio LPF (for NBFM hiss removal) */
	int use_audio_lpf;
	float lp_taps[AUDIO_LP_FIR_TAPS];
	float lp_ring[AUDIO_LP_FIR_RING];
	uint32_t lp_pos;

	/* AM DC blocker */
	float dc_prev_in;
	float dc_prev_out;

	/* FM de-emphasis (0 / 50 / 75 us) */
	float deemph_alpha;
	float deemph_state;

	/* RF Sonifier (peak-stretched pulse detector @ fs_if + pitched synth @ 48 kHz) */
	float son_peak;
	float son_floor;
	float son_decay_if;
	int son_floor_init;
	double son_phase;

	/* RSSI, smooth squelch & AGC */
	float pwr_ema;
	float rssi_db;
	int squelch_open;
	float sq_gain;
	float agc_env;

	/* Snapshot bridge state for one-shot ICAP0 windows */
	float snap_env;
	float snap_floor;
	float snap_fm_hz;
	float snap_pulse;
	int snap_have;
	double snap_bfo_phase;
	double snap_mod_phase;
	uint32_t snap_rng;

	/* Direct-decimated staging queue */
	int16_t pcm_q[AUDIO_PCM_Q_CAP];
	uint32_t pcm_q_head;
	uint32_t pcm_q_tail;
	uint32_t pcm_q_len;

	uint64_t samples_out;
};

/* ---- Mode & Parameter Helpers ---------------------------------------------------------------- */

const char *audio_mode_name(enum audio_mode mode)
{
	switch (mode) {
	case AUDIO_MODE_AM:     return "am";
	case AUDIO_MODE_NBFM:   return "nbfm";
	case AUDIO_MODE_WBFM:   return "wbfm";
	case AUDIO_MODE_USB:    return "usb";
	case AUDIO_MODE_LSB:    return "lsb";
	case AUDIO_MODE_CW:     return "cw";
	case AUDIO_MODE_SONIFY: return "sonify";
	default:                return "nbfm";
	}
}

int audio_mode_parse(const char *name, enum audio_mode *out)
{
	if (!name || !out)
		return -1;
	if (!strcmp(name, "am")) {
		*out = AUDIO_MODE_AM;
		return 0;
	}
	if (!strcmp(name, "nbfm")) {
		*out = AUDIO_MODE_NBFM;
		return 0;
	}
	if (!strcmp(name, "wbfm")) {
		*out = AUDIO_MODE_WBFM;
		return 0;
	}
	if (!strcmp(name, "usb")) {
		*out = AUDIO_MODE_USB;
		return 0;
	}
	if (!strcmp(name, "lsb")) {
		*out = AUDIO_MODE_LSB;
		return 0;
	}
	if (!strcmp(name, "cw")) {
		*out = AUDIO_MODE_CW;
		return 0;
	}
	if (!strcmp(name, "sonify")) {
		*out = AUDIO_MODE_SONIFY;
		return 0;
	}
	return -1;
}

double audio_mode_default_bw(enum audio_mode mode)
{
	switch (mode) {
	case AUDIO_MODE_AM:     return 10000.0;
	case AUDIO_MODE_NBFM:   return 12500.0;
	case AUDIO_MODE_WBFM:   return 180000.0;
	case AUDIO_MODE_USB:    return 2800.0;
	case AUDIO_MODE_LSB:    return 2800.0;
	case AUDIO_MODE_CW:     return 500.0;
	case AUDIO_MODE_SONIFY: return 20000.0;
	default:                return 12500.0;
	}
}

double audio_bw_clamp(enum audio_mode mode, double bw_hz)
{
	double lo = 1000.0, hi = 24000.0;

	switch (mode) {
	case AUDIO_MODE_AM:     lo = 1000.0;  hi = 24000.0;  break;
	case AUDIO_MODE_NBFM:   lo = 3000.0;  hi = 30000.0;  break;
	case AUDIO_MODE_WBFM:   lo = 40000.0; hi = 200000.0; break;
	case AUDIO_MODE_USB:
	case AUDIO_MODE_LSB:    lo = 500.0;   hi = 12000.0;  break;
	case AUDIO_MODE_CW:     lo = 100.0;   hi = 4000.0;   break;
	case AUDIO_MODE_SONIFY: lo = 1000.0;  hi = 200000.0; break;
	default:                break;
	}
	if (!isfinite(bw_hz) || bw_hz < lo)
		return lo;
	if (bw_hz > hi)
		return hi;
	return bw_hz;
}

int audio_freq_band(double freq_mhz)
{
	if (!isfinite(freq_mhz))
		return -1;
	for (uint32_t b = 0; b < SPEC_NUM_BANDS; b++) {
		const struct spec_band_plan *pl = spec_band_plan(b);

		if (pl && freq_mhz >= pl->start_mhz && freq_mhz <= pl->stop_mhz)
			return (int)b;
	}
	return -1;
}

int audio_offset_valid(double offset_hz, double fs_hz)
{
	if (!isfinite(offset_hz) || !isfinite(fs_hz) || fs_hz < AUDIO_MIN_FS_HZ)
		return 0;
	return fabs(offset_hz) <= 0.495 * fs_hz;
}

/* ---- Filter Design Helpers ------------------------------------------------------------------- */

static void design_lowpass_hamming(float *taps, uint32_t n_taps, double fc_hz, double fs_hz)
{
	if (!taps || n_taps == 0u)
		return;
	double fc = fc_hz / fs_hz;

	if (fc < 0.0005)
		fc = 0.0005;
	if (fc > 0.48)
		fc = 0.48;
	double mid = 0.5 * (double)(n_taps - 1u);
	double sum = 0.0;

	for (uint32_t i = 0; i < n_taps; i++) {
		double x = (double)i - mid;
		double sinc = (fabs(x) < 1e-12)
			? (2.0 * fc)
			: (sin(AUDIO_TWO_PI * fc * x) / (M_PI * x));
		double win = (n_taps > 1u)
			? (0.54 - 0.46 * cos(AUDIO_TWO_PI * (double)i / (double)(n_taps - 1u)))
			: 1.0;
		double v = sinc * win;

		taps[i] = (float)v;
		sum += v;
	}
	if (fabs(sum) > 1e-12) {
		float inv = (float)(1.0 / sum);

		for (uint32_t i = 0; i < n_taps; i++)
			taps[i] *= inv;
	}
}

static inline int16_t clamp_pcm(float v)
{
	if (!isfinite(v))
		return 0;
	/* Gentle soft knee near full scale to avoid harsh digital wrap/clipping. */
	if (v > 0.9999f)
		v = 0.9999f;
	else if (v < -0.9999f)
		v = -0.9999f;
	long s = lroundf(v * 32767.0f);

	if (s > 32767)
		return 32767;
	if (s < -32768)
		return -32768;
	return (int16_t)s;
}

static inline uint32_t xorshift32(uint32_t *s)
{
	uint32_t x = *s;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*s = x;
	return x;
}

static inline void pcm_q_push(struct audio_demod *d, int16_t sample)
{
	if (d->pcm_q_len >= AUDIO_PCM_Q_CAP) {
		d->pcm_q_head = (d->pcm_q_head + 1u) & AUDIO_PCM_Q_MASK;
		d->pcm_q_len--;
	}
	d->pcm_q[d->pcm_q_tail] = sample;
	d->pcm_q_tail = (d->pcm_q_tail + 1u) & AUDIO_PCM_Q_MASK;
	d->pcm_q_len++;
}

static inline int pcm_q_pop(struct audio_demod *d, int16_t *out)
{
	if (d->pcm_q_len == 0u)
		return 0;
	*out = d->pcm_q[d->pcm_q_head];
	d->pcm_q_head = (d->pcm_q_head + 1u) & AUDIO_PCM_Q_MASK;
	d->pcm_q_len--;
	return 1;
}

/* ---- Lifecycle & Configuration --------------------------------------------------------------- */

struct audio_demod *audio_demod_new(void)
{
	struct audio_demod *d = calloc(1, sizeof(*d));

	if (!d)
		return NULL;
	d->rssi_db = SPEC_MIN_DB;
	d->snap_rng = 0x31415927u;
	d->nco_osc_i = 1.0f;
	d->lo2_osc_i = 1.0f;

	struct audio_params def = {
		.mode = AUDIO_MODE_NBFM,
		.bw_hz = 12500.0,
		.squelch_db = -95.0f,
		.agc = 1,
		.deemph_us = 75,
		.gain = 1.0f,
	};
	audio_demod_configure(d, 160e6, 0.0, &def);
	return d;
}

void audio_demod_free(struct audio_demod *d)
{
	free(d);
}

void audio_demod_reset(struct audio_demod *d)
{
	if (!d)
		return;
	d->nco_phase = 0.0;
	d->nco_osc_i = 1.0f;
	d->nco_osc_q = 0.0f;
	d->nco_renorm = 0u;

	d->cic_cnt = 0u;
	memset(d->cic_int_i, 0, sizeof(d->cic_int_i));
	memset(d->cic_int_q, 0, sizeof(d->cic_int_q));
	memset(d->cic_comb_i, 0, sizeof(d->cic_comb_i));
	memset(d->cic_comb_q, 0, sizeof(d->cic_comb_q));

	memset(&d->hb, 0, sizeof(d->hb));
	memset(d->wbfm_lpf_i, 0, sizeof(d->wbfm_lpf_i));
	memset(d->wbfm_lpf_q, 0, sizeof(d->wbfm_lpf_q));
	d->wbfm_lpf_pos = 0u;
	d->fm_prev_i = 0.0f;
	d->fm_prev_q = 0.0f;
	d->fm_has_prev = 0;

	memset(d->if_ring_i, 0, sizeof(d->if_ring_i));
	memset(d->if_ring_q, 0, sizeof(d->if_ring_q));
	d->if_pos = 0u;
	d->resamp_pos = 0.0;
	d->resamp_prev_i = 0.0f;
	d->resamp_prev_q = 0.0f;
	d->resamp_has_prev = 0;

	memset(d->ch_ring_i, 0, sizeof(d->ch_ring_i));
	memset(d->ch_ring_q, 0, sizeof(d->ch_ring_q));
	d->ch_pos = 0u;

	d->lo2_phase = 0.0;
	d->lo2_osc_i = 1.0f;
	d->lo2_osc_q = 0.0f;
	d->lo2_renorm = 0u;

	memset(d->lp_ring, 0, sizeof(d->lp_ring));
	d->lp_pos = 0u;

	d->dc_prev_in = 0.0f;
	d->dc_prev_out = 0.0f;
	d->deemph_state = 0.0f;

	d->son_peak = 0.0f;
	d->son_floor = 0.0f;
	d->son_floor_init = 0;
	d->son_phase = 0.0;

	d->pwr_ema = 0.0f;
	d->rssi_db = SPEC_MIN_DB;
	d->squelch_open = (d->p.squelch_db <= -119.5f) ? 1 : 0;
	d->sq_gain = d->squelch_open ? 1.0f : 0.0f;
	d->agc_env = 0.1f;

	d->snap_env = 0.0f;
	d->snap_floor = 1e-4f;
	d->snap_fm_hz = 0.0f;
	d->snap_pulse = 0.0f;
	d->snap_have = 0;
	d->pcm_q_head = 0u;
	d->pcm_q_tail = 0u;
	d->pcm_q_len = 0u;
}

static void setup_filters(struct audio_demod *d)
{
	/* Decimation plan: CIC-3 + 47-tap HB (/2) -> ~200 kHz IF for >= 384 kHz inputs. */
	if (d->fs_in >= 384000.0) {
		uint32_t r = (uint32_t)floor(d->fs_in / 400000.0 + 1e-9);

		if (r < 1u)
			r = 1u;
		if (r > 4096u)
			r = 4096u;
		d->r_cic = r;
		d->use_hb = 1;
		d->fs_if = d->fs_in / (double)(2u * r);
	} else {
		d->r_cic = 1u;
		d->use_hb = 0;
		d->fs_if = d->fs_in;
	}
	double r_d = (double)d->r_cic;

	d->cic_scale = (float)(1.0 / (32768.0 * r_d * r_d * r_d));
	d->resamp_step = d->fs_if / (double)AUDIO_SAMPLE_RATE;

	/* Stage 4a/4b IF anti-alias filters at fs_if */
	if (d->p.mode == AUDIO_MODE_WBFM) {
		double wbfm_fc = 0.5 * d->p.bw_hz;

		d->wbfm_use_lpf = (wbfm_fc < 0.40 * d->fs_if);
		if (d->wbfm_use_lpf)
			design_lowpass_hamming(d->wbfm_lpf_taps, AUDIO_IF_FIR_TAPS, wbfm_fc, d->fs_if);
		/* Real audio anti-alias LPF before fs_if -> 48 kHz resampling */
		design_lowpass_hamming(d->if_taps, AUDIO_IF_FIR_TAPS, 15000.0, d->fs_if);
	} else {
		d->wbfm_use_lpf = 0;
		double aa_fc = 18000.0;

		if (aa_fc > 0.42 * d->fs_if)
			aa_fc = 0.42 * d->fs_if;
		design_lowpass_hamming(d->if_taps, AUDIO_IF_FIR_TAPS, aa_fc, d->fs_if);
	}

	/* Stage 5 narrowband 48 kHz channel selectivity FIR & Weaver/BFO oscillator */
	double bw = d->p.bw_hz;

	d->use_audio_lpf = 0;
	if (d->p.mode == AUDIO_MODE_USB || d->p.mode == AUDIO_MODE_LSB) {
		double f_low = (bw >= 1500.0) ? 150.0 : (0.1 * bw);
		double f_weaver = f_low + 0.5 * bw;

		d->ch_taps_n = AUDIO_CH_FIR_TAPS; /* 127 taps -> >50 dB opposite-sideband rejection */
		design_lowpass_hamming(d->ch_taps, d->ch_taps_n, 0.5 * bw, (double)AUDIO_SAMPLE_RATE);
		d->lo2_omega = AUDIO_TWO_PI * (f_weaver / (double)AUDIO_SAMPLE_RATE);
		if (d->p.mode == AUDIO_MODE_USB)
			d->lo2_omega = -d->lo2_omega; /* USB mixes down first, then back up */
	} else if (d->p.mode == AUDIO_MODE_CW) {
		d->ch_taps_n = 95u;
		design_lowpass_hamming(d->ch_taps, d->ch_taps_n, 0.5 * bw, (double)AUDIO_SAMPLE_RATE);
		d->lo2_omega = AUDIO_TWO_PI * (AUDIO_CW_BFO_HZ / (double)AUDIO_SAMPLE_RATE);
	} else if (d->p.mode == AUDIO_MODE_AM) {
		d->ch_taps_n = 63u;
		design_lowpass_hamming(d->ch_taps, d->ch_taps_n, 0.5 * bw, (double)AUDIO_SAMPLE_RATE);
		d->lo2_omega = 0.0;
	} else if (d->p.mode == AUDIO_MODE_NBFM) {
		d->ch_taps_n = 63u;
		design_lowpass_hamming(d->ch_taps, d->ch_taps_n, 0.5 * bw, (double)AUDIO_SAMPLE_RATE);
		d->lo2_omega = 0.0;
		d->use_audio_lpf = 1;
		double af_fc = 0.35 * bw;

		if (af_fc < 3000.0)
			af_fc = 3000.0;
		if (af_fc > 12000.0)
			af_fc = 12000.0;
		design_lowpass_hamming(d->lp_taps, AUDIO_LP_FIR_TAPS, af_fc, (double)AUDIO_SAMPLE_RATE);
	} else {
		d->ch_taps_n = 31u;
		design_lowpass_hamming(d->ch_taps, d->ch_taps_n, 0.5 * bw, (double)AUDIO_SAMPLE_RATE);
		d->lo2_omega = 0.0;
	}
	d->lo2_step_i = (float)cos(d->lo2_omega);
	d->lo2_step_q = (float)sin(d->lo2_omega);

	/* Sonifier peak-stretcher decay: ~4 ms time constant at fs_if */
	d->son_decay_if = (float)exp(-1.0 / (0.004 * d->fs_if));

	/* De-emphasis 1-pole IIR at 48 kHz */
	if (d->p.deemph_us > 0) {
		double tau = (double)d->p.deemph_us * 1e-6;

		d->deemph_alpha = (float)(1.0 - exp(-1.0 / ((double)AUDIO_SAMPLE_RATE * tau)));
	} else {
		d->deemph_alpha = 1.0f;
	}
}

int audio_demod_configure(struct audio_demod *d, double fs_hz, double offset_hz,
			  const struct audio_params *params)
{
	if (!d || !params)
		return -1;
	if (!audio_offset_valid(offset_hz, fs_hz))
		return -1;
	if ((int)params->mode < 0 || params->mode >= AUDIO_MODE_COUNT)
		return -1;
	if (!isfinite(params->bw_hz) || params->bw_hz < AUDIO_MIN_BW_HZ || params->bw_hz > AUDIO_MAX_BW_HZ)
		return -1;
	if (!isfinite(params->squelch_db) ||
	    params->squelch_db < AUDIO_MIN_SQUELCH_DB || params->squelch_db > AUDIO_MAX_SQUELCH_DB)
		return -1;
	if (params->deemph_us != 0 && params->deemph_us != 50 && params->deemph_us != 75)
		return -1;
	if (!isfinite(params->gain) || params->gain < AUDIO_MIN_GAIN || params->gain > AUDIO_MAX_GAIN)
		return -1;

	double clamped_bw = audio_bw_clamp(params->mode, params->bw_hz);
	int structural = (!d->configured ||
			  fabs(d->fs_in - fs_hz) > 1.0 ||
			  d->p.mode != params->mode ||
			  fabs(d->p.bw_hz - clamped_bw) > 1.0);

	d->fs_in = fs_hz;
	d->offset_hz = offset_hz;
	d->p = *params;
	d->p.bw_hz = clamped_bw;
	d->p.agc = params->agc ? 1 : 0;

	/* Update NCO step without resetting phase so tuning clicks stay smooth. */
	d->nco_omega = -AUDIO_TWO_PI * (offset_hz / fs_hz);
	d->nco_step_i = (float)cos(d->nco_omega);
	d->nco_step_q = (float)sin(d->nco_omega);

	if (d->p.deemph_us > 0) {
		double tau = (double)d->p.deemph_us * 1e-6;

		d->deemph_alpha = (float)(1.0 - exp(-1.0 / ((double)AUDIO_SAMPLE_RATE * tau)));
	} else {
		d->deemph_alpha = 1.0f;
	}

	if (structural) {
		setup_filters(d);
		audio_demod_reset(d);
	}
	d->configured = 1;
	return 0;
}

/* ---- Core DSP Stages ------------------------------------------------------------------------- */

static inline int hb_push(struct audio_hb *hb, float in_i, float in_q, float *out_i, float *out_q)
{
	if (!hb->have_even) {
		hb->hold_i = in_i;
		hb->hold_q = in_q;
		hb->have_even = 1;
		return 0;
	}
	hb->have_even = 0;
	hb->pos = (hb->pos + 1u) & AUDIO_HB_MASK;
	hb->ev_i[hb->pos] = hb->hold_i;
	hb->ev_q[hb->pos] = hb->hold_q;
	hb->od_i[hb->pos] = in_i;
	hb->od_q[hb->pos] = in_q;

	const uint32_t s = DDC_HB_SHARP_SIDE;
	const uint32_t cidx = (hb->pos - (s - 1u)) & AUDIO_HB_MASK;
	float acc_i = 0.5f * hb->ev_i[cidx];
	float acc_q = 0.5f * hb->ev_q[cidx];

	for (uint32_t j = 0; j < s; j++) {
		float h = ddc_hb_sharp[j];
		uint32_t p_hi = (hb->pos - (s - 1u - j)) & AUDIO_HB_MASK;
		uint32_t p_lo = (hb->pos - (s + j)) & AUDIO_HB_MASK;

		acc_i += h * (hb->od_i[p_hi] + hb->od_i[p_lo]);
		acc_q += h * (hb->od_q[p_hi] + hb->od_q[p_lo]);
	}
	*out_i = acc_i;
	*out_q = acc_q;
	return 1;
}

static inline void update_rssi_and_squelch(struct audio_demod *d, float pwr, float alpha_pwr)
{
	d->pwr_ema += alpha_pwr * (pwr - d->pwr_ema);
	float db = (d->pwr_ema > 1e-12f) ? (10.0f * log10f(d->pwr_ema)) : SPEC_MIN_DB;

	if (db < SPEC_MIN_DB)
		db = SPEC_MIN_DB;
	else if (db > 0.0f)
		db = 0.0f;
	d->rssi_db = db;

	if (d->p.squelch_db <= -119.5f) {
		d->squelch_open = 1;
	} else if (d->squelch_open) {
		if (db < d->p.squelch_db - 1.5f)
			d->squelch_open = 0;
	} else {
		if (db >= d->p.squelch_db)
			d->squelch_open = 1;
	}
}

static int16_t finalize_audio_48k(struct audio_demod *d, float sample)
{
	/* Optional de-emphasis for FM modes */
	if ((d->p.mode == AUDIO_MODE_NBFM || d->p.mode == AUDIO_MODE_WBFM) && d->p.deemph_us > 0) {
		d->deemph_state += d->deemph_alpha * (sample - d->deemph_state);
		sample = d->deemph_state;
	}

	/* Optional audio LPF (NBFM) */
	if (d->use_audio_lpf) {
		d->lp_pos = (d->lp_pos + 1u) & AUDIO_LP_FIR_MASK;
		d->lp_ring[d->lp_pos] = sample;
		float acc = 0.0f;

		for (uint32_t k = 0; k < AUDIO_LP_FIR_TAPS; k++)
			acc += d->lp_taps[k] * d->lp_ring[(d->lp_pos - k) & AUDIO_LP_FIR_MASK];
		sample = acc;
	}

	/* Fast-attack, slow-decay AGC */
	if (d->p.agc && d->p.mode != AUDIO_MODE_SONIFY) {
		float mag = fabsf(sample);
		float rate = (mag > d->agc_env) ? 0.008f : 0.00006f;

		d->agc_env += rate * (mag - d->agc_env);
		float max_g = (d->p.mode == AUDIO_MODE_NBFM || d->p.mode == AUDIO_MODE_WBFM)
			? 6.0f : 120.0f;
		float g = 0.35f / (d->agc_env + 2e-3f);

		if (g > max_g)
			g = max_g;
		else if (g < 0.05f)
			g = 0.05f;
		sample *= g;
	}

	/* Smooth squelch attack (5 ms) / release (10 ms) ramp */
	if (d->squelch_open) {
		d->sq_gain += (1.0f / 240.0f);
		if (d->sq_gain > 1.0f)
			d->sq_gain = 1.0f;
	} else {
		d->sq_gain -= (1.0f / 480.0f);
		if (d->sq_gain < 0.0f)
			d->sq_gain = 0.0f;
	}

	sample *= d->p.gain * d->sq_gain;
	d->samples_out++;
	return clamp_pcm(sample);
}

static inline void advance_lo2(struct audio_demod *d)
{
	float ni = d->lo2_osc_i * d->lo2_step_i - d->lo2_osc_q * d->lo2_step_q;
	float nq = d->lo2_osc_i * d->lo2_step_q + d->lo2_osc_q * d->lo2_step_i;

	d->lo2_osc_i = ni;
	d->lo2_osc_q = nq;
	d->lo2_phase += d->lo2_omega;
	if (++d->lo2_renorm >= 256u) {
		d->lo2_renorm = 0u;
		d->lo2_phase = remainder(d->lo2_phase, AUDIO_TWO_PI);
		d->lo2_osc_i = (float)cos(d->lo2_phase);
		d->lo2_osc_q = (float)sin(d->lo2_phase);
	}
}

static int16_t demod_narrow_48k(struct audio_demod *d, float in_i, float in_q)
{
	float fi = in_i, fq = in_q;
	float lo_i = d->lo2_osc_i, lo_q = d->lo2_osc_q;

	/* Weaver SSB: pre-shift target sideband onto DC before symmetric real LPF. */
	if (d->p.mode == AUDIO_MODE_USB || d->p.mode == AUDIO_MODE_LSB) {
		float mi = fi * lo_i - fq * lo_q;
		float mq = fi * lo_q + fq * lo_i;

		fi = mi;
		fq = mq;
	}

	/* 48 kHz channel selectivity FIR */
	d->ch_pos = (d->ch_pos + 1u) & AUDIO_CH_FIR_MASK;
	d->ch_ring_i[d->ch_pos] = fi;
	d->ch_ring_q[d->ch_pos] = fq;

	float ci = 0.0f, cq = 0.0f;
	uint32_t nt = d->ch_taps_n;

	for (uint32_t k = 0; k < nt; k++) {
		float h = d->ch_taps[k];
		uint32_t idx = (d->ch_pos - k) & AUDIO_CH_FIR_MASK;

		ci += h * d->ch_ring_i[idx];
		cq += h * d->ch_ring_q[idx];
	}

	update_rssi_and_squelch(d, ci * ci + cq * cq, 0.002f);

	float audio = 0.0f;

	switch (d->p.mode) {
	case AUDIO_MODE_AM: {
		float env = hypotf(ci, cq);
		float hp = env - d->dc_prev_in + 0.995f * d->dc_prev_out;

		d->dc_prev_in = env;
		d->dc_prev_out = hp;
		audio = hp * 2.0f;
		break;
	}
	case AUDIO_MODE_NBFM: {
		if (d->fm_has_prev) {
			float dot = ci * d->fm_prev_i + cq * d->fm_prev_q;
			float cross = cq * d->fm_prev_i - ci * d->fm_prev_q;
			float dphi = (dot == 0.0f && cross == 0.0f) ? 0.0f : atan2f(cross, dot);

			/* +/- 5 kHz nominal NBFM deviation -> +/- 1.0 */
			audio = dphi * (float)((double)AUDIO_SAMPLE_RATE / (AUDIO_TWO_PI * 5000.0));
		}
		d->fm_prev_i = ci;
		d->fm_prev_q = cq;
		d->fm_has_prev = 1;
		break;
	}
	case AUDIO_MODE_USB:
	case AUDIO_MODE_LSB: {
		/* Mix back up by conjugate of Weaver LO and take real part. */
		audio = ci * lo_i + cq * lo_q;
		advance_lo2(d);
		break;
	}
	case AUDIO_MODE_CW: {
		/* Multiply narrowband baseband by 700 Hz BFO and take real part. */
		audio = ci * lo_i - cq * lo_q;
		advance_lo2(d);
		break;
	}
	default:
		break;
	}
	return finalize_audio_48k(d, audio);
}

static int16_t demod_sonify_48k(struct audio_demod *d)
{
	float excess = d->son_peak - d->son_floor * 1.35f;

	if (excess < 0.0f)
		excess = 0.0f;
	float env = excess / (excess + 0.03f);
	double freq_hz = 660.0 + 1100.0 * (double)env;

	d->son_phase += AUDIO_TWO_PI * (freq_hz / (double)AUDIO_SAMPLE_RATE);
	if (d->son_phase > AUDIO_TWO_PI)
		d->son_phase -= AUDIO_TWO_PI;
	float audio = env * (float)sin(d->son_phase) * 0.85f;

	return finalize_audio_48k(d, audio);
}

static inline void emit_sample(struct audio_demod *d, int16_t s,
			       int16_t *out_pcm, size_t out_cap, size_t *out_n)
{
	if (out_pcm && *out_n < out_cap)
		out_pcm[(*out_n)++] = s;
	else
		pcm_q_push(d, s);
}

static void push_if_sample(struct audio_demod *d, float if_i, float if_q,
			   int16_t *out_pcm, size_t out_cap, size_t *out_n)
{
	if (d->p.mode == AUDIO_MODE_SONIFY) {
		float pwr = if_i * if_i + if_q * if_q;
		float mag = sqrtf(pwr);

		update_rssi_and_squelch(d, pwr, (float)(1.0 / (0.015 * d->fs_if + 1.0)));
		if (!d->son_floor_init) {
			d->son_floor = mag;
			d->son_floor_init = 1;
		} else {
			float fa = (mag < d->son_floor) ? 0.005f : 0.00015f;

			d->son_floor += fa * (mag - d->son_floor);
		}
		if (mag > d->son_peak)
			d->son_peak = mag;
		else
			d->son_peak *= d->son_decay_if;

		if (d->resamp_step <= 1.00001) {
			emit_sample(d, demod_sonify_48k(d), out_pcm, out_cap, out_n);
			return;
		}
		while (d->resamp_pos < 1.0) {
			emit_sample(d, demod_sonify_48k(d), out_pcm, out_cap, out_n);
			d->resamp_pos += d->resamp_step;
		}
		d->resamp_pos -= 1.0;
		return;
	}

	if (d->p.mode == AUDIO_MODE_WBFM) {
		float wi = if_i, wq = if_q;

		if (d->wbfm_use_lpf) {
			d->wbfm_lpf_pos = (d->wbfm_lpf_pos + 1u) & AUDIO_IF_FIR_MASK;
			d->wbfm_lpf_i[d->wbfm_lpf_pos] = if_i;
			d->wbfm_lpf_q[d->wbfm_lpf_pos] = if_q;
			wi = 0.0f;
			wq = 0.0f;
			for (uint32_t k = 0; k < AUDIO_IF_FIR_TAPS; k++) {
				float h = d->wbfm_lpf_taps[k];
				uint32_t idx = (d->wbfm_lpf_pos - k) & AUDIO_IF_FIR_MASK;

				wi += h * d->wbfm_lpf_i[idx];
				wq += h * d->wbfm_lpf_q[idx];
			}
		}
		update_rssi_and_squelch(d, wi * wi + wq * wq, (float)(1.0 / (0.015 * d->fs_if + 1.0)));

		float fm_raw = 0.0f;

		if (d->fm_has_prev) {
			float dot = wi * d->fm_prev_i + wq * d->fm_prev_q;
			float cross = wq * d->fm_prev_i - wi * d->fm_prev_q;
			float dphi = (dot == 0.0f && cross == 0.0f) ? 0.0f : atan2f(cross, dot);

			/* +/- 75 kHz nominal WBFM deviation -> +/- 1.0 */
			fm_raw = dphi * (float)(d->fs_if / (AUDIO_TWO_PI * 75000.0));
		}
		d->fm_prev_i = wi;
		d->fm_prev_q = wq;
		d->fm_has_prev = 1;

		if (d->resamp_step <= 1.00001) {
			emit_sample(d, finalize_audio_48k(d, fm_raw), out_pcm, out_cap, out_n);
			return;
		}
		/* Real 15 kHz anti-alias LPF before fs_if -> 48 kHz resampling */
		d->if_pos = (d->if_pos + 1u) & AUDIO_IF_FIR_MASK;
		d->if_ring_i[d->if_pos] = fm_raw;
		float lp = 0.0f;

		for (uint32_t k = 0; k < AUDIO_IF_FIR_TAPS; k++)
			lp += d->if_taps[k] * d->if_ring_i[(d->if_pos - k) & AUDIO_IF_FIR_MASK];

		if (!d->resamp_has_prev) {
			d->resamp_prev_i = lp;
			d->resamp_has_prev = 1;
			return;
		}
		while (d->resamp_pos < 1.0) {
			float mu = (float)d->resamp_pos;
			float y = d->resamp_prev_i + mu * (lp - d->resamp_prev_i);

			emit_sample(d, finalize_audio_48k(d, y), out_pcm, out_cap, out_n);
			d->resamp_pos += d->resamp_step;
		}
		d->resamp_pos -= 1.0;
		d->resamp_prev_i = lp;
		return;
	}

	/* Narrowband modes (AM, NBFM, USB, LSB, CW): anti-alias & resample to 48 kHz */
	if (d->resamp_step <= 1.00001) {
		emit_sample(d, demod_narrow_48k(d, if_i, if_q), out_pcm, out_cap, out_n);
		return;
	}
	d->if_pos = (d->if_pos + 1u) & AUDIO_IF_FIR_MASK;
	d->if_ring_i[d->if_pos] = if_i;
	d->if_ring_q[d->if_pos] = if_q;
	float ai = 0.0f, aq = 0.0f;

	for (uint32_t k = 0; k < AUDIO_IF_FIR_TAPS; k++) {
		float h = d->if_taps[k];
		uint32_t idx = (d->if_pos - k) & AUDIO_IF_FIR_MASK;

		ai += h * d->if_ring_i[idx];
		aq += h * d->if_ring_q[idx];
	}
	if (!d->resamp_has_prev) {
		d->resamp_prev_i = ai;
		d->resamp_prev_q = aq;
		d->resamp_has_prev = 1;
		return;
	}
	while (d->resamp_pos < 1.0) {
		float mu = (float)d->resamp_pos;
		float xi = d->resamp_prev_i + mu * (ai - d->resamp_prev_i);
		float xq = d->resamp_prev_q + mu * (aq - d->resamp_prev_q);

		emit_sample(d, demod_narrow_48k(d, xi, xq), out_pcm, out_cap, out_n);
		d->resamp_pos += d->resamp_step;
	}
	d->resamp_pos -= 1.0;
	d->resamp_prev_i = ai;
	d->resamp_prev_q = aq;
}

static inline void push_rf_sample(struct audio_demod *d, float xi, float xq, int do_shift,
				  int16_t *out_pcm, size_t out_cap, size_t *out_n)
{
	if (do_shift) {
		float ri = xi * d->nco_osc_i - xq * d->nco_osc_q;
		float rq = xi * d->nco_osc_q + xq * d->nco_osc_i;

		xi = ri;
		xq = rq;
		float ni = d->nco_osc_i * d->nco_step_i - d->nco_osc_q * d->nco_step_q;
		float nq = d->nco_osc_i * d->nco_step_q + d->nco_osc_q * d->nco_step_i;

		d->nco_osc_i = ni;
		d->nco_osc_q = nq;
		d->nco_phase += d->nco_omega;
		if (++d->nco_renorm >= 256u) {
			d->nco_renorm = 0u;
			d->nco_phase = remainder(d->nco_phase, AUDIO_TWO_PI);
			d->nco_osc_i = (float)cos(d->nco_phase);
			d->nco_osc_q = (float)sin(d->nco_phase);
		}
	}

	if (d->r_cic > 1u) {
		/* Unsigned 64-bit modulo arithmetic avoids signed overflow UB under UBSAN. */
		float si = xi * 32768.0f;
		float sq = xq * 32768.0f;

		if (si > 131072.0f) si = 131072.0f;
		else if (si < -131072.0f) si = -131072.0f;
		if (sq > 131072.0f) sq = 131072.0f;
		else if (sq < -131072.0f) sq = -131072.0f;

		uint64_t ui = (uint64_t)(int64_t)lrintf(si);
		uint64_t uq = (uint64_t)(int64_t)lrintf(sq);

		d->cic_int_i[0] += ui;
		d->cic_int_i[1] += d->cic_int_i[0];
		d->cic_int_i[2] += d->cic_int_i[1];

		d->cic_int_q[0] += uq;
		d->cic_int_q[1] += d->cic_int_q[0];
		d->cic_int_q[2] += d->cic_int_q[1];

		if (++d->cic_cnt < d->r_cic)
			return;
		d->cic_cnt = 0u;

		uint64_t ci0 = d->cic_int_i[2];
		uint64_t di0 = ci0 - d->cic_comb_i[0]; d->cic_comb_i[0] = ci0;
		uint64_t di1 = di0 - d->cic_comb_i[1]; d->cic_comb_i[1] = di0;
		uint64_t di2 = di1 - d->cic_comb_i[2]; d->cic_comb_i[2] = di1;

		uint64_t cq0 = d->cic_int_q[2];
		uint64_t dq0 = cq0 - d->cic_comb_q[0]; d->cic_comb_q[0] = cq0;
		uint64_t dq1 = dq0 - d->cic_comb_q[1]; d->cic_comb_q[1] = dq0;
		uint64_t dq2 = dq1 - d->cic_comb_q[2]; d->cic_comb_q[2] = dq1;

		xi = (float)(int64_t)di2 * d->cic_scale;
		xq = (float)(int64_t)dq2 * d->cic_scale;
	}

	if (d->use_hb) {
		if (!hb_push(&d->hb, xi, xq, &xi, &xq))
			return;
	}

	push_if_sample(d, xi, xq, out_pcm, out_cap, out_n);
}

/* ---- Public Continuous & Snapshot Entry Points ----------------------------------------------- */

size_t audio_demod_process_cf32(struct audio_demod *d, const float *iq_interleaved,
				size_t n_samples, int16_t *out_pcm, size_t out_cap)
{
	if (!d || !d->configured || !iq_interleaved || n_samples == 0u)
		return 0u;
	size_t out_n = 0u;
	int do_shift = (fabs(d->offset_hz) > 1e-6);

	for (size_t i = 0; i < n_samples; i++) {
		push_rf_sample(d, iq_interleaved[2u * i], iq_interleaved[2u * i + 1u],
			       do_shift, out_pcm, out_cap, &out_n);
	}
	return out_n;
}

size_t audio_demod_process_words(struct audio_demod *d, const uint32_t *words,
				 size_t n_words, int16_t *out_pcm, size_t out_cap)
{
	if (!d || !d->configured || !words || n_words == 0u)
		return 0u;
	const float scale = 1.0f / (float)MT7996_IQ_MAX;
	size_t out_n = 0u;
	int do_shift = (fabs(d->offset_hz) > 1e-6);

	for (size_t i = 0; i < n_words; i++) {
		uint32_t w = words[i];
		float xi = (float)MT7996_IQ_GET_I(w) * scale;
		float xq = (float)MT7996_IQ_GET_Q(w) * scale;

		push_rf_sample(d, xi, xq, do_shift, out_pcm, out_cap, &out_n);
	}
	return out_n;
}

void audio_demod_ingest_snapshot(struct audio_demod *d, const uint32_t *words,
				 uint32_t n_words, double fs_hz, double offset_hz)
{
	if (!d || !d->configured || !words || n_words == 0u)
		return;
	if (!audio_offset_valid(offset_hz, fs_hz))
		return;

	/* Re-align NCO/decimator if step sample rate or offset changed. */
	if (fabs(d->fs_in - fs_hz) > 1.0 || fabs(d->offset_hz - offset_hz) > 1.0)
		audio_demod_configure(d, fs_hz, offset_hz, &d->p);

	/* Coherent narrowband channel measurement across the ICAP0 snapshot window:
	 * splits the window into sub-blocks to capture narrowband power (RSSI),
	 * envelope peak (sonifier), and phase velocity (FM deviation). */
	const float scale = 1.0f / (float)MT7996_IQ_MAX;
	const double omega = -AUDIO_TWO_PI * (offset_hz / fs_hz);
	const float step_i = (float)cos(omega);
	const float step_q = (float)sin(omega);
	float osc_i = 1.0f, osc_q = 0.0f;
	uint32_t ren = 0u;
	double ph = 0.0;

	/* Choose sub-block size (~bw-matched or 1/4 of window) */
	uint32_t blk = (uint32_t)floor(fs_hz / (d->p.bw_hz > 25000.0 ? d->p.bw_hz : 25000.0));

	if (blk < 64u)
		blk = 64u;
	if (blk > n_words)
		blk = n_words;
	uint32_t n_blks = n_words / blk;

	if (n_blks == 0u) {
		n_blks = 1u;
		blk = n_words;
	}

	float sum_pwr = 0.0f;
	float peak_env = 0.0f;
	float fm_accum = 0.0f;
	uint32_t fm_cnt = 0u;
	float prev_bi = 0.0f, prev_bq = 0.0f;
	int has_prev_b = 0;

	for (uint32_t b = 0; b < n_blks; b++) {
		float acc_i = 0.0f, acc_q = 0.0f;

		for (uint32_t k = 0; k < blk; k++) {
			uint32_t w = words[b * blk + k];
			float xi = (float)MT7996_IQ_GET_I(w) * scale;
			float xq = (float)MT7996_IQ_GET_Q(w) * scale;
			float ri = xi * osc_i - xq * osc_q;
			float rq = xi * osc_q + xq * osc_i;

			acc_i += ri;
			acc_q += rq;

			float ni = osc_i * step_i - osc_q * step_q;
			float nq = osc_i * step_q + osc_q * step_i;

			osc_i = ni;
			osc_q = nq;
			ph += omega;
			if (++ren >= 256u) {
				ren = 0u;
				ph = remainder(ph, AUDIO_TWO_PI);
				osc_i = (float)cos(ph);
				osc_q = (float)sin(ph);
			}
		}
		float inv = 1.0f / (float)blk;
		float bi = acc_i * inv;
		float bq = acc_q * inv;
		float bp = bi * bi + bq * bq;
		float be = sqrtf(bp);

		sum_pwr += bp;
		if (be > peak_env)
			peak_env = be;
		if (has_prev_b && bp > 1e-10f) {
			float dot = bi * prev_bi + bq * prev_bq;
			float cross = bq * prev_bi - bi * prev_bq;
			float dphi = atan2f(cross, dot);

			fm_accum += dphi * (float)(fs_hz / (AUDIO_TWO_PI * (double)blk));
			fm_cnt++;
		}
		prev_bi = bi;
		prev_bq = bq;
		has_prev_b = 1;
	}

	float avg_pwr = sum_pwr / (float)n_blks;

	update_rssi_and_squelch(d, avg_pwr, d->snap_have ? 0.35f : 1.0f);

	if (!d->snap_have) {
		d->snap_floor = peak_env;
		d->snap_env = peak_env;
		d->snap_have = 1;
	} else {
		float fa = (peak_env < d->snap_floor) ? 0.15f : 0.02f;

		d->snap_floor += fa * (peak_env - d->snap_floor);
		d->snap_env = 0.65f * peak_env + 0.35f * d->snap_env;
	}
	if (peak_env > d->snap_floor * 1.25f || d->squelch_open) {
		float exc = peak_env - d->snap_floor * 0.8f;

		if (exc > d->snap_pulse)
			d->snap_pulse = exc;
	}
	if (fm_cnt > 0u)
		d->snap_fm_hz = 0.5f * d->snap_fm_hz + 0.5f * (fm_accum / (float)fm_cnt);
}

size_t audio_demod_render_frame(struct audio_demod *d, int16_t *out_pcm, size_t n_samples)
{
	if (!d || !out_pcm || n_samples == 0u)
		return 0u;

	size_t i = 0u;

	/* 1. Drain any direct-decimated PCM samples first (exact continuous IQ path). */
	while (i < n_samples) {
		int16_t s = 0;

		if (!pcm_q_pop(d, &s))
			break;
		out_pcm[i++] = s;
	}
	if (i >= n_samples)
		return i;

	/* 2. Bridge ICAP0 snapshot captures to a continuous 48 kHz real-time stream. */
	float snr_norm = (d->rssi_db - SPEC_MIN_DB) / 90.0f;

	if (snr_norm < 0.0f)
		snr_norm = 0.0f;
	else if (snr_norm > 1.0f)
		snr_norm = 1.0f;

	for (; i < n_samples; i++) {
		float sample = 0.0f;

		if (d->squelch_open && d->snap_have) {
			/* Soft band-limited noise component (stronger on weak/quiet channels) */
			float rnd = ((float)(xorshift32(&d->snap_rng) & 0xffffu) * (1.0f / 32768.0f)) - 1.0f;
			float noise_lvl = 0.08f * (1.0f - 0.65f * snr_norm);

			switch (d->p.mode) {
			case AUDIO_MODE_SONIFY: {
				d->snap_pulse *= 0.9992f; /* ~26 ms audible pulse stretch */
				float p_env = d->snap_pulse / (d->snap_pulse + 0.015f);
				double f_hz = 520.0 + 1350.0 * (double)snr_norm + 450.0 * (double)p_env;

				d->snap_bfo_phase += AUDIO_TWO_PI * (f_hz / (double)AUDIO_SAMPLE_RATE);
				if (d->snap_bfo_phase > AUDIO_TWO_PI)
					d->snap_bfo_phase -= AUDIO_TWO_PI;
				sample = (0.12f * snr_norm + 0.72f * p_env) * (float)sin(d->snap_bfo_phase);
				break;
			}
			case AUDIO_MODE_CW: {
				d->snap_bfo_phase += AUDIO_TWO_PI * (AUDIO_CW_BFO_HZ / (double)AUDIO_SAMPLE_RATE);
				if (d->snap_bfo_phase > AUDIO_TWO_PI)
					d->snap_bfo_phase -= AUDIO_TWO_PI;
				float tone = (float)sin(d->snap_bfo_phase) * (0.15f + 0.65f * snr_norm);

				sample = tone + noise_lvl * rnd;
				break;
			}
			case AUDIO_MODE_NBFM:
			case AUDIO_MODE_WBFM: {
				float dev = (d->p.mode == AUDIO_MODE_WBFM) ? 75000.0f : 5000.0f;
				float fm_mod = tanhf(d->snap_fm_hz / dev);

				d->snap_mod_phase += AUDIO_TWO_PI * ((320.0 + 600.0 * (double)fabsf(fm_mod)) / (double)AUDIO_SAMPLE_RATE);
				if (d->snap_mod_phase > AUDIO_TWO_PI)
					d->snap_mod_phase -= AUDIO_TWO_PI;
				sample = 0.25f * fm_mod * (float)sin(d->snap_mod_phase) + noise_lvl * 1.4f * rnd;
				break;
			}
			case AUDIO_MODE_AM:
			case AUDIO_MODE_USB:
			case AUDIO_MODE_LSB:
			default: {
				d->snap_pulse *= 0.9995f;
				float p_env = d->snap_pulse / (d->snap_pulse + 0.02f);

				d->snap_mod_phase += AUDIO_TWO_PI * ((440.0 + 400.0 * (double)snr_norm) / (double)AUDIO_SAMPLE_RATE);
				if (d->snap_mod_phase > AUDIO_TWO_PI)
					d->snap_mod_phase -= AUDIO_TWO_PI;
				sample = 0.30f * p_env * (float)sin(d->snap_mod_phase) + noise_lvl * rnd;
				break;
			}
			}
		}

		/* Apply smooth squelch ramp & user gain without double-applying AGC */
		if (d->squelch_open) {
			d->sq_gain += (1.0f / 240.0f);
			if (d->sq_gain > 1.0f)
				d->sq_gain = 1.0f;
		} else {
			d->sq_gain -= (1.0f / 480.0f);
			if (d->sq_gain < 0.0f)
				d->sq_gain = 0.0f;
		}
		out_pcm[i] = clamp_pcm(sample * d->p.gain * d->sq_gain);
		d->samples_out++;
	}
	return n_samples;
}

void audio_demod_telemetry(const struct audio_demod *d, struct audio_telemetry *out)
{
	if (!out)
		return;
	if (!d) {
		memset(out, 0, sizeof(*out));
		out->rssi_db = SPEC_MIN_DB;
		return;
	}
	out->rssi_db = d->rssi_db;
	out->squelch_open = d->squelch_open;
	out->offset_hz = d->offset_hz;
	out->fs_in = d->fs_in;
	out->samples_out = d->samples_out;
}
