// SPDX-License-Identifier: MIT
/*
 * MT7996 14-bit IQ Unpacking, Sliding-Overlap Frequency-Translating DDC, and Post-FIR Dual-RX MRC.
 */
#include "ism.h"
#include "ism_ddc.h"
#include "hw/mt7996/iq_format.h"

#include <math.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

void ism_unpack_mt7996_1rx(const uint32_t *words, size_t n_words, int16_t *out0_iq)
{
	/* Per include/hw/mt7996/iq_format.h: I in [29:16], Q in [13:0] (signed 14-bit). */
	for (size_t i = 0; i < n_words; i++) {
		uint32_t w = words[i];

		out0_iq[i * 2u]      = (int16_t)MT7996_IQ_GET_I(w);
		out0_iq[i * 2u + 1u] = (int16_t)MT7996_IQ_GET_Q(w);
	}
}

void ism_unpack_mt7996_2rx(const uint32_t *words, size_t n_words,
			   int16_t *out0_iq, int16_t *out1_iq)
{
	/* Per include/hw/mt7996/iq_format.h (2-sample datapath, no packer):
	 * beat = 4 words: w0, w1 = path 0 (t, t+1); w2, w3 = path 1 (t, t+1). */
	size_t n_beats = n_words / 4u;

	for (size_t b = 0; b < n_beats; b++) {
		uint32_t w0 = words[b * 4u + 0u];
		uint32_t w1 = words[b * 4u + 1u];
		uint32_t w2 = words[b * 4u + 2u];
		uint32_t w3 = words[b * 4u + 3u];
		size_t t0 = b * 2u;

		out0_iq[t0 * 2u + 0u] = (int16_t)MT7996_IQ_GET_I(w0);
		out0_iq[t0 * 2u + 1u] = (int16_t)MT7996_IQ_GET_Q(w0);
		out0_iq[t0 * 2u + 2u] = (int16_t)MT7996_IQ_GET_I(w1);
		out0_iq[t0 * 2u + 3u] = (int16_t)MT7996_IQ_GET_Q(w1);

		out1_iq[t0 * 2u + 0u] = (int16_t)MT7996_IQ_GET_I(w2);
		out1_iq[t0 * 2u + 1u] = (int16_t)MT7996_IQ_GET_Q(w2);
		out1_iq[t0 * 2u + 2u] = (int16_t)MT7996_IQ_GET_I(w3);
		out1_iq[t0 * 2u + 3u] = (int16_t)MT7996_IQ_GET_Q(w3);
	}
}

void ism_ddc_init(struct ism_ddc_state *st, uint32_t fs_in_hz, double freq_off_hz)
{
	if (!st)
		return;
	st->fs_in_hz = fs_in_hz ? fs_in_hz : ISM_DEFAULT_RATE_HZ;
	st->freq_off_hz = freq_off_hz;
	st->phase = 0.0;
	st->phase_step = -2.0 * M_PI * freq_off_hz / (double)st->fs_in_hz;
}

/* 9-tap Hann-windowed low-pass FIR for final decimation stage (cutoff ~1.5 MHz @ 8 Msps output) */
static const float FIR9[9] = {
	0.0243f, 0.0680f, 0.1286f, 0.1791f, 0.2000f,
	0.1791f, 0.1286f, 0.0680f, 0.0243f
};

size_t ism_ddc_process_i16(struct ism_ddc_state *st,
			   const int16_t *in_iq, size_t n_in,
			   float *out_re, float *out_im, size_t max_out)
{
	if (!st || !in_iq || !out_re || !out_im || n_in == 0 || max_out == 0)
		return 0;

	uint32_t decim = (st->fs_in_hz >= ISM_BB_RATE_HZ) ? (st->fs_in_hz / ISM_BB_RATE_HZ) : 1u;

	if (decim < 1u)
		decim = 1u;

	/* Fast complex NCO recurrence with periodic re-normalization */
	double c = cos(st->phase);
	double s = sin(st->phase);
	const double dc = cos(st->phase_step);
	const double ds = sin(st->phase_step);
	const float inv_scale = 1.0f / 8192.0f;

	if (decim == 1u) {
		size_t cnt = n_in < max_out ? n_in : max_out;

		for (size_t i = 0; i < cnt; i++) {
			float xi = (float)in_iq[i * 2u] * inv_scale;
			float xq = (float)in_iq[i * 2u + 1u] * inv_scale;

			out_re[i] = (float)((double)xi * c - (double)xq * s);
			out_im[i] = (float)((double)xi * s + (double)xq * c);

			double nc = c * dc - s * ds;
			double ns = s * dc + c * ds;

			c = nc;
			s = ns;
			if ((i & 1023u) == 1023u) {
				double inv = 1.0 / sqrt(c * c + s * s);

				c *= inv;
				s *= inv;
			}
		}
		st->phase = fmod(st->phase + st->phase_step * (double)cnt, 2.0 * M_PI);
		return cnt;
	}

	/* Two-stage decimation for wideband rates (160 Msps -> 32 Msps -> 8 Msps, etc.):
	 * Stage 1: frequency shift + boxcar accumulate by d1 (e.g. 5 @ 160M, 2 @ 80M, 1 @ 40M)
	 * Stage 2: 9-tap Hann LPF + decimate by d2 (e.g. 4 @ 160M, 5 @ 80M/40M) */
	uint32_t d1 = 1u, d2 = decim;

	if (decim == 20u) {
		d1 = 5u;
		d2 = 4u;
	} else if (decim == 10u) {
		d1 = 2u;
		d2 = 5u;
	} else if (decim > 8u) {
		d1 = decim / 4u;
		d2 = 4u;
	}

	/* Sliding 9-sample FIR delay line at stage-1 output rate */
	float hist_r[9] = { 0 };
	float hist_i[9] = { 0 };
	size_t h_idx = 0;
	size_t s1_cnt = 0;
	size_t out_n = 0;
	float acc_r = 0.0f, acc_i = 0.0f;
	uint32_t acc_k = 0;
	const float inv_d1 = inv_scale / (float)d1;

	for (size_t i = 0; i < n_in; i++) {
		float xi = (float)in_iq[i * 2u];
		float xq = (float)in_iq[i * 2u + 1u];

		acc_r += (float)((double)xi * c - (double)xq * s);
		acc_i += (float)((double)xi * s + (double)xq * c);

		double nc = c * dc - s * ds;
		double ns = s * dc + c * ds;

		c = nc;
		s = ns;
		if ((i & 1023u) == 1023u) {
			double inv = 1.0 / sqrt(c * c + s * s);

			c *= inv;
			s *= inv;
		}

		acc_k++;
		if (acc_k == d1) {
			hist_r[h_idx] = acc_r * inv_d1;
			hist_i[h_idx] = acc_i * inv_d1;
			acc_r = 0.0f;
			acc_i = 0.0f;
			acc_k = 0;
			s1_cnt++;

			if ((s1_cnt % d2) == 0u && out_n < max_out) {
				float yr = 0.0f, yi = 0.0f;

				for (size_t k = 0; k < 9u; k++) {
					size_t idx = (h_idx + 9u - k) % 9u;

					yr += FIR9[k] * hist_r[idx];
					yi += FIR9[k] * hist_i[idx];
				}
				out_re[out_n] = yr;
				out_im[out_n] = yi;
				out_n++;
			}
			h_idx = (h_idx + 1u) % 9u;
		}
	}
	st->phase = fmod(st->phase + st->phase_step * (double)n_in, 2.0 * M_PI);
	return out_n;
}

void ism_ddc_mrc_combine(float *re0, float *im0,
			 const float *re1, const float *im1, size_t n)
{
	if (!re0 || !im0 || !re1 || !im1 || n < 16u)
		return;

	double p0 = 0.0, p1 = 0.0;
	double r10_re = 0.0, r10_im = 0.0;

	for (size_t i = 0; i < n; i++) {
		double a = re0[i], b = im0[i];
		double c = re1[i], d = im1[i];

		p0 += a * a + b * b;
		p1 += c * c + d * d;
		/* R10 = sum(x1 * conj(x0)) = (c + jd)(a - jb) = (ac + bd) + j(ad - bc) */
		r10_re += a * c + b * d;
		r10_im += a * d - b * c;
	}
	if (p0 < 1e-12 || p1 < 1e-12)
		return;

	double rmag = hypot(r10_re, r10_im);

	if (rmag < 1e-12)
		return;
	/* Coherence check: only combine if paths are correlated (prevents adding uncorrelated noise) */
	double coh = rmag / sqrt(p0 * p1);

	if (coh < 0.25)
		return;

	/* Optimal MRC weights: phase-align path 1 to path 0 via conj(R10)/|R10| */
	double w0 = sqrt(p0 / (p0 + p1));
	double w1 = sqrt(p1 / (p0 + p1));
	float wr = (float)(w1 * (r10_re / rmag));
	float wi = (float)(-w1 * (r10_im / rmag));
	float f0 = (float)w0;

	for (size_t i = 0; i < n; i++) {
		float c = re1[i], d = im1[i];
		/* w1_c * x1 = (wr + j*wi)(c + j*d) */
		float a1 = wr * c - wi * d;
		float b1 = wr * d + wi * c;

		re0[i] = f0 * re0[i] + a1;
		im0[i] = f0 * im0[i] + b1;
	}
}
