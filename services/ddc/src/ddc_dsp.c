// SPDX-License-Identifier: MIT
/*
 * Cascading half-band FIR decimator + phase-continuous complex NCO + CS16/CF32/CU8 packer
 * for w1700k-ddcd (T1-07), reusing services/common/src/ddc_taps.h.
 */
#define _GNU_SOURCE
#include "ddc.h"
#include "ddc_taps.h"

#include <math.h>
#include <string.h>

static const double DDC_TWO_PI = 6.28318530717958647692;

int ddc_decim_valid(unsigned decim)
{
	return decim == 1u || decim == 2u || decim == 4u || decim == 8u ||
	       decim == 16u || decim == 32u || decim == 64u || decim == 128u;
}

size_t ddc_fmt_sample_bytes(enum ddc_fmt fmt)
{
	switch (fmt) {
	case DDC_FMT_CS16: return 4u;
	case DDC_FMT_CF32: return 8u;
	case DDC_FMT_CU8:  return 2u;
	default:           return 4u;
	}
}

const char *ddc_fmt_name(enum ddc_fmt fmt)
{
	switch (fmt) {
	case DDC_FMT_CS16: return "cs16";
	case DDC_FMT_CF32: return "cf32";
	case DDC_FMT_CU8:  return "cu8";
	default:           return "cs16";
	}
}

int ddc_fmt_parse(const char *s, enum ddc_fmt *out)
{
	if (!s || !out)
		return -1;
	if (strcmp(s, "cs16") == 0 || strcmp(s, "ci16") == 0) {
		*out = DDC_FMT_CS16;
		return 0;
	}
	if (strcmp(s, "cf32") == 0) {
		*out = DDC_FMT_CF32;
		return 0;
	}
	if (strcmp(s, "cu8") == 0) {
		*out = DDC_FMT_CU8;
		return 0;
	}
	return -1;
}

static void hb_init(struct ddc_hb_stage *st, const float *taps, unsigned n_side)
{
	memset(st, 0, sizeof(*st));
	st->side = taps;
	st->n_side = n_side;
}

static inline int hb_push(struct ddc_hb_stage *st, float in_i, float in_q,
			  float *out_i, float *out_q)
{
	if (!st->have_even) {
		st->hold_i = in_i;
		st->hold_q = in_q;
		st->have_even = 1;
		return 0;
	}
	st->have_even = 0;
	st->pos = (st->pos + 1u) & DDC_HB_MASK;
	st->ev_i[st->pos] = st->hold_i;
	st->ev_q[st->pos] = st->hold_q;
	st->od_i[st->pos] = in_i;
	st->od_q[st->pos] = in_q;

	const unsigned s = st->n_side;
	const unsigned cidx = (st->pos - (s - 1u)) & DDC_HB_MASK;
	float acc_i = 0.5f * st->ev_i[cidx];
	float acc_q = 0.5f * st->ev_q[cidx];

	for (unsigned j = 0; j < s; j++) {
		const float h = st->side[j];
		const unsigned p_hi = (st->pos - (s - 1u - j)) & DDC_HB_MASK;
		const unsigned p_lo = (st->pos - (s + j)) & DDC_HB_MASK;

		acc_i += h * (st->od_i[p_hi] + st->od_i[p_lo]);
		acc_q += h * (st->od_q[p_hi] + st->od_q[p_lo]);
	}
	*out_i = acc_i;
	*out_q = acc_q;
	return 1;
}

void ddc_dsp_init(struct ddc_dsp *d, double fs_in, double offset_hz, unsigned decim, enum ddc_fmt fmt)
{
	if (!d)
		return;
	memset(d, 0, sizeof(*d));
	d->fs_in = (fs_in > 0.0 && isfinite(fs_in)) ? fs_in : 80e6;
	d->offset_hz = isfinite(offset_hz) ? offset_hz : 0.0;
	d->decim = ddc_decim_valid(decim) ? decim : 1u;
	d->fmt = fmt;
	d->cu8_scale = 127.0f / DDC_FULL_SCALE;

	unsigned n = 0;

	for (unsigned v = d->decim; v > 1u && n < DDC_MAX_STAGES; v >>= 1u)
		n++;
	d->n_stages = n;
	for (unsigned k = 0; k < n; k++) {
		if (k + 1u == n)
			hb_init(&d->stages[k], ddc_hb_sharp, DDC_HB_SHARP_SIDE);
		else if (k + 2u == n)
			hb_init(&d->stages[k], ddc_hb_wide, DDC_HB_WIDE_SIDE);
		else
			hb_init(&d->stages[k], ddc_hb_first, DDC_HB_FIRST_SIDE);
	}

	d->omega = -DDC_TWO_PI * (d->offset_hz / d->fs_in);
	d->step_i = (float)cos(d->omega);
	d->step_q = (float)sin(d->omega);
	d->phase = 0.0;
	d->osc_i = 1.0f;
	d->osc_q = 0.0f;
	d->renorm_ctr = 0;
}

void ddc_dsp_reset(struct ddc_dsp *d)
{
	if (!d)
		return;
	for (unsigned k = 0; k < d->n_stages; k++) {
		const float *taps = d->stages[k].side;
		unsigned n_side = d->stages[k].n_side;

		hb_init(&d->stages[k], taps, n_side);
	}
	d->phase = 0.0;
	d->osc_i = 1.0f;
	d->osc_q = 0.0f;
	d->renorm_ctr = 0;
}

void ddc_unpack_raw14(const uint32_t *words, size_t count, int16_t *out_iq)
{
	for (size_t k = 0; k < count; k++) {
		uint32_t w = words[k];
		/* MT7996 word format (host/stream/src/convert.h): I in [29:16], Q in [13:0] */
		out_iq[2 * k] = (int16_t)((int32_t)(w << 2) >> 18);
		out_iq[2 * k + 1] = (int16_t)((int32_t)(w << 18) >> 18);
	}
}

static inline int16_t clamp_i16(float v)
{
	if (!isfinite(v))
		return 0;
	long x = lroundf(v);

	if (x > 32767)
		return 32767;
	if (x < -32768)
		return -32768;
	return (int16_t)x;
}

static inline uint8_t clamp_u8(float v)
{
	if (!isfinite(v))
		return 128;
	long x = lroundf(v);

	if (x < 0)
		return 0;
	if (x > 255)
		return 255;
	return (uint8_t)x;
}

static inline void put_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

size_t ddc_pack_sample(enum ddc_fmt fmt, float i_val, float q_val, float cu8_scale, uint8_t *dst)
{
	if (fmt == DDC_FMT_CS16) {
		put_le16(dst + 0, (uint16_t)clamp_i16(i_val));
		put_le16(dst + 2, (uint16_t)clamp_i16(q_val));
		return 4u;
	}
	if (fmt == DDC_FMT_CF32) {
		float fi = i_val / DDC_FULL_SCALE;
		float fq = q_val / DDC_FULL_SCALE;
		uint32_t ui = 0, uq = 0;

		memcpy(&ui, &fi, sizeof(ui));
		memcpy(&uq, &fq, sizeof(uq));
		put_le32(dst + 0, ui);
		put_le32(dst + 4, uq);
		return 8u;
	}
	/* DDC_FMT_CU8 (rtl_tcp unsigned 8-bit centered at 127.5) */
	dst[0] = clamp_u8(i_val * cu8_scale + 127.5f);
	dst[1] = clamp_u8(q_val * cu8_scale + 127.5f);
	return 2u;
}

size_t ddc_dsp_process_ci16(struct ddc_dsp *d, const int16_t *in_iq, size_t n_in,
			    uint8_t *out_bytes, size_t out_cap, size_t *out_samples)
{
	if (out_samples)
		*out_samples = 0;
	if (!d || !in_iq || !out_bytes || n_in == 0)
		return 0;

	const size_t sb = ddc_fmt_sample_bytes(d->fmt);
	const int do_shift = (d->offset_hz != 0.0);
	size_t bytes_written = 0;
	size_t samples_written = 0;

	for (size_t i = 0; i < n_in; i++) {
		float xi = (float)in_iq[2 * i];
		float xq = (float)in_iq[2 * i + 1];

		if (do_shift) {
			float ri = xi * d->osc_i - xq * d->osc_q;
			float rq = xi * d->osc_q + xq * d->osc_i;

			xi = ri;
			xq = rq;
			float ni = d->osc_i * d->step_i - d->osc_q * d->step_q;
			float nq = d->osc_i * d->step_q + d->osc_q * d->step_i;

			d->osc_i = ni;
			d->osc_q = nq;
			d->phase += d->omega;
			if (++d->renorm_ctr >= 256u) {
				d->renorm_ctr = 0;
				d->phase = remainder(d->phase, DDC_TWO_PI);
				d->osc_i = (float)cos(d->phase);
				d->osc_q = (float)sin(d->phase);
			}
		}

		int ready = 1;

		for (unsigned k = 0; k < d->n_stages; k++) {
			if (!hb_push(&d->stages[k], xi, xq, &xi, &xq)) {
				ready = 0;
				break;
			}
		}
		if (ready) {
			if (bytes_written + sb > out_cap)
				break;
			bytes_written += ddc_pack_sample(d->fmt, xi, xq, d->cu8_scale,
							 out_bytes + bytes_written);
			samples_written++;
		}
	}
	if (out_samples)
		*out_samples = samples_written;
	return bytes_written;
}
