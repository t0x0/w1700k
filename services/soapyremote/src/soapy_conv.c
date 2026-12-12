/* SPDX-License-Identifier: MIT */
/*
 * High-throughput AArch64 NEON + x86_64 SSE2 + portable 64-bit SWAR IQ converters
 * for w1700k-soapyremote.
 *
 * All CS12 outputs match upstream pothosware/SoapyRemote ClientStreamData.cpp
 * bit-for-bit:
 *   b0 = (uint8_t)(i16 >> 4);
 *   b1 = (uint8_t)((q16 & 0xf0) | (i16 >> 12));
 *   b2 = (uint8_t)(q16 >> 8);
 */
#define _GNU_SOURCE
#include "soapy_conv.h"

#include <math.h>
#include <string.h>

#if defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#define SOAPY_HAVE_NEON 1
#elif defined(__SSE2__)
#include <emmintrin.h>
#define SOAPY_HAVE_SSE2 1
#endif

static inline void put_le16(uint8_t *dst, uint16_t v)
{
	dst[0] = (uint8_t)v;
	dst[1] = (uint8_t)(v >> 8);
}

static inline void put_le32(uint8_t *dst, uint32_t v)
{
	dst[0] = (uint8_t)v;
	dst[1] = (uint8_t)(v >> 8);
	dst[2] = (uint8_t)(v >> 16);
	dst[3] = (uint8_t)(v >> 24);
}

size_t soapy_fmt_elem_bytes(enum soapy_sample_fmt fmt)
{
	switch (fmt) {
	case SOAPY_FMT_CS12: return 3U;
	case SOAPY_FMT_CS16: return 4U;
	case SOAPY_FMT_CF32: return 8U;
	default: return 4U;
	}
}

const char *soapy_fmt_name(enum soapy_sample_fmt fmt)
{
	switch (fmt) {
	case SOAPY_FMT_CS12: return "CS12";
	case SOAPY_FMT_CS16: return "CS16";
	case SOAPY_FMT_CF32: return "CF32";
	default: return "CS16";
	}
}

int soapy_fmt_parse(const char *name, enum soapy_sample_fmt *out)
{
	if (!name || !out)
		return -1;
	if (strcmp(name, "CS16") == 0) {
		*out = SOAPY_FMT_CS16;
		return 0;
	}
	if (strcmp(name, "CS12") == 0) {
		*out = SOAPY_FMT_CS12;
		return 0;
	}
	if (strcmp(name, "CF32") == 0) {
		*out = SOAPY_FMT_CF32;
		return 0;
	}
	return -1;
}

/* Raw 14-bit word (I in [29:16], Q in [13:0]) -> full-scale signed CS16 (I<<2, Q<<2). */
void soapy_conv_raw14_to_cs16(const uint32_t *words, size_t elems, int16_t *out_iq)
{
	size_t k = 0;

#if defined(SOAPY_HAVE_NEON)
	for (; k + 8U <= elems; k += 8U) {
		int16x8x2_t raw = vld2q_s16((const int16_t *)(words + k));
		int16x8x2_t iq;

		/* raw.val[1] = I14 in low 14 bits, raw.val[0] = Q14 in low 14 bits.
		 * Shifting left by 2 simultaneously places sign bit at bit 15 and scales to full 16-bit! */
		iq.val[0] = vshlq_n_s16(raw.val[1], 2);
		iq.val[1] = vshlq_n_s16(raw.val[0], 2);
		vst2q_s16(out_iq + 2U * k, iq);
	}
#elif defined(SOAPY_HAVE_SSE2)
	const __m128i low_mask = _mm_set1_epi32(0x0000fffc);
	const __m128i hi_mask = _mm_set1_epi32((int)0xfffc0000U);

	for (; k + 4U <= elems; k += 4U) {
		__m128i w = _mm_loadu_si128((const __m128i *)(words + k));
		__m128i i_lo = _mm_and_si128(_mm_srli_epi32(w, 14), low_mask);
		__m128i q_hi = _mm_and_si128(_mm_slli_epi32(w, 18), hi_mask);

		_mm_storeu_si128((__m128i *)(out_iq + 2U * k), _mm_or_si128(i_lo, q_hi));
	}
#endif
	for (; k < elems; k++) {
		uint32_t w = words[k];

		out_iq[2U * k + 0U] = (int16_t)(uint16_t)((w >> 14) & 0xfffcU);
		out_iq[2U * k + 1U] = (int16_t)(uint16_t)((w << 2) & 0xfffcU);
	}
}

/* Raw 14-bit word -> exact SoapyRemote CS12 (3 bytes/sample). */
void soapy_conv_raw14_to_cs12(const uint32_t *words, size_t elems, uint8_t *out)
{
	size_t k = 0;

#if defined(SOAPY_HAVE_NEON)
	const uint16x8_t mask_f0 = vdupq_n_u16(0x00f0U);
	const uint16x8_t mask_0f = vdupq_n_u16(0x000fU);

	for (; k + 8U <= elems; k += 8U) {
		uint16x8x2_t raw = vld2q_u16((const uint16_t *)(words + k));
		uint16x8_t q14 = raw.val[0];
		uint16x8_t i14 = raw.val[1];
		/* i16 = i14 << 2, q16 = q14 << 2:
		 * b0 = i14 >> 2
		 * b1 = ((q14 << 2) & 0xf0) | ((i14 >> 10) & 0x0f)
		 * b2 = q14 >> 6 */
		uint8x8x3_t packed;

		packed.val[0] = vshrn_n_u16(i14, 2);
		packed.val[1] = vmovn_u16(vorrq_u16(vandq_u16(vshlq_n_u16(q14, 2), mask_f0),
						    vandq_u16(vshrq_n_u16(i14, 10), mask_0f)));
		packed.val[2] = vshrn_n_u16(q14, 6);
		vst3_u8(out, packed);
		out += 24U;
	}
#endif
	/* 64-bit SWAR loop: 2 samples -> 6 bytes per iteration. */
	for (; k + 2U <= elems; k += 2U) {
		uint32_t w0 = words[k + 0U];
		uint32_t w1 = words[k + 1U];
		uint32_t p0 = ((w0 >> 18) & 0xffU) |
			      ((((w0 << 2) & 0xf0U) | ((w0 >> 26) & 0x0fU)) << 8) |
			      (((w0 >> 6) & 0xffU) << 16) |
			      (((w1 >> 18) & 0xffU) << 24);
		uint16_t p1 = (uint16_t)((((w1 << 2) & 0xf0U) | ((w1 >> 26) & 0x0fU)) |
					 (((w1 >> 6) & 0xffU) << 8));

		put_le32(out, p0);
		put_le16(out + 4, p1);
		out += 6U;
	}
	if (k < elems) {
		uint32_t w0 = words[k];

		out[0] = (uint8_t)(w0 >> 18);
		out[1] = (uint8_t)(((w0 << 2) & 0xf0U) | ((w0 >> 26) & 0x0fU));
		out[2] = (uint8_t)(w0 >> 6);
	}
}

/* Raw 14-bit word -> normalized CF32 ([-1.0, +1.0), scale = 1/8192). */
void soapy_conv_raw14_to_cf32(const uint32_t *words, size_t elems, float *out_iq)
{
	const float inv = 1.0f / 8192.0f;
	size_t k = 0;

#if defined(SOAPY_HAVE_NEON)
	const float32x4_t vinv = vdupq_n_f32(inv);

	for (; k + 4U <= elems; k += 4U) {
		int32x4_t w = vreinterpretq_s32_u32(vld1q_u32(words + k));
		float32x4x2_t iq;

		iq.val[0] = vmulq_f32(vcvtq_f32_s32(vshrq_n_s32(vshlq_n_s32(w, 2), 18)), vinv);
		iq.val[1] = vmulq_f32(vcvtq_f32_s32(vshrq_n_s32(vshlq_n_s32(w, 18), 18)), vinv);
		vst2q_f32(out_iq + 2U * k, iq);
	}
#elif defined(SOAPY_HAVE_SSE2)
	const __m128 vinv = _mm_set1_ps(inv);

	for (; k + 4U <= elems; k += 4U) {
		__m128i w = _mm_loadu_si128((const __m128i *)(words + k));
		__m128 i = _mm_mul_ps(_mm_cvtepi32_ps(_mm_srai_epi32(_mm_slli_epi32(w, 2), 18)), vinv);
		__m128 q = _mm_mul_ps(_mm_cvtepi32_ps(_mm_srai_epi32(_mm_slli_epi32(w, 18), 18)), vinv);

		_mm_storeu_ps(out_iq + 2U * k + 0U, _mm_unpacklo_ps(i, q));
		_mm_storeu_ps(out_iq + 2U * k + 4U, _mm_unpackhi_ps(i, q));
	}
#endif
	for (; k < elems; k++) {
		uint32_t w = words[k];
		int32_t si = (int32_t)(w << 2) >> 18;
		int32_t sq = (int32_t)(w << 18) >> 18;

		out_iq[2U * k + 0U] = (float)si * inv;
		out_iq[2U * k + 1U] = (float)sq * inv;
	}
}

void soapy_conv_cs16_to_cs12(const int16_t *in_iq, size_t elems, uint8_t *out)
{
	size_t k = 0;

#if defined(SOAPY_HAVE_NEON)
	const uint16x8_t mask_f0 = vdupq_n_u16(0x00f0U);

	for (; k + 8U <= elems; k += 8U) {
		uint16x8x2_t iq = vld2q_u16((const uint16_t *)(in_iq + 2U * k));
		uint8x8x3_t packed;

		packed.val[0] = vshrn_n_u16(iq.val[0], 4);
		packed.val[1] = vmovn_u16(vorrq_u16(vandq_u16(iq.val[1], mask_f0),
						    vshrq_n_u16(iq.val[0], 12)));
		packed.val[2] = vshrn_n_u16(iq.val[1], 8);
		vst3_u8(out, packed);
		out += 24U;
	}
#endif
	for (; k + 2U <= elems; k += 2U) {
		uint16_t i0 = (uint16_t)in_iq[2U * k + 0U];
		uint16_t q0 = (uint16_t)in_iq[2U * k + 1U];
		uint16_t i1 = (uint16_t)in_iq[2U * k + 2U];
		uint16_t q1 = (uint16_t)in_iq[2U * k + 3U];
		uint64_t w = (uint64_t)i0 | ((uint64_t)q0 << 16) |
			     ((uint64_t)i1 << 32) | ((uint64_t)q1 << 48);
		uint32_t p0 = (uint32_t)((w >> 4) & 0xffU) |
			      (uint32_t)((((w >> 16) & 0xf0U) | ((w >> 12) & 0x0fU)) << 8) |
			      (uint32_t)(((w >> 24) & 0xffU) << 16) |
			      (uint32_t)(((w >> 36) & 0xffU) << 24);
		uint16_t p1 = (uint16_t)(((w >> 48) & 0xf0U) | ((w >> 44) & 0x0fU)) |
			      (uint16_t)(((w >> 56) & 0xffU) << 8);

		put_le32(out, p0);
		put_le16(out + 4, p1);
		out += 6U;
	}
	if (k < elems) {
		uint16_t i0 = (uint16_t)in_iq[2U * k + 0U];
		uint16_t q0 = (uint16_t)in_iq[2U * k + 1U];

		out[0] = (uint8_t)(i0 >> 4);
		out[1] = (uint8_t)((q0 & 0xf0U) | (i0 >> 12));
		out[2] = (uint8_t)(q0 >> 8);
	}
}

void soapy_conv_cs16_to_cf32(const int16_t *in_iq, size_t elems, float *out_iq)
{
	const float inv = 1.0f / 32768.0f;

	for (size_t k = 0; k < elems * 2U; k++)
		out_iq[k] = (float)in_iq[k] * inv;
}

/* ---- Deterministic mock CW + noise generator ------------------------------------------------- */

void soapy_mock_gen_init(struct soapy_mock_gen *g, double fs_hz, double tone_hz)
{
	const double two_pi = 6.28318530717958647692;

	memset(g, 0, sizeof(*g));
	if (!(fs_hz > 0.0) || !isfinite(fs_hz))
		fs_hz = 40e6;
	if (!isfinite(tone_hz))
		tone_hz = 1e6;
	g->step = two_pi * (tone_hz / fs_hz);
	g->cos_p = 1.0f;
	g->sin_p = 0.0f;
	g->cos_s = (float)cos(g->step);
	g->sin_s = (float)sin(g->step);
	g->lfsr = 0x1a2b3c4dU;
	g->amp = 4096.0f;
}

void soapy_mock_gen_raw14(struct soapy_mock_gen *g, uint32_t *out_words, size_t elems)
{
	const double two_pi = 6.28318530717958647692;

	for (size_t k = 0; k < elems; k++) {
		uint32_t x = g->lfsr;

		x ^= x << 13;
		x ^= x >> 17;
		x ^= x << 5;
		g->lfsr = x;
		int ni = (int)(x & 0x3fU) - 32;
		int nq = (int)((x >> 8) & 0x3fU) - 32;
		int i14 = (int)(g->cos_p * g->amp) + ni;
		int q14 = (int)(g->sin_p * g->amp) + nq;

		if (i14 > 8191)
			i14 = 8191;
		else if (i14 < -8192)
			i14 = -8192;
		if (q14 > 8191)
			q14 = 8191;
		else if (q14 < -8192)
			q14 = -8192;

		out_words[k] = (((uint32_t)i14 & 0x3fffU) << 16) | ((uint32_t)q14 & 0x3fffU);

		float nc = g->cos_p * g->cos_s - g->sin_p * g->sin_s;
		float ns = g->cos_p * g->sin_s + g->sin_p * g->cos_s;

		g->cos_p = nc;
		g->sin_p = ns;
		g->phase += g->step;
		if (++g->renorm_ctr >= 1024U) {
			g->renorm_ctr = 0;
			g->phase = remainder(g->phase, two_pi);
			g->cos_p = (float)cos(g->phase);
			g->sin_p = (float)sin(g->phase);
		}
	}
}
