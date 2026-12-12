/* SPDX-License-Identifier: MIT */
/*
 * Vectorized IQ sample converters (AArch64 NEON, x86_64 SSE2, portable 64-bit SWAR)
 * and deterministic mock CW/noise generator for w1700k-soapyremote.
 */
#ifndef W1700K_SOAPY_CONV_H
#define W1700K_SOAPY_CONV_H

#include <stddef.h>
#include <stdint.h>

enum soapy_sample_fmt {
	SOAPY_FMT_CS16 = 0,
	SOAPY_FMT_CS12 = 1,
	SOAPY_FMT_CF32 = 2,
};

size_t soapy_fmt_elem_bytes(enum soapy_sample_fmt fmt);
const char *soapy_fmt_name(enum soapy_sample_fmt fmt);
int soapy_fmt_parse(const char *name, enum soapy_sample_fmt *out);

/* Convert MT7996 raw 14-bit DMA words (I in [29:16], Q in [13:0]) to full-scale CS16 (I14<<2, Q14<<2). */
void soapy_conv_raw14_to_cs16(const uint32_t *words, size_t elems, int16_t *out_iq);

/* Convert MT7996 raw 14-bit DMA words directly to upstream SoapyRemote CS12 (3 bytes/sample). */
void soapy_conv_raw14_to_cs12(const uint32_t *words, size_t elems, uint8_t *out);

/* Convert MT7996 raw 14-bit DMA words to normalized CF32 ([-1.0, +1.0), scale = 1/8192). */
void soapy_conv_raw14_to_cf32(const uint32_t *words, size_t elems, float *out_iq);

/* Convert full-scale signed CS16 I/Q pairs to exact upstream SoapyRemote CS12. */
void soapy_conv_cs16_to_cs12(const int16_t *in_iq, size_t elems, uint8_t *out);

/* Convert full-scale signed CS16 I/Q pairs to normalized CF32 (scale = 1/32768). */
void soapy_conv_cs16_to_cf32(const int16_t *in_iq, size_t elems, float *out_iq);

/* Deterministic phase-continuous mock CW + low-level LFSR noise generator (in MT7996 raw14 words). */
struct soapy_mock_gen {
	double phase;
	double step;
	float cos_p;
	float sin_p;
	float cos_s;
	float sin_s;
	uint32_t lfsr;
	uint32_t renorm_ctr;
	float amp;		/* in 14-bit units (default ~4096.0 = -6 dBFS) */
};

void soapy_mock_gen_init(struct soapy_mock_gen *g, double fs_hz, double tone_hz);
void soapy_mock_gen_raw14(struct soapy_mock_gen *g, uint32_t *out_words, size_t elems);

#endif /* W1700K_SOAPY_CONV_H */
