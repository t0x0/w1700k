// SPDX-License-Identifier: MIT
/*
 * Sliding-overlap frequency-translating DDC (160/80/40/16/8 Msps -> 8 Msps baseband)
 * with exact MT7996 14-bit IQ unpacking and post-DDC Dual-RX Maximum Ratio Combining (MRC).
 */
#ifndef ISM_DDC_H
#define ISM_DDC_H

#include <stddef.h>
#include <stdint.h>

/* Unpack MT7996 raw 32-bit IQ words (I in [29:16], Q in [13:0], signed 14-bit).
 * Single-RX: n_words -> n_words (I, Q) pairs in out0[2*i], out0[2*i+1].
 * Dual-RX:   n_beats = n_words / 4; w0,w1 -> path 0 (t, t+1), w2,w3 -> path 1 (t, t+1). */
void ism_unpack_mt7996_1rx(const uint32_t *words, size_t n_words, int16_t *out0_iq);
void ism_unpack_mt7996_2rx(const uint32_t *words, size_t n_words,
			   int16_t *out0_iq, int16_t *out1_iq);

/* Stateful frequency-translating DDC from fs_in_hz to ISM_BB_RATE_HZ (8 Msps).
 * Persists NCO phase, stage-1 boxcar accumulator, and stage-2 9-tap FIR history
 * across arbitrary chunk boundaries so multi-chunk frames suffer zero sample drop. */
struct ism_ddc_state {
	uint32_t fs_in_hz;
	uint32_t decim;
	uint32_t d1;
	uint32_t d2;
	double   freq_off_hz;
	double   phase;
	double   phase_step;
	float    hist_r[9];
	float    hist_i[9];
	size_t   h_idx;
	size_t   s1_cnt;
	float    acc_r;
	float    acc_i;
	uint32_t acc_k;
};

void ism_ddc_init(struct ism_ddc_state *st, uint32_t fs_in_hz, double freq_off_hz);

/* Downconvert interleaved int16 IQ (n_in complex pairs) to float out_re/out_im at 8 Msps.
 * Maintains NCO phase continuity across calls. Returns number of output complex samples. */
size_t ism_ddc_process_i16(struct ism_ddc_state *st,
			   const int16_t *in_iq, size_t n_in,
			   float *out_re, float *out_im, size_t max_out);

/* Post-DDC Dual-RX Maximum Ratio Combining (MRC) of baseband paths 0 and 1 in-place into path 0. */
void ism_ddc_mrc_combine(float *re0, float *im0,
			 const float *re1, const float *im1, size_t n);

#endif /* ISM_DDC_H */
