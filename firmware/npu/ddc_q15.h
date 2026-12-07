/* SPDX-License-Identifier: MIT */
/*
 * Pure-integer Q15 DDC kernel shared bit-for-bit between the bare-metal
 * AN7581 RV32IMAC NPU firmware (firmware/npu/main.c) and the Cortex-A53 /
 * host CPU fallback bridge (services/common/src/npu_ddc.c).
 *
 * ZERO floating-point types, ZERO libc calls, ZERO dynamic allocations.
 *
 * DSP stages:
 *   1. Exact MT7996_IQ_GET_I/Q (14-bit signed two's complement) or CS16 unpack
 *      with optional DC subtraction and optional << 1 scaling.
 *   2. Quarter-wave 256-entry Q15 sine/cosine LUT with linear interpolation
 *      (> 90 dB theoretical SFDR) complex NCO mixer:
 *        out_I = round((I * cos - Q * sin) / 32768)
 *        out_Q = round((I * sin + Q * cos) / 32768)
 *      with round-to-nearest and int16 saturation.
 *   3. Cascaded symmetric Q15 half-band decimation FIR filters derived from
 *      services/common/src/ddc_taps.h:
 *        - 7-tap  ddc_hb_first (n_side = 2, -62.9 dB stopband)
 *        - 15-tap ddc_hb_wide  (n_side = 4, -63.3 dB stopband)
 *        - 47-tap ddc_hb_sharp (n_side = 12, -63.6 dB stopband)
 *      supporting /1, /2, /4, /8, and /16 decimation.
 */
#ifndef W1700K_NPU_DDC_Q15_H
#define W1700K_NPU_DDC_Q15_H

#include <stddef.h>
#include <stdint.h>

#include "hw/an7581/npu_ddc_abi.h"
#include "hw/mt7996/iq_format.h"

#define NPU_DDC_Q15_HB_FIRST_SIDE   2u
#define NPU_DDC_Q15_HB_WIDE_SIDE    4u
#define NPU_DDC_Q15_HB_SHARP_SIDE   12u
#define NPU_DDC_Q15_HB_MAX_SIDE     NPU_DDC_Q15_HB_SHARP_SIDE
#define NPU_DDC_Q15_EV_PAD          (2u * NPU_DDC_Q15_HB_MAX_SIDE - 1u)
#define NPU_DDC_Q15_STAGE0_CAP      (NPU_DDC_Q15_EV_PAD + (NPU_DDC_MAX_SAMPLES_PER_JOB / 2u) + 1u)
#define NPU_DDC_Q15_STAGE1_CAP      (NPU_DDC_Q15_EV_PAD + (NPU_DDC_MAX_SAMPLES_PER_JOB / 4u) + 1u)

/* Caller-supplied scratchpad (~12.4 KiB): lives in each hart's 32 KiB banked
 * pool RAM on the AN7581 NPU, or heap/context on the Cortex-A53 CPU fallback. */
struct npu_ddc_q15_scratch {
	int16_t ev_i0[NPU_DDC_Q15_STAGE0_CAP];
	int16_t ev_q0[NPU_DDC_Q15_STAGE0_CAP];
	int16_t od_i0[NPU_DDC_Q15_STAGE0_CAP];
	int16_t od_q0[NPU_DDC_Q15_STAGE0_CAP];
	int16_t ev_i1[NPU_DDC_Q15_STAGE1_CAP];
	int16_t ev_q1[NPU_DDC_Q15_STAGE1_CAP];
	int16_t od_i1[NPU_DDC_Q15_STAGE1_CAP];
	int16_t od_q1[NPU_DDC_Q15_STAGE1_CAP];
};

NPU_DDC_STATIC_ASSERT(sizeof(struct npu_ddc_q15_scratch) + NPU_DDC_HART_STACK_BYTES <= NPU_DDC_HART_POOL_STRIDE,
		      "per-hart Q15 scratchpad + stack exceeds 32 KiB pool RAM bank");

/* Exact Q15 quantization (round(h * 32768)) of services/common/src/ddc_taps.h.
 * Center tap is exact 0.5 = 16384 (1 << 14). */
static const int16_t npu_ddc_q15_hb_first[NPU_DDC_Q15_HB_FIRST_SIDE] = {
	9345, -1165
};

static const int16_t npu_ddc_q15_hb_wide[NPU_DDC_Q15_HB_WIDE_SIDE] = {
	10056, -2480, 770, -165
};

static const int16_t npu_ddc_q15_hb_sharp[NPU_DDC_Q15_HB_SHARP_SIDE] = {
	10387, -3347, 1876, -1208,
	  816,  -556,  375,  -246,
	  155,   -92,   49,   -27
};

/* Quarter-wave Q15 sine LUT: round(32767 * sin(k * (pi/2) / 256)) for k=0..256,
 * plus guard entry [257]=32767 for branchless cos(0) interpolation. */
static const int16_t npu_ddc_q15_sin_qtr[258] = {
	    0,   201,   402,   603,   804,  1005,  1206,  1407,  1608,  1809,  2009,  2210,
	 2410,  2611,  2811,  3012,  3212,  3412,  3612,  3811,  4011,  4210,  4410,  4609,
	 4808,  5007,  5205,  5404,  5602,  5800,  5998,  6195,  6393,  6590,  6786,  6983,
	 7179,  7375,  7571,  7767,  7962,  8157,  8351,  8545,  8739,  8933,  9126,  9319,
	 9512,  9704,  9896, 10087, 10278, 10469, 10659, 10849, 11039, 11228, 11417, 11605,
	11793, 11980, 12167, 12353, 12539, 12725, 12910, 13094, 13279, 13462, 13645, 13828,
	14010, 14191, 14372, 14553, 14732, 14912, 15090, 15269, 15446, 15623, 15800, 15976,
	16151, 16325, 16499, 16673, 16846, 17018, 17189, 17360, 17530, 17700, 17869, 18037,
	18204, 18371, 18537, 18703, 18868, 19032, 19195, 19357, 19519, 19680, 19841, 20000,
	20159, 20317, 20475, 20631, 20787, 20942, 21096, 21250, 21403, 21554, 21705, 21856,
	22005, 22154, 22301, 22448, 22594, 22739, 22884, 23027, 23170, 23311, 23452, 23592,
	23731, 23870, 24007, 24143, 24279, 24413, 24547, 24680, 24811, 24942, 25072, 25201,
	25329, 25456, 25582, 25708, 25832, 25955, 26077, 26198, 26319, 26438, 26556, 26674,
	26790, 26905, 27019, 27133, 27245, 27356, 27466, 27575, 27683, 27790, 27896, 28001,
	28105, 28208, 28310, 28411, 28510, 28609, 28706, 28803, 28898, 28992, 29085, 29177,
	29268, 29358, 29447, 29534, 29621, 29706, 29791, 29874, 29956, 30037, 30117, 30195,
	30273, 30349, 30424, 30498, 30571, 30643, 30714, 30783, 30852, 30919, 30985, 31050,
	31113, 31176, 31237, 31297, 31356, 31414, 31470, 31526, 31580, 31633, 31685, 31736,
	31785, 31833, 31880, 31926, 31971, 32014, 32057, 32098, 32137, 32176, 32213, 32250,
	32285, 32318, 32351, 32382, 32412, 32441, 32469, 32495, 32521, 32545, 32567, 32589,
	32609, 32628, 32646, 32663, 32678, 32692, 32705, 32717, 32728, 32737, 32745, 32752,
	32757, 32761, 32765, 32766, 32767, 32767
};

static inline int16_t npu_ddc_q15_sat16(int32_t x)
{
	if (x > 32767)
		return 32767;
	if (x < -32768)
		return -32768;
	return (int16_t)x;
}

/* Symmetric round-to-nearest divide by 2^15 with zero DC bias and zero UB. */
static inline int32_t npu_ddc_q15_rshift15(int32_t x)
{
	if (x >= 0)
		return (int32_t)(((uint32_t)x + 16384u) >> 15u);
	return -(int32_t)((((uint32_t)0u - (uint32_t)x) + 16384u) >> 15u);
}

/* Quarter-wave LUT lookup + 15-bit linear interpolation for u in [0, 2^30]. */
static inline int16_t npu_ddc_q15_sin_q0(uint32_t u)
{
	uint32_t idx = u >> 22u;
	uint32_t frac = (u >> 7u) & 0x7fffu;
	int32_t y0 = (int32_t)npu_ddc_q15_sin_qtr[idx];
	int32_t y1 = (int32_t)npu_ddc_q15_sin_qtr[idx + 1u];
	int32_t delta = ((y1 - y0) * (int32_t)frac + 16384) >> 15;

	return (int16_t)(y0 + delta);
}

/* Evaluate Q15 (cos(phase), sin(phase)) where phase = 2^32 represents 2*pi rad. */
static inline void npu_ddc_q15_nco_cs(uint32_t phase, int16_t *out_cos, int16_t *out_sin)
{
	uint32_t q = phase >> 30u;
	uint32_t u = phase & 0x3fffffffu;
	int16_t s0 = npu_ddc_q15_sin_q0(u);
	int16_t c0 = npu_ddc_q15_sin_q0(0x40000000u - u);

	switch (q) {
	case 0u:
		*out_cos = c0;
		*out_sin = s0;
		break;
	case 1u:
		*out_cos = (int16_t)(-s0);
		*out_sin = c0;
		break;
	case 2u:
		*out_cos = (int16_t)(-c0);
		*out_sin = (int16_t)(-s0);
		break;
	default:
		*out_cos = s0;
		*out_sin = (int16_t)(-c0);
		break;
	}
}

static inline void npu_ddc_q15_zero_i16(int16_t *dst, uint32_t n)
{
	for (uint32_t i = 0u; i < n; i++)
		dst[i] = 0;
}

/* Unpack sample k from input buffer (MT7996 packed 14-bit word or CS16). */
static inline void npu_ddc_q15_unpack_sample(const void *in_buf, uint32_t k, uint32_t flags,
					     int16_t dc_i, int16_t dc_q,
					     int32_t *out_i, int32_t *out_q)
{
	int32_t xi, xq;

	if (flags & NPU_DDC_FLAG_IN_CS16) {
		const int16_t *cs16 = (const int16_t *)in_buf;
		xi = (int32_t)cs16[2u * k];
		xq = (int32_t)cs16[2u * k + 1u];
	} else {
		const uint32_t *words = (const uint32_t *)in_buf;
		uint32_t w = words[k];
		xi = (int32_t)MT7996_IQ_GET_I(w);
		xq = (int32_t)MT7996_IQ_GET_Q(w);
		if (flags & NPU_DDC_FLAG_MT7996_SHIFT1) {
			xi *= 2;
			xq *= 2;
		}
	}
	if (flags & NPU_DDC_FLAG_DC_SUB) {
		xi -= (int32_t)dc_i;
		xq -= (int32_t)dc_q;
	}
	*out_i = xi;
	*out_q = xq;
}

static inline void npu_ddc_q15_mix_sample(int32_t xi, int32_t xq, uint32_t phase, uint32_t flags,
					  int16_t *out_i, int16_t *out_q)
{
	if (flags & NPU_DDC_FLAG_BYPASS_NCO) {
		*out_i = npu_ddc_q15_sat16(xi);
		*out_q = npu_ddc_q15_sat16(xq);
		return;
	}
	int16_t c, s;
	int32_t ri, rq;

	npu_ddc_q15_nco_cs(phase, &c, &s);
	/* Clamp inputs before 16x16->32 multiply so |xi*c| + |xq*s| <= 2*32768*32767 < INT32_MAX. */
	xi = (int32_t)npu_ddc_q15_sat16(xi);
	xq = (int32_t)npu_ddc_q15_sat16(xq);
	ri = xi * (int32_t)c - xq * (int32_t)s;
	rq = xi * (int32_t)s + xq * (int32_t)c;
	*out_i = npu_ddc_q15_sat16(npu_ddc_q15_rshift15(ri));
	*out_q = npu_ddc_q15_sat16(npu_ddc_q15_rshift15(rq));
}

/* Symmetric Q15 half-band FIR: produces m complex outputs into interleaved out_iq. */
static inline void npu_ddc_q15_hb_to_iq(const int16_t *ev_i, const int16_t *od_i,
					const int16_t *ev_q, const int16_t *od_q,
					int16_t *out_iq, uint32_t m,
					const int16_t *h, uint32_t n_side)
{
	for (uint32_t i = 0u; i < m; i++) {
		int32_t acc_i = (int32_t)od_i[i] * 16384;
		int32_t acc_q = (int32_t)od_q[i] * 16384;

		for (uint32_t j = 0u; j < n_side; j++) {
			int32_t hj = (int32_t)h[j];
			int32_t si = (int32_t)ev_i[i + n_side - 1u - j] + (int32_t)ev_i[i + n_side + j];
			int32_t sq = (int32_t)ev_q[i + n_side - 1u - j] + (int32_t)ev_q[i + n_side + j];

			acc_i += hj * si;
			acc_q += hj * sq;
		}
		out_iq[2u * i] = npu_ddc_q15_sat16(npu_ddc_q15_rshift15(acc_i));
		out_iq[2u * i + 1u] = npu_ddc_q15_sat16(npu_ddc_q15_rshift15(acc_q));
	}
}

/* Symmetric Q15 half-band FIR: produces m (even) complex outputs split into next stage ev/od. */
static inline void npu_ddc_q15_hb_to_pairs(const int16_t *ev_i, const int16_t *od_i,
					   const int16_t *ev_q, const int16_t *od_q,
					   int16_t *dst_ev_i, int16_t *dst_od_i,
					   int16_t *dst_ev_q, int16_t *dst_od_q,
					   uint32_t m, const int16_t *h, uint32_t n_side)
{
	for (uint32_t i = 0u, k = 0u; i < m; i += 2u, k++) {
		int32_t ai0 = (int32_t)od_i[i] * 16384;
		int32_t aq0 = (int32_t)od_q[i] * 16384;
		int32_t ai1 = (int32_t)od_i[i + 1u] * 16384;
		int32_t aq1 = (int32_t)od_q[i + 1u] * 16384;

		for (uint32_t j = 0u; j < n_side; j++) {
			int32_t hj = (int32_t)h[j];
			uint32_t lo = i + n_side - 1u - j;
			uint32_t hi = i + n_side + j;

			ai0 += hj * ((int32_t)ev_i[lo] + (int32_t)ev_i[hi]);
			aq0 += hj * ((int32_t)ev_q[lo] + (int32_t)ev_q[hi]);
			ai1 += hj * ((int32_t)ev_i[lo + 1u] + (int32_t)ev_i[hi + 1u]);
			aq1 += hj * ((int32_t)ev_q[lo + 1u] + (int32_t)ev_q[hi + 1u]);
		}
		dst_ev_i[k] = npu_ddc_q15_sat16(npu_ddc_q15_rshift15(ai0));
		dst_ev_q[k] = npu_ddc_q15_sat16(npu_ddc_q15_rshift15(aq0));
		dst_od_i[k] = npu_ddc_q15_sat16(npu_ddc_q15_rshift15(ai1));
		dst_od_q[k] = npu_ddc_q15_sat16(npu_ddc_q15_rshift15(aq1));
	}
}

/* Execute one burst Q15 DDC job. Returns NPU_DDC_ERR_OK on success. */
static inline uint32_t npu_ddc_q15_exec(const void *in_buf, int16_t *out_iq,
					uint32_t n_samples, int32_t nco_phase_q31,
					int32_t nco_step_q31, uint32_t decim_stage_mask,
					uint32_t flags, int16_t dc_i, int16_t dc_q,
					struct npu_ddc_q15_scratch *scratch,
					uint32_t *out_samples, int32_t *out_end_phase_q31)
{
	const int16_t *stage_taps[4];
	uint32_t stage_sides[4];
	uint32_t n_stages = 0u;
	uint32_t decim;
	uint32_t phase = (uint32_t)nco_phase_q31;
	uint32_t step = (uint32_t)nco_step_q31;

	if (out_samples)
		*out_samples = 0u;
	if (out_end_phase_q31)
		*out_end_phase_q31 = nco_phase_q31;

	if (!in_buf || !out_iq || !scratch)
		return NPU_DDC_ERR_BAD_PHYS;
	if (flags & ~NPU_DDC_FLAG_VALID_MASK)
		return NPU_DDC_ERR_BAD_FLAGS;
	decim = npu_ddc_stage_decim_factor(decim_stage_mask);
	if (decim == 0u)
		return NPU_DDC_ERR_BAD_STAGE;
	if (n_samples == 0u || n_samples > NPU_DDC_MAX_SAMPLES_PER_JOB || (n_samples % decim) != 0u)
		return NPU_DDC_ERR_BAD_SAMPLES;

	/* Cascade order: EXTRA_FIRST (7) -> FIRST (7) -> WIDE (15) -> SHARP (47). */
	if (decim_stage_mask & NPU_DDC_STAGE_EXTRA_FIRST) {
		stage_taps[n_stages] = npu_ddc_q15_hb_first;
		stage_sides[n_stages] = NPU_DDC_Q15_HB_FIRST_SIDE;
		n_stages++;
	}
	if (decim_stage_mask & NPU_DDC_STAGE_FIRST) {
		stage_taps[n_stages] = npu_ddc_q15_hb_first;
		stage_sides[n_stages] = NPU_DDC_Q15_HB_FIRST_SIDE;
		n_stages++;
	}
	if (decim_stage_mask & NPU_DDC_STAGE_WIDE) {
		stage_taps[n_stages] = npu_ddc_q15_hb_wide;
		stage_sides[n_stages] = NPU_DDC_Q15_HB_WIDE_SIDE;
		n_stages++;
	}
	if (decim_stage_mask & NPU_DDC_STAGE_SHARP) {
		stage_taps[n_stages] = npu_ddc_q15_hb_sharp;
		stage_sides[n_stages] = NPU_DDC_Q15_HB_SHARP_SIDE;
		n_stages++;
	}

	/* /1 path: unpack + optional DC subtract + NCO mix directly to out_iq. */
	if (n_stages == 0u) {
		for (uint32_t i = 0u; i < n_samples; i++) {
			int32_t xi, xq;
			int16_t oi, oq;

			npu_ddc_q15_unpack_sample(in_buf, i, flags, dc_i, dc_q, &xi, &xq);
			npu_ddc_q15_mix_sample(xi, xq, phase, flags, &oi, &oq);
			out_iq[2u * i] = oi;
			out_iq[2u * i + 1u] = oq;
			if (!(flags & NPU_DDC_FLAG_BYPASS_NCO))
				phase += step;
		}
		if (out_samples)
			*out_samples = n_samples;
		if (out_end_phase_q31)
			*out_end_phase_q31 = (int32_t)phase;
		return NPU_DDC_ERR_OK;
	}

	/* Decimating path: mix & split directly into stage 0 ev/od with zeroed causal history. */
	{
		uint32_t s0 = stage_sides[0];
		uint32_t ev_off = 2u * s0 - 1u;
		uint32_t od_off = s0;
		uint32_t pairs = n_samples >> 1u;

		npu_ddc_q15_zero_i16(scratch->ev_i0, ev_off);
		npu_ddc_q15_zero_i16(scratch->ev_q0, ev_off);
		npu_ddc_q15_zero_i16(scratch->od_i0, od_off);
		npu_ddc_q15_zero_i16(scratch->od_q0, od_off);

		for (uint32_t k = 0u; k < pairs; k++) {
			int32_t xi0, xq0, xi1, xq1;
			int16_t oi0, oq0, oi1, oq1;

			npu_ddc_q15_unpack_sample(in_buf, 2u * k, flags, dc_i, dc_q, &xi0, &xq0);
			npu_ddc_q15_mix_sample(xi0, xq0, phase, flags, &oi0, &oq0);
			if (!(flags & NPU_DDC_FLAG_BYPASS_NCO))
				phase += step;

			npu_ddc_q15_unpack_sample(in_buf, 2u * k + 1u, flags, dc_i, dc_q, &xi1, &xq1);
			npu_ddc_q15_mix_sample(xi1, xq1, phase, flags, &oi1, &oq1);
			if (!(flags & NPU_DDC_FLAG_BYPASS_NCO))
				phase += step;

			scratch->ev_i0[ev_off + k] = oi0;
			scratch->ev_q0[ev_off + k] = oq0;
			scratch->od_i0[od_off + k] = oi1;
			scratch->od_q0[od_off + k] = oq1;
		}
	}

	/* Ping-pong through cascaded half-band stages. */
	uint32_t m = n_samples >> 1u;
	for (uint32_t st = 0u; st < n_stages; st++) {
		const int16_t *src_ev_i = (st & 1u) ? scratch->ev_i1 : scratch->ev_i0;
		const int16_t *src_ev_q = (st & 1u) ? scratch->ev_q1 : scratch->ev_q0;
		const int16_t *src_od_i = (st & 1u) ? scratch->od_i1 : scratch->od_i0;
		const int16_t *src_od_q = (st & 1u) ? scratch->od_q1 : scratch->od_q0;

		if (st + 1u == n_stages) {
			npu_ddc_q15_hb_to_iq(src_ev_i, src_od_i, src_ev_q, src_od_q,
					     out_iq, m, stage_taps[st], stage_sides[st]);
			break;
		}

		int16_t *dst_ev_i = (st & 1u) ? scratch->ev_i0 : scratch->ev_i1;
		int16_t *dst_ev_q = (st & 1u) ? scratch->ev_q0 : scratch->ev_q1;
		int16_t *dst_od_i = (st & 1u) ? scratch->od_i0 : scratch->od_i1;
		int16_t *dst_od_q = (st & 1u) ? scratch->od_q0 : scratch->od_q1;
		uint32_t s_next = stage_sides[st + 1u];
		uint32_t next_ev_off = 2u * s_next - 1u;
		uint32_t next_od_off = s_next;

		npu_ddc_q15_zero_i16(dst_ev_i, next_ev_off);
		npu_ddc_q15_zero_i16(dst_ev_q, next_ev_off);
		npu_ddc_q15_zero_i16(dst_od_i, next_od_off);
		npu_ddc_q15_zero_i16(dst_od_q, next_od_off);

		npu_ddc_q15_hb_to_pairs(src_ev_i, src_od_i, src_ev_q, src_od_q,
					dst_ev_i + next_ev_off, dst_od_i + next_od_off,
					dst_ev_q + next_ev_off, dst_od_q + next_od_off,
					m, stage_taps[st], stage_sides[st]);
		m >>= 1u;
	}

	if (out_samples)
		*out_samples = n_samples / decim;
	if (out_end_phase_q31)
		*out_end_phase_q31 = (int32_t)phase;
	return NPU_DDC_ERR_OK;
}

#endif /* W1700K_NPU_DDC_Q15_H */
