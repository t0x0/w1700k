// SPDX-License-Identifier: MIT
/*
 * rtl_tcp-compatible protocol parser & header generator for w1700k-ddcd (T1-07).
 *
 * Wire format:
 *   Server -> Client on connect: 12-byte dongle_info_t
 *     [0..3]  "RTL0"
 *     [4..7]  uint32_t tuner_type  (big-endian, 5 = R820T)
 *     [8..11] uint32_t gain_count  (big-endian, 29)
 *   Client -> Server: 5-byte commands
 *     [0]     uint8_t  cmd         (0x01=freq, 0x02=rate, 0x03=gain_mode, 0x04=gain, ...)
 *     [1..4]  uint32_t param       (big-endian)
 *   Server -> Client stream: unsigned 8-bit interleaved I, Q (CU8)
 */
#define _GNU_SOURCE
#include "ddc.h"

#include <math.h>
#include <string.h>

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)((v >> 24) & 0xffu);
	p[1] = (uint8_t)((v >> 16) & 0xffu);
	p[2] = (uint8_t)((v >> 8) & 0xffu);
	p[3] = (uint8_t)(v & 0xffu);
}

static uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) |
	       ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) |
	       (uint32_t)p[3];
}

void rtltcp_build_header(uint8_t out[RTLTCP_HDR_BYTES], uint32_t tuner_type, uint32_t gain_count)
{
	out[0] = 'R';
	out[1] = 'T';
	out[2] = 'L';
	out[3] = '0';
	put_be32(out + 4, tuner_type);
	put_be32(out + 8, gain_count);
}

void rtltcp_decode_cmd(const uint8_t in[RTLTCP_CMD_BYTES], struct rtltcp_cmd *out)
{
	out->cmd = in[0];
	out->param = get_be32(in + 1);
}

unsigned rtltcp_pick_decim(double fs_in, uint32_t req_rate_hz)
{
	static const unsigned factors[] = { 1u, 2u, 4u, 8u, 16u, 32u, 64u, 128u };

	if (fs_in <= 0.0 || req_rate_hz == 0u)
		return 32u;
	double target = (double)req_rate_hz;
	unsigned best = 32u;
	double best_err = 1e30;

	for (size_t i = 0; i < sizeof(factors) / sizeof(factors[0]); i++) {
		double rate = fs_in / (double)factors[i];
		double err = fabs(rate - target);

		if (err < best_err) {
			best_err = err;
			best = factors[i];
		}
	}
	return best;
}

void rtltcp_apply_cmd(struct rtltcp_state *rt, const struct rtltcp_cmd *c,
		      double lo_hz, double fs_in, int *want_retune_out, double *new_lo_out)
{
	if (want_retune_out)
		*want_retune_out = 0;
	if (!rt || !c)
		return;
	rt->cmds_rx++;

	switch (c->cmd) {
	case RTLTCP_CMD_SET_FREQ: {
		/* rtl_tcp carries 32-bit Hz (up to ~4.29 GHz, covering all of 2.4 GHz band).
		 * If the requested frequency lies within ±0.4 * fs_in of current LO, tune digitally
		 * via NCO with zero PLL re-lock; otherwise request an LO retune if in valid W1700K band. */
		double req_hz = (double)c->param;
		double offset = req_hz - lo_hz;
		double max_off = fs_in * 0.45;

		rt->center_hz = (uint64_t)c->param;
		if (fabs(offset) <= max_off) {
			ddc_dsp_init(&rt->dsp, fs_in, offset, rt->dsp.decim, DDC_FMT_CU8);
		} else if (req_hz >= 2070e6 && req_hz <= 2750e6) {
			if (want_retune_out)
				*want_retune_out = 1;
			if (new_lo_out)
				*new_lo_out = req_hz;
			ddc_dsp_init(&rt->dsp, fs_in, 0.0, rt->dsp.decim, DDC_FMT_CU8);
		} else {
			/* Clamp digital offset inside Nyquist if frequency is outside 2.4 GHz band */
			if (offset > max_off)
				offset = max_off;
			if (offset < -max_off)
				offset = -max_off;
			ddc_dsp_init(&rt->dsp, fs_in, offset, rt->dsp.decim, DDC_FMT_CU8);
		}
		break;
	}
	case RTLTCP_CMD_SET_SAMPLE_RATE: {
		unsigned d = rtltcp_pick_decim(fs_in, c->param);

		rt->sample_rate_hz = (uint32_t)llround(fs_in / (double)d);
		ddc_dsp_init(&rt->dsp, fs_in, rt->dsp.offset_hz, d, DDC_FMT_CU8);
		break;
	}
	case RTLTCP_CMD_SET_GAIN_MODE:
		rt->gain_mode = (c->param != 0u) ? 1 : 0;
		break;
	case RTLTCP_CMD_SET_GAIN:
		rt->gain_tenth_db = (int)c->param;
		break;
	case RTLTCP_CMD_SET_FREQ_CORR:
		rt->ppm = (int)(int32_t)c->param;
		break;
	case RTLTCP_CMD_SET_AGC_MODE:
		rt->agc_mode = (c->param != 0u) ? 1 : 0;
		break;
	case RTLTCP_CMD_SET_GAIN_INDEX:
		rt->gain_index = (int)c->param;
		break;
	default:
		break;
	}
}
