// SPDX-License-Identifier: MIT
/*
 * Pure C11 unit tests for T1-07 (w1700k-ddcd DSP, CS16/CF32/CU8 packing, rtl_tcp protocol):
 *   1. Complex NCO + cascading half-band FIR frequency accuracy & >55 dB stopband rejection
 *   2. All power-of-2 decimation factors (1, 2, 4, 8, 16, 32, 64, 128)
 *   3. MT7996 14-bit raw word unpack (I in [29:16], Q in [13:0])
 *   4. CS16 / CF32 / CU8 output packing & saturation clamping
 *   5. rtl_tcp 12-byte RTL0 header + 5-byte big-endian command parser & digital/LO tuning
 *   6. Band LO & unicast IPv4 validators
 */
#define _GNU_SOURCE
#include "ddc.h"

#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_nco_and_halfband_stopband(void)
{
	const double two_pi = 6.28318530717958647692;
	const double fs_in = 80e6;
	const size_t n_in = 16384u;
	int16_t *in_iq = malloc(n_in * 2u * sizeof(int16_t));
	uint8_t *out_bytes = malloc(n_in * 8u);

	assert(in_iq && out_bytes);

	/* 1) In-band tone at +10.0 MHz shifted by offset_hz = +10.0 MHz, decim=16 -> 5.0 Msps DC */
	const double amp = 4096.0;	/* 0.5 full scale */

	for (size_t k = 0; k < n_in; k++) {
		double ph = two_pi * (10.0e6 / fs_in) * (double)k;

		in_iq[2 * k] = (int16_t)llround(amp * cos(ph));
		in_iq[2 * k + 1] = (int16_t)llround(amp * sin(ph));
	}
	struct ddc_dsp d;

	ddc_dsp_init(&d, fs_in, 10.0e6, 16u, DDC_FMT_CF32);
	size_t n_out = 0;
	size_t nb = ddc_dsp_process_ci16(&d, in_iq, n_in, out_bytes, n_in * 8u, &n_out);

	assert(n_out == n_in / 16u && nb == n_out * 8u);
	/* Skip initial filter transient (first 64 output samples); verify DC magnitude ~ 0.500 */
	double sum_i = 0.0, sum_q = 0.0;
	size_t skip = 64u, cnt = 0;

	for (size_t k = skip; k < n_out; k++) {
		float fi = 0.0f, fq = 0.0f;

		memcpy(&fi, out_bytes + k * 8u, 4u);
		memcpy(&fq, out_bytes + k * 8u + 4u, 4u);
		sum_i += (double)fi;
		sum_q += (double)fq;
		cnt++;
	}
	double dc_mag = hypot(sum_i / (double)cnt, sum_q / (double)cnt);

	assert(dc_mag > 0.49 && dc_mag < 0.51);

	/* 2) Residual frequency accuracy: tone at +10.25 MHz, offset +10.0 MHz -> +250 kHz at 5.0 Msps */
	for (size_t k = 0; k < n_in; k++) {
		double ph = two_pi * (10.25e6 / fs_in) * (double)k;

		in_iq[2 * k] = (int16_t)llround(amp * cos(ph));
		in_iq[2 * k + 1] = (int16_t)llround(amp * sin(ph));
	}
	ddc_dsp_init(&d, fs_in, 10.0e6, 16u, DDC_FMT_CF32);
	(void)ddc_dsp_process_ci16(&d, in_iq, n_in, out_bytes, n_in * 8u, &n_out);
	/* Correlate against expected +250 kHz at fs_out = 5.0 Msps vs wrong -250 kHz */
	double corr_pos_i = 0.0, corr_pos_q = 0.0, corr_neg_i = 0.0, corr_neg_q = 0.0;

	for (size_t k = skip; k < n_out; k++) {
		float fi = 0.0f, fq = 0.0f;

		memcpy(&fi, out_bytes + k * 8u, 4u);
		memcpy(&fq, out_bytes + k * 8u + 4u, 4u);
		double ph = two_pi * (0.25e6 / 5.0e6) * (double)k;
		double c = cos(ph), s = sin(ph);

		corr_pos_i += (double)fi * c + (double)fq * s;
		corr_pos_q += (double)fq * c - (double)fi * s;
		corr_neg_i += (double)fi * c - (double)fq * s;
		corr_neg_q += (double)fq * c + (double)fi * s;
	}
	double mag_pos = hypot(corr_pos_i, corr_pos_q) / (double)cnt;
	double mag_neg = hypot(corr_neg_i, corr_neg_q) / (double)cnt;

	assert(mag_pos > 0.48 && mag_pos < 0.52);
	assert(mag_neg < 0.01);

	/* 3) Stopband rejection: out-of-band interferer at +14.0 MHz (+4 MHz from +10 MHz VFO, > fs_out/2=2.5 MHz) */
	for (size_t k = 0; k < n_in; k++) {
		double ph = two_pi * (14.0e6 / fs_in) * (double)k;

		in_iq[2 * k] = (int16_t)llround(amp * cos(ph));
		in_iq[2 * k + 1] = (int16_t)llround(amp * sin(ph));
	}
	ddc_dsp_init(&d, fs_in, 10.0e6, 16u, DDC_FMT_CF32);
	(void)ddc_dsp_process_ci16(&d, in_iq, n_in, out_bytes, n_in * 8u, &n_out);
	double pwr = 0.0;

	for (size_t k = skip; k < n_out; k++) {
		float fi = 0.0f, fq = 0.0f;

		memcpy(&fi, out_bytes + k * 8u, 4u);
		memcpy(&fq, out_bytes + k * 8u + 4u, 4u);
		pwr += (double)fi * (double)fi + (double)fq * (double)fq;
	}
	double rms_rej = sqrt(pwr / (double)cnt);
	double rej_db = 20.0 * log10(dc_mag / (rms_rej + 1e-12));

	assert(rej_db > 55.0);

	/* 4) Verify all valid decimation factors 1..128 produce exact sample counts */
	const unsigned decs[] = { 1u, 2u, 4u, 8u, 16u, 32u, 64u, 128u };

	for (size_t i = 0; i < sizeof(decs) / sizeof(decs[0]); i++) {
		assert(ddc_decim_valid(decs[i]) == 1);
		ddc_dsp_init(&d, 160e6, 0.0, decs[i], DDC_FMT_CS16);
		size_t ns = 0;
		size_t b = ddc_dsp_process_ci16(&d, in_iq, 2048u, out_bytes, 2048u * 4u, &ns);

		assert(ns == 2048u / decs[i] && b == ns * 4u);
	}
	assert(ddc_decim_valid(0u) == 0);
	assert(ddc_decim_valid(3u) == 0);
	assert(ddc_decim_valid(256u) == 0);

	free(in_iq);
	free(out_bytes);
}

static void test_unpack_and_packing(void)
{
	/* MT7996 raw 14-bit word: I in [29:16], Q in [13:0] */
	uint32_t words[4];
	int16_t iq[8];

	words[0] = ((uint32_t)(8191 & 0x3fff) << 16) | (uint32_t)((-8192) & 0x3fff);
	words[1] = ((uint32_t)((-1) & 0x3fff) << 16) | (uint32_t)(1234 & 0x3fff) | 0xc000c000u; /* spare bits ignored */
	words[2] = 0u;
	words[3] = ((uint32_t)((-4096) & 0x3fff) << 16) | (uint32_t)(4095 & 0x3fff);
	ddc_unpack_raw14(words, 4u, iq);
	assert(iq[0] == 8191 && iq[1] == -8192);
	assert(iq[2] == -1 && iq[3] == 1234);
	assert(iq[4] == 0 && iq[5] == 0);
	assert(iq[6] == -4096 && iq[7] == 4095);

	/* CS16 packing + clamp */
	uint8_t b[8];

	assert(ddc_pack_sample(DDC_FMT_CS16, 40000.0f, -40000.0f, 127.0f / 8192.0f, b) == 4u);
	int16_t si = (int16_t)((uint16_t)b[0] | ((uint16_t)b[1] << 8));
	int16_t sq = (int16_t)((uint16_t)b[2] | ((uint16_t)b[3] << 8));

	assert(si == 32767 && sq == -32768);

	/* CF32 packing */
	assert(ddc_pack_sample(DDC_FMT_CF32, 4096.0f, -2048.0f, 127.0f / 8192.0f, b) == 8u);
	float fi = 0.0f, fq = 0.0f;

	memcpy(&fi, b, 4u);
	memcpy(&fq, b + 4u, 4u);
	assert(fabsf(fi - 0.5f) < 1e-6f && fabsf(fq - (-0.25f)) < 1e-6f);

	/* CU8 (rtl_tcp) packing + clamp */
	assert(ddc_pack_sample(DDC_FMT_CU8, 0.0f, 8192.0f, 127.0f / 8192.0f, b) == 2u);
	assert((b[0] == 127 || b[0] == 128) && b[1] == 255);
	assert(ddc_pack_sample(DDC_FMT_CU8, -20000.0f, 20000.0f, 127.0f / 8192.0f, b) == 2u);
	assert(b[0] == 0 && b[1] == 255);
}

static void test_rtltcp_protocol_and_validators(void)
{
	uint8_t hdr[RTLTCP_HDR_BYTES];

	rtltcp_build_header(hdr, RTLTCP_TUNER_R820T, RTLTCP_GAIN_COUNT);
	assert(memcmp(hdr, "RTL0", 4) == 0);
	assert(hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] == 5);
	assert(hdr[8] == 0 && hdr[9] == 0 && hdr[10] == 0 && hdr[11] == 29);

	struct rtltcp_state rt;

	memset(&rt, 0, sizeof(rt));
	ddc_tcp_client_reset(&rt.client, -1);
	ddc_dsp_init(&rt.dsp, 80e6, 0.0, 32u, DDC_FMT_CU8);

	/* SET_FREQ inside ±0.45 * 80 MHz -> digital NCO shift, no LO retune */
	uint8_t c_freq[5] = { RTLTCP_CMD_SET_FREQ, 0x91, 0xd8, 0xc0, 0x80 }; /* 2446901376 Hz */
	struct rtltcp_cmd cmd;
	int want_retune = 0;
	double new_lo = 0.0;

	rtltcp_decode_cmd(c_freq, &cmd);
	assert(cmd.cmd == RTLTCP_CMD_SET_FREQ && cmd.param == 2446901376u);
	rtltcp_apply_cmd(&rt, &cmd, 0, 2442e6, 80e6, &want_retune, &new_lo);
	assert(want_retune == 0);
	assert(fabs(rt.dsp.offset_hz - (2446901376.0 - 2442e6)) < 1.0);

	/* SET_FREQ outside ±36 MHz (2500 MHz) on Band 0 -> requests LO retune */
	uint32_t f2500 = 2500000000u;
	uint8_t c_freq2[5] = {
		RTLTCP_CMD_SET_FREQ,
		(uint8_t)(f2500 >> 24), (uint8_t)(f2500 >> 16), (uint8_t)(f2500 >> 8), (uint8_t)f2500
	};
	rtltcp_decode_cmd(c_freq2, &cmd);
	rtltcp_apply_cmd(&rt, &cmd, 0, 2442e6, 80e6, &want_retune, &new_lo);
	assert(want_retune == 1 && fabs(new_lo - 2500e6) < 1.0);

	/* Same 2.5 GHz SET_FREQ on Band 1 (5 GHz) MUST NOT request out-of-band LO retune */
	want_retune = -1;
	new_lo = 0.0;
	rtltcp_apply_cmd(&rt, &cmd, 1, 5250e6, 80e6, &want_retune, &new_lo);
	assert(want_retune == 0);
	assert(fabs(rt.dsp.offset_hz - (-80e6 * 0.45)) < 1.0);

	/* Same 2.5 GHz SET_FREQ on Band 2 (6 GHz) MUST NOT request out-of-band LO retune */
	want_retune = -1;
	rtltcp_apply_cmd(&rt, &cmd, 2, 6105e6, 80e6, &want_retune, &new_lo);
	assert(want_retune == 0);
	assert(fabs(rt.dsp.offset_hz - (-80e6 * 0.45)) < 1.0);

	/* SET_SAMPLE_RATE 5 Msps at 80 Msps -> decim 16 */
	uint32_t r5m = 5000000u;
	uint8_t c_rate[5] = {
		RTLTCP_CMD_SET_SAMPLE_RATE,
		(uint8_t)(r5m >> 24), (uint8_t)(r5m >> 16), (uint8_t)(r5m >> 8), (uint8_t)r5m
	};
	rtltcp_decode_cmd(c_rate, &cmd);
	rtltcp_apply_cmd(&rt, &cmd, 0, 2442e6, 80e6, &want_retune, &new_lo);
	assert(rt.dsp.decim == 16u && rt.sample_rate_hz == 5000000u);

	/* SET_GAIN_MODE, SET_GAIN, SET_FREQ_CORR (-12 ppm) */
	uint8_t c_gm[5] = { RTLTCP_CMD_SET_GAIN_MODE, 0, 0, 0, 1 };
	uint8_t c_g[5] = { RTLTCP_CMD_SET_GAIN, 0, 0, 0x01, 0x2c }; /* 300 = 30.0 dB */
	uint8_t c_ppm[5] = { RTLTCP_CMD_SET_FREQ_CORR, 0xff, 0xff, 0xff, 0xf4 }; /* -12 */

	rtltcp_decode_cmd(c_gm, &cmd);
	rtltcp_apply_cmd(&rt, &cmd, 0, 2442e6, 80e6, NULL, NULL);
	rtltcp_decode_cmd(c_g, &cmd);
	rtltcp_apply_cmd(&rt, &cmd, 0, 2442e6, 80e6, NULL, NULL);
	rtltcp_decode_cmd(c_ppm, &cmd);
	rtltcp_apply_cmd(&rt, &cmd, 0, 2442e6, 80e6, NULL, NULL);
	assert(rt.gain_mode == 1 && rt.gain_tenth_db == 300 && rt.ppm == -12 && rt.cmds_rx == 8);

	/* Band LO & unicast IPv4 validators */
	assert(ddc_valid_lo_for_band(0, 2442e6) == 1);
	assert(ddc_valid_lo_for_band(0, 5250e6) == 0);
	assert(ddc_valid_lo_for_band(1, 5250e6) == 1);
	assert(ddc_valid_lo_for_band(2, 6105e6) == 1);
	assert(ddc_valid_lo_for_band(3, 2442e6) == 0);

	assert(ddc_valid_unicast_ipv4("127.0.0.1", NULL) == 1);
	assert(ddc_valid_unicast_ipv4("10.77.0.10", NULL) == 1);
	assert(ddc_valid_unicast_ipv4("0.0.0.0", NULL) == 0);
	assert(ddc_valid_unicast_ipv4("224.0.0.1", NULL) == 0);
	assert(ddc_valid_unicast_ipv4("255.255.255.255", NULL) == 0);
	assert(ddc_valid_unicast_ipv4("not-an-ip", NULL) == 0);
}

struct mock_sink {
	uint8_t wire[1024];
	size_t wire_len;
	int quota;		/* >0 bytes allowed before EAGAIN, 0 = EAGAIN, -1 = EPIPE */
};

static ssize_t mock_send(int fd, const void *buf, size_t len, void *ctx)
{
	(void)fd;
	struct mock_sink *ms = (struct mock_sink *)ctx;

	if (ms->quota < 0) {
		errno = EPIPE;
		return -1;
	}
	if (ms->quota == 0) {
		errno = EAGAIN;
		return -1;
	}
	size_t take = len;

	if ((size_t)ms->quota < take)
		take = (size_t)ms->quota;
	assert(ms->wire_len + take <= sizeof(ms->wire));
	memcpy(ms->wire + ms->wire_len, buf, take);
	ms->wire_len += take;
	ms->quota -= (int)take;
	return (ssize_t)take;
}

static void test_tcp_alignment_preservation(void)
{
	/* 1) CS16 (4 B/sample): partial writes at 5 B (1 B into sample 1), then EAGAIN during rem flush,
	 *    then full flush + next block. Every received 4-byte sample must be intact [tag, tag+1, tag+2, tag+3]. */
	struct ddc_tcp_client cli;
	struct mock_sink sink;
	uint64_t bytes_tx = 0, drops = 0;

	memset(&sink, 0, sizeof(sink));
	ddc_tcp_client_reset(&cli, 42);

	uint8_t blk1[16], blk2[16], blk3[16];

	for (uint8_t i = 0; i < 4; i++) {
		blk1[i * 4 + 0] = (uint8_t)(0x10 + i);
		blk1[i * 4 + 1] = 0xa1;
		blk1[i * 4 + 2] = 0xb2;
		blk1[i * 4 + 3] = (uint8_t)(0xf0 + i);

		blk2[i * 4 + 0] = (uint8_t)(0x20 + i);
		blk2[i * 4 + 1] = 0xa1;
		blk2[i * 4 + 2] = 0xb2;
		blk2[i * 4 + 3] = (uint8_t)(0xe0 + i);

		blk3[i * 4 + 0] = (uint8_t)(0x30 + i);
		blk3[i * 4 + 1] = 0xa1;
		blk3[i * 4 + 2] = 0xb2;
		blk3[i * 4 + 3] = (uint8_t)(0xd0 + i);
	}

	sink.quota = 5;		/* sends sample 0 (4 B) + 1st byte of sample 1, then EAGAIN */
	assert(ddc_tcp_send_aligned_fn(&cli, blk1, sizeof(blk1), 4u, &bytes_tx, &drops, mock_send, &sink) == 0);
	assert(cli.rem_len == 3 && drops == 1);

	sink.quota = 2;		/* flushes 2 of 3 rem bytes, hits EAGAIN -> blk2 dropped cleanly */
	assert(ddc_tcp_send_aligned_fn(&cli, blk2, sizeof(blk2), 4u, &bytes_tx, &drops, mock_send, &sink) == 0);
	assert(cli.rem_len == 1 && drops == 2);

	sink.quota = 100;	/* finishes last 1 rem byte + sends all of blk3 */
	assert(ddc_tcp_send_aligned_fn(&cli, blk3, sizeof(blk3), 4u, &bytes_tx, &drops, mock_send, &sink) == 1);
	assert(cli.rem_len == 0);
	assert(sink.wire_len == 8u + 16u);
	assert(sink.wire_len % 4u == 0u);
	assert(memcmp(sink.wire, blk1, 8u) == 0);
	assert(memcmp(sink.wire + 8u, blk3, 16u) == 0);

	/* 2) CF32 (8 B/sample): split at 11 B (3 B into sample 1) -> stashes 5 B tail */
	memset(&sink, 0, sizeof(sink));
	ddc_tcp_client_reset(&cli, 42);
	uint8_t fblk1[24], fblk2[16];

	for (size_t i = 0; i < sizeof(fblk1); i++)
		fblk1[i] = (uint8_t)(0x40 + i);
	for (size_t i = 0; i < sizeof(fblk2); i++)
		fblk2[i] = (uint8_t)(0x80 + i);

	sink.quota = 11;
	assert(ddc_tcp_send_aligned_fn(&cli, fblk1, sizeof(fblk1), 8u, &bytes_tx, &drops, mock_send, &sink) == 0);
	assert(cli.rem_len == 5);
	sink.quota = 100;
	assert(ddc_tcp_send_aligned_fn(&cli, fblk2, sizeof(fblk2), 8u, &bytes_tx, &drops, mock_send, &sink) == 1);
	assert(cli.rem_len == 0 && sink.wire_len == 16u + 16u);
	assert(memcmp(sink.wire, fblk1, 16u) == 0);
	assert(memcmp(sink.wire + 16u, fblk2, 16u) == 0);

	/* 3) RTL0 12-byte header pre-loaded in rem + CU8 (2 B/sample) split at 0 B, 5 B, then 3 B */
	memset(&sink, 0, sizeof(sink));
	ddc_tcp_client_reset(&cli, 42);
	uint8_t hdr[RTLTCP_HDR_BYTES];

	rtltcp_build_header(hdr, RTLTCP_TUNER_R820T, RTLTCP_GAIN_COUNT);
	memcpy(cli.rem, hdr, RTLTCP_HDR_BYTES);
	cli.rem_len = RTLTCP_HDR_BYTES;

	sink.quota = 0;		/* immediate EAGAIN on connect: header MUST stay queued */
	assert(ddc_tcp_send_aligned_fn(&cli, NULL, 0, RTLTCP_HDR_BYTES, &bytes_tx, &drops, mock_send, &sink) == 0);
	assert(cli.rem_len == RTLTCP_HDR_BYTES);

	uint8_t cu8_1[6] = { 10, 20, 30, 40, 50, 60 };
	uint8_t cu8_2[4] = { 70, 80, 90, 100 };

	sink.quota = 5;		/* sends 5 B of RTL0 header, drops cu8_1 */
	assert(ddc_tcp_send_aligned_fn(&cli, cu8_1, sizeof(cu8_1), 2u, &bytes_tx, &drops, mock_send, &sink) == 0);
	assert(cli.rem_len == 7);

	sink.quota = 10;	/* finishes remaining 7 B of RTL0 + 3 B of cu8_1 (1.5 samples -> 1 B rem) */
	assert(ddc_tcp_send_aligned_fn(&cli, cu8_1, sizeof(cu8_1), 2u, &bytes_tx, &drops, mock_send, &sink) == 0);
	assert(cli.rem_len == 1);

	sink.quota = 100;	/* finishes 4th byte of cu8_1 + all of cu8_2 */
	assert(ddc_tcp_send_aligned_fn(&cli, cu8_2, sizeof(cu8_2), 2u, &bytes_tx, &drops, mock_send, &sink) == 1);
	assert(cli.rem_len == 0);
	assert(sink.wire_len == 12u + 4u + 4u);
	assert(memcmp(sink.wire, hdr, 12u) == 0);
	assert(memcmp(sink.wire + 12u, cu8_1, 4u) == 0);
	assert(memcmp(sink.wire + 16u, cu8_2, 4u) == 0);

	/* 4) Fatal error returns -1 */
	sink.quota = -1;
	assert(ddc_tcp_send_aligned_fn(&cli, cu8_2, sizeof(cu8_2), 2u, &bytes_tx, &drops, mock_send, &sink) == -1);
}

int main(void)
{
	test_nco_and_halfband_stopband();
	test_unpack_and_packing();
	test_rtltcp_protocol_and_validators();
	test_tcp_alignment_preservation();
	puts("ddc_check: ALL PASS");
	return 0;
}
