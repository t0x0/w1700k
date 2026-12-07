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

#include <errno.h>
#include <math.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define DDC_TCP_STALL_MS 15000u

static uint64_t rtltcp_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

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
		      int band, double lo_hz, double fs_in,
		      int *want_retune_out, double *new_lo_out)
{
	if (want_retune_out)
		*want_retune_out = 0;
	if (!rt || !c)
		return;
	rt->cmds_rx++;

	switch (c->cmd) {
	case RTLTCP_CMD_SET_FREQ: {
		/* rtl_tcp carries 32-bit Hz (up to ~4.29 GHz, covering all of 2.4 GHz band).
		 * If the requested frequency lies within ±0.45 * fs_in of current LO, tune digitally
		 * via NCO with zero PLL re-lock; otherwise request an LO retune only if valid for
		 * the currently active RF band. */
		double req_hz = (double)c->param;
		double offset = req_hz - lo_hz;
		double max_off = fs_in * 0.45;

		rt->center_hz = (uint64_t)c->param;
		if (fabs(offset) <= max_off) {
			ddc_dsp_init(&rt->dsp, fs_in, offset, rt->dsp.decim, DDC_FMT_CU8);
		} else if (ddc_valid_lo_for_band(band, req_hz)) {
			if (want_retune_out)
				*want_retune_out = 1;
			if (new_lo_out)
				*new_lo_out = req_hz;
			ddc_dsp_init(&rt->dsp, fs_in, 0.0, rt->dsp.decim, DDC_FMT_CU8);
		} else {
			/* Clamp digital offset inside Nyquist if frequency is outside active band */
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

void ddc_tcp_client_reset(struct ddc_tcp_client *cli, int fd)
{
	if (!cli)
		return;
	cli->fd = fd;
	cli->rem_len = 0;
	cli->stall_since_ms = 0;
	memset(cli->rem, 0, sizeof(cli->rem));
}

void ddc_tcp_client_close(struct ddc_tcp_client *cli)
{
	if (!cli)
		return;
	if (cli->fd >= 0)
		close(cli->fd);
	ddc_tcp_client_reset(cli, -1);
}

static ssize_t default_tcp_send(int fd, const void *buf, size_t len, void *ctx)
{
	(void)ctx;
	return send(fd, buf, len, MSG_NOSIGNAL | MSG_DONTWAIT);
}

int ddc_tcp_send_aligned_fn(struct ddc_tcp_client *cli, const uint8_t *buf, size_t len,
			    size_t unit_bytes, uint64_t *bytes_tx, uint64_t *drops,
			    ddc_send_fn send_fn, void *ctx)
{
	if (!cli || cli->fd < 0 || !send_fn)
		return 0;

	/* 1. Flush any pending alignment tail (partial sample or partial RTL0 header) first. */
	while (cli->rem_len > 0) {
		ssize_t n = send_fn(cli->fd, cli->rem, cli->rem_len, ctx);

		if (n > 0) {
			size_t un = (size_t)n;

			cli->stall_since_ms = 0;
			if (bytes_tx)
				*bytes_tx += (uint64_t)un;
			if (un >= cli->rem_len) {
				cli->rem_len = 0;
			} else {
				memmove(cli->rem, cli->rem + un, cli->rem_len - un);
				cli->rem_len = (uint8_t)(cli->rem_len - un);
			}
		} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			/* Still blocked on previous partial unit; drop the new whole block. */
			if (drops && len > 0)
				*drops += 1;
			return 0;
		} else if (n < 0 && errno == EINTR) {
			continue;
		} else {
			return -1;
		}
	}

	if (!buf || len == 0)
		return 1;
	if (unit_bytes == 0 || unit_bytes > DDC_TCP_REM_MAX)
		unit_bytes = 1u;

	/* 2. Send the new block; if EAGAIN interrupts mid-sample, stash only the remaining
	 *    bytes of the interrupted sample in cli->rem so the stream stays byte-aligned. */
	size_t sent = 0;

	while (sent < len) {
		ssize_t n = send_fn(cli->fd, buf + sent, len - sent, ctx);

		if (n > 0) {
			sent += (size_t)n;
			cli->stall_since_ms = 0;
			if (bytes_tx)
				*bytes_tx += (uint64_t)n;
		} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			if (drops)
				*drops += 1;
			if (unit_bytes > 1u && sent > 0 && sent < len) {
				size_t mod = sent % unit_bytes;

				if (mod != 0u) {
					size_t need = unit_bytes - mod;

					if (need <= len - sent && need <= DDC_TCP_REM_MAX) {
						memcpy(cli->rem, buf + sent, need);
						cli->rem_len = (uint8_t)need;
					}
				}
			}
			return 0;
		} else if (n < 0 && errno == EINTR) {
			continue;
		} else {
			return -1;
		}
	}
	return 1;
}

int ddc_tcp_send_aligned(struct ddc_tcp_client *cli, const uint8_t *buf, size_t len,
			 size_t unit_bytes, uint64_t *bytes_tx, uint64_t *drops)
{
	int rc = ddc_tcp_send_aligned_fn(cli, buf, len, unit_bytes, bytes_tx, drops,
					 default_tcp_send, NULL);

	if (rc < 0) {
		ddc_tcp_client_close(cli);
	} else if (rc == 0 && cli && cli->fd >= 0) {
		uint64_t now = rtltcp_now_ms();

		if (cli->stall_since_ms == 0) {
			cli->stall_since_ms = now ? now : 1u;
		} else if (now >= cli->stall_since_ms + DDC_TCP_STALL_MS) {
			ddc_tcp_client_close(cli);
			return -1;
		}
	}
	return rc;
}
