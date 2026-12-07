// SPDX-License-Identifier: MIT
/*
 * T3-04: Strict C unit & DSP verification harness for 4-Channel Simultaneous
 * Analog FPV Raceband Mosaic (160 Msps) in w1700k-fpvd.
 *
 * Compiled and executed under BOTH:
 *   - gcc -Os -Wall -Wextra -Werror -Wstack-usage=16384
 *   - gcc -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
 */
#define _POSIX_C_SOURCE 200809L

#include "fpv.h"
#include "fpv_mosaic.h"
#include "hw/mt7996/iq_format.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parse_jpeg_sof0(const uint8_t *buf, size_t len, int *w, int *h, int *comp)
{
	if (!buf || len < 32 || buf[0] != 0xff || buf[1] != 0xd8)
		return -1;
	if (buf[len - 2] != 0xff || buf[len - 1] != 0xd9)
		return -1;
	size_t i = 2;

	while (i + 4 < len) {
		if (buf[i] != 0xff)
			return -1;
		while (i < len && buf[i] == 0xff)
			i++;
		if (i >= len)
			return -1;
		uint8_t marker = buf[i++];

		if (marker == 0xd9 || marker == 0xda)
			break;
		if (i + 2 > len)
			return -1;
		uint16_t mlen = (uint16_t)(((uint16_t)buf[i] << 8) | buf[i + 1]);

		if (mlen < 2 || i + mlen > len)
			return -1;
		if (marker == 0xc0 && mlen >= 8) {
			*h = (int)(((uint16_t)buf[i + 3] << 8) | buf[i + 4]);
			*w = (int)(((uint16_t)buf[i + 5] << 8) | buf[i + 6]);
			*comp = (int)buf[i + 7];
			return 0;
		}
		i += mlen;
	}
	return -1;
}

static void test_mosaic_plan_validation(void)
{
	struct fpv_mosaic_plan p;
	char err[160] = "";

	/* R1-R4: 5658, 5695, 5732, 5769 -> LO = 5713.5, offsets = -55.5, -18.5, +18.5, +55.5 */
	assert(fpv_mosaic_make_plan("R1-R4", NULL, &p, err, sizeof(err)) == 0);
	assert(strcmp(p.preset, "R1-R4") == 0);
	assert(p.band == 1 && p.rate_msps == 160);
	assert(fabs(p.lo_mhz - 5713.5) < 0.01);
	assert(fabs(p.offset_mhz[0] - (-55.5)) < 0.01);
	assert(fabs(p.offset_mhz[1] - (-18.5)) < 0.01);
	assert(fabs(p.offset_mhz[2] - (+18.5)) < 0.01);
	assert(fabs(p.offset_mhz[3] - (+55.5)) < 0.01);

	/* R5-R8: 5806, 5843, 5880, 5917 -> LO = 5861.5, offsets = -55.5, -18.5, +18.5, +55.5 */
	assert(fpv_mosaic_make_plan("R5-R8", NULL, &p, err, sizeof(err)) == 0);
	assert(strcmp(p.preset, "R5-R8") == 0);
	assert(p.band == 1 && p.rate_msps == 160);
	assert(fabs(p.lo_mhz - 5861.5) < 0.01);
	assert(strcmp(p.ch_ids[0], "R5") == 0 && strcmp(p.ch_ids[3], "R8") == 0);

	/* Custom 5.8 GHz within 128 MHz span: F1..F4 (5740, 5760, 5780, 5800 -> span 60 MHz, LO 5770) */
	const char *const cust_5g[4] = { "F1", "F2", "F3", "F4" };

	assert(fpv_mosaic_make_plan("custom", cust_5g, &p, err, sizeof(err)) == 0);
	assert(strcmp(p.preset, "custom") == 0);
	assert(p.band == 1 && fabs(p.lo_mhz - 5770.0) < 0.01);

	/* Custom 2.4 GHz within 128 MHz span: 2G1..2G4 */
	const char *const cust_2g[4] = { "2G1", "2G2", "2G3", "2G4" };

	assert(fpv_mosaic_make_plan("custom", cust_2g, &p, err, sizeof(err)) == 0);
	assert(p.band == 0 && p.rate_msps == 160);

	/* Reject: span > 128 MHz (R1=5658 .. R8=5917 -> 259 MHz) */
	const char *const too_wide[4] = { "R1", "R4", "R6", "R8" };

	assert(fpv_mosaic_make_plan("custom", too_wide, &p, err, sizeof(err)) != 0);

	/* Reject: mixed bands (5.8G + 2.4G) */
	const char *const mixed[4] = { "R1", "R2", "R3", "2G1" };

	assert(fpv_mosaic_make_plan("custom", mixed, &p, err, sizeof(err)) != 0);

	/* Reject: unknown channel, missing channels, unknown preset */
	const char *const bad_ch[4] = { "R1", "ZZ9", "R3", "R4" };

	assert(fpv_mosaic_make_plan("custom", bad_ch, &p, err, sizeof(err)) != 0);
	assert(fpv_mosaic_make_plan("custom", NULL, &p, err, sizeof(err)) != 0);
	assert(fpv_mosaic_make_plan("R9-R12", NULL, &p, err, sizeof(err)) != 0);
}

static double region_mean_y(const struct fpv_frame *fr, int x0, int x1, int y0, int y1)
{
	double sum = 0.0;
	int cnt = 0;

	for (int y = y0; y < y1; y++) {
		for (int x = x0; x < x1; x++) {
			sum += (double)fr->y[y * FPV_FRAME_W + x];
			cnt++;
		}
	}
	return cnt > 0 ? (sum / (double)cnt) : 0.0;
}

static void test_4carrier_composite_160msps_pipeline(int use_workers)
{
	struct fpv_mosaic_plan plan;
	char err[160] = "";

	assert(fpv_mosaic_make_plan("R1-R4", NULL, &plan, err, sizeof(err)) == 0);

	struct fpv_mosaic *m = calloc(1, sizeof(*m));
	uint8_t *jpg = malloc(FPV_MAX_JPEG_BYTES);
	int16_t *iq160 = malloc(16384 * 2 * sizeof(int16_t));

	assert(m && jpg && iq160);
	assert(fpv_mosaic_init(m, &plan, FPV_STD_AUTO, 1, use_workers) == 0);

	struct fpv_synth_state synths[FPV_MOSAIC_SLOTS];
	double carrier_phase[FPV_MOSAIC_SLOTS] = { 0.0, 0.7, 1.4, 2.1 };
	const int slot_stds[FPV_MOSAIC_SLOTS] = {
		FPV_STD_NTSC, FPV_STD_PAL, FPV_STD_NTSC, FPV_STD_PAL
	};

	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
		fpv_synth_init(&synths[s], slot_stds[s], 1, plan.ch_ids[s], plan.freq_mhz[s]);
		synths[s].pattern_id = s;
	}

	/*
	 * Feed ~61 ms of composite 160 Msps IQ (~9.83M pairs = 600 blocks x 16384 pairs),
	 * enough for >= 2 full fields on both NTSC (16.7 ms) and PAL (20.0 ms).
	 */
	unsigned frames_seen[FPV_MOSAIC_SLOTS] = { 0, 0, 0, 0 };

	for (int blk = 0; blk < 600; blk++) {
		fpv_mosaic_synth_iq160(synths, &plan, carrier_phase, iq160, 16384);
		fpv_mosaic_feed_iq160(m, iq160, 16384, FPV_STD_AUTO, 1);
		unsigned mask = fpv_mosaic_collect_frames(m, (uint64_t)(1000 + blk * 2));

		for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
			if (mask & (1u << (unsigned)s))
				frames_seen[s]++;
		}
	}

	struct fpv_mosaic_slot_stat stats[FPV_MOSAIC_SLOTS];

	fpv_mosaic_get_stats(m, stats);
	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
		assert(frames_seen[s] >= 2);
		assert(stats[s].hsync_locked == 1);
		assert(stats[s].vsync_locked == 1);
		assert(stats[s].locked == 1);
		assert(stats[s].std == slot_stds[s]);
		assert(stats[s].frames >= 2);
		assert(stats[s].hsync_score >= 0.30f);
	}

	/* Verify ZERO cross-channel bleed: each slot's decoded luma matches its own unique pattern */
	/* Slot 0 (pattern 0: descending bars): left quarter brighter than right quarter */
	double s0_left = region_mean_y(&m->slots[0].frame, 10, 40, 60, 90);
	double s0_right = region_mean_y(&m->slots[0].frame, 280, 310, 60, 90);

	assert(s0_left > s0_right + 70.0);

	/* Slot 1 (pattern 1: ascending bars): right quarter brighter than left quarter */
	double s1_left = region_mean_y(&m->slots[1].frame, 10, 40, 60, 90);
	double s1_right = region_mean_y(&m->slots[1].frame, 280, 310, 60, 90);

	assert(s1_right > s1_left + 70.0);

	/* Slot 2 (pattern 2: bright center band): center half brighter than dark flanks */
	double s2_mid = region_mean_y(&m->slots[2].frame, 110, 210, 60, 90);
	double s2_flank = 0.5 * (region_mean_y(&m->slots[2].frame, 10, 50, 60, 90) +
				 region_mean_y(&m->slots[2].frame, 270, 310, 60, 90));

	assert(s2_mid > s2_flank + 70.0);

	/* Slot 3 (pattern 3: top-dark / bottom-bright split): bottom half brighter than top half */
	double s3_top = region_mean_y(&m->slots[3].frame, 40, 280, 50, 90);
	double s3_bot = region_mean_y(&m->slots[3].frame, 40, 280, 150, 190);

	assert(s3_bot > s3_top + 70.0);

	/* Compose 640x480 2x2 mosaic with audio_slot=2 highlight and encode Baseline JPEG */
	fpv_mosaic_compose(m, 2);
	/* Verify audio_slot=2 (bottom-left: x=0..319, y=240..479) top border is highlighted (Y=235) */
	assert(m->comp_y[FPV_FRAME_H * FPV_MOSAIC_W + 40] == 235);

	size_t jlen = fpv_jpeg_encode(m->comp_y, m->comp_u, m->comp_v,
				      FPV_MOSAIC_W, FPV_MOSAIC_H, 1, 78, jpg, FPV_MAX_JPEG_BYTES);
	int w = 0, h = 0, comp = 0;

	assert(jlen > 2000 && jlen < FPV_MAX_JPEG_BYTES);
	assert(parse_jpeg_sof0(jpg, jlen, &w, &h, &comp) == 0);
	assert(w == 640 && h == 480 && comp == 3);

	/* Also verify each individual slot encodes to a valid 320x240 JPEG */
	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
		size_t slen = fpv_jpeg_encode(m->slots[s].frame.y, m->slots[s].frame.u, m->slots[s].frame.v,
					      FPV_FRAME_W, FPV_FRAME_H, 1, 78, jpg, FPV_MAX_JPEG_BYTES);

		assert(slen > 500 && slen < FPV_MAX_JPEG_BYTES);
		assert(parse_jpeg_sof0(jpg, slen, &w, &h, &comp) == 0);
		assert(w == 320 && h == 240 && comp == 3);
	}

	/* Verify runtime reconfigure to R5-R8 without memory leak or crash */
	struct fpv_mosaic_plan plan2;

	assert(fpv_mosaic_make_plan("R5-R8", NULL, &plan2, err, sizeof(err)) == 0);
	fpv_mosaic_reconfigure(m, &plan2, FPV_STD_AUTO, 1);
	fpv_mosaic_get_stats(m, stats);
	assert(strcmp(stats[0].channel, "R5") == 0 && stats[0].freq_mhz == 5806);
	assert(strcmp(stats[3].channel, "R8") == 0 && stats[3].freq_mhz == 5917);

	fpv_mosaic_destroy(m);
	free(m);
	free(jpg);
	free(iq160);
}

static void test_control_json_mosaic_endpoints(void)
{
	struct fpv_app *app = calloc(1, sizeof(*app));

	assert(app != NULL);
	pthread_mutex_init(&app->cfg_lock, NULL);
	pthread_mutex_init(&app->frame_lock, NULL);
	app->band = 1;
	app->freq_mhz = 5769;
	snprintf(app->channel_id, sizeof(app->channel_id), "R4");
	app->req_std = FPV_STD_AUTO;
	app->color_mode = 1;
	app->diversity = 1;
	app->jpeg_quality = 78;
	char err[160] = "";

	assert(fpv_mosaic_make_plan("R1-R4", NULL, &app->mosaic_plan, err, sizeof(err)) == 0);

	/* Enable R1-R4 mosaic */
	assert(fpv_http_apply_control_json(app, "{\"mode\":\"mosaic\",\"preset\":\"R1-R4\"}",
					   err, sizeof(err)) == 0);
	assert(app->mosaic_enabled == 1);
	assert(strcmp(app->mosaic_plan.preset, "R1-R4") == 0);

	/* Audio solo slot valid & invalid */
	assert(fpv_http_apply_control_json(app, "{\"audio_slot\":3}", err, sizeof(err)) == 0);
	assert(app->mosaic_audio_slot == 3);
	assert(fpv_http_apply_control_json(app, "{\"audio_slot\":4}", err, sizeof(err)) != 0);

	/* Custom valid quad */
	assert(fpv_http_apply_control_json(
		       app, "{\"mode\":\"mosaic\",\"preset\":\"custom\",\"channels\":[\"F1\",\"F2\",\"F3\",\"F4\"]}",
		       err, sizeof(err)) == 0);
	assert(strcmp(app->mosaic_plan.preset, "custom") == 0);
	assert(fabs(app->mosaic_plan.lo_mhz - 5770.0) < 0.01);

	/* Reject oversized custom span (> 128 MHz) */
	assert(fpv_http_apply_control_json(
		       app, "{\"mode\":\"mosaic\",\"preset\":\"custom\",\"channels\":[\"R1\",\"R4\",\"R6\",\"R8\"]}",
		       err, sizeof(err)) != 0);

	/* 1-click Focus slot 1 (F2 = 5760 MHz) drops cleanly to single mode */
	assert(fpv_http_apply_control_json(app, "{\"focus_slot\":1}", err, sizeof(err)) == 0);
	assert(app->mosaic_enabled == 0);
	assert(strcmp(app->channel_id, "F2") == 0 && app->freq_mhz == 5760);

	/* Verify status JSON formats cleanly within 8192 bytes without truncation */
	char *jbuf = malloc(8192);

	assert(jbuf != NULL);
	int n = fpv_build_status_json(app, jbuf, 8192);

	assert(n > 200 && n < 8192);
	assert(strstr(jbuf, "\"mosaic\":") != NULL);
	assert(strstr(jbuf, "\"slots\":[") != NULL);

	free(jbuf);
	pthread_mutex_destroy(&app->cfg_lock);
	pthread_mutex_destroy(&app->frame_lock);
	free(app);
}

/*
 * Lock down real MT7996 silicon I/Q bit ordering & spectral sign:
 * Pack a single positive-offset (+55.5 MHz = R4) PAL FM carrier via MT7996_IQ_WORD(i, q)
 * into real 8192-byte slices, unpack via fpv_unpack_mt7996_slice(), and feed the
 * R1-R4 mosaic engine. Slot 3 (+55.5 MHz, R4) MUST lock PAL pattern 3 while slot 0
 * (-55.5 MHz, R1) MUST stay unlocked (proving I+jQ at +f maps to LO+f, no conjugation).
 */
static void test_mt7996_iq_word_sign_and_positive_offset_carrier(void)
{
	struct fpv_mosaic_plan plan;
	char err[160] = "";

	assert(fpv_mosaic_make_plan("R1-R4", NULL, &plan, err, sizeof(err)) == 0);

	struct fpv_mosaic *m = calloc(1, sizeof(*m));
	uint8_t *slice = malloc(FPV_SLICE_BYTES);
	int16_t *unpacked = malloc(FPV_SLICE_SAMPLES * 2 * sizeof(int16_t));
	int16_t bb[257 * 2];

	assert(m && slice && unpacked);
	assert(fpv_mosaic_init(m, &plan, FPV_STD_AUTO, 1, 0) == 0);

	struct fpv_synth_state s_r4;

	fpv_synth_init(&s_r4, FPV_STD_PAL, 1, "R4", 5769);
	s_r4.pattern_id = 3;

	const double w_step = 2.0 * 3.14159265358979323846 * (plan.offset_mhz[3] * 1.0e6) / FPV_MOSAIC_FS_HZ;
	double ph = 0.0;
	uint32_t rng = 0x12345678u;

	/* 3600 slices x 2048 samples @ 160 Msps = 46.08 ms (~2.3 PAL fields) */
	for (int sl = 0; sl < 3600; sl++) {
		fpv_synth_generate_iq20(&s_r4, bb, 256);
		bb[2 * 256]     = bb[2 * 255];
		bb[2 * 256 + 1] = bb[2 * 255 + 1];

		uint32_t *words = (uint32_t *)slice;

		for (int i = 0; i < FPV_SLICE_SAMPLES; i++) {
			int idx = i >> 3;
			float frac = (float)(i & 7) * 0.125f;
			float bi = (1.0f - frac) * (float)bb[2 * idx] + frac * (float)bb[2 * (idx + 1)];
			float bq = (1.0f - frac) * (float)bb[2 * idx + 1] + frac * (float)bb[2 * (idx + 1) + 1];
			float c = (float)cos(ph);
			float sn = (float)sin(ph);
			/* Add realistic ~-50 dB thermal noise floor (12 LSB vs ~4000 LSB carrier) */
			rng ^= rng << 13;
			rng ^= rng >> 17;
			rng ^= rng << 5;
			int ni = (int)(rng & 31u) - 16;
			int nq = (int)((rng >> 8) & 31u) - 16;
			/* Scale within signed 14-bit MT7996 range [-8192, +8191] */
			int iv = (int)(0.5f * (bi * c - bq * sn)) + ni;
			int qv = (int)(0.5f * (bi * sn + bq * c)) + nq;

			if (iv > MT7996_IQ_MAX) iv = MT7996_IQ_MAX;
			if (iv < MT7996_IQ_MIN) iv = MT7996_IQ_MIN;
			if (qv > MT7996_IQ_MAX) qv = MT7996_IQ_MAX;
			if (qv < MT7996_IQ_MIN) qv = MT7996_IQ_MIN;
			words[i] = MT7996_IQ_WORD(iv, qv);

			ph += w_step;
			if (ph > 3.14159265358979323846) ph -= 2.0 * 3.14159265358979323846;
			else if (ph < -3.14159265358979323846) ph += 2.0 * 3.14159265358979323846;
		}
		int np = 0;

		fpv_unpack_mt7996_slice(slice, unpacked, NULL, 0, &np);
		assert(np == FPV_SLICE_SAMPLES);
		fpv_mosaic_feed_iq160(m, unpacked, np, FPV_STD_AUTO, 1);
		(void)fpv_mosaic_collect_frames(m, (uint64_t)(2000 + sl));
	}

	struct fpv_mosaic_slot_stat stats[FPV_MOSAIC_SLOTS];

	fpv_mosaic_get_stats(m, stats);
	/* Slot 3 (+55.5 MHz = R4) MUST lock PAL with pattern 3 (bottom bright > top dark) */
	assert(stats[3].locked == 1);
	assert(stats[3].std == FPV_STD_PAL);
	assert(stats[3].frames >= 1);
	assert(stats[3].hsync_score >= 0.35f);
	double s3_top = region_mean_y(&m->slots[3].frame, 40, 280, 50, 90);
	double s3_bot = region_mean_y(&m->slots[3].frame, 40, 280, 150, 190);

	assert(s3_bot > s3_top + 70.0);

	/* Slot 0 (-55.5 MHz = R1, image frequency) MUST NOT lock, have low H-sync corr & >35 dB lower RSSI! */
	assert(stats[0].locked == 0);
	assert(stats[0].vsync_locked == 0);
	assert(stats[0].hsync_score < 0.20f);
	assert(stats[3].rssi_dbm > stats[0].rssi_dbm + 35.0f);

	fpv_mosaic_destroy(m);
	free(m);
	free(slice);
	free(unpacked);
}

int main(void)
{
	test_mosaic_plan_validation();
	test_4carrier_composite_160msps_pipeline(0);
	test_4carrier_composite_160msps_pipeline(1);
	test_mt7996_iq_word_sign_and_positive_offset_carrier();
	test_control_json_mosaic_endpoints();
	puts("fpv_mosaic_check: ALL PASS");
	return 0;
}
