// SPDX-License-Identifier: MIT
/*
 * Analog 5.8 GHz & 2.4 GHz FPV FM video DSP pipeline:
 *   1. MT7996 14-bit raw IQ slice unpack (single-RX and dual-RX coherent diversity)
 *   2. 7-tap half-band /2 decimation (40 -> 20 Msps) + SNR-weighted dual-RX diversity
 *   3. Quadrature FM discriminator (phase-difference atan2f, linear across +/-10 MHz)
 *   4. Baseband LPF (/2 -> 10 Msps CVBS) + rolling AFC + H-sync autocorrelation scanner
 *   5. Flywheel H-sync & V-sync PLL + NTSC/PAL auto-detection + Y8/YUV420 decoder
 *   6. Real synthetic NTSC/PAL FM modulator (--demo & unit tests) with color bars + OSD
 */
#include "fpv.h"
#include "hw/mt7996/iq_format.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define FPV_SCAN_RING_CAP  20000  /* 2.0 ms @ 10 Msps (~31 video lines) */
#define FPV_FM_DEV_HZ      4000000.0
#define FPV_FM_RAD_PER_V   ((float)(2.0 * M_PI * FPV_FM_DEV_HZ / FPV_FM_FS_HZ))

static inline float clampf(float x, float lo, float hi)
{
	return x < lo ? lo : (x > hi ? hi : x);
}

static inline uint8_t clamp_u8(float x)
{
	if (x <= 0.0f)
		return 0;
	if (x >= 255.0f)
		return 255;
	return (uint8_t)(x + 0.5f);
}

/* Fast rational atan2f approximation (< 0.004 rad error across full +/-pi). */
static inline float fast_atan2f(float y, float x)
{
	float ay = fabsf(y) + 1e-12f;
	float r, angle;

	if (x >= 0.0f) {
		r = (x - ay) / (x + ay);
		angle = 0.785398163f + (0.1963f * r * r - 0.9817f) * r;
	} else {
		r = (x + ay) / (ay - x);
		angle = 2.356194490f + (0.1963f * r * r - 0.9817f) * r;
	}
	return y < 0.0f ? -angle : angle;
}

/*
 * Unpack an 8192-byte MT7996 IQ slice (2048 32-bit sample words) using the
 * hardware bit layout in include/hw/mt7996/iq_format.h:
 *   - Each 32-bit word packs signed 14-bit I in [29:16] and Q in [13:0]
 *     (I + jQ at +f corresponds to RF LO + f with no spectral inversion).
 *   - Single-RX (64->128 packer): 2048 sequential words -> 2048 pairs on ch0.
 *   - Dual-RX (no packer, 512 x 128-bit beats): each 4-word beat holds
 *     [w0, w1 = path 0 t, t+1; w2, w3 = path 1 t, t+1] -> 1024 pairs/channel.
 */
void fpv_unpack_mt7996_slice(const uint8_t *slice, int16_t *out_ch0, int16_t *out_ch1,
			     int dual_rx, int *n_pairs_out)
{
	const uint32_t *w = (const uint32_t *)slice;

	if (!dual_rx) {
		for (int i = 0; i < FPV_SLICE_SAMPLES; i++) {
			uint32_t word = w[i];

			out_ch0[2 * i]     = (int16_t)MT7996_IQ_GET_I(word);
			out_ch0[2 * i + 1] = (int16_t)MT7996_IQ_GET_Q(word);
		}
		if (n_pairs_out)
			*n_pairs_out = FPV_SLICE_SAMPLES;
		return;
	}
	int beats = FPV_SLICE_SAMPLES / 4;

	for (int b = 0; b < beats; b++) {
		uint32_t w0 = w[4 * b + 0];
		uint32_t w1 = w[4 * b + 1];
		int s0 = 2 * b;
		int s1 = s0 + 1;

		out_ch0[2 * s0]     = (int16_t)MT7996_IQ_GET_I(w0);
		out_ch0[2 * s0 + 1] = (int16_t)MT7996_IQ_GET_Q(w0);
		out_ch0[2 * s1]     = (int16_t)MT7996_IQ_GET_I(w1);
		out_ch0[2 * s1 + 1] = (int16_t)MT7996_IQ_GET_Q(w1);
		if (out_ch1) {
			uint32_t w2 = w[4 * b + 2];
			uint32_t w3 = w[4 * b + 3];

			out_ch1[2 * s0]     = (int16_t)MT7996_IQ_GET_I(w2);
			out_ch1[2 * s0 + 1] = (int16_t)MT7996_IQ_GET_Q(w2);
			out_ch1[2 * s1]     = (int16_t)MT7996_IQ_GET_I(w3);
			out_ch1[2 * s1 + 1] = (int16_t)MT7996_IQ_GET_Q(w3);
		}
	}
	if (n_pairs_out)
		*n_pairs_out = beats * 2;
}

int fpv_demod_init(struct fpv_demod *d, int req_std, int color_mode)
{
	if (!d)
		return -1;
	memset(d, 0, sizeof(*d));
	d->req_std = req_std;
	d->color_mode = color_mode;
	d->detected_std = (req_std == FPV_STD_PAL) ? FPV_STD_PAL : FPV_STD_NTSC;
	d->line_period = (d->detected_std == FPV_STD_PAL) ? FPV_PAL_LINE_SAMPLES : FPV_NTSC_LINE_SAMPLES;
	d->sync_min = -0.30f;
	d->white_max = 1.00f;
	d->blank_lvl = 0.0f;
	d->scan_ring_cap = FPV_SCAN_RING_CAP;
	d->scan_ring = calloc((size_t)d->scan_ring_cap, sizeof(float));
	if (!d->scan_ring)
		return -1;
	memset(d->work_y, 16, sizeof(d->work_y));
	memset(d->work_u, 128, sizeof(d->work_u));
	memset(d->work_v, 128, sizeof(d->work_v));
	return 0;
}

void fpv_demod_free(struct fpv_demod *d)
{
	if (!d)
		return;
	free(d->scan_ring);
	d->scan_ring = NULL;
	d->scan_ring_cap = 0;
}

void fpv_demod_reset(struct fpv_demod *d)
{
	if (!d)
		return;
	float *ring = d->scan_ring;
	int cap = d->scan_ring_cap;
	int req = d->req_std;
	int col = d->color_mode;

	memset(d, 0, sizeof(*d));
	d->scan_ring = ring;
	d->scan_ring_cap = cap;
	d->req_std = req;
	d->color_mode = col;
	d->detected_std = (req == FPV_STD_PAL) ? FPV_STD_PAL : FPV_STD_NTSC;
	d->line_period = (d->detected_std == FPV_STD_PAL) ? FPV_PAL_LINE_SAMPLES : FPV_NTSC_LINE_SAMPLES;
	d->sync_min = -0.30f;
	d->white_max = 1.00f;
	d->blank_lvl = 0.0f;
	if (ring && cap > 0)
		memset(ring, 0, (size_t)cap * sizeof(float));
	memset(d->work_y, 16, sizeof(d->work_y));
	memset(d->work_u, 128, sizeof(d->work_u));
	memset(d->work_v, 128, sizeof(d->work_v));
}

/* Normalized lag autocorrelation of negative sync-tip pulses at lag L. */
static float sync_lag_corr(const float *x, int n, int lag, float thr, float duty)
{
	if (lag <= 0 || lag >= n - 64)
		return 0.0f;
	double num = 0.0, e0 = 0.0, e1 = 0.0;
	int lim = n - lag;

	for (int i = 0; i < lim; i += 2) {
		double a = (x[i] < thr ? 1.0 : 0.0) - (double)duty;
		double b = (x[i + lag] < thr ? 1.0 : 0.0) - (double)duty;

		num += a * b;
		e0 += a * a;
		e1 += b * b;
	}
	double den = sqrt(e0 * e1);

	if (den < 1e-6)
		return 0.0f;
	return (float)(num / den);
}

/*
 * H-Sync periodicity detector: extracts negative sync-tip pulses (invariant to scene
 * luminance / vertical bars) and compares normalized autocorrelation at exact
 * NTSC (15.734 kHz -> 636/1271/3178) and PAL (15.625 kHz -> 640/1280/3200) lags
 * against off-period lags (512, 576, 710).
 */
void fpv_detect_hsync(const float *cvbs, int n, struct fpv_hsync_result *out)
{
	memset(out, 0, sizeof(*out));
	if (!cvbs || n < 4096)
		return;

	float vmin = cvbs[0], vmax = cvbs[0];

	for (int i = 1; i < n; i += 2) {
		if (cvbs[i] < vmin) vmin = cvbs[i];
		if (cvbs[i] > vmax) vmax = cvbs[i];
	}
	float span = vmax - vmin;

	if (span < 0.08f)
		return;

	float thr = vmin + 0.16f * span;
	int below = 0, total = 0;

	for (int i = 0; i < n; i += 2) {
		if (cvbs[i] < thr)
			below++;
		total++;
	}
	float duty = (float)below / (float)(total > 0 ? total : 1);

	/* Valid CVBS sync duty cycle is ~5%..25% (7.4% nominal H-sync + V-sync lines) */
	if (duty < 0.015f || duty > 0.45f)
		return;

	float r_ntsc1 = sync_lag_corr(cvbs, n, 636, thr, duty);
	float r_ntsc2 = sync_lag_corr(cvbs, n, 1271, thr, duty);
	float r_ntsc5 = sync_lag_corr(cvbs, n, 3178, thr, duty);

	float r_pal1  = sync_lag_corr(cvbs, n, 640, thr, duty);
	float r_pal2  = sync_lag_corr(cvbs, n, 1280, thr, duty);
	float r_pal5  = sync_lag_corr(cvbs, n, 3200, thr, duty);

	float r_off1 = sync_lag_corr(cvbs, n, 512, thr, duty);
	float r_off2 = sync_lag_corr(cvbs, n, 576, thr, duty);
	float r_off3 = sync_lag_corr(cvbs, n, 710, thr, duty);
	float off_max = r_off1;

	if (r_off2 > off_max) off_max = r_off2;
	if (r_off3 > off_max) off_max = r_off3;
	if (off_max < 0.0f) off_max = 0.0f;

	float s_ntsc = 0.35f * r_ntsc1 + 0.30f * r_ntsc2 + 0.35f * r_ntsc5 - 0.50f * off_max;
	float s_pal  = 0.35f * r_pal1  + 0.30f * r_pal2  + 0.35f * r_pal5  - 0.50f * off_max;

	out->ntsc_score = clampf(s_ntsc, 0.0f, 1.0f);
	out->pal_score  = clampf(s_pal,  0.0f, 1.0f);

	if (out->ntsc_score >= out->pal_score) {
		out->best_score = out->ntsc_score;
		out->detected_std = (out->best_score >= 0.35f) ? FPV_STD_NTSC : FPV_STD_AUTO;
	} else {
		out->best_score = out->pal_score;
		out->detected_std = (out->best_score >= 0.35f) ? FPV_STD_PAL : FPV_STD_AUTO;
	}
	out->video_detected = (out->best_score >= 0.35f) ? 1 : 0;
}

/* Rasterize one decoded CVBS line into working YUV420 frame buffer. */
static void rasterize_line(struct fpv_demod *d, int active_row)
{
	if (active_row < 0 || active_row >= FPV_FRAME_H)
		return;
	int n = d->line_buf_len;

	if (n < 560)
		return;

	/* Measure back-porch blanking level (55..85 samples = 5.5..8.5 us after H-sync edge) */
	float bp_sum = 0.0f;
	int bp_n = 0;

	for (int i = 55; i < 85 && i < n; i++) {
		bp_sum += d->line_buf[i];
		bp_n++;
	}
	float blank = (bp_n > 0) ? (bp_sum / (float)bp_n) : d->blank_lvl;

	d->blank_lvl = 0.90f * d->blank_lvl + 0.10f * blank;

	/* Sync depth gives automatic gain scale (nominal blank - sync = 0.30 V, white - blank = 1.00 V) */
	float sync_depth = d->blank_lvl - d->sync_min;

	if (sync_depth < 0.08f)
		sync_depth = 0.30f;
	float white_span = sync_depth * (1.0f / 0.30f);

	/* Active video spans 10.5 us .. 62.0 us (samples 105 .. 620 @ 10 Msps) */
	const float start_s = 105.0f;
	const float span_s = 512.0f;
	uint8_t *y_row = d->work_y + active_row * FPV_FRAME_W;

	/* Optional colorburst phase lock in back porch (samples 53..78 @ 10 Msps) */
	int do_color = d->color_mode;
	double sc_w = 2.0 * M_PI *
		((d->detected_std == FPV_STD_PAL) ? FPV_PAL_SC_HZ : FPV_NTSC_SC_HZ) / FPV_CVBS_FS_HZ;
	float ref_cos = 1.0f, ref_sin = 0.0f;
	float burst_amp = 0.0f;

	if (do_color) {
		double bi = 0.0, bq = 0.0;
		int bn = 0;

		for (int i = 53; i < 78 && i < n; i++) {
			double v = (double)(d->line_buf[i] - d->blank_lvl);
			double ang = sc_w * (double)i;

			bi += v * cos(ang);
			bq += v * sin(ang);
			bn++;
		}
		if (bn > 0) {
			bi = (2.0 * bi) / (double)bn;
			bq = (2.0 * bq) / (double)bn;
			burst_amp = (float)hypot(bi, bq);
			/* Color killer: require meaningful burst amplitude relative to sync depth */
			if (burst_amp > 0.04f * white_span) {
				/* Colorburst lies along -U (180 deg) in NTSC/PAL; invert to align +U */
				ref_cos = (float)(-bi / (double)burst_amp);
				ref_sin = (float)(-bq / (double)burst_amp);
			} else {
				do_color = 0;
			}
		} else {
			do_color = 0;
		}
	}

	uint8_t *u_row = d->work_u + (active_row / 2) * (FPV_FRAME_W / 2);
	uint8_t *v_row = d->work_v + (active_row / 2) * (FPV_FRAME_W / 2);
	int update_uv = ((active_row & 1) == 0);

	for (int x = 0; x < FPV_FRAME_W; x++) {
		float fpos = start_s + ((float)x * span_s) / (float)FPV_FRAME_W;
		int idx = (int)fpos;

		if (idx < 1) idx = 1;
		if (idx >= n - 2) idx = n - 2;
		/* 3-tap luma box average suppresses chroma subcarrier dot-crawl */
		float raw = 0.25f * d->line_buf[idx - 1] + 0.50f * d->line_buf[idx] + 0.25f * d->line_buf[idx + 1];
		float norm_y = (raw - d->blank_lvl) / white_span;

		y_row[x] = clamp_u8(16.0f + norm_y * 219.0f);

		if (update_uv && (x & 1) == 0) {
			if (do_color) {
				/* 4-sample quadrature chroma demod centered on idx */
				double ci = 0.0, cq = 0.0;

				for (int k = -2; k <= 2; k++) {
					int j = idx + k;

					if (j < 0 || j >= n)
						continue;
					double cv = (double)(d->line_buf[j] - raw);
					double ang = sc_w * (double)j;

					ci += cv * cos(ang);
					cq += cv * sin(ang);
				}
				ci *= 0.4;
				cq *= 0.4;
				/* Rotate by recovered colorburst phase */
				float u_val = (float)(ci * ref_cos + cq * ref_sin) / white_span;
				float v_val = (float)(-ci * ref_sin + cq * ref_cos) / white_span;

				u_row[x >> 1] = clamp_u8(128.0f + u_val * 224.0f);
				v_row[x >> 1] = clamp_u8(128.0f + v_val * 224.0f);
			} else {
				u_row[x >> 1] = 128;
				v_row[x >> 1] = 128;
			}
		}
	}
}

/* Feed one 10 Msps CVBS baseband sample through the flywheel H-sync / V-sync PLL. */
static void cvbs_step(struct fpv_demod *d, float s)
{
	/* Record into rolling H-sync autocorrelation ring */
	if (d->scan_ring && d->scan_ring_cap > 0) {
		d->scan_ring[d->scan_ring_pos++] = s;
		if (d->scan_ring_pos >= d->scan_ring_cap) {
			d->scan_ring_pos = 0;
			d->scan_ring_filled = 1;
		}
	}

	/* Track adaptive sync floor & white ceiling slowly */
	if (s < d->sync_min)
		d->sync_min = 0.85f * d->sync_min + 0.15f * s;
	else
		d->sync_min += 0.00004f * (s - d->sync_min);

	if (s > d->white_max)
		d->white_max = 0.90f * d->white_max + 0.10f * s;
	else
		d->white_max += 0.00002f * (s - d->white_max);

	/* Rolling AFC centers sync floor near -0.30 V */
	float target_dc = d->sync_min + 0.30f;

	d->afc_dc = 0.9999f * d->afc_dc + 0.0001f * target_dc;

	float span = d->white_max - d->sync_min;

	if (span < 0.25f)
		span = 1.30f;
	float sync_thr = d->sync_min + 0.12f * span;

	int is_sync = (s < sync_thr);

	if (d->line_buf_len < 700)
		d->line_buf[d->line_buf_len++] = s;
	d->line_pos++;

	if (is_sync) {
		d->sync_run++;
		if (!d->below_sync) {
			d->below_sync = 1;
			/* Falling edge into sync: accept if near expected line period (or unlocking) */
			int min_pos = d->hsync_locked ? (int)(d->line_period - 28.0f) : 520;
			int max_pos = d->hsync_locked ? (int)(d->line_period + 28.0f) : 700;

			if (d->line_pos >= min_pos && d->line_pos <= max_pos) {
				/* Finish previous line */
				int first_active = (d->detected_std == FPV_STD_PAL) ? 23 : 20;
				int row = d->cur_line - first_active;

				if (row >= 0 && row < FPV_FRAME_H)
					rasterize_line(d, row);

				/* Update flywheel PLL line period */
				float err = (float)d->line_pos - d->line_period;

				d->line_period = clampf(d->line_period + 0.08f * err, 625.0f, 650.0f);
				d->hsync_good++;
				d->hsync_miss = 0;
				if (d->hsync_good >= 8)
					d->hsync_locked = 1;

				d->cur_line++;
				d->field_lines++;
				d->line_pos = 0;
				d->line_buf_len = 0;
				d->line_buf[d->line_buf_len++] = s;

				/* Emit frame if field completes without explicit V-sync (free-run fallback).
				 * In AUTO mode allow > 313 lines so PAL V-sync (312 lines) is never preempted. */
				int max_field = (d->req_std == FPV_STD_AUTO) ? 335 :
						((d->detected_std == FPV_STD_PAL) ? 313 : 263);

				if (d->cur_line >= max_field) {
					d->frame_ready = 1;
					d->frames_decoded++;
					d->cur_line = 0;
				}
			}
		}
	} else {
		if (d->below_sync) {
			/* Rising edge out of sync: classify broad V-sync pulse (>= 18 us = 180 samples) */
			if (d->sync_run >= 180) {
				d->vsync_broad_cnt++;
				if (d->vsync_broad_cnt >= 2 && d->cur_line > 100) {
					/* Classify standard from field line count when in AUTO */
					if (d->req_std == FPV_STD_AUTO) {
						if (d->field_lines >= 285 && d->field_lines <= 330) {
							d->detected_std = FPV_STD_PAL;
							d->line_period = FPV_PAL_LINE_SAMPLES;
						} else if (d->field_lines >= 240 && d->field_lines <= 284) {
							d->detected_std = FPV_STD_NTSC;
							d->line_period = FPV_NTSC_LINE_SAMPLES;
						}
					} else {
						d->detected_std = d->req_std;
					}
					d->vsync_locked = 1;
					d->frame_ready = 1;
					d->frames_decoded++;
					d->cur_line = 0;
					d->field_lines = 0;
					d->vsync_broad_cnt = 0;
				}
			} else if (d->sync_run >= 20 && d->sync_run <= 90) {
				d->vsync_broad_cnt = 0;
			}
		}
		d->below_sync = 0;
		d->sync_run = 0;
	}

	/* Flywheel coast if H-sync missed during multipath fade */
	if (d->line_pos >= (int)(d->line_period + 30.0f)) {
		int first_active = (d->detected_std == FPV_STD_PAL) ? 23 : 20;
		int row = d->cur_line - first_active;

		if (row >= 0 && row < FPV_FRAME_H)
			rasterize_line(d, row);
		d->cur_line++;
		d->field_lines++;
		d->line_pos = 0;
		d->line_buf_len = 0;
		d->hsync_miss++;
		if (d->hsync_miss > 40) {
			d->hsync_locked = 0;
			d->hsync_good = 0;
		}
		int max_field = (d->req_std == FPV_STD_AUTO) ? 335 :
				((d->detected_std == FPV_STD_PAL) ? 313 : 263);

		if (d->cur_line >= max_field) {
			d->frame_ready = 1;
			d->frames_decoded++;
			d->cur_line = 0;
		}
	}
}

void fpv_demod_feed_iq20(struct fpv_demod *d, const int16_t *iq0, const int16_t *iq1,
			 int n_pairs, int diversity)
{
	if (!d || !iq0 || n_pairs <= 0)
		return;

	/* Block power estimation for dual-RX diversity selection/MRC */
	double p0 = 0.0, p1 = 0.0;

	for (int i = 0; i < n_pairs; i += 4) {
		float i0 = (float)iq0[2 * i] * (1.0f / 8192.0f);
		float q0 = (float)iq0[2 * i + 1] * (1.0f / 8192.0f);

		p0 += (double)(i0 * i0 + q0 * q0);
		if (diversity && iq1) {
			float i1 = (float)iq1[2 * i] * (1.0f / 8192.0f);
			float q1 = (float)iq1[2 * i + 1] * (1.0f / 8192.0f);

			p1 += (double)(i1 * i1 + q1 * q1);
		}
	}
	int ns = (n_pairs + 3) / 4;

	p0 /= (double)(ns > 0 ? ns : 1);
	p1 /= (double)(ns > 0 ? ns : 1);
	d->pwr_ema[0] = 0.85f * d->pwr_ema[0] + 0.15f * (float)p0;
	if (diversity && iq1)
		d->pwr_ema[1] = 0.85f * d->pwr_ema[1] + 0.15f * (float)p1;
	else
		d->pwr_ema[1] = 0.0f;

	float w0 = 1.0f, w1 = 0.0f;

	if (diversity && iq1 && (d->pwr_ema[0] + d->pwr_ema[1]) > 1e-9f) {
		w0 = d->pwr_ema[0] / (d->pwr_ema[0] + d->pwr_ema[1]);
		w1 = 1.0f - w0;
		d->active_ch = (d->pwr_ema[1] > d->pwr_ema[0]) ? 1 : 0;
	} else {
		d->active_ch = 0;
	}

	float inv_rad = 1.0f / FPV_FM_RAD_PER_V;

	for (int i = 0; i < n_pairs; i++) {
		float i0 = (float)iq0[2 * i];
		float q0 = (float)iq0[2 * i + 1];
		float re0 = i0 * d->prev_i[0] + q0 * d->prev_q[0];
		float im0 = q0 * d->prev_i[0] - i0 * d->prev_q[0];

		d->prev_i[0] = i0;
		d->prev_q[0] = q0;
		float fm0 = fast_atan2f(im0, re0) * inv_rad;
		float fm = fm0;

		if (diversity && iq1) {
			float i1 = (float)iq1[2 * i];
			float q1 = (float)iq1[2 * i + 1];
			float re1 = i1 * d->prev_i[1] + q1 * d->prev_q[1];
			float im1 = q1 * d->prev_i[1] - i1 * d->prev_q[1];

			d->prev_i[1] = i1;
			d->prev_q[1] = q1;
			float fm1 = fast_atan2f(im1, re1) * inv_rad;

			fm = w0 * fm0 + w1 * fm1;
		}

		/* /2 baseband box LPF (20 Msps -> 10 Msps CVBS) */
		if (d->bb_decim_phase == 0) {
			d->bb_prev = fm;
			d->bb_decim_phase = 1;
		} else {
			float cvbs = 0.5f * (d->bb_prev + fm);

			d->bb_decim_phase = 0;
			cvbs_step(d, cvbs);
		}
	}
	d->afc_khz = (float)(d->afc_dc * (FPV_FM_DEV_HZ / 1000.0));
}

/* 7-tap half-band /2 decimator: [-1, 0, 9, 16, 9, 0, -1] / 32 (40 -> 20 Msps). */
static int hb_decim2(float hist_i[8], float hist_q[8], int *phase,
		     const int16_t *in, int n_pairs, int16_t *out)
{
	int out_n = 0;
	int ph = *phase;

	for (int n = 0; n < n_pairs; n++) {
		memmove(&hist_i[1], &hist_i[0], 6 * sizeof(float));
		memmove(&hist_q[1], &hist_q[0], 6 * sizeof(float));
		hist_i[0] = (float)in[2 * n];
		hist_q[0] = (float)in[2 * n + 1];
		ph ^= 1;
		if (ph == 0) {
			float oi = (-hist_i[0] + 9.0f * hist_i[2] + 16.0f * hist_i[3] +
				     9.0f * hist_i[4] - hist_i[6]) * (1.0f / 32.0f);
			float oq = (-hist_q[0] + 9.0f * hist_q[2] + 16.0f * hist_q[3] +
				     9.0f * hist_q[4] - hist_q[6]) * (1.0f / 32.0f);

			out[2 * out_n]     = (int16_t)clampf(oi, -32767.0f, 32767.0f);
			out[2 * out_n + 1] = (int16_t)clampf(oq, -32767.0f, 32767.0f);
			out_n++;
		}
	}
	*phase = ph;
	return out_n;
}

void fpv_demod_feed_iq40(struct fpv_demod *d, const int16_t *iq0, const int16_t *iq1,
			 int n_pairs, int diversity)
{
	if (!d || !iq0 || n_pairs <= 0)
		return;
	int16_t dec0[1024];
	int16_t dec1[1024];
	int off = 0;

	while (off < n_pairs) {
		int chunk = n_pairs - off;

		if (chunk > 1024)
			chunk = 1024;
		int n20 = hb_decim2(d->hb_i[0], d->hb_q[0], &d->hb_phase[0],
				    iq0 + 2 * off, chunk, dec0);
		int n20_1 = 0;

		if (diversity && iq1)
			n20_1 = hb_decim2(d->hb_i[1], d->hb_q[1], &d->hb_phase[1],
					  iq1 + 2 * off, chunk, dec1);
		fpv_demod_feed_iq20(d, dec0, (diversity && iq1 && n20_1 == n20) ? dec1 : NULL,
				    n20, diversity);
		off += chunk;
	}
}

int fpv_demod_take_frame(struct fpv_demod *d, struct fpv_frame *out)
{
	if (!d || !out || !d->frame_ready)
		return 0;
	memcpy(out->y, d->work_y, sizeof(out->y));
	memcpy(out->u, d->work_u, sizeof(out->u));
	memcpy(out->v, d->work_v, sizeof(out->v));
	out->width = FPV_FRAME_W;
	out->height = FPV_FRAME_H;
	out->color = d->color_mode;
	out->std = d->detected_std;
	out->seq = d->frames_decoded;
	d->frame_ready = 0;
	return 1;
}

/* ---- Real Synthetic NTSC/PAL FM Baseband Modulator (--demo & C unit tests) ------------------- */

/* Tiny 5x7 uppercase/digit bitmap font for crisp simulated Betaflight OSD overlay. */
static uint8_t osd_glyph_row(char ch, int row)
{
	if (row < 0 || row >= 7)
		return 0;
	switch (ch) {
	case '0': { static const uint8_t g[7] = { 0x0e,0x11,0x13,0x15,0x19,0x11,0x0e }; return g[row]; }
	case '1': { static const uint8_t g[7] = { 0x04,0x0c,0x04,0x04,0x04,0x04,0x0e }; return g[row]; }
	case '2': { static const uint8_t g[7] = { 0x0e,0x11,0x01,0x06,0x08,0x10,0x1f }; return g[row]; }
	case '3': { static const uint8_t g[7] = { 0x0e,0x11,0x01,0x06,0x01,0x11,0x0e }; return g[row]; }
	case '4': { static const uint8_t g[7] = { 0x02,0x06,0x0a,0x12,0x1f,0x02,0x02 }; return g[row]; }
	case '5': { static const uint8_t g[7] = { 0x1f,0x10,0x1e,0x01,0x01,0x11,0x0e }; return g[row]; }
	case '6': { static const uint8_t g[7] = { 0x06,0x08,0x10,0x1e,0x11,0x11,0x0e }; return g[row]; }
	case '7': { static const uint8_t g[7] = { 0x1f,0x01,0x02,0x04,0x08,0x08,0x08 }; return g[row]; }
	case '8': { static const uint8_t g[7] = { 0x0e,0x11,0x11,0x0e,0x11,0x11,0x0e }; return g[row]; }
	case '9': { static const uint8_t g[7] = { 0x0e,0x11,0x11,0x0f,0x01,0x02,0x0c }; return g[row]; }
	case 'A': { static const uint8_t g[7] = { 0x0e,0x11,0x11,0x1f,0x11,0x11,0x11 }; return g[row]; }
	case 'B': { static const uint8_t g[7] = { 0x1e,0x11,0x11,0x1e,0x11,0x11,0x1e }; return g[row]; }
	case 'C': { static const uint8_t g[7] = { 0x0e,0x11,0x10,0x10,0x10,0x11,0x0e }; return g[row]; }
	case 'E': { static const uint8_t g[7] = { 0x1f,0x10,0x10,0x1e,0x10,0x10,0x1f }; return g[row]; }
	case 'F': { static const uint8_t g[7] = { 0x1f,0x10,0x10,0x1e,0x10,0x10,0x10 }; return g[row]; }
	case 'G': { static const uint8_t g[7] = { 0x0e,0x11,0x10,0x17,0x11,0x11,0x0f }; return g[row]; }
	case 'I': { static const uint8_t g[7] = { 0x0e,0x04,0x04,0x04,0x04,0x04,0x0e }; return g[row]; }
	case 'K': { static const uint8_t g[7] = { 0x11,0x12,0x14,0x18,0x14,0x12,0x11 }; return g[row]; }
	case 'L': { static const uint8_t g[7] = { 0x10,0x10,0x10,0x10,0x10,0x10,0x1f }; return g[row]; }
	case 'M': { static const uint8_t g[7] = { 0x11,0x1b,0x15,0x15,0x11,0x11,0x11 }; return g[row]; }
	case 'N': { static const uint8_t g[7] = { 0x11,0x19,0x15,0x13,0x11,0x11,0x11 }; return g[row]; }
	case 'O': { static const uint8_t g[7] = { 0x0e,0x11,0x11,0x11,0x11,0x11,0x0e }; return g[row]; }
	case 'P': { static const uint8_t g[7] = { 0x1e,0x11,0x11,0x1e,0x10,0x10,0x10 }; return g[row]; }
	case 'R': { static const uint8_t g[7] = { 0x1e,0x11,0x11,0x1e,0x14,0x12,0x11 }; return g[row]; }
	case 'S': { static const uint8_t g[7] = { 0x0f,0x10,0x10,0x0e,0x01,0x01,0x1e }; return g[row]; }
	case 'T': { static const uint8_t g[7] = { 0x1f,0x04,0x04,0x04,0x04,0x04,0x04 }; return g[row]; }
	case 'V': { static const uint8_t g[7] = { 0x11,0x11,0x11,0x11,0x11,0x0a,0x04 }; return g[row]; }
	case 'W': { static const uint8_t g[7] = { 0x11,0x11,0x11,0x15,0x15,0x1b,0x11 }; return g[row]; }
	case '.': { static const uint8_t g[7] = { 0x00,0x00,0x00,0x00,0x00,0x0c,0x0c }; return g[row]; }
	case '-': { static const uint8_t g[7] = { 0x00,0x00,0x00,0x1f,0x00,0x00,0x00 }; return g[row]; }
	default: return 0;
	}
}

static int osd_pixel(const char *text, int x, int y, int origin_x, int origin_y, int scale)
{
	int dy = y - origin_y;

	if (dy < -1 || dy >= 7 * scale + 1)
		return 0;
	int dx = x - origin_x;

	if (dx < -1)
		return 0;
	int ch_w = 6 * scale;
	int len = (int)strlen(text);

	if (dx >= len * ch_w + 1)
		return 0;
	if (dy < 0 || dy >= 7 * scale || dx < 0 || dx >= len * ch_w)
		return -1; /* black outline */
	int ci = dx / ch_w;
	int cx = (dx % ch_w) / scale;
	int cy = dy / scale;

	if (cx < 5 && (osd_glyph_row(text[ci], cy) & (1u << (4 - cx))))
		return 1; /* bright white OSD */
	return -1; /* dark OSD shadow box */
}

void fpv_synth_init(struct fpv_synth_state *s, int std, int color, const char *ch_label, int freq_mhz)
{
	memset(s, 0, sizeof(*s));
	s->std = (std == FPV_STD_PAL) ? FPV_STD_PAL : FPV_STD_NTSC;
	s->color = color ? 1 : 0;
	s->freq_mhz = freq_mhz > 0 ? freq_mhz : 5769;
	if (ch_label && ch_label[0]) {
		size_t n = strlen(ch_label);

		if (n >= sizeof(s->ch_label))
			n = sizeof(s->ch_label) - 1;
		memcpy(s->ch_label, ch_label, n);
		s->ch_label[n] = '\0';
	} else {
		memcpy(s->ch_label, "R4", 3);
	}
}

/*
 * Generate genuine FM-modulated complex int16 IQ @ 20.0 Msps of a synthetic
 * NTSC (63.556 us, 262 lines) or PAL (64.0 us, 312 lines) composite CVBS signal
 * with SMPTE color bars + Betaflight-style OSD overlay + moving target reticle.
 */
void fpv_synth_generate_iq20(struct fpv_synth_state *s, int16_t *iq_out, int n_pairs)
{
	/* SMPTE 8 vertical bars: (Y, U, V) normalized to CVBS [0..1] and chroma [-0.4..+0.4] */
	static const float bar_y[8] = { 0.90f, 0.80f, 0.65f, 0.55f, 0.42f, 0.32f, 0.18f, 0.08f };
	static const float bar_u[8] = { 0.00f,-0.32f, 0.14f,-0.18f, 0.18f,-0.14f, 0.32f, 0.00f };
	static const float bar_v[8] = { 0.00f, 0.08f,-0.32f,-0.24f, 0.24f, 0.32f,-0.08f, 0.00f };

	const int total_lines = (s->std == FPV_STD_PAL) ? 312 : 262;
	const int line_s20 = (s->std == FPV_STD_PAL) ? 1280 : 1271; /* samples @ 20 Msps */
	const int first_active = (s->std == FPV_STD_PAL) ? 23 : 20;
	const double sc_w = 2.0 * M_PI *
		((s->std == FPV_STD_PAL) ? FPV_PAL_SC_HZ : FPV_NTSC_SC_HZ) / FPV_FM_FS_HZ;

	for (int i = 0; i < n_pairs; i++) {
		int l = s->line_idx;
		int p = s->sample_in_line; /* 0..line_s20-1 @ 20 Msps (1 us = 20 samples) */
		float cvbs = 0.0f;

		if (l < 3) {
			/* Broad vertical sync lines (27 us low pulses per half-line) */
			int hp = p % (line_s20 / 2);

			cvbs = (hp < 540) ? -0.30f : 0.0f;
		} else if (p < 94) {
			/* Standard 4.7 us H-sync tip (-0.30 V) */
			cvbs = -0.30f;
		} else if (p >= 106 && p < 156) {
			/* Back porch + 2.5 us colorburst along -U */
			if (s->color)
				cvbs = -0.15f * (float)cos(sc_w * (double)p);
			else
				cvbs = 0.0f;
		} else if (p >= 210 && p < 1234 && l >= first_active && l < first_active + FPV_FRAME_H) {
			/* Active video pixel (x in 0..319, y in 0..239) */
			int y = l - first_active;
			int x = ((p - 210) * FPV_FRAME_W) / 1024;
			int bar = (x * 8) / FPV_FRAME_W;

			if (bar > 7) bar = 7;
			float lum = bar_y[bar];
			float u = bar_u[bar];
			float v = bar_v[bar];

			if (s->pattern_id == 1) {
				/* Ascending luminance bars (dark left -> bright right) */
				int rb = 7 - bar;

				lum = bar_y[rb];
				u = -bar_u[rb];
				v = bar_v[rb];
			} else if (s->pattern_id == 2) {
				/* Bright center vertical band with dark flanks */
				int in_mid = (x >= 80 && x < 240);

				lum = in_mid ? 0.88f : 0.14f;
				u = in_mid ? -0.22f : 0.18f;
				v = in_mid ? 0.22f : -0.14f;
			} else if (s->pattern_id == 3) {
				/* Horizontal top-dark / bottom-bright split */
				int bot = (y >= 120);

				lum = bot ? 0.86f : 0.16f;
				u = bot ? 0.20f : -0.20f;
				v = bot ? -0.18f : 0.24f;
			}

			/* Horizontal dark telemetry band at top and bottom + animated reticle */
			if (y >= 12 && y <= 34) {
				lum = 0.10f;
				u = 0.0f;
				v = 0.0f;
			}
			int osd_top = osd_pixel("W1700K FPV", x, y, 16, 16, 2);
			int osd_ch  = osd_pixel(s->ch_label, x, y, 196, 16, 2);
			int osd_std = osd_pixel(s->std == FPV_STD_PAL ? "PAL" : "NTSC", x, y, 256, 16, 2);
			int osd_bat = osd_pixel("15.8V", x, y, 16, 212, 2);
			int osd_sig = osd_pixel("RSSI 98", x, y, 210, 212, 2);
			int hit = osd_top ? osd_top : (osd_ch ? osd_ch : (osd_std ? osd_std : (osd_bat ? osd_bat : osd_sig)));

			if (hit > 0) {
				lum = 0.98f;
				u = 0.0f;
				v = 0.0f;
			} else if (hit < 0) {
				lum = 0.06f;
				u = 0.0f;
				v = 0.0f;
			}

			/* Animated artificial-horizon crosshair + moving bar */
			int cx = 160 + (int)(24.0 * sin((double)s->frame_idx * 0.12));
			int cy = 120 + (int)(10.0 * cos((double)s->frame_idx * 0.09));

			if ((y == cy && x >= cx - 22 && x <= cx + 22 && (x < cx - 5 || x > cx + 5)) ||
			    (x == cx && y >= cy - 10 && y <= cy + 10 && (y < cy - 3 || y > cy + 3))) {
				lum = 0.98f;
				u = 0.0f;
				v = 0.0f;
			}

			if (s->color) {
				double ang = sc_w * (double)p;

				cvbs = lum + u * (float)cos(ang) + v * (float)sin(ang);
			} else {
				cvbs = lum;
			}
		} else {
			cvbs = 0.0f;
		}

		/* FM modulate CVBS onto complex carrier (peak deviation = +/-4 MHz) */
		s->fm_phase += (double)cvbs * (double)FPV_FM_RAD_PER_V;
		if (s->fm_phase > M_PI)
			s->fm_phase -= 2.0 * M_PI;
		else if (s->fm_phase < -M_PI)
			s->fm_phase += 2.0 * M_PI;

		iq_out[2 * i]     = (int16_t)(4800.0 * cos(s->fm_phase));
		iq_out[2 * i + 1] = (int16_t)(4800.0 * sin(s->fm_phase));

		s->sample_in_line++;
		if (s->sample_in_line >= line_s20) {
			s->sample_in_line = 0;
			s->line_idx++;
			if (s->line_idx >= total_lines) {
				s->line_idx = 0;
				s->frame_idx++;
			}
		}
	}
}
