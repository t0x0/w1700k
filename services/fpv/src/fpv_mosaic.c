// SPDX-License-Identifier: MIT
/*
 * T3-04: 4-Channel Simultaneous Analog FPV Raceband Mosaic (160 Msps) DSP Engine.
 *
 * Uses a fast incremental complex NCO + 19-tap symmetric Hamming low-pass /4 FIR
 * (0 dB passband, >54 dB attenuation at +/-29 MHz and >63 dB at +/-37 MHz Raceband
 * spacing) to channelize 160 Msps -> 40 Msps per slot, then reuses fpv_demod_feed_iq40().
 */
#define _POSIX_C_SOURCE 200809L

#include "fpv_mosaic.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* 19-tap symmetric Hamming lowpass FIR (fc = 9.5 MHz @ 160 Msps, >54 dB @ 29 MHz, >63 dB @ 37 MHz) */
static const float k_ddc4_h[10] = {
	-0.000694f, 0.000768f, 0.004941f, 0.014791f, 0.032102f,
	 0.056319f, 0.084186f, 0.110410f, 0.129179f, 0.135997f,
};

static inline float clampf_m(float x, float lo, float hi)
{
	return x < lo ? lo : (x > hi ? hi : x);
}

int fpv_mosaic_make_plan(const char *preset, const char *const ch_ids[FPV_MOSAIC_SLOTS],
			 struct fpv_mosaic_plan *out, char *err, size_t err_cap)
{
	static const char *const k_r1_r4[FPV_MOSAIC_SLOTS] = { "R1", "R2", "R3", "R4" };
	static const char *const k_r5_r8[FPV_MOSAIC_SLOTS] = { "R5", "R6", "R7", "R8" };

	if (!out)
		return -1;

	const char *const *sel = NULL;
	const char *norm_preset = "R1-R4";

	if (!preset || !preset[0] || strcasecmp(preset, "R1-R4") == 0) {
		sel = k_r1_r4;
		norm_preset = "R1-R4";
	} else if (strcasecmp(preset, "R5-R8") == 0) {
		sel = k_r5_r8;
		norm_preset = "R5-R8";
	} else if (strcasecmp(preset, "custom") == 0) {
		if (!ch_ids) {
			if (err && err_cap)
				snprintf(err, err_cap, "custom mosaic requires 4 channels");
			return -1;
		}
		sel = ch_ids;
		norm_preset = "custom";
	} else {
		if (err && err_cap)
			snprintf(err, err_cap, "unknown mosaic preset (expected R1-R4, R5-R8, or custom)");
		return -1;
	}

	struct fpv_mosaic_plan tmp;

	memset(&tmp, 0, sizeof(tmp));
	snprintf(tmp.preset, sizeof(tmp.preset), "%s", norm_preset);
	tmp.rate_msps = 160;

	int fmin = 1000000, fmax = -1;
	int band = -1;

	for (int i = 0; i < FPV_MOSAIC_SLOTS; i++) {
		if (!sel[i] || !sel[i][0]) {
			if (err && err_cap)
				snprintf(err, err_cap, "mosaic slot %d missing channel", i);
			return -1;
		}
		const struct fpv_channel *ch = fpv_channel_find(sel[i]);

		if (!ch) {
			if (err && err_cap)
				snprintf(err, err_cap, "unknown channel '%.15s' in mosaic slot %d", sel[i], i);
			return -1;
		}
		if (band < 0) {
			band = ch->band;
		} else if (ch->band != band) {
			if (err && err_cap)
				snprintf(err, err_cap, "mosaic channels must share one RF band (all 5.8G or all 2.4G)");
			return -1;
		}
		snprintf(tmp.ch_ids[i], sizeof(tmp.ch_ids[i]), "%s", ch->id);
		tmp.freq_mhz[i] = ch->freq_mhz;
		if (ch->freq_mhz < fmin) fmin = ch->freq_mhz;
		if (ch->freq_mhz > fmax) fmax = ch->freq_mhz;
	}

	int span = fmax - fmin;

	if (span > FPV_MOSAIC_MAX_SPAN_MHZ) {
		if (err && err_cap)
			snprintf(err, err_cap, "mosaic span %d MHz exceeds %d MHz usable 160 Msps window",
				 span, FPV_MOSAIC_MAX_SPAN_MHZ);
		return -1;
	}

	double lo = 0.5 * ((double)fmin + (double)fmax);

	if (!fpv_freq_valid(band, lo)) {
		if (err && err_cap)
			snprintf(err, err_cap, "mosaic center LO %.1f MHz out of band %d bounds", lo, band);
		return -1;
	}

	tmp.band = band;
	tmp.lo_mhz = lo;
	for (int i = 0; i < FPV_MOSAIC_SLOTS; i++)
		tmp.offset_mhz[i] = (double)tmp.freq_mhz[i] - lo;

	*out = tmp;
	return 0;
}

static void slot_configure(struct fpv_mosaic_slot *s, int idx, const struct fpv_mosaic_plan *plan,
			   int req_std, int color_mode)
{
	s->slot_idx = idx;
	snprintf(s->channel, sizeof(s->channel), "%s", plan->ch_ids[idx]);
	s->freq_mhz = plan->freq_mhz[idx];
	s->offset_mhz = plan->offset_mhz[idx];

	/* Mix down by exp(-j * 2*pi * offset_hz / 160e6) */
	double w = -2.0 * M_PI * (s->offset_mhz * 1.0e6) / FPV_MOSAIC_FS_HZ;

	s->nco_re = 1.0f;
	s->nco_im = 0.0f;
	s->step_re = (float)cos(w);
	s->step_im = (float)sin(w);
	s->nco_renorm_cnt = 0;

	memset(s->fir_i, 0, sizeof(s->fir_i));
	memset(s->fir_q, 0, sizeof(s->fir_q));
	s->fir_head = 0u;
	s->fir_phase = 0;
	s->pwr_ema = 0.0f;

	s->demod.req_std = req_std;
	s->demod.color_mode = color_mode;
	fpv_demod_reset(&s->demod);
	memset(&s->frame, 0, sizeof(s->frame));
	memset(s->frame.y, 16, sizeof(s->frame.y));
	memset(s->frame.u, 128, sizeof(s->frame.u));
	memset(s->frame.v, 128, sizeof(s->frame.v));
	s->frame.width = FPV_FRAME_W;
	s->frame.height = FPV_FRAME_H;
	s->has_frame = 0;
	s->fps_t0_ms = 0;
	s->fps_cnt = 0;
	s->fps = 0.0f;
	s->rssi_dbm = -110.0f;
	s->snr_db = 0.0f;
	s->hsync_score = 0.0f;
}

/* Process one 160 Msps block for a single mosaic slot (DDC /4 -> 40 Msps -> fpv_demod_feed_iq40). */
static void slot_process_iq160(struct fpv_mosaic_slot *s, const int16_t *iq160, int n_pairs)
{
	int16_t iq40[512 * 2];
	int out_n = 0;

	float nre = s->nco_re;
	float nim = s->nco_im;
	const float sre = s->step_re;
	const float sim = s->step_im;
	int rcnt = s->nco_renorm_cnt;
	unsigned head = s->fir_head;
	int ph = s->fir_phase;
	double pwr_sum = 0.0;
	int pwr_cnt = 0;

	for (int i = 0; i < n_pairs; i++) {
		float xi = (float)iq160[2 * i];
		float xq = (float)iq160[2 * i + 1];

		/* Complex multiply by NCO: (xi + j*xq) * (nre + j*nim) */
		float mi = xi * nre - xq * nim;
		float mq = xi * nim + xq * nre;

		/* Advance incremental NCO */
		float next_re = nre * sre - nim * sim;
		float next_im = nre * sim + nim * sre;

		nre = next_re;
		nim = next_im;
		if (++rcnt >= 128) {
			float inv = 1.0f / sqrtf(nre * nre + nim * nim + 1e-12f);

			nre *= inv;
			nim *= inv;
			rcnt = 0;
		}

		/* O(1) power-of-2 ring insert (zero per-sample memmove) */
		head = (head + 1u) & FPV_MOSAIC_FIR_MASK;
		s->fir_i[head] = mi;
		s->fir_q[head] = mq;

		if (++ph >= 4) {
			ph = 0;
			/* Symmetric 19-tap FIR dot product over ring */
			unsigned cidx = (head - 9u) & FPV_MOSAIC_FIR_MASK;
			float yi = k_ddc4_h[9] * s->fir_i[cidx];
			float yq = k_ddc4_h[9] * s->fir_q[cidx];

			for (unsigned k = 0; k < 9u; k++) {
				float h = k_ddc4_h[k];
				unsigned ia = (head - k) & FPV_MOSAIC_FIR_MASK;
				unsigned ib = (head - (18u - k)) & FPV_MOSAIC_FIR_MASK;

				yi += h * (s->fir_i[ia] + s->fir_i[ib]);
				yq += h * (s->fir_q[ia] + s->fir_q[ib]);
			}
			float si = yi * (1.0f / 8192.0f);
			float sq = yq * (1.0f / 8192.0f);

			pwr_sum += (double)(si * si + sq * sq);
			pwr_cnt++;

			iq40[2 * out_n]     = (int16_t)clampf_m(yi, -32767.0f, 32767.0f);
			iq40[2 * out_n + 1] = (int16_t)clampf_m(yq, -32767.0f, 32767.0f);
			out_n++;
			if (out_n >= 512) {
				fpv_demod_feed_iq40(&s->demod, iq40, NULL, out_n, 0);
				out_n = 0;
			}
		}
	}

	if (out_n > 0)
		fpv_demod_feed_iq40(&s->demod, iq40, NULL, out_n, 0);

	if (pwr_cnt > 0) {
		float blk_p = (float)(pwr_sum / (double)pwr_cnt);

		s->pwr_ema = (s->pwr_ema <= 0.0f) ? blk_p : (0.85f * s->pwr_ema + 0.15f * blk_p);
	}
	s->nco_re = nre;
	s->nco_im = nim;
	s->nco_renorm_cnt = rcnt;
	s->fir_head = head;
	s->fir_phase = ph;
}

static void *mosaic_worker_main(void *arg)
{
	struct fpv_mosaic_worker *w = (struct fpv_mosaic_worker *)arg;
	struct fpv_mosaic *m = w->parent;
	uint64_t seen = 0;

	while (1) {
		pthread_mutex_lock(&m->pool_mu);
		while (!m->pool_stop && m->pool_epoch == seen)
			pthread_cond_wait(&m->pool_cv_start, &m->pool_mu);
		if (m->pool_stop) {
			pthread_mutex_unlock(&m->pool_mu);
			break;
		}
		seen = m->pool_epoch;
		const int16_t *iq = m->pool_iq;
		int np = m->pool_n_pairs;
		pthread_mutex_unlock(&m->pool_mu);

		slot_process_iq160(&m->slots[w->slot_idx], iq, np);

		pthread_mutex_lock(&m->pool_mu);
		if (--m->pool_remaining == 0)
			pthread_cond_signal(&m->pool_cv_done);
		pthread_mutex_unlock(&m->pool_mu);
	}
	return NULL;
}

int fpv_mosaic_init(struct fpv_mosaic *m, const struct fpv_mosaic_plan *plan,
		    int req_std, int color_mode, int use_workers)
{
	if (!m || !plan)
		return -1;
	memset(m, 0, sizeof(*m));
	m->plan = *plan;
	m->comp_y = malloc(FPV_MOSAIC_Y_BYTES);
	m->comp_u = malloc(FPV_MOSAIC_UV_BYTES);
	m->comp_v = malloc(FPV_MOSAIC_UV_BYTES);
	if (!m->comp_y || !m->comp_u || !m->comp_v) {
		free(m->comp_y);
		free(m->comp_u);
		free(m->comp_v);
		memset(m, 0, sizeof(*m));
		return -1;
	}
	memset(m->comp_y, 16, FPV_MOSAIC_Y_BYTES);
	memset(m->comp_u, 128, FPV_MOSAIC_UV_BYTES);
	memset(m->comp_v, 128, FPV_MOSAIC_UV_BYTES);

	pthread_mutex_init(&m->pool_mu, NULL);
	pthread_cond_init(&m->pool_cv_start, NULL);
	pthread_cond_init(&m->pool_cv_done, NULL);

	for (int i = 0; i < FPV_MOSAIC_SLOTS; i++) {
		if (fpv_demod_init(&m->slots[i].demod, req_std, color_mode) != 0) {
			fpv_mosaic_destroy(m);
			return -1;
		}
		slot_configure(&m->slots[i], i, plan, req_std, color_mode);
	}

	if (use_workers) {
		m->use_workers = 1;
		for (int i = 0; i < FPV_MOSAIC_SLOTS - 1; i++) {
			m->workers[i].parent = m;
			m->workers[i].slot_idx = i + 1;
			if (pthread_create(&m->workers[i].tid, NULL, mosaic_worker_main, &m->workers[i]) == 0) {
				m->workers[i].started = 1;
			} else {
				m->use_workers = 0;
				break;
			}
		}
		if (!m->use_workers) {
			pthread_mutex_lock(&m->pool_mu);
			m->pool_stop = 1;
			pthread_cond_broadcast(&m->pool_cv_start);
			pthread_mutex_unlock(&m->pool_mu);
			for (int i = 0; i < FPV_MOSAIC_SLOTS - 1; i++) {
				if (m->workers[i].started) {
					pthread_join(m->workers[i].tid, NULL);
					m->workers[i].started = 0;
				}
			}
			m->pool_stop = 0;
		}
	}
	return 0;
}

void fpv_mosaic_destroy(struct fpv_mosaic *m)
{
	if (!m)
		return;
	if (m->use_workers) {
		pthread_mutex_lock(&m->pool_mu);
		m->pool_stop = 1;
		pthread_cond_broadcast(&m->pool_cv_start);
		pthread_mutex_unlock(&m->pool_mu);
		for (int i = 0; i < FPV_MOSAIC_SLOTS - 1; i++) {
			if (m->workers[i].started) {
				pthread_join(m->workers[i].tid, NULL);
				m->workers[i].started = 0;
			}
		}
		m->use_workers = 0;
	}
	pthread_cond_destroy(&m->pool_cv_start);
	pthread_cond_destroy(&m->pool_cv_done);
	pthread_mutex_destroy(&m->pool_mu);

	for (int i = 0; i < FPV_MOSAIC_SLOTS; i++)
		fpv_demod_free(&m->slots[i].demod);
	free(m->comp_y);
	free(m->comp_u);
	free(m->comp_v);
	m->comp_y = NULL;
	m->comp_u = NULL;
	m->comp_v = NULL;
}

void fpv_mosaic_reconfigure(struct fpv_mosaic *m, const struct fpv_mosaic_plan *plan,
			    int req_std, int color_mode)
{
	if (!m || !plan)
		return;
	m->plan = *plan;
	for (int i = 0; i < FPV_MOSAIC_SLOTS; i++)
		slot_configure(&m->slots[i], i, plan, req_std, color_mode);
	if (m->comp_y)
		memset(m->comp_y, 16, FPV_MOSAIC_Y_BYTES);
	if (m->comp_u)
		memset(m->comp_u, 128, FPV_MOSAIC_UV_BYTES);
	if (m->comp_v)
		memset(m->comp_v, 128, FPV_MOSAIC_UV_BYTES);
}

void fpv_mosaic_feed_iq160(struct fpv_mosaic *m, const int16_t *iq160, int n_pairs,
			   int req_std, int color_mode)
{
	if (!m || !iq160 || n_pairs <= 0)
		return;
	for (int i = 0; i < FPV_MOSAIC_SLOTS; i++) {
		m->slots[i].demod.req_std = req_std;
		m->slots[i].demod.color_mode = color_mode;
	}

	if (m->use_workers) {
		pthread_mutex_lock(&m->pool_mu);
		m->pool_iq = iq160;
		m->pool_n_pairs = n_pairs;
		m->pool_remaining = FPV_MOSAIC_SLOTS - 1;
		m->pool_epoch++;
		pthread_cond_broadcast(&m->pool_cv_start);
		pthread_mutex_unlock(&m->pool_mu);

		/* Run slot 0 on caller thread in parallel with slots 1..3 */
		slot_process_iq160(&m->slots[0], iq160, n_pairs);

		pthread_mutex_lock(&m->pool_mu);
		while (m->pool_remaining > 0)
			pthread_cond_wait(&m->pool_cv_done, &m->pool_mu);
		pthread_mutex_unlock(&m->pool_mu);
	} else {
		for (int i = 0; i < FPV_MOSAIC_SLOTS; i++)
			slot_process_iq160(&m->slots[i], iq160, n_pairs);
	}
}

unsigned fpv_mosaic_collect_frames(struct fpv_mosaic *m, uint64_t now_ms)
{
	if (!m)
		return 0u;
	unsigned mask = 0u;

	for (int i = 0; i < FPV_MOSAIC_SLOTS; i++) {
		struct fpv_mosaic_slot *s = &m->slots[i];

		if (fpv_demod_take_frame(&s->demod, &s->frame)) {
			s->frame.ts_ms = now_ms;
			s->has_frame = 1;
			mask |= (1u << (unsigned)i);

			s->fps_cnt++;
			if (s->fps_t0_ms == 0u) {
				s->fps_t0_ms = now_ms;
			} else if (now_ms - s->fps_t0_ms >= 1000u) {
				s->fps = (float)s->fps_cnt * 1000.0f / (float)(now_ms - s->fps_t0_ms);
				s->fps_t0_ms = now_ms;
				s->fps_cnt = 0;
			}

			struct fpv_hsync_result hr;

			memset(&hr, 0, sizeof(hr));
			if (s->demod.scan_ring &&
			    (s->demod.scan_ring_filled || s->demod.scan_ring_pos >= 4096)) {
				int n = s->demod.scan_ring_filled ? s->demod.scan_ring_cap : s->demod.scan_ring_pos;

				fpv_detect_hsync(s->demod.scan_ring, n, &hr);
			}
			s->hsync_score = hr.best_score;

			float p = (s->pwr_ema > 1e-10f) ? s->pwr_ema : s->demod.pwr_ema[0];

			s->rssi_dbm = (p > 1e-10f) ? (-10.0f + 10.0f * log10f(p)) : -110.0f;
			/* Estimate video SNR in dB from H-sync correlation quality & carrier margin */
			float snr_from_sync = clampf_m(hr.best_score, 0.0f, 1.0f) * 28.0f;
			float snr_from_rssi = clampf_m(s->rssi_dbm + 95.0f, 0.0f, 35.0f);

			s->snr_db = 0.6f * snr_from_sync + 0.4f * snr_from_rssi;
		}
	}
	return mask;
}

void fpv_mosaic_compose(struct fpv_mosaic *m, int audio_slot)
{
	if (!m || !m->comp_y || !m->comp_u || !m->comp_v)
		return;

	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
		const struct fpv_frame *fr = &m->slots[s].frame;
		int ox = (s & 1) * FPV_FRAME_W;
		int oy = (s >> 1) * FPV_FRAME_H;

		for (int y = 0; y < FPV_FRAME_H; y++) {
			memcpy(m->comp_y + (oy + y) * FPV_MOSAIC_W + ox,
			       fr->y + y * FPV_FRAME_W,
			       FPV_FRAME_W);
		}
		int uv_ox = ox / 2;
		int uv_oy = oy / 2;
		int uv_w = FPV_FRAME_W / 2;
		int uv_h = FPV_FRAME_H / 2;
		int comp_uv_w = FPV_MOSAIC_W / 2;

		for (int y = 0; y < uv_h; y++) {
			memcpy(m->comp_u + (uv_oy + y) * comp_uv_w + uv_ox,
			       fr->u + y * uv_w,
			       (size_t)uv_w);
			memcpy(m->comp_v + (uv_oy + y) * comp_uv_w + uv_ox,
			       fr->v + y * uv_w,
			       (size_t)uv_w);
		}
	}

	/* Crisp 2-pixel dark grid divider between quadrants */
	for (int x = 0; x < FPV_MOSAIC_W; x++) {
		m->comp_y[(FPV_FRAME_H - 1) * FPV_MOSAIC_W + x] = 24;
		m->comp_y[FPV_FRAME_H * FPV_MOSAIC_W + x] = 24;
	}
	for (int y = 0; y < FPV_MOSAIC_H; y++) {
		m->comp_y[y * FPV_MOSAIC_W + (FPV_FRAME_W - 1)] = 24;
		m->comp_y[y * FPV_MOSAIC_W + FPV_FRAME_W] = 24;
	}

	/* Highlight active audio_slot border in bright cyan-white */
	if (audio_slot >= 0 && audio_slot < FPV_MOSAIC_SLOTS) {
		int ox = (audio_slot & 1) * FPV_FRAME_W;
		int oy = (audio_slot >> 1) * FPV_FRAME_H;

		for (int x = ox; x < ox + FPV_FRAME_W; x++) {
			m->comp_y[oy * FPV_MOSAIC_W + x] = 235;
			m->comp_y[(oy + 1) * FPV_MOSAIC_W + x] = 235;
			m->comp_y[(oy + FPV_FRAME_H - 2) * FPV_MOSAIC_W + x] = 235;
			m->comp_y[(oy + FPV_FRAME_H - 1) * FPV_MOSAIC_W + x] = 235;
		}
		for (int y = oy; y < oy + FPV_FRAME_H; y++) {
			m->comp_y[y * FPV_MOSAIC_W + ox] = 235;
			m->comp_y[y * FPV_MOSAIC_W + ox + 1] = 235;
			m->comp_y[y * FPV_MOSAIC_W + ox + FPV_FRAME_W - 2] = 235;
			m->comp_y[y * FPV_MOSAIC_W + ox + FPV_FRAME_W - 1] = 235;
		}
	}
}

void fpv_mosaic_get_stats(const struct fpv_mosaic *m, struct fpv_mosaic_slot_stat stats[FPV_MOSAIC_SLOTS])
{
	if (!m || !stats)
		return;
	for (int i = 0; i < FPV_MOSAIC_SLOTS; i++) {
		const struct fpv_mosaic_slot *s = &m->slots[i];

		memset(&stats[i], 0, sizeof(stats[i]));
		snprintf(stats[i].channel, sizeof(stats[i].channel), "%s", s->channel);
		stats[i].freq_mhz = s->freq_mhz;
		stats[i].offset_mhz = s->offset_mhz;
		stats[i].hsync_locked = s->demod.hsync_locked;
		stats[i].vsync_locked = s->demod.vsync_locked;
		stats[i].locked = (s->demod.hsync_locked && s->demod.vsync_locked) ? 1 : 0;
		stats[i].std = s->demod.detected_std;
		stats[i].rssi_dbm = s->rssi_dbm;
		stats[i].snr_db = s->snr_db;
		stats[i].hsync_score = s->hsync_score;
		stats[i].fps = s->fps;
		stats[i].frames = s->demod.frames_decoded;
	}
}

/*
 * Synthesize a genuine 4-carrier composite 160 Msps int16 IQ stream:
 * Generates 20 Msps baseband FM per slot via fpv_synth_generate_iq20(),
 * linearly upsamples x8 -> 160 Msps, upconverts each slot to plan->offset_mhz[k],
 * and sums all 4 carriers cleanly (with 0.25x amplitude scaling to avoid int16 clip).
 */
void fpv_mosaic_synth_iq160(struct fpv_synth_state synths[FPV_MOSAIC_SLOTS],
			    const struct fpv_mosaic_plan *plan,
			    double carrier_phase[FPV_MOSAIC_SLOTS],
			    int16_t *iq160_out, int n_pairs)
{
	if (!synths || !plan || !carrier_phase || !iq160_out || n_pairs <= 0)
		return;

	/* Process in bounded 1024-sample chunks (128 baseband @ 20 Msps -> 1024 @ 160 Msps) */
	int16_t bb[FPV_MOSAIC_SLOTS][129 * 2];
	double w_step[FPV_MOSAIC_SLOTS];

	for (int s = 0; s < FPV_MOSAIC_SLOTS; s++)
		w_step[s] = 2.0 * M_PI * (plan->offset_mhz[s] * 1.0e6) / FPV_MOSAIC_FS_HZ;

	int off = 0;

	while (off < n_pairs) {
		int chunk = n_pairs - off;

		if (chunk > 1024)
			chunk = 1024;
		int n20 = (chunk + 7) / 8;

		if (n20 > 128)
			n20 = 128;

		for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
			fpv_synth_generate_iq20(&synths[s], bb[s], n20);
			bb[s][2 * n20]     = bb[s][2 * (n20 - 1)];
			bb[s][2 * n20 + 1] = bb[s][2 * (n20 - 1) + 1];
		}

		for (int i = 0; i < chunk; i++) {
			int idx = i >> 3;
			float frac = (float)(i & 7) * 0.125f;
			float sum_i = 0.0f;
			float sum_q = 0.0f;

			for (int s = 0; s < FPV_MOSAIC_SLOTS; s++) {
				float bi = (1.0f - frac) * (float)bb[s][2 * idx] +
					   frac * (float)bb[s][2 * (idx + 1)];
				float bq = (1.0f - frac) * (float)bb[s][2 * idx + 1] +
					   frac * (float)bb[s][2 * (idx + 1) + 1];
				double ph = carrier_phase[s];
				float c = (float)cos(ph);
				float sn = (float)sin(ph);

				sum_i += 0.25f * (bi * c - bq * sn);
				sum_q += 0.25f * (bi * sn + bq * c);

				ph += w_step[s];
				if (ph > M_PI) ph -= 2.0 * M_PI;
				else if (ph < -M_PI) ph += 2.0 * M_PI;
				carrier_phase[s] = ph;
			}
			iq160_out[2 * (off + i)]     = (int16_t)clampf_m(sum_i, -32767.0f, 32767.0f);
			iq160_out[2 * (off + i) + 1] = (int16_t)clampf_m(sum_q, -32767.0f, 32767.0f);
		}
		off += chunk;
	}
}
