// SPDX-License-Identifier: MIT
/* Modern 2.4 GHz SX1280 RC Hop-Cadence RF Link Classifier (rc_classifier.h, T2-16).
 *
 * Passively classifies encrypted / bind-keyed 2.4 GHz SX1280-band RC links
 * (TBS Tracer, ImmersionRC Ghost, FrSky ACCESS/Twin, FlySky AFHDS 3) using
 * fixed-grid crystal-locked hop cadence, per-track physical consistency
 * (RSSI/duration/BW spread), BLE advertising clutter guards, adaptive Poisson
 * background-rate fill gating, and uplink/downlink slot symmetry, with
 * optional dual-RX AoA via aoa.c.
 */
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rc_classifier.h"

#define RC_HIST_MAX        96
#define RC_REORDER_CAP     16
#define RC_TRACK_CAP       24
#define RC_BASE_MHZ        2400.4
#define RC_STEP_MHZ        1.0

#define RC_BW_MIN_KHZ      420.0f
#define RC_BW_MAX_KHZ      1850.0f
#define RC_DUR_MIN_US      380.0
#define RC_DUR_MAX_US      2650.0
#define RC_PERIOD_MIN_US   1800.0	/* ~555 Hz max hop rate */
#define RC_PERIOD_MAX_US   11000.0	/* ~91 Hz min hop rate */
#define RC_SPLASH_WIN_US   250.0	/* >= 4 bursts within 250 us across >= 6 ch = broadband splash */
#define RC_BG_WIN_US       1000000.0	/* 1.0 s ambient burst rate estimation window */

/* ---- local bounded string builder ------------------------------------------------------------- */

struct rc_sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

static void sb_init(struct rc_sb *sb, char *buf, size_t cap)
{
	sb->buf = buf;
	sb->cap = cap;
	sb->len = 0;
	sb->truncated = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void sb_puts(struct rc_sb *sb, const char *s)
{
	if (!s || sb->cap == 0)
		return;
	while (*s) {
		if (sb->len + 1 >= sb->cap) {
			sb->truncated = 1;
			break;
		}
		sb->buf[sb->len++] = *s++;
	}
	sb->buf[sb->len] = '\0';
}

static void sb_printf(struct rc_sb *sb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void sb_printf(struct rc_sb *sb, const char *fmt, ...)
{
	va_list ap;

	if (sb->cap == 0 || sb->len + 1 >= sb->cap) {
		sb->truncated = 1;
		return;
	}
	va_start(ap, fmt);
	int r = vsnprintf(sb->buf + sb->len, sb->cap - sb->len, fmt, ap);
	va_end(ap);
	if (r < 0) {
		sb->truncated = 1;
		return;
	}
	if ((size_t)r >= sb->cap - sb->len) {
		sb->len = sb->cap - 1;
		sb->buf[sb->len] = '\0';
		sb->truncated = 1;
	} else {
		sb->len += (size_t)r;
	}
}

static double finite_d(double v)
{
	return isfinite(v) ? v : 0.0;
}

static void ch_mask_set(uint64_t *lo, uint32_t *hi, int ch)
{
	if (ch < 0 || ch >= 80)
		return;
	if (ch < 64)
		*lo |= (1ull << (unsigned)ch);
	else
		*hi |= (1u << (unsigned)(ch - 64));
}

static int ch_mask_count(uint64_t lo, uint32_t hi)
{
	return __builtin_popcountll(lo) + __builtin_popcount(hi);
}

/* BLE advertising channels 37/38/39 (2402, 2426, 2480 MHz) map to ELRS channels 2, 26, 79. */
static int is_ble_adv_ch(int ch)
{
	return ch == 2 || ch == 26 || ch == 79;
}

static int ch_mask_non_ble_adv_count(uint64_t lo, uint32_t hi)
{
	lo &= ~((1ull << 2) | (1ull << 26));
	hi &= ~(1u << (79 - 64));
	return ch_mask_count(lo, hi);
}

/* Tight crystal-locked half-window tolerance for a given hop period (us).
 * Floor of 110 us accommodates detect.c 51.2 us look quantization on 500 Hz links
 * while keeping the acceptance window narrow (~0.22-0.33 ms) against Poisson clutter. */
static double phase_tol_us(double period_us)
{
	double tol = 0.025 * period_us;

	if (tol < 110.0)
		tol = 110.0;
	if (tol > 165.0)
		tol = 165.0;
	return tol;
}

/* ---- internal structures ---------------------------------------------------------------------- */

struct rc_track {
	int used;
	int confirmed;
	uint32_t id;
	enum rc_family family;
	enum rc_mod_hint mod_est;
	/* Fixed crystal-locked phase grid: predicted_t(slot) = anchor_t_us + slot * period_us. */
	double anchor_t_us;
	double seed_period_us;
	double period_us;
	int64_t last_slot;
	double jitter_ema_us;
	/* Online OLS acquisition accumulators (x = slot, y = t_us - first_t_us) for first 32 hops. */
	uint32_t ols_n;
	double ols_sx;
	double ols_sy;
	double ols_sxx;
	double ols_sxy;
	/* Per-track physical consistency EMAs and mean absolute deviations. */
	double dur_ema_us;
	double dur_dev_ema_us;
	double dl_dur_ema_us;
	float bw_ema_khz;
	float bw_dev_ema_khz;
	float rssi_ema_db;
	float rssi_dev_ema_db;
	float snr_ema_db;
	double first_t_us;
	double last_ul_t_us;
	double last_t_us;
	uint64_t first_ns;
	uint64_t last_ns;
	int last_ul_ch;
	uint32_t ul_hops;
	uint32_t dl_hops;
	uint32_t ble_adv_hits;
	uint32_t lora_votes;
	uint32_t flrc_votes;
	uint32_t gfsk_votes;
	uint64_t ch_lo;
	uint32_t ch_hi;
	int confidence;
	/* Dual-RX AoA smoother (services/common/src/aoa.c). */
	struct aoa_smoother aoa_sm;
	struct aoa_estimate aoa_est;
};

struct rc_classifier {
	pthread_mutex_t lock;
	double expire_us;
	uint32_t next_id;
	struct rc_track tracks[RC_TRACK_CAP];
	/* Recent unmatched burst ring for 3-burst periodic seeding. */
	struct rc_burst_obs hist[RC_HIST_MAX];
	int hist_head;
	int hist_count;
	/* Broadband simultaneous-splash suppressor. */
	double splash_t_us;
	int splash_cnt;
	int splash_min_ch, splash_max_ch;
	/* Sliding ambient burst-rate estimator for Poisson false-alarm gating. */
	double bg_win_start_us;
	uint32_t bg_win_cnt;
	double bg_rate_hz;
	/* Multi-worker chronological reorder staging buffer. */
	struct rc_burst_obs reorder[RC_REORDER_CAP];
	int reorder_n;
	/* AoA calibration (loaded read-only from tmpfs/etc). */
	struct aoa_cal aoa_cal;
	/* Stats. */
	uint64_t bursts_analyzed;
	uint64_t bursts_rejected_bw;
	uint64_t bursts_rejected_dur;
	uint64_t bursts_rejected_clutter;
};

/* ---- labels ----------------------------------------------------------------------------------- */

const char *rc_family_name(enum rc_family f)
{
	switch (f) {
	case RC_FAMILY_TBS_TRACER:    return "tbs_tracer";
	case RC_FAMILY_IRC_GHOST:     return "irc_ghost";
	case RC_FAMILY_FRSKY_ACCESS:  return "frsky_access";
	case RC_FAMILY_FLYSKY_AFHDS3: return "flysky_afhds3";
	default:                      return "unknown";
	}
}

const char *rc_family_label(enum rc_family f)
{
	switch (f) {
	case RC_FAMILY_TBS_TRACER:    return "TBS Tracer 2.4G";
	case RC_FAMILY_IRC_GHOST:     return "ImmersionRC Ghost 2.4G";
	case RC_FAMILY_FRSKY_ACCESS:  return "FrSky ACCESS / Twin";
	case RC_FAMILY_FLYSKY_AFHDS3: return "FlySky AFHDS 3";
	default:                      return "Unknown RC";
	}
}

const char *rc_mod_name(enum rc_mod_hint m)
{
	switch (m) {
	case RC_MOD_FLRC: return "flrc";
	case RC_MOD_LORA: return "lora";
	case RC_MOD_GFSK: return "gfsk";
	default:          return "auto";
	}
}

/* ---- classification & confirmation gate ------------------------------------------------------- */

static enum rc_mod_hint infer_modulation(const struct rc_track *t)
{
	if (t->lora_votes > 0 && t->lora_votes * 2 >= t->ul_hops)
		return RC_MOD_LORA;
	if (t->flrc_votes > 0 && t->flrc_votes >= t->gfsk_votes)
		return RC_MOD_FLRC;
	if (t->gfsk_votes > 0)
		return RC_MOD_GFSK;
	if (t->bw_ema_khz >= 950.0f)
		return RC_MOD_FLRC;
	if (t->bw_ema_khz <= 760.0f)
		return RC_MOD_GFSK;
	return RC_MOD_FLRC;
}

static int evaluate_track_locked(const struct rc_classifier *rc, struct rc_track *t)
{
	int was_conf = t->confirmed;
	enum rc_family prev_fam = t->family;
	int n_ch = ch_mask_count(t->ch_lo, t->ch_hi);
	int non_adv_ch = ch_mask_non_ble_adv_count(t->ch_lo, t->ch_hi);
	double span_us = t->last_ul_t_us - t->first_t_us;

	/* 1. Sustained multi-hop & channel diversity gate (scaled up under dense ambient clutter). */
	uint32_t min_hops = rc->bg_rate_hz > 200.0 ? 20u : (uint32_t)RC_CLF_MIN_HOPS;

	if (t->ul_hops < min_hops || n_ch < RC_CLF_MIN_CHANNELS || non_adv_ch < 5 ||
	    span_us < RC_CLF_MIN_SPAN_US) {
		t->confirmed = 0;
		return 0;
	}
	/* Reject tracks anchored on BLE advertising channels (2402/2426/2480 MHz). */
	if (t->ble_adv_hits * 4u > t->ul_hops) {
		t->confirmed = 0;
		return 0;
	}
	if (t->period_us < RC_PERIOD_MIN_US || t->period_us > RC_PERIOD_MAX_US) {
		t->confirmed = 0;
		return 0;
	}

	/* 2. Tight crystal-locked timing jitter gate. */
	double norm_jitter = t->jitter_ema_us / t->period_us;

	if (norm_jitter > 0.030 || t->jitter_ema_us > 140.0) {
		t->confirmed = 0;
		return 0;
	}

	/* 3. Per-track physical consistency (single transmitter RSSI / duration / BW). */
	if (t->rssi_dev_ema_db > 9.0f ||
	    t->dur_dev_ema_us > fmax(110.0, 0.12 * t->dur_ema_us) ||
	    t->bw_dev_ema_khz > 170.0f) {
		t->confirmed = 0;
		return 0;
	}

	/* 4. Adaptive Poisson background-rate excess fill gate. */
	int64_t total_slots = t->last_slot + 1;
	double fill = total_slots > 0 ? (double)t->ul_hops / (double)total_slots : 0.0;
	double win_s = 2.0 * phase_tol_us(t->period_us) * 1e-6;
	double p_bg = rc->bg_rate_hz > 0.0 ? (1.0 - exp(-rc->bg_rate_hz * win_s)) : 0.0;
	double min_fill = fmax(0.65, p_bg + 0.35);

	if (min_fill > 0.92)
		min_fill = 0.92;
	if (fill < min_fill) {
		t->confirmed = 0;
		return 0;
	}

	double hop_hz = 1e6 / t->period_us;
	double bw = (double)t->bw_ema_khz;
	double dur_ms = t->dur_ema_us * 1e-3;
	enum rc_mod_hint mod = infer_modulation(t);
	double dl_ratio = t->ul_hops > 0 ? (double)t->dl_hops / (double)t->ul_hops : 0.0;
	int sym_duplex = (t->dl_hops >= 4 && dl_ratio >= 0.25);

	enum rc_family fam = RC_FAMILY_NONE;
	int conf = 0;

	/* Protocol classification (tightened windows so BLE 1M 0.45-0.55 ms / 816-860 kHz never matches). */
	/* 1. ImmersionRC Ghost 500 Hz (T = 2.0 ms, ~812 kHz SX1280 LoRa/FLRC). */
	if (hop_hz >= 475.0 && hop_hz <= 525.0 && bw >= 680.0 && bw <= 1020.0 &&
	    dur_ms >= 0.45 && dur_ms <= 1.55) {
		fam = RC_FAMILY_IRC_GHOST;
		conf = 78;
		if (fabs(hop_hz - 500.0) <= 12.0)
			conf += 10;
		if (fabs(bw - 812.5) <= 110.0)
			conf += 6;
		if (mod == RC_MOD_LORA || mod == RC_MOD_FLRC)
			conf += 4;
	}
	/* 2. TBS Tracer 2.4G: 250 Hz FLRC ~1.3 MHz BW, ~1.2-1.6 ms burst (hop 4.0 ms). */
	else if (hop_hz >= 238.0 && hop_hz <= 262.0 && bw >= 1060.0 && bw <= 1680.0 &&
		 dur_ms >= 0.75 && dur_ms <= 2.05 && mod != RC_MOD_LORA) {
		fam = RC_FAMILY_TBS_TRACER;
		conf = 78;
		if (fabs(hop_hz - 250.0) <= 8.0)
			conf += 8;
		if (bw >= 1150.0 && bw <= 1480.0)
			conf += 8;
		if (dur_ms >= 1.0 && dur_ms <= 1.8)
			conf += 4;
	}
	/* 3. FlySky AFHDS 3: 280-420 Hz (or 195-270 Hz @ 880-1220 kHz duplex/FLRC). */
	else if (((hop_hz >= 280.0 && hop_hz <= 420.0 && bw >= 780.0 && bw <= 1260.0 && dur_ms >= 0.50) ||
		  (hop_hz >= 195.0 && hop_hz <= 270.0 && bw >= 880.0 && bw <= 1220.0 &&
		   mod != RC_MOD_LORA && (sym_duplex || bw >= 940.0) && dur_ms >= 0.55)) &&
		 dur_ms <= 2.10) {
		fam = RC_FAMILY_FLYSKY_AFHDS3;
		conf = 74;
		if (hop_hz >= 285.0 && hop_hz <= 410.0)
			conf += 10;
		if (bw >= 850.0 && bw <= 1180.0)
			conf += 8;
		if (sym_duplex)
			conf += 6;
	}
	/* 4. ImmersionRC Ghost 250 Hz (or 150 Hz LoRa LR): ~812 kHz SX1280 LoRa/FLRC. */
	else if (((hop_hz >= 238.0 && hop_hz <= 262.0 && bw >= 680.0 && bw <= 960.0 && dur_ms >= 0.60) ||
		  (hop_hz >= 142.0 && hop_hz <= 158.0 && mod == RC_MOD_LORA &&
		   bw >= 700.0 && bw <= 940.0 && dur_ms >= 0.80)) &&
		 dur_ms <= 2.40) {
		fam = RC_FAMILY_IRC_GHOST;
		conf = 74;
		if (fabs(bw - 812.5) <= 100.0)
			conf += 10;
		if (mod == RC_MOD_LORA)
			conf += 8;
		if (fabs(hop_hz - 250.0) <= 8.0)
			conf += 5;
	}
	/* 5. FrSky ACCESS / Twin: 100-200 Hz, ~500-800 kHz narrow GFSK/FLRC (up to 880 kHz
	 *    after 312.5 kHz Hann-windowed -6 dB measurement), dur >= 0.65 ms (excludes BLE adv). */
	else if (hop_hz >= 95.0 && hop_hz <= 210.0 && bw >= 440.0 && bw <= 880.0 &&
		 dur_ms >= 0.65 && dur_ms <= 2.55) {
		fam = RC_FAMILY_FRSKY_ACCESS;
		conf = 74;
		if (bw >= 480.0 && bw <= 840.0)
			conf += 10;
		if (hop_hz >= 98.0 && hop_hz <= 205.0)
			conf += 8;
		if (mod == RC_MOD_GFSK || mod == RC_MOD_FLRC)
			conf += 4;
	}

	if (fam == RC_FAMILY_NONE) {
		t->confirmed = 0;
		return 0;
	}

	if (n_ch >= 10)
		conf += 4;
	if (t->ul_hops >= 24)
		conf += 4;
	if (norm_jitter < 0.012)
		conf += 4;
	if (conf > 99)
		conf = 99;

	t->family = fam;
	t->mod_est = mod;
	t->confidence = conf;
	t->confirmed = 1;
	return (!was_conf || prev_fam != fam);
}

static void record_hist_locked(struct rc_classifier *rc, const struct rc_burst_obs *obs)
{
	rc->hist[rc->hist_head] = *obs;
	rc->hist_head = (rc->hist_head + 1) % RC_HIST_MAX;
	if (rc->hist_count < RC_HIST_MAX)
		rc->hist_count++;
}

static void note_mod_vote(struct rc_track *t, enum rc_mod_hint m)
{
	if (m == RC_MOD_LORA)
		t->lora_votes++;
	else if (m == RC_MOD_FLRC)
		t->flrc_votes++;
	else if (m == RC_MOD_GFSK)
		t->gfsk_votes++;
}

static void update_bg_rate_locked(struct rc_classifier *rc, double t_us)
{
	if (rc->bg_win_start_us <= 0.0 || t_us < rc->bg_win_start_us) {
		rc->bg_win_start_us = t_us;
		rc->bg_win_cnt = 1;
		return;
	}
	rc->bg_win_cnt++;
	double dt = t_us - rc->bg_win_start_us;

	if (dt >= RC_BG_WIN_US) {
		double inst_hz = (double)rc->bg_win_cnt / (dt * 1e-6);

		rc->bg_rate_hz = rc->bg_rate_hz > 0.0
				     ? (rc->bg_rate_hz * 0.5 + inst_hz * 0.5)
				     : inst_hz;
		rc->bg_win_start_us = t_us;
		rc->bg_win_cnt = 0;
	} else if (dt >= 250000.0 && rc->bg_rate_hz == 0.0) {
		/* Early estimate within first 0.25-1.0 s. */
		rc->bg_rate_hz = (double)rc->bg_win_cnt / (dt * 1e-6);
	}
}

static int try_seed_track_locked(struct rc_classifier *rc, const struct rc_burst_obs *b2)
{
	/* Search recent unmatched bursts for the shortest-period (fundamental, never 2x subharmonic)
	 * tight crystal-locked 3-burst triplet (b0 -> b1 -> b2) with consistent RSSI, dur, and BW. */
	const struct rc_burst_obs *best_b0 = NULL;
	const struct rc_burst_obs *best_b1 = NULL;
	double best_per = 1e30;
	double best_err = 1e30;

	for (int i = 0; i < rc->hist_count; i++) {
		const struct rc_burst_obs *b1 = &rc->hist[i];
		double dt2 = b2->t_us - b1->t_us;

		if (dt2 < RC_PERIOD_MIN_US || dt2 > RC_PERIOD_MAX_US)
			continue;
		if (b1->channel == b2->channel)
			continue;
		if (fabsf(b2->rssi_db - b1->rssi_db) > 12.0f)
			continue;
		if (fabsf(b2->bw_khz - b1->bw_khz) > 220.0f)
			continue;
		if (fabs(b2->dur_us - b1->dur_us) > fmax(135.0, 0.15 * b1->dur_us))
			continue;

		for (int j = 0; j < rc->hist_count; j++) {
			if (j == i)
				continue;
			const struct rc_burst_obs *b0 = &rc->hist[j];
			double dt1 = b1->t_us - b0->t_us;

			if (dt1 < RC_PERIOD_MIN_US || dt1 > RC_PERIOD_MAX_US)
				continue;
			if (b0->channel == b1->channel || b0->channel == b2->channel)
				continue;
			double per_err = fabs(dt2 - dt1);
			double seed_tol = fmin(155.0, fmax(110.0, 0.025 * dt1));

			if (per_err > seed_tol)
				continue;
			if (fabsf(b1->rssi_db - b0->rssi_db) > 12.0f)
				continue;
			if (fabsf(b1->bw_khz - b0->bw_khz) > 220.0f)
				continue;
			if (fabs(b1->dur_us - b0->dur_us) > fmax(135.0, 0.15 * b0->dur_us))
				continue;

			/* Reject seeding purely on BLE advertising channels. */
			if (is_ble_adv_ch(b0->channel) && is_ble_adv_ch(b1->channel))
				continue;

			double per = 0.5 * (dt1 + dt2);

			if (!best_b0 || per < best_per - 150.0 ||
			    (fabs(per - best_per) <= 150.0 && per_err < best_err)) {
				best_b0 = b0;
				best_b1 = b1;
				best_per = per;
				best_err = per_err;
			}
		}
	}

	if (!best_b0)
		return 0;

	const struct rc_burst_obs *b0 = best_b0;
	const struct rc_burst_obs *b1 = best_b1;
	double per = best_per;
	double per_err = best_err;

	int slot = -1;
	int oldest_unconf = -1;
	double oldest_t = 1e30;

	for (int k = 0; k < RC_TRACK_CAP; k++) {
		if (!rc->tracks[k].used) {
			slot = k;
			break;
		}
		if (!rc->tracks[k].confirmed && rc->tracks[k].last_t_us < oldest_t) {
			oldest_t = rc->tracks[k].last_t_us;
			oldest_unconf = k;
		}
	}
	if (slot < 0)
		slot = oldest_unconf;
	if (slot < 0)
		return 0;

	struct rc_track *t = &rc->tracks[slot];
	double y1 = b1->t_us - b0->t_us;
	double y2 = b2->t_us - b0->t_us;

	memset(t, 0, sizeof(*t));
	t->used = 1;
	t->id = rc->next_id++;
	/* Seed OLS on (0, 0), (1, y1), (2, y2) for minimum-variance initial anchor & period. */
	t->ols_n = 3;
	t->ols_sx = 3.0;
	t->ols_sy = y1 + y2;
	t->ols_sxx = 5.0;
	t->ols_sxy = y1 + 2.0 * y2;
	t->anchor_t_us = b0->t_us + (y1 - per) / 3.0;
	t->seed_period_us = per;
	t->period_us = per;
	t->last_slot = 2;
	t->jitter_ema_us = 0.5 * per_err;
	t->dur_ema_us = (b0->dur_us + b1->dur_us + b2->dur_us) / 3.0;
	t->dur_dev_ema_us = 0.5 * (fabs(b1->dur_us - b0->dur_us) + fabs(b2->dur_us - b1->dur_us));
	t->bw_ema_khz = (b0->bw_khz + b1->bw_khz + b2->bw_khz) / 3.0f;
	t->bw_dev_ema_khz = 0.5f * (fabsf(b1->bw_khz - b0->bw_khz) + fabsf(b2->bw_khz - b1->bw_khz));
	t->rssi_ema_db = (b0->rssi_db + b1->rssi_db + b2->rssi_db) / 3.0f;
	t->rssi_dev_ema_db = 0.5f * (fabsf(b1->rssi_db - b0->rssi_db) + fabsf(b2->rssi_db - b1->rssi_db));
	t->snr_ema_db = (b0->snr_db + b1->snr_db + b2->snr_db) / 3.0f;
	t->first_t_us = b0->t_us;
	t->last_ul_t_us = b2->t_us;
	t->last_t_us = b2->t_us;
	t->first_ns = b0->time_ns;
	t->last_ns = b2->time_ns;
	t->last_ul_ch = b2->channel;
	t->ul_hops = 3;
	t->ble_adv_hits = (uint32_t)(is_ble_adv_ch(b0->channel) +
				     is_ble_adv_ch(b1->channel) +
				     is_ble_adv_ch(b2->channel));
	ch_mask_set(&t->ch_lo, &t->ch_hi, b0->channel);
	ch_mask_set(&t->ch_lo, &t->ch_hi, b1->channel);
	ch_mask_set(&t->ch_lo, &t->ch_hi, b2->channel);
	note_mod_vote(t, b0->mod);
	note_mod_vote(t, b1->mod);
	note_mod_vote(t, b2->mod);
	aoa_smoother_init(&t->aoa_sm, 0.25f);
	return 1;
}

static int feed_one_locked(struct rc_classifier *rc, const struct rc_burst_obs *obs)
{
	if (obs->channel < 0 || obs->channel >= 80 || !isfinite(obs->t_us) ||
	    !isfinite(obs->dur_us) || !isfinite(obs->bw_khz) || !isfinite(obs->snr_db) ||
	    !isfinite(obs->rssi_db))
		return 0;

	rc->bursts_analyzed++;

	if (obs->bw_khz < RC_BW_MIN_KHZ || obs->bw_khz > RC_BW_MAX_KHZ) {
		rc->bursts_rejected_bw++;
		return 0;
	}
	if (obs->dur_us < RC_DUR_MIN_US || obs->dur_us > RC_DUR_MAX_US) {
		rc->bursts_rejected_dur++;
		return 0;
	}
	if (obs->snr_db < 5.0f) {
		rc->bursts_rejected_clutter++;
		return 0;
	}

	update_bg_rate_locked(rc, obs->t_us);

	/* Broadband simultaneous-splash filter: >= 4 bursts within 250 us spanning >= 6 channels = interferer. */
	if (rc->splash_cnt > 0 && fabs(obs->t_us - rc->splash_t_us) <= RC_SPLASH_WIN_US) {
		rc->splash_cnt++;
		if (obs->channel < rc->splash_min_ch)
			rc->splash_min_ch = obs->channel;
		if (obs->channel > rc->splash_max_ch)
			rc->splash_max_ch = obs->channel;
		if (rc->splash_cnt >= 4 && (rc->splash_max_ch - rc->splash_min_ch) >= 6) {
			rc->bursts_rejected_clutter++;
			return 0;
		}
	} else {
		rc->splash_t_us = obs->t_us;
		rc->splash_cnt = 1;
		rc->splash_min_ch = obs->channel;
		rc->splash_max_ch = obs->channel;
	}

	/* Suppress weaker simultaneous adjacent-channel spectral skirt duplicates (e.g. 1.3 MHz Tracer). */
	for (int i = 0; i < RC_TRACK_CAP; i++) {
		const struct rc_track *t = &rc->tracks[i];

		if (t->used && fabs(obs->t_us - t->last_ul_t_us) <= 450.0 &&
		    abs(obs->channel - t->last_ul_ch) == 1 && obs->rssi_db < t->rssi_ema_db - 4.0f) {
			return 0;
		}
	}

	/* 1. Try matching as a same-channel DL reply slot on an existing track. */
	for (int i = 0; i < RC_TRACK_CAP; i++) {
		struct rc_track *t = &rc->tracks[i];

		if (!t->used || t->last_ul_ch != obs->channel)
			continue;
		double dt = obs->t_us - t->last_ul_t_us;

		if (dt >= fmax(350.0, 0.80 * t->dur_ema_us) && dt <= 0.72 * t->period_us &&
		    fabsf(obs->bw_khz - t->bw_ema_khz) <= 320.0f) {
			t->dl_hops++;
			t->dl_dur_ema_us = t->dl_hops == 1
					       ? obs->dur_us
					       : t->dl_dur_ema_us + (obs->dur_us - t->dl_dur_ema_us) * 0.25;
			if (obs->t_us > t->last_t_us)
				t->last_t_us = obs->t_us;
			if (obs->time_ns > t->last_ns)
				t->last_ns = obs->time_ns;
			return evaluate_track_locked(rc, t);
		}
	}

	/* 2. Try matching against fixed crystal-locked phase grid of existing tracks (slots +1..+3). */
	struct rc_track *best_t = NULL;
	int64_t best_slot = 0;
	double best_err = 0.0;
	double best_abs_err = 1e30;

	for (int i = 0; i < RC_TRACK_CAP; i++) {
		struct rc_track *t = &rc->tracks[i];

		if (!t->used)
			continue;
		double dt_from_anchor = obs->t_us - t->anchor_t_us;

		if (dt_from_anchor <= 0.0)
			continue;
		int64_t slot = llround(dt_from_anchor / t->period_us);

		if (slot <= t->last_slot || slot > t->last_slot + 3)
			continue;
		/* Physical consistency gates: same transmitter RSSI, duration, and bandwidth. */
		if (fabsf(obs->rssi_db - t->rssi_ema_db) > 14.0f)
			continue;
		if (fabsf(obs->bw_khz - t->bw_ema_khz) > 240.0f)
			continue;
		if (fabs(obs->dur_us - t->dur_ema_us) > fmax(140.0, 0.16 * t->dur_ema_us))
			continue;

		double pred_t = t->anchor_t_us + (double)slot * t->period_us;
		double err = obs->t_us - pred_t;
		double aerr = fabs(err);
		double tol = phase_tol_us(t->period_us);

		if (aerr <= tol && aerr < best_abs_err) {
			best_abs_err = aerr;
			best_err = err;
			best_slot = slot;
			best_t = t;
		}
	}

	if (best_t) {
		int64_t dslot = best_slot - best_t->last_slot;
		double lo_per = best_t->seed_period_us * 0.975;
		double hi_per = best_t->seed_period_us * 1.025;

		/* Acquisition (first 32 hops): rigid online OLS pulls in initial 3-burst quantization
		 * error cleanly while preventing random-walk drift. Steady-state (>32 hops): gentle
		 * crystal PLL tracks long-term thermal oscillator drift within +/- 2.5% of seed. */
		if (best_t->ols_n < 32u) {
			double x = (double)best_slot;
			double y = obs->t_us - best_t->first_t_us;

			best_t->ols_n++;
			best_t->ols_sx += x;
			best_t->ols_sy += y;
			best_t->ols_sxx += x * x;
			best_t->ols_sxy += x * y;
			double dn = (double)best_t->ols_n;
			double denom = dn * best_t->ols_sxx - best_t->ols_sx * best_t->ols_sx;

			if (denom > 1e-6) {
				double p_ols = (dn * best_t->ols_sxy - best_t->ols_sx * best_t->ols_sy) / denom;
				double a_ols = (best_t->ols_sy - p_ols * best_t->ols_sx) / dn;

				if (p_ols >= lo_per && p_ols <= hi_per) {
					best_t->period_us = p_ols;
					best_t->anchor_t_us = best_t->first_t_us + a_ols;
				}
			}
		} else if (dslot == 1) {
			/* Pivot anchor around best_slot so period updates keep loop gain
			 * invariant with slot count (stable indefinitely across hours). */
			double old_per = best_t->period_us;
			double new_per = old_per + (best_err / 32.0) * 0.02;

			if (new_per < lo_per)
				new_per = lo_per;
			else if (new_per > hi_per)
				new_per = hi_per;
			best_t->anchor_t_us += best_err * 0.10 - (double)best_slot * (new_per - old_per);
			best_t->period_us = new_per;
		}
		double d_dur = fabs(obs->dur_us - best_t->dur_ema_us);
		float d_bw = fabsf(obs->bw_khz - best_t->bw_ema_khz);
		float d_rssi = fabsf(obs->rssi_db - best_t->rssi_ema_db);

		best_t->jitter_ema_us += (best_abs_err - best_t->jitter_ema_us) * 0.20;
		best_t->dur_dev_ema_us += (d_dur - best_t->dur_dev_ema_us) * 0.20;
		best_t->bw_dev_ema_khz += (d_bw - best_t->bw_dev_ema_khz) * 0.20f;
		best_t->rssi_dev_ema_db += (d_rssi - best_t->rssi_dev_ema_db) * 0.20f;
		best_t->dur_ema_us += (obs->dur_us - best_t->dur_ema_us) * 0.15;
		best_t->bw_ema_khz += (obs->bw_khz - best_t->bw_ema_khz) * 0.15f;
		best_t->rssi_ema_db += (obs->rssi_db - best_t->rssi_ema_db) * 0.18f;
		best_t->snr_ema_db += (obs->snr_db - best_t->snr_ema_db) * 0.20f;
		best_t->last_slot = best_slot;
		best_t->last_ul_t_us = obs->t_us;
		best_t->last_t_us = obs->t_us;
		if (obs->time_ns > best_t->last_ns)
			best_t->last_ns = obs->time_ns;
		best_t->last_ul_ch = obs->channel;
		best_t->ul_hops++;
		if (is_ble_adv_ch(obs->channel))
			best_t->ble_adv_hits++;
		ch_mask_set(&best_t->ch_lo, &best_t->ch_hi, obs->channel);
		note_mod_vote(best_t, obs->mod);
		return evaluate_track_locked(rc, best_t);
	}

	/* 3. Unmatched burst: attempt tight 3-burst crystal seed, and save to history ring. */
	if (!try_seed_track_locked(rc, obs))
		record_hist_locked(rc, obs);
	return 0;
}

/* Pop earliest burst from sorted reorder queue, collapsing any simultaneous
 * adjacent-channel spectral skirts (within 500 us and +/- 3 channels) to the strongest peak. */
static int pop_reorder_one_locked(struct rc_classifier *rc)
{
	struct rc_burst_obs best = rc->reorder[0];
	int write_idx = 0;

	for (int i = 1; i < rc->reorder_n; i++) {
		struct rc_burst_obs *cur = &rc->reorder[i];

		if (cur->t_us - best.t_us <= 500.0 && abs(cur->channel - best.channel) <= 3) {
			if (cur->rssi_db > best.rssi_db)
				best = *cur;
			continue;
		}
		rc->reorder[write_idx++] = *cur;
	}
	rc->reorder_n = write_idx;
	return feed_one_locked(rc, &best);
}

static void flush_reorder_locked(struct rc_classifier *rc, int keep_tail)
{
	while (rc->reorder_n > keep_tail)
		pop_reorder_one_locked(rc);
}

/* ---- public API ------------------------------------------------------------------------------- */

struct rc_classifier *rc_clf_new(double expire_ms)
{
	struct rc_classifier *rc = calloc(1, sizeof(*rc));

	if (!rc)
		return NULL;
	pthread_mutex_init(&rc->lock, NULL);
	rc->expire_us = (expire_ms > 0.0 ? expire_ms : 10000.0) * 1000.0;
	rc->next_id = 1;
	/* Read-only calibration load from tmpfs/etc (zero NAND writes). */
	aoa_cal_load(&rc->aoa_cal, AOA_RUN_CAL_PATH, AOA_ETC_CAL_PATH);
	return rc;
}

void rc_clf_free(struct rc_classifier *rc)
{
	if (!rc)
		return;
	pthread_mutex_destroy(&rc->lock);
	free(rc);
}

void rc_clf_clear(struct rc_classifier *rc)
{
	if (!rc)
		return;
	pthread_mutex_lock(&rc->lock);
	memset(rc->tracks, 0, sizeof(rc->tracks));
	rc->hist_head = 0;
	rc->hist_count = 0;
	rc->reorder_n = 0;
	rc->splash_cnt = 0;
	rc->bg_win_start_us = 0.0;
	rc->bg_win_cnt = 0;
	rc->bg_rate_hz = 0.0;
	rc->next_id = 1;
	pthread_mutex_unlock(&rc->lock);
}

int rc_clf_feed(struct rc_classifier *rc, const struct rc_burst_obs *obs)
{
	if (!rc || !obs)
		return 0;
	pthread_mutex_lock(&rc->lock);
	int changed = feed_one_locked(rc, obs);
	pthread_mutex_unlock(&rc->lock);
	return changed;
}

int rc_clf_feed_mt(struct rc_classifier *rc, const struct rc_burst_obs *obs)
{
	if (!rc || !obs)
		return 0;
	pthread_mutex_lock(&rc->lock);
	if (rc->reorder_n >= RC_REORDER_CAP)
		flush_reorder_locked(rc, RC_REORDER_CAP - 1);
	int pos = rc->reorder_n;

	while (pos > 0 && rc->reorder[pos - 1].t_us > obs->t_us) {
		rc->reorder[pos] = rc->reorder[pos - 1];
		pos--;
	}
	rc->reorder[pos] = *obs;
	rc->reorder_n++;
	int changed = 0;

	while (rc->reorder_n >= 8 ||
	       (rc->reorder_n >= 2 && rc->reorder[rc->reorder_n - 1].t_us - rc->reorder[0].t_us > 15000.0)) {
		changed |= pop_reorder_one_locked(rc);
	}
	pthread_mutex_unlock(&rc->lock);
	return changed;
}

void rc_clf_flush(struct rc_classifier *rc)
{
	if (!rc)
		return;
	pthread_mutex_lock(&rc->lock);
	flush_reorder_locked(rc, 0);
	pthread_mutex_unlock(&rc->lock);
}

void rc_clf_set_aoa_cal(struct rc_classifier *rc, const struct aoa_cal *cal)
{
	if (!rc || !cal)
		return;
	pthread_mutex_lock(&rc->lock);
	rc->aoa_cal = *cal;
	for (int i = 0; i < RC_TRACK_CAP; i++) {
		struct rc_track *t = &rc->tracks[i];

		if (t->used && t->aoa_sm.initialized) {
			double freq_hz = (RC_BASE_MHZ + RC_STEP_MHZ * (double)t->last_ul_ch) * 1e6;

			aoa_smoother_estimate(&t->aoa_sm, &rc->aoa_cal, AOA_BAND_2G4, freq_hz, &t->aoa_est);
		}
	}
	pthread_mutex_unlock(&rc->lock);
}

int rc_clf_feed_aoa_phase(struct rc_classifier *rc, int channel,
			  float raw_phase_rad, float coherence)
{
	if (!rc || channel < 0 || channel >= 80 || !isfinite(raw_phase_rad) || !isfinite(coherence))
		return -1;
	double freq_hz = (RC_BASE_MHZ + RC_STEP_MHZ * (double)channel) * 1e6;

	pthread_mutex_lock(&rc->lock);
	struct rc_track *best = NULL;
	double newest = -1.0;

	for (int i = 0; i < RC_TRACK_CAP; i++) {
		struct rc_track *t = &rc->tracks[i];

		if (t->used && t->last_ul_ch == channel && t->last_t_us >= newest) {
			newest = t->last_t_us;
			best = t;
		}
	}
	int res = -1;

	if (best) {
		aoa_smoother_update(&best->aoa_sm, raw_phase_rad, coherence);
		res = aoa_smoother_estimate(&best->aoa_sm, &rc->aoa_cal, AOA_BAND_2G4, freq_hz, &best->aoa_est);
	}
	pthread_mutex_unlock(&rc->lock);
	return res;
}

int rc_clf_feed_aoa_iq(struct rc_classifier *rc, int channel,
		       const float _Complex *x0, const float _Complex *x1, size_t n)
{
	if (!rc || channel < 0 || channel >= 80 || !x0 || !x1 || n == 0)
		return -1;
	double freq_hz = (RC_BASE_MHZ + RC_STEP_MHZ * (double)channel) * 1e6;
	struct aoa_cal cal;
	struct aoa_estimate est;

	pthread_mutex_lock(&rc->lock);
	cal = rc->aoa_cal;
	pthread_mutex_unlock(&rc->lock);
	if (aoa_estimate_iq(x0, x1, n, &cal, AOA_BAND_2G4, freq_hz, &est) != 0 || !est.valid)
		return -1;
	return rc_clf_feed_aoa_phase(rc, channel, est.raw_phase_rad, est.coherence);
}

void rc_clf_expire(struct rc_classifier *rc, double now_us)
{
	if (!rc)
		return;
	pthread_mutex_lock(&rc->lock);
	for (int i = 0; i < RC_TRACK_CAP; i++) {
		struct rc_track *t = &rc->tracks[i];

		if (!t->used)
			continue;
		double limit = t->confirmed ? rc->expire_us : fmin(rc->expire_us, 800000.0);

		if (now_us >= t->last_t_us && (now_us - t->last_t_us) > limit)
			t->used = 0;
	}
	pthread_mutex_unlock(&rc->lock);
}

static void collect_stats_locked(const struct rc_classifier *rc, struct rc_clf_stats *out)
{
	memset(out, 0, sizeof(*out));
	out->bursts_analyzed = rc->bursts_analyzed;
	out->bursts_rejected_bw = rc->bursts_rejected_bw;
	out->bursts_rejected_dur = rc->bursts_rejected_dur;
	out->bursts_rejected_clutter = rc->bursts_rejected_clutter;
	for (int i = 0; i < RC_TRACK_CAP; i++) {
		if (!rc->tracks[i].used)
			continue;
		if (rc->tracks[i].confirmed)
			out->active_links++;
		else
			out->candidates++;
	}
}

int rc_clf_active_count(struct rc_classifier *rc)
{
	struct rc_clf_stats st;

	if (!rc)
		return 0;
	pthread_mutex_lock(&rc->lock);
	collect_stats_locked(rc, &st);
	pthread_mutex_unlock(&rc->lock);
	return st.active_links;
}

void rc_clf_get_stats(struct rc_classifier *rc, struct rc_clf_stats *out)
{
	if (!out)
		return;
	if (!rc) {
		memset(out, 0, sizeof(*out));
		return;
	}
	pthread_mutex_lock(&rc->lock);
	collect_stats_locked(rc, out);
	pthread_mutex_unlock(&rc->lock);
}

size_t rc_clf_json(struct rc_classifier *rc, char *dst, size_t cap)
{
	if (!dst || cap == 0)
		return 0;
	if (!rc) {
		struct rc_sb sb;

		sb_init(&sb, dst, cap);
		sb_puts(&sb, "{\"links\":[],\"stats\":{},\"truncated\":false}\n");
		return sb.len;
	}

	struct rc_clf_stats st;
	struct rc_sb sb;
	char tail[320];
	struct rc_sb tsb;

	pthread_mutex_lock(&rc->lock);
	collect_stats_locked(rc, &st);

	sb_init(&tsb, tail, sizeof(tail));
	sb_printf(&tsb,
		  "],\"stats\":{\"bursts_analyzed\":%llu,\"bursts_rejected_bw\":%llu,"
		  "\"bursts_rejected_dur\":%llu,\"bursts_rejected_clutter\":%llu,"
		  "\"candidates\":%d,\"active_links\":%d},\"truncated\":",
		  (unsigned long long)st.bursts_analyzed,
		  (unsigned long long)st.bursts_rejected_bw,
		  (unsigned long long)st.bursts_rejected_dur,
		  (unsigned long long)st.bursts_rejected_clutter,
		  st.candidates, st.active_links);

	size_t tail_reserve = tsb.len + 10;
	const char *prefix = "{\"links\":[";

	if (cap <= strlen(prefix) + tail_reserve + 1) {
		pthread_mutex_unlock(&rc->lock);
		sb_init(&sb, dst, cap);
		if (cap >= 44)
			sb_puts(&sb, "{\"links\":[],\"stats\":{},\"truncated\":true}\n");
		else if (cap >= 3)
			sb_puts(&sb, "{}");
		return sb.len;
	}

	sb_init(&sb, dst, cap);
	sb_puts(&sb, prefix);

	int first = 1;
	int truncated = 0;

	for (int i = 0; i < RC_TRACK_CAP; i++) {
		const struct rc_track *t = &rc->tracks[i];

		if (!t->used || !t->confirmed)
			continue;

		size_t mark = sb.len;
		double hop_hz = t->period_us > 1.0 ? (1e6 / t->period_us) : 0.0;
		double dl_ratio = t->ul_hops > 0 ? (double)t->dl_hops / (double)t->ul_hops : 0.0;
		double last_mhz = RC_BASE_MHZ + RC_STEP_MHZ * (double)t->last_ul_ch;

		sb_printf(&sb,
			  "%s{\"id\":%u,\"family\":\"%s\",\"label\":\"%s\",\"encrypted\":true,"
			  "\"modulation\":\"%s\",\"hop_hz\":%.1f,\"hop_interval_ms\":%.2f,"
			  "\"burst_dur_ms\":%.2f,\"bw_khz\":%.1f,\"duplex\":%s,\"ul_dl_ratio\":%.2f,"
			  "\"channels_seen\":%d,\"hops_confirmed\":%u,\"last_channel\":%d,"
			  "\"last_freq_mhz\":%.1f,\"rssi_db\":%.1f,\"snr_db\":%.1f,\"confidence\":%d",
			  first ? "" : ",", t->id, rc_family_name(t->family),
			  rc_family_label(t->family), rc_mod_name(t->mod_est),
			  finite_d(hop_hz), finite_d(t->period_us * 1e-3),
			  finite_d(t->dur_ema_us * 1e-3), finite_d((double)t->bw_ema_khz),
			  t->dl_hops >= 4 ? "true" : "false", finite_d(dl_ratio),
			  ch_mask_count(t->ch_lo, t->ch_hi), t->ul_hops, t->last_ul_ch,
			  finite_d(last_mhz), finite_d((double)t->rssi_ema_db),
			  finite_d((double)t->snr_ema_db), t->confidence);

		if (t->aoa_est.valid) {
			sb_printf(&sb,
				  ",\"aoa_valid\":true,\"aoa_deg\":%.1f,\"aoa_mirror_deg\":%.1f,"
				  "\"aoa_coherence\":%.3f,\"aoa_calibrated\":%s",
				  finite_d((double)t->aoa_est.bearing_deg),
				  finite_d((double)t->aoa_est.mirror_deg),
				  finite_d((double)t->aoa_est.coherence),
				  t->aoa_est.calibrated ? "true" : "false");
		} else {
			sb_puts(&sb, ",\"aoa_valid\":false,\"aoa_deg\":null,\"aoa_coherence\":0.0");
		}

		sb_printf(&sb, ",\"first_seen_ms\":%llu,\"last_seen_ms\":%llu}",
			  (unsigned long long)(t->first_ns ? t->first_ns / 1000000ull
							   : (uint64_t)(t->first_t_us / 1000.0)),
			  (unsigned long long)(t->last_ns ? t->last_ns / 1000000ull
							  : (uint64_t)(t->last_t_us / 1000.0)));

		if (sb.truncated || sb.len + tail_reserve >= sb.cap) {
			sb.len = mark;
			sb.buf[sb.len] = '\0';
			sb.truncated = 0;
			truncated = 1;
			break;
		}
		first = 0;
	}
	pthread_mutex_unlock(&rc->lock);

	sb_puts(&sb, tail);
	sb_puts(&sb, truncated ? "true}\n" : "false}\n");
	return sb.len;
}
