// SPDX-License-Identifier: MIT
/*
 * 2.4 & 5.8 GHz Wireless Audio / Lavalier RF Coordinator Engine (T2-20).
 *
 * Pure C11, bounded fixed-size tables, zero per-sweep heap allocations,
 * strict leaf-lock discipline, and rollback-safe JSON serialization.
 */
#define _GNU_SOURCE
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "micmon.h"

#define MICMON_2G4_START_MHZ     2400.0
#define MICMON_2G4_STOP_MHZ      2484.0
#define MICMON_5G8_START_MHZ     5725.0
#define MICMON_5G8_STOP_MHZ      5875.0

#define MICMON_GRID_2G4          84u   /* 1 MHz cells: 2400..2484 MHz */
#define MICMON_GRID_5G8          150u  /* 1 MHz cells: 5725..5875 MHz */

#define MICMON_WIN_SWEEPS        32u   /* 32-bit rolling duty/collision bitmask */
#define MICMON_SNR_WIN           16u   /* rolling SNR history for fade depth */
#define MICMON_MAX_WB_SPANS      32u   /* per-sweep wideband interferer spans */
#define MICMON_MAX_NB_CANDS      48u   /* per-sweep narrowband cluster candidates */
#define MICMON_MAX_TRACKS        MICMON_MAX_MICS

#define MICMON_ACTIVE_MARGIN_DB  6.0f  /* bin above local noise floor -> active */
#define MICMON_BRIDGE_MARGIN_DB  2.5f  /* 1-bin dip bridge (OFDM DC null) */
#define MICMON_CAND_EXPIRE_SW    6u    /* sporadic spike eviction window */
#define MICMON_MIC_EXPIRE_SW     32u   /* confirmed mic inactivity timeout */
#define MICMON_MIC_EXPIRE_MS     15000ull

#define MICMON_NUM_CHANNELS      22u
#define MICMON_JSON_RESERVE      220u  /* tail reserve for stats + closing braces */

enum micmon_ch_kind {
	CH_KIND_WIFI = 0,
	CH_KIND_BLE  = 1,
	CH_KIND_ISM  = 2,
};

struct micmon_ch_def {
	uint8_t band;             /* 0 = 2g4, 1 = 5g8 */
	uint8_t primary;          /* 1 = highlighted non-overlapping channel */
	uint8_t kind;             /* enum micmon_ch_kind */
	uint16_t ch;              /* channel number */
	const char *label;
	double freq_mhz;
	double bw_mhz;
};

static const struct micmon_ch_def k_channels[MICMON_NUM_CHANNELS] = {
	/* 2.4 GHz Wi-Fi channels 1..13 (ch 1, 6, 11 primary) */
	{ 0, 1, CH_KIND_WIFI,  1, "Ch 1",     2412.0, 20.0 },
	{ 0, 0, CH_KIND_WIFI,  2, "Ch 2",     2417.0, 20.0 },
	{ 0, 0, CH_KIND_WIFI,  3, "Ch 3",     2422.0, 20.0 },
	{ 0, 0, CH_KIND_WIFI,  4, "Ch 4",     2427.0, 20.0 },
	{ 0, 0, CH_KIND_WIFI,  5, "Ch 5",     2432.0, 20.0 },
	{ 0, 1, CH_KIND_WIFI,  6, "Ch 6",     2437.0, 20.0 },
	{ 0, 0, CH_KIND_WIFI,  7, "Ch 7",     2442.0, 20.0 },
	{ 0, 0, CH_KIND_WIFI,  8, "Ch 8",     2447.0, 20.0 },
	{ 0, 0, CH_KIND_WIFI,  9, "Ch 9",     2452.0, 20.0 },
	{ 0, 0, CH_KIND_WIFI, 10, "Ch 10",    2457.0, 20.0 },
	{ 0, 1, CH_KIND_WIFI, 11, "Ch 11",    2462.0, 20.0 },
	{ 0, 0, CH_KIND_WIFI, 12, "Ch 12",    2467.0, 20.0 },
	{ 0, 0, CH_KIND_WIFI, 13, "Ch 13",    2472.0, 20.0 },
	/* 2.4 GHz BLE Advertising channels 37, 38, 39 */
	{ 0, 1, CH_KIND_BLE,  37, "BLE 37",   2402.0,  2.0 },
	{ 0, 1, CH_KIND_BLE,  38, "BLE 38",   2426.0,  2.0 },
	{ 0, 1, CH_KIND_BLE,  39, "BLE 39",   2480.0,  2.0 },
	/* 5.8 GHz UNII-3 Wi-Fi channels 149..165 + upper ISM gap */
	{ 1, 1, CH_KIND_WIFI, 149, "Ch 149",  5745.0, 20.0 },
	{ 1, 1, CH_KIND_WIFI, 153, "Ch 153",  5765.0, 20.0 },
	{ 1, 1, CH_KIND_WIFI, 157, "Ch 157",  5785.0, 20.0 },
	{ 1, 1, CH_KIND_WIFI, 161, "Ch 161",  5805.0, 20.0 },
	{ 1, 1, CH_KIND_WIFI, 165, "Ch 165",  5825.0, 20.0 },
	{ 1, 1, CH_KIND_ISM,  169, "ISM 5855", 5855.0, 30.0 },
};

struct micmon_ch_state {
	uint32_t active_bits;
	uint32_t wb_bits;
	uint32_t win_count;
	float fill_ema;
	float floor_db;
	float peak_db;
	float duty_pct;
	float wb_pct;
	float collision_pct;
	int initialized;
};

struct micmon_grid_cell {
	uint32_t active_bits;
	float margin_ema;
	float floor_ema;
	int initialized;
};

struct micmon_track {
	int in_use;
	int confirmed;
	uint32_t id;
	uint32_t band;
	double freq_mhz;
	double bw_mhz;
	float peak_db;
	float floor_db;
	float snr_db;
	float snr_hist[MICMON_SNR_WIN];
	uint32_t snr_len;
	uint32_t snr_pos;
	float snr_min_db;
	float snr_max_db;
	float fade_depth_db;
	uint32_t seen_bits;
	uint32_t coll_bits;
	uint32_t win_sweeps;
	uint32_t total_hits;
	uint32_t missed_sweeps;
	float duty_pct;
	float wifi_collision_pct;
	enum micmon_health health;
	char code[24];
	char reason[64];
	uint64_t last_seen_ms;
	int matched_this_sweep;
};

struct micmon_clean_zone {
	uint32_t band;
	double freq_mhz;
	double bw_mhz;
	int score;
	float duty_pct;
	float floor_db;
	char reason[64];
};

struct micmon_wb_span {
	double start_mhz;
	double stop_mhz;
	float peak_db;
};

struct micmon_nb_cand {
	double center_mhz;
	double bw_mhz;
	float peak_db;
};

struct micmon {
	pthread_mutex_t mu;
	_Atomic int enabled_atomic;
	struct micmon_config cfg;

	struct micmon_ch_state ch[MICMON_NUM_CHANNELS];
	struct micmon_grid_cell grid_2g4[MICMON_GRID_2G4];
	struct micmon_grid_cell grid_5g8[MICMON_GRID_5G8];
	uint32_t grid_win_2g4;
	uint32_t grid_win_5g8;

	struct micmon_track tracks[MICMON_MAX_TRACKS];
	uint32_t next_track_id;

	uint64_t sweeps_2g4;
	uint64_t sweeps_5g8;
	uint64_t wideband_events;
	uint64_t ble_spikes_rejected;
	uint64_t alerts_total;
	float floor_2g4_db;
	float floor_5g8_db;
	int have_floor_2g4;
	int have_floor_5g8;

	/* Reusable scratch arrays (kept on heap inside struct micmon to keep stack tiny). */
	float scratch_db[SPEC_MAX_BINS];
	float scratch_sort[SPEC_MAX_BINS];
	struct micmon_wb_span scratch_wb[MICMON_MAX_WB_SPANS];
	struct micmon_nb_cand scratch_nb[MICMON_MAX_NB_CANDS];
	struct micmon_clean_zone scratch_zones[64];
};

/* ---- Utility Helpers ------------------------------------------------------------------------- */

static uint32_t popcount32(uint32_t x)
{
	return (uint32_t)__builtin_popcount(x);
}

static float safe_f(float x, float fallback)
{
	return isfinite(x) ? x : fallback;
}

static double safe_d(double x, double fallback)
{
	return isfinite(x) ? x : fallback;
}

static int cmp_float_asc(const void *a, const void *b)
{
	float fa = *(const float *)a;
	float fb = *(const float *)b;

	return (fa > fb) - (fa < fb);
}

static int is_ble_adv_freq(double freq_mhz)
{
	return fabs(freq_mhz - 2402.0) <= 1.5 ||
	       fabs(freq_mhz - 2426.0) <= 1.5 ||
	       fabs(freq_mhz - 2480.0) <= 1.5;
}

const char *micmon_band_mode_name(enum micmon_band_mode mode)
{
	switch (mode) {
	case MICMON_BAND_2G4:  return "2g4";
	case MICMON_BAND_5G8:  return "5g8";
	case MICMON_BAND_BOTH: return "both";
	default:               return "both";
	}
}

int micmon_band_mode_parse(const char *s, enum micmon_band_mode *out)
{
	if (!s || !out)
		return -1;
	if (!strcmp(s, "2g4")) {
		*out = MICMON_BAND_2G4;
		return 0;
	}
	if (!strcmp(s, "5g8")) {
		*out = MICMON_BAND_5G8;
		return 0;
	}
	if (!strcmp(s, "both")) {
		*out = MICMON_BAND_BOTH;
		return 0;
	}
	return -1;
}

const char *micmon_health_name(enum micmon_health h)
{
	switch (h) {
	case MICMON_HEALTH_GOOD:     return "good";
	case MICMON_HEALTH_WARN:     return "warn";
	case MICMON_HEALTH_CRITICAL: return "critical";
	default:                     return "good";
	}
}

static const char *ch_kind_name(uint8_t k)
{
	switch (k) {
	case CH_KIND_WIFI: return "wifi";
	case CH_KIND_BLE:  return "ble";
	case CH_KIND_ISM:  return "ism";
	default:           return "wifi";
	}
}

static const char *ch_state_name(float coll_pct)
{
	if (coll_pct >= 50.0f)
		return "congested";
	if (coll_pct >= 20.0f)
		return "busy";
	return "clean";
}

uint32_t micmon_required_bands_mask(const struct micmon_config *cfg)
{
	if (!cfg)
		return SPEC_BAND_MASK_2G4;
	switch (cfg->band) {
	case MICMON_BAND_2G4:  return SPEC_BAND_MASK_2G4;
	case MICMON_BAND_5G8:  return SPEC_BAND_MASK_5G;
	case MICMON_BAND_BOTH: return SPEC_BAND_MASK_2G4 | SPEC_BAND_MASK_5G;
	default:               return SPEC_BAND_MASK_2G4 | SPEC_BAND_MASK_5G;
	}
}

static int band_enabled_in_cfg(const struct micmon_config *cfg, uint32_t band)
{
	if (band == 0u)
		return cfg->band == MICMON_BAND_2G4 || cfg->band == MICMON_BAND_BOTH;
	if (band == 1u)
		return cfg->band == MICMON_BAND_5G8 || cfg->band == MICMON_BAND_BOTH;
	return 0;
}

/* ---- Lifecycle & Configuration --------------------------------------------------------------- */

static void reset_state_locked(struct micmon *m)
{
	memset(m->ch, 0, sizeof(m->ch));
	memset(m->grid_2g4, 0, sizeof(m->grid_2g4));
	memset(m->grid_5g8, 0, sizeof(m->grid_5g8));
	memset(m->tracks, 0, sizeof(m->tracks));
	m->grid_win_2g4 = 0u;
	m->grid_win_5g8 = 0u;
	m->next_track_id = 1u;
	m->sweeps_2g4 = 0u;
	m->sweeps_5g8 = 0u;
	m->wideband_events = 0u;
	m->ble_spikes_rejected = 0u;
	m->alerts_total = 0u;
	m->floor_2g4_db = SPEC_MIN_DB;
	m->floor_5g8_db = SPEC_MIN_DB;
	m->have_floor_2g4 = 0;
	m->have_floor_5g8 = 0;
}

struct micmon *micmon_new(void)
{
	struct micmon *m = calloc(1, sizeof(*m));

	if (!m)
		return NULL;
	pthread_mutex_init(&m->mu, NULL);
	atomic_init(&m->enabled_atomic, 0);
	m->cfg.enabled = 0;
	m->cfg.band = MICMON_BAND_BOTH;
	m->cfg.snr_warn_db = MICMON_DEF_SNR_WARN_DB;
	m->cfg.fade_warn_db = MICMON_DEF_FADE_WARN_DB;
	m->cfg.collision_warn_pct = MICMON_DEF_COLL_WARN_PCT;
	reset_state_locked(m);
	return m;
}

void micmon_free(struct micmon *m)
{
	if (!m)
		return;
	pthread_mutex_destroy(&m->mu);
	free(m);
}

void micmon_reset(struct micmon *m)
{
	if (!m)
		return;
	pthread_mutex_lock(&m->mu);
	reset_state_locked(m);
	pthread_mutex_unlock(&m->mu);
}

void micmon_get_config(struct micmon *m, struct micmon_config *out)
{
	if (!m || !out)
		return;
	pthread_mutex_lock(&m->mu);
	*out = m->cfg;
	pthread_mutex_unlock(&m->mu);
}

int micmon_is_enabled(const struct micmon *m)
{
	if (!m)
		return 0;
	return atomic_load_explicit(&m->enabled_atomic, memory_order_relaxed) != 0;
}

static void evaluate_track_health(const struct micmon_config *cfg, struct micmon_track *t)
{
	float snr_crit = fmaxf(0.0f, cfg->snr_warn_db - fminf(6.0f, 0.5f * cfg->snr_warn_db));
	float fade_crit = cfg->fade_warn_db + 8.0f;
	float coll_crit = fminf(95.0f, cfg->collision_warn_pct * 2.0f);

	int warn_snr = (t->snr_db < cfg->snr_warn_db);
	int crit_snr = warn_snr && (t->snr_db <= snr_crit);
	int warn_fade = (t->snr_len >= 2u && t->fade_depth_db >= cfg->fade_warn_db);
	int crit_fade = warn_fade && (t->fade_depth_db >= fade_crit);
	int warn_coll = (t->wifi_collision_pct >= cfg->collision_warn_pct);
	int crit_coll = warn_coll && (t->wifi_collision_pct >= coll_crit);

	int n_warn = (warn_snr ? 1 : 0) + (warn_fade ? 1 : 0) + (warn_coll ? 1 : 0);

	if (crit_snr || crit_fade || crit_coll || n_warn >= 2)
		t->health = MICMON_HEALTH_CRITICAL;
	else if (n_warn >= 1)
		t->health = MICMON_HEALTH_WARN;
	else
		t->health = MICMON_HEALTH_GOOD;

	if (t->health == MICMON_HEALTH_GOOD) {
		snprintf(t->code, sizeof(t->code), "ok");
		snprintf(t->reason, sizeof(t->reason), "ok");
		return;
	}
	if (n_warn >= 2) {
		snprintf(t->code, sizeof(t->code), "combined");
		snprintf(t->reason, sizeof(t->reason),
			 "SNR %.1f dB, fade %.1f dB, Wi-Fi %.0f%%",
			 (double)t->snr_db, (double)t->fade_depth_db,
			 (double)t->wifi_collision_pct);
	} else if (warn_coll) {
		snprintf(t->code, sizeof(t->code), "wifi_collision");
		snprintf(t->reason, sizeof(t->reason),
			 "Wi-Fi collision %.1f%% (>= %.0f%%)",
			 (double)t->wifi_collision_pct, (double)cfg->collision_warn_pct);
	} else if (warn_fade) {
		snprintf(t->code, sizeof(t->code), "multipath_fade");
		snprintf(t->reason, sizeof(t->reason),
			 "Fade %.1f dB (>= %.1f dB)",
			 (double)t->fade_depth_db, (double)cfg->fade_warn_db);
	} else {
		snprintf(t->code, sizeof(t->code), "low_snr");
		snprintf(t->reason, sizeof(t->reason),
			 "Low SNR %.1f dB (< %.1f dB)",
			 (double)t->snr_db, (double)cfg->snr_warn_db);
	}
}

int micmon_configure(struct micmon *m, const struct micmon_config *cfg, int reset)
{
	if (!m || !cfg)
		return -1;
	if (cfg->band != MICMON_BAND_2G4 && cfg->band != MICMON_BAND_5G8 &&
	    cfg->band != MICMON_BAND_BOTH)
		return -1;
	if (!isfinite(cfg->snr_warn_db) ||
	    cfg->snr_warn_db < MICMON_MIN_SNR_WARN_DB ||
	    cfg->snr_warn_db > MICMON_MAX_SNR_WARN_DB)
		return -1;
	if (!isfinite(cfg->fade_warn_db) ||
	    cfg->fade_warn_db < MICMON_MIN_FADE_WARN_DB ||
	    cfg->fade_warn_db > MICMON_MAX_FADE_WARN_DB)
		return -1;
	if (!isfinite(cfg->collision_warn_pct) ||
	    cfg->collision_warn_pct < MICMON_MIN_COLL_WARN_PCT ||
	    cfg->collision_warn_pct > MICMON_MAX_COLL_WARN_PCT)
		return -1;

	pthread_mutex_lock(&m->mu);
	m->cfg.enabled = cfg->enabled ? 1 : 0;
	m->cfg.band = cfg->band;
	m->cfg.snr_warn_db = cfg->snr_warn_db;
	m->cfg.fade_warn_db = cfg->fade_warn_db;
	m->cfg.collision_warn_pct = cfg->collision_warn_pct;
	atomic_store_explicit(&m->enabled_atomic, m->cfg.enabled, memory_order_release);
	if (reset) {
		reset_state_locked(m);
	} else {
		/* Re-evaluate existing track health immediately against updated thresholds. */
		for (uint32_t i = 0; i < MICMON_MAX_TRACKS; i++) {
			if (m->tracks[i].in_use && m->tracks[i].confirmed)
				evaluate_track_health(&m->cfg, &m->tracks[i]);
		}
	}
	pthread_mutex_unlock(&m->mu);
	return 0;
}

/* ---- Sweep Ingestion & RF Coordinator DSP ---------------------------------------------------- */

static void update_track_snr(struct micmon_track *t, float snr_db)
{
	t->snr_db = snr_db;
	t->snr_hist[t->snr_pos] = snr_db;
	t->snr_pos = (t->snr_pos + 1u) % MICMON_SNR_WIN;
	if (t->snr_len < MICMON_SNR_WIN)
		t->snr_len++;

	float mn = t->snr_hist[0];
	float mx = t->snr_hist[0];

	for (uint32_t i = 1u; i < t->snr_len; i++) {
		if (t->snr_hist[i] < mn)
			mn = t->snr_hist[i];
		if (t->snr_hist[i] > mx)
			mx = t->snr_hist[i];
	}
	t->snr_min_db = mn;
	t->snr_max_db = mx;
	t->fade_depth_db = mx - mn;
}

static void update_track_rates(struct micmon_track *t)
{
	if (t->win_sweeps == 0u) {
		t->duty_pct = 0.0f;
		t->wifi_collision_pct = 0.0f;
		return;
	}
	uint32_t mask = (t->win_sweeps >= 32u) ? 0xffffffffu : ((1u << t->win_sweeps) - 1u);
	float denom = (float)t->win_sweeps;

	t->duty_pct = 100.0f * (float)popcount32(t->seen_bits & mask) / denom;
	t->wifi_collision_pct = 100.0f * (float)popcount32(t->coll_bits & mask) / denom;
}

static int find_matching_track(struct micmon *m, uint32_t band, double freq_mhz, double tol_mhz)
{
	int best = -1;
	double best_d = tol_mhz + 1.0;

	for (uint32_t i = 0; i < MICMON_MAX_TRACKS; i++) {
		struct micmon_track *t = &m->tracks[i];

		if (!t->in_use || t->band != band || t->matched_this_sweep)
			continue;
		double d = fabs(t->freq_mhz - freq_mhz);

		if (d <= tol_mhz && d < best_d) {
			best_d = d;
			best = (int)i;
		}
	}
	return best;
}

static int alloc_track_slot(struct micmon *m)
{
	for (uint32_t i = 0; i < MICMON_MAX_TRACKS; i++) {
		if (!m->tracks[i].in_use)
			return (int)i;
	}
	/* Evict stalest missed unconfirmed candidate so active signals are never thrashed. */
	int victim = -1;
	uint32_t worst_miss = 0u;

	for (uint32_t i = 0; i < MICMON_MAX_TRACKS; i++) {
		if (!m->tracks[i].confirmed && !m->tracks[i].matched_this_sweep &&
		    m->tracks[i].missed_sweeps > worst_miss) {
			worst_miss = m->tracks[i].missed_sweeps;
			victim = (int)i;
		}
	}
	if (victim >= 0) {
		m->ble_spikes_rejected++;
		memset(&m->tracks[victim], 0, sizeof(m->tracks[victim]));
		return victim;
	}
	return -1;
}

static void update_channels_for_band(struct micmon *m, uint32_t band,
				     const struct spec_frame *f, double bin_bw,
				     float band_floor_db, float thresh_db,
				     const struct micmon_wb_span *wb_spans, uint32_t n_wb)
{
	for (uint32_t c = 0; c < MICMON_NUM_CHANNELS; c++) {
		const struct micmon_ch_def *def = &k_channels[c];

		if (def->band != band)
			continue;
		struct micmon_ch_state *st = &m->ch[c];
		double lo = def->freq_mhz - 0.5 * def->bw_mhz;
		double hi = def->freq_mhz + 0.5 * def->bw_mhz;

		if (hi <= f->start_mhz || lo >= f->stop_mhz)
			continue;
		int i0 = (int)floor((lo - f->start_mhz) / bin_bw);
		int i1 = (int)ceil((hi - f->start_mhz) / bin_bw) - 1;

		if (i0 < 0)
			i0 = 0;
		if (i1 >= (int)f->bins)
			i1 = (int)f->bins - 1;
		if (i0 > i1)
			continue;

		float ch_peak = SPEC_MIN_DB;
		float ch_min = 0.0f;
		uint32_t n_bins = 0u;
		uint32_t n_active = 0u;

		for (int i = i0; i <= i1; i++) {
			float v = m->scratch_db[i];

			if (v > ch_peak)
				ch_peak = v;
			if (n_bins == 0u || v < ch_min)
				ch_min = v;
			if (v >= thresh_db)
				n_active++;
			n_bins++;
		}
		if (n_bins == 0u)
			continue;

		float fill = (float)n_active / (float)n_bins;
		int active = (n_active > 0u) && (ch_peak >= thresh_db);
		int has_wb = 0;

		for (uint32_t w = 0; w < n_wb; w++) {
			if (wb_spans[w].stop_mhz >= lo && wb_spans[w].start_mhz <= hi) {
				has_wb = 1;
				break;
			}
		}

		st->active_bits = (st->active_bits << 1) | (active ? 1u : 0u);
		st->wb_bits = (st->wb_bits << 1) | (has_wb ? 1u : 0u);
		if (st->win_count < MICMON_WIN_SWEEPS)
			st->win_count++;

		if (!st->initialized) {
			st->floor_db = fminf(ch_min, band_floor_db + 4.0f);
			st->peak_db = ch_peak;
			st->fill_ema = fill;
			st->initialized = 1;
		} else {
			float fl_sample = fminf(ch_min, band_floor_db + 4.0f);

			st->floor_db = 0.80f * st->floor_db + 0.20f * fl_sample;
			st->peak_db = (ch_peak > st->peak_db)
				? (0.70f * ch_peak + 0.30f * st->peak_db)
				: (0.12f * ch_peak + 0.88f * st->peak_db);
			st->fill_ema = 0.75f * st->fill_ema + 0.25f * fill;
		}

		uint32_t mask = (st->win_count >= 32u) ? 0xffffffffu : ((1u << st->win_count) - 1u);
		float denom = (float)st->win_count;

		st->duty_pct = 100.0f * (float)popcount32(st->active_bits & mask) / denom;
		st->wb_pct = 100.0f * (float)popcount32(st->wb_bits & mask) / denom;

		/* Collision probability weights wideband OFDM occupancy heavily while still
		 * capturing sustained narrowband usage inside BLE/ISM channels. */
		float nb_coll = st->duty_pct * (0.35f + 0.65f * st->fill_ema);
		float coll = fmaxf(st->wb_pct, nb_coll);

		if (coll < 0.0f)
			coll = 0.0f;
		if (coll > 100.0f)
			coll = 100.0f;
		st->collision_pct = coll;
	}
}

static void update_grid_for_band(struct micmon *m, uint32_t band,
				 const struct spec_frame *f, double bin_bw,
				 float band_floor_db, float thresh_db)
{
	struct micmon_grid_cell *grid = (band == 0u) ? m->grid_2g4 : m->grid_5g8;
	uint32_t n_cells = (band == 0u) ? MICMON_GRID_2G4 : MICMON_GRID_5G8;
	double base_mhz = (band == 0u) ? MICMON_2G4_START_MHZ : MICMON_5G8_START_MHZ;

	for (uint32_t c = 0; c < n_cells; c++) {
		double c_lo = base_mhz + (double)c;
		double c_hi = c_lo + 1.0;

		if (c_hi <= f->start_mhz || c_lo >= f->stop_mhz)
			continue;
		int i0 = (int)floor((c_lo - f->start_mhz) / bin_bw);
		int i1 = (int)ceil((c_hi - f->start_mhz) / bin_bw) - 1;

		if (i0 < 0)
			i0 = 0;
		if (i1 < i0)
			i1 = i0;
		if (i0 >= (int)f->bins)
			continue;
		if (i1 >= (int)f->bins)
			i1 = (int)f->bins - 1;

		float mx = m->scratch_db[i0];
		float mn = mx;

		for (int i = i0 + 1; i <= i1; i++) {
			float v = m->scratch_db[i];

			if (v > mx)
				mx = v;
			if (v < mn)
				mn = v;
		}
		int act = (mx >= thresh_db);
		float margin = fmaxf(0.0f, mx - band_floor_db);
		struct micmon_grid_cell *cell = &grid[c];

		cell->active_bits = (cell->active_bits << 1) | (act ? 1u : 0u);
		if (!cell->initialized) {
			cell->margin_ema = margin;
			cell->floor_ema = fminf(mn, band_floor_db + 3.0f);
			cell->initialized = 1;
		} else {
			cell->margin_ema = 0.75f * cell->margin_ema + 0.25f * margin;
			cell->floor_ema = 0.80f * cell->floor_ema +
					  0.20f * fminf(mn, band_floor_db + 3.0f);
		}
	}
	if (band == 0u) {
		if (m->grid_win_2g4 < MICMON_WIN_SWEEPS)
			m->grid_win_2g4++;
	} else {
		if (m->grid_win_5g8 < MICMON_WIN_SWEEPS)
			m->grid_win_5g8++;
	}
}

void micmon_ingest_frame(struct micmon *m, const struct spec_frame *f)
{
	if (!m || !f || !micmon_is_enabled(m))
		return;
	if (f->band > 1u || f->bins == 0u || f->bins > SPEC_MAX_BINS)
		return;
	if (!isfinite(f->start_mhz) || !isfinite(f->stop_mhz) || f->stop_mhz <= f->start_mhz)
		return;

	pthread_mutex_lock(&m->mu);
	if (!m->cfg.enabled || !band_enabled_in_cfg(&m->cfg, f->band)) {
		pthread_mutex_unlock(&m->mu);
		return;
	}

	uint32_t band = f->band;
	double bin_bw = (f->stop_mhz - f->start_mhz) / (double)f->bins;
	double ism_start = (band == 0u) ? MICMON_2G4_START_MHZ : MICMON_5G8_START_MHZ;
	double ism_stop = (band == 0u) ? MICMON_2G4_STOP_MHZ : MICMON_5G8_STOP_MHZ;

	for (uint32_t i = 0; i < f->bins; i++)
		m->scratch_db[i] = SPEC_MIN_DB + SPEC_STEP_DB * (float)f->q[i];

	int b0 = (int)floor((ism_start - f->start_mhz) / bin_bw);
	int b1 = (int)ceil((ism_stop - f->start_mhz) / bin_bw) - 1;

	if (b0 < 0)
		b0 = 0;
	if (b1 >= (int)f->bins)
		b1 = (int)f->bins - 1;
	if (b0 > b1) {
		pthread_mutex_unlock(&m->mu);
		return;
	}

	/* Compute ISM-band noise floor (25th percentile inside 2.4G or 5.8G audio span). */
	uint32_t n_ism = (uint32_t)(b1 - b0 + 1);

	for (uint32_t k = 0; k < n_ism; k++)
		m->scratch_sort[k] = m->scratch_db[b0 + (int)k];
	qsort(m->scratch_sort, n_ism, sizeof(float), cmp_float_asc);
	float band_floor_db = m->scratch_sort[n_ism / 4u];
	float thresh_db = fmaxf(SPEC_MIN_DB + 6.0f, band_floor_db + MICMON_ACTIVE_MARGIN_DB);
	float bridge_db = fmaxf(SPEC_MIN_DB + 2.5f, band_floor_db + MICMON_BRIDGE_MARGIN_DB);

	if (band == 0u) {
		m->sweeps_2g4++;
		m->floor_2g4_db = m->have_floor_2g4
			? (0.80f * m->floor_2g4_db + 0.20f * band_floor_db)
			: band_floor_db;
		m->have_floor_2g4 = 1;
	} else {
		m->sweeps_5g8++;
		m->floor_5g8_db = m->have_floor_5g8
			? (0.80f * m->floor_5g8_db + 0.20f * band_floor_db)
			: band_floor_db;
		m->have_floor_5g8 = 1;
	}

	/* Detect contiguous active clusters, bridging 1-bin OFDM DC dips above bridge_db. */
	uint32_t n_wb = 0u;
	uint32_t n_nb = 0u;
	double min_nb_bw = (bin_bw >= 0.70) ? (0.50 * bin_bw) : 0.65;
	double max_nb_bw = (bin_bw > 1.80) ? (2.10 * bin_bw) : 4.20;
	double wb_min_bw = fmax(5.5, 2.20 * bin_bw);

	int i = b0;

	while (i <= b1) {
		if (m->scratch_db[i] < thresh_db) {
			i++;
			continue;
		}
		int c_start = i;
		int c_end = i;

		i++;
		while (i <= b1) {
			if (m->scratch_db[i] >= thresh_db) {
				c_end = i;
				i++;
			} else if (i + 1 <= b1 && m->scratch_db[i] >= bridge_db &&
				   m->scratch_db[i + 1] >= thresh_db) {
				c_end = i + 1;
				i += 2;
			} else {
				break;
			}
		}

		uint32_t k_bins = (uint32_t)(c_end - c_start + 1);
		double bw_mhz = (double)k_bins * bin_bw;
		float peak_db = SPEC_MIN_DB;
		double w_sum = 0.0;
		double f_sum = 0.0;

		for (int j = c_start; j <= c_end; j++) {
			float v = m->scratch_db[j];

			if (v > peak_db)
				peak_db = v;
			double lin = pow(10.0, (double)(v - band_floor_db) * 0.1);
			double fj = f->start_mhz + ((double)j + 0.5) * bin_bw;

			w_sum += lin;
			f_sum += lin * fj;
		}
		double center_mhz = (w_sum > 0.0)
			? (f_sum / w_sum)
			: (f->start_mhz + 0.5 * (double)(c_start + c_end + 1) * bin_bw);
		double span_start = f->start_mhz + (double)c_start * bin_bw;
		double span_stop = f->start_mhz + (double)(c_end + 1) * bin_bw;

		if (bw_mhz >= wb_min_bw) {
			if (n_wb < MICMON_MAX_WB_SPANS) {
				m->scratch_wb[n_wb].start_mhz = span_start;
				m->scratch_wb[n_wb].stop_mhz = span_stop;
				m->scratch_wb[n_wb].peak_db = peak_db;
				n_wb++;
			}
			m->wideband_events++;
		} else if (bw_mhz >= min_nb_bw && bw_mhz <= max_nb_bw) {
			if (n_nb < MICMON_MAX_NB_CANDS) {
				m->scratch_nb[n_nb].center_mhz = center_mhz;
				m->scratch_nb[n_nb].bw_mhz = bw_mhz;
				m->scratch_nb[n_nb].peak_db = peak_db;
				n_nb++;
			}
		}
	}

	/* Update channel heatmap & 1 MHz occupancy grid. */
	update_channels_for_band(m, band, f, bin_bw, band_floor_db, thresh_db,
				 m->scratch_wb, n_wb);
	update_grid_for_band(m, band, f, bin_bw, band_floor_db, thresh_db);

	/* Clear per-sweep match flags on tracks in this band. */
	for (uint32_t t = 0; t < MICMON_MAX_TRACKS; t++) {
		if (m->tracks[t].in_use && m->tracks[t].band == band)
			m->tracks[t].matched_this_sweep = 0;
	}

	/* Match narrowband clusters to existing tracks or create new candidates. */
	double match_tol = fmax(1.5, 1.2 * bin_bw);

	for (uint32_t c = 0; c < n_nb; c++) {
		const struct micmon_nb_cand *cand = &m->scratch_nb[c];
		int idx = find_matching_track(m, band, cand->center_mhz, match_tol);
		struct micmon_track *t;

		if (idx >= 0) {
			t = &m->tracks[idx];
			t->freq_mhz = 0.70 * t->freq_mhz + 0.30 * cand->center_mhz;
			t->bw_mhz = 0.70 * t->bw_mhz + 0.30 * cand->bw_mhz;
		} else {
			idx = alloc_track_slot(m);
			if (idx < 0)
				continue;
			t = &m->tracks[idx];
			memset(t, 0, sizeof(*t));
			t->in_use = 1;
			t->id = m->next_track_id++;
			t->band = band;
			t->freq_mhz = cand->center_mhz;
			t->bw_mhz = cand->bw_mhz;
			snprintf(t->code, sizeof(t->code), "ok");
			snprintf(t->reason, sizeof(t->reason), "ok");
		}

		t->matched_this_sweep = 1;
		t->peak_db = cand->peak_db;
		t->floor_db = band_floor_db;
		t->last_seen_ms = f->ts_ms;
		t->total_hits++;
		t->missed_sweeps = 0u;
		t->seen_bits = (t->seen_bits << 1) | 1u;
		t->coll_bits = (t->coll_bits << 1);
		if (t->win_sweeps < MICMON_WIN_SWEEPS)
			t->win_sweeps++;
		update_track_snr(t, cand->peak_db - band_floor_db);
		update_track_rates(t);

		/* Promote candidate to confirmed lav/mic once periodic/steady cadence is established.
		 * Require stronger cadence on BLE advertising frequencies (2402/2426/2480 MHz). */
		if (!t->confirmed) {
			int on_ble = (band == 0u) && is_ble_adv_freq(t->freq_mhz);
			uint32_t min_hits = on_ble ? 4u : 3u;
			float min_duty = on_ble ? 30.0f : 20.0f;

			if (t->total_hits >= min_hits && t->duty_pct >= min_duty)
				t->confirmed = 1;
		}
		if (t->confirmed) {
			enum micmon_health prev = t->health;

			evaluate_track_health(&m->cfg, t);
			if (prev == MICMON_HEALTH_GOOD && t->health != MICMON_HEALTH_GOOD)
				m->alerts_total++;
		}
	}

	/* Advance unmatched tracks in this band: check co-channel wideband Wi-Fi collisions & age out. */
	for (uint32_t i_t = 0; i_t < MICMON_MAX_TRACKS; i_t++) {
		struct micmon_track *t = &m->tracks[i_t];

		if (!t->in_use || t->band != band || t->matched_this_sweep)
			continue;

		int wb_hit = 0;

		for (uint32_t w = 0; w < n_wb; w++) {
			if (t->freq_mhz >= m->scratch_wb[w].start_mhz - 0.5 &&
			    t->freq_mhz <= m->scratch_wb[w].stop_mhz + 0.5) {
				wb_hit = 1;
				break;
			}
		}

		t->seen_bits = (t->seen_bits << 1);
		t->coll_bits = (t->coll_bits << 1) | (wb_hit ? 1u : 0u);
		if (t->win_sweeps < MICMON_WIN_SWEEPS)
			t->win_sweeps++;
		update_track_rates(t);

		/* Always advance missed_sweeps and never refresh last_seen_ms when no actual
		 * narrowband mic energy was detected — prevents immortal zombies and unconfirmed
		 * slot leaks under sustained co-channel Wi-Fi. Confirmed tracks still tolerate up
		 * to MICMON_MIC_EXPIRE_SW sweeps / MICMON_MIC_EXPIRE_MS of Wi-Fi overlap so
		 * pre-dropout collision alerts fire reliably before aging out dead tracks. */
		t->missed_sweeps++;

		if (t->confirmed) {
			enum micmon_health prev = t->health;

			evaluate_track_health(&m->cfg, t);
			if (prev == MICMON_HEALTH_GOOD && t->health != MICMON_HEALTH_GOOD)
				m->alerts_total++;
		}

		/* Age out stale unconfirmed spikes quickly, confirmed mics after timeout or
		 * empty rolling detection window. */
		int expired = 0;

		if (!t->confirmed && t->missed_sweeps >= MICMON_CAND_EXPIRE_SW) {
			expired = 1;
			m->ble_spikes_rejected++;
		} else if (t->confirmed &&
			   (t->missed_sweeps >= MICMON_MIC_EXPIRE_SW ||
			    (t->win_sweeps >= MICMON_WIN_SWEEPS && t->seen_bits == 0u))) {
			expired = 1;
		} else if (t->confirmed && f->ts_ms > t->last_seen_ms &&
			   (f->ts_ms - t->last_seen_ms) >= MICMON_MIC_EXPIRE_MS &&
			   t->missed_sweeps >= 4u) {
			expired = 1;
		}
		if (expired)
			memset(t, 0, sizeof(*t));
	}

	pthread_mutex_unlock(&m->mu);
}

/* ---- Clean-Channel Advisor ------------------------------------------------------------------- */

static int cmp_zone_score_desc(const void *a, const void *b)
{
	const struct micmon_clean_zone *za = (const struct micmon_clean_zone *)a;
	const struct micmon_clean_zone *zb = (const struct micmon_clean_zone *)b;

	if (zb->score != za->score)
		return zb->score - za->score;
	return (za->freq_mhz > zb->freq_mhz) - (za->freq_mhz < zb->freq_mhz);
}

static uint32_t build_clean_zones_locked(struct micmon *m, struct micmon_clean_zone *out, uint32_t cap)
{
	uint32_t out_n = 0u;

	for (uint32_t band = 0; band < 2u; band++) {
		if (!band_enabled_in_cfg(&m->cfg, band))
			continue;
		uint32_t gwin = (band == 0u) ? m->grid_win_2g4 : m->grid_win_5g8;

		if (gwin == 0u)
			continue;
		const struct micmon_grid_cell *grid = (band == 0u) ? m->grid_2g4 : m->grid_5g8;
		uint32_t n_cells = (band == 0u) ? MICMON_GRID_2G4 : MICMON_GRID_5G8;
		double base_mhz = (band == 0u) ? MICMON_2G4_START_MHZ : MICMON_5G8_START_MHZ;
		uint32_t win_w = (band == 0u) ? 4u : 8u;
		uint32_t step = (band == 0u) ? 2u : 5u;
		uint32_t mask = (gwin >= 32u) ? 0xffffffffu : ((1u << gwin) - 1u);
		double min_sep = (band == 0u) ? 8.0 : 18.0;

		uint32_t nc = 0u;

		for (uint32_t s = 2u; s + win_w <= n_cells - 1u && nc < 64u; s += step) {
			float max_duty = 0.0f;
			float sum_duty = 0.0f;
			float sum_margin = 0.0f;
			float sum_floor = 0.0f;
			uint32_t init_cnt = 0u;

			for (uint32_t k = 0; k < win_w; k++) {
				const struct micmon_grid_cell *cell = &grid[s + k];

				if (!cell->initialized)
					continue;
				float d = 100.0f * (float)popcount32(cell->active_bits & mask) / (float)gwin;

				if (d > max_duty)
					max_duty = d;
				sum_duty += d;
				sum_margin += cell->margin_ema;
				sum_floor += cell->floor_ema;
				init_cnt++;
			}
			if (init_cnt == 0u)
				continue;

			double center = base_mhz + (double)s + 0.5 * (double)win_w;
			float avg_duty = sum_duty / (float)init_cnt;
			float avg_margin = sum_margin / (float)init_cnt;
			float avg_floor = sum_floor / (float)init_cnt;

			/* Check overlapping Wi-Fi channel collision rate. */
			float max_wifi_coll = 0.0f;

			for (uint32_t c = 0; c < MICMON_NUM_CHANNELS; c++) {
				if (k_channels[c].band != band || k_channels[c].kind != CH_KIND_WIFI)
					continue;
				double half_span = 0.5 * (k_channels[c].bw_mhz + (double)win_w);

				if (fabs(center - k_channels[c].freq_mhz) < half_span) {
					if (m->ch[c].collision_pct > max_wifi_coll)
						max_wifi_coll = m->ch[c].collision_pct;
				}
			}

			float ble_pen = (band == 0u && is_ble_adv_freq(center)) ? 8.0f : 0.0f;
			float mic_pen = 0.0f;

			for (uint32_t t = 0; t < MICMON_MAX_TRACKS; t++) {
				if (m->tracks[t].in_use && m->tracks[t].confirmed &&
				    m->tracks[t].band == band &&
				    fabs(m->tracks[t].freq_mhz - center) < (band == 0u ? 3.5 : 6.0)) {
					mic_pen = 12.0f;
					break;
				}
			}

			float raw = 100.0f - 0.65f * max_duty - 0.25f * avg_duty -
				    0.25f * max_wifi_coll -
				    1.0f * fmaxf(0.0f, avg_margin - 2.0f) -
				    ble_pen - mic_pen;
			int score = (int)lrintf(raw);

			if (score < 0)
				score = 0;
			if (score > 100)
				score = 100;

			struct micmon_clean_zone *z = &m->scratch_zones[nc++];

			z->band = band;
			z->freq_mhz = center;
			z->bw_mhz = (double)win_w;
			z->score = score;
			z->duty_pct = avg_duty;
			z->floor_db = avg_floor;

			if (score >= 85) {
				if (band == 1u && center >= 5835.0)
					snprintf(z->reason, sizeof(z->reason),
						 "Clear 5.8G upper ISM (%.0f%% duty)", (double)avg_duty);
				else
					snprintf(z->reason, sizeof(z->reason),
						 "Quiet %s gap (%.0f%% duty, low Wi-Fi)",
						 band == 0u ? "2.4G" : "5.8G", (double)avg_duty);
			} else if (score >= 60) {
				snprintf(z->reason, sizeof(z->reason),
					 "Usable zone (%.0f%% duty, %.0f%% Wi-Fi coll)",
					 (double)avg_duty, (double)max_wifi_coll);
			} else {
				snprintf(z->reason, sizeof(z->reason),
					 "Congested (%.0f%% duty, %.0f%% Wi-Fi coll)",
					 (double)avg_duty, (double)max_wifi_coll);
			}
		}

		qsort(m->scratch_zones, nc, sizeof(m->scratch_zones[0]), cmp_zone_score_desc);

		/* Greedily pick up to 4 well-separated clean zones per band. */
		uint32_t band_picked = 0u;
		uint32_t band_limit = (m->cfg.band == MICMON_BAND_BOTH) ? 4u : cap;

		for (uint32_t i = 0; i < nc && band_picked < band_limit && out_n < cap; i++) {
			const struct micmon_clean_zone *cand = &m->scratch_zones[i];
			int too_close = 0;

			for (uint32_t j = 0; j < out_n; j++) {
				if (out[j].band == band && fabs(out[j].freq_mhz - cand->freq_mhz) < min_sep) {
					too_close = 1;
					break;
				}
			}
			if (too_close)
				continue;
			out[out_n++] = *cand;
			band_picked++;
		}
	}

	if (out_n > 1u)
		qsort(out, out_n, sizeof(out[0]), cmp_zone_score_desc);
	return out_n;
}

/* ---- Rollback-Safe JSON Builder -------------------------------------------------------------- */

struct jbuf {
	char *buf;
	size_t cap;
	size_t pos;
	int overflow;
};

static void jb_init(struct jbuf *jb, char *buf, size_t cap)
{
	jb->buf = buf;
	jb->cap = cap;
	jb->pos = 0u;
	jb->overflow = 0;
	if (cap > 0u)
		buf[0] = '\0';
}

static int jb_printf(struct jbuf *jb, const char *fmt, ...)
{
	if (jb->overflow || jb->pos >= jb->cap) {
		jb->overflow = 1;
		return -1;
	}
	va_list ap;

	va_start(ap, fmt);
	int n = vsnprintf(jb->buf + jb->pos, jb->cap - jb->pos, fmt, ap);

	va_end(ap);
	if (n < 0 || (size_t)n >= jb->cap - jb->pos) {
		jb->overflow = 1;
		return -1;
	}
	jb->pos += (size_t)n;
	return 0;
}

static void jb_rollback(struct jbuf *jb, size_t mark)
{
	if (mark <= jb->cap) {
		jb->pos = mark;
		if (jb->cap > 0u)
			jb->buf[mark < jb->cap ? mark : jb->cap - 1u] = '\0';
	}
	jb->overflow = 0;
}

static int jb_fits_with_reserve(const struct jbuf *jb, size_t reserve)
{
	return !jb->overflow && (jb->pos + reserve < jb->cap);
}

int micmon_build_config_json(struct micmon *m, int include_ok, char *buf, size_t cap)
{
	if (!m || !buf || cap < 64u)
		return -1;
	struct micmon_config cfg;

	micmon_get_config(m, &cfg);
	int b2 = (cfg.band == MICMON_BAND_2G4 || cfg.band == MICMON_BAND_BOTH);
	int b5 = (cfg.band == MICMON_BAND_5G8 || cfg.band == MICMON_BAND_BOTH);
	int n = snprintf(buf, cap,
			 "{%s\"enabled\":%s,\"band\":\"%s\",\"band_2g4\":%s,\"band_5g8\":%s,"
			 "\"thresholds\":{\"snr_warn_db\":%.1f,\"fade_warn_db\":%.1f,"
			 "\"collision_warn_pct\":%.1f}}\n",
			 include_ok ? "\"ok\":true," : "",
			 cfg.enabled ? "true" : "false",
			 micmon_band_mode_name(cfg.band),
			 b2 ? "true" : "false",
			 b5 ? "true" : "false",
			 (double)safe_f(cfg.snr_warn_db, MICMON_DEF_SNR_WARN_DB),
			 (double)safe_f(cfg.fade_warn_db, MICMON_DEF_FADE_WARN_DB),
			 (double)safe_f(cfg.collision_warn_pct, MICMON_DEF_COLL_WARN_PCT));

	if (n < 0 || (size_t)n >= cap)
		return -1;
	return n;
}

int micmon_build_json(struct micmon *m, char *buf, size_t cap)
{
	if (!m || !buf || cap < 48u)
		return -1;

	pthread_mutex_lock(&m->mu);

	struct micmon_clean_zone zones[MICMON_MAX_CLEAN_ZONES];
	uint32_t n_zones = build_clean_zones_locked(m, zones, MICMON_MAX_CLEAN_ZONES);

	/* Gather confirmed active mics and count warn/critical alerts. */
	uint32_t mic_idx[MICMON_MAX_TRACKS];
	uint32_t n_mics = 0u;
	uint32_t n_warn = 0u;
	uint32_t n_crit = 0u;

	for (uint32_t i = 0; i < MICMON_MAX_TRACKS; i++) {
		const struct micmon_track *t = &m->tracks[i];

		if (!t->in_use || !t->confirmed)
			continue;
		if (!band_enabled_in_cfg(&m->cfg, t->band))
			continue;
		mic_idx[n_mics++] = i;
		if (t->health == MICMON_HEALTH_WARN)
			n_warn++;
		else if (t->health == MICMON_HEALTH_CRITICAL)
			n_crit++;
	}

	/* Sort mics: critical first, then warn, then by frequency ascending. */
	for (uint32_t a = 0; a < n_mics; a++) {
		for (uint32_t b = a + 1u; b < n_mics; b++) {
			const struct micmon_track *ta = &m->tracks[mic_idx[a]];
			const struct micmon_track *tb = &m->tracks[mic_idx[b]];

			if (tb->health > ta->health ||
			    (tb->health == ta->health && tb->freq_mhz < ta->freq_mhz)) {
				uint32_t tmp = mic_idx[a];

				mic_idx[a] = mic_idx[b];
				mic_idx[b] = tmp;
			}
		}
	}

	struct jbuf jb;

	jb_init(&jb, buf, cap);
	int truncated = 0;
	int b2 = (m->cfg.band == MICMON_BAND_2G4 || m->cfg.band == MICMON_BAND_BOTH);
	int b5 = (m->cfg.band == MICMON_BAND_5G8 || m->cfg.band == MICMON_BAND_BOTH);

	/* Format stats footer into small stack buffer so we know exact reserve needed. */
	char tail_buf[384];
	int tail_len = snprintf(tail_buf, sizeof(tail_buf),
				"\"stats\":{\"sweeps_2g4\":%llu,\"sweeps_5g8\":%llu,"
				"\"mics_active\":%u,\"mics_warn\":%u,\"mics_critical\":%u,"
				"\"alerts_total\":%llu,\"wideband_events\":%llu,"
				"\"ble_spikes_rejected\":%llu,"
				"\"floor_2g4_db\":%.1f,\"floor_5g8_db\":%.1f},\"truncated\":",
				(unsigned long long)m->sweeps_2g4,
				(unsigned long long)m->sweeps_5g8,
				n_mics, n_warn, n_crit,
				(unsigned long long)m->alerts_total,
				(unsigned long long)m->wideband_events,
				(unsigned long long)m->ble_spikes_rejected,
				(double)safe_f(m->floor_2g4_db, SPEC_MIN_DB),
				(double)safe_f(m->floor_5g8_db, SPEC_MIN_DB));
	if (tail_len < 0 || (size_t)tail_len >= sizeof(tail_buf)) {
		pthread_mutex_unlock(&m->mu);
		return -1;
	}
	/* Reserve space for empty remaining arrays + tail_buf + "false}\n" + margin. */
	size_t reserve_tail = (size_t)tail_len + 80u;

	jb_printf(&jb,
		  "{\"enabled\":%s,\"band\":\"%s\",\"band_2g4\":%s,\"band_5g8\":%s,"
		  "\"thresholds\":{\"snr_warn_db\":%.1f,\"fade_warn_db\":%.1f,"
		  "\"collision_warn_pct\":%.1f},\"wifi_channels\":[",
		  m->cfg.enabled ? "true" : "false",
		  micmon_band_mode_name(m->cfg.band),
		  b2 ? "true" : "false",
		  b5 ? "true" : "false",
		  (double)safe_f(m->cfg.snr_warn_db, MICMON_DEF_SNR_WARN_DB),
		  (double)safe_f(m->cfg.fade_warn_db, MICMON_DEF_FADE_WARN_DB),
		  (double)safe_f(m->cfg.collision_warn_pct, MICMON_DEF_COLL_WARN_PCT));

	if (!jb_fits_with_reserve(&jb, reserve_tail)) {
		/* Buffer is very small: emit guaranteed valid compact fallback JSON. */
		int fb = snprintf(buf, cap,
				  "{\"enabled\":%s,\"band\":\"%s\",\"band_2g4\":%s,\"band_5g8\":%s,"
				  "\"wifi_channels\":[],\"clean_zones\":[],\"mics\":[],\"alerts\":[],"
				  "\"stats\":{\"sweeps_2g4\":%llu,\"sweeps_5g8\":%llu,"
				  "\"mics_active\":%u},\"truncated\":true}\n",
				  m->cfg.enabled ? "true" : "false",
				  micmon_band_mode_name(m->cfg.band),
				  b2 ? "true" : "false",
				  b5 ? "true" : "false",
				  (unsigned long long)m->sweeps_2g4,
				  (unsigned long long)m->sweeps_5g8,
				  n_mics);

		if (fb < 0 || (size_t)fb >= cap) {
			fb = snprintf(buf, cap, "{\"enabled\":%s,\"truncated\":true}\n",
				      m->cfg.enabled ? "true" : "false");
		}
		pthread_mutex_unlock(&m->mu);
		return (fb > 0 && (size_t)fb < cap) ? fb : -1;
	}

	/* 1. wifi_channels[] */
	int first = 1;

	for (uint32_t c = 0; c < MICMON_NUM_CHANNELS; c++) {
		const struct micmon_ch_def *def = &k_channels[c];

		if (!band_enabled_in_cfg(&m->cfg, def->band))
			continue;
		const struct micmon_ch_state *st = &m->ch[c];
		size_t mark = jb.pos;

		jb_printf(&jb,
			  "%s{\"band\":\"%s\",\"ch\":%u,\"label\":\"%s\",\"kind\":\"%s\","
			  "\"primary\":%s,\"freq_mhz\":%.1f,\"bw_mhz\":%.1f,"
			  "\"duty_pct\":%.1f,\"wideband_pct\":%.1f,\"floor_db\":%.1f,"
			  "\"peak_db\":%.1f,\"collision_pct\":%.1f,\"state\":\"%s\"}",
			  first ? "" : ",",
			  def->band == 0u ? "2g4" : "5g8",
			  (unsigned)def->ch, def->label, ch_kind_name(def->kind),
			  def->primary ? "true" : "false",
			  def->freq_mhz, def->bw_mhz,
			  (double)safe_f(st->duty_pct, 0.0f),
			  (double)safe_f(st->wb_pct, 0.0f),
			  (double)safe_f(st->initialized ? st->floor_db : SPEC_MIN_DB, SPEC_MIN_DB),
			  (double)safe_f(st->initialized ? st->peak_db : SPEC_MIN_DB, SPEC_MIN_DB),
			  (double)safe_f(st->collision_pct, 0.0f),
			  ch_state_name(st->collision_pct));
		if (!jb_fits_with_reserve(&jb, reserve_tail)) {
			jb_rollback(&jb, mark);
			truncated = 1;
			break;
		}
		first = 0;
	}

	/* 2. clean_zones[] */
	jb_printf(&jb, "],\"clean_zones\":[");
	first = 1;
	for (uint32_t z = 0; z < n_zones; z++) {
		size_t mark = jb.pos;

		jb_printf(&jb,
			  "%s{\"band\":\"%s\",\"freq_mhz\":%.1f,\"bw_mhz\":%.1f,"
			  "\"score\":%d,\"duty_pct\":%.1f,\"floor_db\":%.1f,\"reason\":\"%s\"}",
			  first ? "" : ",",
			  zones[z].band == 0u ? "2g4" : "5g8",
			  safe_d(zones[z].freq_mhz, 2400.0),
			  safe_d(zones[z].bw_mhz, 4.0),
			  zones[z].score,
			  (double)safe_f(zones[z].duty_pct, 0.0f),
			  (double)safe_f(zones[z].floor_db, SPEC_MIN_DB),
			  zones[z].reason);
		if (!jb_fits_with_reserve(&jb, reserve_tail - 16u)) {
			jb_rollback(&jb, mark);
			truncated = 1;
			break;
		}
		first = 0;
	}

	/* 3. mics[] */
	jb_printf(&jb, "],\"mics\":[");
	first = 1;
	for (uint32_t k = 0; k < n_mics; k++) {
		const struct micmon_track *t = &m->tracks[mic_idx[k]];
		size_t mark = jb.pos;

		jb_printf(&jb,
			  "%s{\"id\":%u,\"band\":\"%s\",\"freq_mhz\":%.2f,\"bw_mhz\":%.2f,"
			  "\"peak_db\":%.1f,\"floor_db\":%.1f,\"snr_db\":%.1f,"
			  "\"fade_depth_db\":%.1f,\"duty_pct\":%.1f,\"wifi_collision_pct\":%.1f,"
			  "\"health\":\"%s\",\"reason\":\"%s\",\"hits\":%u,\"last_seen_ms\":%llu}",
			  first ? "" : ",",
			  t->id, t->band == 0u ? "2g4" : "5g8",
			  safe_d(t->freq_mhz, 2400.0), safe_d(t->bw_mhz, 1.5),
			  (double)safe_f(t->peak_db, SPEC_MIN_DB),
			  (double)safe_f(t->floor_db, SPEC_MIN_DB),
			  (double)safe_f(t->snr_db, 0.0f),
			  (double)safe_f(t->fade_depth_db, 0.0f),
			  (double)safe_f(t->duty_pct, 0.0f),
			  (double)safe_f(t->wifi_collision_pct, 0.0f),
			  micmon_health_name(t->health),
			  t->reason,
			  t->total_hits,
			  (unsigned long long)t->last_seen_ms);
		if (!jb_fits_with_reserve(&jb, reserve_tail - 32u)) {
			jb_rollback(&jb, mark);
			truncated = 1;
			break;
		}
		first = 0;
	}

	/* 4. alerts[] (all confirmed mics with health warn or critical, already sorted critical-first) */
	jb_printf(&jb, "],\"alerts\":[");
	first = 1;
	for (uint32_t k = 0; k < n_mics; k++) {
		const struct micmon_track *t = &m->tracks[mic_idx[k]];

		if (t->health == MICMON_HEALTH_GOOD)
			continue;
		size_t mark = jb.pos;

		jb_printf(&jb,
			  "%s{\"mic_id\":%u,\"band\":\"%s\",\"freq_mhz\":%.2f,"
			  "\"severity\":\"%s\",\"code\":\"%s\",\"message\":\"%s\","
			  "\"snr_db\":%.1f,\"fade_depth_db\":%.1f,\"wifi_collision_pct\":%.1f,"
			  "\"ts_ms\":%llu}",
			  first ? "" : ",",
			  t->id, t->band == 0u ? "2g4" : "5g8",
			  safe_d(t->freq_mhz, 2400.0),
			  micmon_health_name(t->health),
			  t->code,
			  t->reason,
			  (double)safe_f(t->snr_db, 0.0f),
			  (double)safe_f(t->fade_depth_db, 0.0f),
			  (double)safe_f(t->wifi_collision_pct, 0.0f),
			  (unsigned long long)t->last_seen_ms);
		if (!jb_fits_with_reserve(&jb, (size_t)tail_len + 24u)) {
			jb_rollback(&jb, mark);
			truncated = 1;
			break;
		}
		first = 0;
	}

	jb_printf(&jb, "],%s%s}\n", tail_buf, truncated ? "true" : "false");

	pthread_mutex_unlock(&m->mu);

	if (jb.overflow)
		return -1;
	return (int)jb.pos;
}
