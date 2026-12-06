/* SPDX-License-Identifier: MIT */
/*
 * 2.4 & 5.8 GHz Wireless Audio / Lavalier RF Coordinator (T2-20).
 *
 * Production Mode engine integrated into w1700k-specd with 0% CPU overhead
 * when disabled. Consumes finalized 2.4 GHz (Band 0) and 5.8 GHz (Band 1)
 * spec_frame sweeps to:
 *   1. Fingerprint narrowband digital wireless microphones (0.8-3.0 MHz BW,
 *      steady/periodic burst cadence) while rejecting wideband 20-80 MHz Wi-Fi
 *      OFDM channels and sporadic single-sweep BLE spikes.
 *   2. Build a live Wi-Fi / BLE collision heatmap across 2.4 GHz Ch 1-13 +
 *      BLE Adv Ch 37/38/39 and 5.8 GHz Ch 149-165 + upper ISM.
 *   3. Rank Top Clean Frequency Zones (0..100 score) for RF coordination.
 *   4. Monitor per-mic SNR, rolling multipath fade depth, and co-channel
 *      wideband Wi-Fi collision rate for pre-dropout warn/critical alerts.
 */
#ifndef W1700K_MICMON_H
#define W1700K_MICMON_H

#include <stddef.h>
#include <stdint.h>

#include "spectrum.h"

#define MICMON_MAX_MICS           32u
#define MICMON_MAX_ALERTS         32u
#define MICMON_MAX_CLEAN_ZONES    8u

#define MICMON_MIN_SNR_WARN_DB    3.0f
#define MICMON_MAX_SNR_WARN_DB    50.0f
#define MICMON_MIN_FADE_WARN_DB   3.0f
#define MICMON_MAX_FADE_WARN_DB   50.0f
#define MICMON_MIN_COLL_WARN_PCT  5.0f
#define MICMON_MAX_COLL_WARN_PCT  95.0f

#define MICMON_DEF_SNR_WARN_DB    15.0f
#define MICMON_DEF_FADE_WARN_DB   12.0f
#define MICMON_DEF_COLL_WARN_PCT  25.0f

enum micmon_band_mode {
	MICMON_BAND_2G4 = 0,
	MICMON_BAND_5G8 = 1,
	MICMON_BAND_BOTH = 2,
};

enum micmon_health {
	MICMON_HEALTH_GOOD = 0,
	MICMON_HEALTH_WARN = 1,
	MICMON_HEALTH_CRITICAL = 2,
};

struct micmon_config {
	int enabled;
	enum micmon_band_mode band;
	float snr_warn_db;
	float fade_warn_db;
	float collision_warn_pct;
};

struct micmon;

const char *micmon_band_mode_name(enum micmon_band_mode mode);
int micmon_band_mode_parse(const char *s, enum micmon_band_mode *out);
const char *micmon_health_name(enum micmon_health h);

struct micmon *micmon_new(void);
void micmon_free(struct micmon *m);

/* Clear all tracked mics, channel histories, clean zones, alerts, and counters. */
void micmon_reset(struct micmon *m);

/* Copy current configuration safely. */
void micmon_get_config(struct micmon *m, struct micmon_config *out);

/* Validate and atomically apply configuration (returns 0 on success, -1 on OOB/NaN).
 * When reset != 0, resets accumulated RF state atomically under the same lock. */
int micmon_configure(struct micmon *m, const struct micmon_config *cfg, int reset);

/* Lock-free fast check for sweep path (0% overhead when disabled). */
int micmon_is_enabled(const struct micmon *m);

/* Required spectrum bands_mask bits when micmon is enabled (Band 0 and/or Band 1). */
uint32_t micmon_required_bands_mask(const struct micmon_config *cfg);

/* Ingest a finalized spectrum sweep frame (Band 0 = 2.4 GHz, Band 1 = 5.8 GHz).
 * No-op when disabled or when band is outside configured focus. */
void micmon_ingest_frame(struct micmon *m, const struct spec_frame *f);

/* Rollback-safe JSON snapshot builder for GET /api/micmon.
 * Guarantees valid, well-formed JSON terminated with '\n' for any cap >= 48 bytes,
 * setting "truncated":true whenever any array item cannot fit.
 * Returns bytes written (> 0) or -1 if cap is too small for even a minimal object. */
int micmon_build_json(struct micmon *m, char *buf, size_t cap);

/* Compact JSON response builder for POST /api/micmon. */
int micmon_build_config_json(struct micmon *m, int include_ok, char *buf, size_t cap);

#endif
