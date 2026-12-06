/* SPDX-License-Identifier: MIT */
/* Modern 2.4 GHz SX1280 RC Hop-Cadence RF Link Classifier (T2-16).
 *
 * Passively analyzes non-ELRS / non-Meshtastic 2.4 GHz SX1280-band bursts
 * (0.45-1.8 MHz BW across 80 channels) by hop-rate cadence, burst duration,
 * bandwidth, modulation (FLRC/GMSK vs LoRa CSS), and uplink/downlink slot
 * symmetry to classify:
 *   - TBS Tracer 2.4G         (250 Hz FLRC ~1.3 MHz BW, ~1.2-1.6 ms, 4.0 ms hop)
 *   - ImmersionRC Ghost 2.4G  (250/500 Hz SX1280 LoRa/FLRC ~812 kHz BW)
 *   - FrSky ACCESS / Twin     (100-200 Hz ~500-800 kHz BW)
 *   - FlySky AFHDS 3          (200-400 Hz ~800-1200 kHz BW, UL/DL symmetry)
 *
 * Enforces a strict multi-hop confirmation gate (>= 16 crystal-locked hops
 * across >= 6 distinct channels, >= 5 non-BLE-adv, >= 400 ms sustained span,
 * physical RSSI/duration/BW consistency, and adaptive Poisson fill gating)
 * for ZERO false positives on live ambient 2.4 GHz Wi-Fi/BLE/BT clutter.
 * Reuses services/common/src/aoa.{h,c} (T1-09) when dual-RX IQ/phase is provided.
 */
#ifndef ELRS_RC_CLASSIFIER_H
#define ELRS_RC_CLASSIFIER_H

#include <complex.h>
#include <stddef.h>
#include <stdint.h>

#include "aoa.h"

#define RC_CLF_MAX_LINKS      16
#define RC_CLF_MIN_HOPS       16
#define RC_CLF_MIN_CHANNELS   6
#define RC_CLF_MIN_SPAN_US    400000.0	/* >= 400 ms sustained crystal-locked hopping */

enum rc_family {
	RC_FAMILY_NONE = 0,
	RC_FAMILY_TBS_TRACER,
	RC_FAMILY_IRC_GHOST,
	RC_FAMILY_FRSKY_ACCESS,
	RC_FAMILY_FLYSKY_AFHDS3
};

enum rc_mod_hint {
	RC_MOD_UNKNOWN = 0,
	RC_MOD_FLRC = 1,
	RC_MOD_LORA = 2,
	RC_MOD_GFSK = 3
};

struct rc_burst_obs {
	double t_us;		/* Capture start time in microseconds */
	uint64_t time_ns;	/* Epoch timestamp in ns (0 if unavailable) */
	double dur_us;		/* Burst active duration in microseconds */
	int channel;		/* 0..79 (2400.4 + ch * 1.0 MHz) */
	float bw_khz;		/* Measured occupied bandwidth in kHz */
	float rssi_db;		/* Signal level (dBm if available, else dBFS) */
	float snr_db;		/* Burst SNR above channel noise floor in dB */
	enum rc_mod_hint mod;	/* Optional PHY hint (LORA if chirp matched, else FLRC/GFSK/UNKNOWN) */
};

struct rc_clf_stats {
	uint64_t bursts_analyzed;
	uint64_t bursts_rejected_bw;
	uint64_t bursts_rejected_dur;
	uint64_t bursts_rejected_clutter;
	int candidates;
	int active_links;
};

struct rc_classifier;

struct rc_classifier *rc_clf_new(double expire_ms);
void rc_clf_free(struct rc_classifier *rc);
void rc_clf_clear(struct rc_classifier *rc);

/* Direct chronological burst feed (returns 1 if confirmed link set changed). */
int rc_clf_feed(struct rc_classifier *rc, const struct rc_burst_obs *obs);

/* Multi-worker-safe timestamp-reordering feed (flushes in strict t_us order). */
int rc_clf_feed_mt(struct rc_classifier *rc, const struct rc_burst_obs *obs);
void rc_clf_flush(struct rc_classifier *rc);

/* Optional dual-RX AoA integration (reuses services/common/src/aoa.c). */
int rc_clf_feed_aoa_phase(struct rc_classifier *rc, int channel,
			  float raw_phase_rad, float coherence);
int rc_clf_feed_aoa_iq(struct rc_classifier *rc, int channel,
		       const float _Complex *x0, const float _Complex *x1, size_t n);
void rc_clf_set_aoa_cal(struct rc_classifier *rc, const struct aoa_cal *cal);

/* Expire stale candidate/active links. */
void rc_clf_expire(struct rc_classifier *rc, double now_us);

/* Query active count & stats. */
int rc_clf_active_count(struct rc_classifier *rc);
void rc_clf_get_stats(struct rc_classifier *rc, struct rc_clf_stats *out);

/* Rollback-safe valid closed JSON snapshot: {"links":[...],"stats":{...},"truncated":bool}\n */
size_t rc_clf_json(struct rc_classifier *rc, char *dst, size_t cap);

const char *rc_family_name(enum rc_family f);
const char *rc_family_label(enum rc_family f);
const char *rc_mod_name(enum rc_mod_hint m);

#endif
