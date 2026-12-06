/* SPDX-License-Identifier: MIT */
/* Passive Digital & Analog FPV RF Airspace Link Classifier (T2-16).
 *
 * Passively fingerprints wideband FPV waveforms on Band 1 (5.15-5.95 GHz) and
 * Band 0 (2.40-2.484 GHz) without claiming decryption of encrypted video:
 *   - DJI OcuSync O3 / O4 (10/20/40 MHz dynamic OFDM downlink + 1.4 MHz FHSS C2 uplink)
 *   - Walksnail Avatar (10/20 MHz digital FPV on standard Raceband/5.8G channels)
 *   - HDZero (unencrypted ~18-20 MHz / 27 MHz continuous low-PAPR carrier)
 *   - Analog FPV (continuous narrowband-core FM carrier on 5.8G/2.4G FPV channels)
 *   - Unknown Digital (unmatched flat-top wideband digital FPV)
 *
 * Reuses services/common/src/aoa.{h,c} (T1-09) when coherent dual-RX IQ/phase is provided.
 */
#ifndef FPV_LINKS_H
#define FPV_LINKS_H

#include <complex.h>
#include <stddef.h>
#include <stdint.h>

#include "aoa.h"

#define FPV_LINKS_MAX      24
#define FPV_TIMELINE_MAX   32
#define FPV_C2_HIST_MAX    48

enum fpv_family {
	FPV_FAMILY_NONE = 0,
	FPV_FAMILY_DJI_O3_O4,
	FPV_FAMILY_WALKSNAIL,
	FPV_FAMILY_HDZERO,
	FPV_FAMILY_ANALOG,
	FPV_FAMILY_UNKNOWN_DIGITAL
};

enum fpv_direction {
	FPV_DIR_DOWNLINK = 0,
	FPV_DIR_UPLINK = 1,
	FPV_DIR_DUPLEX = 2
};

/* Single spectral/cluster observation fed from did_detect.c or unit tests. */
struct fpv_obs {
	double center_hz;	/* Center frequency in Hz */
	double bw_10db_hz;	/* Occupied -10 dB bandwidth in Hz */
	double bw_3db_hz;	/* Core -3 dB bandwidth in Hz (<= 0 if unknown) */
	float rssi_db;		/* Signal level (dBm if calibrated/ref, else dBFS) */
	float snr_db;		/* Peak/mean SNR above local noise floor in dB */
	float flat_frac;	/* Fraction of occupied bins within -6 dB of peak [0..1] */
	float peak_to_mean_db;	/* In-band spectral crest factor (10*log10(max/mean)) in dB */
	float papr_db;		/* Time-domain PAPR in dB (< 0 if unavailable) */
	double dur_us;		/* Observation/burst active duration in microseconds */
	double t_us;		/* Monotonic capture timestamp in microseconds */
	uint64_t time_ns;	/* Epoch timestamp in ns (0 if unavailable) */
	int continuous;		/* 1 if carrier stayed active across full look window */
};

struct fpv_links_stats {
	uint64_t spectra;
	uint64_t obs_total;
	uint64_t c2_hops_total;
	uint64_t rejected_clutter;
	int active_links;
	int digital_links;
	int analog_links;
	int c2_paired;
};

struct fpv_links;

struct fpv_links *fpv_links_new(double expire_ms);
void fpv_links_free(struct fpv_links *fl);
void fpv_links_clear(struct fpv_links *fl);

/* Feed one cluster/spectral observation. Returns 1 if confirmed links changed. */
int fpv_links_feed_obs(struct fpv_links *fl, const struct fpv_obs *obs);

/* Extract clusters directly from an FFT-shifted power spectrum p[0..n-1]
 * (DC at n/2, spanning [lo_hz - fs/2, lo_hz + fs/2]) using a robust
 * lower-percentile band noise floor so continuous carriers (HDZero/Analog)
 * present from sample 0 are detected cleanly.
 * Returns 1 if confirmed links changed. */
int fpv_links_feed_spectrum(struct fpv_links *fl, const float *p, int n,
			    double lo_hz, double fs_hz, double t_us, uint64_t time_ns,
			    double step_us, float scale, float papr_db,
			    int have_cal, float cal_db, int have_noise, float noise_dbm,
			    float less_db, float top_floor);

/* Note a decoded DJI DroneID packet at freq_hz to strengthen OcuSync correlation. */
void fpv_links_note_droneid(struct fpv_links *fl, double freq_hz, double t_us);

/* Optional dual-RX AoA integration (reuses services/common/src/aoa.c). */
int fpv_links_feed_aoa_phase(struct fpv_links *fl, double freq_mhz,
			     float raw_phase_rad, float coherence);
int fpv_links_feed_aoa_iq(struct fpv_links *fl, double freq_mhz,
			  const float _Complex *x0, const float _Complex *x1, size_t n);
void fpv_links_set_aoa_cal(struct fpv_links *fl, const struct aoa_cal *cal);

/* Expire stale links (skip when offline replay wants final snapshot). */
void fpv_links_expire(struct fpv_links *fl, double now_us);

/* Query counts & stats. */
int fpv_links_active_count(struct fpv_links *fl);
void fpv_links_get_stats(struct fpv_links *fl, struct fpv_links_stats *out);

/* Rollback-safe valid closed JSON snapshot: {"links":[...],"stats":{...},"truncated":bool}\n */
size_t fpv_links_json(struct fpv_links *fl, char *dst, size_t cap);

/* Rollback-safe SSE event payload: {"event":"rf_links","links":[...],"stats":{...},"truncated":bool} */
size_t fpv_links_sse_json(struct fpv_links *fl, char *dst, size_t cap);

const char *fpv_family_name(enum fpv_family f);
const char *fpv_family_label(enum fpv_family f);
const char *fpv_dir_name(enum fpv_direction d);

#endif
