/* SPDX-License-Identifier: MIT */
/* Coherent 2-channel Angle-of-Arrival (AoA) / Direction-Finding engine (T1-09).
 *
 * Physics (2-element Uniform Linear Array on MT7996 ICAP0 dual-RX streams 0 & 1):
 *   R10        = sum(x1[n] * conj(x0[n]))
 *   coherence  = |R10| / sqrt(E0 * E1)                  in [0, 1]
 *   delta_phi  = atan2(Im(R10), Re(R10))                in (-pi, +pi]
 *   phi_cal    = wrap_pi(delta_phi - phi0)              in (-pi, +pi]
 *   sin_theta  = clamp(lambda * phi_cal / (2*pi*d), -1, 1)
 *   theta_deg  = asin(sin_theta) * 180 / pi             in [-90, +90]
 *   mirror_deg = wrap_deg(180 - theta_deg)              in (-180, +180]
 *
 * Because ICAP0 continuous DMA is hardware-limited to 2 RX chains, every single-shot
 * 2-element linear-array bearing has front/back mirror ambiguity (sin(180 - theta) ==
 * sin(theta)); `mirror_ambiguous` is always surfaced explicitly.
 */
#ifndef W1700K_AOA_H
#define W1700K_AOA_H

#include <complex.h>
#include <stddef.h>
#include <stdint.h>

#define AOA_C_MPS             299792458.0
#define AOA_BAND_2G4          0
#define AOA_BAND_5G           1
#define AOA_BAND_6G           2
#define AOA_BAND_COUNT        3

#define AOA_SPACING_MIN_MM    1.0
#define AOA_SPACING_MAX_MM    2000.0
#define AOA_FREQ_MIN_HZ       100e6
#define AOA_FREQ_MAX_HZ       20e9

#define AOA_RUN_CAL_PATH      "/run/w1700k-aoa/cal.json"
#define AOA_ETC_CAL_PATH      "/etc/w1700k/aoa.json"

/* Default per-band nominal center frequencies used for lambda/2 spacing defaults. */
#define AOA_NOMINAL_2G4_HZ    2440000000.0
#define AOA_NOMINAL_5G_HZ     5500000000.0
#define AOA_NOMINAL_6G_HZ     6500000000.0

/* Per-band antenna spacing & boresight phase calibration. */
struct aoa_band_cal {
	double d_mm;		/* Inter-antenna spacing in mm (default lambda/2) */
	double phi0_rad;	/* Boresight (0 deg) measured raw phase offset in (-pi, +pi] */
	int calibrated;		/* 1 if boresight calibrated, 0 if uncalibrated default */
};

struct aoa_cal {
	struct aoa_band_cal band[AOA_BAND_COUNT];
};

/* Streaming 2-channel complex cross-correlation accumulator: R10 = sum(x1 * conj(x0)). */
struct aoa_xcorr {
	double r10_re;
	double r10_im;
	double e0;
	double e1;
	uint64_t n;
};

/* Bearing & phase estimate for a single burst or smoothed emitter. */
struct aoa_estimate {
	int valid;		/* 1 if estimate is valid, 0 if insufficient signal or invalid args */
	float raw_phase_rad;	/* Uncalibrated delta_phi in (-pi, +pi] */
	float raw_phase_deg;	/* Uncalibrated delta_phi in (-180, +180] */
	float cal_phase_rad;	/* wrap_pi(delta_phi - phi0) in (-pi, +pi] */
	float cal_phase_deg;	/* Calibrated phase in (-180, +180] */
	float coherence;	/* |R10| / sqrt(E0 * E1) in [0, 1] */
	float bearing_deg;	/* Broadside bearing in [-90, +90] deg (0 = boresight) */
	float mirror_deg;	/* Front/back mirror bearing in (-180, +180] deg */
	int mirror_ambiguous;	/* Always 1 when valid for 2-element ULA */
	int saturated;		/* 1 if |lambda * phi_cal / (2*pi*d)| > 1 and clamped */
	int calibrated;		/* 1 if band boresight calibration is active */
};

/* Circular (phasor-domain) EMA smoother for raw phase & coherence per tracked emitter.
 * Smoothing the raw unit phasor avoids +-pi wrap discontinuities and allows instant
 * bearing re-projection when the operator calibrates 0 deg boresight or updates d_mm. */
struct aoa_smoother {
	int initialized;
	float re;
	float im;
	float coh_ema;
	float alpha;
	uint32_t updates;
};

/* ---- Geometry & angle helpers ----------------------------------------------------------------- */

double aoa_wrap_pi(double rad);
double aoa_wrap_deg(double deg);
double aoa_lambda_mm(double freq_hz);
double aoa_default_spacing_mm(int band);
int aoa_band_from_freq_hz(double freq_hz);

/* ---- Calibration profile & JSON persistence --------------------------------------------------- */

void aoa_cal_init(struct aoa_cal *cal);
int aoa_cal_set_spacing(struct aoa_cal *cal, int band, double d_mm);
int aoa_calibrate_boresight(struct aoa_cal *cal, int band, double measured_delta_phi_rad);
int aoa_cal_reset_band(struct aoa_cal *cal, int band, int reset_spacing);

int aoa_cal_to_json(const struct aoa_cal *cal, char *buf, size_t cap);
int aoa_cal_from_json(struct aoa_cal *cal, const char *json);
int aoa_cal_load_file(struct aoa_cal *cal, const char *path);
/* Loads primary_path, falling back to fallback_path, or defaults via aoa_cal_init().
 * Returns 1 if loaded from primary, 2 if loaded from fallback, 0 if defaults used. */
int aoa_cal_load(struct aoa_cal *cal, const char *primary_path, const char *fallback_path);
int aoa_cal_save_atomic(const struct aoa_cal *cal, const char *path);

/* ---- Cross-correlation & bearing estimation --------------------------------------------------- */

void aoa_xcorr_reset(struct aoa_xcorr *xc);
void aoa_xcorr_add_ri(struct aoa_xcorr *xc, float r0, float i0, float r1, float i1);
void aoa_xcorr_add_cf(struct aoa_xcorr *xc, const float _Complex *x0, const float _Complex *x1, size_t n);
void aoa_xcorr_add_accum(struct aoa_xcorr *xc, double r10_re, double r10_im,
			 double e0, double e1, uint64_t n);

int aoa_estimate_phase(double raw_phase_rad, float coherence, const struct aoa_cal *cal,
		       int band, double freq_hz, struct aoa_estimate *out);
int aoa_estimate_xcorr(const struct aoa_xcorr *xc, const struct aoa_cal *cal,
		       int band, double freq_hz, struct aoa_estimate *out);
int aoa_estimate_iq(const float _Complex *x0, const float _Complex *x1, size_t n,
		    const struct aoa_cal *cal, int band, double freq_hz, struct aoa_estimate *out);

/* ---- Per-emitter circular EMA smoother -------------------------------------------------------- */

void aoa_smoother_init(struct aoa_smoother *s, float alpha);
void aoa_smoother_reset(struct aoa_smoother *s);
void aoa_smoother_update(struct aoa_smoother *s, float raw_phase_rad, float coherence);
int aoa_smoother_get_phase(const struct aoa_smoother *s, float *raw_phase_rad, float *coherence);
int aoa_smoother_estimate(const struct aoa_smoother *s, const struct aoa_cal *cal,
			  int band, double freq_hz, struct aoa_estimate *out);

#endif
