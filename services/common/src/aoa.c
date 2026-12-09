// SPDX-License-Identifier: MIT
/* Coherent 2-channel Angle-of-Arrival (AoA) / Direction-Finding engine (aoa.h).
 *
 * Pure C11 + libm, zero external dependencies, <4 KiB stack per call.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/syscall.h>
#else
#include <pthread.h>
#endif
#include <unistd.h>

#include "aoa.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define AOA_RAD_TO_DEG (180.0 / M_PI)
#define AOA_DEG_TO_RAD (M_PI / 180.0)
#define AOA_DEFAULT_ALPHA 0.25f

/* ---- Geometry & angle helpers ----------------------------------------------------------------- */

double aoa_wrap_pi(double rad)
{
	if (!isfinite(rad))
		return 0.0;
	double w = remainder(rad, 2.0 * M_PI);

	if (w <= -M_PI)
		w += 2.0 * M_PI;
	else if (w > M_PI)
		w -= 2.0 * M_PI;
	/* Avoid -0.0 */
	if (w == 0.0)
		w = 0.0;
	return w;
}

double aoa_wrap_deg(double deg)
{
	if (!isfinite(deg))
		return 0.0;
	double w = remainder(deg, 360.0);

	if (w <= -180.0)
		w += 360.0;
	else if (w > 180.0)
		w -= 360.0;
	if (w == 0.0)
		w = 0.0;
	return w;
}

double aoa_lambda_mm(double freq_hz)
{
	if (!isfinite(freq_hz) || freq_hz < AOA_FREQ_MIN_HZ || freq_hz > AOA_FREQ_MAX_HZ)
		return 0.0;
	return (AOA_C_MPS / freq_hz) * 1000.0;
}

double aoa_default_spacing_mm(int band)
{
	double f = AOA_NOMINAL_2G4_HZ;

	if (band == AOA_BAND_5G)
		f = AOA_NOMINAL_5G_HZ;
	else if (band == AOA_BAND_6G)
		f = AOA_NOMINAL_6G_HZ;
	return 0.5 * aoa_lambda_mm(f);
}

int aoa_band_from_freq_hz(double freq_hz)
{
	if (!isfinite(freq_hz) || freq_hz < AOA_FREQ_MIN_HZ || freq_hz > AOA_FREQ_MAX_HZ)
		return -1;
	if (freq_hz < 3.5e9)
		return AOA_BAND_2G4;
	if (freq_hz < 5.925e9)
		return AOA_BAND_5G;
	return AOA_BAND_6G;
}

static int valid_band(int band)
{
	return band >= 0 && band < AOA_BAND_COUNT;
}

static int valid_spacing_mm(double d_mm)
{
	return isfinite(d_mm) && d_mm >= AOA_SPACING_MIN_MM && d_mm <= AOA_SPACING_MAX_MM;
}

/* ---- Calibration profile & JSON persistence --------------------------------------------------- */

void aoa_cal_init(struct aoa_cal *cal)
{
	if (!cal)
		return;
	memset(cal, 0, sizeof(*cal));
	for (int b = 0; b < AOA_BAND_COUNT; b++) {
		cal->band[b].d_mm = aoa_default_spacing_mm(b);
		cal->band[b].phi0_rad = 0.0;
		cal->band[b].calibrated = 0;
	}
}

int aoa_cal_set_spacing(struct aoa_cal *cal, int band, double d_mm)
{
	if (!cal || !valid_band(band) || !valid_spacing_mm(d_mm))
		return -1;
	cal->band[band].d_mm = d_mm;
	return 0;
}

int aoa_calibrate_boresight(struct aoa_cal *cal, int band, double measured_delta_phi_rad)
{
	if (!cal || !valid_band(band) || !isfinite(measured_delta_phi_rad))
		return -1;
	cal->band[band].phi0_rad = aoa_wrap_pi(measured_delta_phi_rad);
	cal->band[band].calibrated = 1;
	return 0;
}

int aoa_cal_reset_band(struct aoa_cal *cal, int band, int reset_spacing)
{
	if (!cal || !valid_band(band))
		return -1;
	cal->band[band].phi0_rad = 0.0;
	cal->band[band].calibrated = 0;
	if (reset_spacing)
		cal->band[band].d_mm = aoa_default_spacing_mm(band);
	return 0;
}

int aoa_cal_to_json(const struct aoa_cal *cal, char *buf, size_t cap)
{
	if (!cal || !buf || cap < 32)
		return -1;
	size_t len = 0;
	int n = snprintf(buf, cap, "{\"version\":1,\"bands\":[");

	if (n < 0 || (size_t)n >= cap)
		return -1;
	len = (size_t)n;
	for (int b = 0; b < AOA_BAND_COUNT; b++) {
		double d_mm = valid_spacing_mm(cal->band[b].d_mm) ? cal->band[b].d_mm : aoa_default_spacing_mm(b);
		double phi0 = isfinite(cal->band[b].phi0_rad) ? aoa_wrap_pi(cal->band[b].phi0_rad) : 0.0;
		double phi0_deg = phi0 * AOA_RAD_TO_DEG;

		n = snprintf(buf + len, cap - len,
			     "%s{\"band\":%d,\"d_mm\":%.3f,\"phi0_rad\":%.6f,\"phi0_deg\":%.2f,\"calibrated\":%s}",
			     b ? "," : "", b, d_mm, phi0, phi0_deg,
			     cal->band[b].calibrated ? "true" : "false");
		if (n < 0 || (size_t)n >= cap - len)
			return -1;
		len += (size_t)n;
	}
	n = snprintf(buf + len, cap - len, "]}\n");
	if (n < 0 || (size_t)n >= cap - len)
		return -1;
	len += (size_t)n;
	return (int)len;
}

/* Minimal bounded JSON key lookup inside [start, end). */
static const char *find_key_in(const char *start, const char *end, const char *key)
{
	size_t klen = strlen(key);
	const char *p = start;

	while (p < end) {
		if (*p == '"') {
			const char *ks = p + 1;
			const char *ke = ks;

			while (ke < end && *ke != '"') {
				if (*ke == '\\' && ke + 1 < end)
					ke++;
				ke++;
			}
			if (ke >= end)
				return NULL;
			if ((size_t)(ke - ks) == klen && memcmp(ks, key, klen) == 0) {
				const char *v = ke + 1;

				while (v < end && isspace((unsigned char)*v))
					v++;
				if (v < end && *v == ':') {
					v++;
					while (v < end && isspace((unsigned char)*v))
						v++;
					return v;
				}
			}
			p = ke + 1;
		} else {
			p++;
		}
	}
	return NULL;
}

static int parse_double_in(const char *start, const char *end, const char *key, double *out)
{
	const char *p = find_key_in(start, end, key);

	if (!p || p >= end)
		return 0;
	char tmp[64];
	size_t n = 0;

	while (p + n < end && n + 1 < sizeof(tmp) &&
	       !isspace((unsigned char)p[n]) && p[n] != ',' && p[n] != '}' && p[n] != ']') {
		tmp[n] = p[n];
		n++;
	}
	tmp[n] = '\0';
	if (n == 0)
		return 0;
	errno = 0;
	char *e = NULL;
	double v = strtod(tmp, &e);

	if (e != tmp + n || errno == ERANGE || !isfinite(v))
		return 0;
	*out = v;
	return 1;
}

static int parse_bool_in(const char *start, const char *end, const char *key, int *out)
{
	const char *p = find_key_in(start, end, key);

	if (!p || p >= end)
		return 0;
	if ((size_t)(end - p) >= 4 && memcmp(p, "true", 4) == 0 &&
	    (p + 4 == end || !isalnum((unsigned char)p[4]))) {
		*out = 1;
		return 1;
	}
	if ((size_t)(end - p) >= 5 && memcmp(p, "false", 5) == 0 &&
	    (p + 5 == end || !isalnum((unsigned char)p[5]))) {
		*out = 0;
		return 1;
	}
	return 0;
}

int aoa_cal_from_json(struct aoa_cal *cal, const char *json)
{
	if (!cal || !json)
		return -1;
	const char *end = json + strlen(json);
	const char *arr = find_key_in(json, end, "bands");

	if (!arr || arr >= end || *arr != '[')
		return -1;
	struct aoa_cal tmp;

	aoa_cal_init(&tmp);
	const char *p = arr + 1;
	int parsed_any = 0;

	while (p < end && *p != ']') {
		while (p < end && (isspace((unsigned char)*p) || *p == ','))
			p++;
		if (p >= end || *p == ']')
			break;
		if (*p != '{')
			return -1;
		const char *obj_start = p + 1;
		const char *obj_end = obj_start;
		int in_str = 0;

		while (obj_end < end) {
			if (in_str && *obj_end == '\\' && obj_end + 1 < end) {
				obj_end += 2;
				continue;
			}
			if (*obj_end == '"')
				in_str = !in_str;
			else if (!in_str && *obj_end == '}')
				break;
			obj_end++;
		}
		if (obj_end >= end || *obj_end != '}')
			return -1;

		double b_d = -1.0;

		if (!parse_double_in(obj_start, obj_end, "band", &b_d))
			return -1;
		if (!isfinite(b_d) || b_d < -0.5 || b_d >= (double)AOA_BAND_COUNT)
			return -1;
		int b = (int)llround(b_d);

		if (fabs(b_d - (double)b) > 1e-6 || !valid_band(b))
			return -1;

		double d_mm = 0.0, phi0_rad = 0.0, phi0_deg = 0.0;
		int calibrated = 0;

		if (parse_double_in(obj_start, obj_end, "d_mm", &d_mm)) {
			if (!valid_spacing_mm(d_mm))
				return -1;
			tmp.band[b].d_mm = d_mm;
		}
		if (parse_double_in(obj_start, obj_end, "phi0_rad", &phi0_rad))
			tmp.band[b].phi0_rad = aoa_wrap_pi(phi0_rad);
		else if (parse_double_in(obj_start, obj_end, "phi0_deg", &phi0_deg))
			tmp.band[b].phi0_rad = aoa_wrap_pi(phi0_deg * AOA_DEG_TO_RAD);
		if (parse_bool_in(obj_start, obj_end, "calibrated", &calibrated))
			tmp.band[b].calibrated = calibrated;

		parsed_any = 1;
		p = obj_end + 1;
	}
	if (!parsed_any || p >= end || *p != ']')
		return -1;
	*cal = tmp;
	return 0;
}

int aoa_cal_load_file(struct aoa_cal *cal, const char *path)
{
	if (!cal || !path || !*path)
		return -1;
	FILE *f = fopen(path, "rb");

	if (!f)
		return -1;
	char buf[2048];
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);
	int err = ferror(f);

	fclose(f);
	if (err || n == 0)
		return -1;
	buf[n] = '\0';
	return aoa_cal_from_json(cal, buf);
}

int aoa_cal_load(struct aoa_cal *cal, const char *primary_path, const char *fallback_path)
{
	if (!cal)
		return 0;
	aoa_cal_init(cal);
	if (primary_path && *primary_path && aoa_cal_load_file(cal, primary_path) == 0)
		return 1;
	if (fallback_path && *fallback_path && aoa_cal_load_file(cal, fallback_path) == 0)
		return 2;
	return 0;
}

static int ensure_parent_dir(const char *path)
{
	char dir[512];
	const char *slash = strrchr(path, '/');

	if (!slash || slash == path)
		return 0;
	size_t dlen = (size_t)(slash - path);

	if (dlen >= sizeof(dir))
		return -1;
	memcpy(dir, path, dlen);
	dir[dlen] = '\0';
	if (mkdir(dir, 0755) == 0 || errno == EEXIST)
		return 0;
	/* Create intermediate components if needed. */
	for (char *p = dir + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			if (mkdir(dir, 0755) != 0 && errno != EEXIST)
				return -1;
			*p = '/';
		}
	}
	if (mkdir(dir, 0755) != 0 && errno != EEXIST)
		return -1;
	return 0;
}

static unsigned long aoa_current_tid(void)
{
#if defined(__linux__) && defined(SYS_gettid)
	return (unsigned long)syscall(SYS_gettid);
#elif defined(__APPLE__)
	uint64_t tid = 0;

	pthread_threadid_np(NULL, &tid);
	return (unsigned long)tid;
#else
	return (unsigned long)(uintptr_t)pthread_self();
#endif
}

int aoa_cal_save_atomic(const struct aoa_cal *cal, const char *path)
{
	if (!cal || !path || !*path)
		return -1;
	char json[1024];
	int jlen = aoa_cal_to_json(cal, json, sizeof(json));

	if (jlen <= 0)
		return -1;
	if (ensure_parent_dir(path) != 0)
		return -1;

	char tmp[512];
	unsigned long tid = aoa_current_tid();
	int tlen = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld.%lu", path, (long)getpid(), tid);

	if (tlen <= 0 || (size_t)tlen >= sizeof(tmp))
		return -1;

	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	if (fd < 0)
		return -1;
	size_t off = 0;

	while (off < (size_t)jlen) {
		ssize_t w = write(fd, json + off, (size_t)jlen - off);

		if (w <= 0) {
			if (w < 0 && errno == EINTR)
				continue;
			close(fd);
			unlink(tmp);
			return -1;
		}
		off += (size_t)w;
	}
	if (fsync(fd) != 0 && errno != EINVAL && errno != EROFS) {
		close(fd);
		unlink(tmp);
		return -1;
	}
	if (close(fd) != 0) {
		unlink(tmp);
		return -1;
	}
	if (rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

/* ---- Cross-correlation & bearing estimation --------------------------------------------------- */

void aoa_xcorr_reset(struct aoa_xcorr *xc)
{
	if (!xc)
		return;
	memset(xc, 0, sizeof(*xc));
}

void aoa_xcorr_add_ri(struct aoa_xcorr *xc, float r0, float i0, float r1, float i1)
{
	if (!xc)
		return;
	/* R10 = x1 * conj(x0) = (r1 + j*i1)*(r0 - j*i0) = (r1*r0 + i1*i0) + j*(i1*r0 - r1*i0) */
	xc->r10_re += (double)r1 * (double)r0 + (double)i1 * (double)i0;
	xc->r10_im += (double)i1 * (double)r0 - (double)r1 * (double)i0;
	xc->e0 += (double)r0 * (double)r0 + (double)i0 * (double)i0;
	xc->e1 += (double)r1 * (double)r1 + (double)i1 * (double)i1;
	xc->n++;
}

void aoa_xcorr_add_cf(struct aoa_xcorr *xc, const float _Complex *x0, const float _Complex *x1, size_t n)
{
	if (!xc || !x0 || !x1 || n == 0)
		return;
	double rr = 0.0, ri = 0.0, e0 = 0.0, e1 = 0.0;

	for (size_t k = 0; k < n; k++) {
		double r0 = (double)crealf(x0[k]), i0 = (double)cimagf(x0[k]);
		double r1 = (double)crealf(x1[k]), i1 = (double)cimagf(x1[k]);

		rr += r1 * r0 + i1 * i0;
		ri += i1 * r0 - r1 * i0;
		e0 += r0 * r0 + i0 * i0;
		e1 += r1 * r1 + i1 * i1;
	}
	xc->r10_re += rr;
	xc->r10_im += ri;
	xc->e0 += e0;
	xc->e1 += e1;
	xc->n += (uint64_t)n;
}

void aoa_xcorr_add_accum(struct aoa_xcorr *xc, double r10_re, double r10_im,
			 double e0, double e1, uint64_t n)
{
	if (!xc)
		return;
	if (!isfinite(r10_re) || !isfinite(r10_im) || !isfinite(e0) || !isfinite(e1) || e0 < 0.0 || e1 < 0.0)
		return;
	xc->r10_re += r10_re;
	xc->r10_im += r10_im;
	xc->e0 += e0;
	xc->e1 += e1;
	xc->n += n;
}

int aoa_estimate_phase(double raw_phase_rad, float coherence, const struct aoa_cal *cal,
		       int band, double freq_hz, struct aoa_estimate *out)
{
	if (!out)
		return -1;
	memset(out, 0, sizeof(*out));
	if (!isfinite(raw_phase_rad) || !isfinite(coherence) || !valid_band(band))
		return -1;

	double lam_mm = aoa_lambda_mm(freq_hz);

	if (lam_mm <= 0.0)
		return -1;

	double d_mm = aoa_default_spacing_mm(band);
	double phi0 = 0.0;
	int calibrated = 0;

	if (cal) {
		if (!valid_spacing_mm(cal->band[band].d_mm))
			return -1;
		d_mm = cal->band[band].d_mm;
		if (!isfinite(cal->band[band].phi0_rad))
			return -1;
		phi0 = aoa_wrap_pi(cal->band[band].phi0_rad);
		calibrated = cal->band[band].calibrated ? 1 : 0;
	}

	double raw = aoa_wrap_pi(raw_phase_rad);
	double cal_phi = aoa_wrap_pi(raw - phi0);
	double arg = (lam_mm * cal_phi) / (2.0 * M_PI * d_mm);
	int saturated = 0;

	if (arg > 1.0) {
		arg = 1.0;
		saturated = 1;
	} else if (arg < -1.0) {
		arg = -1.0;
		saturated = 1;
	}
	double bearing_deg = asin(arg) * AOA_RAD_TO_DEG;
	double mirror_deg = aoa_wrap_deg(180.0 - bearing_deg);
	float coh = coherence;

	if (coh < 0.0f)
		coh = 0.0f;
	else if (coh > 1.0f)
		coh = 1.0f;

	out->valid = 1;
	out->raw_phase_rad = (float)raw;
	out->raw_phase_deg = (float)(raw * AOA_RAD_TO_DEG);
	out->cal_phase_rad = (float)cal_phi;
	out->cal_phase_deg = (float)(cal_phi * AOA_RAD_TO_DEG);
	out->coherence = coh;
	out->bearing_deg = (float)bearing_deg;
	out->mirror_deg = (float)mirror_deg;
	out->mirror_ambiguous = 1;
	out->saturated = saturated;
	out->calibrated = calibrated;
	return 0;
}

int aoa_estimate_xcorr(const struct aoa_xcorr *xc, const struct aoa_cal *cal,
		       int band, double freq_hz, struct aoa_estimate *out)
{
	if (!out)
		return -1;
	memset(out, 0, sizeof(*out));
	if (!xc || !isfinite(xc->r10_re) || !isfinite(xc->r10_im) ||
	    !isfinite(xc->e0) || !isfinite(xc->e1))
		return -1;
	if (xc->e0 <= 1e-24 || xc->e1 <= 1e-24)
		return -1;

	double denom = sqrt(xc->e0 * xc->e1);

	if (!isfinite(denom) || denom <= 1e-24)
		return -1;
	double mag = hypot(xc->r10_re, xc->r10_im);
	double coh = mag / denom;

	if (coh < 0.0)
		coh = 0.0;
	else if (coh > 1.0)
		coh = 1.0;
	double raw_phi = atan2(xc->r10_im, xc->r10_re);

	return aoa_estimate_phase(raw_phi, (float)coh, cal, band, freq_hz, out);
}

int aoa_estimate_iq(const float _Complex *x0, const float _Complex *x1, size_t n,
		    const struct aoa_cal *cal, int band, double freq_hz, struct aoa_estimate *out)
{
	struct aoa_xcorr xc;

	if (!out)
		return -1;
	memset(out, 0, sizeof(*out));
	if (!x0 || !x1 || n == 0)
		return -1;
	aoa_xcorr_reset(&xc);
	aoa_xcorr_add_cf(&xc, x0, x1, n);
	return aoa_estimate_xcorr(&xc, cal, band, freq_hz, out);
}

/* ---- Per-emitter circular EMA smoother -------------------------------------------------------- */

void aoa_smoother_init(struct aoa_smoother *s, float alpha)
{
	if (!s)
		return;
	memset(s, 0, sizeof(*s));
	if (!isfinite(alpha) || alpha <= 0.0f)
		alpha = AOA_DEFAULT_ALPHA;
	else if (alpha < 0.01f)
		alpha = 0.01f;
	else if (alpha > 1.0f)
		alpha = 1.0f;
	s->alpha = alpha;
}

void aoa_smoother_reset(struct aoa_smoother *s)
{
	if (!s)
		return;
	float a = s->alpha;

	aoa_smoother_init(s, a);
}

void aoa_smoother_update(struct aoa_smoother *s, float raw_phase_rad, float coherence)
{
	if (!s || !isfinite(raw_phase_rad) || !isfinite(coherence))
		return;
	float coh = coherence;

	if (coh < 0.0f)
		coh = 0.0f;
	else if (coh > 1.0f)
		coh = 1.0f;

	float a = s->alpha;

	if (!isfinite(a) || a <= 0.0f)
		a = AOA_DEFAULT_ALPHA;
	else if (a < 0.01f)
		a = 0.01f;
	else if (a > 1.0f)
		a = 1.0f;
	s->alpha = a;

	/* Weight unit phasor by coherence (with small floor so low-SNR signals still track slowly). */
	float w = 0.05f + 0.95f * coh;
	float ur = w * cosf(raw_phase_rad);
	float ui = w * sinf(raw_phase_rad);

	if (!s->initialized) {
		s->re = ur;
		s->im = ui;
		s->coh_ema = coh;
		s->initialized = 1;
	} else {
		float keep = 1.0f - a;

		s->re = keep * s->re + a * ur;
		s->im = keep * s->im + a * ui;
		s->coh_ema = keep * s->coh_ema + a * coh;
		/* Prevent underflow if opposite phases nearly cancel out. */
		float mag = hypotf(s->re, s->im);

		if (mag < 1e-6f) {
			s->re = ur;
			s->im = ui;
		}
	}
	s->updates++;
}

int aoa_smoother_get_phase(const struct aoa_smoother *s, float *raw_phase_rad, float *coherence)
{
	if (!s || !s->initialized)
		return -1;
	if (!isfinite(s->re) || !isfinite(s->im))
		return -1;
	if (raw_phase_rad)
		*raw_phase_rad = (float)aoa_wrap_pi((double)atan2f(s->im, s->re));
	if (coherence) {
		float c = s->coh_ema;

		if (c < 0.0f)
			c = 0.0f;
		else if (c > 1.0f)
			c = 1.0f;
		*coherence = c;
	}
	return 0;
}

int aoa_smoother_estimate(const struct aoa_smoother *s, const struct aoa_cal *cal,
			  int band, double freq_hz, struct aoa_estimate *out)
{
	float raw = 0.0f, coh = 0.0f;

	if (!out)
		return -1;
	memset(out, 0, sizeof(*out));
	if (aoa_smoother_get_phase(s, &raw, &coh) != 0)
		return -1;
	return aoa_estimate_phase((double)raw, coh, cal, band, freq_hz, out);
}
