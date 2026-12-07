// SPDX-License-Identifier: MIT
/*
 * Stock-HW Ambient Common-Beacon IQ Cross-Correlation TDOA (GCC-PHAT) &
 * 2D Hyperbolic Solver (T3-03). Zero libm dependencies.
 */
#include "tdoa.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define TDOA_EARTH_R 6371000.0
#define TDOA_PI      3.14159265358979323846
#define TDOA_TWO_PI  6.28318530717958647692
#define TDOA_DEG2RAD (TDOA_PI / 180.0)
#define TDOA_RAD2DEG (180.0 / TDOA_PI)

/* ---- Self-contained zero-libm math helpers --------------------------------------------------- */

static double tdoa_sqrt(double v)
{
	if (v <= 0.0)
		return 0.0;
	double x = (v > 1.0) ? v * 0.5 : 1.0;

	for (int i = 0; i < 48; i++) {
		double nx = 0.5 * (x + v / x);

		if (fabs(nx - x) <= 1e-13 * nx)
			return nx;
		x = nx;
	}
	return x;
}

static double tdoa_hypot(double a, double b)
{
	double aa = fabs(a), bb = fabs(b);

	if (aa < bb) {
		double t = aa;

		aa = bb;
		bb = t;
	}
	if (aa == 0.0)
		return 0.0;
	double r = bb / aa;

	return aa * tdoa_sqrt(1.0 + r * r);
}

/* Reduce angle to [-pi, pi] then compute sin/cos accurate to < 1e-11 */
static double wrap_pi(double x)
{
	double k = (double)(long long)(x / TDOA_TWO_PI);

	x -= k * TDOA_TWO_PI;
	if (x > TDOA_PI)
		x -= TDOA_TWO_PI;
	else if (x < -TDOA_PI)
		x += TDOA_TWO_PI;
	return x;
}

static void tdoa_sincos(double rad, double *s_out, double *c_out)
{
	double x = wrap_pi(rad);
	int sign_c = 1;

	if (x > 0.5 * TDOA_PI) {
		x = TDOA_PI - x;
		sign_c = -1;
	} else if (x < -0.5 * TDOA_PI) {
		x = -TDOA_PI - x;
		sign_c = -1;
	}
	double x2 = x * x;
	double s = x * (1.0 - x2 * (1.0 / 6.0 - x2 * (1.0 / 120.0 - x2 * (1.0 / 5040.0 - x2 * (1.0 / 362880.0 - x2 / 39916800.0)))));
	double c = 1.0 - x2 * (0.5 - x2 * (1.0 / 24.0 - x2 * (1.0 / 720.0 - x2 * (1.0 / 40320.0 - x2 / 3628800.0))));

	if (s_out)
		*s_out = s;
	if (c_out)
		*c_out = sign_c * c;
}

static int coord_valid(double lat, double lon)
{
	if (!isfinite(lat) || !isfinite(lon))
		return 0;
	if (lat < -89.9 || lat > 89.9 || lon < -180.0 || lon > 180.0)
		return 0;
	if (fabs(lat) < 1e-6 && fabs(lon) < 1e-6)
		return 0;
	return 1;
}

/* ---- Compact radix-2 Cooley-Tukey FFT -------------------------------------------------------- */

static void radix2_fft(double *re, double *im, int n, int inverse)
{
	/* Bit-reversal permutation */
	for (int i = 1, j = 0; i < n; i++) {
		int bit = n >> 1;

		for (; j & bit; bit >>= 1)
			j ^= bit;
		j ^= bit;
		if (i < j) {
			double tr = re[i], ti = im[i];

			re[i] = re[j];
			im[i] = im[j];
			re[j] = tr;
			im[j] = ti;
		}
	}

	double dir = inverse ? 1.0 : -1.0;

	for (int len = 2; len <= n; len <<= 1) {
		double ang = dir * TDOA_TWO_PI / (double)len;
		double wlen_s = 0.0, wlen_c = 1.0;

		tdoa_sincos(ang, &wlen_s, &wlen_c);
		int half = len >> 1;

		for (int i = 0; i < n; i += len) {
			double wr = 1.0, wi = 0.0;

			for (int j = 0; j < half; j++) {
				int u = i + j;
				int v = u + half;
				double vr = re[v] * wr - im[v] * wi;
				double vi = re[v] * wi + im[v] * wr;

				re[v] = re[u] - vr;
				im[v] = im[u] - vi;
				re[u] += vr;
				im[u] += vi;

				double nwr = wr * wlen_c - wi * wlen_s;

				wi = wr * wlen_s + wi * wlen_c;
				wr = nwr;
			}
		}
	}

	if (inverse) {
		double inv_n = 1.0 / (double)n;

		for (int i = 0; i < n; i++) {
			re[i] *= inv_n;
			im[i] *= inv_n;
		}
	}
}

int mesh_tdoa_gcc_phat(const float *x_iq, const float *y_iq, int n_samples,
		       double fs_hz, double *lag_ns_out, double *peak_snr_out)
{
	if (!x_iq || !y_iq || !lag_ns_out)
		return -1;
	if (n_samples < MESH_TDOA_MIN_SAMPLES || n_samples > MESH_TDOA_MAX_SAMPLES)
		return -1;
	if (!isfinite(fs_hz) || fs_hz < 1e5 || fs_hz > 1e9)
		return -1;

	/* Zero-pad to next power of 2 >= 2 * n_samples for alias-free linear correlation */
	int nfft = 32;

	while (nfft < n_samples * 2)
		nfft <<= 1;

	double *xr = calloc((size_t)nfft, sizeof(double));
	double *xi = calloc((size_t)nfft, sizeof(double));
	double *yr = calloc((size_t)nfft, sizeof(double));
	double *yi = calloc((size_t)nfft, sizeof(double));

	if (!xr || !xi || !yr || !yi) {
		free(xr);
		free(xi);
		free(yr);
		free(yi);
		return -1;
	}

	double ex = 0.0, ey = 0.0;

	for (int i = 0; i < n_samples; i++) {
		double rx = (double)x_iq[2 * i];
		double ix = (double)x_iq[2 * i + 1];
		double ry = (double)y_iq[2 * i];
		double iy = (double)y_iq[2 * i + 1];

		if (!isfinite(rx) || !isfinite(ix) || !isfinite(ry) || !isfinite(iy)) {
			free(xr);
			free(xi);
			free(yr);
			free(yi);
			return -1;
		}
		xr[i] = rx;
		xi[i] = ix;
		yr[i] = ry;
		yi[i] = iy;
		ex += rx * rx + ix * ix;
		ey += ry * ry + iy * iy;
	}

	if (ex <= 1e-18 || ey <= 1e-18) {
		free(xr);
		free(xi);
		free(yr);
		free(yi);
		return -1;
	}

	radix2_fft(xr, xi, nfft, 0);
	radix2_fft(yr, yi, nfft, 0);

	/* Cross-power spectrum G = X * conj(Y), find max magnitude for noise floor */
	double max_g = 0.0;

	for (int k = 0; k < nfft; k++) {
		double gr = xr[k] * yr[k] + xi[k] * yi[k];
		double gi = xi[k] * yr[k] - xr[k] * yi[k];
		double mg = tdoa_hypot(gr, gi);

		xr[k] = gr;
		xi[k] = gi;
		yr[k] = mg;
		if (mg > max_g)
			max_g = mg;
	}

	if (max_g <= 1e-18) {
		free(xr);
		free(xi);
		free(yr);
		free(yi);
		return -1;
	}

	/* PHAT whitening with soft floor so pure-noise bins do not amplify jitter */
	double floor_g = max_g * 1e-3;

	for (int k = 0; k < nfft; k++) {
		double mg = yr[k];

		if (mg > floor_g * 0.1) {
			double inv = 1.0 / (mg + floor_g);

			xr[k] *= inv;
			xi[k] *= inv;
		} else {
			xr[k] = 0.0;
			xi[k] = 0.0;
		}
	}

	radix2_fft(xr, xi, nfft, 1);

	/* Search peak envelope magnitude |R[k]| (invariant to unknown LO carrier phase!) */
	int best_k = 0;
	double best_m = -1.0;
	double sum_m2 = 0.0;

	for (int k = 0; k < nfft; k++) {
		double m = tdoa_hypot(xr[k], xi[k]);

		yr[k] = m;
		sum_m2 += m * m;
		if (m > best_m) {
			best_m = m;
			best_k = k;
		}
	}

	/* Parabolic sub-sample interpolation around peak magnitude */
	int kp = (best_k - 1 + nfft) % nfft;
	int kn = (best_k + 1) % nfft;
	double mp = yr[kp];
	double mc = yr[best_k];
	double mn = yr[kn];
	double denom = mp - 2.0 * mc + mn;
	double delta = 0.0;

	if (fabs(denom) > 1e-12) {
		delta = 0.5 * (mp - mn) / denom;
		if (delta < -0.5)
			delta = -0.5;
		else if (delta > 0.5)
			delta = 0.5;
	}

	double signed_k = (best_k <= nfft / 2) ? (double)best_k : (double)(best_k - nfft);
	double lag_samples = signed_k + delta;
	double lag_ns = (lag_samples / fs_hz) * 1e9;

	if (peak_snr_out) {
		double mean_m2 = (sum_m2 - best_m * best_m) / (double)(nfft - 1);

		*peak_snr_out = (mean_m2 > 1e-18) ? (best_m / tdoa_sqrt(mean_m2)) : 0.0;
	}

	free(xr);
	free(xi);
	free(yr);
	free(yi);

	if (!isfinite(lag_ns))
		return -1;
	*lag_ns_out = lag_ns;
	return 0;
}

/* ---- 2D Hyperbolic TDOA Multi-Start Damped Gauss-Newton Solver ------------------------------- */

static double eval_tdoa_cost(double x, double y, const double *ax, const double *ay,
			     const double *dd, int m)
{
	double r0 = tdoa_hypot(x - ax[0], y - ay[0]);
	double cost = 0.0;

	for (int i = 1; i < m; i++) {
		double ri = tdoa_hypot(x - ax[i], y - ay[i]);
		double e = (ri - r0) - dd[i];

		cost += e * e;
	}
	return cost;
}

static void lm_refine_tdoa(double *x_io, double *y_io, const double *ax, const double *ay,
			   const double *dd, int m)
{
	double x = *x_io;
	double y = *y_io;
	double lambda = 1e-2;
	double cost = eval_tdoa_cost(x, y, ax, ay, dd, m);

	for (int iter = 0; iter < 40; iter++) {
		double h00 = lambda, h01 = 0.0, h11 = lambda;
		double g0 = 0.0, g1 = 0.0;
		double dx0 = x - ax[0];
		double dy0 = y - ay[0];
		double r0 = tdoa_hypot(dx0, dy0);

		if (r0 < 1e-4)
			r0 = 1e-4;
		double ux0 = dx0 / r0;
		double uy0 = dy0 / r0;

		for (int i = 1; i < m; i++) {
			double dxi = x - ax[i];
			double dyi = y - ay[i];
			double ri = tdoa_hypot(dxi, dyi);

			if (ri < 1e-4)
				ri = 1e-4;
			double jx = (dxi / ri) - ux0;
			double jy = (dyi / ri) - uy0;
			double e = (ri - r0) - dd[i];

			h00 += jx * jx;
			h01 += jx * jy;
			h11 += jy * jy;
			g0 += jx * e;
			g1 += jy * e;
		}

		double det = h00 * h11 - h01 * h01;

		if (fabs(det) < 1e-14)
			break;
		double sx = -(h11 * g0 - h01 * g1) / det;
		double sy = -(-h01 * g0 + h00 * g1) / det;
		double nx = x + sx;
		double ny = y + sy;

		if (!isfinite(nx) || !isfinite(ny) || fabs(nx) > 1e6 || fabs(ny) > 1e6) {
			lambda *= 10.0;
			if (lambda > 1e9)
				break;
			continue;
		}

		double ncost = eval_tdoa_cost(nx, ny, ax, ay, dd, m);

		if (ncost < cost) {
			x = nx;
			y = ny;
			cost = ncost;
			if (lambda > 1e-7)
				lambda *= 0.3;
			if (tdoa_hypot(sx, sy) < 1e-4)
				break;
		} else {
			lambda *= 5.0;
			if (lambda > 1e9)
				break;
		}
	}

	*x_io = x;
	*y_io = y;
}

int mesh_tdoa_solve(const struct mesh_tdoa_req *req, struct mesh_tdoa_fix *out)
{
	if (!out)
		return -1;
	memset(out, 0, sizeof(*out));
	if (!req || req->node_count < 3 || req->node_count > MESH_TDOA_MAX_NODES)
		return -1;

	int m = req->node_count;

	for (int i = 0; i < m; i++) {
		if (!coord_valid(req->nodes[i].lat, req->nodes[i].lon))
			return -1;
	}
	if (req->has_ref_emitter && !coord_valid(req->ref_lat, req->ref_lon))
		return -1;

	/* Project nodes into local ENU tangent plane around anchor centroid */
	double lat0 = 0.0, lon0 = 0.0;

	for (int i = 0; i < m; i++) {
		lat0 += req->nodes[i].lat;
		lon0 += req->nodes[i].lon;
	}
	lat0 /= (double)m;
	lon0 /= (double)m;

	double cos_lat0 = 1.0;

	tdoa_sincos(lat0 * TDOA_DEG2RAD, NULL, &cos_lat0);
	if (cos_lat0 < 1e-4)
		return -1;

	double ax[MESH_TDOA_MAX_NODES];
	double ay[MESH_TDOA_MAX_NODES];
	double sxx = 0.0, syy = 0.0, sxy = 0.0;

	for (int i = 0; i < m; i++) {
		ax[i] = (req->nodes[i].lon - lon0) * TDOA_DEG2RAD * TDOA_EARTH_R * cos_lat0;
		ay[i] = (req->nodes[i].lat - lat0) * TDOA_DEG2RAD * TDOA_EARTH_R;
		sxx += ax[i] * ax[i];
		syy += ay[i] * ay[i];
		sxy += ax[i] * ay[i];
	}

	/* Reject co-located or collinear anchors */
	double tr = sxx + syy;
	double det = sxx * syy - sxy * sxy;

	if (tr < 1.0 || det <= 1e-3 * tr * tr)
		return -1;

	double ref_x = 0.0, ref_y = 0.0;
	double ref_geo_ns[MESH_TDOA_MAX_NODES];

	memset(ref_geo_ns, 0, sizeof(ref_geo_ns));
	if (req->has_ref_emitter) {
		ref_x = (req->ref_lon - lon0) * TDOA_DEG2RAD * TDOA_EARTH_R * cos_lat0;
		ref_y = (req->ref_lat - lat0) * TDOA_DEG2RAD * TDOA_EARTH_R;
		for (int i = 0; i < m; i++)
			ref_geo_ns[i] = tdoa_hypot(ax[i] - ref_x, ay[i] - ref_y) / MESH_TDOA_C_M_PER_NS;
	}

	/* Compute per-node calibrated clock offset & clock-free range difference dd[i] = d_i - d_0 */
	double dd[MESH_TDOA_MAX_NODES];
	double max_base = 0.0;

	dd[0] = 0.0;
	out->clk_offset_ns[0] = 0.0;
	out->tdoa_ns[0] = 0.0;

	const double min_peak_snr = 4.5;
	int expect_iq = (req->nodes[0].tgt_iq != NULL && req->nodes[0].n_tgt_samples > 0) ? 1 : 0;
	int used_iq = 0;

	for (int i = 1; i < m; i++) {
		const struct mesh_tdoa_node_in *n0 = &req->nodes[0];
		const struct mesh_tdoa_node_in *ni = &req->nodes[i];
		double ref_lag = 0.0;
		double tgt_lag = 0.0;
		int node_has_iq = (ni->tgt_iq != NULL && ni->n_tgt_samples > 0) ? 1 : 0;

		/* Reject mixed IQ + lag-only submissions */
		if (node_has_iq != expect_iq)
			return -1;

		if (expect_iq) {
			int n_t = ni->n_tgt_samples < n0->n_tgt_samples ? ni->n_tgt_samples : n0->n_tgt_samples;
			double tgt_snr = 0.0;

			if (mesh_tdoa_gcc_phat(ni->tgt_iq, n0->tgt_iq, n_t, req->fs_hz,
					       &tgt_lag, &tgt_snr) != 0 ||
			    !isfinite(tgt_snr) || tgt_snr < min_peak_snr)
				return -1;
			if (req->has_ref_emitter) {
				if (!ni->ref_iq || !n0->ref_iq || ni->n_ref_samples <= 0 || n0->n_ref_samples <= 0)
					return -1;
				int n_r = ni->n_ref_samples < n0->n_ref_samples ? ni->n_ref_samples : n0->n_ref_samples;
				double ref_snr = 0.0;

				if (mesh_tdoa_gcc_phat(ni->ref_iq, n0->ref_iq, n_r, req->fs_hz,
						       &ref_lag, &ref_snr) != 0 ||
				    !isfinite(ref_snr) || ref_snr < min_peak_snr)
					return -1;
			}
			used_iq = 1;
		} else if (ni->has_lags) {
			if (!isfinite(ni->target_lag_ns) || !isfinite(ni->ref_lag_ns))
				return -1;
			if (fabs(ni->target_lag_ns) > 1e7 || fabs(ni->ref_lag_ns) > 1e7)
				return -1;
			tgt_lag = ni->target_lag_ns;
			ref_lag = ni->ref_lag_ns;
		} else {
			return -1;
		}

		double clk_off = 0.0;

		if (req->has_ref_emitter)
			clk_off = ref_lag - (ref_geo_ns[i] - ref_geo_ns[0]);
		double tdoa_ns = tgt_lag - clk_off;
		double ddist = tdoa_ns * MESH_TDOA_C_M_PER_NS;

		/* Physical triangle-inequality check: |d_i - d_0| <= baseline(i, 0) (+ margin) */
		double base_m = tdoa_hypot(ax[i] - ax[0], ay[i] - ay[0]);

		if (base_m > max_base)
			max_base = base_m;
		if (fabs(ddist) > base_m + 50.0)
			return -1;

		out->clk_offset_ns[i] = clk_off;
		out->tdoa_ns[i] = tdoa_ns;
		dd[i] = ddist;
	}

	/* Multi-start damped Gauss-Newton across 5 initial guesses for global convergence */
	double scale = tdoa_sqrt(tr / (double)m);
	double starts[5][2] = {
		{ 0.0, 0.0 },
		{ scale, 0.0 },
		{ -scale, 0.0 },
		{ 0.0, scale },
		{ 0.0, -scale },
	};
	double best_x = 0.0, best_y = 0.0, best_cost = 1e30;

	for (int s = 0; s < 5; s++) {
		double cx = starts[s][0];
		double cy = starts[s][1];

		lm_refine_tdoa(&cx, &cy, ax, ay, dd, m);
		double c = eval_tdoa_cost(cx, cy, ax, ay, dd, m);

		if (c < best_cost) {
			best_cost = c;
			best_x = cx;
			best_y = cy;
		}
	}

	double rms = tdoa_sqrt(best_cost / (double)(m - 1));
	double out_lat = lat0 + (best_y / TDOA_EARTH_R) * TDOA_RAD2DEG;
	double out_lon = lon0 + (best_x / (TDOA_EARTH_R * cos_lat0)) * TDOA_RAD2DEG;

	if (!isfinite(out_lat) || !isfinite(out_lon) || !isfinite(rms) ||
	    rms > 100.0 || rms > 0.25 * max_base + 25.0 ||
	    out_lat < -90.0 || out_lat > 90.0 || out_lon < -180.0 || out_lon > 180.0)
		return -1;

	out->valid = 1;
	out->lat = out_lat;
	out->lon = out_lon;
	out->err_m = rms;
	out->nodes_used = m;
	out->iq_calibrated = (used_iq && req->has_ref_emitter) ? 1 : 0;
	return 0;
}

/* ---- Strict Base64 & IQ Unpacker ------------------------------------------------------------- */

static int b64_val(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return (int)(c - 'A');
	if (c >= 'a' && c <= 'z')
		return (int)(c - 'a' + 26);
	if (c >= '0' && c <= '9')
		return (int)(c - '0' + 52);
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

int mesh_tdoa_b64_decode(const char *b64, uint8_t *out, size_t out_cap)
{
	if (!b64 || !out)
		return -1;
	size_t len = strlen(b64);

	if (len == 0 || (len % 4) != 0)
		return -1;
	size_t olen = 0;

	for (size_t i = 0; i < len; i += 4) {
		int a = b64_val((unsigned char)b64[i]);
		int b = b64_val((unsigned char)b64[i + 1]);

		if (a < 0 || b < 0)
			return -1;
		int pad2 = (b64[i + 2] == '=');
		int pad3 = (b64[i + 3] == '=');

		if (pad2 && !pad3)
			return -1;
		if ((pad2 || pad3) && i + 4 != len)
			return -1;
		int c = pad2 ? 0 : b64_val((unsigned char)b64[i + 2]);
		int d = pad3 ? 0 : b64_val((unsigned char)b64[i + 3]);

		if (c < 0 || d < 0)
			return -1;
		uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
			     ((uint32_t)c << 6) | (uint32_t)d;

		if (olen >= out_cap)
			return -1;
		out[olen++] = (uint8_t)((v >> 16) & 0xffu);
		if (!pad2) {
			if (olen >= out_cap)
				return -1;
			out[olen++] = (uint8_t)((v >> 8) & 0xffu);
		}
		if (!pad3) {
			if (olen >= out_cap)
				return -1;
			out[olen++] = (uint8_t)(v & 0xffu);
		}
	}
	return (int)olen;
}

int mesh_tdoa_unpack_iq(enum mesh_tdoa_iq_fmt fmt, const uint8_t *raw, size_t raw_len,
			float *iq_out, int max_samples)
{
	if (!raw || !iq_out || max_samples <= 0)
		return -1;
	if (fmt == MESH_TDOA_IQ_CS16) {
		if (raw_len < (size_t)MESH_TDOA_MIN_SAMPLES * 4u || (raw_len % 4u) != 0)
			return -1;
		int n = (int)(raw_len / 4u);

		if (n > max_samples)
			return -1;
		for (int i = 0; i < n; i++) {
			uint16_t u0 = (uint16_t)raw[4 * i] | ((uint16_t)raw[4 * i + 1] << 8);
			uint16_t u1 = (uint16_t)raw[4 * i + 2] | ((uint16_t)raw[4 * i + 3] << 8);
			int16_t s0 = (int16_t)u0;
			int16_t s1 = (int16_t)u1;

			iq_out[2 * i] = (float)s0 / 32768.0f;
			iq_out[2 * i + 1] = (float)s1 / 32768.0f;
		}
		return n;
	}
	if (fmt == MESH_TDOA_IQ_CF32) {
		if (raw_len < (size_t)MESH_TDOA_MIN_SAMPLES * 8u || (raw_len % 8u) != 0)
			return -1;
		int n = (int)(raw_len / 8u);

		if (n > max_samples)
			return -1;
		for (int i = 0; i < n; i++) {
			float f0 = 0.0f, f1 = 0.0f;

			memcpy(&f0, raw + 8 * i, 4);
			memcpy(&f1, raw + 8 * i + 4, 4);
			if (!isfinite((double)f0) || !isfinite((double)f1))
				return -1;
			iq_out[2 * i] = f0;
			iq_out[2 * i + 1] = f1;
		}
		return n;
	}
	return -1;
}
