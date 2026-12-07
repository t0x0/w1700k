// SPDX-License-Identifier: MIT
/*
 * Multi-node 2D RSSI trilateration solver (T3-02).
 */
#include "trilat.h"

#include <math.h>
#include <string.h>

#define EARTH_RADIUS_M 6371000.0
#define DEG2RAD (3.14159265358979323846 / 180.0)
#define RAD2DEG (180.0 / 3.14159265358979323846)
#define LN10 2.30258509299404568402

static double tiny_sqrt(double v)
{
	if (v <= 0.0)
		return 0.0;
	double x = (v > 1.0) ? v * 0.5 : 1.0;

	for (int i = 0; i < 48; i++) {
		double nx = 0.5 * (x + v / x);

		if (fabs(nx - x) <= 1e-12 * nx)
			return nx;
		x = nx;
	}
	return x;
}

static double tiny_hypot(double a, double b)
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

	return aa * tiny_sqrt(1.0 + r * r);
}

/* Accurate to < 1e-10 on [-pi/2, pi/2] (all valid latitudes) */
static double tiny_cos(double x)
{
	double x2 = x * x;

	return 1.0 - x2 * (0.5 - x2 * (1.0 / 24.0 - x2 * (1.0 / 720.0 - x2 * (1.0 / 40320.0 - x2 / 3628800.0))));
}

/* Exact 10^x for x in [-2, 5] accurate to < 1e-11, zero libm pow() tables */
static double tiny_pow10(double x)
{
	int iv = (int)x;

	if ((double)iv > x)
		iv--;
	double frac = x - (double)iv;
	double u = frac * LN10;
	double e = 1.0, term = 1.0;

	for (int k = 1; k <= 14; k++) {
		term *= u / (double)k;
		e += term;
	}
	double p = 1.0;

	if (iv >= 0) {
		for (int i = 0; i < iv; i++)
			p *= 10.0;
	} else {
		for (int i = 0; i < -iv; i++)
			p *= 0.1;
	}
	return p * e;
}

static int coord_valid(double lat, double lon)
{
	if (!isfinite(lat) || !isfinite(lon))
		return 0;
	if (lat < -89.9 || lat > 89.9 || lon < -180.0 || lon > 180.0)
		return 0;
	/* Reject null-island (0, 0) placeholder */
	if (fabs(lat) < 1e-6 && fabs(lon) < 1e-6)
		return 0;
	return 1;
}

double mesh_trilat_dist_m(double lat1, double lon1, double lat2, double lon2)
{
	double dlat = (lat2 - lat1) * DEG2RAD;
	double dlon = (lon2 - lon1) * DEG2RAD;
	double ml = 0.5 * (lat1 + lat2) * DEG2RAD;
	double x = dlon * tiny_cos(ml) * EARTH_RADIUS_M;
	double y = dlat * EARTH_RADIUS_M;

	return tiny_hypot(x, y);
}

static double rssi_to_dist_m(const struct mesh_rssi_obs *o)
{
	double p0 = (o->ref_rssi_1m < -5.0f && o->ref_rssi_1m > -100.0f)
		    ? (double)o->ref_rssi_1m : (double)MESH_TRILAT_DEFAULT_P0_DBM;
	double n = (o->path_loss_n >= 1.0f && o->path_loss_n <= 6.0f)
		   ? (double)o->path_loss_n : (double)MESH_TRILAT_DEFAULT_N;
	double exp_val = (p0 - (double)o->rssi_dbm) / (10.0 * n);

	if (exp_val < -2.0)
		exp_val = -2.0;
	if (exp_val > 5.0)
		exp_val = 5.0;
	return tiny_pow10(exp_val);
}

int mesh_trilat_solve(const struct mesh_rssi_obs *obs, int n,
		      struct mesh_trilat_fix *out)
{
	if (!out)
		return -1;
	memset(out, 0, sizeof(*out));
	if (!obs || n < 3)
		return -1;

	/* Filter valid finite observations */
	double lats[MESH_TRILAT_MAX_NODES];
	double lons[MESH_TRILAT_MAX_NODES];
	double dists[MESH_TRILAT_MAX_NODES];
	int m = 0;

	for (int i = 0; i < n && m < MESH_TRILAT_MAX_NODES; i++) {
		if (!coord_valid(obs[i].lat, obs[i].lon))
			continue;
		if (!isfinite((double)obs[i].rssi_dbm) ||
		    obs[i].rssi_dbm < -140.0f || obs[i].rssi_dbm > 20.0f)
			continue;
		lats[m] = obs[i].lat;
		lons[m] = obs[i].lon;
		dists[m] = rssi_to_dist_m(&obs[i]);
		m++;
	}
	if (m < 3)
		return -1;

	/* Project onto local ENU tangent plane centered at anchor centroid */
	double lat0 = 0.0, lon0 = 0.0;

	for (int i = 0; i < m; i++) {
		lat0 += lats[i];
		lon0 += lons[i];
	}
	lat0 /= (double)m;
	lon0 /= (double)m;
	double cos_lat0 = tiny_cos(lat0 * DEG2RAD);

	if (cos_lat0 < 1e-4)
		return -1;

	double ax[MESH_TRILAT_MAX_NODES];
	double ay[MESH_TRILAT_MAX_NODES];
	double w[MESH_TRILAT_MAX_NODES];
	double sxx = 0.0, syy = 0.0, sxy = 0.0;

	for (int i = 0; i < m; i++) {
		ax[i] = (lons[i] - lon0) * DEG2RAD * EARTH_RADIUS_M * cos_lat0;
		ay[i] = (lats[i] - lat0) * DEG2RAD * EARTH_RADIUS_M;
		sxx += ax[i] * ax[i];
		syy += ay[i] * ay[i];
		sxy += ax[i] * ay[i];
		double dm = dists[i] > 1.0 ? dists[i] : 1.0;

		w[i] = 1.0 / (dm * dm);
	}

	/* Reject co-located or collinear/degenerate anchor geometry */
	double tr = sxx + syy;
	double det = sxx * syy - sxy * sxy;

	if (tr < 1.0 || det <= 1e-3 * tr * tr)
		return -1;

	/* Linearized circle-intersection initial estimate:
	 *   2(ax[i]-ax[0])*x + 2(ay[i]-ay[0])*y = d[0]^2 - d[i]^2 + ax[i]^2 - ax[0]^2 + ay[i]^2 - ay[0]^2
	 */
	double a00 = 0.0, a01 = 0.0, a11 = 0.0, b0 = 0.0, b1 = 0.0;
	double r0_sq = ax[0] * ax[0] + ay[0] * ay[0];
	double d0_sq = dists[0] * dists[0];

	for (int i = 1; i < m; i++) {
		double gx = 2.0 * (ax[i] - ax[0]);
		double gy = 2.0 * (ay[i] - ay[0]);
		double rhs = d0_sq - dists[i] * dists[i] +
			     (ax[i] * ax[i] + ay[i] * ay[i]) - r0_sq;
		double wi = w[i];

		a00 += wi * gx * gx;
		a01 += wi * gx * gy;
		a11 += wi * gy * gy;
		b0 += wi * gx * rhs;
		b1 += wi * gy * rhs;
	}

	double x = 0.0, y = 0.0;
	double ldet = a00 * a11 - a01 * a01;

	if (fabs(ldet) > 1e-9) {
		x = (a11 * b0 - a01 * b1) / ldet;
		y = (-a01 * b0 + a00 * b1) / ldet;
	} else {
		/* Weighted centroid fallback */
		double wsum = 0.0;

		for (int i = 0; i < m; i++) {
			x += w[i] * ax[i];
			y += w[i] * ay[i];
			wsum += w[i];
		}
		if (wsum > 0.0) {
			x /= wsum;
			y /= wsum;
		}
	}

	/* Damped Gauss-Newton (Levenberg-Marquardt) refinement */
	double lambda = 1e-3;
	double cost = 0.0;

	for (int i = 0; i < m; i++) {
		double ri = tiny_hypot(x - ax[i], y - ay[i]) - dists[i];

		cost += w[i] * ri * ri;
	}

	for (int iter = 0; iter < 32; iter++) {
		double h00 = lambda, h01 = 0.0, h11 = lambda;
		double g0 = 0.0, g1 = 0.0;

		for (int i = 0; i < m; i++) {
			double dx = x - ax[i];
			double dy = y - ay[i];
			double r = tiny_hypot(dx, dy);

			if (r < 1e-6)
				r = 1e-6;
			double jx = dx / r;
			double jy = dy / r;
			double err = r - dists[i];
			double wi = w[i];

			h00 += wi * jx * jx;
			h01 += wi * jx * jy;
			h11 += wi * jy * jy;
			g0 += wi * jx * err;
			g1 += wi * jy * err;
		}

		double hdet = h00 * h11 - h01 * h01;

		if (fabs(hdet) < 1e-12)
			break;
		double step_x = -(h11 * g0 - h01 * g1) / hdet;
		double step_y = -(-h01 * g0 + h00 * g1) / hdet;

		double nx = x + step_x;
		double ny = y + step_y;
		double ncost = 0.0;

		for (int i = 0; i < m; i++) {
			double ri = tiny_hypot(nx - ax[i], ny - ay[i]) - dists[i];

			ncost += w[i] * ri * ri;
		}

		if (ncost < cost) {
			x = nx;
			y = ny;
			cost = ncost;
			if (lambda > 1e-7)
				lambda *= 0.3;
			if (tiny_hypot(step_x, step_y) < 1e-4)
				break;
		} else {
			lambda *= 5.0;
			if (lambda > 1e8)
				break;
		}
	}

	/* Compute unweighted RMS distance residual in meters */
	double sq_err = 0.0;

	for (int i = 0; i < m; i++) {
		double ri = tiny_hypot(x - ax[i], y - ay[i]) - dists[i];

		sq_err += ri * ri;
	}
	double rms = tiny_sqrt(sq_err / (double)m);

	double out_lat = lat0 + (y / EARTH_RADIUS_M) * RAD2DEG;
	double out_lon = lon0 + (x / (EARTH_RADIUS_M * cos_lat0)) * RAD2DEG;

	if (!isfinite(out_lat) || !isfinite(out_lon) || !isfinite(rms) ||
	    out_lat < -90.0 || out_lat > 90.0 || out_lon < -180.0 || out_lon > 180.0)
		return -1;

	out->valid = 1;
	out->lat = out_lat;
	out->lon = out_lon;
	out->err_m = rms;
	out->nodes_used = m;
	return 0;
}
