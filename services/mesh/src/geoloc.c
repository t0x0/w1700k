// SPDX-License-Identifier: MIT
/*
 * Multi-Unit Precision Geolocation (Coherent 2-Ch AoA Cross-Bearing Triangulation,
 * Fused Track Store, RTK Base->Rover Coordination & Rolling Fleet OTA Plan).
 * Zero libm dependencies.
 */
#include "geoloc.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define GEO_EARTH_R 6371000.0
#define GEO_PI      3.14159265358979323846
#define GEO_TWO_PI  6.28318530717958647692
#define GEO_DEG2RAD (GEO_PI / 180.0)
#define GEO_RAD2DEG (180.0 / GEO_PI)
#define GEO_MIN_SIN_CROSS 0.13917310096006544 /* sin(8 deg) */

struct gsb {
	char *buf;
	size_t cap;
	size_t len;
	int trunc;
};

static void gsb_init(struct gsb *s, char *buf, size_t cap)
{
	s->buf = buf;
	s->cap = cap;
	s->len = 0;
	s->trunc = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void gsb_puts(struct gsb *s, const char *str)
{
	if (!str || s->cap == 0)
		return;
	while (*str) {
		if (s->len + 1 >= s->cap) {
			s->trunc = 1;
			break;
		}
		s->buf[s->len++] = *str++;
	}
	s->buf[s->len] = '\0';
}

static void gsb_printf(struct gsb *s, const char *fmt, ...)
{
	if (s->cap == 0 || s->len + 1 >= s->cap) {
		s->trunc = 1;
		return;
	}
	va_list ap;

	va_start(ap, fmt);
	int r = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);

	va_end(ap);
	if (r < 0 || (size_t)r >= s->cap - s->len) {
		s->len = s->cap - 1;
		s->buf[s->len] = '\0';
		s->trunc = 1;
	} else {
		s->len += (size_t)r;
	}
}

static void gsb_json_str(struct gsb *s, const char *str)
{
	gsb_puts(s, "\"");
	for (const unsigned char *p = (const unsigned char *)(str ? str : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			gsb_printf(s, "\\%c", (char)*p);
		else if (*p == '\n')
			gsb_puts(s, "\\n");
		else if (*p == '\r')
			gsb_puts(s, "\\r");
		else if (*p == '\t')
			gsb_puts(s, "\\t");
		else if (*p < 0x20u || *p == 0x7fu)
			gsb_printf(s, "\\u%04x", (unsigned)*p);
		else if (s->len + 1 < s->cap) {
			s->buf[s->len++] = (char)*p;
			s->buf[s->len] = '\0';
		} else {
			s->trunc = 1;
		}
	}
	gsb_puts(s, "\"");
}

/* ---- Zero-libm math helpers ------------------------------------------------------------------ */

static double geo_sqrt(double v)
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

static double geo_hypot(double a, double b)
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

	return aa * geo_sqrt(1.0 + r * r);
}

static void geo_sincos(double rad, double *s_out, double *c_out)
{
	double k = (double)(long long)(rad / GEO_TWO_PI);
	double x = rad - k * GEO_TWO_PI;

	if (x > GEO_PI)
		x -= GEO_TWO_PI;
	else if (x < -GEO_PI)
		x += GEO_TWO_PI;
	int sign_c = 1;

	if (x > 0.5 * GEO_PI) {
		x = GEO_PI - x;
		sign_c = -1;
	} else if (x < -0.5 * GEO_PI) {
		x = -GEO_PI - x;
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

static int geo_coord_valid(double lat, double lon)
{
	if (!isfinite(lat) || !isfinite(lon))
		return 0;
	if (lat < -89.9 || lat > 89.9 || lon < -180.0 || lon > 180.0)
		return 0;
	if (fabs(lat) < 1e-6 && fabs(lon) < 1e-6)
		return 0;
	return 1;
}

static double geo_dist_m(double lat1, double lon1, double lat2, double lon2)
{
	double ml = 0.5 * (lat1 + lat2) * GEO_DEG2RAD;
	double cml = 1.0;

	geo_sincos(ml, NULL, &cml);
	double x = (lon2 - lon1) * GEO_DEG2RAD * GEO_EARTH_R * cml;
	double y = (lat2 - lat1) * GEO_DEG2RAD * GEO_EARTH_R;

	return geo_hypot(x, y);
}

void mesh_geoloc_init(struct mesh_geoloc_mgr *g)
{
	if (!g)
		return;
	memset(g, 0, sizeof(*g));
	g->rtk_port = MESH_RTK_PORT_DEFAULT;
	g->radar_mode = MESH_RADAR_MODE_DUAL_BAND;
	g->radar_target_band = 1;
	g->radar_target_channel = 36;
	g->radar_motion_thresh = MESH_RADAR_MOTION_THRESH;
}

/* ---- Coherent 2-Ch AoA Cross-Bearing Triangulation (2^N Mirror Resolution) ------------------- */

int mesh_geoloc_solve_aoa(const struct mesh_aoa_obs *obs, int n,
			  struct mesh_geoloc_fix *out)
{
	if (!out)
		return -1;
	memset(out, 0, sizeof(*out));
	if (!obs || n < 2)
		return -1;

	/* Filter valid observations; if > MESH_GEOLOC_MAX_NODES, retain highest-coherence subset */
	struct mesh_aoa_obs v[MESH_GEOLOC_MAX_NODES];
	int m = 0;

	for (int i = 0; i < n; i++) {
		if (!geo_coord_valid(obs[i].lat, obs[i].lon))
			continue;
		if (!isfinite(obs[i].bearing_deg) || !isfinite(obs[i].heading_deg) ||
		    !isfinite((double)obs[i].coherence))
			continue;
		if (fabs(obs[i].bearing_deg) > 360.0 || fabs(obs[i].heading_deg) > 360.0)
			continue;
		if (obs[i].coherence < 0.0f || obs[i].coherence > 1.0f)
			continue;
		if (m < MESH_GEOLOC_MAX_NODES) {
			v[m++] = obs[i];
		} else {
			int min_idx = 0;

			for (int j = 1; j < m; j++) {
				if (v[j].coherence < v[min_idx].coherence)
					min_idx = j;
			}
			if (obs[i].coherence > v[min_idx].coherence)
				v[min_idx] = obs[i];
		}
	}
	if (m < 2)
		return -1;

	/* Project node positions to local ENU tangent plane */
	double lat0 = 0.0, lon0 = 0.0;

	for (int i = 0; i < m; i++) {
		lat0 += v[i].lat;
		lon0 += v[i].lon;
	}
	lat0 /= (double)m;
	lon0 /= (double)m;
	double cos_lat0 = 1.0;

	geo_sincos(lat0 * GEO_DEG2RAD, NULL, &cos_lat0);
	if (cos_lat0 < 1e-4)
		return -1;

	double px[MESH_GEOLOC_MAX_NODES];
	double py[MESH_GEOLOC_MAX_NODES];
	double w[MESH_GEOLOC_MAX_NODES];
	double ux[MESH_GEOLOC_MAX_NODES][2];
	double uy[MESH_GEOLOC_MAX_NODES][2];
	double nx[MESH_GEOLOC_MAX_NODES][2];
	double ny[MESH_GEOLOC_MAX_NODES][2];

	double max_base = 0.0;

	for (int i = 0; i < m; i++) {
		px[i] = (v[i].lon - lon0) * GEO_DEG2RAD * GEO_EARTH_R * cos_lat0;
		py[i] = (v[i].lat - lat0) * GEO_DEG2RAD * GEO_EARTH_R;
		double coh = (double)v[i].coherence;

		if (coh < 0.22)
			coh = 0.22;
		w[i] = coh * coh;

		/* Hypothesis 0 (front): az0 = heading + bearing
		 * Hypothesis 1 (180-deg reflection across linear array axis): az1 = heading + 180 - bearing */
		double az0 = (v[i].heading_deg + v[i].bearing_deg) * GEO_DEG2RAD;
		double az1 = (v[i].heading_deg + 180.0 - v[i].bearing_deg) * GEO_DEG2RAD;

		geo_sincos(az0, &ux[i][0], &uy[i][0]);
		nx[i][0] = uy[i][0];
		ny[i][0] = -ux[i][0];

		geo_sincos(az1, &ux[i][1], &uy[i][1]);
		nx[i][1] = uy[i][1];
		ny[i][1] = -ux[i][1];

		for (int j = 0; j < i; j++) {
			double d = geo_hypot(px[i] - px[j], py[i] - py[j]);

			if (d > max_base)
				max_base = d;
		}
	}
	if (max_base < 1.0)
		return -1;

	/* Count mirror-ambiguous nodes (max 8 -> at most 256 hypotheses) */
	uint32_t amb_mask = 0;
	int amb_idx[MESH_GEOLOC_MAX_NODES];
	int n_amb = 0;

	for (int i = 0; i < m; i++) {
		if (v[i].mirror_ambiguous) {
			amb_idx[n_amb++] = i;
			amb_mask |= (1u << i);
		}
	}
	(void)amb_mask;

	uint32_t total_hyp = 1u << n_amb;
	int found = 0;
	double best_score = 1e30;
	double best_x = 0.0, best_y = 0.0, best_err = 0.0, best_gdop = 0.0;
	uint32_t best_mask = 0;

	for (uint32_t h = 0; h < total_hyp; h++) {
		int pick[MESH_GEOLOC_MAX_NODES];
		uint32_t flip_mask = 0;
		int flips = 0;

		memset(pick, 0, sizeof(pick));
		for (int k = 0; k < n_amb; k++) {
			if (h & (1u << k)) {
				pick[amb_idx[k]] = 1;
				flip_mask |= (1u << amb_idx[k]);
				flips++;
			}
		}

		/* Check max pairwise crossing angle >= 8 degrees */
		double max_sin = 0.0;

		for (int i = 0; i < m; i++) {
			for (int j = i + 1; j < m; j++) {
				double cross = fabs(ux[i][pick[i]] * uy[j][pick[j]] -
						    uy[i][pick[i]] * ux[j][pick[j]]);
				if (cross > max_sin)
					max_sin = cross;
			}
		}
		if (max_sin < GEO_MIN_SIN_CROSS)
			continue;

		/* Weighted least-squares line-of-bearing intersection:
		 * minimize sum w_i * ((x - p_i) . n_i)^2 */
		double a00 = 0.0, a01 = 0.0, a11 = 0.0;
		double b0 = 0.0, b1 = 0.0, wsum = 0.0;

		for (int i = 0; i < m; i++) {
			double nix = nx[i][pick[i]];
			double niy = ny[i][pick[i]];
			double np = nix * px[i] + niy * py[i];
			double wi = w[i];

			a00 += wi * nix * nix;
			a01 += wi * nix * niy;
			a11 += wi * niy * niy;
			b0 += wi * np * nix;
			b1 += wi * np * niy;
			wsum += wi;
		}

		double tr = a00 + a11;
		double det = a00 * a11 - a01 * a01;

		if (tr <= 1e-12 || det <= 1e-4 * tr * tr)
			continue;

		double x = (a11 * b0 - a01 * b1) / det;
		double y = (-a01 * b0 + a00 * b1) / det;

		if (!isfinite(x) || !isfinite(y))
			continue;

		/* Reject behind-range rays (t_i <= 0.1 m) or runaway ranges (> 100 km) */
		int behind = 0;
		double sq_err = 0.0;

		for (int i = 0; i < m; i++) {
			double dx = x - px[i];
			double dy = y - py[i];
			double t = dx * ux[i][pick[i]] + dy * uy[i][pick[i]];

			if (t <= 0.1 || t > 100000.0) {
				behind = 1;
				break;
			}
			double perp = dx * nx[i][pick[i]] + dy * ny[i][pick[i]];

			sq_err += perp * perp;
		}
		if (behind)
			continue;

		double rms = geo_sqrt(sq_err / (double)m);
		double gdop = geo_sqrt((tr / det) * (wsum / (double)m));

		/* Reject wildly inconsistent non-concurrent multi-ray hypotheses (rms > 2*baseline + 50 m) */
		if (m >= 3 && rms > 2.0 * max_base + 50.0)
			continue;

		/* Primary criterion: lowest perpendicular RMS residual; small front-bias tie-breaker
		 * (0.05 m per flip) ONLY matters when two hypotheses have identical ~0 m residual. */
		double score = rms + 0.05 * (double)flips + 0.01 * gdop;

		if (!found || score < best_score) {
			found = 1;
			best_score = score;
			best_x = x;
			best_y = y;
			best_err = rms;
			best_gdop = gdop;
			best_mask = flip_mask;
		}
	}

	if (!found)
		return -1;

	double out_lat = lat0 + (best_y / GEO_EARTH_R) * GEO_RAD2DEG;
	double out_lon = lon0 + (best_x / (GEO_EARTH_R * cos_lat0)) * GEO_RAD2DEG;

	if (!isfinite(out_lat) || !isfinite(out_lon) ||
	    !isfinite(best_err) || !isfinite(best_gdop) ||
	    out_lat < -90.0 || out_lat > 90.0 || out_lon < -180.0 || out_lon > 180.0)
		return -1;

	out->valid = 1;
	snprintf(out->method, sizeof(out->method), "aoa");
	out->lat = out_lat;
	out->lon = out_lon;
	out->err_m = best_err;
	out->gdop = best_gdop;
	out->nodes_used = m;
	out->mirror_mask = best_mask;
	return 0;
}

/* ---- Fused Geolocation Track Store ----------------------------------------------------------- */

static int cat_valid(const char *cat)
{
	if (!cat || !cat[0])
		return 0;
	return strcmp(cat, "sigwatch") == 0 ||
	       strcmp(cat, "droneid") == 0 ||
	       strcmp(cat, "esb") == 0 ||
	       strcmp(cat, "sniffer") == 0 ||
	       strcmp(cat, "elrs") == 0 ||
	       strcmp(cat, "fpv") == 0 ||
	       strcmp(cat, "radar") == 0;
}

static int find_or_alloc_track(struct mesh_geoloc_mgr *g, const char *category,
			       const char *key, const char *label, uint64_t ts_ms)
{
	int free_idx = -1;
	int oldest_idx = 0;
	uint64_t oldest_ms = UINT64_MAX;

	for (int i = 0; i < MESH_GEOLOC_TRACKS_MAX; i++) {
		if (g->tracks[i].in_use) {
			if (strcmp(g->tracks[i].category, category) == 0 &&
			    strcmp(g->tracks[i].key, key) == 0) {
				if (label && label[0])
					snprintf(g->tracks[i].label, sizeof(g->tracks[i].label), "%s", label);
				if (ts_ms > g->tracks[i].last_seen_ms)
					g->tracks[i].last_seen_ms = ts_ms;
				return i;
			}
			if (g->tracks[i].last_seen_ms < oldest_ms) {
				oldest_ms = g->tracks[i].last_seen_ms;
				oldest_idx = i;
			}
		} else if (free_idx < 0) {
			free_idx = i;
		}
	}

	int slot = (free_idx >= 0) ? free_idx : oldest_idx;
	struct mesh_geoloc_track *tr = &g->tracks[slot];

	memset(tr, 0, sizeof(*tr));
	tr->in_use = 1;
	snprintf(tr->category, sizeof(tr->category), "%s", category);
	snprintf(tr->key, sizeof(tr->key), "%s", key);
	if (label && label[0])
		snprintf(tr->label, sizeof(tr->label), "%s", label);
	tr->last_seen_ms = ts_ms;
	return slot;
}

static int lookup_node_gps(const struct mesh_cluster *c, const char *node_id,
			   double *lat_out, double *lon_out)
{
	if (!c || !node_id)
		return 0;
	if (strcmp(c->node_id, node_id) == 0 && c->has_gps) {
		*lat_out = c->lat;
		*lon_out = c->lon;
		return 1;
	}
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &c->peers[i];

		if (p->in_use && strcmp(p->node_id, node_id) == 0 && p->has_gps) {
			*lat_out = p->lat;
			*lon_out = p->lon;
			return 1;
		}
	}
	return 0;
}

int mesh_geoloc_validate_aoa(const struct mesh_cluster *c, const char *category,
			     const char *key, const struct mesh_aoa_obs *obs)
{
	if (!cat_valid(category) || !key || !key[0] || !obs ||
	    !mesh_node_id_valid(obs->node_id))
		return -1;
	if (!isfinite(obs->bearing_deg) || !isfinite(obs->heading_deg) ||
	    !isfinite((double)obs->coherence))
		return -1;
	if (fabs(obs->bearing_deg) > 360.0 || fabs(obs->heading_deg) > 360.0 ||
	    obs->coherence < 0.0f || obs->coherence > 1.0f)
		return -1;

	double lat = obs->lat, lon = obs->lon;

	if (!geo_coord_valid(lat, lon)) {
		if (!lookup_node_gps(c, obs->node_id, &lat, &lon) ||
		    !geo_coord_valid(lat, lon))
			return -1;
	}
	return 0;
}

int mesh_geoloc_ingest_aoa(struct mesh_geoloc_mgr *g, const struct mesh_cluster *c,
			   const char *category, const char *key, const char *label,
			   const struct mesh_aoa_obs *obs)
{
	if (!g || mesh_geoloc_validate_aoa(c, category, key, obs) != 0)
		return -1;

	struct mesh_aoa_obs copy = *obs;

	if (!geo_coord_valid(copy.lat, copy.lon)) {
		if (!lookup_node_gps(c, copy.node_id, &copy.lat, &copy.lon) ||
		    !geo_coord_valid(copy.lat, copy.lon))
			return -1;
	}

	int slot = find_or_alloc_track(g, category, key, label, copy.ts_ms);
	struct mesh_geoloc_track *tr = &g->tracks[slot];

	int nidx = -1;

	for (int i = 0; i < tr->aoa_count; i++) {
		if (strcmp(tr->aoa_obs[i].node_id, copy.node_id) == 0) {
			nidx = i;
			break;
		}
	}
	if (nidx < 0) {
		if (tr->aoa_count < MESH_GEOLOC_MAX_NODES) {
			nidx = tr->aoa_count++;
		} else {
			uint64_t min_t = UINT64_MAX;

			nidx = 0;
			for (int i = 0; i < tr->aoa_count; i++) {
				if (tr->aoa_obs[i].ts_ms < min_t) {
					min_t = tr->aoa_obs[i].ts_ms;
					nidx = i;
				}
			}
		}
	}
	tr->aoa_obs[nidx] = copy;

	if (tr->aoa_count >= 2) {
		struct mesh_geoloc_fix fx;

		if (mesh_geoloc_solve_aoa(tr->aoa_obs, tr->aoa_count, &fx) == 0 && fx.valid)
			tr->aoa_fix = fx;
		else
			memset(&tr->aoa_fix, 0, sizeof(tr->aoa_fix));
	}
	return slot;
}

int mesh_geoloc_store_tdoa(struct mesh_geoloc_mgr *g, const char *category,
			   const char *key, const char *label,
			   const struct mesh_tdoa_fix *tfix, uint64_t ts_ms)
{
	if (!g || !cat_valid(category) || !key || !key[0] || !tfix || !tfix->valid ||
	    !geo_coord_valid(tfix->lat, tfix->lon) || !isfinite(tfix->err_m) ||
	    tfix->err_m < 0.0 || tfix->nodes_used < 3)
		return -1;
	int slot = find_or_alloc_track(g, category, key, label, ts_ms);
	struct mesh_geoloc_track *tr = &g->tracks[slot];

	memset(&tr->tdoa_fix, 0, sizeof(tr->tdoa_fix));
	tr->tdoa_fix.valid = 1;
	snprintf(tr->tdoa_fix.method, sizeof(tr->tdoa_fix.method), "tdoa");
	tr->tdoa_fix.lat = tfix->lat;
	tr->tdoa_fix.lon = tfix->lon;
	tr->tdoa_fix.err_m = tfix->err_m;
	tr->tdoa_fix.gdop = 0.0;
	tr->tdoa_fix.nodes_used = tfix->nodes_used;
	return slot;
}

int mesh_geoloc_best_fix(const struct mesh_geoloc_mgr *g, const char *category,
			 const char *key, struct mesh_geoloc_fix *out)
{
	if (!g || !category || !key || !out)
		return 0;
	for (int i = 0; i < MESH_GEOLOC_TRACKS_MAX; i++) {
		const struct mesh_geoloc_track *tr = &g->tracks[i];

		if (!tr->in_use)
			continue;
		if (strcmp(tr->category, category) != 0 || strcmp(tr->key, key) != 0)
			continue;
		if (tr->tdoa_fix.valid) {
			*out = tr->tdoa_fix;
			return 1;
		}
		if (tr->aoa_fix.valid) {
			*out = tr->aoa_fix;
			return 1;
		}
		return 0;
	}
	return 0;
}

/* ---- RTK Base -> Rover Coordination ---------------------------------------------------------- */

int mesh_geoloc_set_rtk(struct mesh_geoloc_mgr *g, const struct mesh_cluster *c,
			const char *base_node_id, int enabled)
{
	if (!g || !c)
		return -1;
	if (base_node_id && base_node_id[0]) {
		if (!mesh_node_id_valid(base_node_id))
			return -1;
		int exists = (strcmp(c->node_id, base_node_id) == 0);

		for (int i = 0; i < MESH_MAX_PEERS && !exists; i++) {
			if (c->peers[i].in_use && c->peers[i].paired &&
			    strcmp(c->peers[i].node_id, base_node_id) == 0)
				exists = 1;
		}
		if (!exists)
			return -1;
		snprintf(g->rtk_base_node_id, sizeof(g->rtk_base_node_id), "%s", base_node_id);
	}
	g->rtk_enabled = enabled ? 1 : 0;
	g->rtk_explicit = 1;
	return 0;
}

int mesh_geoloc_find_auto_rtk_base(const struct mesh_cluster *c,
				   char *base_id_out, size_t cap, uint32_t *ip_out)
{
	if (base_id_out && cap > 0)
		base_id_out[0] = '\0';
	if (ip_out)
		*ip_out = 0;
	if (!c)
		return 0;

	const char *best_id = NULL;
	uint32_t best_ip = 0;

	if (c->rtk_base_active && c->node_id[0]) {
		best_id = c->node_id;
		best_ip = c->own_ip;
	}
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &c->peers[i];

		if (!p->in_use || !p->paired || !p->online || !p->rtk_base_active)
			continue;
		if (!best_id || strcmp(p->node_id, best_id) < 0) {
			best_id = p->node_id;
			best_ip = p->ip;
		}
	}
	if (!best_id)
		return 0;
	if (base_id_out && cap > 0)
		snprintf(base_id_out, cap, "%s", best_id);
	if (ip_out)
		*ip_out = best_ip;
	return 1;
}

/* ---- JSON Serializers ------------------------------------------------------------------------ */

static void fmt_fix(struct gsb *s, const struct mesh_geoloc_fix *fx)
{
	if (!fx || !fx->valid) {
		gsb_puts(s, "null");
		return;
	}
	gsb_printf(s, "{\"valid\":true,\"method\":\"%s\",\"lat\":%.6f,\"lon\":%.6f,"
		   "\"err_m\":%.2f,\"gdop\":%.2f,\"nodes_used\":%d}",
		   fx->method, fx->lat, fx->lon, fx->err_m, fx->gdop, fx->nodes_used);
}

int mesh_geoloc_format_json(const struct mesh_geoloc_mgr *g, const struct mesh_federate *fed,
			    char *buf, size_t cap)
{
	if (!g || !buf || cap < 128)
		return -1;
	struct gsb s;

	gsb_init(&s, buf, cap);
	gsb_puts(&s, "{\"ok\":true,\"fixes\":[");
	int emitted = 0;

	/* 1) Emit all tracks with TDOA or AoA fixes (plus RSSI fallback if present in fed) */
	for (int i = 0; i < MESH_GEOLOC_TRACKS_MAX; i++) {
		const struct mesh_geoloc_track *tr = &g->tracks[i];

		if (!tr->in_use)
			continue;
		const struct mesh_geoloc_fix *best = NULL;

		if (tr->tdoa_fix.valid)
			best = &tr->tdoa_fix;
		else if (tr->aoa_fix.valid)
			best = &tr->aoa_fix;
		if (!best)
			continue;
		if (emitted++ > 0)
			gsb_puts(&s, ",");
		gsb_puts(&s, "{\"category\":");
		gsb_json_str(&s, tr->category);
		gsb_puts(&s, ",\"key\":");
		gsb_json_str(&s, tr->key);
		gsb_puts(&s, ",\"label\":");
		gsb_json_str(&s, tr->label);
		gsb_puts(&s, ",\"best\":");
		fmt_fix(&s, best);
		gsb_puts(&s, ",\"tdoa\":");
		fmt_fix(&s, tr->tdoa_fix.valid ? &tr->tdoa_fix : NULL);
		gsb_puts(&s, ",\"aoa\":");
		fmt_fix(&s, tr->aoa_fix.valid ? &tr->aoa_fix : NULL);
		gsb_printf(&s, ",\"aoa_nodes\":%d,\"last_seen_ms\":%llu}",
			   tr->aoa_count, (unsigned long long)tr->last_seen_ms);
	}

	/* 2) Also include RSSI-only trilaterated tracks from fed not already emitted */
	if (fed) {
		for (int i = 0; i < MESH_FED_TRACKS_MAX; i++) {
			const struct mesh_fed_track *ft = &fed->tracks[i];

			if (!ft->in_use || !ft->fix.valid)
				continue;
			struct mesh_geoloc_fix existing;

			if (mesh_geoloc_best_fix(g, ft->category, ft->key, &existing))
				continue;
			struct mesh_geoloc_fix rfix;

			memset(&rfix, 0, sizeof(rfix));
			rfix.valid = 1;
			snprintf(rfix.method, sizeof(rfix.method), "rssi");
			rfix.lat = ft->fix.lat;
			rfix.lon = ft->fix.lon;
			rfix.err_m = ft->fix.err_m;
			rfix.nodes_used = ft->fix.nodes_used;

			if (emitted++ > 0)
				gsb_puts(&s, ",");
			gsb_puts(&s, "{\"category\":");
			gsb_json_str(&s, ft->category);
			gsb_puts(&s, ",\"key\":");
			gsb_json_str(&s, ft->key);
			gsb_puts(&s, ",\"label\":");
			gsb_json_str(&s, ft->label);
			gsb_puts(&s, ",\"best\":");
			fmt_fix(&s, &rfix);
			gsb_printf(&s, ",\"tdoa\":null,\"aoa\":null,\"aoa_nodes\":0,\"last_seen_ms\":%llu}",
				   (unsigned long long)ft->last_seen_ms);
		}
	}

	gsb_puts(&s, "]}\n");
	if (s.trunc)
		return -1;
	return (int)s.len;
}

int mesh_geoloc_format_rtk_json(const struct mesh_geoloc_mgr *g, const struct mesh_cluster *c,
				char *buf, size_t cap)
{
	if (!g || !c || !buf || cap < 128)
		return -1;

	/* Resolve auto-advertised RTK base (any online paired node or self with rtk_base_active) */
	char auto_base_id[MESH_NODE_ID_MAX] = "";
	int have_auto = mesh_geoloc_find_auto_rtk_base(c, auto_base_id, sizeof(auto_base_id), NULL);
	int auto_detected = (!g->rtk_explicit && have_auto);
	int eff_enabled = g->rtk_explicit ? g->rtk_enabled : (have_auto ? 1 : g->rtk_enabled);

	/* Resolve effective base node: explicit base_node_id, else auto-advertised RTK base,
	 * else first GPS online node, else leader */
	char base_id[MESH_NODE_ID_MAX] = "";
	uint32_t base_ip = 0;
	int base_has_gps = 0;
	double base_lat = 0.0, base_lon = 0.0;

	if (g->rtk_base_node_id[0]) {
		snprintf(base_id, sizeof(base_id), "%s", g->rtk_base_node_id);
	} else if (have_auto) {
		snprintf(base_id, sizeof(base_id), "%s", auto_base_id);
	} else if (c->has_gps) {
		snprintf(base_id, sizeof(base_id), "%s", c->node_id);
	} else {
		for (int i = 0; i < MESH_MAX_PEERS; i++) {
			if (c->peers[i].in_use && c->peers[i].paired && c->peers[i].online &&
			    c->peers[i].has_gps) {
				snprintf(base_id, sizeof(base_id), "%s", c->peers[i].node_id);
				break;
			}
		}
		if (!base_id[0])
			snprintf(base_id, sizeof(base_id), "%s",
				 c->leader_id[0] ? c->leader_id : c->node_id);
	}

	if (strcmp(base_id, c->node_id) == 0) {
		base_ip = c->own_ip;
		base_has_gps = c->has_gps;
		base_lat = c->lat;
		base_lon = c->lon;
	} else {
		for (int i = 0; i < MESH_MAX_PEERS; i++) {
			const struct mesh_peer *p = &c->peers[i];

			if (p->in_use && strcmp(p->node_id, base_id) == 0) {
				base_ip = p->ip;
				base_has_gps = p->has_gps;
				base_lat = p->lat;
				base_lon = p->lon;
				break;
			}
		}
	}

	char ip_s[20] = "";
	char ep_s[40] = "";
	uint16_t port = g->rtk_port ? g->rtk_port : MESH_RTK_PORT_DEFAULT;

	if (base_ip != 0) {
		mesh_format_ipv4(base_ip, ip_s, sizeof(ip_s));
		snprintf(ep_s, sizeof(ep_s), "%s:%u", ip_s, (unsigned)port);
	}

	struct gsb s;

	gsb_init(&s, buf, cap);
	gsb_printf(&s, "{\"ok\":true,\"enabled\":%s,\"auto_detected\":%s,\"auto_base_node_id\":",
		   eff_enabled ? "true" : "false",
		   auto_detected ? "true" : "false");
	gsb_json_str(&s, auto_base_id);
	gsb_puts(&s, ",\"base_node_id\":");
	gsb_json_str(&s, base_id);
	gsb_puts(&s, ",\"base_ip\":");
	gsb_json_str(&s, ip_s);
	gsb_printf(&s, ",\"rtcm3_port\":%u,\"rtcm3_endpoint\":", (unsigned)port);
	gsb_json_str(&s, ep_s);
	if (base_has_gps && geo_coord_valid(base_lat, base_lon))
		gsb_printf(&s, ",\"base_lat\":%.6f,\"base_lon\":%.6f", base_lat, base_lon);
	gsb_puts(&s, ",\"nodes\":[");

	/* Emit self + all online paired peers with role & baseline_m */
	int emitted = 0;

	/* Self */
	{
		int is_base = (strcmp(c->node_id, base_id) == 0);
		char sip[20] = "";

		if (c->own_ip)
			mesh_format_ipv4(c->own_ip, sip, sizeof(sip));
		gsb_puts(&s, "{\"node_id\":");
		gsb_json_str(&s, c->node_id);
		gsb_puts(&s, ",\"ip\":");
		gsb_json_str(&s, sip);
		gsb_printf(&s, ",\"rtk_role\":\"%s\",\"rtk_base_active\":%s,\"has_gps\":%s",
			   is_base ? "rtk_base" : "rtk_msm7",
			   c->rtk_base_active ? "true" : "false",
			   c->has_gps ? "true" : "false");
		if (!is_base && base_has_gps && c->has_gps &&
		    geo_coord_valid(base_lat, base_lon) && geo_coord_valid(c->lat, c->lon)) {
			gsb_printf(&s, ",\"baseline_m\":%.2f",
				   geo_dist_m(base_lat, base_lon, c->lat, c->lon));
		} else if (is_base) {
			gsb_puts(&s, ",\"baseline_m\":0.00");
		} else {
			gsb_puts(&s, ",\"baseline_m\":null");
		}
		gsb_puts(&s, "}");
		emitted++;
	}

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &c->peers[i];

		if (!p->in_use || !p->paired || !p->online)
			continue;
		int is_base = (strcmp(p->node_id, base_id) == 0);
		char pip[20] = "";

		if (p->ip)
			mesh_format_ipv4(p->ip, pip, sizeof(pip));
		if (emitted++ > 0)
			gsb_puts(&s, ",");
		gsb_puts(&s, "{\"node_id\":");
		gsb_json_str(&s, p->node_id);
		gsb_puts(&s, ",\"ip\":");
		gsb_json_str(&s, pip);
		gsb_printf(&s, ",\"rtk_role\":\"%s\",\"rtk_base_active\":%s,\"has_gps\":%s",
			   is_base ? "rtk_base" : "rtk_msm7",
			   p->rtk_base_active ? "true" : "false",
			   p->has_gps ? "true" : "false");
		if (!is_base && base_has_gps && p->has_gps &&
		    geo_coord_valid(base_lat, base_lon) && geo_coord_valid(p->lat, p->lon)) {
			gsb_printf(&s, ",\"baseline_m\":%.2f",
				   geo_dist_m(base_lat, base_lon, p->lat, p->lon));
		} else if (is_base) {
			gsb_puts(&s, ",\"baseline_m\":0.00");
		} else {
			gsb_puts(&s, ",\"baseline_m\":null");
		}
		gsb_puts(&s, "}");
	}

	gsb_puts(&s, "]}\n");
	if (s.trunc)
		return -1;
	return (int)s.len;
}

/* ---- Deterministic Follower-First Rolling Fleet OTA Sequence --------------------------------- */

struct ota_node {
	char node_id[MESH_NODE_ID_MAX];
	char perm_host[MESH_HOST_MAX];
	char active_svc[MESH_ROLE_MAX];
	uint32_t ip;
	uint16_t http_port;
	int is_leader;
};

int mesh_geoloc_format_ota_json(const struct mesh_cluster *c, char *buf, size_t cap)
{
	if (!c || !buf || cap < 128)
		return -1;

	struct ota_node list[MESH_MAX_PEERS + 1];
	int n = 0;

	/* Collect self */
	memset(&list[n], 0, sizeof(list[n]));
	snprintf(list[n].node_id, sizeof(list[n].node_id), "%s", c->node_id);
	snprintf(list[n].perm_host, sizeof(list[n].perm_host), "%s", c->perm_host);
	snprintf(list[n].active_svc, sizeof(list[n].active_svc), "%s", c->active_svc);
	list[n].ip = c->own_ip;
	list[n].http_port = c->hub_port;
	list[n].is_leader = (c->is_leader || strcmp(c->node_id, c->leader_id) == 0) ? 1 : 0;
	n++;

	/* Collect online paired peers */
	for (int i = 0; i < MESH_MAX_PEERS && n < MESH_MAX_PEERS + 1; i++) {
		const struct mesh_peer *p = &c->peers[i];

		if (!p->in_use || !p->paired || !p->online)
			continue;
		memset(&list[n], 0, sizeof(list[n]));
		snprintf(list[n].node_id, sizeof(list[n].node_id), "%s", p->node_id);
		snprintf(list[n].perm_host, sizeof(list[n].perm_host), "%s", p->perm_host);
		snprintf(list[n].active_svc, sizeof(list[n].active_svc), "%s", p->active_svc);
		list[n].ip = p->ip;
		list[n].http_port = p->http_port;
		list[n].is_leader = (strcmp(p->node_id, c->leader_id) == 0) ? 1 : 0;
		n++;
	}

	/* Deterministic sort: followers first (is_leader == 0), then node_id ascending; leader strictly last */
	for (int i = 0; i < n; i++) {
		for (int j = i + 1; j < n; j++) {
			int swap = 0;

			if (list[j].is_leader != list[i].is_leader)
				swap = (list[j].is_leader < list[i].is_leader);
			else
				swap = (strcmp(list[j].node_id, list[i].node_id) < 0);
			if (swap) {
				struct ota_node tmp = list[i];

				list[i] = list[j];
				list[j] = tmp;
			}
		}
	}

	struct gsb s;

	gsb_init(&s, buf, cap);
	gsb_puts(&s, "{\"ok\":true,\"leader_last\":true,\"leader_id\":");
	gsb_json_str(&s, c->leader_id);
	gsb_printf(&s, ",\"cluster_size\":%d,\"order\":[", n);
	for (int i = 0; i < n; i++) {
		char ip_s[20] = "";

		if (list[i].ip)
			mesh_format_ipv4(list[i].ip, ip_s, sizeof(ip_s));
		if (i > 0)
			gsb_puts(&s, ",");
		gsb_printf(&s, "{\"step\":%d,\"node_id\":", i + 1);
		gsb_json_str(&s, list[i].node_id);
		gsb_puts(&s, ",\"ip\":");
		gsb_json_str(&s, ip_s);
		gsb_printf(&s, ",\"http_port\":%u,\"perm_host\":", (unsigned)list[i].http_port);
		gsb_json_str(&s, list[i].perm_host);
		gsb_printf(&s, ",\"is_leader\":%s,\"role\":", list[i].is_leader ? "true" : "false");
		gsb_json_str(&s, list[i].active_svc);
		gsb_puts(&s, "}");
	}
	gsb_puts(&s, "]}\n");
	if (s.trunc)
		return -1;
	return (int)s.len;
}

/* ---- Multi-Device Mesh Micro-Doppler Radar Fusion -------------------------------------------- */

static uint64_t geo_abs_diff_u64(uint64_t a, uint64_t b)
{
	return (a >= b) ? (a - b) : (b - a);
}

static const char *radar_band_name(int band)
{
	if (band == 0)
		return "2.4g";
	if (band == 2)
		return "6g";
	return "5g";
}

static int radar_is_motion_state(const char *st, float score, float thresh)
{
	if (isfinite((double)score) && score >= thresh)
		return 1;
	if (!st || !st[0])
		return 0;
	if (strcasecmp(st, "still") == 0 || strcasecmp(st, "quiet") == 0 ||
	    strcasecmp(st, "idle") == 0 || strcasecmp(st, "off") == 0 ||
	    strcasecmp(st, "stopped") == 0 || strcasecmp(st, "not running") == 0 ||
	    strcasecmp(st, "none") == 0 || strcasecmp(st, "loading") == 0)
		return 0;
	return 1;
}

static int radar_chan_valid_for_band(int band, int ch)
{
	if (band == 0)
		return ch >= 1 && ch <= 14;
	if (band == 1)
		return ch >= 32 && ch <= 177;
	if (band == 2)
		return ch >= 1 && ch <= 233;
	return 0;
}

static int radar_default_chan_for_band(int band)
{
	if (band == 0)
		return 6;
	if (band == 2)
		return 37;
	return 36;
}

int mesh_geoloc_set_radar_mode(struct mesh_geoloc_mgr *g, enum mesh_radar_part_mode mode,
			       int band, int channel)
{
	if (!g)
		return -1;
	if (mode != MESH_RADAR_MODE_DUAL_BAND && mode != MESH_RADAR_MODE_MULTISTATIC)
		return -1;
	int eff_band = g->radar_target_band;

	if (band >= 0) {
		if (band > 2)
			return -1;
		eff_band = band;
	}
	int eff_ch = g->radar_target_channel;

	if (channel > 0) {
		if (!radar_chan_valid_for_band(eff_band, channel))
			return -1;
		eff_ch = channel;
	} else if (!radar_chan_valid_for_band(eff_band, eff_ch)) {
		eff_ch = radar_default_chan_for_band(eff_band);
	}
	g->radar_target_band = eff_band;
	g->radar_target_channel = eff_ch;
	g->radar_mode = mode;
	return 0;
}

int mesh_geoloc_ingest_radar(struct mesh_geoloc_mgr *g, const struct mesh_cluster *c,
			     const struct mesh_radar_obs *obs)
{
	if (!g || !obs || !mesh_node_id_valid(obs->node_id))
		return -1;
	if (obs->band < 0 || obs->band > 2 || obs->channel < 0 || obs->channel > 233)
		return -1;
	if (!isfinite((double)obs->doppler_hz) || !isfinite((double)obs->vel_mps) ||
	    !isfinite((double)obs->score) || !isfinite((double)obs->range_m) ||
	    !isfinite((double)obs->bearing_deg) || !isfinite((double)obs->heading_deg) ||
	    !isfinite((double)obs->aoa_conf))
		return -1;
	if (obs->aoa_conf < 0.0f || obs->aoa_conf > 1.0f)
		return -1;

	struct mesh_radar_obs copy = *obs;

	copy.in_use = 1;
	if (!copy.state[0])
		snprintf(copy.state, sizeof(copy.state), "quiet");
	if (copy.has_pos) {
		if (!geo_coord_valid(copy.lat, copy.lon))
			copy.has_pos = 0;
	}
	if (!copy.has_pos) {
		double lat = 0.0, lon = 0.0;

		if (lookup_node_gps(c, copy.node_id, &lat, &lon) && geo_coord_valid(lat, lon)) {
			copy.has_pos = 1;
			copy.lat = lat;
			copy.lon = lon;
		}
	}

	int slot = -1;
	int free_idx = -1;
	int oldest_idx = 0;
	uint64_t oldest_ms = UINT64_MAX;

	for (int i = 0; i < MESH_PARTITION_MAX; i++) {
		if (g->radar_nodes[i].in_use) {
			if (strcmp(g->radar_nodes[i].node_id, copy.node_id) == 0) {
				slot = i;
				break;
			}
			if (g->radar_nodes[i].ts_ms < oldest_ms) {
				oldest_ms = g->radar_nodes[i].ts_ms;
				oldest_idx = i;
			}
		} else if (free_idx < 0) {
			free_idx = i;
		}
	}

	if (slot < 0)
		slot = (free_idx >= 0) ? free_idx : oldest_idx;
	g->radar_nodes[slot] = copy;
	return slot;
}

int mesh_geoloc_format_radar_json(const struct mesh_geoloc_mgr *g, const struct mesh_cluster *c,
				  uint64_t now_ms, char *buf, size_t cap)
{
	if (!g || !buf || cap < 128)
		return -1;

	/* Collect active observations sorted by node_id using now_ms directly as reference
	 * (prevents clock-domain poisoning by future timestamps) and skip offline/unpaired peers. */
	const struct mesh_radar_obs *list[MESH_PARTITION_MAX];
	int n = 0;

	for (int i = 0; i < MESH_PARTITION_MAX; i++) {
		const struct mesh_radar_obs *ro = &g->radar_nodes[i];

		if (!ro->in_use)
			continue;
		if (now_ms > ro->ts_ms && (now_ms - ro->ts_ms) > MESH_RADAR_STALE_MS)
			continue;
		if (ro->ts_ms > now_ms && (ro->ts_ms - now_ms) > MESH_RADAR_STALE_MS)
			continue;
		if (c && strcmp(ro->node_id, c->node_id) != 0) {
			int peer_offline = 0;

			for (int p = 0; p < MESH_MAX_PEERS; p++) {
				if (c->peers[p].in_use &&
				    strcmp(c->peers[p].node_id, ro->node_id) == 0) {
					if (!c->peers[p].paired || !c->peers[p].online)
						peer_offline = 1;
					break;
				}
			}
			if (peer_offline)
				continue;
		}
		list[n++] = ro;
	}

	for (int i = 0; i < n; i++) {
		for (int j = i + 1; j < n; j++) {
			if (strcmp(list[j]->node_id, list[i]->node_id) < 0) {
				const struct mesh_radar_obs *tmp = list[i];

				list[i] = list[j];
				list[j] = tmp;
			}
		}
	}

	float thresh = g->radar_motion_thresh > 0.0f ? g->radar_motion_thresh : MESH_RADAR_MOTION_THRESH;
	int is_mot[MESH_PARTITION_MAX];
	int bands_mask = 0;
	float peak_score = 0.0f;
	float peak_vel = 0.0f;

	for (int i = 0; i < n; i++) {
		is_mot[i] = radar_is_motion_state(list[i]->state, list[i]->score, thresh);
		if (list[i]->band >= 0 && list[i]->band <= 2)
			bands_mask |= (1 << list[i]->band);
		if (list[i]->score > peak_score)
			peak_score = list[i]->score;
		float av = (float)fabs((double)list[i]->vel_mps);

		if (av > peak_vel)
			peak_vel = av;
	}

	/* Cross-node motion correlation within 2.5 s window */
	int best_corr = 0;
	int best_anchor = -1;

	for (int i = 0; i < n; i++) {
		if (!is_mot[i])
			continue;
		int cnt = 0;

		for (int j = 0; j < n; j++) {
			if (!is_mot[j])
				continue;
			if (geo_abs_diff_u64(list[i]->ts_ms, list[j]->ts_ms) <= MESH_RADAR_CORR_WIN_MS)
				cnt++;
		}
		if (cnt > best_corr) {
			best_corr = cnt;
			best_anchor = i;
		}
	}

	int correlated = (best_corr >= 2) ? 1 : 0;

	if (correlated && best_anchor >= 0) {
		peak_score = 0.0f;
		peak_vel = 0.0f;
		for (int j = 0; j < n; j++) {
			if (!is_mot[j])
				continue;
			if (geo_abs_diff_u64(list[best_anchor]->ts_ms, list[j]->ts_ms) <= MESH_RADAR_CORR_WIN_MS) {
				if (list[j]->score > peak_score)
					peak_score = list[j]->score;
				float av = (float)fabs((double)list[j]->vel_mps);

				if (av > peak_vel)
					peak_vel = av;
			}
		}
	}

	/* Multistatic 2+ node AoA triangulation */
	struct mesh_aoa_obs aobs[MESH_GEOLOC_MAX_NODES];
	int n_aoa = 0;

	for (int i = 0; i < n && n_aoa < MESH_GEOLOC_MAX_NODES; i++) {
		const struct mesh_radar_obs *ro = list[i];

		if (!ro->aoa_valid || ro->aoa_conf <= 0.0f)
			continue;
		double lat = ro->lat, lon = ro->lon;
		int have_gps = ro->has_pos && geo_coord_valid(lat, lon);

		if (!have_gps && lookup_node_gps(c, ro->node_id, &lat, &lon) && geo_coord_valid(lat, lon))
			have_gps = 1;
		if (!have_gps)
			continue;
		memset(&aobs[n_aoa], 0, sizeof(aobs[n_aoa]));
		snprintf(aobs[n_aoa].node_id, sizeof(aobs[n_aoa].node_id), "%s", ro->node_id);
		aobs[n_aoa].lat = lat;
		aobs[n_aoa].lon = lon;
		aobs[n_aoa].bearing_deg = (double)ro->bearing_deg;
		aobs[n_aoa].heading_deg = (double)ro->heading_deg;
		aobs[n_aoa].coherence = ro->aoa_conf;
		aobs[n_aoa].mirror_ambiguous = ro->mirror_ambiguous ? 1 : 0;
		aobs[n_aoa].ts_ms = ro->ts_ms;
		n_aoa++;
	}

	struct mesh_geoloc_fix target_fix;

	memset(&target_fix, 0, sizeof(target_fix));
	if (n_aoa >= 2) {
		if (mesh_geoloc_solve_aoa(aobs, n_aoa, &target_fix) != 0)
			memset(&target_fix, 0, sizeof(target_fix));
	}

	struct gsb s;

	gsb_init(&s, buf, cap);
	gsb_printf(&s, "{\"ok\":true,\"mode\":\"%s\",\"target_band\":%d,\"target_channel\":%d,"
		   "\"correlated_motion\":%s,\"corroborating_nodes\":%d,"
		   "\"peak_score\":%.1f,\"peak_vel_mps\":%.3f,\"bands_active\":[",
		   g->radar_mode == MESH_RADAR_MODE_MULTISTATIC ? "multistatic" : "dual_band",
		   g->radar_target_band, g->radar_target_channel,
		   correlated ? "true" : "false",
		   correlated ? best_corr : 0,
		   (double)peak_score, (double)peak_vel);

	int b_emitted = 0;

	if (bands_mask & (1 << 0)) {
		gsb_puts(&s, "\"2.4g\"");
		b_emitted++;
	}
	if (bands_mask & (1 << 1)) {
		if (b_emitted++)
			gsb_puts(&s, ",");
		gsb_puts(&s, "\"5g\"");
	}
	if (bands_mask & (1 << 2)) {
		if (b_emitted++)
			gsb_puts(&s, ",");
		gsb_puts(&s, "\"6g\"");
	}

	gsb_puts(&s, "],\"target\":");
	fmt_fix(&s, target_fix.valid ? &target_fix : NULL);
	gsb_puts(&s, ",\"nodes\":[");

	for (int i = 0; i < n; i++) {
		const struct mesh_radar_obs *ro = list[i];

		if (i > 0)
			gsb_puts(&s, ",");
		gsb_puts(&s, "{\"node_id\":");
		gsb_json_str(&s, ro->node_id);
		gsb_printf(&s, ",\"band\":%d,\"band_name\":\"%s\",\"channel\":%d,\"state\":",
			   ro->band, radar_band_name(ro->band), ro->channel);
		gsb_json_str(&s, ro->state);
		gsb_printf(&s, ",\"active_motion\":%s,\"doppler_hz\":%.2f,\"vel_mps\":%.3f,"
			   "\"score\":%.1f,\"range_m\":%.2f,\"aoa_valid\":%s,"
			   "\"bearing_deg\":%.1f,\"aoa_conf\":%.3f,\"ts_ms\":%llu}",
			   is_mot[i] ? "true" : "false",
			   (double)ro->doppler_hz, (double)ro->vel_mps,
			   (double)ro->score, (double)ro->range_m,
			   ro->aoa_valid ? "true" : "false",
			   (double)ro->bearing_deg, (double)ro->aoa_conf,
			   (unsigned long long)ro->ts_ms);
	}
	gsb_puts(&s, "]}\n");
	if (s.trunc)
		return -1;
	return (int)s.len;
}
