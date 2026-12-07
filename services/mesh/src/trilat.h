// SPDX-License-Identifier: MIT
/*
 * Multi-node 2D RSSI trilateration solver (T3-02).
 *
 * Uses local ENU tangent-plane projection, anchor geometry collinearity /
 * degeneracy rejection, linearized least-squares initialization, and damped
 * Gauss-Newton (Levenberg-Marquardt) refinement on log-distance path loss.
 */
#ifndef W1700K_MESH_TRILAT_H
#define W1700K_MESH_TRILAT_H

#include <stddef.h>

#define MESH_TRILAT_MAX_NODES 16
#define MESH_TRILAT_DEFAULT_P0_DBM (-40.0f)
#define MESH_TRILAT_DEFAULT_N 2.0f

struct mesh_rssi_obs {
	double lat;		/* WGS84 degrees [-90, 90] */
	double lon;		/* WGS84 degrees [-180, 180] */
	float rssi_dbm;		/* Measured RSSI in dBm (typically -120..0) */
	float ref_rssi_1m;	/* Reference RSSI at 1 m (0 -> default -40 dBm) */
	float path_loss_n;	/* Path-loss exponent (<= 0 -> default 2.0) */
};

struct mesh_trilat_fix {
	int valid;
	double lat;
	double lon;
	double err_m;
	int nodes_used;
};

/* Solve 2D position from n >= 3 RSSI observations.
 * Returns 0 on valid fix (out->valid == 1), -1 on insufficient/degenerate/invalid input. */
int mesh_trilat_solve(const struct mesh_rssi_obs *obs, int n,
		      struct mesh_trilat_fix *out);

/* Utility: approximate surface distance in meters between two WGS84 coordinates. */
double mesh_trilat_dist_m(double lat1, double lon1, double lat2, double lon2);

#endif /* W1700K_MESH_TRILAT_H */
