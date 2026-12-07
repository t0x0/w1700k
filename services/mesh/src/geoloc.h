// SPDX-License-Identifier: MIT
/*
 * Multi-Unit Precision Geolocation, RTK Base->Rover Coordination &
 * Follower-First Rolling Fleet OTA Planner (T3-03).
 *
 * - Coherent 2-ch AoA cross-bearing triangulation with automatic 2^N
 *   front/back 180-degree mirror ambiguity resolution (zero libm bloat).
 * - Fused geolocation track store combining TDOA > AoA > RSSI tiers.
 * - Multi-node RTK Base->Rover (:57020 RTCM3) baseline coordination.
 * - Deterministic follower-first rolling OTA upgrade sequence.
 */
#ifndef W1700K_MESH_GEOLOC_H
#define W1700K_MESH_GEOLOC_H

#include "mesh.h"
#include "federate.h"
#include "tdoa.h"

#define MESH_GEOLOC_MAX_NODES    8
#define MESH_GEOLOC_TRACKS_MAX   32
#define MESH_RTK_PORT_DEFAULT    57020u

struct mesh_aoa_obs {
	char node_id[MESH_NODE_ID_MAX];
	double lat;
	double lon;
	double bearing_deg;	/* angle relative to boresight ([-90,90] if mirror_ambiguous, else [0,360)) */
	double heading_deg;	/* node boresight compass heading in degrees (0=N, 90=E) */
	float coherence;	/* 0..1 coherence weight */
	int mirror_ambiguous;	/* 1 for 2-antenna ULA front/back mirror ambiguity */
	uint64_t ts_ms;
};

struct mesh_geoloc_fix {
	int valid;
	char method[12];	/* "tdoa", "aoa", "rssi" */
	double lat;
	double lon;
	double err_m;
	double gdop;
	int nodes_used;
	uint32_t mirror_mask;	/* bitmask of flipped hypotheses in AoA solution */
};

struct mesh_geoloc_track {
	int in_use;
	char category[16];
	char key[48];
	char label[48];
	uint64_t last_seen_ms;

	int aoa_count;
	struct mesh_aoa_obs aoa_obs[MESH_GEOLOC_MAX_NODES];
	struct mesh_geoloc_fix aoa_fix;
	struct mesh_geoloc_fix tdoa_fix;
};

struct mesh_geoloc_mgr {
	struct mesh_geoloc_track tracks[MESH_GEOLOC_TRACKS_MAX];

	/* RTK Base -> Rover coordination */
	int rtk_enabled;
	int rtk_explicit;	/* 1 if operator explicitly set POST /api/rtk override */
	char rtk_base_node_id[MESH_NODE_ID_MAX];
	uint16_t rtk_port;
};

void mesh_geoloc_init(struct mesh_geoloc_mgr *g);

/* Solve 2D cross-bearing triangulation across n >= 2 AoA observations,
 * evaluating all 2^N 180-deg mirror hypotheses and rejecting near-parallel (<8 deg)
 * or behind-range intersections. Returns 0 on valid fix, -1 on degenerate/invalid input. */
int mesh_geoloc_solve_aoa(const struct mesh_aoa_obs *obs, int n,
			  struct mesh_geoloc_fix *out);

/* Validate a single AoA observation (category, key, node_id, finite ranges, GPS availability)
 * without mutating manager state. Returns 0 if valid, -1 otherwise. */
int mesh_geoloc_validate_aoa(const struct mesh_cluster *c, const char *category,
			     const char *key, const struct mesh_aoa_obs *obs);

/* Ingest a single AoA observation for (category, key) and re-solve cross-bearing fix.
 * Returns track slot >= 0 on success, -1 on invalid input. */
int mesh_geoloc_ingest_aoa(struct mesh_geoloc_mgr *g, const struct mesh_cluster *c,
			   const char *category, const char *key, const char *label,
			   const struct mesh_aoa_obs *obs);

/* Record a solved TDOA fix on track (category, key). Returns track slot >= 0 or -1. */
int mesh_geoloc_store_tdoa(struct mesh_geoloc_mgr *g, const char *category,
			   const char *key, const char *label,
			   const struct mesh_tdoa_fix *tfix, uint64_t ts_ms);

/* Look up highest-tier valid fix (tdoa > aoa) for (category, key). Returns 1 if found, 0 if none. */
int mesh_geoloc_best_fix(const struct mesh_geoloc_mgr *g, const char *category,
			 const char *key, struct mesh_geoloc_fix *out);

/* Configure RTK Base node. Returns 0 on success, -1 if node_id invalid/not in cluster. */
int mesh_geoloc_set_rtk(struct mesh_geoloc_mgr *g, const struct mesh_cluster *c,
			const char *base_node_id, int enabled);

/* Detect any active RTK base node in the cluster (self or online paired peer with rtk_base_active).
 * Picks deterministically by lowest node_id. Returns 1 if found, 0 otherwise. */
int mesh_geoloc_find_auto_rtk_base(const struct mesh_cluster *c,
				   char *base_id_out, size_t cap, uint32_t *ip_out);

/* JSON serializers */
int mesh_geoloc_format_json(const struct mesh_geoloc_mgr *g, const struct mesh_federate *fed,
			    char *buf, size_t cap);
int mesh_geoloc_format_rtk_json(const struct mesh_geoloc_mgr *g, const struct mesh_cluster *c,
				char *buf, size_t cap);
int mesh_geoloc_format_ota_json(const struct mesh_cluster *c, char *buf, size_t cap);

#endif /* W1700K_MESH_GEOLOC_H */
