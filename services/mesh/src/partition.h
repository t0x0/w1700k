// SPDX-License-Identifier: MIT
/*
 * Deterministic same-role RF spectrum / sub-band partition planner (T3-02).
 *
 * When 2+ online paired mesh units share a partitionable role/service
 * ("esb", "spectrum", "sniffer", "sigwatch", "droneid"), computes non-blind,
 * overlap-guarded sub-band assignments deterministically sorted by node_id.
 * Single-node deployments always preserve exact legacy full-band defaults.
 */
#ifndef W1700K_MESH_PARTITION_H
#define W1700K_MESH_PARTITION_H

#include "mesh.h"

#define MESH_PARTITION_MAX (MESH_MAX_PEERS + 1)

/* Band bitmask flags */
#define MESH_BAND_2G4 (1 << 0)
#define MESH_BAND_5G  (1 << 1)
#define MESH_BAND_6G  (1 << 2)

struct mesh_band_partition {
	char node_id[MESH_NODE_ID_MAX];
	char role[MESH_ROLE_MAX];
	uint8_t slot_index;
	uint8_t slot_count;
	char band_mode[24];
	char label[48];
	int band_mask;
	int band_id;		/* -1 = multi/all, 0 = 2.4G, 1 = 5/5.8G, 2 = 6G */
	int freq_start_mhz;
	int freq_end_mhz;
	int lo_mhz;
	int filter_mhz;		/* 40/80/160/320 for ESB, 0 if N/A */
	int chan_start;		/* 0..125 for ESB, -1 if N/A */
	int chan_end;		/* 0..125 for ESB, -1 if N/A */
	int overlap_mhz;
};

struct mesh_partition_plan {
	int enabled;
	char role_filter[MESH_ROLE_MAX];
	int count;
	struct mesh_band_partition items[MESH_PARTITION_MAX];
};

/* Map active_svc / assigned_role to a canonical partitionable role name
 * ("esb", "spectrum", "sniffer", "sigwatch", "droneid") or return 0 if not partitionable. */
int mesh_partition_canonical_role(const char *active_svc, const char *assigned_role,
				  char *out, size_t cap);

/* Compute the deterministic partition plan across self + all online paired peers. */
int mesh_partition_compute(const struct mesh_cluster *c, int enabled,
			   const char *role_filter,
			   struct mesh_partition_plan *out);

/* Look up a specific node's partition entry inside a computed plan (or NULL). */
const struct mesh_band_partition *mesh_partition_find_node(const struct mesh_partition_plan *plan,
							   const char *node_id);

/* Serialize plan.items as a JSON array "[...]" (for embedding in state.json). */
int mesh_partition_format_array_json(const struct mesh_partition_plan *plan,
				     char *buf, size_t cap);

/* Serialize full plan object {"ok":true,"enabled":...,"partitions":[...]} (for GET /api/plan). */
int mesh_partition_format_json(const struct mesh_partition_plan *plan,
			       char *buf, size_t cap);

#endif /* W1700K_MESH_PARTITION_H */
