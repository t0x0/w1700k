// SPDX-License-Identifier: MIT
/*
 * Sentry -> Tracker Cue-and-Track & Thermal / Disconnect Failover Engine (T3-02).
 */
#ifndef W1700K_MESH_COORD_H
#define W1700K_MESH_COORD_H

#include "mesh.h"

#define MESH_CUES_MAX            16
#define MESH_FAILOVER_MAX        16
#define MESH_THERMAL_LIMIT_DEF   85
#define MESH_HEALTHY_LIMIT_DEF   75
#define MESH_THERMAL_SUSTAIN_DEF 5000u

struct mesh_cue_req {
	char kind[16];		/* "fpv", "droneid", "elrs", "esb", "sniffer", "spectrum" */
	int band;		/* 0 = 2.4G, 1 = 5/5.8G, 2 = 6G */
	int freq_mhz;
	int bw_mhz;
	float rssi_dbm;
	char sentry_id[MESH_NODE_ID_MAX];
};

struct mesh_cue_record {
	uint32_t id;
	char kind[16];
	int band;
	int freq_mhz;
	int bw_mhz;
	float rssi_dbm;
	char sentry_id[MESH_NODE_ID_MAX];
	char tracker_id[MESH_NODE_ID_MAX];
	char status[20];	/* "dispatched", "local", "no_tracker" */
	uint64_t ts_ms;
};

struct mesh_failover_event {
	uint32_t id;
	char reason[16];	/* "thermal" or "disconnect" */
	char from_node[MESH_NODE_ID_MAX];
	char to_node[MESH_NODE_ID_MAX];
	char role[MESH_ROLE_MAX];
	int temp_c;
	char status[20];	/* "recommended" or "executed" */
	uint64_t ts_ms;
};

struct mesh_coord_policy {
	int auto_partition;
	int auto_failover;
	int thermal_limit_c;
	int healthy_limit_c;
	uint32_t thermal_sustain_ms;
};

struct mesh_node_health {
	char node_id[MESH_NODE_ID_MAX];
	int was_online;
	char last_role[MESH_ROLE_MAX];
	uint64_t overheat_since_ms;
	int failover_emitted;
};

struct mesh_coord {
	struct mesh_coord_policy policy;

	uint32_t next_cue_id;
	struct mesh_cue_record cues[MESH_CUES_MAX];
	int cue_head;
	int cue_count;

	uint32_t next_fo_id;
	struct mesh_failover_event failovers[MESH_FAILOVER_MAX];
	int fo_head;
	int fo_count;

	struct mesh_node_health health[MESH_MAX_PEERS + 1];
	int health_count;
};

void mesh_coord_init(struct mesh_coord *co);

int mesh_coord_cue_kind_valid(const char *kind);
int mesh_coord_role_priority(const char *role);

/* Select best idle/standby tracker node (excluding sentry_id & overheated nodes)
 * and record cue assignment.
 * Returns 0 on target selected (tracker_id_out populated), -1 on invalid req or no healthy tracker. */
int mesh_coord_dispatch_cue(struct mesh_coord *co, const struct mesh_cluster *c,
			    const struct mesh_cue_req *req, uint64_t now_ms,
			    char tracker_id_out[MESH_NODE_ID_MAX],
			    struct mesh_cue_record *rec_out);

/* Evaluate thermal (> thermal_limit_c sustained) & disconnect failover conditions across cluster.
 * Returns number of newly emitted failover events (0..N).
 * If out_events != NULL and max_out > 0, fills newly emitted events so caller can execute migrations
 * when co->policy.auto_failover is enabled. */
int mesh_coord_eval_failover(struct mesh_coord *co, const struct mesh_cluster *c,
			     uint64_t now_ms,
			     struct mesh_failover_event *out_events, int max_out);

/* JSON serializers */
int mesh_coord_format_policy_json(const struct mesh_coord_policy *pol, char *buf, size_t cap);
int mesh_coord_format_cues_array_json(const struct mesh_coord *co, char *buf, size_t cap);
int mesh_coord_format_failovers_array_json(const struct mesh_coord *co, char *buf, size_t cap);

#endif /* W1700K_MESH_COORD_H */
