// SPDX-License-Identifier: MIT
/*
 * Single-Radio "Patrol Mode" Mission Scheduler with Sticky Dwell (T1-08).
 *
 * - Runs completely inside w1700k-hubd's poll() loop (zero extra daemon, <0.5% CPU)
 * - Enforces strict allowlist of radio-owning services (NEVER tx!) and bounded dwell/sticky caps
 * - Built-in profiles (counter-uas, ism-audit, full-sweep) + optional /etc/w1700k/missions.json
 * - Gracefully skips uninstalled services (PKG-01 selective profiles compatible)
 * - Sticky dwell extends active slot up to sticky_max_s while targets/alerts persist
 * - Bounded 64-event timeline ring in RAM (zero NAND writes)
 */
#ifndef W1700K_HUB_PATROL_H
#define W1700K_HUB_PATROL_H

#include <stddef.h>
#include <stdint.h>

#define PATROL_DEFAULT_MISSIONS_FILE "/etc/w1700k/missions.json"
#define PATROL_MAX_MISSIONS 16
#define PATROL_MAX_SLOTS 16
#define PATROL_TIMELINE_MAX 64
#define PATROL_POLL_MS 500u
#define PATROL_MIN_DWELL_S 5
#define PATROL_MAX_DWELL_S 3600
#define PATROL_MIN_STICKY_MAX_S 0
#define PATROL_MAX_STICKY_MAX_S 600
#define PATROL_DEFAULT_STICKY_MAX_S 60
#define PATROL_MIN_STICKY_IDLE_S 1
#define PATROL_MAX_STICKY_IDLE_S 60
#define PATROL_DEFAULT_STICKY_IDLE_S 10
#define PATROL_MAX_PLAN_STEPS 3

enum patrol_state {
	PATROL_IDLE = 0,
	PATROL_TRANSITIONING = 1,
	PATROL_ACTIVE = 2
};

enum patrol_reason {
	PATROL_REASON_SCHEDULED = 0,
	PATROL_REASON_STICKY_EXTEND = 1,
	PATROL_REASON_STICKY_RELEASE = 2,
	PATROL_REASON_MANUAL_STOP = 3,
	PATROL_REASON_SKIP_MISSING = 4,
	PATROL_REASON_ERROR = 5
};

struct patrol_slot {
	char service[16];
	char companion[16];
	int dwell_s;
	int sticky_max_s;
	int sticky_idle_s;
};

struct patrol_mission {
	char id[36];
	char name[64];
	char description[160];
	struct patrol_slot slots[PATROL_MAX_SLOTS];
	int slot_count;
};

struct patrol_event {
	uint64_t seq;
	uint64_t ts_unix_s;
	uint64_t ts_mono_ms;
	int slot_idx;
	char service[16];
	enum patrol_reason reason;
	char detail[96];
};

struct patrol_sticky_tracker {
	int initialized;
	uint64_t prev_packets;
	uint64_t prev_alerts;
	uint64_t prev_frames;
	int64_t prev_devices_confirmed;
};

struct patrol_plan_step {
	char service[16];
	char cmd[8];		/* "start" or "stop" */
	int is_primary;
};

struct patrol_step_plan {
	struct patrol_plan_step steps[PATROL_MAX_PLAN_STEPS];
	int count;
	int cur;
};

typedef int (*patrol_installed_fn)(const char *service_id, void *ctx);

struct patrol_mgr {
	patrol_installed_fn is_installed;
	void *cb_ctx;

	struct patrol_mission missions[PATROL_MAX_MISSIONS];
	int mission_count;

	enum patrol_state state;
	struct patrol_mission active_mission;
	int slot_idx;
	uint32_t cycle;
	char active_radio_svc[16];	/* last radio service started by patrol */

	uint64_t slot_start_ms;
	uint64_t base_deadline_ms;
	uint64_t hard_deadline_ms;
	uint64_t cur_deadline_ms;
	uint64_t last_poll_ms;
	uint64_t last_contact_ms;
	int sticky_active;
	uint64_t sticky_extended_ms;
	char sticky_detail[96];
	struct patrol_sticky_tracker tracker;

	int consecutive_errors;
	struct patrol_step_plan plan;

	/* Bounded 64-entry timeline ring */
	struct patrol_event events[PATROL_TIMELINE_MAX];
	int event_head;
	int event_count;
	uint64_t event_seq;
};

/* Allowlist & naming helpers */
int patrol_service_allowed(const char *svc);
int patrol_companion_allowed(const char *primary, const char *companion);
int patrol_mission_id_valid(const char *id);
const char *patrol_reason_name(enum patrol_reason r);
const char *patrol_state_name(enum patrol_state st);

/* Lifecycle & config loading */
void patrol_init(struct patrol_mgr *pm, patrol_installed_fn installed_cb, void *cb_ctx);
int patrol_load_missions_json(struct patrol_mgr *pm, const char *json);
int patrol_load_missions_file(struct patrol_mgr *pm, const char *path);

/* Parse custom mission payload ({"slots":[...], "name":"..."}) from POST /api/patrol/start */
int patrol_parse_custom_json(const char *json, struct patrol_mission *out, char *err, size_t err_cap);

/* Start / stop / next controls.
 * On success (return 0), `plan` holds 0..3 async script steps to execute via Hub's action runner. */
int patrol_start_mission(struct patrol_mgr *pm, const char *mission_id, uint64_t now_ms,
			 struct patrol_step_plan *plan, char *err, size_t err_cap);
int patrol_start_custom(struct patrol_mgr *pm, const struct patrol_mission *mission, uint64_t now_ms,
			struct patrol_step_plan *plan, char *err, size_t err_cap);
int patrol_stop(struct patrol_mgr *pm, uint64_t now_ms, enum patrol_reason reason, const char *detail);
int patrol_next(struct patrol_mgr *pm, uint64_t now_ms, struct patrol_step_plan *plan,
		char *err, size_t err_cap);

/* Transition completion callback. Returns 1 if `retry_plan` has steps to execute (after primary error). */
int patrol_on_transition_done(struct patrol_mgr *pm, uint64_t now_ms, int primary_ok,
			      const char *err_msg, struct patrol_step_plan *retry_plan);

/* Sticky dwell contact detector (pure function, directly unit-tested). */
int patrol_detect_contact(const char *service, const char *primary_json, const char *companion_json,
			  struct patrol_sticky_tracker *tr, char *detail, size_t detail_cap);

/* Returns 1 when main.c should read status.json files and call patrol_tick() with them. */
int patrol_needs_status_poll(const struct patrol_mgr *pm, uint64_t now_ms);

/* Advance patrol timer & sticky dwell state machine.
 * Pass primary_json / companion_json when polled (or NULL if unavailable / not due).
 * Returns 1 if `next_plan` has script steps to execute for a slot rotation, 0 otherwise. */
int patrol_tick(struct patrol_mgr *pm, uint64_t now_ms,
		const char *primary_json, const char *companion_json,
		struct patrol_step_plan *next_plan);

/* Record a timeline event explicitly (e.g., companion script warning). */
void patrol_record_event(struct patrol_mgr *pm, uint64_t now_ms, int slot_idx,
			 const char *service, enum patrol_reason reason, const char *detail);

/* Build GET /api/patrol JSON payload. Returns byte length, or 0 on overflow. */
size_t patrol_build_json(const struct patrol_mgr *pm, uint64_t now_ms, char *buf, size_t cap);

#endif /* W1700K_HUB_PATROL_H */
