// SPDX-License-Identifier: MIT
/*
 * Sentry -> Tracker Cue-and-Track & Thermal / Disconnect Failover Engine (T3-02).
 */
#include "coord.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

struct csb {
	char *buf;
	size_t cap;
	size_t len;
	int trunc;
};

static void csb_init(struct csb *s, char *buf, size_t cap)
{
	s->buf = buf;
	s->cap = cap;
	s->len = 0;
	s->trunc = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void csb_printf(struct csb *s, const char *fmt, ...)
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

void mesh_coord_init(struct mesh_coord *co)
{
	if (!co)
		return;
	memset(co, 0, sizeof(*co));
	co->policy.auto_partition = 1;
	co->policy.auto_failover = 0; /* safe/observable by default */
	co->policy.thermal_limit_c = MESH_THERMAL_LIMIT_DEF;
	co->policy.healthy_limit_c = MESH_HEALTHY_LIMIT_DEF;
	co->policy.thermal_sustain_ms = MESH_THERMAL_SUSTAIN_DEF;
}

int mesh_coord_cue_kind_valid(const char *kind)
{
	if (!kind || !kind[0])
		return 0;
	return strcmp(kind, "fpv") == 0 ||
	       strcmp(kind, "droneid") == 0 ||
	       strcmp(kind, "elrs") == 0 ||
	       strcmp(kind, "esb") == 0 ||
	       strcmp(kind, "sniffer") == 0 ||
	       strcmp(kind, "spectrum") == 0;
}

int mesh_coord_role_priority(const char *role)
{
	if (!role || !role[0] || strcmp(role, "idle") == 0)
		return 0;
	if (strcmp(role, "sniffer") == 0 ||
	    strcmp(role, "sniffer+sigwatch") == 0 ||
	    strcmp(role, "sigwatch") == 0 ||
	    strcmp(role, "droneid") == 0 ||
	    strcmp(role, "esb") == 0)
		return 3;
	if (strcmp(role, "elrs") == 0 || strcmp(role, "fpv") == 0 ||
	    strcmp(role, "esb-video") == 0)
		return 2;
	return 1; /* spectrum, radar, gpsview, sdr */
}

static const char *effective_role(const char *active_svc, const char *assigned_role)
{
	if (active_svc && active_svc[0] && strcmp(active_svc, "idle") != 0)
		return active_svc;
	if (assigned_role && assigned_role[0])
		return assigned_role;
	return "idle";
}

struct cand_node {
	char node_id[MESH_NODE_ID_MAX];
	char role[MESH_ROLE_MAX];
	int has_temp;
	int temp_c;
	int is_self;
};

static int score_tracker_cand(const struct cand_node *n, const char *req_kind,
			      const struct mesh_coord_policy *pol)
{
	/* Never dispatch to an overheated node */
	if (n->has_temp && n->temp_c >= pol->thermal_limit_c)
		return -1;

	int score = 10;
	int rprio = mesh_coord_role_priority(n->role);

	if (strcmp(n->role, "idle") == 0)
		score = 100;
	else if (strcmp(n->role, req_kind) == 0)
		score = 80;
	else if (rprio <= 1)
		score = 40;
	else if (rprio == 2)
		score = 20;

	if (!n->has_temp || n->temp_c < pol->healthy_limit_c)
		score += 15;
	/* Slightly prefer follower over leader when otherwise equal */
	if (!n->is_self)
		score += 5;
	return score;
}

int mesh_coord_dispatch_cue(struct mesh_coord *co, const struct mesh_cluster *c,
			    const struct mesh_cue_req *req, uint64_t now_ms,
			    char tracker_id_out[MESH_NODE_ID_MAX],
			    struct mesh_cue_record *rec_out)
{
	if (!co || !c || !req)
		return -1;
	if (!mesh_coord_cue_kind_valid(req->kind))
		return -1;
	if (req->band < 0 || req->band > 2)
		return -1;
	if (req->freq_mhz < 2000 || req->freq_mhz > 7200)
		return -1;
	if (req->bw_mhz < 1 || req->bw_mhz > 320)
		return -1;
	if (!isfinite((double)req->rssi_dbm) || req->rssi_dbm < -140.0f || req->rssi_dbm > 20.0f)
		return -1;
	if (req->sentry_id[0] && !mesh_node_id_valid(req->sentry_id))
		return -1;

	const char *sentry = req->sentry_id[0] ? req->sentry_id : c->node_id;
	struct cand_node cands[MESH_MAX_PEERS + 1];
	int nc = 0;

	/* Consider self if not sentry */
	if (strcmp(c->node_id, sentry) != 0) {
		memset(&cands[nc], 0, sizeof(cands[nc]));
		snprintf(cands[nc].node_id, sizeof(cands[nc].node_id), "%s", c->node_id);
		snprintf(cands[nc].role, sizeof(cands[nc].role), "%s",
			 effective_role(c->active_svc, c->assigned_role));
		cands[nc].has_temp = c->has_temp;
		cands[nc].temp_c = c->temp_c;
		cands[nc].is_self = 1;
		nc++;
	}

	/* Consider online paired peers excluding sentry */
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &c->peers[i];

		if (!p->in_use || !p->paired || !p->online)
			continue;
		if (strcmp(p->node_id, sentry) == 0)
			continue;
		memset(&cands[nc], 0, sizeof(cands[nc]));
		snprintf(cands[nc].node_id, sizeof(cands[nc].node_id), "%s", p->node_id);
		snprintf(cands[nc].role, sizeof(cands[nc].role), "%s",
			 effective_role(p->active_svc, p->assigned_role));
		cands[nc].has_temp = p->has_temp;
		cands[nc].temp_c = p->temp_c;
		cands[nc].is_self = 0;
		nc++;
	}

	int best_idx = -1;
	int best_score = -1;

	for (int i = 0; i < nc; i++) {
		int sc = score_tracker_cand(&cands[i], req->kind, &co->policy);

		if (sc < 0)
			continue;
		if (best_idx < 0 || sc > best_score ||
		    (sc == best_score && strcmp(cands[i].node_id, cands[best_idx].node_id) < 0)) {
			best_idx = i;
			best_score = sc;
		}
	}

	struct mesh_cue_record rec;

	memset(&rec, 0, sizeof(rec));
	rec.id = ++co->next_cue_id;
	snprintf(rec.kind, sizeof(rec.kind), "%s", req->kind);
	rec.band = req->band;
	rec.freq_mhz = req->freq_mhz;
	rec.bw_mhz = req->bw_mhz;
	rec.rssi_dbm = req->rssi_dbm;
	snprintf(rec.sentry_id, sizeof(rec.sentry_id), "%s", sentry);
	rec.ts_ms = now_ms;

	if (best_idx < 0) {
		snprintf(rec.status, sizeof(rec.status), "no_tracker");
		co->cues[co->cue_head] = rec;
		co->cue_head = (co->cue_head + 1) % MESH_CUES_MAX;
		if (co->cue_count < MESH_CUES_MAX)
			co->cue_count++;
		if (rec_out)
			*rec_out = rec;
		return -1;
	}

	snprintf(rec.tracker_id, sizeof(rec.tracker_id), "%s", cands[best_idx].node_id);
	snprintf(rec.status, sizeof(rec.status), "%s",
		 cands[best_idx].is_self ? "local" : "dispatched");
	co->cues[co->cue_head] = rec;
	co->cue_head = (co->cue_head + 1) % MESH_CUES_MAX;
	if (co->cue_count < MESH_CUES_MAX)
		co->cue_count++;

	if (tracker_id_out)
		snprintf(tracker_id_out, MESH_NODE_ID_MAX, "%s", rec.tracker_id);
	if (rec_out)
		*rec_out = rec;
	return 0;
}

static struct mesh_node_health *find_or_alloc_health(struct mesh_coord *co, const char *node_id)
{
	for (int i = 0; i < co->health_count; i++) {
		if (strcmp(co->health[i].node_id, node_id) == 0)
			return &co->health[i];
	}
	if (co->health_count >= MESH_MAX_PEERS + 1)
		return NULL;
	struct mesh_node_health *h = &co->health[co->health_count++];

	memset(h, 0, sizeof(*h));
	snprintf(h->node_id, sizeof(h->node_id), "%s", node_id);
	return h;
}

static int select_failover_target(const struct mesh_cluster *c,
				  const struct mesh_coord_policy *pol,
				  const char *exclude_id, int min_displace_prio,
				  char out_id[MESH_NODE_ID_MAX])
{
	int best_prio = 999;
	int best_temp = 999;
	char best_id[MESH_NODE_ID_MAX] = "";

	/* Check self */
	if (strcmp(c->node_id, exclude_id) != 0) {
		int healthy = (!c->has_temp || c->temp_c < pol->healthy_limit_c);
		const char *r = effective_role(c->active_svc, c->assigned_role);
		int rp = mesh_coord_role_priority(r);

		if (healthy && rp < min_displace_prio) {
			best_prio = rp;
			best_temp = c->has_temp ? (int)c->temp_c : 40;
			snprintf(best_id, sizeof(best_id), "%s", c->node_id);
		}
	}

	/* Check online paired peers */
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &c->peers[i];

		if (!p->in_use || !p->paired || !p->online)
			continue;
		if (strcmp(p->node_id, exclude_id) == 0)
			continue;
		int healthy = (!p->has_temp || p->temp_c < pol->healthy_limit_c);

		if (!healthy)
			continue;
		const char *r = effective_role(p->active_svc, p->assigned_role);
		int rp = mesh_coord_role_priority(r);

		if (rp >= min_displace_prio)
			continue;
		int t = p->has_temp ? (int)p->temp_c : 40;

		if (!best_id[0] || rp < best_prio ||
		    (rp == best_prio && t < best_temp) ||
		    (rp == best_prio && t == best_temp && strcmp(p->node_id, best_id) < 0)) {
			best_prio = rp;
			best_temp = t;
			snprintf(best_id, sizeof(best_id), "%s", p->node_id);
		}
	}

	if (!best_id[0])
		return -1;
	snprintf(out_id, MESH_NODE_ID_MAX, "%s", best_id);
	return 0;
}

static void record_failover(struct mesh_coord *co, const char *reason,
			    const char *from_node, const char *to_node,
			    const char *role, int temp_c, uint64_t now_ms,
			    struct mesh_failover_event *out_events, int max_out,
			    int *emitted)
{
	struct mesh_failover_event ev;

	memset(&ev, 0, sizeof(ev));
	ev.id = ++co->next_fo_id;
	snprintf(ev.reason, sizeof(ev.reason), "%s", reason);
	snprintf(ev.from_node, sizeof(ev.from_node), "%s", from_node);
	snprintf(ev.to_node, sizeof(ev.to_node), "%s", to_node);
	snprintf(ev.role, sizeof(ev.role), "%s", role);
	ev.temp_c = temp_c;
	snprintf(ev.status, sizeof(ev.status), "%s",
		 co->policy.auto_failover ? "executed" : "recommended");
	ev.ts_ms = now_ms;

	co->failovers[co->fo_head] = ev;
	co->fo_head = (co->fo_head + 1) % MESH_FAILOVER_MAX;
	if (co->fo_count < MESH_FAILOVER_MAX)
		co->fo_count++;
	if (out_events && *emitted < max_out)
		out_events[*emitted] = ev;
	(*emitted)++;
}

static void check_single_node_health(struct mesh_coord *co, const struct mesh_cluster *c,
				     const char *node_id, int online,
				     int has_temp, int temp_c, const char *role,
				     uint64_t now_ms,
				     struct mesh_failover_event *out_events, int max_out,
				     int *emitted)
{
	struct mesh_node_health *h = find_or_alloc_health(co, node_id);

	if (!h)
		return;

	if (online) {
		int rp = mesh_coord_role_priority(role);

		snprintf(h->last_role, sizeof(h->last_role), "%s", role);
		if (!h->was_online) {
			/* Reconnected cleanly: reset disconnect failover latch */
			h->was_online = 1;
			h->failover_emitted = 0;
		}
		if (has_temp && temp_c > co->policy.thermal_limit_c && rp >= 3) {
			if (h->overheat_since_ms == 0)
				h->overheat_since_ms = now_ms;
			uint64_t dur = (now_ms >= h->overheat_since_ms)
				       ? (now_ms - h->overheat_since_ms) : 0;
			if (!h->failover_emitted && dur >= co->policy.thermal_sustain_ms) {
				char target[MESH_NODE_ID_MAX];

				if (select_failover_target(c, &co->policy, node_id, rp, target) == 0) {
					record_failover(co, "thermal", node_id, target,
							role, temp_c, now_ms,
							out_events, max_out, emitted);
					h->failover_emitted = 1;
				}
			}
		} else {
			h->overheat_since_ms = 0;
			if (!has_temp || temp_c < co->policy.healthy_limit_c)
				h->failover_emitted = 0;
		}
	} else {
		/* Offline transition on a previously online high-priority node -> disconnect failover */
		h->overheat_since_ms = 0;
		if (h->was_online && !h->failover_emitted) {
			int rp = mesh_coord_role_priority(h->last_role);

			if (rp >= 3) {
				char target[MESH_NODE_ID_MAX];

				if (select_failover_target(c, &co->policy, node_id, rp, target) == 0) {
					record_failover(co, "disconnect", node_id, target,
							h->last_role, 0, now_ms,
							out_events, max_out, emitted);
					h->failover_emitted = 1;
				}
			}
		}
		h->was_online = 0;
	}
}

int mesh_coord_eval_failover(struct mesh_coord *co, const struct mesh_cluster *c,
			     uint64_t now_ms,
			     struct mesh_failover_event *out_events, int max_out)
{
	if (!co || !c)
		return 0;
	int emitted = 0;

	/* Prune health entries for peers no longer present/paired so slots cannot exhaust */
	for (int i = 0; i < co->health_count; ) {
		int alive = (strcmp(co->health[i].node_id, c->node_id) == 0);

		if (!alive) {
			for (int j = 0; j < MESH_MAX_PEERS; j++) {
				if (c->peers[j].in_use && c->peers[j].paired &&
				    strcmp(c->peers[j].node_id, co->health[i].node_id) == 0) {
					alive = 1;
					break;
				}
			}
		}
		if (!alive) {
			if (i + 1 < co->health_count)
				memmove(&co->health[i], &co->health[i + 1],
					(size_t)(co->health_count - i - 1) * sizeof(co->health[0]));
			co->health_count--;
		} else {
			i++;
		}
	}

	/* Check self (always online locally) */
	check_single_node_health(co, c, c->node_id, 1, c->has_temp, (int)c->temp_c,
				 effective_role(c->active_svc, c->assigned_role),
				 now_ms, out_events, max_out, &emitted);

	/* Check all paired peers */
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &c->peers[i];

		if (!p->in_use || !p->paired)
			continue;
		check_single_node_health(co, c, p->node_id, p->online,
					 p->has_temp, (int)p->temp_c,
					 effective_role(p->active_svc, p->assigned_role),
					 now_ms, out_events, max_out, &emitted);
	}
	return emitted;
}

int mesh_coord_format_policy_json(const struct mesh_coord_policy *pol, char *buf, size_t cap)
{
	if (!pol || !buf || cap < 64)
		return -1;
	struct csb s;

	csb_init(&s, buf, cap);
	csb_printf(&s, "{\"auto_partition\":%s,\"auto_failover\":%s,"
		   "\"thermal_limit_c\":%d,\"healthy_limit_c\":%d,\"thermal_sustain_ms\":%u}",
		   pol->auto_partition ? "true" : "false",
		   pol->auto_failover ? "true" : "false",
		   pol->thermal_limit_c, pol->healthy_limit_c,
		   (unsigned)pol->thermal_sustain_ms);
	if (s.trunc)
		return -1;
	return (int)s.len;
}

int mesh_coord_format_cues_array_json(const struct mesh_coord *co, char *buf, size_t cap)
{
	if (!co || !buf || cap < 4)
		return -1;
	struct csb s;

	csb_init(&s, buf, cap);
	csb_printf(&s, "[");
	for (int i = 0; i < co->cue_count; i++) {
		int idx = (co->cue_head - 1 - i + MESH_CUES_MAX) % MESH_CUES_MAX;
		const struct mesh_cue_record *r = &co->cues[idx];

		if (i > 0)
			csb_printf(&s, ",");
		csb_printf(&s, "{\"id\":%u,\"kind\":\"%s\",\"band\":%d,\"freq_mhz\":%d,"
			   "\"bw_mhz\":%d,\"rssi_dbm\":%.1f,\"sentry_id\":\"%s\","
			   "\"tracker_id\":\"%s\",\"status\":\"%s\",\"ts_ms\":%llu}",
			   (unsigned)r->id, r->kind, r->band, r->freq_mhz, r->bw_mhz,
			   (double)r->rssi_dbm, r->sentry_id, r->tracker_id,
			   r->status, (unsigned long long)r->ts_ms);
	}
	csb_printf(&s, "]");
	if (s.trunc)
		return -1;
	return (int)s.len;
}

int mesh_coord_format_failovers_array_json(const struct mesh_coord *co, char *buf, size_t cap)
{
	if (!co || !buf || cap < 4)
		return -1;
	struct csb s;

	csb_init(&s, buf, cap);
	csb_printf(&s, "[");
	for (int i = 0; i < co->fo_count; i++) {
		int idx = (co->fo_head - 1 - i + MESH_FAILOVER_MAX) % MESH_FAILOVER_MAX;
		const struct mesh_failover_event *e = &co->failovers[idx];

		if (i > 0)
			csb_printf(&s, ",");
		csb_printf(&s, "{\"id\":%u,\"reason\":\"%s\",\"from_node\":\"%s\","
			   "\"to_node\":\"%s\",\"role\":\"%s\",\"temp_c\":%d,"
			   "\"status\":\"%s\",\"ts_ms\":%llu}",
			   (unsigned)e->id, e->reason, e->from_node, e->to_node,
			   e->role, e->temp_c, e->status, (unsigned long long)e->ts_ms);
	}
	csb_printf(&s, "]");
	if (s.trunc)
		return -1;
	return (int)s.len;
}
