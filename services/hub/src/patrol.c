// SPDX-License-Identifier: MIT
/*
 * Single-Radio "Patrol Mode" Mission Scheduler with Sticky Dwell (T1-08).
 */
#define _GNU_SOURCE
#include "patrol.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define PATROL_MISSIONS_FILE_MAX 65536u

/* ---- overflow-safe string builder ------------------------------------------------------------ */

struct psb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

static void psb_init(struct psb *sb, char *buf, size_t cap)
{
	sb->buf = buf;
	sb->cap = cap;
	sb->len = 0;
	sb->truncated = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void psb_puts(struct psb *sb, const char *s)
{
	if (!s || sb->cap == 0)
		return;
	while (*s) {
		if (sb->len + 1 >= sb->cap) {
			sb->truncated = 1;
			break;
		}
		sb->buf[sb->len++] = *s++;
	}
	sb->buf[sb->len] = '\0';
}

static void psb_printf(struct psb *sb, const char *fmt, ...)
{
	va_list ap;

	if (sb->cap == 0 || sb->len + 1 >= sb->cap) {
		sb->truncated = 1;
		return;
	}
	va_start(ap, fmt);
	int r = vsnprintf(sb->buf + sb->len, sb->cap - sb->len, fmt, ap);
	va_end(ap);
	if (r < 0) {
		sb->truncated = 1;
		return;
	}
	if ((size_t)r >= sb->cap - sb->len) {
		sb->len = sb->cap - 1;
		sb->buf[sb->len] = '\0';
		sb->truncated = 1;
	} else {
		sb->len += (size_t)r;
	}
}

static void psb_put_json_str(struct psb *sb, const char *s)
{
	psb_puts(sb, "\"");
	for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			psb_printf(sb, "\\%c", (char)*p);
		else if (*p == '\n')
			psb_puts(sb, "\\n");
		else if (*p == '\r')
			psb_puts(sb, "\\r");
		else if (*p == '\t')
			psb_puts(sb, "\\t");
		else if (*p < 0x20 || *p == 0x7f)
			psb_printf(sb, "\\u%04x", (unsigned)*p);
		else if (sb->len + 1 < sb->cap) {
			sb->buf[sb->len++] = (char)*p;
			sb->buf[sb->len] = '\0';
		} else {
			sb->truncated = 1;
		}
	}
	psb_puts(sb, "\"");
}

/* ---- minimal safe JSON scanner helpers ------------------------------------------------------- */

static const char *pjson_skip_ws(const char *p)
{
	while (p && *p && isspace((unsigned char)*p))
		p++;
	return p;
}

static const char *pjson_skip_value(const char *p)
{
	p = pjson_skip_ws(p);
	if (!p || !*p)
		return NULL;
	if (*p == '"') {
		p++;
		while (*p && *p != '"') {
			if (*p == '\\') {
				if (!p[1])
					return NULL;
				p += 2;
			} else {
				p++;
			}
		}
		return *p == '"' ? p + 1 : NULL;
	}
	if (*p == '{' || *p == '[') {
		char open = *p;
		char close = (open == '{') ? '}' : ']';
		int depth = 1;

		p++;
		while (*p && depth > 0) {
			if (*p == '"') {
				p = pjson_skip_value(p);
				if (!p)
					return NULL;
				continue;
			}
			if (*p == open)
				depth++;
			else if (*p == close)
				depth--;
			p++;
		}
		return depth == 0 ? p : NULL;
	}
	/* primitive: number, true, false, null */
	const char *start = p;

	while (*p && !isspace((unsigned char)*p) && *p != ',' && *p != '}' && *p != ']')
		p++;
	return p > start ? p : NULL;
}

static const char *pjson_find_val(const char *obj, const char *key)
{
	if (!obj || !key)
		return NULL;
	size_t klen = strlen(key);
	const char *p = pjson_skip_ws(obj);

	if (!p || *p != '{')
		return NULL;
	p++;
	for (;;) {
		p = pjson_skip_ws(p);
		if (!p || !*p || *p == '}')
			return NULL;
		if (*p != '"')
			return NULL;
		const char *ks = p + 1;
		const char *ke = ks;

		while (*ke && *ke != '"') {
			if (*ke == '\\') {
				if (!ke[1])
					return NULL;
				ke += 2;
			} else {
				ke++;
			}
		}
		if (*ke != '"')
			return NULL;
		p = pjson_skip_ws(ke + 1);
		if (!p || *p != ':')
			return NULL;
		p = pjson_skip_ws(p + 1);
		if (!p || !*p)
			return NULL;
		if ((size_t)(ke - ks) == klen && memcmp(ks, key, klen) == 0)
			return p;
		p = pjson_skip_value(p);
		if (!p)
			return NULL;
		p = pjson_skip_ws(p);
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p == '}')
			return NULL;
		return NULL;
	}
}

static int pjson_parse_str_at(const char *p, char *out, size_t cap, int allow_escape)
{
	if (!p || *p != '"' || !out || cap == 0)
		return 0;
	p++;
	size_t i = 0;

	while (*p && *p != '"') {
		char ch = *p++;

		if (ch == '\\') {
			if (!allow_escape || !*p)
				return 0;
			char esc = *p++;

			if (esc == '"' || esc == '\\' || esc == '/')
				ch = esc;
			else if (esc == 'n')
				ch = '\n';
			else if (esc == 'r')
				ch = '\r';
			else if (esc == 't')
				ch = '\t';
			else
				return 0;
		} else if ((unsigned char)ch < 0x20) {
			return 0;
		}
		if (i + 1 >= cap)
			return 0;
		out[i++] = ch;
	}
	if (*p != '"')
		return 0;
	out[i] = '\0';
	return 1;
}

static int pjson_get_str(const char *obj, const char *key, char *out, size_t cap, int allow_escape)
{
	const char *v = pjson_find_val(obj, key);

	return pjson_parse_str_at(v, out, cap, allow_escape);
}

static int pjson_get_i64(const char *obj, const char *key, int64_t *out)
{
	const char *p = pjson_find_val(obj, key);

	if (!p)
		return 0;
	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	char *end = NULL;

	errno = 0;
	long long v = strtoll(p, &end, 10);

	if (end == p || errno == ERANGE)
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}' && *end != ']')
		return 0;
	*out = (int64_t)v;
	return 1;
}

static int pjson_get_u64(const char *obj, const char *key, uint64_t *out)
{
	const char *p = pjson_find_val(obj, key);

	if (!p || !isdigit((unsigned char)*p))
		return 0;
	char *end = NULL;

	errno = 0;
	unsigned long long v = strtoull(p, &end, 10);

	if (end == p || errno == ERANGE)
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}' && *end != ']')
		return 0;
	*out = (uint64_t)v;
	return 1;
}

static int pjson_get_double(const char *obj, const char *key, double *out)
{
	const char *p = pjson_find_val(obj, key);

	if (!p)
		return 0;
	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	char *end = NULL;

	errno = 0;
	double v = strtod(p, &end);

	if (end == p || errno == ERANGE || !isfinite(v))
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}' && *end != ']')
		return 0;
	*out = v;
	return 1;
}

static int pjson_get_bool(const char *obj, const char *key, int *out)
{
	const char *p = pjson_find_val(obj, key);

	if (!p)
		return 0;
	if (!strncmp(p, "true", 4) &&
	    (!p[4] || isspace((unsigned char)p[4]) || p[4] == ',' || p[4] == '}' || p[4] == ']')) {
		*out = 1;
		return 1;
	}
	if (!strncmp(p, "false", 5) &&
	    (!p[5] || isspace((unsigned char)p[5]) || p[5] == ',' || p[5] == '}' || p[5] == ']')) {
		*out = 0;
		return 1;
	}
	return 0;
}

/* ---- allowlist & naming helpers -------------------------------------------------------------- */

int patrol_service_allowed(const char *svc)
{
	static const char *const allowed[] = {
		"sniffer", "droneid", "elrs", "esb",
		"spectrum", "radar", "fpv", "ddc"
	};

	if (!svc || !svc[0])
		return 0;
	for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
		if (strcmp(svc, allowed[i]) == 0)
			return 1;
	}
	return 0;
}

int patrol_companion_allowed(const char *primary, const char *companion)
{
	if (!companion || !companion[0])
		return 1;
	if (!primary || !primary[0])
		return 0;
	if (strcmp(primary, "sniffer") == 0 && strcmp(companion, "sigwatch") == 0)
		return 1;
	if (strcmp(primary, "esb") == 0 && strcmp(companion, "esb-video") == 0)
		return 1;
	return 0;
}

int patrol_mission_id_valid(const char *id)
{
	if (!id || !id[0])
		return 0;
	size_t n = strlen(id);

	if (n > 32)
		return 0;
	if (!isalnum((unsigned char)id[0]))
		return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char ch = (unsigned char)id[i];

		if (!(isalnum(ch) || ch == '-' || ch == '_'))
			return 0;
	}
	return 1;
}

const char *patrol_reason_name(enum patrol_reason r)
{
	switch (r) {
	case PATROL_REASON_SCHEDULED:      return "scheduled";
	case PATROL_REASON_STICKY_EXTEND:  return "sticky_extend";
	case PATROL_REASON_STICKY_RELEASE: return "sticky_release";
	case PATROL_REASON_MANUAL_STOP:    return "manual_stop";
	case PATROL_REASON_SKIP_MISSING:   return "skip_missing";
	case PATROL_REASON_ERROR:          return "error";
	default:                           return "error";
	}
}

const char *patrol_state_name(enum patrol_state st)
{
	switch (st) {
	case PATROL_IDLE:          return "idle";
	case PATROL_TRANSITIONING: return "transitioning";
	case PATROL_ACTIVE:        return "active";
	default:                   return "idle";
	}
}

/* ---- built-in missions & mission validation -------------------------------------------------- */

static void set_slot(struct patrol_slot *s, const char *svc, const char *comp,
		     int dwell_s, int sticky_max_s, int sticky_idle_s)
{
	memset(s, 0, sizeof(*s));
	snprintf(s->service, sizeof(s->service), "%s", svc);
	if (comp && comp[0])
		snprintf(s->companion, sizeof(s->companion), "%s", comp);
	s->dwell_s = dwell_s;
	s->sticky_max_s = sticky_max_s;
	s->sticky_idle_s = sticky_idle_s;
}

static void patrol_load_builtins(struct patrol_mgr *pm)
{
	pm->mission_count = 0;
	memset(pm->missions, 0, sizeof(pm->missions));

	/* 1. Counter-UAS: sniffer (+sigwatch) 40s -> droneid 20s -> elrs 20s -> fpv 15s */
	struct patrol_mission *m0 = &pm->missions[pm->mission_count++];

	snprintf(m0->id, sizeof(m0->id), "counter-uas");
	snprintf(m0->name, sizeof(m0->name), "Counter-UAS");
	snprintf(m0->description, sizeof(m0->description),
		 "Wi-Fi + SigWatch RemoteID -> DJI DroneID -> ExpressLRS -> 5.8G Analog FPV");
	set_slot(&m0->slots[0], "sniffer", "sigwatch", 40, 60, 10);
	set_slot(&m0->slots[1], "droneid", "", 20, 60, 10);
	set_slot(&m0->slots[2], "elrs", "", 20, 60, 10);
	set_slot(&m0->slots[3], "fpv", "", 15, 45, 10);
	m0->slot_count = 4;

	/* 2. ISM & Wireless Audit: sniffer 30s -> esb 30s -> spectrum 15s */
	struct patrol_mission *m1 = &pm->missions[pm->mission_count++];

	snprintf(m1->id, sizeof(m1->id), "ism-audit");
	snprintf(m1->name, sizeof(m1->name), "ISM & Wireless Audit");
	snprintf(m1->description, sizeof(m1->description),
		 "Tri-band Wi-Fi Sniffer -> 2.4 GHz nRF24/ESB -> Tri-band RF Spectrum");
	set_slot(&m1->slots[0], "sniffer", "", 30, 45, 10);
	set_slot(&m1->slots[1], "esb", "", 30, 45, 10);
	set_slot(&m1->slots[2], "spectrum", "", 15, 0, 10);
	m1->slot_count = 3;

	/* 3. Full Multi-Protocol Sweep: sniffer 30s -> droneid 15s -> elrs 15s -> esb 20s -> spectrum 15s */
	struct patrol_mission *m2 = &pm->missions[pm->mission_count++];

	snprintf(m2->id, sizeof(m2->id), "full-sweep");
	snprintf(m2->name, sizeof(m2->name), "Full Multi-Protocol Sweep");
	snprintf(m2->description, sizeof(m2->description),
		 "Wi-Fi Sniffer -> DJI DroneID -> ExpressLRS -> nRF24/ESB -> RF Spectrum");
	set_slot(&m2->slots[0], "sniffer", "", 30, 45, 10);
	set_slot(&m2->slots[1], "droneid", "", 15, 45, 10);
	set_slot(&m2->slots[2], "elrs", "", 15, 45, 10);
	set_slot(&m2->slots[3], "esb", "", 20, 45, 10);
	set_slot(&m2->slots[4], "spectrum", "", 15, 0, 10);
	m2->slot_count = 5;
}

static int parse_slot_object(const char *obj, struct patrol_slot *out, char *err, size_t err_cap)
{
	char svc[32] = "";
	char comp[32] = "";
	int64_t dwell = 0;
	int64_t sticky_max = -1;
	int64_t sticky_idle = PATROL_DEFAULT_STICKY_IDLE_S;

	memset(out, 0, sizeof(*out));
	if (!pjson_get_str(obj, "service", svc, sizeof(svc), 0)) {
		if (err && err_cap)
			snprintf(err, err_cap, "slot missing valid service string");
		return -1;
	}
	if (!patrol_service_allowed(svc)) {
		if (err && err_cap)
			snprintf(err, err_cap, "service '%s' is not allowed in patrol mode", svc);
		return -1;
	}
	if (pjson_find_val(obj, "companion")) {
		const char *cv = pjson_find_val(obj, "companion");

		if (cv && strncmp(cv, "null", 4) == 0 &&
		    (!cv[4] || isspace((unsigned char)cv[4]) || cv[4] == ',' || cv[4] == '}')) {
			comp[0] = '\0';
		} else if (!pjson_parse_str_at(cv, comp, sizeof(comp), 0)) {
			if (err && err_cap)
				snprintf(err, err_cap, "slot companion must be a string");
			return -1;
		}
		if (!patrol_companion_allowed(svc, comp)) {
			if (err && err_cap)
				snprintf(err, err_cap, "companion '%s' is not valid for '%s'", comp, svc);
			return -1;
		}
	}
	if (!pjson_get_i64(obj, "dwell_s", &dwell) ||
	    dwell < PATROL_MIN_DWELL_S || dwell > PATROL_MAX_DWELL_S) {
		if (err && err_cap)
			snprintf(err, err_cap, "dwell_s must be an integer in [%d, %d]",
				 PATROL_MIN_DWELL_S, PATROL_MAX_DWELL_S);
		return -1;
	}
	if (pjson_find_val(obj, "sticky_max_s")) {
		if (!pjson_get_i64(obj, "sticky_max_s", &sticky_max) ||
		    sticky_max < PATROL_MIN_STICKY_MAX_S || sticky_max > PATROL_MAX_STICKY_MAX_S) {
			if (err && err_cap)
				snprintf(err, err_cap, "sticky_max_s must be an integer in [%d, %d]",
					 PATROL_MIN_STICKY_MAX_S, PATROL_MAX_STICKY_MAX_S);
			return -1;
		}
	} else {
		sticky_max = (strcmp(svc, "spectrum") == 0) ? 0 : PATROL_DEFAULT_STICKY_MAX_S;
	}
	if (pjson_find_val(obj, "sticky_idle_s")) {
		if (!pjson_get_i64(obj, "sticky_idle_s", &sticky_idle) ||
		    sticky_idle < PATROL_MIN_STICKY_IDLE_S || sticky_idle > PATROL_MAX_STICKY_IDLE_S) {
			if (err && err_cap)
				snprintf(err, err_cap, "sticky_idle_s must be an integer in [%d, %d]",
					 PATROL_MIN_STICKY_IDLE_S, PATROL_MAX_STICKY_IDLE_S);
			return -1;
		}
	}
	set_slot(out, svc, comp, (int)dwell, (int)sticky_max, (int)sticky_idle);
	return 0;
}

static int parse_slots_array(const char *arr, struct patrol_mission *out, char *err, size_t err_cap)
{
	const char *p = pjson_skip_ws(arr);

	if (!p || *p != '[') {
		if (err && err_cap)
			snprintf(err, err_cap, "slots must be a JSON array");
		return -1;
	}
	p++;
	out->slot_count = 0;
	for (;;) {
		p = pjson_skip_ws(p);
		if (!p || !*p) {
			if (err && err_cap)
				snprintf(err, err_cap, "unterminated slots array");
			return -1;
		}
		if (*p == ']') {
			p++;
			break;
		}
		if (*p != '{') {
			if (err && err_cap)
				snprintf(err, err_cap, "each slot must be a JSON object");
			return -1;
		}
		if (out->slot_count >= PATROL_MAX_SLOTS) {
			if (err && err_cap)
				snprintf(err, err_cap, "too many slots (max %d)", PATROL_MAX_SLOTS);
			return -1;
		}
		if (parse_slot_object(p, &out->slots[out->slot_count], err, err_cap) != 0)
			return -1;
		out->slot_count++;
		p = pjson_skip_value(p);
		if (!p) {
			if (err && err_cap)
				snprintf(err, err_cap, "malformed slot object");
			return -1;
		}
		p = pjson_skip_ws(p);
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p == ']') {
			p++;
			break;
		}
		if (err && err_cap)
			snprintf(err, err_cap, "expected ',' or ']' in slots array");
		return -1;
	}
	if (out->slot_count == 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "slots array must not be empty");
		return -1;
	}
	return 0;
}

int patrol_parse_custom_json(const char *json, struct patrol_mission *out, char *err, size_t err_cap)
{
	if (!json || !out)
		return -1;
	memset(out, 0, sizeof(*out));
	snprintf(out->id, sizeof(out->id), "custom");
	snprintf(out->name, sizeof(out->name), "Custom Patrol");
	snprintf(out->description, sizeof(out->description), "Operator-defined patrol schedule");

	const char *slots = pjson_find_val(json, "slots");

	if (!slots) {
		if (err && err_cap)
			snprintf(err, err_cap, "missing slots array");
		return -1;
	}
	if (pjson_find_val(json, "name")) {
		char nm[64] = "";

		if (!pjson_get_str(json, "name", nm, sizeof(nm), 1) || !nm[0]) {
			if (err && err_cap)
				snprintf(err, err_cap, "name must be a non-empty string");
			return -1;
		}
		snprintf(out->name, sizeof(out->name), "%s", nm);
	}
	if (pjson_find_val(json, "id")) {
		char cid[36] = "";

		if (!pjson_get_str(json, "id", cid, sizeof(cid), 0) || !patrol_mission_id_valid(cid)) {
			if (err && err_cap)
				snprintf(err, err_cap, "invalid custom mission id");
			return -1;
		}
		snprintf(out->id, sizeof(out->id), "%s", cid);
	}
	return parse_slots_array(slots, out, err, err_cap);
}

static int parse_mission_object(const char *obj, struct patrol_mission *out)
{
	memset(out, 0, sizeof(*out));
	if (!pjson_get_str(obj, "id", out->id, sizeof(out->id), 0) || !patrol_mission_id_valid(out->id))
		return -1;
	if (!pjson_get_str(obj, "name", out->name, sizeof(out->name), 1) || !out->name[0])
		snprintf(out->name, sizeof(out->name), "%s", out->id);
	(void)pjson_get_str(obj, "description", out->description, sizeof(out->description), 1);
	const char *slots = pjson_find_val(obj, "slots");

	if (!slots)
		return -1;
	return parse_slots_array(slots, out, NULL, 0);
}

int patrol_load_missions_json(struct patrol_mgr *pm, const char *json)
{
	if (!pm || !json)
		return -1;
	const char *arr = pjson_find_val(json, "missions");

	if (!arr)
		return -1;
	const char *p = pjson_skip_ws(arr);

	if (!p || *p != '[')
		return -1;
	p++;
	int applied = 0;

	for (;;) {
		p = pjson_skip_ws(p);
		if (!p || !*p)
			return -1;
		if (*p == ']')
			break;
		if (*p != '{')
			return -1;
		const char *next = pjson_skip_value(p);

		if (!next)
			return -1;
		struct patrol_mission m;

		if (parse_mission_object(p, &m) == 0) {
			int replaced = 0;

			for (int i = 0; i < pm->mission_count; i++) {
				if (strcmp(pm->missions[i].id, m.id) == 0) {
					pm->missions[i] = m;
					replaced = 1;
					applied++;
					break;
				}
			}
			if (!replaced && pm->mission_count < PATROL_MAX_MISSIONS) {
				pm->missions[pm->mission_count++] = m;
				applied++;
			}
		}
		p = pjson_skip_ws(next);
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p == ']')
			break;
		return -1;
	}
	return applied;
}

int patrol_load_missions_file(struct patrol_mgr *pm, const char *path)
{
	if (!pm || !path || !path[0])
		return 0;
	FILE *f = fopen(path, "rb");

	if (!f)
		return 0;	/* optional file absent -> use built-ins */
	char *buf = malloc(PATROL_MISSIONS_FILE_MAX);

	if (!buf) {
		fclose(f);
		return -1;
	}
	size_t n = fread(buf, 1, PATROL_MISSIONS_FILE_MAX - 1, f);
	int extra = fgetc(f);
	int io_err = ferror(f);

	fclose(f);
	if (io_err || extra != EOF || memchr(buf, '\0', n) != NULL) {
		free(buf);
		return -1;
	}
	buf[n] = '\0';
	int rc = patrol_load_missions_json(pm, buf);

	free(buf);
	return rc;
}

/* ---- timeline ring & helpers ----------------------------------------------------------------- */

static int service_installed(const struct patrol_mgr *pm, const char *svc)
{
	if (!pm || !svc || !svc[0])
		return 0;
	if (!pm->is_installed)
		return 1;
	return pm->is_installed(svc, pm->cb_ctx) ? 1 : 0;
}

void patrol_record_event(struct patrol_mgr *pm, uint64_t now_ms, int slot_idx,
			 const char *service, enum patrol_reason reason, const char *detail)
{
	if (!pm)
		return;
	struct patrol_event *ev = &pm->events[pm->event_head];

	memset(ev, 0, sizeof(*ev));
	ev->seq = ++pm->event_seq;
	ev->ts_unix_s = (uint64_t)time(NULL);
	ev->ts_mono_ms = now_ms;
	ev->slot_idx = slot_idx;
	if (service && service[0])
		snprintf(ev->service, sizeof(ev->service), "%s", service);
	ev->reason = reason;
	if (detail && detail[0])
		snprintf(ev->detail, sizeof(ev->detail), "%s", detail);

	pm->event_head = (pm->event_head + 1) % PATROL_TIMELINE_MAX;
	if (pm->event_count < PATROL_TIMELINE_MAX)
		pm->event_count++;
}

void patrol_init(struct patrol_mgr *pm, patrol_installed_fn installed_cb, void *cb_ctx)
{
	if (!pm)
		return;
	memset(pm, 0, sizeof(*pm));
	pm->is_installed = installed_cb;
	pm->cb_ctx = cb_ctx;
	pm->state = PATROL_IDLE;
	pm->slot_idx = -1;
	patrol_load_builtins(pm);
}

/* ---- slot selection & transition planning ---------------------------------------------------- */

static void build_transition_plan(struct patrol_mgr *pm, int target_idx, struct patrol_step_plan *plan)
{
	memset(plan, 0, sizeof(*plan));
	const struct patrol_slot *slot = &pm->active_mission.slots[target_idx];

	if (pm->active_radio_svc[0] && strcmp(pm->active_radio_svc, slot->service) != 0) {
		struct patrol_plan_step *s = &plan->steps[plan->count++];

		snprintf(s->service, sizeof(s->service), "%s", pm->active_radio_svc);
		snprintf(s->cmd, sizeof(s->cmd), "stop");
		s->is_primary = 0;
	}
	{
		struct patrol_plan_step *s = &plan->steps[plan->count++];

		snprintf(s->service, sizeof(s->service), "%s", slot->service);
		snprintf(s->cmd, sizeof(s->cmd), "start");
		s->is_primary = 1;
	}
	if (slot->companion[0] && service_installed(pm, slot->companion)) {
		struct patrol_plan_step *s = &plan->steps[plan->count++];

		snprintf(s->service, sizeof(s->service), "%s", slot->companion);
		snprintf(s->cmd, sizeof(s->cmd), "start");
		s->is_primary = 0;
	}
	pm->plan = *plan;
}

static void activate_slot_timers(struct patrol_mgr *pm, uint64_t now_ms)
{
	const struct patrol_slot *slot = &pm->active_mission.slots[pm->slot_idx];

	pm->state = PATROL_ACTIVE;
	pm->slot_start_ms = now_ms;
	pm->base_deadline_ms = now_ms + (uint64_t)slot->dwell_s * 1000ull;
	pm->hard_deadline_ms = pm->base_deadline_ms + (uint64_t)slot->sticky_max_s * 1000ull;
	pm->cur_deadline_ms = pm->base_deadline_ms;
	pm->last_poll_ms = 0;
	pm->last_contact_ms = 0;
	pm->sticky_active = 0;
	pm->sticky_extended_ms = 0;
	pm->sticky_detail[0] = '\0';
	memset(&pm->tracker, 0, sizeof(pm->tracker));
	snprintf(pm->active_radio_svc, sizeof(pm->active_radio_svc), "%s", slot->service);
}

/* Find next installed slot starting at `start_idx` (wrapping around `slot_count`).
 * Logs PATROL_REASON_SKIP_MISSING for each missing slot encountered.
 * Sets `*wrapped = 1` if search wrapped past slot 0. Returns slot index or -1 if none installed. */
static int find_next_installed_slot(struct patrol_mgr *pm, int start_idx, uint64_t now_ms, int *wrapped)
{
	int n = pm->active_mission.slot_count;

	if (wrapped)
		*wrapped = 0;
	if (n <= 0)
		return -1;
	for (int k = 0; k < n; k++) {
		int idx = (start_idx + k) % n;

		if (k > 0 && idx == 0 && wrapped)
			*wrapped = 1;
		const struct patrol_slot *slot = &pm->active_mission.slots[idx];

		if (service_installed(pm, slot->service))
			return idx;
		patrol_record_event(pm, now_ms, idx, slot->service,
				    PATROL_REASON_SKIP_MISSING, "service not installed");
	}
	return -1;
}

static int begin_slot_transition(struct patrol_mgr *pm, int next_idx, uint64_t now_ms,
				 const char *detail, struct patrol_step_plan *plan)
{
	const struct patrol_slot *slot = &pm->active_mission.slots[next_idx];

	pm->slot_idx = next_idx;
	patrol_record_event(pm, now_ms, next_idx, slot->service, PATROL_REASON_SCHEDULED, detail);

	/* Single installed slot refresh: avoid stopping and restarting the exact same radio service. */
	if (pm->state == PATROL_ACTIVE && pm->active_radio_svc[0] &&
	    strcmp(pm->active_radio_svc, slot->service) == 0) {
		memset(plan, 0, sizeof(*plan));
		pm->plan = *plan;
		activate_slot_timers(pm, now_ms);
		return 0;
	}

	pm->state = PATROL_TRANSITIONING;
	pm->sticky_active = 0;
	pm->sticky_extended_ms = 0;
	pm->sticky_detail[0] = '\0';
	build_transition_plan(pm, next_idx, plan);
	return 1;
}

int patrol_start_custom(struct patrol_mgr *pm, const struct patrol_mission *mission, uint64_t now_ms,
			struct patrol_step_plan *plan, char *err, size_t err_cap)
{
	if (!pm || !mission || !plan)
		return -1;
	memset(plan, 0, sizeof(*plan));
	if (mission->slot_count <= 0 || mission->slot_count > PATROL_MAX_SLOTS) {
		if (err && err_cap)
			snprintf(err, err_cap, "mission has invalid slot count");
		return -1;
	}
	int installed_any = 0;

	for (int i = 0; i < mission->slot_count; i++) {
		const struct patrol_slot *s = &mission->slots[i];

		if (!patrol_service_allowed(s->service) ||
		    !patrol_companion_allowed(s->service, s->companion) ||
		    s->dwell_s < PATROL_MIN_DWELL_S || s->dwell_s > PATROL_MAX_DWELL_S ||
		    s->sticky_max_s < PATROL_MIN_STICKY_MAX_S || s->sticky_max_s > PATROL_MAX_STICKY_MAX_S ||
		    s->sticky_idle_s < PATROL_MIN_STICKY_IDLE_S || s->sticky_idle_s > PATROL_MAX_STICKY_IDLE_S) {
			if (err && err_cap)
				snprintf(err, err_cap, "mission slot %d failed validation", i);
			return -1;
		}
		if (service_installed(pm, s->service))
			installed_any = 1;
	}
	if (!installed_any) {
		if (err && err_cap)
			snprintf(err, err_cap, "no installed services in mission '%s'", mission->id);
		return -1;
	}

	pm->active_mission = *mission;
	pm->cycle = 1;
	pm->consecutive_errors = 0;
	/* Force fresh transition even if previously running another mission */
	pm->state = PATROL_IDLE;

	int first = find_next_installed_slot(pm, 0, now_ms, NULL);

	if (first < 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "no installed services in mission");
		return -1;
	}
	char detail[96];

	snprintf(detail, sizeof(detail), "mission %s", pm->active_mission.id);
	begin_slot_transition(pm, first, now_ms, detail, plan);
	return 0;
}

int patrol_start_mission(struct patrol_mgr *pm, const char *mission_id, uint64_t now_ms,
			 struct patrol_step_plan *plan, char *err, size_t err_cap)
{
	if (!pm || !mission_id || !mission_id[0] || !plan) {
		if (err && err_cap)
			snprintf(err, err_cap, "mission id is required");
		return -1;
	}
	for (int i = 0; i < pm->mission_count; i++) {
		if (strcmp(pm->missions[i].id, mission_id) == 0) {
			struct patrol_mission copy = pm->missions[i];

			return patrol_start_custom(pm, &copy, now_ms, plan, err, err_cap);
		}
	}
	if (err && err_cap)
		snprintf(err, err_cap, "unknown mission '%s'", mission_id);
	return -1;
}

int patrol_stop(struct patrol_mgr *pm, uint64_t now_ms, enum patrol_reason reason, const char *detail)
{
	if (!pm || pm->state == PATROL_IDLE)
		return 0;
	const char *svc = (pm->slot_idx >= 0 && pm->slot_idx < pm->active_mission.slot_count)
			  ? pm->active_mission.slots[pm->slot_idx].service : "";
	int sidx = pm->slot_idx;

	pm->state = PATROL_IDLE;
	pm->sticky_active = 0;
	pm->sticky_extended_ms = 0;
	pm->sticky_detail[0] = '\0';
	pm->active_radio_svc[0] = '\0';
	memset(&pm->plan, 0, sizeof(pm->plan));
	patrol_record_event(pm, now_ms, sidx, svc, reason, detail ? detail : "patrol stopped");
	return 1;
}

int patrol_next(struct patrol_mgr *pm, uint64_t now_ms, struct patrol_step_plan *plan,
		char *err, size_t err_cap)
{
	if (!pm || !plan)
		return -1;
	memset(plan, 0, sizeof(*plan));
	if (pm->state != PATROL_ACTIVE) {
		if (err && err_cap)
			snprintf(err, err_cap, "patrol is not active");
		return -1;
	}
	if (pm->sticky_active) {
		const char *cur_svc = pm->active_mission.slots[pm->slot_idx].service;

		patrol_record_event(pm, now_ms, pm->slot_idx, cur_svc,
				    PATROL_REASON_STICKY_RELEASE, "operator advanced slot");
		pm->sticky_active = 0;
	}
	int n = pm->active_mission.slot_count;
	int start_idx = (pm->slot_idx + 1) % n;
	int wrapped = (start_idx == 0) ? 1 : 0;
	int sub_wrap = 0;
	int next_idx = find_next_installed_slot(pm, start_idx, now_ms, &sub_wrap);

	if (next_idx < 0) {
		patrol_stop(pm, now_ms, PATROL_REASON_ERROR, "no installed services remain");
		if (err && err_cap)
			snprintf(err, err_cap, "no installed services remain");
		return -1;
	}
	if (wrapped || sub_wrap)
		pm->cycle++;
	begin_slot_transition(pm, next_idx, now_ms, "next slot requested", plan);
	return 0;
}

int patrol_on_transition_done(struct patrol_mgr *pm, uint64_t now_ms, int primary_ok,
			      const char *err_msg, struct patrol_step_plan *retry_plan)
{
	if (!pm || !retry_plan)
		return 0;
	memset(retry_plan, 0, sizeof(*retry_plan));
	if (pm->state != PATROL_TRANSITIONING)
		return 0;

	if (primary_ok) {
		pm->consecutive_errors = 0;
		activate_slot_timers(pm, now_ms);
		return 0;
	}

	const char *svc = (pm->slot_idx >= 0 && pm->slot_idx < pm->active_mission.slot_count)
			  ? pm->active_mission.slots[pm->slot_idx].service : "";
	patrol_record_event(pm, now_ms, pm->slot_idx, svc, PATROL_REASON_ERROR,
			    (err_msg && err_msg[0]) ? err_msg : "slot start failed");
	pm->consecutive_errors++;
	if (pm->consecutive_errors >= pm->active_mission.slot_count) {
		patrol_stop(pm, now_ms, PATROL_REASON_ERROR, "all patrol slots failed");
		return 0;
	}

	int start_idx = (pm->slot_idx + 1) % pm->active_mission.slot_count;
	int wrapped = (start_idx == 0) ? 1 : 0;
	int sub_wrap = 0;
	int next_idx = find_next_installed_slot(pm, start_idx, now_ms, &sub_wrap);

	if (next_idx < 0) {
		patrol_stop(pm, now_ms, PATROL_REASON_ERROR, "no installed services remain");
		return 0;
	}
	if (wrapped || sub_wrap)
		pm->cycle++;
	return begin_slot_transition(pm, next_idx, now_ms, "recovering after slot error", retry_plan);
}

/* ---- sticky dwell detector ------------------------------------------------------------------- */

int patrol_detect_contact(const char *service, const char *primary_json, const char *companion_json,
			  struct patrol_sticky_tracker *tr, char *detail, size_t detail_cap)
{
	if (!service || !tr)
		return 0;
	if (detail && detail_cap)
		detail[0] = '\0';

	int contact = 0;
	int seen_any = 0;

	if (strcmp(service, "droneid") == 0 && primary_json && primary_json[0]) {
		seen_any = 1;
		int64_t active = 0;
		uint64_t pkts = 0;

		if (pjson_get_i64(primary_json, "drones_active", &active) && active > 0) {
			contact = 1;
			if (detail && detail_cap)
				snprintf(detail, detail_cap, "droneid active=%lld", (long long)active);
		}
		if (pjson_get_u64(primary_json, "packets", &pkts)) {
			if (tr->initialized && pkts > tr->prev_packets && !contact) {
				contact = 1;
				if (detail && detail_cap)
					snprintf(detail, detail_cap, "droneid packets +%llu",
						 (unsigned long long)(pkts - tr->prev_packets));
			}
			tr->prev_packets = pkts;
		}
	} else if (strcmp(service, "elrs") == 0 && primary_json && primary_json[0]) {
		seen_any = 1;
		int64_t links = 0;
		uint64_t pkts = 0;

		if (pjson_get_i64(primary_json, "active_links", &links) && links > 0) {
			contact = 1;
			if (detail && detail_cap)
				snprintf(detail, detail_cap, "elrs active_links=%lld", (long long)links);
		}
		if (pjson_get_u64(primary_json, "packets", &pkts)) {
			if (tr->initialized && pkts > tr->prev_packets && !contact) {
				contact = 1;
				if (detail && detail_cap)
					snprintf(detail, detail_cap, "elrs packets +%llu",
						 (unsigned long long)(pkts - tr->prev_packets));
			}
			tr->prev_packets = pkts;
		}
	} else if (strcmp(service, "sniffer") == 0) {
		if (companion_json && companion_json[0]) {
			seen_any = 1;
			char lvl[32] = "";
			uint64_t alerts = 0;

			if (pjson_get_str(companion_json, "threat_level", lvl, sizeof(lvl), 0) &&
			    (strcmp(lvl, "CAUTION") == 0 || strcmp(lvl, "ALERT") == 0)) {
				contact = 1;
				if (detail && detail_cap)
					snprintf(detail, detail_cap, "sigwatch %s", lvl);
			}
			if (pjson_get_u64(companion_json, "alerts", &alerts)) {
				if (tr->initialized && alerts > tr->prev_alerts && !contact) {
					contact = 1;
					if (detail && detail_cap)
						snprintf(detail, detail_cap, "sigwatch alerts +%llu",
							 (unsigned long long)(alerts - tr->prev_alerts));
				}
				tr->prev_alerts = alerts;
			}
		}
	} else if (strcmp(service, "esb") == 0) {
		if (companion_json && companion_json[0]) {
			seen_any = 1;
			int64_t vtx = 0;
			uint64_t frames = 0;

			if (pjson_get_i64(companion_json, "video_tx_devices", &vtx) && vtx > 0) {
				contact = 1;
				if (detail && detail_cap)
					snprintf(detail, detail_cap, "esb-video tx=%lld", (long long)vtx);
			}
			if (pjson_get_u64(companion_json, "frames_decoded", &frames)) {
				if (tr->initialized && frames > tr->prev_frames && !contact) {
					contact = 1;
					if (detail && detail_cap)
						snprintf(detail, detail_cap, "esb-video frames +%llu",
							 (unsigned long long)(frames - tr->prev_frames));
				}
				tr->prev_frames = frames;
			}
		}
		if (primary_json && primary_json[0]) {
			seen_any = 1;
			int tracking = 0;
			int64_t conf = 0;

			if (pjson_get_bool(primary_json, "tracking", &tracking) && tracking && !contact) {
				contact = 1;
				if (detail && detail_cap)
					snprintf(detail, detail_cap, "esb tracking lock");
			}
			if (pjson_get_i64(primary_json, "devices_confirmed", &conf)) {
				if (conf > tr->prev_devices_confirmed && !contact) {
					contact = 1;
					if (detail && detail_cap)
						snprintf(detail, detail_cap, "esb confirmed devices=%lld",
							 (long long)conf);
				}
				if (conf > tr->prev_devices_confirmed)
					tr->prev_devices_confirmed = conf;
			}
		}
	} else if (strcmp(service, "fpv") == 0 && primary_json && primary_json[0]) {
		seen_any = 1;
		int hlock = 0, vlock = 0;

		(void)pjson_get_bool(primary_json, "hsync_locked", &hlock);
		(void)pjson_get_bool(primary_json, "vsync_locked", &vlock);
		if (hlock || vlock) {
			contact = 1;
			if (detail && detail_cap)
				snprintf(detail, detail_cap, "fpv %s lock",
					 (hlock && vlock) ? "H+V" : (hlock ? "H-sync" : "V-sync"));
		}
	} else if (strcmp(service, "radar") == 0 && primary_json && primary_json[0]) {
		seen_any = 1;
		const char *fr = pjson_find_val(primary_json, "frame");
		double mscore = 0.0;
		char mst[32] = "";

		if (fr && *fr == '{') {
			if (pjson_get_double(fr, "motion_score", &mscore) && mscore >= 30.0) {
				contact = 1;
				if (detail && detail_cap)
					snprintf(detail, detail_cap, "radar motion=%.0f", mscore);
			} else if (pjson_get_str(fr, "state", mst, sizeof(mst), 0) &&
				   (strcmp(mst, "MOTION") == 0 || strcmp(mst, "ACTIVE") == 0)) {
				contact = 1;
				if (detail && detail_cap)
					snprintf(detail, detail_cap, "radar %s", mst);
			}
		}
	} else if (strcmp(service, "ddc") == 0 && primary_json && primary_json[0]) {
		seen_any = 1;
		int64_t cli = 0;

		if (pjson_get_i64(primary_json, "clients", &cli) && cli > 0) {
			contact = 1;
			if (detail && detail_cap)
				snprintf(detail, detail_cap, "ddc clients=%lld", (long long)cli);
		}
	} else if (strcmp(service, "spectrum") == 0 && primary_json && primary_json[0]) {
		seen_any = 1;
		int alert = 0;

		if ((pjson_get_bool(primary_json, "alert", &alert) && alert) ||
		    (pjson_get_bool(primary_json, "peak_alert", &alert) && alert)) {
			contact = 1;
			if (detail && detail_cap)
				snprintf(detail, detail_cap, "spectrum alert");
		}
	}

	if (seen_any)
		tr->initialized = 1;
	return contact;
}

int patrol_needs_status_poll(const struct patrol_mgr *pm, uint64_t now_ms)
{
	if (!pm || pm->state != PATROL_ACTIVE)
		return 0;
	if (now_ms >= pm->cur_deadline_ms)
		return 1;
	if (pm->last_poll_ms == 0)
		return 1;
	return (now_ms >= pm->last_poll_ms && now_ms - pm->last_poll_ms >= PATROL_POLL_MS);
}

int patrol_tick(struct patrol_mgr *pm, uint64_t now_ms,
		const char *primary_json, const char *companion_json,
		struct patrol_step_plan *next_plan)
{
	if (!pm || !next_plan)
		return 0;
	memset(next_plan, 0, sizeof(*next_plan));
	if (pm->state != PATROL_ACTIVE || pm->slot_idx < 0 ||
	    pm->slot_idx >= pm->active_mission.slot_count)
		return 0;

	const struct patrol_slot *slot = &pm->active_mission.slots[pm->slot_idx];

	/* 1. Sticky dwell evaluation */
	pm->last_poll_ms = now_ms;
	if (primary_json || companion_json) {
		char cdetail[96] = "";
		int contact = patrol_detect_contact(slot->service, primary_json, companion_json,
						    &pm->tracker, cdetail, sizeof(cdetail));

		if (contact && slot->sticky_max_s > 0 && now_ms < pm->hard_deadline_ms) {
			pm->last_contact_ms = now_ms;
			uint64_t prop = now_ms + (uint64_t)slot->sticky_idle_s * 1000ull;

			if (prop > pm->hard_deadline_ms)
				prop = pm->hard_deadline_ms;
			if (prop > pm->cur_deadline_ms) {
				pm->cur_deadline_ms = prop;
				pm->sticky_extended_ms = (pm->cur_deadline_ms > pm->base_deadline_ms)
							 ? (pm->cur_deadline_ms - pm->base_deadline_ms) : 0;
				snprintf(pm->sticky_detail, sizeof(pm->sticky_detail), "%s",
					 cdetail[0] ? cdetail : "active contact");
				if (!pm->sticky_active) {
					pm->sticky_active = 1;
					patrol_record_event(pm, now_ms, pm->slot_idx, slot->service,
							    PATROL_REASON_STICKY_EXTEND, pm->sticky_detail);
				}
			}
		}
	}

	/* 2. Slot expiration check */
	if (now_ms < pm->cur_deadline_ms)
		return 0;

	if (pm->sticky_active) {
		const char *rdetail = (pm->cur_deadline_ms >= pm->hard_deadline_ms)
				      ? "sticky max cap reached" : "contact quiet";
		patrol_record_event(pm, now_ms, pm->slot_idx, slot->service,
				    PATROL_REASON_STICKY_RELEASE, rdetail);
		pm->sticky_active = 0;
	}

	int n = pm->active_mission.slot_count;
	int start_idx = (pm->slot_idx + 1) % n;
	int wrapped = (start_idx == 0) ? 1 : 0;
	int sub_wrap = 0;
	int next_idx = find_next_installed_slot(pm, start_idx, now_ms, &sub_wrap);

	if (next_idx < 0) {
		patrol_stop(pm, now_ms, PATROL_REASON_ERROR, "no installed services remain");
		return 0;
	}
	if (wrapped || sub_wrap)
		pm->cycle++;
	return begin_slot_transition(pm, next_idx, now_ms,
				     (next_idx == pm->slot_idx) ? "cycle refresh" : "dwell complete",
				     next_plan);
}

/* ---- GET /api/patrol JSON serializer --------------------------------------------------------- */

static void emit_slot_json(struct psb *sb, const struct patrol_mgr *pm, const struct patrol_slot *s)
{
	psb_puts(sb, "{\"service\":");
	psb_put_json_str(sb, s->service);
	psb_puts(sb, ",\"companion\":");
	psb_put_json_str(sb, s->companion);
	psb_printf(sb, ",\"dwell_s\":%d,\"sticky_max_s\":%d,\"sticky_idle_s\":%d,\"installed\":%s}",
		   s->dwell_s, s->sticky_max_s, s->sticky_idle_s,
		   service_installed(pm, s->service) ? "true" : "false");
}

size_t patrol_build_json(const struct patrol_mgr *pm, uint64_t now_ms, char *buf, size_t cap)
{
	if (!pm || !buf || cap < 64)
		return 0;

	struct psb sb;
	int active = (pm->state != PATROL_IDLE);
	const struct patrol_slot *cur = (active && pm->slot_idx >= 0 &&
					 pm->slot_idx < pm->active_mission.slot_count)
					? &pm->active_mission.slots[pm->slot_idx] : NULL;
	uint64_t elapsed_s = 0;
	uint64_t rem_s = 0;

	if (pm->state == PATROL_ACTIVE && cur) {
		if (now_ms >= pm->slot_start_ms)
			elapsed_s = (now_ms - pm->slot_start_ms) / 1000ull;
		if (pm->cur_deadline_ms > now_ms)
			rem_s = (pm->cur_deadline_ms - now_ms + 999ull) / 1000ull;
	} else if (pm->state == PATROL_TRANSITIONING && cur) {
		rem_s = (uint64_t)cur->dwell_s;
	}

	psb_init(&sb, buf, cap);
	psb_printf(&sb, "{\"active\":%s,\"state\":", active ? "true" : "false");
	psb_put_json_str(&sb, patrol_state_name(pm->state));
	psb_puts(&sb, ",\"mission_id\":");
	if (active)
		psb_put_json_str(&sb, pm->active_mission.id);
	else
		psb_puts(&sb, "null");
	psb_puts(&sb, ",\"mission_name\":");
	if (active)
		psb_put_json_str(&sb, pm->active_mission.name);
	else
		psb_puts(&sb, "null");
	psb_printf(&sb, ",\"cycle\":%u,\"slot_index\":%d,\"slot_count\":%d,\"current_service\":",
		   active ? pm->cycle : 0u,
		   active ? pm->slot_idx : -1,
		   active ? pm->active_mission.slot_count : 0);
	if (cur)
		psb_put_json_str(&sb, cur->service);
	else
		psb_puts(&sb, "null");
	psb_puts(&sb, ",\"current_companion\":");
	if (cur && cur->companion[0])
		psb_put_json_str(&sb, cur->companion);
	else
		psb_puts(&sb, "null");
	psb_printf(&sb,
		   ",\"dwell_s\":%d,\"elapsed_s\":%llu,\"remaining_dwell_s\":%llu,"
		   "\"sticky_active\":%s,\"sticky_extended_s\":%llu,\"sticky_max_s\":%d,"
		   "\"sticky_detail\":",
		   cur ? cur->dwell_s : 0,
		   (unsigned long long)elapsed_s,
		   (unsigned long long)rem_s,
		   (active && pm->sticky_active) ? "true" : "false",
		   (unsigned long long)(active ? (pm->sticky_extended_ms / 1000ull) : 0ull),
		   cur ? cur->sticky_max_s : 0);
	psb_put_json_str(&sb, active ? pm->sticky_detail : "");

	/* Active mission slots */
	psb_puts(&sb, ",\"active_slots\":[");
	if (active) {
		for (int i = 0; i < pm->active_mission.slot_count; i++) {
			if (i > 0)
				psb_puts(&sb, ",");
			emit_slot_json(&sb, pm, &pm->active_mission.slots[i]);
		}
	}

	/* Available mission profiles */
	psb_puts(&sb, "],\"missions\":[");
	for (int m = 0; m < pm->mission_count; m++) {
		const struct patrol_mission *ms = &pm->missions[m];

		if (m > 0)
			psb_puts(&sb, ",");
		psb_puts(&sb, "{\"id\":");
		psb_put_json_str(&sb, ms->id);
		psb_puts(&sb, ",\"name\":");
		psb_put_json_str(&sb, ms->name);
		psb_puts(&sb, ",\"description\":");
		psb_put_json_str(&sb, ms->description);
		psb_puts(&sb, ",\"slots\":[");
		for (int i = 0; i < ms->slot_count; i++) {
			if (i > 0)
				psb_puts(&sb, ",");
			emit_slot_json(&sb, pm, &ms->slots[i]);
		}
		psb_puts(&sb, "]}");
	}

	/* Bounded 64-entry timeline ring (chronological oldest -> newest) */
	psb_printf(&sb, "],\"timeline_total\":%llu,\"timeline\":[",
		   (unsigned long long)pm->event_seq);
	int start = (pm->event_head - pm->event_count + PATROL_TIMELINE_MAX) % PATROL_TIMELINE_MAX;

	for (int k = 0; k < pm->event_count; k++) {
		const struct patrol_event *ev = &pm->events[(start + k) % PATROL_TIMELINE_MAX];

		if (k > 0)
			psb_puts(&sb, ",");
		psb_printf(&sb, "{\"seq\":%llu,\"ts\":%llu,\"slot\":%d,\"service\":",
			   (unsigned long long)ev->seq,
			   (unsigned long long)ev->ts_unix_s,
			   ev->slot_idx);
		psb_put_json_str(&sb, ev->service);
		psb_puts(&sb, ",\"reason\":");
		psb_put_json_str(&sb, patrol_reason_name(ev->reason));
		psb_puts(&sb, ",\"detail\":");
		psb_put_json_str(&sb, ev->detail);
		psb_puts(&sb, "}");
	}
	psb_puts(&sb, "]}\n");

	return sb.truncated ? 0 : sb.len;
}
