// SPDX-License-Identifier: MIT
/*
 * Deterministic same-role RF band partition planner (T3-02).
 */
#include "partition.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

struct part_node {
	char node_id[MESH_NODE_ID_MAX];
	uint8_t mac[6];
	char role[MESH_ROLE_MAX];
};

static int role_is_partitionable(const char *r)
{
	if (!r || !r[0])
		return 0;
	return strcmp(r, "esb") == 0 ||
	       strcmp(r, "spectrum") == 0 ||
	       strcmp(r, "sniffer") == 0 ||
	       strcmp(r, "sigwatch") == 0 ||
	       strcmp(r, "droneid") == 0;
}

static int normalize_single_role(const char *r, char *out, size_t cap)
{
	if (!r || !r[0] || !out || cap == 0)
		return 0;
	if (strcmp(r, "esb") == 0 || strcmp(r, "esb-video") == 0) {
		snprintf(out, cap, "esb");
		return 1;
	}
	if (strcmp(r, "sniffer+sigwatch") == 0 || strcmp(r, "sniffer") == 0) {
		snprintf(out, cap, "sniffer");
		return 1;
	}
	if (strcmp(r, "sigwatch") == 0) {
		snprintf(out, cap, "sigwatch");
		return 1;
	}
	if (strcmp(r, "spectrum") == 0) {
		snprintf(out, cap, "spectrum");
		return 1;
	}
	if (strcmp(r, "droneid") == 0) {
		snprintf(out, cap, "droneid");
		return 1;
	}
	return 0;
}

int mesh_partition_canonical_role(const char *active_svc, const char *assigned_role,
				  char *out, size_t cap)
{
	if (!out || cap == 0)
		return 0;
	out[0] = '\0';
	if (active_svc && strcmp(active_svc, "idle") != 0 &&
	    normalize_single_role(active_svc, out, cap))
		return 1;
	if (assigned_role && strcmp(assigned_role, "idle") != 0 &&
	    normalize_single_role(assigned_role, out, cap))
		return 1;
	return 0;
}

static int compare_part_node(const struct part_node *a, const struct part_node *b)
{
	int cmp = strcmp(a->node_id, b->node_id);

	if (cmp != 0)
		return cmp;
	return memcmp(a->mac, b->mac, 6);
}

static void fill_esb_slot(struct mesh_band_partition *p, int slot, int count)
{
	p->band_mask = MESH_BAND_2G4;
	p->band_id = 0;

	if (count <= 1) {
		/* 100% legacy single-node default */
		p->freq_start_mhz = 2400;
		p->freq_end_mhz = 2525;
		p->lo_mhz = 2460;
		p->filter_mhz = 320;
		p->chan_start = 0;
		p->chan_end = 125;
		p->overlap_mhz = 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "wide");
		snprintf(p->label, sizeof(p->label), "wide 2400-2525 MHz");
		return;
	}

	if (count == 2) {
		p->overlap_mhz = 10;
		if (slot == 0) {
			p->freq_start_mhz = 2400;
			p->freq_end_mhz = 2475;
			p->lo_mhz = 2438;
			p->filter_mhz = 80;
			p->chan_start = 0;
			p->chan_end = 75;
			snprintf(p->band_mode, sizeof(p->band_mode), "ism");
			snprintf(p->label, sizeof(p->label), "ism 2400-2475 MHz");
		} else {
			p->freq_start_mhz = 2465;
			p->freq_end_mhz = 2525;
			p->lo_mhz = 2495;
			p->filter_mhz = 80;
			p->chan_start = 65;
			p->chan_end = 125;
			snprintf(p->band_mode, sizeof(p->band_mode), "oob");
			snprintf(p->label, sizeof(p->label), "oob 2465-2525 MHz");
		}
		return;
	}

	/* 3+ nodes: equal non-blind sub-bands across 2400..2525 MHz with 6 MHz overlap guards */
	int total_span = 125;
	int base_lo = 2400 + (total_span * slot) / count;
	int base_hi = 2400 + (total_span * (slot + 1)) / count;
	int s = (slot == 0) ? 2400 : (base_lo - 3);
	int e = (slot == count - 1) ? 2525 : (base_hi + 3);

	if (s < 2400)
		s = 2400;
	if (e > 2525)
		e = 2525;
	int span = e - s;

	p->freq_start_mhz = s;
	p->freq_end_mhz = e;
	p->lo_mhz = (s + e + 1) / 2;
	if (span <= 40)
		p->filter_mhz = 40;
	else if (span <= 80)
		p->filter_mhz = 80;
	else
		p->filter_mhz = 160;
	p->chan_start = s - 2400;
	p->chan_end = e - 2400;
	p->overlap_mhz = 6;
	snprintf(p->band_mode, sizeof(p->band_mode), "sub");
	snprintf(p->label, sizeof(p->label), "sub %d-%d MHz", s, e);
}

static void fill_triband_slot(struct mesh_band_partition *p, int slot, int count, int is_spectrum)
{
	p->chan_start = -1;
	p->chan_end = -1;
	p->filter_mhz = 0;
	p->overlap_mhz = 0;

	if (count <= 1) {
		p->band_mask = MESH_BAND_2G4 | MESH_BAND_5G | MESH_BAND_6G;
		p->band_id = -1;
		p->freq_start_mhz = 2400;
		p->freq_end_mhz = 7125;
		p->lo_mhz = 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "all");
		snprintf(p->label, sizeof(p->label), "2.4+5+6 GHz");
		return;
	}

	if (count == 2) {
		if (slot == 0) {
			p->band_mask = MESH_BAND_2G4;
			p->band_id = 0;
			p->freq_start_mhz = 2400;
			p->freq_end_mhz = 2500;
			p->lo_mhz = 2450;
			snprintf(p->band_mode, sizeof(p->band_mode), "2.4g");
			snprintf(p->label, sizeof(p->label),
				 is_spectrum ? "2.4 GHz (100%%)" : "2.4 GHz");
		} else {
			p->band_mask = MESH_BAND_5G | MESH_BAND_6G;
			p->band_id = 1;
			p->freq_start_mhz = 5150;
			p->freq_end_mhz = 7125;
			p->lo_mhz = 5800;
			snprintf(p->band_mode, sizeof(p->band_mode), "5+6g");
			snprintf(p->label, sizeof(p->label), "5+6 GHz");
		}
		return;
	}

	if (count == 3) {
		if (slot == 0) {
			p->band_mask = MESH_BAND_2G4;
			p->band_id = 0;
			p->freq_start_mhz = 2400;
			p->freq_end_mhz = 2500;
			p->lo_mhz = 2450;
			snprintf(p->band_mode, sizeof(p->band_mode), "2.4g");
			snprintf(p->label, sizeof(p->label),
				 is_spectrum ? "2.4 GHz (100%%)" : "2.4 GHz");
		} else if (slot == 1) {
			p->band_mask = MESH_BAND_5G;
			p->band_id = 1;
			p->freq_start_mhz = 5150;
			p->freq_end_mhz = 5895;
			p->lo_mhz = 5520;
			snprintf(p->band_mode, sizeof(p->band_mode), "5g");
			snprintf(p->label, sizeof(p->label), "5 GHz");
		} else {
			p->band_mask = MESH_BAND_6G;
			p->band_id = 2;
			p->freq_start_mhz = 5925;
			p->freq_end_mhz = 7125;
			p->lo_mhz = 6525;
			snprintf(p->band_mode, sizeof(p->band_mode), "6g");
			snprintf(p->label, sizeof(p->label), "6 GHz");
		}
		return;
	}

	/* 4+ nodes: slot 0 gets dedicated 2.4 GHz; remaining M nodes split 5 GHz and 6 GHz sub-ranges */
	if (slot == 0) {
		p->band_mask = MESH_BAND_2G4;
		p->band_id = 0;
		p->freq_start_mhz = 2400;
		p->freq_end_mhz = 2500;
		p->lo_mhz = 2450;
		snprintf(p->band_mode, sizeof(p->band_mode), "2.4g");
		snprintf(p->label, sizeof(p->label), is_spectrum ? "2.4 GHz (100%%)" : "2.4 GHz");
		return;
	}

	int rem = count - 1;
	int n5 = rem / 2;
	int n6 = rem - n5;
	int ridx = slot - 1;

	if (ridx < n5) {
		int span = 5895 - 5150;
		int s = 5150 + (span * ridx) / n5;
		int e = 5150 + (span * (ridx + 1)) / n5;

		if (ridx > 0)
			s -= 10;
		if (ridx < n5 - 1)
			e += 10;
		if (s < 5150)
			s = 5150;
		if (e > 5895)
			e = 5895;
		p->band_mask = MESH_BAND_5G;
		p->band_id = 1;
		p->freq_start_mhz = s;
		p->freq_end_mhz = e;
		p->lo_mhz = (s + e) / 2;
		p->overlap_mhz = (n5 > 1) ? 20 : 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "5g-sub");
		snprintf(p->label, sizeof(p->label), "5G %d-%d MHz", s, e);
	} else {
		int k = ridx - n5;
		int span = 7125 - 5925;
		int s = 5925 + (span * k) / n6;
		int e = 5925 + (span * (k + 1)) / n6;

		if (k > 0)
			s -= 10;
		if (k < n6 - 1)
			e += 10;
		if (s < 5925)
			s = 5925;
		if (e > 7125)
			e = 7125;
		p->band_mask = MESH_BAND_6G;
		p->band_id = 2;
		p->freq_start_mhz = s;
		p->freq_end_mhz = e;
		p->lo_mhz = (s + e) / 2;
		p->overlap_mhz = (n6 > 1) ? 20 : 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "6g-sub");
		snprintf(p->label, sizeof(p->label), "6G %d-%d MHz", s, e);
	}
}

static void fill_droneid_slot(struct mesh_band_partition *p, int slot, int count)
{
	p->chan_start = -1;
	p->chan_end = -1;
	p->filter_mhz = 0;
	p->overlap_mhz = 0;

	if (count <= 1) {
		p->band_mask = MESH_BAND_2G4 | MESH_BAND_5G;
		p->band_id = -1;
		p->freq_start_mhz = 2400;
		p->freq_end_mhz = 5850;
		p->lo_mhz = 0;
		snprintf(p->band_mode, sizeof(p->band_mode), "dual");
		snprintf(p->label, sizeof(p->label), "2.4+5.8 GHz");
		return;
	}

	if ((slot % 2) == 0) {
		p->band_mask = MESH_BAND_2G4;
		p->band_id = 0;
		p->freq_start_mhz = 2400;
		p->freq_end_mhz = 2485;
		p->lo_mhz = 2442;
		snprintf(p->band_mode, sizeof(p->band_mode), "2.4g");
		snprintf(p->label, sizeof(p->label), "2.4 GHz (band 0)");
	} else {
		p->band_mask = MESH_BAND_5G;
		p->band_id = 1;
		p->freq_start_mhz = 5725;
		p->freq_end_mhz = 5850;
		p->lo_mhz = 5788;
		snprintf(p->band_mode, sizeof(p->band_mode), "5.8g");
		snprintf(p->label, sizeof(p->label), "5.8 GHz (band 1)");
	}
}

int mesh_partition_compute(const struct mesh_cluster *c, int enabled,
			   const char *role_filter,
			   struct mesh_partition_plan *out)
{
	if (!c || !out)
		return -1;
	memset(out, 0, sizeof(*out));
	out->enabled = enabled ? 1 : 0;

	char canon_filter[MESH_ROLE_MAX] = "";

	if (role_filter && role_filter[0]) {
		if (!normalize_single_role(role_filter, canon_filter, sizeof(canon_filter)))
			return -1;
		snprintf(out->role_filter, sizeof(out->role_filter), "%s", canon_filter);
	}

	/* Collect self + all online paired peers with partitionable roles */
	struct part_node nodes[MESH_PARTITION_MAX];
	int n = 0;

	char rbuf[MESH_ROLE_MAX];

	if (mesh_partition_canonical_role(c->active_svc, c->assigned_role, rbuf, sizeof(rbuf))) {
		if (!canon_filter[0] || strcmp(canon_filter, rbuf) == 0) {
			memset(&nodes[n], 0, sizeof(nodes[n]));
			snprintf(nodes[n].node_id, sizeof(nodes[n].node_id), "%s", c->node_id);
			memcpy(nodes[n].mac, c->mac, 6);
			snprintf(nodes[n].role, sizeof(nodes[n].role), "%s", rbuf);
			n++;
		}
	}

	for (int i = 0; i < MESH_MAX_PEERS && n < MESH_PARTITION_MAX; i++) {
		const struct mesh_peer *p = &c->peers[i];

		if (!p->in_use || !p->paired || !p->online)
			continue;
		if (!mesh_partition_canonical_role(p->active_svc, p->assigned_role, rbuf, sizeof(rbuf)))
			continue;
		if (canon_filter[0] && strcmp(canon_filter, rbuf) != 0)
			continue;
		memset(&nodes[n], 0, sizeof(nodes[n]));
		snprintf(nodes[n].node_id, sizeof(nodes[n].node_id), "%s", p->node_id);
		memcpy(nodes[n].mac, p->mac, 6);
		snprintf(nodes[n].role, sizeof(nodes[n].role), "%s", rbuf);
		n++;
	}

	/* Deterministic sort by (node_id, mac) */
	for (int i = 0; i < n; i++) {
		for (int j = i + 1; j < n; j++) {
			if (compare_part_node(&nodes[j], &nodes[i]) < 0) {
				struct part_node tmp = nodes[i];

				nodes[i] = nodes[j];
				nodes[j] = tmp;
			}
		}
	}

	static const char *const role_groups[] = {
		"esb", "spectrum", "sniffer", "sigwatch", "droneid"
	};

	for (size_t g = 0; g < sizeof(role_groups) / sizeof(role_groups[0]); g++) {
		const char *grp = role_groups[g];
		int idx[MESH_PARTITION_MAX];
		int cnt = 0;

		for (int i = 0; i < n; i++) {
			if (strcmp(nodes[i].role, grp) == 0)
				idx[cnt++] = i;
		}
		if (cnt == 0)
			continue;

		for (int k = 0; k < cnt && out->count < MESH_PARTITION_MAX; k++) {
			struct mesh_band_partition *bp = &out->items[out->count++];

			memset(bp, 0, sizeof(*bp));
			snprintf(bp->node_id, sizeof(bp->node_id), "%s", nodes[idx[k]].node_id);
			snprintf(bp->role, sizeof(bp->role), "%s", grp);

			int eff_slot = out->enabled ? k : 0;
			int eff_count = out->enabled ? cnt : 1;

			bp->slot_index = (uint8_t)eff_slot;
			bp->slot_count = (uint8_t)eff_count;

			if (strcmp(grp, "esb") == 0)
				fill_esb_slot(bp, eff_slot, eff_count);
			else if (strcmp(grp, "spectrum") == 0)
				fill_triband_slot(bp, eff_slot, eff_count, 1);
			else if (strcmp(grp, "sniffer") == 0 || strcmp(grp, "sigwatch") == 0)
				fill_triband_slot(bp, eff_slot, eff_count, 0);
			else if (strcmp(grp, "droneid") == 0)
				fill_droneid_slot(bp, eff_slot, eff_count);
		}
	}

	(void)role_is_partitionable;
	return out->count;
}

const struct mesh_band_partition *mesh_partition_find_node(const struct mesh_partition_plan *plan,
							   const char *node_id)
{
	if (!plan || !node_id || !node_id[0])
		return NULL;
	for (int i = 0; i < plan->count; i++) {
		if (strcmp(plan->items[i].node_id, node_id) == 0)
			return &plan->items[i];
	}
	return NULL;
}

struct psb {
	char *buf;
	size_t cap;
	size_t len;
	int trunc;
};

static void psb_init(struct psb *s, char *buf, size_t cap)
{
	s->buf = buf;
	s->cap = cap;
	s->len = 0;
	s->trunc = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void psb_printf(struct psb *s, const char *fmt, ...)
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

int mesh_partition_format_array_json(const struct mesh_partition_plan *plan,
				     char *buf, size_t cap)
{
	if (!plan || !buf || cap < 4)
		return -1;
	struct psb s;

	psb_init(&s, buf, cap);
	psb_printf(&s, "[");
	for (int i = 0; i < plan->count; i++) {
		const struct mesh_band_partition *p = &plan->items[i];

		if (i > 0)
			psb_printf(&s, ",");
		psb_printf(&s,
			   "{\"node_id\":\"%s\",\"role\":\"%s\",\"slot\":%u,\"slots\":%u,"
			   "\"band_mode\":\"%s\",\"label\":\"%s\",\"band_mask\":%d,"
			   "\"band_id\":%d,\"freq_start_mhz\":%d,\"freq_end_mhz\":%d,"
			   "\"lo_mhz\":%d,\"filter_mhz\":%d,\"overlap_mhz\":%d",
			   p->node_id, p->role, (unsigned)p->slot_index, (unsigned)p->slot_count,
			   p->band_mode, p->label, p->band_mask, p->band_id,
			   p->freq_start_mhz, p->freq_end_mhz, p->lo_mhz,
			   p->filter_mhz, p->overlap_mhz);
		if (p->chan_start >= 0 && p->chan_end >= 0)
			psb_printf(&s, ",\"chan_start\":%d,\"chan_end\":%d",
				   p->chan_start, p->chan_end);
		psb_printf(&s, "}");
	}
	psb_printf(&s, "]");
	if (s.trunc)
		return -1;
	return (int)s.len;
}

int mesh_partition_format_json(const struct mesh_partition_plan *plan,
			       char *buf, size_t cap)
{
	if (!plan || !buf || cap < 64)
		return -1;
	struct psb s;

	psb_init(&s, buf, cap);
	psb_printf(&s, "{\"ok\":true,\"enabled\":%s,\"role\":\"%s\",\"count\":%d,\"partitions\":",
		   plan->enabled ? "true" : "false",
		   plan->role_filter, plan->count);
	if (s.trunc || s.len + 4 >= s.cap)
		return -1;
	int alen = mesh_partition_format_array_json(plan, s.buf + s.len, s.cap - s.len - 2);

	if (alen < 0)
		return -1;
	s.len += (size_t)alen;
	psb_printf(&s, "}\n");
	if (s.trunc)
		return -1;
	return (int)s.len;
}
