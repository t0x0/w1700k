// SPDX-License-Identifier: MIT
/*
 * Deterministic leader election, failover, peer table management, RF role
 * partitioning, atomic /run/w1700k-mesh/leader.state & state.json writers.
 */
#include "mesh.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

static void sb_init(struct sb *sb, char *buf, size_t cap)
{
	sb->buf = buf;
	sb->cap = cap;
	sb->len = 0;
	sb->truncated = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void sb_puts(struct sb *sb, const char *s)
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

static void sb_printf(struct sb *sb, const char *fmt, ...)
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

static void sb_put_json_str(struct sb *sb, const char *s)
{
	sb_puts(sb, "\"");
	for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			sb_printf(sb, "\\%c", (char)*p);
		else if (*p == '\n')
			sb_puts(sb, "\\n");
		else if (*p == '\r')
			sb_puts(sb, "\\r");
		else if (*p == '\t')
			sb_puts(sb, "\\t");
		else if (*p < 0x20u || *p == 0x7fu)
			sb_printf(sb, "\\u%04x", (unsigned)*p);
		else if (sb->len + 1 < sb->cap) {
			sb->buf[sb->len++] = (char)*p;
			sb->buf[sb->len] = '\0';
		} else {
			sb->truncated = 1;
		}
	}
	sb_puts(sb, "\"");
}

static void sanitize_alias(const char *in, char *out, size_t cap)
{
	if (!in || !in[0]) {
		snprintf(out, cap, "w1700k");
		return;
	}
	size_t n = 0;

	for (const char *p = in; *p && n + 1 < cap && n < 32; p++) {
		if (isalnum((unsigned char)*p) || *p == '-')
			out[n++] = (char)tolower((unsigned char)*p);
	}
	if (n == 0)
		snprintf(out, cap, "w1700k");
	else
		out[n] = '\0';
}

void mesh_cluster_init(struct mesh_cluster *c, const char *node_id,
		       const uint8_t mac[6], const char *alias)
{
	memset(c, 0, sizeof(*c));
	if (mac)
		memcpy(c->mac, mac, 6);
	sanitize_alias(alias, c->floating_alias, sizeof(c->floating_alias));

	if (node_id && mesh_node_id_valid(node_id)) {
		snprintf(c->node_id, sizeof(c->node_id), "%.8s", node_id);
	} else {
		snprintf(c->node_id, sizeof(c->node_id), "%02x%02x",
			 c->mac[4], c->mac[5]);
	}
	snprintf(c->perm_host, sizeof(c->perm_host), "%.8s-%.8s.local",
		 c->floating_alias, c->node_id);

	c->hub_port = MESH_HUB_PORT_DEFAULT;
	c->mesh_port = MESH_UDP_PORT_DEFAULT;
	c->base_prio = MESH_DEFAULT_PRIO;
	c->caps_mask = MESH_CAP_RX | MESH_CAP_SPECTRUM | MESH_CAP_RADAR;
	snprintf(c->active_svc, sizeof(c->active_svc), "idle");
	snprintf(c->assigned_role, sizeof(c->assigned_role), "idle");

	c->trust_mode = MESH_TRUST_OPEN;
	c->beacon_ms = MESH_BEACON_INTERVAL_DEFAULT_MS;
	c->lease_ms = MESH_LEASE_TIMEOUT_DEFAULT_MS;
	c->stepdown_hold_ms = MESH_STEPDOWN_HOLD_DEFAULT_MS;
	c->peer_expire_ms = MESH_PEER_EXPIRE_DEFAULT_MS;

	/* Seed tx_seq monotonically from wall clock if valid so reboots advance seq */
	time_t t = time(NULL);

	c->tx_seq = (t > 1000000) ? ((uint64_t)t << 16) : 1ull;

	/* Standalone default: elect self cleanly as epoch 1 leader */
	c->is_leader = 1;
	c->lease_valid = 1;
	c->epoch = 1;
	snprintf(c->leader_id, sizeof(c->leader_id), "%s", c->node_id);
	c->leader_ip = c->own_ip;
	c->leader_http_port = c->hub_port;
	snprintf(c->leader_host, sizeof(c->leader_host), "%s", c->perm_host);
	c->leader_file_dirty = 1;
	c->state_json_dirty = 1;
}

void mesh_cluster_set_key(struct mesh_cluster *c, const uint8_t key[MESH_KEY_LEN])
{
	if (!c || !key)
		return;
	memcpy(c->key, key, MESH_KEY_LEN);
	c->has_key = 1;
	mesh_key_fingerprint(c->key, c->key_fingerprint);

	/* Key change resets peer authentication & replay state so newly paired peers join cleanly */
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		if (!c->peers[i].in_use)
			continue;
		c->peers[i].paired = 0;
		c->peers[i].hmac_authed = 0;
		memset(&c->peers[i].replay, 0, sizeof(c->peers[i].replay));
		memset(&c->peers[i].esb_replay, 0, sizeof(c->peers[i].esb_replay));
		memset(&c->peers[i].radar_replay, 0, sizeof(c->peers[i].radar_replay));
		memset(&c->peers[i].rmode_replay, 0, sizeof(c->peers[i].rmode_replay));
	}
	c->state_json_dirty = 1;
}

void mesh_cluster_set_local_subnets(struct mesh_cluster *c,
				    const struct mesh_local_subnet *subnets,
				    int count)
{
	if (!c)
		return;
	if (!subnets || count <= 0) {
		c->local_subnet_count = 0;
		return;
	}
	int n = count;

	if (n > MESH_MAX_LAN_IFACES)
		n = MESH_MAX_LAN_IFACES;
	memcpy(c->local_subnets, subnets, (size_t)n * sizeof(*subnets));
	c->local_subnet_count = n;
}

int mesh_cluster_ip_on_local_subnet(const struct mesh_cluster *c,
				    uint32_t ip_host_order)
{
	if (!c || !mesh_ipv4_is_valid_unicast(ip_host_order))
		return 0;
	if ((ip_host_order & 0xff000000u) == 0x7f000000u)
		return 0;
	for (int i = 0; i < c->local_subnet_count; i++) {
		uint32_t mask = c->local_subnets[i].mask;
		uint32_t sub_ip = c->local_subnets[i].ip;

		if (mask == 0 || mask == 0xffffffffu)
			continue;
		if ((ip_host_order & mask) == (sub_ip & mask))
			return 1;
	}
	return 0;
}

int mesh_cluster_set_trust_mode(struct mesh_cluster *c, enum mesh_trust_mode mode,
				uint64_t now_ms)
{
	if (!c || (mode != MESH_TRUST_OPEN && mode != MESH_TRUST_PAIRED))
		return -1;
	c->trust_mode = mode;
	if (mode == MESH_TRUST_PAIRED) {
		/* Immediately drop open-linked peers that have not verified our HMAC-SHA256 PSK */
		for (int i = 0; i < MESH_MAX_PEERS; i++) {
			struct mesh_peer *p = &c->peers[i];

			if (!p->in_use)
				continue;
			if (!p->hmac_authed) {
				p->paired = 0;
				p->is_leader = 0;
				p->desired_role[0] = '\0';
				memset(&p->replay, 0, sizeof(p->replay));
				memset(&p->esb_replay, 0, sizeof(p->esb_replay));
				memset(&p->radar_replay, 0, sizeof(p->radar_replay));
				memset(&p->rmode_replay, 0, sizeof(p->rmode_replay));
			}
		}
	}
	mesh_cluster_elect(c, now_ms);
	c->state_json_dirty = 1;
	return 0;
}

uint16_t mesh_cluster_effective_prio(const struct mesh_cluster *c, uint64_t now_ms)
{
	if (!c)
		return 0;
	if (c->stepdown_until_ms > 0 && now_ms < c->stepdown_until_ms)
		return 0;
	return c->base_prio;
}

static uint64_t next_tx_seq(struct mesh_cluster *c)
{
	c->tx_seq++;
	if (c->tx_seq == 0)
		c->tx_seq = 1;
	return c->tx_seq;
}

void mesh_cluster_build_beacon(struct mesh_cluster *c, uint64_t now_ms,
			       struct mesh_packet *out)
{
	memset(out, 0, sizeof(*out));
	out->version = MESH_PROTO_VERSION;
	out->msg_type = MESH_MSG_BEACON;
	out->flags = 0;
	if (c->has_key)
		out->flags |= MESH_FLAG_AUTH;
	if (c->is_leader && c->lease_valid)
		out->flags |= MESH_FLAG_IS_LEADER;
	if (c->trust_mode == MESH_TRUST_OPEN)
		out->flags |= MESH_FLAG_OPEN_TRUST;
	if (c->rtk_base_active)
		out->flags |= MESH_FLAG_RTK_BASE;

	snprintf(out->node_id, sizeof(out->node_id), "%.8s", c->node_id);
	memcpy(out->mac, c->mac, 6);
	out->http_port = c->hub_port;
	out->mesh_port = c->mesh_port;
	out->leader_prio = mesh_cluster_effective_prio(c, now_ms);
	out->advertise_ip = c->own_ip;
	out->epoch = c->epoch;
	out->seq = next_tx_seq(c);
	out->uptime_s = c->uptime_s;
	out->caps_mask = c->caps_mask;
	out->has_temp = c->has_temp;
	out->temp_c = c->temp_c;
	snprintf(out->active_svc, sizeof(out->active_svc), "%.16s", c->active_svc);
	snprintf(out->assigned_role, sizeof(out->assigned_role), "%.16s", c->assigned_role);
	snprintf(out->perm_host, sizeof(out->perm_host), "%.23s", c->perm_host);
	snprintf(out->serial, sizeof(out->serial), "%s", c->serial);
}

int mesh_cluster_build_role_assign(struct mesh_cluster *c, const char *target_id,
				   const char *role, struct mesh_packet *out)
{
	if (!c || !mesh_node_id_valid(target_id) || !mesh_role_valid(role))
		return -1;
	memset(out, 0, sizeof(*out));
	out->version = MESH_PROTO_VERSION;
	out->msg_type = MESH_MSG_ROLE_ASSIGN;
	out->flags = (c->has_key ? MESH_FLAG_AUTH : 0u) |
		     (c->is_leader ? MESH_FLAG_IS_LEADER : 0u) |
		     (c->trust_mode == MESH_TRUST_OPEN ? MESH_FLAG_OPEN_TRUST : 0u);
	snprintf(out->node_id, sizeof(out->node_id), "%.8s", c->node_id);
	memcpy(out->mac, c->mac, 6);
	out->http_port = c->hub_port;
	out->mesh_port = c->mesh_port;
	out->leader_prio = c->base_prio;
	out->advertise_ip = c->own_ip;
	out->epoch = c->epoch;
	out->seq = next_tx_seq(c);
	out->uptime_s = c->uptime_s;
	out->caps_mask = c->caps_mask;
	snprintf(out->assigned_role, sizeof(out->assigned_role), "%.16s", role);
	snprintf(out->target_node_id, sizeof(out->target_node_id), "%.15s", target_id);
	snprintf(out->perm_host, sizeof(out->perm_host), "%.23s", c->perm_host);
	snprintf(out->serial, sizeof(out->serial), "%s", c->serial);
	return 0;
}

void mesh_cluster_build_stepdown(struct mesh_cluster *c, struct mesh_packet *out)
{
	memset(out, 0, sizeof(*out));
	out->version = MESH_PROTO_VERSION;
	out->msg_type = MESH_MSG_STEPDOWN;
	out->flags = (c->has_key ? MESH_FLAG_AUTH : 0u) |
		     (c->trust_mode == MESH_TRUST_OPEN ? MESH_FLAG_OPEN_TRUST : 0u);
	snprintf(out->node_id, sizeof(out->node_id), "%.8s", c->node_id);
	memcpy(out->mac, c->mac, 6);
	out->http_port = c->hub_port;
	out->mesh_port = c->mesh_port;
	out->leader_prio = 0;
	out->advertise_ip = c->own_ip;
	out->epoch = c->epoch;
	out->seq = next_tx_seq(c);
	out->uptime_s = c->uptime_s;
	out->caps_mask = c->caps_mask;
	snprintf(out->perm_host, sizeof(out->perm_host), "%.23s", c->perm_host);
	snprintf(out->serial, sizeof(out->serial), "%s", c->serial);
}

static struct mesh_peer *find_or_alloc_peer(struct mesh_cluster *c, const char *node_id,
					    int trusted, uint64_t now_ms)
{
	int free_idx = -1;
	int oldest_unpaired = -1;
	uint64_t oldest_unpaired_ms = UINT64_MAX;
	int oldest_offline_paired = -1;
	uint64_t oldest_offline_paired_ms = UINT64_MAX;

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		struct mesh_peer *p = &c->peers[i];

		if (p->in_use) {
			if (strcmp(p->node_id, node_id) == 0)
				return p;
			if (!p->paired && p->last_seen_ms < oldest_unpaired_ms) {
				oldest_unpaired_ms = p->last_seen_ms;
				oldest_unpaired = i;
			}
			if (p->paired && !p->online && p->last_seen_ms < oldest_offline_paired_ms) {
				oldest_offline_paired_ms = p->last_seen_ms;
				oldest_offline_paired = i;
			}
		} else if (free_idx < 0) {
			free_idx = i;
		}
	}

	int slot = free_idx;

	if (slot < 0 && oldest_unpaired >= 0)
		slot = oldest_unpaired;
	/* Never let an untrusted beacon evict any paired peer (online or offline). */
	if (slot < 0 && trusted && oldest_offline_paired >= 0)
		slot = oldest_offline_paired;
	if (slot < 0)
		return NULL;

	struct mesh_peer *p = &c->peers[slot];

	memset(p, 0, sizeof(*p));
	p->in_use = 1;
	snprintf(p->node_id, sizeof(p->node_id), "%.8s", node_id);
	p->last_seen_ms = now_ms;
	return p;
}

static int compare_candidate(uint16_t prio_a, const uint8_t mac_a[6], const char *id_a,
			     uint16_t prio_b, const uint8_t mac_b[6], const char *id_b)
{
	/* Returns > 0 if candidate A outranks candidate B. */
	if (prio_a != prio_b)
		return (prio_a > prio_b) ? 1 : -1;
	int mc = memcmp(mac_a, mac_b, 6);

	if (mc != 0)
		return (mc < 0) ? 1 : -1; /* Lowest MAC wins (matches w1700k-netd) */
	int ic = strcmp(id_a, id_b);

	if (ic != 0)
		return (ic < 0) ? 1 : -1;
	return 0;
}

static int mac_is_valid_unicast(const uint8_t mac[6])
{
	if (mac[0] & 0x01u)
		return 0;
	return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0;
}

/*
 * Process an inbound UDP wire packet.
 * Returns:
 *   1 if accepted & trusted (HMAC-SHA256 authenticated, or LAN sibling in open mode)
 *   0 if recorded as unpaired discovery beacon
 *  -1 if malformed, replay, spoofed, or unauthorized control packet
 */
int mesh_cluster_on_packet(struct mesh_cluster *c, const uint8_t *raw,
			   size_t len, uint32_t src_ip, uint16_t src_port,
			   uint64_t now_ms, int *want_ack_out,
			   struct mesh_packet *ack_pkt_out)
{
	if (want_ack_out)
		*want_ack_out = 0;
	if (!c || !raw)
		return -1;

	struct mesh_packet pkt;

	if (mesh_packet_decode(raw, len, &pkt) != 0)
		return -1;

	/* Reject malformed source IP, zero sequence, invalid MAC, near-wrap epoch, or bogus HTTP port */
	if (!mesh_ipv4_is_valid_unicast(src_ip) || pkt.seq == 0 || pkt.epoch >= UINT64_MAX - 1ull)
		return -1;
	if (!mac_is_valid_unicast(pkt.mac))
		return -1;
	if (pkt.http_port != 0 && !mesh_http_port_valid(pkt.http_port))
		return -1;

	/* Ignore our own multicast/loopback echoes and self-MAC / self-ID spoofs */
	if (memcmp(pkt.mac, c->mac, 6) == 0 || strcmp(pkt.node_id, c->node_id) == 0)
		return -1;

	int hmac_ok = 0;

	if (c->has_key && mesh_packet_verify(raw, len, c->key) == 0)
		hmac_ok = 1;

	/*
	 * Open trust mode (default): auto-link sibling W1700K units across all active
	 * private/disconnected LAN subnets (10/8 incl. 10.77.x.x, 172.16/12, 192.168/16,
	 * 169.254/16, 100.64/10), any directly attached local LAN interface subnet,
	 * plus loopback when explicitly enabled for local tests.
	 * Paired trust mode: open_ok is ALWAYS 0 — strict HMAC-SHA256 required!
	 */
	int open_ok = 0;

	if (!hmac_ok && c->trust_mode == MESH_TRUST_OPEN &&
	    (pkt.flags & MESH_FLAG_OPEN_TRUST)) {
		if (mesh_ipv4_is_private_lan(src_ip) ||
		    mesh_cluster_ip_on_local_subnet(c, src_ip) ||
		    (c->allow_open_loopback && src_ip == 0x7f000001u))
			open_ok = 1;
	}

	int trusted = hmac_ok || open_ok;

	/* Control messages require trust (strict HMAC-SHA256 in paired mode; LAN sibling in open mode) */
	if (pkt.msg_type != MESH_MSG_BEACON && !trusted)
		return -1;

	struct mesh_peer *p = find_or_alloc_peer(c, pkt.node_id, trusted, now_ms);

	if (!p)
		return -1;

	/* Never let an unauthenticated beacon overwrite or de-pair an existing paired peer! */
	if (!trusted && p->paired)
		return -1;
	/* Never let a non-HMAC packet overwrite an HMAC-authenticated peer! */
	if (!hmac_ok && p->paired && p->hmac_authed)
		return -1;
	/* In open mode, reject MAC hijack of an active online peer claiming the same node_id */
	if (!hmac_ok && p->paired && p->online && memcmp(p->mac, pkt.mac, 6) != 0)
		return -1;

	if (trusted) {
		if (mesh_replay_check(&p->replay, pkt.seq) != 0)
			return -1;
	}

	/* Update peer metadata: always keep the actual reachable UDP src_ip when it is a
	 * valid non-loopback unicast address so a peer's secondary/fallback advertise_ip
	 * never breaks DHCP LAN unicast or Hub /peer/<id>/ proxying. Only fall back to
	 * advertise_ip for HMAC-authenticated peers when src_ip is unspecified or loopback. */
	memcpy(p->mac, pkt.mac, 6);
	uint32_t eff_ip = src_ip;

	if (hmac_ok &&
	    (src_ip == 0 || (src_ip & 0xff000000u) == 0x7f000000u) &&
	    pkt.advertise_ip != 0 && mesh_ipv4_is_valid_unicast(pkt.advertise_ip))
		eff_ip = pkt.advertise_ip;

	if (eff_ip != 0)
		p->ip = eff_ip;
	if (pkt.http_port > 0)
		p->http_port = pkt.http_port;
	p->mesh_port = pkt.mesh_port ? pkt.mesh_port : src_port;
	p->uptime_s = pkt.uptime_s;
	p->caps_mask = pkt.caps_mask;
	if (pkt.has_temp) {
		p->has_temp = 1;
		p->temp_c = pkt.temp_c;
	}
	p->last_seen_ms = now_ms;
	p->online = 1;

	if (pkt.perm_host[0])
		snprintf(p->perm_host, sizeof(p->perm_host), "%s", pkt.perm_host);
	else
		snprintf(p->perm_host, sizeof(p->perm_host), "%.8s-%.8s.local",
			 c->floating_alias, p->node_id);
	if (pkt.serial[0])
		mesh_sanitize_serial(pkt.serial, p->serial, sizeof(p->serial));

	if (!trusted) {
		/* Unpaired discovery beacon: display in Fleet UI, never grant cluster authority */
		p->paired = 0;
		p->hmac_authed = 0;
		p->is_leader = 0;
		p->rtk_base_active = 0;
		c->state_json_dirty = 1;
		return 0;
	}

	p->paired = 1;
	p->hmac_authed = hmac_ok ? 1 : 0;
	p->leader_prio = pkt.leader_prio;
	p->epoch = pkt.epoch;
	p->is_leader = (pkt.flags & MESH_FLAG_IS_LEADER) ? 1 : 0;
	if (pkt.active_svc[0])
		snprintf(p->active_svc, sizeof(p->active_svc), "%s", pkt.active_svc);
	if (pkt.msg_type == MESH_MSG_BEACON) {
		int rtk_b = (pkt.flags & MESH_FLAG_RTK_BASE) ? 1 : 0;

		if (p->rtk_base_active != rtk_b) {
			p->rtk_base_active = rtk_b;
			c->state_json_dirty = 1;
		}
		snprintf(p->assigned_role, sizeof(p->assigned_role), "%s", pkt.assigned_role);
	}

	if (pkt.msg_type == MESH_MSG_STEPDOWN) {
		p->leader_prio = 0;
		p->is_leader = 0;
		if (pkt.epoch > c->epoch)
			c->epoch = pkt.epoch;
		mesh_cluster_elect(c, now_ms);
		c->state_json_dirty = 1;
		return 1;
	}

	if (pkt.msg_type == MESH_MSG_ROLE_ASSIGN) {
		if (strcmp(pkt.target_node_id, c->node_id) == 0 &&
		    mesh_role_valid(pkt.assigned_role)) {
			/* Only accept role assignment from the elected leader (or a paired peer
			 * that legitimately outranks both self and any online elected leader
			 * at >= current epoch). Never blindly trust sender-asserted IS_LEADER. */
			int from_leader = 0;

			if (strcmp(p->node_id, c->leader_id) == 0 && pkt.epoch >= c->epoch) {
				from_leader = 1;
			} else if ((pkt.flags & MESH_FLAG_IS_LEADER) && pkt.epoch >= c->epoch) {
				uint16_t self_prio = mesh_cluster_effective_prio(c, now_ms);

				if (compare_candidate(p->leader_prio, p->mac, p->node_id,
						      self_prio, c->mac, c->node_id) > 0) {
					int beats_leader = 1;

					if (!c->is_leader && c->leader_id[0]) {
						for (int i = 0; i < MESH_MAX_PEERS; i++) {
							const struct mesh_peer *lp = &c->peers[i];

							if (lp->in_use && lp->paired && lp->online &&
							    strcmp(lp->node_id, c->leader_id) == 0) {
								if (compare_candidate(p->leader_prio, p->mac, p->node_id,
										      lp->leader_prio, lp->mac, lp->node_id) <= 0)
									beats_leader = 0;
								break;
							}
						}
					}
					from_leader = beats_leader;
				}
			}

			if (from_leader) {
				snprintf(c->assigned_role, sizeof(c->assigned_role), "%s", pkt.assigned_role);
				snprintf(c->pending_role, sizeof(c->pending_role), "%s", pkt.assigned_role);
				c->pending_role_apply = 1;
				c->state_json_dirty = 1;

				if (want_ack_out && ack_pkt_out) {
					memset(ack_pkt_out, 0, sizeof(*ack_pkt_out));
					ack_pkt_out->version = MESH_PROTO_VERSION;
					ack_pkt_out->msg_type = MESH_MSG_ROLE_ACK;
					ack_pkt_out->flags = (c->has_key ? MESH_FLAG_AUTH : 0u) |
							     (c->trust_mode == MESH_TRUST_OPEN ? MESH_FLAG_OPEN_TRUST : 0u);
					snprintf(ack_pkt_out->node_id, sizeof(ack_pkt_out->node_id), "%.8s", c->node_id);
					memcpy(ack_pkt_out->mac, c->mac, 6);
					ack_pkt_out->http_port = c->hub_port;
					ack_pkt_out->mesh_port = c->mesh_port;
					ack_pkt_out->leader_prio = mesh_cluster_effective_prio(c, now_ms);
					ack_pkt_out->advertise_ip = c->own_ip;
					ack_pkt_out->epoch = c->epoch;
					ack_pkt_out->seq = next_tx_seq(c);
					ack_pkt_out->uptime_s = c->uptime_s;
					ack_pkt_out->caps_mask = c->caps_mask;
					snprintf(ack_pkt_out->active_svc, sizeof(ack_pkt_out->active_svc), "%.16s", c->active_svc);
					snprintf(ack_pkt_out->assigned_role, sizeof(ack_pkt_out->assigned_role), "%.16s", c->assigned_role);
					snprintf(ack_pkt_out->target_node_id, sizeof(ack_pkt_out->target_node_id), "%.15s", p->node_id);
					snprintf(ack_pkt_out->perm_host, sizeof(ack_pkt_out->perm_host), "%.23s", c->perm_host);
					snprintf(ack_pkt_out->serial, sizeof(ack_pkt_out->serial), "%s", c->serial);
					*want_ack_out = 1;
				}
			}
		}
		return 1;
	}

	if (pkt.msg_type == MESH_MSG_ROLE_ACK) {
		if (pkt.assigned_role[0]) {
			snprintf(p->assigned_role, sizeof(p->assigned_role), "%s", pkt.assigned_role);
			if (strcmp(p->desired_role, pkt.assigned_role) == 0)
				p->desired_role[0] = '\0';
		}
		c->state_json_dirty = 1;
		return 1;
	}

	/* Beacon: converge election */
	mesh_cluster_elect(c, now_ms);
	c->state_json_dirty = 1;
	return 1;
}

/*
 * Deterministic leader election across self + all live paired peers.
 * Returns 1 if leadership/epoch changed (caller should rewrite leader.state).
 */
int mesh_cluster_elect(struct mesh_cluster *c, uint64_t now_ms)
{
	if (!c)
		return 0;

	/* Expire stale peers */
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		struct mesh_peer *p = &c->peers[i];

		if (!p->in_use)
			continue;
		uint64_t age = (now_ms >= p->last_seen_ms) ? (now_ms - p->last_seen_ms) : 0;

		if (age >= c->lease_ms) {
			if (p->online) {
				p->online = 0;
				p->is_leader = 0;
				/* Reset replay window on offline transition so RTC-less daemon
				 * restarts (tx_seq=1) reconnect immediately instead of waiting
				 * peer_expire_ms (60 s). */
				memset(&p->replay, 0, sizeof(p->replay));
				memset(&p->esb_replay, 0, sizeof(p->esb_replay));
				memset(&p->radar_replay, 0, sizeof(p->radar_replay));
				memset(&p->rmode_replay, 0, sizeof(p->rmode_replay));
				c->state_json_dirty = 1;
			}
		}
		if (age >= c->peer_expire_ms) {
			memset(p, 0, sizeof(*p));
			c->state_json_dirty = 1;
		}
	}

	uint16_t self_prio = mesh_cluster_effective_prio(c, now_ms);
	int best_idx = -1; /* -1 = self */
	uint16_t best_prio = self_prio;
	const uint8_t *best_mac = c->mac;
	const char *best_id = c->node_id;
	uint64_t max_peer_epoch = c->epoch;

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &c->peers[i];

		if (!p->in_use || !p->paired)
			continue;
		if (p->epoch > max_peer_epoch)
			max_peer_epoch = p->epoch;
		if (!p->online)
			continue;
		if (compare_candidate(p->leader_prio, p->mac, p->node_id,
				      best_prio, best_mac, best_id) > 0) {
			best_idx = i;
			best_prio = p->leader_prio;
			best_mac = p->mac;
			best_id = p->node_id;
		}
	}

	int prev_is_leader = c->is_leader;
	int prev_lease = c->lease_valid;
	uint64_t prev_epoch = c->epoch;
	uint32_t prev_leader_ip = c->leader_ip;
	char prev_leader_id[MESH_NODE_ID_MAX];

	snprintf(prev_leader_id, sizeof(prev_leader_id), "%s", c->leader_id);

	if (best_idx < 0) {
		/* Self wins election (including standalone single-unit mode) */
		c->is_leader = 1;
		c->lease_valid = 1;
		if (!prev_is_leader || !prev_lease) {
			c->epoch = (max_peer_epoch < UINT64_MAX - 1ull) ? (max_peer_epoch + 1ull) : (UINT64_MAX - 1ull);
		} else if (max_peer_epoch > c->epoch) {
			c->epoch = (max_peer_epoch < UINT64_MAX - 1ull) ? (max_peer_epoch + 1ull) : (UINT64_MAX - 1ull);
		} else if (c->epoch == 0) {
			c->epoch = 1;
		}
		snprintf(c->leader_id, sizeof(c->leader_id), "%s", c->node_id);
		snprintf(c->leader_serial, sizeof(c->leader_serial), "%s", c->serial);
		c->leader_ip = c->own_ip;
		c->leader_http_port = c->hub_port;
		snprintf(c->leader_host, sizeof(c->leader_host), "%s", c->perm_host);
	} else {
		const struct mesh_peer *w = &c->peers[best_idx];

		c->is_leader = 0;
		c->lease_valid = 0;
		if (w->epoch > c->epoch)
			c->epoch = w->epoch;
		snprintf(c->leader_id, sizeof(c->leader_id), "%s", w->node_id);
		snprintf(c->leader_serial, sizeof(c->leader_serial), "%s", w->serial);
		c->leader_ip = w->ip;
		c->leader_http_port = w->http_port;
		snprintf(c->leader_host, sizeof(c->leader_host), "%s", w->perm_host);
	}

	if (c->is_leader != prev_is_leader ||
	    c->lease_valid != prev_lease ||
	    c->epoch != prev_epoch ||
	    strcmp(c->leader_id, prev_leader_id) != 0) {
		c->leader_file_dirty = 1;
		c->state_json_dirty = 1;
		return 1;
	}
	if (c->leader_ip != prev_leader_ip)
		c->state_json_dirty = 1;
	return 0;
}

void mesh_cluster_stepdown(struct mesh_cluster *c, uint64_t now_ms)
{
	if (!c)
		return;
	c->stepdown_until_ms = now_ms + (uint64_t)c->stepdown_hold_ms;
	c->is_leader = 0;
	c->lease_valid = 0;
	c->leader_file_dirty = 1;
	c->state_json_dirty = 1;
	/* Re-elect immediately in case another paired peer is online */
	mesh_cluster_elect(c, now_ms);
	/* If no other peer is online, remain stepped down (lease_valid=0) until hold expires?
	 * Keep single-unit anti-brick: if NO paired peers exist at all, stay follower only if
	 * a paired peer is online; otherwise immediately resume standalone self-leadership. */
	int have_online_paired = 0;

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		if (c->peers[i].in_use && c->peers[i].paired && c->peers[i].online) {
			have_online_paired = 1;
			break;
		}
	}
	if (have_online_paired && c->is_leader) {
		/* Force yield even if peer also had prio 0 */
		c->is_leader = 0;
		c->lease_valid = 0;
		c->leader_file_dirty = 1;
	}
}

/*
 * Assign an RF role to self or a paired online peer.
 * Returns:
 *   0 if applied locally to self
 *   1 if wire_out populated to send to peer (dst_ip_out / dst_port_out set)
 *  -1 on invalid role/node or peer not paired/online
 */
int mesh_cluster_assign_role(struct mesh_cluster *c, const char *target_id,
			     const char *role, uint64_t now_ms,
			     struct mesh_packet *wire_out,
			     uint32_t *dst_ip_out, uint16_t *dst_port_out)
{
	if (!c || !mesh_node_id_valid(target_id) || !mesh_role_valid(role))
		return -1;

	if (strcmp(target_id, c->node_id) == 0) {
		snprintf(c->assigned_role, sizeof(c->assigned_role), "%s", role);
		snprintf(c->pending_role, sizeof(c->pending_role), "%s", role);
		c->pending_role_apply = 1;
		c->state_json_dirty = 1;
		return 0;
	}

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		struct mesh_peer *p = &c->peers[i];

		if (p->in_use && p->paired && p->online && strcmp(p->node_id, target_id) == 0) {
			snprintf(p->desired_role, sizeof(p->desired_role), "%s", role);
			p->desired_role_sent_ms = now_ms;
			if (wire_out && mesh_cluster_build_role_assign(c, p->node_id, role, wire_out) != 0)
				return -1;
			if (dst_ip_out)
				*dst_ip_out = p->ip;
			if (dst_port_out)
				*dst_port_out = p->mesh_port ? p->mesh_port : MESH_UDP_PORT_DEFAULT;
			c->state_json_dirty = 1;
			return 1;
		}
	}
	return -1;
}

/*
 * Partition distinct RF roles across self and all online paired peers according to a named preset.
 * Respects single /dev/w1700k-sdr owner per unit.
 * Returns count of nodes assigned, or -1 if preset is unknown.
 */
int mesh_cluster_partition_preset(struct mesh_cluster *c, const char *preset,
				  uint64_t now_ms)
{
	static const char *const preset_cuas[] = { "sniffer+sigwatch", "droneid", "elrs", "spectrum" };
	static const char *const preset_dual[] = { "sniffer+sigwatch", "spectrum", "droneid", "esb" };
	static const char *const preset_survey[] = { "spectrum", "sniffer", "radar", "elrs" };
	static const char *const preset_idle[] = { "idle", "idle", "idle", "idle" };
	const char *const *roles = NULL;
	int nroles = 0;

	if (!c || !preset)
		return -1;
	if (strcmp(preset, "counter-uas") == 0) {
		roles = preset_cuas;
		nroles = 4;
	} else if (strcmp(preset, "dual-watch") == 0) {
		roles = preset_dual;
		nroles = 4;
	} else if (strcmp(preset, "survey") == 0) {
		roles = preset_survey;
		nroles = 4;
	} else if (strcmp(preset, "idle") == 0) {
		roles = preset_idle;
		nroles = 4;
	} else {
		return -1;
	}

	/* Assign role[0] to self, role[1..k] deterministically to online paired peers sorted by node_id */
	int peer_order[MESH_MAX_PEERS];
	int np = 0;

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		if (c->peers[i].in_use && c->peers[i].paired && c->peers[i].online)
			peer_order[np++] = i;
	}
	for (int i = 0; i < np; i++) {
		for (int j = i + 1; j < np; j++) {
			if (strcmp(c->peers[peer_order[j]].node_id, c->peers[peer_order[i]].node_id) < 0) {
				int tmp = peer_order[i];

				peer_order[i] = peer_order[j];
				peer_order[j] = tmp;
			}
		}
	}

	snprintf(c->assigned_role, sizeof(c->assigned_role), "%s", roles[0]);
	snprintf(c->pending_role, sizeof(c->pending_role), "%s", roles[0]);
	c->pending_role_apply = 1;

	int assigned = 1;

	for (int i = 0; i < np; i++) {
		const char *r = roles[(i + 1) % nroles];
		struct mesh_peer *p = &c->peers[peer_order[i]];

		snprintf(p->desired_role, sizeof(p->desired_role), "%s", r);
		p->desired_role_sent_ms = 0; /* force immediate transmit on next tick */
		assigned++;
	}
	(void)now_ms;
	c->state_json_dirty = 1;
	return assigned;
}

int mesh_cluster_format_leader_state(const struct mesh_cluster *c,
				     char *buf, size_t cap)
{
	if (!c || !buf || cap < 32)
		return -1;
	int n = snprintf(buf, cap,
			 "role=%s\n"
			 "lease_valid=%d\n"
			 "epoch=%llu\n"
			 "alias=%s\n",
			 (c->is_leader && c->lease_valid) ? "leader" : "follower",
			 (c->is_leader && c->lease_valid) ? 1 : 0,
			 (unsigned long long)c->epoch,
			 c->floating_alias[0] ? c->floating_alias : "w1700k");

	if (n < 0 || (size_t)n >= cap)
		return -1;
	return n;
}

int mesh_write_file_atomic(const char *path, const char *text, int mode)
{
	if (!path || !text)
		return -1;

	char tmp[512];
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());

	if (n < 0 || (size_t)n >= sizeof(tmp))
		return -1;

	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, (mode_t)mode);

	if (fd < 0)
		return -1;
	size_t len = strlen(text);
	size_t written = 0;

	while (written < len) {
		ssize_t w = write(fd, text + written, len - written);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			unlink(tmp);
			return -1;
		}
		written += (size_t)w;
	}
	if (fchmod(fd, (mode_t)mode) != 0) {
		close(fd);
		unlink(tmp);
		return -1;
	}
	if (close(fd) != 0) {
		unlink(tmp);
		return -1;
	}
	if (rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

int mesh_cluster_write_leader_state_atomic(const struct mesh_cluster *c,
					   const char *path)
{
	char buf[256];

	if (mesh_cluster_format_leader_state(c, buf, sizeof(buf)) < 0)
		return -1;
	return mesh_write_file_atomic(path, buf, 0644);
}

static void sb_put_caps(struct sb *sb, uint32_t caps)
{
	sb_puts(sb, "[");
	int first = 1;
	static const struct {
		uint32_t bit;
		const char *name;
	} map[] = {
		{ MESH_CAP_RX, "rx" },
		{ MESH_CAP_TX, "tx" },
		{ MESH_CAP_GPS, "gps" },
		{ MESH_CAP_BLE, "ble" },
		{ MESH_CAP_SPECTRUM, "spectrum" },
		{ MESH_CAP_RADAR, "radar" },
	};

	for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
		if (caps & map[i].bit) {
			if (!first)
				sb_puts(sb, ",");
			first = 0;
			sb_put_json_str(sb, map[i].name);
		}
	}
	sb_puts(sb, "]");
}

int mesh_cluster_format_state_json(const struct mesh_cluster *c, uint64_t now_ms,
				   char *buf, size_t cap)
{
	if (!c || !buf || cap < 128)
		return -1;

	struct sb sb;
	char own_ip_s[20], leader_ip_s[20];
	char mac_s[20];

	mesh_format_ipv4(c->own_ip, own_ip_s, sizeof(own_ip_s));
	mesh_format_ipv4(c->leader_ip, leader_ip_s, sizeof(leader_ip_s));
	snprintf(mac_s, sizeof(mac_s), "%02x:%02x:%02x:%02x:%02x:%02x",
		 c->mac[0], c->mac[1], c->mac[2], c->mac[3], c->mac[4], c->mac[5]);

	int paired_online = 0;
	int discovered_unpaired = 0;

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		if (!c->peers[i].in_use)
			continue;
		if (c->peers[i].paired && c->peers[i].online)
			paired_online++;
		else if (!c->peers[i].paired && c->peers[i].online)
			discovered_unpaired++;
	}

	sb_init(&sb, buf, cap);
	sb_puts(&sb, "{\"version\":1,\"trust_mode\":");
	sb_put_json_str(&sb, c->trust_mode == MESH_TRUST_OPEN ? "open" : "paired");
	sb_puts(&sb, ",\"key_fingerprint\":");
	sb_put_json_str(&sb, c->has_key ? c->key_fingerprint : "");
	sb_puts(&sb, ",\"floating_host\":");
	char fhost[64];

	snprintf(fhost, sizeof(fhost), "%s.local", c->floating_alias[0] ? c->floating_alias : "w1700k");
	sb_put_json_str(&sb, fhost);
	sb_printf(&sb, ",\"is_leader\":%s,\"lease_valid\":%s,\"epoch\":%llu,"
		  "\"cluster_size\":%d,\"unpaired_count\":%d,",
		  c->is_leader ? "true" : "false",
		  c->lease_valid ? "true" : "false",
		  (unsigned long long)c->epoch,
		  1 + paired_online,
		  discovered_unpaired);

	sb_puts(&sb, "\"leader\":{\"node_id\":");
	sb_put_json_str(&sb, c->leader_id);
	sb_puts(&sb, ",\"serial\":");
	sb_put_json_str(&sb, c->leader_serial);
	sb_puts(&sb, ",\"ip\":");
	sb_put_json_str(&sb, c->leader_ip ? leader_ip_s : "");
	sb_printf(&sb, ",\"http_port\":%u,\"perm_host\":", (unsigned)c->leader_http_port);
	sb_put_json_str(&sb, c->leader_host);
	sb_puts(&sb, "},\"self\":{\"node_id\":");
	sb_put_json_str(&sb, c->node_id);
	sb_puts(&sb, ",\"serial\":");
	sb_put_json_str(&sb, c->serial);
	sb_puts(&sb, ",\"mac\":");
	sb_put_json_str(&sb, mac_s);
	sb_puts(&sb, ",\"perm_host\":");
	sb_put_json_str(&sb, c->perm_host);
	sb_puts(&sb, ",\"ip\":");
	sb_put_json_str(&sb, c->own_ip ? own_ip_s : "");
	sb_printf(&sb, ",\"http_port\":%u,\"mesh_port\":%u,\"leader_prio\":%u,\"uptime_s\":%u,"
		  "\"is_leader\":%s,\"active_service\":",
		  (unsigned)c->hub_port, (unsigned)c->mesh_port,
		  (unsigned)mesh_cluster_effective_prio(c, now_ms),
		  (unsigned)c->uptime_s,
		  c->is_leader ? "true" : "false");
	sb_put_json_str(&sb, c->active_svc);
	sb_puts(&sb, ",\"assigned_role\":");
	sb_put_json_str(&sb, c->assigned_role);
	if (c->has_temp)
		sb_printf(&sb, ",\"temp_c\":%d", (int)c->temp_c);
	if (c->has_gps && isfinite(c->lat) && isfinite(c->lon))
		sb_printf(&sb, ",\"lat\":%.6f,\"lon\":%.6f", c->lat, c->lon);
	sb_printf(&sb, ",\"rtk_base_active\":%s,\"caps\":",
		  c->rtk_base_active ? "true" : "false");
	sb_put_caps(&sb, c->caps_mask);
	sb_puts(&sb, "},\"peers\":[");

	int emitted = 0;

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &c->peers[i];

		if (!p->in_use)
			continue;
		char pip[20], pmac[20];

		mesh_format_ipv4(p->ip, pip, sizeof(pip));
		snprintf(pmac, sizeof(pmac), "%02x:%02x:%02x:%02x:%02x:%02x",
			 p->mac[0], p->mac[1], p->mac[2], p->mac[3], p->mac[4], p->mac[5]);
		uint64_t age_ms = (now_ms >= p->last_seen_ms) ? (now_ms - p->last_seen_ms) : 0;

		if (emitted++ > 0)
			sb_puts(&sb, ",");
		sb_puts(&sb, "{\"node_id\":");
		sb_put_json_str(&sb, p->node_id);
		sb_puts(&sb, ",\"serial\":");
		sb_put_json_str(&sb, p->serial);
		sb_puts(&sb, ",\"mac\":");
		sb_put_json_str(&sb, pmac);
		sb_puts(&sb, ",\"perm_host\":");
		sb_put_json_str(&sb, p->perm_host);
		sb_puts(&sb, ",\"ip\":");
		sb_put_json_str(&sb, p->ip ? pip : "");
		sb_printf(&sb, ",\"http_port\":%u,\"mesh_port\":%u,\"paired\":%s,\"auth_mode\":\"%s\",\"online\":%s,"
			  "\"is_leader\":%s,\"leader_prio\":%u,\"epoch\":%llu,\"uptime_s\":%u,"
			  "\"age_ms\":%llu,\"active_service\":",
			  (unsigned)p->http_port, (unsigned)p->mesh_port,
			  p->paired ? "true" : "false",
			  !p->paired ? "none" : (p->hmac_authed ? "hmac" : "open"),
			  p->online ? "true" : "false",
			  (p->paired && p->online && strcmp(p->node_id, c->leader_id) == 0) ? "true" : "false",
			  (unsigned)p->leader_prio,
			  (unsigned long long)p->epoch,
			  (unsigned)p->uptime_s,
			  (unsigned long long)age_ms);
		sb_put_json_str(&sb, p->active_svc);
		sb_puts(&sb, ",\"assigned_role\":");
		sb_put_json_str(&sb, p->assigned_role);
		sb_puts(&sb, ",\"desired_role\":");
		sb_put_json_str(&sb, p->desired_role);
		if (p->has_temp)
			sb_printf(&sb, ",\"temp_c\":%d", (int)p->temp_c);
		if (p->has_gps && isfinite(p->lat) && isfinite(p->lon))
			sb_printf(&sb, ",\"lat\":%.6f,\"lon\":%.6f", p->lat, p->lon);
		sb_printf(&sb, ",\"rtk_base_active\":%s,\"caps\":",
			  p->rtk_base_active ? "true" : "false");
		sb_put_caps(&sb, p->caps_mask);
		sb_puts(&sb, "}");
	}
	sb_puts(&sb, "]}\n");

	if (sb.truncated)
		return -1;
	return (int)sb.len;
}
