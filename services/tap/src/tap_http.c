// SPDX-License-Identifier: MIT
/*
 * Hardened Single-Thread poll() HTTP/1.1 + SSE + PCAPng Streaming Server
 * for w1700k-tapd (:57033).
 *
 * Security & Robustness:
 *   - Strict HTTP header & Content-Length validation (400/413/501)
 *   - Strict path-traversal rejection (400) + O_NOFOLLOW openat() for PCAPng downloads/deletes
 *   - Chunked streaming from dl_fd (zero multi-MiB RAM buffering)
 *   - Bounded per-client output buffers & closing deadlines
 */
#define _POSIX_C_SOURCE 200809L

#include "tap_http.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#define HTTP_REQ_BUF_SZ   4096u
#define HTTP_MAX_BODY_SZ  2048u
#define HTTP_OUT_INIT_SZ  16384u
#define HTTP_OUT_MAX_SZ   524288u
#define HTTP_IDLE_MS      10000u
#define HTTP_CLOSE_MS     5000u
#define SSE_INTERVAL_MS   1000u
#define STATUS_INTERVAL_MS 2000u
#define INV_CLOSE_RESERVE 96u

/* --------------------------------------------------------------------------
 * Safe String Builder + JSON Escaper
 * -------------------------------------------------------------------------- */

struct sb {
	char  *buf;
	size_t cap;
	size_t len;
	int    truncated;
};

static void sb_init(struct sb *s, char *buf, size_t cap)
{
	s->buf = buf;
	s->cap = cap;
	s->len = 0;
	s->truncated = 0;
	if (cap > 0u)
		buf[0] = '\0';
}

static void sb_puts(struct sb *s, const char *str)
{
	if (!str)
		return;
	size_t n = strlen(str);

	if (n == 0u)
		return;
	if (s->len + 1u >= s->cap) {
		s->truncated = 1;
		return;
	}
	size_t avail = s->cap - s->len - 1u;

	if (n > avail) {
		n = avail;
		s->truncated = 1;
	}
	memcpy(s->buf + s->len, str, n);
	s->len += n;
	s->buf[s->len] = '\0';
}

static void sb_printf(struct sb *s, const char *fmt, ...)
{
	if (s->len + 1u >= s->cap) {
		s->truncated = 1;
		return;
	}
	va_list ap;

	va_start(ap, fmt);
	int w = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);

	va_end(ap);
	if (w > 0) {
		size_t avail = s->cap - s->len - 1u;
		size_t add = (size_t)w;

		if (add > avail) {
			add = avail;
			s->truncated = 1;
		}
		s->len += add;
		s->buf[s->len] = '\0';
	}
}

static void sb_json_str(struct sb *s, const char *str)
{
	sb_puts(s, "\"");
	if (str) {
		for (const unsigned char *p = (const unsigned char *)str; *p; p++) {
			unsigned char c = *p;

			if (c == '"')
				sb_puts(s, "\\\"");
			else if (c == '\\')
				sb_puts(s, "\\\\");
			else if (c == '\b')
				sb_puts(s, "\\b");
			else if (c == '\f')
				sb_puts(s, "\\f");
			else if (c == '\n')
				sb_puts(s, "\\n");
			else if (c == '\r')
				sb_puts(s, "\\r");
			else if (c == '\t')
				sb_puts(s, "\\t");
			else if (c < 0x20u || c >= 0x7fu)
				sb_printf(s, "\\u%04x", (unsigned)c);
			else {
				if (s->len + 2u < s->cap) {
					s->buf[s->len++] = (char)c;
					s->buf[s->len] = '\0';
				} else {
					s->truncated = 1;
				}
			}
		}
	}
	sb_puts(s, "\"");
}

static int sb_elem_check_or_rollback(struct sb *s, size_t mark, int mark_tr)
{
	if (s->truncated || s->cap - s->len < INV_CLOSE_RESERVE) {
		s->len = mark;
		s->buf[mark] = '\0';
		s->truncated = mark_tr;
		return 0;
	}
	return 1;
}

/* --------------------------------------------------------------------------
 * Minimal Strict JSON Key Extractors (for POST /api/capture & /api/control)
 * -------------------------------------------------------------------------- */

static const char *json_find_key(const char *json, const char *key)
{
	if (!json || !key)
		return NULL;
	size_t klen = strlen(key);
	const char *p = json;
	int depth = 0;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return NULL;
	while (*p) {
		if (*p == '"') {
			const char *s = p + 1;
			const char *e = s;

			while (*e && *e != '"') {
				if (*e == '\\' && e[1])
					e += 2;
				else
					e++;
			}
			if (*e != '"')
				return NULL;
			const char *after = e + 1;

			while (*after && isspace((unsigned char)*after))
				after++;
			if (depth == 1 && *after == ':' &&
			    (size_t)(e - s) == klen && memcmp(s, key, klen) == 0) {
				after++;
				while (*after && isspace((unsigned char)*after))
					after++;
				return after;
			}
			p = e + 1;
			continue;
		}
		if (*p == '{' || *p == '[')
			depth++;
		else if (*p == '}' || *p == ']') {
			depth--;
			if (depth <= 0)
				break;
		}
		p++;
	}
	return NULL;
}

static int json_get_str(const char *json, const char *key, char *out, size_t cap)
{
	const char *p = json_find_key(json, key);

	if (!p || *p != '"' || cap == 0u)
		return 0;
	p++;
	size_t i = 0;

	while (*p && *p != '"') {
		if (*p == '\\') {
			p++;
			if (!*p)
				return 0;
			char c = *p++;

			if (c == '"' || c == '\\' || c == '/') {
				if (i + 1u < cap)
					out[i++] = c;
			} else {
				return 0;
			}
		} else {
			if (i + 1u < cap)
				out[i++] = *p;
			p++;
		}
	}
	if (*p != '"')
		return 0;
	out[i] = '\0';
	return 1;
}

static int json_get_bool(const char *json, const char *key, int *out)
{
	const char *p = json_find_key(json, key);

	if (!p || !out)
		return 0;
	if (strncmp(p, "true", 4u) == 0 && !isalnum((unsigned char)p[4])) {
		*out = 1;
		return 1;
	}
	if (strncmp(p, "false", 5u) == 0 && !isalnum((unsigned char)p[5])) {
		*out = 0;
		return 1;
	}
	return 0;
}

/* --------------------------------------------------------------------------
 * Application Lifecycle & JSON Builders
 * -------------------------------------------------------------------------- */

int tap_app_init(struct tap_app *app, const char *listen_addr, int port,
		 const char *ifaces_csv, const char *captures_dir,
		 uint64_t cap_bytes, uint64_t segment_bytes,
		 int demo_mode, const char *replay_path,
		 const char *status_path)
{
	if (!app)
		return -1;
	memset(app, 0, sizeof(*app));
	if (pthread_mutex_init(&app->mu, NULL) != 0)
		return -1;
	snprintf(app->listen_addr, sizeof(app->listen_addr), "%s",
		 (listen_addr && listen_addr[0]) ? listen_addr : TAP_DEFAULT_LISTEN);
	app->port = (port >= 0 && port <= 65535) ? port : TAP_DEFAULT_PORT;
	app->bound_port = app->port;
	if (status_path && status_path[0])
		snprintf(app->status_path, sizeof(app->status_path), "%s", status_path);
	app->start_ms = tap_now_ms();
	atomic_store(&app->stop_flag, 0);

	tap_inventory_init(&app->inv);
	if (tap_capture_init(&app->cap, ifaces_csv, captures_dir, cap_bytes,
			     segment_bytes, demo_mode, replay_path) != 0) {
		pthread_mutex_destroy(&app->mu);
		return -1;
	}
	return 0;
}

void tap_app_destroy(struct tap_app *app)
{
	if (!app)
		return;
	pthread_mutex_lock(&app->mu);
	tap_capture_destroy(&app->cap);
	pthread_mutex_unlock(&app->mu);
	pthread_mutex_destroy(&app->mu);
}

static void append_capture_json(struct sb *sb, const struct tap_ring *r)
{
	sb_puts(sb, "{\"active\":");
	sb_puts(sb, r->active ? "true" : "false");
	sb_puts(sb, ",\"dir\":");
	sb_json_str(sb, r->dir);
	sb_printf(sb, ",\"cap_bytes\":%llu,\"used_bytes\":%llu,\"segment_bytes\":%llu",
		  (unsigned long long)r->cap_bytes,
		  (unsigned long long)r->total_used_bytes,
		  (unsigned long long)r->segment_bytes);
	sb_puts(sb, ",\"active_file\":");
	sb_json_str(sb, r->active_file);
	sb_printf(sb, ",\"frames_written\":%llu,\"bytes_written\":%llu,\"dropped_frames\":%llu,\"file_count\":%zu,\"files\":[",
		  (unsigned long long)r->frames_written,
		  (unsigned long long)r->bytes_written,
		  (unsigned long long)r->dropped_frames,
		  r->file_count);
	for (size_t i = 0; i < r->file_count; i++) {
		if (i > 0u)
			sb_puts(sb, ",");
		sb_puts(sb, "{\"name\":");
		sb_json_str(sb, r->files[i].name);
		sb_printf(sb, ",\"size_bytes\":%llu,\"mtime_s\":%llu,\"active\":%s}",
			  (unsigned long long)r->files[i].size_bytes,
			  (unsigned long long)r->files[i].mtime_s,
			  r->files[i].active ? "true" : "false");
	}
	sb_puts(sb, "]}");
}

size_t tap_build_status_json(struct tap_app *app, char *buf, size_t cap)
{
	struct sb sb;
	uint64_t up_s = (tap_now_ms() - app->start_ms) / 1000u;

	tap_ring_refresh(&app->cap.ring);

	sb_init(&sb, buf, cap);
	sb_puts(&sb, "{\"state\":\"running\",\"mode\":");
	sb_json_str(&sb, tap_capture_mode_str(&app->cap));
	sb_printf(&sb, ",\"port\":%d,\"uptime_s\":%llu,\"bridge_supported\":%s,\"radio_conflict\":false,\"demo_mode\":%s",
		  app->bound_port,
		  (unsigned long long)up_s,
		  app->cap.bridge_supported ? "true" : "false",
		  app->cap.demo_mode ? "true" : "false");

	/* Interfaces */
	sb_puts(&sb, ",\"ifaces\":[");
	for (size_t i = 0; i < app->cap.iface_count; i++) {
		const struct tap_iface_stat *st = &app->cap.ifaces[i];

		if (i > 0u)
			sb_puts(&sb, ",");
		sb_puts(&sb, "{\"name\":");
		sb_json_str(&sb, st->name);
		sb_puts(&sb, ",\"state\":");
		sb_json_str(&sb, tap_iface_state_str(st->state));
		sb_printf(&sb, ",\"in_bridge\":%s,\"rx_packets\":%llu,\"rx_bytes\":%llu,\"pps\":%llu,\"bps\":%llu}",
			  st->in_bridge ? "true" : "false",
			  (unsigned long long)st->rx_packets,
			  (unsigned long long)st->rx_bytes,
			  (unsigned long long)st->pps,
			  (unsigned long long)st->bps);
	}
	sb_puts(&sb, "]");

	/* Totals */
	const struct tap_totals *t = &app->inv.totals;

	sb_printf(&sb, ",\"totals\":{\"frames\":%llu,\"bytes\":%llu,\"lldp\":%llu,\"cdp\":%llu,"
		  "\"vlan_tagged\":%llu,\"arp\":%llu,\"arp_gratuitous\":%llu,"
		  "\"arp_spoof_anomalies\":%llu,\"dhcp\":%llu,\"dns\":%llu,"
		  "\"mdns\":%llu,\"tls_client_hello\":%llu,\"parse_errors\":%llu}",
		  (unsigned long long)t->frames,
		  (unsigned long long)t->bytes,
		  (unsigned long long)t->lldp,
		  (unsigned long long)t->cdp,
		  (unsigned long long)t->vlan_tagged,
		  (unsigned long long)t->arp,
		  (unsigned long long)t->arp_gratuitous,
		  (unsigned long long)t->arp_spoof_anomalies,
		  (unsigned long long)t->dhcp,
		  (unsigned long long)t->dns,
		  (unsigned long long)t->mdns,
		  (unsigned long long)t->tls_client_hello,
		  (unsigned long long)t->parse_errors);

	/* Capture ring */
	sb_puts(&sb, ",\"capture\":");
	append_capture_json(&sb, &app->cap.ring);
	sb_puts(&sb, "}\n");
	return sb.len;
}

size_t tap_build_inventory_json(struct tap_app *app, char *buf, size_t cap)
{
	struct sb sb;
	char mac_s[20], pmac_s[20], ip_s[20], ip2_s[20], ip3_s[20];

	sb_init(&sb, buf, cap);
	sb_puts(&sb, "{\"switches\":[");
	size_t n = 0;

	for (size_t i = 0; i < TAP_MAX_SWITCHES; i++) {
		const struct tap_switch_entry *sw = &app->inv.switches[i];

		if (!sw->in_use)
			continue;
		size_t mark = sb.len;
		int mark_tr = sb.truncated;

		if (n > 0u)
			sb_puts(&sb, ",");
		tap_fmt_mac(sw->src_mac, mac_s, sizeof(mac_s));
		sb_puts(&sb, "{\"proto\":");
		sb_json_str(&sb, sw->proto == TAP_SW_CDP ? "cdp" : "lldp");
		sb_puts(&sb, ",\"iface\":");
		sb_json_str(&sb, sw->iface);
		sb_puts(&sb, ",\"src_mac\":");
		sb_json_str(&sb, mac_s);
		sb_puts(&sb, ",\"chassis_id\":");
		sb_json_str(&sb, sw->chassis_id);
		sb_puts(&sb, ",\"port_id\":");
		sb_json_str(&sb, sw->port_id);
		sb_puts(&sb, ",\"sys_name\":");
		sb_json_str(&sb, sw->sys_name);
		sb_puts(&sb, ",\"sys_desc\":");
		sb_json_str(&sb, sw->sys_desc);
		sb_puts(&sb, ",\"platform\":");
		sb_json_str(&sb, sw->platform);
		sb_puts(&sb, ",\"mgmt_ip\":");
		sb_json_str(&sb, sw->mgmt_ip);
		sb_printf(&sb, ",\"ttl\":%u,\"native_vlan\":%u,\"capabilities\":%u,\"seen_count\":%u,\"last_seen_ms\":%llu}",
			  (unsigned)sw->ttl, (unsigned)sw->native_vlan,
			  (unsigned)sw->capabilities, (unsigned)sw->seen_count,
			  (unsigned long long)sw->last_seen_ms);
		if (!sb_elem_check_or_rollback(&sb, mark, mark_tr))
			break;
		n++;
	}

	sb_puts(&sb, "],\"vlans\":[");
	n = 0;
	for (size_t i = 0; i < TAP_MAX_VLANS; i++) {
		const struct tap_vlan_entry *v = &app->inv.vlans[i];

		if (!v->in_use)
			continue;
		size_t mark = sb.len;
		int mark_tr = sb.truncated;

		if (n > 0u)
			sb_puts(&sb, ",");
		sb_printf(&sb, "{\"vid\":%u,\"outer_vid\":%u,\"tpid\":\"0x%04x\",\"iface\":",
			  (unsigned)v->vid, (unsigned)v->outer_vid, (unsigned)v->tpid);
		sb_json_str(&sb, v->iface);
		sb_printf(&sb, ",\"packets\":%llu,\"bytes\":%llu,\"last_seen_ms\":%llu}",
			  (unsigned long long)v->packets,
			  (unsigned long long)v->bytes,
			  (unsigned long long)v->last_seen_ms);
		if (!sb_elem_check_or_rollback(&sb, mark, mark_tr))
			break;
		n++;
	}

	sb_puts(&sb, "],\"hosts\":[");
	n = 0;
	for (size_t i = 0; i < TAP_MAX_HOSTS; i++) {
		const struct tap_host_entry *h = &app->inv.hosts[i];

		if (!h->in_use)
			continue;
		size_t mark = sb.len;
		int mark_tr = sb.truncated;

		if (n > 0u)
			sb_puts(&sb, ",");
		if (h->ip_be)
			tap_fmt_ipv4(h->ip_be, ip_s, sizeof(ip_s));
		else
			ip_s[0] = '\0';
		tap_fmt_mac(h->mac, mac_s, sizeof(mac_s));
		if (h->has_prev_mac)
			tap_fmt_mac(h->prev_mac, pmac_s, sizeof(pmac_s));
		else
			pmac_s[0] = '\0';
		sb_puts(&sb, "{\"ip\":");
		sb_json_str(&sb, ip_s);
		sb_puts(&sb, ",\"mac\":");
		sb_json_str(&sb, mac_s);
		sb_puts(&sb, ",\"prev_mac\":");
		sb_json_str(&sb, pmac_s);
		sb_printf(&sb, ",\"has_prev_mac\":%s,\"vlan_id\":%u,\"iface\":",
			  h->has_prev_mac ? "true" : "false", (unsigned)h->vlan_id);
		sb_json_str(&sb, h->iface);
		sb_printf(&sb, ",\"arp_count\":%u,\"gratuitous_count\":%u,\"spoof_count\":%u,\"dhcp_count\":%u,\"hostname\":",
			  (unsigned)h->arp_count, (unsigned)h->gratuitous_count,
			  (unsigned)h->spoof_count, (unsigned)h->dhcp_count);
		sb_json_str(&sb, h->hostname);
		sb_puts(&sb, ",\"dhcp_vendor\":");
		sb_json_str(&sb, h->dhcp_vendor);
		sb_puts(&sb, ",\"dhcp_server\":");
		sb_json_str(&sb, h->dhcp_server);
		sb_puts(&sb, ",\"dhcp_subnet\":");
		sb_json_str(&sb, h->dhcp_subnet);
		sb_puts(&sb, ",\"dhcp_fpr\":");
		sb_json_str(&sb, h->dhcp_fpr);
		sb_printf(&sb, ",\"last_seen_ms\":%llu}", (unsigned long long)h->last_seen_ms);
		if (!sb_elem_check_or_rollback(&sb, mark, mark_tr))
			break;
		n++;
	}

	sb_puts(&sb, "],\"dhcp_servers\":[");
	n = 0;
	for (size_t i = 0; i < TAP_MAX_DHCP_SERVERS; i++) {
		const struct tap_dhcp_server_entry *d = &app->inv.dhcp_servers[i];

		if (!d->in_use)
			continue;
		size_t mark = sb.len;
		int mark_tr = sb.truncated;

		if (n > 0u)
			sb_puts(&sb, ",");
		tap_fmt_ipv4(d->server_ip_be, ip_s, sizeof(ip_s));
		tap_fmt_mac(d->mac, mac_s, sizeof(mac_s));
		if (d->subnet_be) tap_fmt_ipv4(d->subnet_be, ip2_s, sizeof(ip2_s)); else ip2_s[0] = '\0';
		if (d->router_be) tap_fmt_ipv4(d->router_be, ip3_s, sizeof(ip3_s)); else ip3_s[0] = '\0';
		sb_puts(&sb, "{\"server_ip\":");
		sb_json_str(&sb, ip_s);
		sb_puts(&sb, ",\"mac\":");
		sb_json_str(&sb, mac_s);
		sb_puts(&sb, ",\"subnet\":");
		sb_json_str(&sb, ip2_s);
		sb_puts(&sb, ",\"router\":");
		sb_json_str(&sb, ip3_s);
		if (d->dns_be) tap_fmt_ipv4(d->dns_be, ip3_s, sizeof(ip3_s)); else ip3_s[0] = '\0';
		sb_puts(&sb, ",\"dns\":");
		sb_json_str(&sb, ip3_s);
		sb_printf(&sb, ",\"offer_ack_count\":%u,\"iface\":", (unsigned)d->offer_ack_count);
		sb_json_str(&sb, d->iface);
		sb_printf(&sb, ",\"last_seen_ms\":%llu}", (unsigned long long)d->last_seen_ms);
		if (!sb_elem_check_or_rollback(&sb, mark, mark_tr))
			break;
		n++;
	}

	sb_puts(&sb, "],\"dns\":[");
	n = 0;
	for (size_t i = 0; i < TAP_MAX_DNS; i++) {
		const struct tap_dns_entry *e = &app->inv.dns[i];

		if (!e->in_use)
			continue;
		size_t mark = sb.len;
		int mark_tr = sb.truncated;

		if (n > 0u)
			sb_puts(&sb, ",");
		if (e->src_ip_be) tap_fmt_ipv4(e->src_ip_be, ip_s, sizeof(ip_s)); else ip_s[0] = '\0';
		if (e->answer_ip_be) tap_fmt_ipv4(e->answer_ip_be, ip2_s, sizeof(ip2_s)); else ip2_s[0] = '\0';
		sb_puts(&sb, "{\"proto\":");
		sb_json_str(&sb, e->is_mdns ? "mdns" : "dns");
		sb_puts(&sb, ",\"kind\":");
		sb_json_str(&sb, e->is_response ? "response" : "query");
		sb_printf(&sb, ",\"qtype\":%u,\"qname\":", (unsigned)e->qtype);
		sb_json_str(&sb, e->qname);
		sb_puts(&sb, ",\"src_ip\":");
		sb_json_str(&sb, ip_s);
		sb_puts(&sb, ",\"answer_ip\":");
		sb_json_str(&sb, ip2_s);
		sb_printf(&sb, ",\"count\":%u,\"iface\":", (unsigned)e->count);
		sb_json_str(&sb, e->iface);
		sb_printf(&sb, ",\"last_seen_ms\":%llu}", (unsigned long long)e->last_seen_ms);
		if (!sb_elem_check_or_rollback(&sb, mark, mark_tr))
			break;
		n++;
	}

	sb_puts(&sb, "],\"ja4\":[");
	n = 0;
	for (size_t i = 0; i < TAP_MAX_JA4; i++) {
		const struct tap_ja4_entry *e = &app->inv.ja4[i];

		if (!e->in_use)
			continue;
		size_t mark = sb.len;
		int mark_tr = sb.truncated;

		if (n > 0u)
			sb_puts(&sb, ",");
		if (e->src_ip_be) tap_fmt_ipv4(e->src_ip_be, ip_s, sizeof(ip_s)); else ip_s[0] = '\0';
		if (e->dst_ip_be) tap_fmt_ipv4(e->dst_ip_be, ip2_s, sizeof(ip2_s)); else ip2_s[0] = '\0';
		sb_puts(&sb, "{\"ja4\":");
		sb_json_str(&sb, e->ja4);
		sb_puts(&sb, ",\"tls_ver\":");
		sb_json_str(&sb, e->tls_ver);
		sb_puts(&sb, ",\"sni\":");
		sb_json_str(&sb, e->sni);
		sb_puts(&sb, ",\"alpn\":");
		sb_json_str(&sb, e->alpn);
		sb_printf(&sb, ",\"cipher_count\":%u,\"ext_count\":%u,\"src_ip\":",
			  (unsigned)e->cipher_count, (unsigned)e->ext_count);
		sb_json_str(&sb, ip_s);
		sb_puts(&sb, ",\"dst_ip\":");
		sb_json_str(&sb, ip2_s);
		sb_printf(&sb, ",\"src_port\":%u,\"dst_port\":%u,\"hits\":%u,\"iface\":",
			  (unsigned)e->src_port, (unsigned)e->dst_port, (unsigned)e->hits);
		sb_json_str(&sb, e->iface);
		sb_printf(&sb, ",\"last_seen_ms\":%llu}", (unsigned long long)e->last_seen_ms);
		if (!sb_elem_check_or_rollback(&sb, mark, mark_tr))
			break;
		n++;
	}

	sb_puts(&sb, "]}\n");
	return sb.len;
}

void tap_write_status_file(struct tap_app *app)
{
	if (!app || !app->status_path[0])
		return;
	char tmp[280];
	char buf[2048];
	struct sb sb;

	if (snprintf(tmp, sizeof(tmp), "%s.tmp", app->status_path) >= (int)sizeof(tmp))
		return;

	pthread_mutex_lock(&app->mu);
	sb_init(&sb, buf, sizeof(buf));
	sb_puts(&sb, "{\"state\":\"running\",\"mode\":");
	sb_json_str(&sb, tap_capture_mode_str(&app->cap));
	sb_printf(&sb, ",\"port\":%d,\"bridge_supported\":%s,\"radio_conflict\":false,"
		  "\"frames\":%llu,\"bytes\":%llu,\"arp_spoof_anomalies\":%llu,"
		  "\"capture_active\":%s}\n",
		  app->bound_port,
		  app->cap.bridge_supported ? "true" : "false",
		  (unsigned long long)app->inv.totals.frames,
		  (unsigned long long)app->inv.totals.bytes,
		  (unsigned long long)app->inv.totals.arp_spoof_anomalies,
		  app->cap.ring.active ? "true" : "false");
	pthread_mutex_unlock(&app->mu);

	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	if (fd < 0)
		return;
	size_t off = 0;

	while (off < sb.len) {
		ssize_t w = write(fd, buf + off, sb.len - off);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (w == 0)
			break;
		off += (size_t)w;
	}
	int cerr = close(fd);

	if (off == sb.len && cerr == 0) {
		if (rename(tmp, app->status_path) != 0)
			(void)unlink(tmp);
	} else {
		(void)unlink(tmp);
	}
}

/* --------------------------------------------------------------------------
 * Non-Blocking HTTP/1.1 + SSE + PCAPng Streaming Server
 * -------------------------------------------------------------------------- */

enum http_cli_kind {
	CLI_HTTP = 0,
	CLI_SSE  = 1,
	CLI_FILE = 2
};

struct http_client {
	int                fd;
	enum http_cli_kind kind;
	int                closing;
	uint64_t           last_ms;
	uint64_t           close_deadline_ms;

	char               req[HTTP_REQ_BUF_SZ];
	size_t             req_len;

	uint8_t           *out;
	size_t             out_cap;
	size_t             out_len;
	size_t             out_off;

	int                dl_fd;
	uint64_t           dl_rem;
};

static int set_nonblock(int fd)
{
	int fl = fcntl(fd, F_GETFL, 0);

	if (fl < 0)
		return -1;
	return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void cli_close(struct http_client *c)
{
	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
	if (c->dl_fd >= 0) {
		close(c->dl_fd);
		c->dl_fd = -1;
	}
	free(c->out);
	c->out = NULL;
	c->out_cap = 0;
	c->out_len = 0;
	c->out_off = 0;
	c->req_len = 0;
	c->req[0] = '\0';
	c->closing = 0;
	c->kind = CLI_HTTP;
	c->dl_rem = 0;
}

static int cli_reserve(struct http_client *c, size_t need)
{
	if (c->out_off > 0u) {
		if (c->out_off >= c->out_len) {
			c->out_off = 0;
			c->out_len = 0;
		} else {
			size_t rem = c->out_len - c->out_off;

			memmove(c->out, c->out + c->out_off, rem);
			c->out_len = rem;
			c->out_off = 0;
		}
	}
	if (need > HTTP_OUT_MAX_SZ || c->out_len > HTTP_OUT_MAX_SZ - need)
		return -1;
	if (c->out_len + need <= c->out_cap)
		return 0;
	size_t new_cap = c->out_cap ? c->out_cap : HTTP_OUT_INIT_SZ;

	while (new_cap < c->out_len + need) {
		if (new_cap >= HTTP_OUT_MAX_SZ)
			return -1;
		new_cap *= 2u;
		if (new_cap > HTTP_OUT_MAX_SZ)
			new_cap = HTTP_OUT_MAX_SZ;
	}
	if (c->out_len + need > new_cap)
		return -1;
	uint8_t *p = realloc(c->out, new_cap);

	if (!p)
		return -1;
	c->out = p;
	c->out_cap = new_cap;
	return 0;
}

static int cli_append(struct http_client *c, const void *data, size_t len)
{
	if (len == 0u)
		return 0;
	if (cli_reserve(c, len) != 0)
		return -1;
	memcpy(c->out + c->out_len, data, len);
	c->out_len += len;
	return 0;
}

static void cli_send_resp(struct http_client *c, int code, const char *reason,
			  const char *ctype, const void *body, size_t body_len,
			  const char *extra_hdrs)
{
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-store\r\n"
			    "X-Content-Type-Options: nosniff\r\n"
			    "%s"
			    "Connection: close\r\n\r\n",
			    code, reason, ctype, body_len,
			    extra_hdrs ? extra_hdrs : "");

	if (hlen <= 0 || (size_t)hlen >= sizeof(hdr) ||
	    cli_append(c, hdr, (size_t)hlen) != 0 ||
	    (body && body_len > 0u && cli_append(c, body, body_len) != 0)) {
		cli_close(c);
		return;
	}
	c->closing = 1;
	c->close_deadline_ms = tap_now_ms() + HTTP_CLOSE_MS;
}

static void cli_send_json_err(struct http_client *c, int code, const char *reason, const char *msg)
{
	char body[256];
	struct sb sb;

	sb_init(&sb, body, sizeof(body));
	sb_puts(&sb, "{\"ok\":false,\"error\":");
	sb_json_str(&sb, msg);
	sb_puts(&sb, "}\n");
	cli_send_resp(c, code, reason, "application/json", body, sb.len, NULL);
}

static void cli_start_file_download(struct http_client *c, struct tap_app *app,
				    const char *filename)
{
	if (!tap_filename_valid(filename)) {
		cli_send_json_err(c, 400, "Bad Request", "invalid capture filename");
		return;
	}
	uint64_t fsize = 0;

	pthread_mutex_lock(&app->mu);
	int fd = tap_ring_open_ro(&app->cap.ring, filename, &fsize);

	pthread_mutex_unlock(&app->mu);

	if (fd == -1) {
		cli_send_json_err(c, 400, "Bad Request", "invalid capture filename");
		return;
	}
	if (fd == -2 || fd < 0) {
		cli_send_json_err(c, 404, "Not Found", "capture file not found");
		return;
	}

	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 200 OK\r\n"
			    "Content-Type: application/x-pcapng\r\n"
			    "Content-Disposition: attachment; filename=\"%s\"\r\n"
			    "Content-Length: %llu\r\n"
			    "Cache-Control: no-store\r\n"
			    "X-Content-Type-Options: nosniff\r\n"
			    "Connection: close\r\n\r\n",
			    filename, (unsigned long long)fsize);

	if (hlen <= 0 || (size_t)hlen >= sizeof(hdr) || cli_append(c, hdr, (size_t)hlen) != 0) {
		close(fd);
		cli_close(c);
		return;
	}
	c->kind = CLI_FILE;
	c->dl_fd = fd;
	c->dl_rem = fsize;
	c->closing = 1;
	c->close_deadline_ms = tap_now_ms() + 30000u;
}

static int parse_content_length(const char *hdrs, size_t hdr_len, size_t *out_cl, int *chunked)
{
	*out_cl = 0;
	*chunked = 0;
	int seen_cl = 0;
	const char *p = hdrs;
	const char *end = hdrs + hdr_len;

	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		size_t llen = nl ? (size_t)(nl - p) : (size_t)(end - p);

		if (llen > 0u && p[llen - 1u] == '\r')
			llen--;
		if (llen >= 15u && strncasecmp(p, "Content-Length:", 15u) == 0) {
			if (seen_cl)
				return -1;
			seen_cl = 1;
			const char *v = p + 15u;
			const char *ve = p + llen;

			while (v < ve && (*v == ' ' || *v == '\t'))
				v++;
			if (v == ve || !isdigit((unsigned char)*v))
				return -1;
			size_t val = 0;

			while (v < ve && isdigit((unsigned char)*v)) {
				size_t d = (size_t)(*v - '0');

				if (val > (HTTP_MAX_BODY_SZ * 10u))
					val = HTTP_MAX_BODY_SZ + 1u;
				else
					val = val * 10u + d;
				v++;
			}
			while (v < ve && (*v == ' ' || *v == '\t'))
				v++;
			if (v != ve)
				return -1;
			*out_cl = val;
		} else if (llen >= 18u && strncasecmp(p, "Transfer-Encoding:", 18u) == 0) {
			*chunked = 1;
		}
		if (!nl)
			break;
		p = nl + 1;
	}
	return 0;
}

static int hex_val(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

/* Reject percent-encoded slashes/dots/NULs cleanly while decoding query/path params. */
static int url_decode_strict(const char *src, char *dst, size_t cap)
{
	size_t o = 0;

	for (const char *p = src; *p; p++) {
		if (o + 1u >= cap)
			return -1;
		if (*p == '%') {
			int hi = hex_val(p[1]);
			int lo = p[1] ? hex_val(p[2]) : -1;

			if (hi < 0 || lo < 0)
				return -1;
			unsigned char c = (unsigned char)((hi << 4) | lo);

			if (c == 0u || c == '/' || c == '\\')
				return -1;
			dst[o++] = (char)c;
			p += 2;
		} else {
			if (*p == '/' || *p == '\\')
				return -1;
			dst[o++] = *p;
		}
	}
	dst[o] = '\0';
	return 0;
}

static void handle_http_request(struct tap_app *app, struct http_client *c,
				char *scratch, size_t scratch_cap)
{
	char *hdr_end = strstr(c->req, "\r\n\r\n");

	if (!hdr_end)
		return;
	size_t hdr_len = (size_t)(hdr_end - c->req);
	const char *first_end = strstr(c->req, "\r\n");

	if (!first_end || first_end > hdr_end) {
		cli_send_json_err(c, 400, "Bad Request", "malformed request line");
		return;
	}
	size_t flen = (size_t)(first_end - c->req);

	char req_line[512];
	char method[16] = "";
	char target[512] = "";
	char proto[16] = "";

	if (flen == 0u || flen >= sizeof(req_line)) {
		cli_send_json_err(c, 400, "Bad Request", "malformed request line");
		return;
	}
	memcpy(req_line, c->req, flen);
	req_line[flen] = '\0';
	if (sscanf(req_line, "%15s %511s %15s", method, target, proto) != 3) {
		cli_send_json_err(c, 400, "Bad Request", "malformed request line");
		return;
	}
	if (strncmp(proto, "HTTP/1.", 7u) != 0) {
		cli_send_json_err(c, 400, "Bad Request", "unsupported HTTP version");
		return;
	}

	size_t cl = 0;
	int chunked = 0;

	if (first_end < hdr_end) {
		const char *hdr_start = first_end + 2;
		size_t hdr_slice_len = (size_t)(hdr_end - hdr_start);

		if (parse_content_length(hdr_start, hdr_slice_len, &cl, &chunked) != 0) {
			cli_send_json_err(c, 400, "Bad Request", "invalid Content-Length");
			return;
		}
	}
	if (chunked) {
		cli_send_json_err(c, 501, "Not Implemented", "chunked encoding unsupported");
		return;
	}
	if (cl > HTTP_MAX_BODY_SZ) {
		cli_send_json_err(c, 413, "Payload Too Large", "request body too large");
		return;
	}
	size_t total_need = hdr_len + 4u + cl;

	if (total_need > sizeof(c->req) - 1u) {
		cli_send_json_err(c, 413, "Payload Too Large", "request too large");
		return;
	}
	if (c->req_len < total_need)
		return; /* wait for body */

	char body[HTTP_MAX_BODY_SZ + 1u];

	if (cl > 0u)
		memcpy(body, c->req + hdr_len + 4u, cl);
	body[cl] = '\0';

	/* Split path and query */
	char path[512];
	const char *q = strchr(target, '?');
	size_t plen = q ? (size_t)(q - target) : strlen(target);

	if (plen >= sizeof(path))
		plen = sizeof(path) - 1u;
	memcpy(path, target, plen);
	path[plen] = '\0';

	if (strcmp(method, "GET") == 0) {
		if (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0) {
			cli_send_resp(c, 200, "OK", "text/html; charset=utf-8",
				      tap_web_index_html, tap_web_index_html_len, NULL);
			return;
		}
		if (strcmp(path, "/api/status") == 0) {
			pthread_mutex_lock(&app->mu);
			size_t n = tap_build_status_json(app, scratch, scratch_cap);

			pthread_mutex_unlock(&app->mu);
			cli_send_resp(c, 200, "OK", "application/json", scratch, n, NULL);
			return;
		}
		if (strcmp(path, "/api/inventory") == 0) {
			pthread_mutex_lock(&app->mu);
			size_t n = tap_build_inventory_json(app, scratch, scratch_cap);

			pthread_mutex_unlock(&app->mu);
			cli_send_resp(c, 200, "OK", "application/json", scratch, n, NULL);
			return;
		}
		if (strcmp(path, "/events") == 0) {
			const char *sse_hdr =
				"HTTP/1.1 200 OK\r\n"
				"Content-Type: text/event-stream\r\n"
				"Cache-Control: no-cache\r\n"
				"X-Accel-Buffering: no\r\n"
				"Connection: keep-alive\r\n\r\n";

			if (cli_append(c, sse_hdr, strlen(sse_hdr)) != 0) {
				cli_close(c);
				return;
			}
			c->kind = CLI_SSE;
			c->closing = 0;
			pthread_mutex_lock(&app->mu);
			size_t n = tap_build_status_json(app, scratch, scratch_cap);

			pthread_mutex_unlock(&app->mu);
			if (n > 0u && scratch[n - 1u] == '\n')
				n--;
			if (cli_reserve(c, 20u + n + 2u) != 0 ||
			    cli_append(c, "event: status\ndata: ", 20u) != 0 ||
			    cli_append(c, scratch, n) != 0 ||
			    cli_append(c, "\n\n", 2u) != 0) {
				cli_close(c);
				return;
			}
			return;
		}
		if (strncmp(path, "/api/capture/", 13u) == 0) {
			char decoded[TAP_FILENAME_MAX];

			if (url_decode_strict(path + 13u, decoded, sizeof(decoded)) != 0) {
				cli_send_json_err(c, 400, "Bad Request", "invalid capture filename");
				return;
			}
			cli_start_file_download(c, app, decoded);
			return;
		}
		if (strcmp(path, "/api/capture") == 0 && q && strncmp(q, "?file=", 6u) == 0) {
			char decoded[TAP_FILENAME_MAX];

			if (url_decode_strict(q + 6u, decoded, sizeof(decoded)) != 0) {
				cli_send_json_err(c, 400, "Bad Request", "invalid capture filename");
				return;
			}
			cli_start_file_download(c, app, decoded);
			return;
		}
		cli_send_json_err(c, 404, "Not Found", "unknown endpoint");
		return;
	}

	if (strcmp(method, "POST") == 0) {
		if (strcmp(path, "/api/capture") == 0) {
			char action[32] = "";
			char file[TAP_FILENAME_MAX] = "";

			if (!json_get_str(body, "action", action, sizeof(action))) {
				cli_send_json_err(c, 400, "Bad Request", "missing action");
				return;
			}
			if (strcmp(action, "start") == 0) {
				pthread_mutex_lock(&app->mu);
				int rc = tap_ring_start(&app->cap.ring);
				size_t n = 0;

				if (rc == 0)
					n = tap_build_status_json(app, scratch, scratch_cap);
				pthread_mutex_unlock(&app->mu);
				if (rc != 0) {
					cli_send_json_err(c, 500, "Internal Server Error", "failed to start capture ring");
					return;
				}
				cli_send_resp(c, 200, "OK", "application/json", scratch, n, NULL);
				return;
			}
			if (strcmp(action, "stop") == 0) {
				pthread_mutex_lock(&app->mu);
				tap_ring_stop(&app->cap.ring);
				size_t n = tap_build_status_json(app, scratch, scratch_cap);

				pthread_mutex_unlock(&app->mu);
				cli_send_resp(c, 200, "OK", "application/json", scratch, n, NULL);
				return;
			}
			if (strcmp(action, "delete") == 0) {
				if (!json_get_str(body, "file", file, sizeof(file)) ||
				    !tap_filename_valid(file)) {
					cli_send_json_err(c, 400, "Bad Request", "invalid capture filename");
					return;
				}
				pthread_mutex_lock(&app->mu);
				int rc = tap_ring_delete(&app->cap.ring, file);
				size_t n = (rc == 0) ? tap_build_status_json(app, scratch, scratch_cap) : 0u;

				pthread_mutex_unlock(&app->mu);
				if (rc == -2) {
					cli_send_json_err(c, 404, "Not Found", "capture file not found");
					return;
				}
				if (rc != 0) {
					cli_send_json_err(c, 400, "Bad Request", "invalid capture filename");
					return;
				}
				cli_send_resp(c, 200, "OK", "application/json", scratch, n, NULL);
				return;
			}
			if (strcmp(action, "download") == 0) {
				if (!json_get_str(body, "file", file, sizeof(file))) {
					cli_send_json_err(c, 400, "Bad Request", "missing file");
					return;
				}
				cli_start_file_download(c, app, file);
				return;
			}
			cli_send_json_err(c, 400, "Bad Request", "unknown capture action");
			return;
		}

		if (strcmp(path, "/api/control") == 0) {
			char action[32] = "";

			if (!json_get_str(body, "action", action, sizeof(action))) {
				cli_send_json_err(c, 400, "Bad Request", "missing action");
				return;
			}
			if (strcmp(action, "reset") == 0) {
				pthread_mutex_lock(&app->mu);
				tap_inventory_init(&app->inv);
				for (size_t i = 0; i < app->cap.iface_count; i++) {
					app->cap.ifaces[i].rx_packets = 0;
					app->cap.ifaces[i].rx_bytes = 0;
					app->cap.ifaces[i].prev_packets = 0;
					app->cap.ifaces[i].prev_bytes = 0;
					app->cap.ifaces[i].pps = 0;
					app->cap.ifaces[i].bps = 0;
				}
				size_t n = tap_build_status_json(app, scratch, scratch_cap);

				pthread_mutex_unlock(&app->mu);
				cli_send_resp(c, 200, "OK", "application/json", scratch, n, NULL);
				return;
			}
			if (strcmp(action, "select_iface") == 0 || strcmp(action, "iface") == 0) {
				char ifcsv[128] = "";

				if (!json_get_str(body, "ifaces", ifcsv, sizeof(ifcsv)) &&
				    !json_get_str(body, "iface", ifcsv, sizeof(ifcsv))) {
					cli_send_json_err(c, 400, "Bad Request", "missing iface/ifaces");
					return;
				}
				pthread_mutex_lock(&app->mu);
				int rc = tap_capture_set_ifaces(&app->cap, ifcsv);
				size_t n = (rc == 0) ? tap_build_status_json(app, scratch, scratch_cap) : 0u;

				pthread_mutex_unlock(&app->mu);
				if (rc != 0) {
					cli_send_json_err(c, 400, "Bad Request", "invalid interface list");
					return;
				}
				cli_send_resp(c, 200, "OK", "application/json", scratch, n, NULL);
				return;
			}
			if (strcmp(action, "demo") == 0) {
				int en = 0;

				if (!json_get_bool(body, "enable", &en)) {
					cli_send_json_err(c, 400, "Bad Request", "missing boolean enable");
					return;
				}
				pthread_mutex_lock(&app->mu);
				if (en && app->cap.replay_mode) {
					pthread_mutex_unlock(&app->mu);
					cli_send_json_err(c, 409, "Conflict", "cannot enable demo while replay mode is active");
					return;
				}
				app->cap.demo_mode = en ? 1 : 0;
				app->cap.last_demo_ms = 0;
				app->cap.demo_tick = 0;
				if (app->cap.iface_count > 0u) {
					char csv[128] = "";
					size_t pos = 0;

					for (size_t i = 0; i < app->cap.iface_count; i++) {
						int w = snprintf(csv + pos, sizeof(csv) - pos,
								 "%s%s", i ? "," : "", app->cap.ifaces[i].name);

						if (w > 0 && pos + (size_t)w < sizeof(csv))
							pos += (size_t)w;
					}
					(void)tap_capture_set_ifaces(&app->cap, csv);
				}
				size_t n = tap_build_status_json(app, scratch, scratch_cap);

				pthread_mutex_unlock(&app->mu);
				cli_send_resp(c, 200, "OK", "application/json", scratch, n, NULL);
				return;
			}
			cli_send_json_err(c, 400, "Bad Request", "unknown control action");
			return;
		}
		cli_send_json_err(c, 404, "Not Found", "unknown endpoint");
		return;
	}

	cli_send_json_err(c, 405, "Method Not Allowed", "method not allowed");
}

static void cli_pump_write(struct http_client *c, uint64_t now)
{
	/* Top up output buffer from streaming PCAPng file if active */
	if (c->kind == CLI_FILE && c->dl_fd >= 0 && c->out_off == c->out_len && c->dl_rem > 0u) {
		c->out_off = 0;
		c->out_len = 0;
		if (cli_reserve(c, 8192u) != 0) {
			cli_close(c);
			return;
		}
		size_t chunk = (c->dl_rem < 8192u) ? (size_t)c->dl_rem : 8192u;
		ssize_t r;

		do {
			r = read(c->dl_fd, c->out, chunk);
		} while (r < 0 && errno == EINTR);

		if (r > 0) {
			c->out_len = (size_t)r;
			c->dl_rem -= (uint64_t)r;
		} else {
			c->dl_rem = 0u;
		}
		if (c->dl_rem == 0u) {
			close(c->dl_fd);
			c->dl_fd = -1;
		}
	}

	while (c->out_off < c->out_len) {
		ssize_t w = send(c->fd, c->out + c->out_off, c->out_len - c->out_off, MSG_NOSIGNAL);

		if (w < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return;
			cli_close(c);
			return;
		}
		if (w == 0) {
			cli_close(c);
			return;
		}
		c->out_off += (size_t)w;
		c->last_ms = now;
		if (c->kind == CLI_FILE)
			c->close_deadline_ms = now + 30000u;
	}

	if (c->out_off == c->out_len) {
		c->out_off = 0;
		c->out_len = 0;
		if (c->closing && (c->kind != CLI_FILE || (c->dl_fd < 0 && c->dl_rem == 0u)))
			cli_close(c);
	}
}

int tap_http_serve(struct tap_app *app)
{
	int srv = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (srv < 0)
		return -1;
	int one = 1;

	(void)setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)app->port);
	if (app->listen_addr[0] == '\0') {
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
	} else if (inet_pton(AF_INET, app->listen_addr, &sa.sin_addr) != 1) {
		fprintf(stderr, "w1700k-tapd: invalid --listen IPv4 address: %s\n", app->listen_addr);
		close(srv);
		return -1;
	}

	if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(srv, 16) != 0) {
		close(srv);
		return -1;
	}

	socklen_t slen = sizeof(sa);

	if (getsockname(srv, (struct sockaddr *)&sa, &slen) == 0)
		app->bound_port = (int)ntohs(sa.sin_port);

	tap_write_status_file(app);

	const size_t scratch_cap = 393216u;
	char *scratch = malloc(scratch_cap);
	struct http_client *clients = calloc(TAP_HTTP_MAX_CLIENTS, sizeof(*clients));

	if (!scratch || !clients) {
		free(scratch);
		free(clients);
		close(srv);
		return -1;
	}
	for (size_t i = 0; i < TAP_HTTP_MAX_CLIENTS; i++) {
		clients[i].fd = -1;
		clients[i].dl_fd = -1;
	}

	uint64_t last_sse_ms = tap_now_ms();
	uint64_t last_status_ms = last_sse_ms;

	while (!atomic_load(&app->stop_flag)) {
		struct pollfd pfds[1u + TAP_HTTP_MAX_CLIENTS];
		size_t cmap[1u + TAP_HTTP_MAX_CLIENTS];
		nfds_t nfds = 0;

		pfds[nfds].fd = srv;
		pfds[nfds].events = POLLIN;
		pfds[nfds].revents = 0;
		cmap[nfds] = TAP_HTTP_MAX_CLIENTS;
		nfds++;

		for (size_t i = 0; i < TAP_HTTP_MAX_CLIENTS; i++) {
			if (clients[i].fd < 0)
				continue;
			pfds[nfds].fd = clients[i].fd;
			pfds[nfds].events = POLLIN;
			if (clients[i].out_off < clients[i].out_len ||
			    (clients[i].kind == CLI_FILE && clients[i].dl_rem > 0u))
				pfds[nfds].events |= POLLOUT;
			pfds[nfds].revents = 0;
			cmap[nfds] = i;
			nfds++;
		}

		int pr = poll(pfds, nfds, 100);
		uint64_t now = tap_now_ms();

		if (pr > 0) {
			/* Accept new connections */
			if (pfds[0].revents & POLLIN) {
				while (1) {
					int cfd = accept(srv, NULL, NULL);

					if (cfd < 0)
						break;
					set_nonblock(cfd);
					size_t slot = TAP_HTTP_MAX_CLIENTS;

					for (size_t i = 0; i < TAP_HTTP_MAX_CLIENTS; i++) {
						if (clients[i].fd < 0) {
							slot = i;
							break;
						}
					}
					if (slot == TAP_HTTP_MAX_CLIENTS) {
						close(cfd);
					} else {
						clients[slot].fd = cfd;
						clients[slot].dl_fd = -1;
						clients[slot].kind = CLI_HTTP;
						clients[slot].closing = 0;
						clients[slot].last_ms = now;
						clients[slot].req_len = 0;
						clients[slot].req[0] = '\0';
					}
				}
			}

			/* Service client sockets */
			for (nfds_t k = 1u; k < nfds; k++) {
				struct http_client *c = &clients[cmap[k]];

				if (c->fd < 0)
					continue;
				if (pfds[k].revents & (POLLERR | POLLNVAL)) {
					cli_close(c);
					continue;
				}
				if ((pfds[k].revents & (POLLIN | POLLHUP)) && c->kind == CLI_HTTP && !c->closing) {
					size_t avail = sizeof(c->req) - 1u - c->req_len;

					if (avail == 0u) {
						cli_send_json_err(c, 413, "Payload Too Large", "request headers too large");
					} else {
						ssize_t r = recv(c->fd, c->req + c->req_len, avail, 0);

						if (r < 0) {
							if (errno != EAGAIN && errno != EWOULDBLOCK)
								cli_close(c);
						} else if (r == 0) {
							/* Peer half-closed or closed before sending full request */
							if (c->req_len > 0u && strstr(c->req, "\r\n\r\n") != NULL)
								handle_http_request(app, c, scratch, scratch_cap);
							if (!c->closing && c->out_off == c->out_len)
								cli_close(c);
						} else {
							c->req_len += (size_t)r;
							c->req[c->req_len] = '\0';
							c->last_ms = now;
							if (strstr(c->req, "\r\n\r\n") != NULL)
								handle_http_request(app, c, scratch, scratch_cap);
						}
					}
				} else if ((pfds[k].revents & (POLLIN | POLLHUP)) && c->kind == CLI_SSE) {
					char drain[64];
					ssize_t r = recv(c->fd, drain, sizeof(drain), 0);

					if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) ||
					    (pfds[k].revents & POLLHUP)) {
						cli_close(c);
						continue;
					}
				}
				if (c->fd >= 0 && (pfds[k].revents & POLLOUT ||
						   c->out_off < c->out_len ||
						   (c->kind == CLI_FILE && c->dl_rem > 0u))) {
					cli_pump_write(c, now);
				}
				if (c->fd >= 0 && (pfds[k].revents & POLLHUP) &&
				    c->out_off == c->out_len &&
				    !(c->kind == CLI_FILE && c->dl_rem > 0u)) {
					cli_close(c);
				}
			}
		}

		/* Periodic SSE push */
		if (now - last_sse_ms >= SSE_INTERVAL_MS) {
			last_sse_ms = now;
			int have_sse = 0;

			for (size_t i = 0; i < TAP_HTTP_MAX_CLIENTS; i++) {
				if (clients[i].fd >= 0 && clients[i].kind == CLI_SSE) {
					have_sse = 1;
					break;
				}
			}
			if (have_sse) {
				pthread_mutex_lock(&app->mu);
				size_t n = tap_build_status_json(app, scratch, scratch_cap);

				pthread_mutex_unlock(&app->mu);
				if (n > 0u && scratch[n - 1u] == '\n')
					n--;
				for (size_t i = 0; i < TAP_HTTP_MAX_CLIENTS; i++) {
					struct http_client *c = &clients[i];

					if (c->fd < 0 || c->kind != CLI_SSE)
						continue;
					/* Drop stalled SSE clients whose buffer backs up */
					if (c->out_len - c->out_off > 32768u) {
						cli_close(c);
						continue;
					}
					if (cli_reserve(c, 20u + n + 2u) != 0 ||
					    cli_append(c, "event: status\ndata: ", 20u) != 0 ||
					    cli_append(c, scratch, n) != 0 ||
					    cli_append(c, "\n\n", 2u) != 0) {
						cli_close(c);
						continue;
					}
					cli_pump_write(c, now);
				}
			}
		}

		/* Periodic status.json update for Control Hub */
		if (now - last_status_ms >= STATUS_INTERVAL_MS) {
			last_status_ms = now;
			tap_write_status_file(app);
		}

		/* Idle / closing deadlines */
		for (size_t i = 0; i < TAP_HTTP_MAX_CLIENTS; i++) {
			struct http_client *c = &clients[i];

			if (c->fd < 0)
				continue;
			if (c->closing && now >= c->close_deadline_ms)
				cli_close(c);
			else if (c->kind == CLI_HTTP && !c->closing && now - c->last_ms >= HTTP_IDLE_MS)
				cli_close(c);
		}
	}

	for (size_t i = 0; i < TAP_HTTP_MAX_CLIENTS; i++)
		cli_close(&clients[i]);
	free(clients);
	free(scratch);
	close(srv);
	return 0;
}
