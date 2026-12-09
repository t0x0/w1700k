// SPDX-License-Identifier: MIT
/* Single-thread poll() HTTP/1.1 + SSE server for w1700k-sigwatchd (:57018). */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include "sigwatch.h"

extern const unsigned char sigwatch_web_index_html[];
extern const size_t sigwatch_web_index_html_len;

#define HTTP_MAX_CLIENTS 24
#define REQ_BUF_SZ 8192
#define RESP_BUF_SZ (1024 * 1024)

struct sw_client {
	int fd;
	int is_sse;
	uint64_t last_seq;
	uint64_t last_ms;
	uint64_t stall_since_ms;
	char req[REQ_BUF_SZ];
	size_t req_len;
	uint8_t *resp_heap;
	const uint8_t *resp_ptr;
	size_t resp_len, resp_sent;
};

static void set_nonblock(int fd)
{
	int fl = fcntl(fd, F_GETFL, 0);

	if (fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void client_close(struct sw_client *c)
{
	if (c->fd >= 0)
		close(c->fd);
	free(c->resp_heap);
	memset(c, 0, sizeof(*c));
	c->fd = -1;
}

static void send_resp(struct sw_client *c, int code, const char *status, const char *ctype,
		      const void *body, size_t blen, int copy_body)
{
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %zu\r\n"
			    "Access-Control-Allow-Origin: *\r\n"
			    "Cache-Control: no-store\r\n"
			    "Connection: close\r\n\r\n",
			    code, status, ctype, blen);

	if (hlen < 0 || (size_t)hlen >= sizeof(hdr)) {
		client_close(c);
		return;
	}
	uint8_t *buf = malloc((size_t)hlen + blen);

	if (!buf) {
		client_close(c);
		return;
	}
	memcpy(buf, hdr, (size_t)hlen);
	if (blen > 0 && body)
		memcpy(buf + hlen, body, blen);
	(void)copy_body;
	c->resp_heap = buf;
	c->resp_ptr = buf;
	c->resp_len = (size_t)hlen + blen;
	c->resp_sent = 0;
}

static void write_status_file(struct sw_engine *e, const struct sw_http_cfg *cfg,
			      char *buf, size_t cap, int sse_clients)
{
	if (!cfg->status_path || !cfg->status_path[0])
		return;
	char listen_s[80];
	struct sw_sb sb;

	snprintf(listen_s, sizeof(listen_s), "%s:%d", cfg->listen, cfg->port);
	sw_sb_init(&sb, buf, cap);
	sw_json_status(e, &sb, listen_s, cfg->wifi_src, cfg->ble_dev, cfg->dfs_dev, sse_clients);

	char tmp[PATH_MAX];

	if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", cfg->status_path, (long)getpid()) >= (int)sizeof(tmp))
		return;
	FILE *f = fopen(tmp, "w");

	if (!f)
		return;
	int ok = (fwrite(sb.buf, 1, sb.len, f) == sb.len) && (fputc('\n', f) != EOF);

	if (fclose(f) == 0 && ok)
		rename(tmp, cfg->status_path);
	else
		unlink(tmp);
}

static void handle_post_rules(struct sw_engine *e, struct sw_client *c, const char *body)
{
	char action[24] = "add";

	sw_json_get_str(body, "action", action, sizeof(action));

	if (!strcmp(action, "del_rule")) {
		char id[40] = "";

		if (!sw_json_get_str(body, "id", id, sizeof(id)) || sw_engine_del_custom_rule(e, id) != 0) {
			send_resp(c, 400, "Bad Request", "application/json",
				  "{\"ok\":false,\"error\":\"rule not found\"}", 37, 1);
			return;
		}
		send_resp(c, 200, "OK", "application/json", "{\"ok\":true}", 11, 1);
		return;
	}
	if (!strcmp(action, "add_allow")) {
		char val[48] = "", note[48] = "";

		if (!sw_json_get_str(body, "value", val, sizeof(val)) || !val[0]) {
			send_resp(c, 400, "Bad Request", "application/json",
				  "{\"ok\":false,\"error\":\"missing value\"}", 36, 1);
			return;
		}
		sw_json_get_str(body, "note", note, sizeof(note));
		struct sw_allow_entry a = { 0 };
		uint8_t mb[6];
		int mlen = sw_parse_hex_bytes(val, mb, 6);

		if (mlen == 3 || mlen == 6) {
			a.is_mac = 1;
			memcpy(a.mac, mb, (size_t)mlen);
			a.mac_len = mlen;
		} else {
			a.is_mac = 0;
			snprintf(a.text, sizeof(a.text), "%s", val);
		}
		snprintf(a.note, sizeof(a.note), "%s", note);
		if (sw_engine_add_allow(e, &a) != 0) {
			send_resp(c, 400, "Bad Request", "application/json",
				  "{\"ok\":false,\"error\":\"allowlist full\"}", 37, 1);
			return;
		}
		send_resp(c, 200, "OK", "application/json", "{\"ok\":true}", 11, 1);
		return;
	}
	if (!strcmp(action, "del_allow")) {
		int idx = sw_json_get_int(body, "idx", -1);

		if (sw_engine_del_allow(e, idx) != 0) {
			send_resp(c, 400, "Bad Request", "application/json",
				  "{\"ok\":false,\"error\":\"invalid allow index\"}", 42, 1);
			return;
		}
		send_resp(c, 200, "OK", "application/json", "{\"ok\":true}", 11, 1);
		return;
	}
	if (strcmp(action, "add") != 0 && strcmp(action, "add_rule") != 0) {
		send_resp(c, 400, "Bad Request", "application/json",
			  "{\"ok\":false,\"error\":\"unknown action\"}", 37, 1);
		return;
	}

	/* Add custom rule */
	char id[40] = "", name[64] = "", cat[24] = "WATCHLIST", tier[16] = "HIGH";
	char kind_s[24] = "", val[64] = "";

	if (!sw_json_get_str(body, "kind", kind_s, sizeof(kind_s)) ||
	    !sw_json_get_str(body, "value", val, sizeof(val)) || !val[0]) {
		send_resp(c, 400, "Bad Request", "application/json",
			  "{\"ok\":false,\"error\":\"kind and value required\"}", 46, 1);
		return;
	}
	sw_json_get_str(body, "id", id, sizeof(id));
	sw_json_get_str(body, "name", name, sizeof(name));
	sw_json_get_str(body, "category", cat, sizeof(cat));
	sw_json_get_str(body, "tier", tier, sizeof(tier));

	struct sw_rule r = { 0 };

	snprintf(r.id, sizeof(r.id), "%s", id);
	snprintf(r.name, sizeof(r.name), "%s", name[0] ? name : val);
	r.cat = sw_cat_parse(cat);
	r.tier = sw_tier_parse(tier);
	r.weight = sw_json_get_int(body, "weight", 3);
	if (r.weight < 0) r.weight = 0;
	if (r.weight > 10) r.weight = 10;

	if (!strcmp(kind_s, "oui")) {
		r.kind = SW_MATCH_OUI;
		if (sw_parse_hex_bytes(val, r.bytes, 3) != 3)
			goto bad_val;
	} else if (!strcmp(kind_s, "mac")) {
		r.kind = SW_MATCH_MAC;
		if (sw_parse_hex_bytes(val, r.bytes, 6) != 6)
			goto bad_val;
	} else if (!strcmp(kind_s, "ssid_prefix")) {
		r.kind = SW_MATCH_SSID_PREFIX;
		snprintf(r.text, sizeof(r.text), "%.*s", (int)sizeof(r.text) - 1, val);
	} else if (!strcmp(kind_s, "ssid_sub")) {
		r.kind = SW_MATCH_SSID_SUB;
		snprintf(r.text, sizeof(r.text), "%.*s", (int)sizeof(r.text) - 1, val);
	} else if (!strcmp(kind_s, "ble_name")) {
		r.kind = SW_MATCH_BLE_NAME_SUB;
		snprintf(r.text, sizeof(r.text), "%.*s", (int)sizeof(r.text) - 1, val);
	} else if (!strcmp(kind_s, "ble_uuid16")) {
		r.kind = SW_MATCH_BLE_UUID16;
		if (sw_parse_hex_u16(val, &r.u16) != 0)
			goto bad_val;
	} else if (!strcmp(kind_s, "ble_company")) {
		r.kind = SW_MATCH_BLE_COMPANY;
		if (sw_parse_hex_u16(val, &r.u16) != 0)
			goto bad_val;
	} else if (!strcmp(kind_s, "ble_uuid128")) {
		r.kind = SW_MATCH_BLE_UUID128;
		if (sw_parse_hex_bytes(val, r.bytes, 16) != 16)
			goto bad_val;
	} else {
		goto bad_val;
	}

	if (sw_engine_add_custom_rule(e, &r) != 0) {
		send_resp(c, 400, "Bad Request", "application/json",
			  "{\"ok\":false,\"error\":\"rule table full\"}", 38, 1);
		return;
	}
	send_resp(c, 200, "OK", "application/json", "{\"ok\":true}", 11, 1);
	return;

bad_val:
	send_resp(c, 400, "Bad Request", "application/json",
		  "{\"ok\":false,\"error\":\"invalid kind or value\"}", 44, 1);
}

static int query_param_value(const char *query, const char *key, const char **val_out, size_t *len_out)
{
	if (!query || !key)
		return 0;
	size_t klen = strlen(key);
	const char *p = query;

	while (*p) {
		const char *amp = strchr(p, '&');
		size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);

		if (seg_len > klen && strncmp(p, key, klen) == 0 && p[klen] == '=') {
			*val_out = p + klen + 1;
			*len_out = seg_len - klen - 1;
			return 1;
		}
		if (!amp)
			break;
		p = amp + 1;
	}
	return 0;
}

static void handle_request(struct sw_engine *e, const struct sw_http_cfg *cfg,
			   struct sw_client *c, char *work_buf, size_t work_cap, int sse_clients)
{
	char method[8] = "", path[128] = "";

	if (sscanf(c->req, "%7s %127s", method, path) != 2) {
		send_resp(c, 400, "Bad Request", "text/plain", "bad request\n", 12, 1);
		return;
	}

	const char *body = strstr(c->req, "\r\n\r\n");

	body = body ? body + 4 : "";

	if (!strcmp(method, "OPTIONS")) {
		static const char opt_resp[] =
			"HTTP/1.1 204 No Content\r\n"
			"Access-Control-Allow-Origin: *\r\n"
			"Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
			"Access-Control-Allow-Headers: Content-Type\r\n"
			"Content-Length: 0\r\n"
			"Connection: close\r\n\r\n";
		uint8_t *buf = malloc(sizeof(opt_resp) - 1);

		if (!buf) {
			client_close(c);
			return;
		}
		memcpy(buf, opt_resp, sizeof(opt_resp) - 1);
		c->resp_heap = buf;
		c->resp_ptr = buf;
		c->resp_len = sizeof(opt_resp) - 1;
		c->resp_sent = 0;
		return;
	}

	if (!strcmp(method, "GET") && (!strcmp(path, "/") || !strcmp(path, "/index.html"))) {
		send_resp(c, 200, "OK", "text/html; charset=utf-8",
			  sigwatch_web_index_html, sigwatch_web_index_html_len, 1);
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/api/status")) {
		char listen_s[80];
		struct sw_sb sb;

		snprintf(listen_s, sizeof(listen_s), "%s:%d", cfg->listen, cfg->port);
		sw_sb_init(&sb, work_buf, work_cap);
		sw_json_status(e, &sb, listen_s, cfg->wifi_src, cfg->ble_dev, cfg->dfs_dev, sse_clients);
		send_resp(c, 200, "OK", "application/json", sb.buf, sb.len, 1);
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/api/audit")) {
		struct sw_sb sb;

		sw_sb_init(&sb, work_buf, work_cap);
		sw_json_audit(e, &sb);
		send_resp(c, 200, "OK", "application/json", sb.buf, sb.len, 1);
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/api/airspace")) {
		struct sw_sb sb;

		sw_sb_init(&sb, work_buf, work_cap);
		sw_json_airspace(e, &sb);
		send_resp(c, 200, "OK", "application/json", sb.buf, sb.len, 1);
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/api/sensors")) {
		struct sw_sb sb;

		sw_sb_init(&sb, work_buf, work_cap);
		sw_json_sensors(e, &sb);
		send_resp(c, 200, "OK", "application/json", sb.buf, sb.len, 1);
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/api/snapshot")) {
		char listen_s[80];
		struct sw_sb sb;

		snprintf(listen_s, sizeof(listen_s), "%s:%d", cfg->listen, cfg->port);
		sw_sb_init(&sb, work_buf, work_cap);
		sw_json_snapshot(e, &sb, listen_s, cfg->wifi_src, cfg->ble_dev, cfg->dfs_dev, sse_clients);
		send_resp(c, 200, "OK", "application/json", sb.buf, sb.len, 1);
		return;
	}
	if (!strcmp(method, "GET") && !strncmp(path, "/api/dfs", 8) &&
	    (path[8] == '\0' || path[8] == '?')) {
		uint64_t since = 0;
		const char *sp = strstr(path, "since=");

		if (sp)
			since = strtoull(sp + 6, NULL, 10);
		struct sw_sb sb;

		sw_sb_init(&sb, work_buf, work_cap);
		sw_json_dfs(e, &sb, since);
		send_resp(c, 200, "OK", "application/json", sb.buf, sb.len, 1);
		return;
	}
	if (!strcmp(method, "POST") && !strcmp(path, "/api/dfs")) {
		char action[24] = "";

		sw_json_get_str(body, "action", action, sizeof(action));
		if (!strcmp(action, "test_pulse")) {
			atomic_store(&e->dfs_req_test_pulse, 1);
			send_resp(c, 200, "OK", "application/json", "{\"ok\":true}", 11, 1);
			return;
		}
		if (!strcmp(action, "tune")) {
			int freq = sw_json_get_int(body, "freq_mhz", -1);

			if (freq != 0 && !(freq >= 5000 && freq <= 6000) && !(freq >= 2400 && freq <= 2484)) {
				send_resp(c, 400, "Bad Request", "application/json",
					  "{\"ok\":false,\"error\":\"freq_mhz must be 0, 2400..2484, or 5000..6000\"}",
					  69, 1);
				return;
			}
			atomic_store(&e->dfs_req_freq, freq);
			char resp[64];
			int rlen = snprintf(resp, sizeof(resp), "{\"ok\":true,\"freq_mhz\":%d}", freq);

			send_resp(c, 200, "OK", "application/json", resp, rlen > 0 ? (size_t)rlen : 0, 1);
			return;
		}
		send_resp(c, 400, "Bad Request", "application/json",
			  "{\"ok\":false,\"error\":\"unknown dfs action\"}", 41, 1);
		return;
	}
	if (!strcmp(method, "GET") && !strncmp(path, "/api/sightings", 14) &&
	    (path[14] == '\0' || path[14] == '?')) {
		int matches_only = 0;
		int limit = 0;
		const char *q = (path[14] == '?') ? path + 15 : NULL;
		const char *val = NULL;
		size_t vlen = 0;

		if (query_param_value(q, "matches", &val, &vlen) && vlen == 1 && val[0] == '1')
			matches_only = 1;
		if (query_param_value(q, "limit", &val, &vlen) && vlen > 0 && vlen < 24) {
			char lbuf[24];

			memcpy(lbuf, val, vlen);
			lbuf[vlen] = '\0';
			errno = 0;
			char *end = NULL;
			long v = strtol(lbuf, &end, 10);

			if (end && *end == '\0' && end != lbuf) {
				if (errno == ERANGE)
					limit = (v == LONG_MIN) ? 1 : SW_MAX_SIGHTINGS;
				else if (v < 1)
					limit = 1;
				else if (v > SW_MAX_SIGHTINGS)
					limit = SW_MAX_SIGHTINGS;
				else
					limit = (int)v;
			}
		}
		struct sw_sb sb;

		sw_sb_init(&sb, work_buf, work_cap);
		sw_json_sightings_limited(e, &sb, matches_only, limit);
		send_resp(c, 200, "OK", "application/json", sb.buf, sb.len, 1);
		return;
	}
	if (!strcmp(method, "GET") && !strncmp(path, "/api/alerts", 11) &&
	    (path[11] == '\0' || path[11] == '?')) {
		uint64_t since = 0;
		const char *sp = strstr(path, "since=");

		if (sp)
			since = strtoull(sp + 6, NULL, 10);
		struct sw_sb sb;

		sw_sb_init(&sb, work_buf, work_cap);
		sw_json_alerts(e, &sb, since);
		send_resp(c, 200, "OK", "application/json", sb.buf, sb.len, 1);
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/api/rules")) {
		struct sw_sb sb;

		sw_sb_init(&sb, work_buf, work_cap);
		sw_json_rules(e, &sb);
		send_resp(c, 200, "OK", "application/json", sb.buf, sb.len, 1);
		return;
	}
	if (!strcmp(method, "POST") && !strcmp(path, "/api/rules")) {
		handle_post_rules(e, c, body);
		return;
	}
	if (!strcmp(method, "POST") && !strcmp(path, "/api/clear")) {
		sw_engine_clear(e);
		send_resp(c, 200, "OK", "application/json", "{\"ok\":true}", 11, 1);
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/api/events")) {
		static const char sse_hdr[] =
			"HTTP/1.1 200 OK\r\n"
			"Content-Type: text/event-stream\r\n"
			"Access-Control-Allow-Origin: *\r\n"
			"Cache-Control: no-cache\r\n"
			"Connection: keep-alive\r\n\r\n";

		ssize_t sw = send(c->fd, sse_hdr, sizeof(sse_hdr) - 1, MSG_NOSIGNAL);
		if (sw != (ssize_t)(sizeof(sse_hdr) - 1)) {
			client_close(c);
			return;
		}
		c->is_sse = 1;
		pthread_mutex_lock(&e->lock);
		c->last_seq = e->alert_seq;
		pthread_mutex_unlock(&e->lock);
		return;
	}

	send_resp(c, 404, "Not Found", "application/json", "{\"error\":\"not found\"}", 21, 1);
}

static void sse_push_updates(struct sw_engine *e, const struct sw_http_cfg *cfg,
			     struct sw_client *clients, char *work_buf, size_t work_cap,
			     int sse_clients, int push_status)
{
	if (sse_clients == 0)
		return;

	char listen_s[80];
	struct sw_sb sb;

	uint64_t now_ms = sw_now_ms();

	if (push_status) {
		snprintf(listen_s, sizeof(listen_s), "%s:%d", cfg->listen, cfg->port);
		sw_sb_init(&sb, work_buf, work_cap);
		sw_sb_puts(&sb, "event: status\ndata: ");
		sw_json_status(e, &sb, listen_s, cfg->wifi_src, cfg->ble_dev, cfg->dfs_dev, sse_clients);
		sw_sb_puts(&sb, "\n\n");
		for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
			if (!clients[i].is_sse || clients[i].fd < 0)
				continue;
			ssize_t w = send(clients[i].fd, sb.buf, sb.len, MSG_NOSIGNAL);

			if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
				if (!clients[i].stall_since_ms)
					clients[i].stall_since_ms = now_ms;
				else if (now_ms - clients[i].stall_since_ms > 15000u)
					client_close(&clients[i]);
			} else if (w < 0 || (size_t)w != sb.len) {
				client_close(&clients[i]);
			} else {
				clients[i].stall_since_ms = 0;
			}
		}
	}

	/* Push any new alerts to SSE clients */
	uint64_t cur_seq;

	pthread_mutex_lock(&e->lock);
	cur_seq = e->alert_seq;
	pthread_mutex_unlock(&e->lock);

	for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
		if (!clients[i].is_sse || clients[i].fd < 0 || clients[i].last_seq >= cur_seq)
			continue;
		sw_sb_init(&sb, work_buf, work_cap);
		sw_sb_puts(&sb, "event: alerts\ndata: ");
		sw_json_alerts(e, &sb, clients[i].last_seq);
		sw_sb_puts(&sb, "\n\n");
		ssize_t w = send(clients[i].fd, sb.buf, sb.len, MSG_NOSIGNAL);

		if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			if (!clients[i].stall_since_ms)
				clients[i].stall_since_ms = now_ms;
			else if (now_ms - clients[i].stall_since_ms > 15000u)
				client_close(&clients[i]);
		} else if (w < 0 || (size_t)w != sb.len) {
			client_close(&clients[i]);
		} else {
			clients[i].stall_since_ms = 0;
			clients[i].last_seq = cur_seq;
		}
	}
}

int sw_http_run(struct sw_engine *e, const struct sw_http_cfg *cfg, atomic_int *stopping)
{
	int srv = socket(AF_INET, SOCK_STREAM, 0);

	if (srv < 0)
		return -1;
	int one = 1;

	setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	set_nonblock(srv);

	struct sockaddr_in addr = { 0 };

	addr.sin_family = AF_INET;
	addr.sin_port = htons((uint16_t)cfg->port);
	if (inet_pton(AF_INET, cfg->listen, &addr.sin_addr) != 1)
		addr.sin_addr.s_addr = INADDR_ANY;
	if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(srv, 16) != 0) {
		close(srv);
		return -1;
	}

	char *work_buf = malloc(RESP_BUF_SZ);
	struct sw_client *clients = calloc(HTTP_MAX_CLIENTS, sizeof(*clients));

	if (!work_buf || !clients) {
		free(work_buf);
		free(clients);
		close(srv);
		return -1;
	}

	for (int i = 0; i < HTTP_MAX_CLIENTS; i++)
		clients[i].fd = -1;

	uint64_t last_tick_ms = 0;

	write_status_file(e, cfg, work_buf, RESP_BUF_SZ, 0);

	while (!atomic_load(stopping)) {
		struct pollfd pfds[HTTP_MAX_CLIENTS + 1];
		int nfds = 0;
		int idx_map[HTTP_MAX_CLIENTS + 1];
		int sse_cnt = 0;

		pfds[nfds].fd = srv;
		pfds[nfds].events = POLLIN;
		idx_map[nfds++] = -1;

		for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
			if (clients[i].fd < 0)
				continue;
			if (clients[i].is_sse)
				sse_cnt++;
			pfds[nfds].fd = clients[i].fd;
			pfds[nfds].events = clients[i].resp_ptr ? POLLOUT : POLLIN;
			idx_map[nfds++] = i;
		}

		int r = poll(pfds, (nfds_t)nfds, sse_cnt > 0 ? 250 : 1000);

		if (r > 0) {
			if (pfds[0].revents & POLLIN) {
				int cfd = accept(srv, NULL, NULL);

				if (cfd >= 0) {
					set_nonblock(cfd);
					int placed = 0;

					for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
						if (clients[i].fd < 0) {
							clients[i].fd = cfd;
							clients[i].last_ms = sw_now_ms();
							placed = 1;
							break;
						}
					}
					if (!placed)
						close(cfd);
				}
			}
			for (int k = 1; k < nfds; k++) {
				int ci = idx_map[k];
				struct sw_client *c = &clients[ci];

				if (c->fd < 0)
					continue;
				if (pfds[k].revents & (POLLERR | POLLNVAL)) {
					client_close(c);
					continue;
				}
				if ((pfds[k].revents & POLLHUP) && !(pfds[k].revents & (POLLIN | POLLOUT))) {
					client_close(c);
					continue;
				}
				if ((pfds[k].revents & POLLIN) && !c->resp_ptr) {
					if (c->is_sse) {
						char tmp[64];
						ssize_t g = recv(c->fd, tmp, sizeof(tmp), 0);

						if (g == 0 || (g < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
							client_close(c);
						continue;
					}
					ssize_t g = recv(c->fd, c->req + c->req_len,
							 sizeof(c->req) - 1 - c->req_len, 0);

					if (g < 0) {
						if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
							continue;
						client_close(c);
						continue;
					}
					if (g == 0) {
						client_close(c);
						continue;
					}
					c->req_len += (size_t)g;
					c->req[c->req_len] = '\0';
					char *hdr_end = strstr(c->req, "\r\n\r\n");

					if (hdr_end) {
						size_t hdr_sz = (size_t)(hdr_end + 4 - c->req);
						size_t clen = 0;
						const char *p = c->req;
						int cl_bad = 0;

						while (p < hdr_end) {
							const char *eol = strstr(p, "\r\n");

							if (!eol || eol > hdr_end)
								break;
							if (strncasecmp(p, "Content-Length:", 15) == 0) {
								const char *val = p + 15;

								while (val < eol && (*val == ' ' || *val == '\t'))
									val++;
								if (val == eol || *val < '0' || *val > '9') {
									cl_bad = 1;
									break;
								}
								errno = 0;
								char *end = NULL;
								unsigned long v = strtoul(val, &end, 10);

								if (errno == ERANGE || !end || end > eol) {
									cl_bad = 2;
									break;
								}
								while (end < eol && (*end == ' ' || *end == '\t'))
									end++;
								if (end != eol) {
									cl_bad = 1;
									break;
								}
								if (v > sizeof(c->req) - 1 - hdr_sz) {
									cl_bad = 2;
									break;
								}
								clen = (size_t)v;
								break;
							}
							p = eol + 2;
						}
						if (cl_bad == 1) {
							send_resp(c, 400, "Bad Request", "text/plain", "bad content-length\n", 19, 1);
							continue;
						}
						if (cl_bad == 2) {
							send_resp(c, 413, "Payload Too Large", "text/plain", "too large\n", 10, 1);
							continue;
						}
						if (c->req_len >= hdr_sz + clen) {
							c->req[hdr_sz + clen] = '\0';
							handle_request(e, cfg, c, work_buf, RESP_BUF_SZ, sse_cnt);
						}
					} else if (c->req_len >= sizeof(c->req) - 1) {
						send_resp(c, 413, "Payload Too Large", "text/plain", "too large\n", 10, 1);
					}
				}
				if ((pfds[k].revents & POLLOUT) && c->resp_ptr) {
					ssize_t w = send(c->fd, c->resp_ptr + c->resp_sent,
							 c->resp_len - c->resp_sent, MSG_NOSIGNAL);

					if (w <= 0) {
						if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
							continue;
						client_close(c);
					} else {
						c->resp_sent += (size_t)w;
						if (c->resp_sent >= c->resp_len)
							client_close(c);
					}
				}
			}
		}

		uint64_t now = sw_now_ms();
		for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
			if (clients[i].fd >= 0 && !clients[i].is_sse &&
			    now - clients[i].last_ms > 5000u)
				client_close(&clients[i]);
		}
		int do_status = (now - last_tick_ms >= (sse_cnt > 0 ? 1000u : 2000u));

		if (do_status) {
			last_tick_ms = now;
			sw_engine_tick(e, now);
			write_status_file(e, cfg, work_buf, RESP_BUF_SZ, sse_cnt);
		}
		sse_push_updates(e, cfg, clients, work_buf, RESP_BUF_SZ, sse_cnt, do_status);
	}

	for (int i = 0; i < HTTP_MAX_CLIENTS; i++)
		client_close(&clients[i]);
	free(clients);
	free(work_buf);
	close(srv);
	return 0;
}
