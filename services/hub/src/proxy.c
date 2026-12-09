// SPDX-License-Identifier: MIT
/*
 * SSRF-safe mesh peer allowlist parser and HTTP/1.1 upstream request builder
 * for w1700k-hubd's single-origin reverse proxy.
 */
#define _GNU_SOURCE
#include "hub_proxy.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int is_allowed_peer_port(uint16_t port)
{
	/* Allow standard Control Hub port 80 and unprivileged ports >= 1024; block privileged non-HTTP ports (e.g. SSH 22) */
	return port == 80u || port >= 1024u;
}

static int is_valid_unicast_ipv4(const char *ip_s, int allow_loopback, uint32_t *out_be)
{
	struct in_addr a;

	if (!ip_s || !ip_s[0] || inet_pton(AF_INET, ip_s, &a) != 1)
		return 0;
	uint32_t h = ntohl(a.s_addr);

	/* Reject 0.0.0.0/8, loopback 127.0.0.0/8 (unless loopback test bind), multicast/reserved >= 224.0.0.0/4 */
	if ((h & 0xff000000u) == 0u)
		return 0;
	if (!allow_loopback && (h & 0xff000000u) == 0x7f000000u)
		return 0;
	if ((h & 0xe0000000u) == 0xe0000000u)
		return 0;
	if (out_be)
		*out_be = a.s_addr;
	return 1;
}

static const char *obj_find_key(const char *obj, const char *obj_end, const char *key)
{
	size_t klen = strlen(key);
	const char *p = obj;
	int depth = 0;

	while (p < obj_end && isspace((unsigned char)*p))
		p++;
	if (p >= obj_end || *p != '{')
		return NULL;

	while (p < obj_end) {
		if (*p == '"') {
			const char *s = p + 1;
			const char *e = s;

			while (e < obj_end && *e != '"') {
				if (*e == '\\' && e + 1 < obj_end)
					e += 2;
				else
					e++;
			}
			if (e >= obj_end || *e != '"')
				return NULL;
			const char *after = e + 1;

			while (after < obj_end && isspace((unsigned char)*after))
				after++;
			if (depth == 1 && after < obj_end && *after == ':' &&
			    (size_t)(e - s) == klen && memcmp(s, key, klen) == 0) {
				after++;
				while (after < obj_end && isspace((unsigned char)*after))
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

static int obj_get_str(const char *obj, const char *obj_end, const char *key,
		       char *out, size_t cap)
{
	const char *p = obj_find_key(obj, obj_end, key);

	if (!p || p >= obj_end || *p != '"' || cap == 0)
		return 0;
	p++;
	size_t i = 0;

	while (p < obj_end && *p != '"' && i + 1 < cap) {
		if (*p == '\\')
			return 0;
		out[i++] = *p++;
	}
	out[i] = '\0';
	return (p < obj_end && *p == '"');
}

static int obj_get_bool(const char *obj, const char *obj_end, const char *key, int *out)
{
	const char *p = obj_find_key(obj, obj_end, key);

	if (!p || p >= obj_end || !out)
		return 0;
	if ((size_t)(obj_end - p) >= 4 && strncmp(p, "true", 4) == 0) {
		*out = 1;
		return 1;
	}
	if ((size_t)(obj_end - p) >= 5 && strncmp(p, "false", 5) == 0) {
		*out = 0;
		return 1;
	}
	return 0;
}

static int obj_get_u16(const char *obj, const char *obj_end, const char *key, uint16_t *out)
{
	const char *p = obj_find_key(obj, obj_end, key);

	if (!p || p >= obj_end || !isdigit((unsigned char)*p) || !out)
		return 0;
	char *end = NULL;

	errno = 0;
	unsigned long v = strtoul(p, &end, 10);

	if (end == p || end > obj_end || errno == ERANGE || v == 0 || v > 65535u)
		return 0;
	*out = (uint16_t)v;
	return 1;
}

static const char *find_matching_delim(const char *start, const char *limit, char open_c, char close_c)
{
	if (!start || start >= limit || *start != open_c)
		return NULL;
	int depth = 0, in_str = 0, esc = 0;

	for (const char *p = start; p < limit; p++) {
		if (in_str) {
			if (esc)
				esc = 0;
			else if (*p == '\\')
				esc = 1;
			else if (*p == '"')
				in_str = 0;
			continue;
		}
		if (*p == '"') {
			in_str = 1;
		} else if (*p == open_c) {
			depth++;
		} else if (*p == close_c) {
			depth--;
			if (depth == 0)
				return p;
		}
	}
	return NULL;
}

int hub_proxy_node_id_valid(const char *id)
{
	if (!id || !id[0])
		return 0;
	size_t n = 0;

	for (const char *p = id; *p; p++) {
		unsigned char c = (unsigned char)*p;

		if (!isalnum(c) && c != '-' && c != '_')
			return 0;
		if (++n >= 16)
			return 0;
	}
	return 1;
}

int hub_mesh_lookup_peer_ex(const char *mesh_json, const char *node_id,
			    struct hub_peer_entry *out, int allow_loopback)
{
	if (!mesh_json || !hub_proxy_node_id_valid(node_id) || !out)
		return -1;
	memset(out, 0, sizeof(*out));
	const char *end = mesh_json + strlen(mesh_json);
	const char *peers_val = obj_find_key(mesh_json, end, "peers");

	if (!peers_val || peers_val >= end || *peers_val != '[')
		return -1;
	const char *arr_end = find_matching_delim(peers_val, end, '[', ']');

	if (!arr_end)
		return -1;

	const char *p = peers_val + 1;

	while (p < arr_end) {
		while (p < arr_end && *p != '{')
			p++;
		if (p >= arr_end)
			break;
		const char *obj_end = find_matching_delim(p, arr_end, '{', '}');

		if (!obj_end)
			break;
		char id[16] = "";

		if (obj_get_str(p, obj_end + 1, "node_id", id, sizeof(id)) &&
		    strcmp(id, node_id) == 0) {
			int paired = 0, online = 0;
			char ip_s[20] = "";
			uint16_t port = 0;
			uint32_t ip_be = 0;

			obj_get_bool(p, obj_end + 1, "paired", &paired);
			obj_get_bool(p, obj_end + 1, "online", &online);
			obj_get_str(p, obj_end + 1, "ip", ip_s, sizeof(ip_s));
			obj_get_u16(p, obj_end + 1, "http_port", &port);

			if (!paired || !online || !is_allowed_peer_port(port) ||
			    !is_valid_unicast_ipv4(ip_s, allow_loopback, &ip_be))
				return -1;

			snprintf(out->node_id, sizeof(out->node_id), "%s", id);
			snprintf(out->ip_str, sizeof(out->ip_str), "%s", ip_s);
			out->ip_be = ip_be;
			out->http_port = port;
			out->paired = 1;
			out->online = 1;
			return 0;
		}
		p = obj_end + 1;
	}
	return -1;
}

int hub_mesh_lookup_peer(const char *mesh_json, const char *node_id,
			 struct hub_peer_entry *out)
{
	return hub_mesh_lookup_peer_ex(mesh_json, node_id, out, 0);
}

int hub_mesh_parse_leader_ex(const char *mesh_json, struct hub_leader_info *out, int allow_loopback)
{
	if (!mesh_json || !out)
		return -1;
	memset(out, 0, sizeof(*out));
	const char *end = mesh_json + strlen(mesh_json);
	int is_leader = 1;

	obj_get_bool(mesh_json, end, "is_leader", &is_leader);
	out->is_leader = is_leader;

	const char *ldr = obj_find_key(mesh_json, end, "leader");

	if (!ldr || ldr >= end || *ldr != '{')
		return -1;
	const char *ldr_end = find_matching_delim(ldr, end, '{', '}');

	if (!ldr_end)
		return -1;
	char ip_s[20] = "";
	uint16_t port = 80;
	uint32_t ip_be = 0;

	if (!obj_get_str(ldr, ldr_end + 1, "ip", ip_s, sizeof(ip_s)) ||
	    !is_valid_unicast_ipv4(ip_s, allow_loopback, &ip_be))
		return -1;
	(void)obj_get_u16(ldr, ldr_end + 1, "http_port", &port);
	if (!is_allowed_peer_port(port))
		return -1;
	snprintf(out->ip_str, sizeof(out->ip_str), "%s", ip_s);
	out->http_port = port;
	out->valid = 1;
	return 0;
}

int hub_mesh_parse_leader(const char *mesh_json, struct hub_leader_info *out)
{
	return hub_mesh_parse_leader_ex(mesh_json, out, 0);
}

int hub_proxy_path_safe(const char *target)
{
	if (!target || target[0] != '/')
		return 0;
	for (const char *p = target; *p; p++) {
		unsigned char c = (unsigned char)*p;

		if (c <= 0x20u || c >= 0x7fu)
			return 0;
	}
	/* Reject path traversal in path portion (before '?') */
	const char *q = strchr(target, '?');
	size_t plen = q ? (size_t)(q - target) : strlen(target);

	for (size_t i = 0; i < plen; i++) {
		if (target[i] == '\\')
			return 0;
		if (i + 2 <= plen && target[i] == '.' && target[i + 1] == '.') {
			int left_sep = (i == 0 || target[i - 1] == '/');
			int right_sep = (i + 2 == plen || target[i + 2] == '/');

			if (left_sep && right_sep)
				return 0;
		}
		/* Reject truncated/non-hex escapes, NUL (%00), dots (%2e), slashes (%2f), and backslashes (%5c) */
		if (target[i] == '%') {
			if (i + 2 >= plen ||
			    !isxdigit((unsigned char)target[i + 1]) ||
			    !isxdigit((unsigned char)target[i + 2]))
				return 0;
			char h1 = (char)tolower((unsigned char)target[i + 1]);
			char h2 = (char)tolower((unsigned char)target[i + 2]);

			if (h1 == '0' && h2 == '0')
				return 0;
			if (h1 == '2' && (h2 == 'e' || h2 == 'f'))
				return 0;
			if (h1 == '5' && h2 == 'c')
				return 0;
		}
	}
	return 1;
}

int hub_proxy_mesh_subpath_valid(const char *sub)
{
	static const char *const allowed[] = {
		"state", "status", "fleet", "peers",
		"trust",
		"pair/token", "pair/join", "pair/clear",
		"role", "partition", "plan", "stepdown", "config",
		"esb", "esb/diversity", "tracks", "spectrum", "events",
		"cue", "policy", "telemetry",
		"geoloc", "aoa", "tdoa", "rtk", "ota",
		"radar", "radar/mode",
		"ingest/esb", "ingest/track", "ingest/spectrum", "ingest/radar"
	};

	if (!sub || !sub[0])
		return 0;
	for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
		if (strcmp(sub, allowed[i]) == 0)
			return 1;
	}
	return 0;
}

static int hdr_allowed(const char *name, size_t nlen, int is_ws)
{
	static const char *const keep[] = {
		"Content-Type",
		"Accept",
		"Last-Event-ID",
		"Range",
		"If-None-Match",
		"If-Modified-Since"
	};
	static const char *const keep_ws[] = {
		"Sec-WebSocket-Key",
		"Sec-WebSocket-Version",
		"Sec-WebSocket-Protocol"
	};

	for (size_t i = 0; i < sizeof(keep) / sizeof(keep[0]); i++) {
		if (strlen(keep[i]) == nlen && strncasecmp(name, keep[i], nlen) == 0)
			return 1;
	}
	if (is_ws) {
		for (size_t i = 0; i < sizeof(keep_ws) / sizeof(keep_ws[0]); i++) {
			if (strlen(keep_ws[i]) == nlen && strncasecmp(name, keep_ws[i], nlen) == 0)
				return 1;
		}
	}
	return 0;
}

static int hdr_line_safe(const char *line, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)line[i];

		if (c == '\r' || c == '\n' || c >= 0x7fu || (c < 0x20u && c != '\t'))
			return 0;
	}
	return 1;
}

static const char *find_crlf(const char *p, const char *end)
{
	while (p && p + 1 < end) {
		const char *cr = memchr(p, '\r', (size_t)(end - p - 1));

		if (!cr)
			return NULL;
		if (cr[1] == '\n')
			return cr;
		p = cr + 1;
	}
	return NULL;
}

int hub_proxy_is_ws_upgrade(const char *orig_hdrs, size_t orig_hdr_len)
{
	if (!orig_hdrs || orig_hdr_len == 0)
		return 0;
	int has_upgrade = 0;
	int has_key = 0;
	const char *end = orig_hdrs + orig_hdr_len;
	const char *line = find_crlf(orig_hdrs, end);

	while (line && line < end) {
		line += 2;
		if (line >= end)
			break;
		const char *eol = find_crlf(line, end);

		if (!eol)
			eol = end;
		size_t llen = (size_t)(eol - line);
		const char *colon = memchr(line, ':', llen);

		if (colon) {
			size_t nlen = (size_t)(colon - line);
			const char *val = colon + 1;

			while (val < eol && (*val == ' ' || *val == '\t'))
				val++;
			size_t vlen = (size_t)(eol - val);

			while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t'))
				vlen--;
			if (nlen == 7 && strncasecmp(line, "Upgrade", 7) == 0 &&
			    vlen == 9 && strncasecmp(val, "websocket", 9) == 0)
				has_upgrade = 1;
			else if (nlen == 17 && strncasecmp(line, "Sec-WebSocket-Key", 17) == 0 &&
				 vlen >= 16 && vlen <= 64)
				has_key = 1;
		}
		line = eol;
	}
	return has_upgrade && has_key;
}

uint8_t *hub_proxy_build_request(const char *method,
				 const struct hub_proxy_target *tgt,
				 const char *orig_hdrs, size_t orig_hdr_len,
				 const char *body, size_t body_len,
				 size_t *out_len)
{
	if (!method || !tgt || !out_len)
		return NULL;
	*out_len = 0;

	int is_ws = (strcmp(method, "GET") == 0) && hub_proxy_is_ws_upgrade(orig_hdrs, orig_hdr_len);

	/* Bound allocation cleanly: base headers + whitelisted orig headers + body */
	size_t cap = 1024u + orig_hdr_len + body_len;
	uint8_t *buf = malloc(cap);

	if (!buf)
		return NULL;

	size_t pos = 0;
	int n;

	if (is_ws) {
		n = snprintf((char *)buf, cap,
			     "%s %s HTTP/1.1\r\n"
			     "Host: %s:%u\r\n"
			     "Connection: Upgrade\r\n"
			     "Upgrade: websocket\r\n",
			     method, tgt->upstream_path,
			     tgt->dst_ip_str, (unsigned)tgt->dst_port);
	} else {
		n = snprintf((char *)buf, cap,
			     "%s %s HTTP/1.1\r\n"
			     "Host: %s:%u\r\n"
			     "Connection: close\r\n"
			     "Accept-Encoding: identity\r\n",
			     method, tgt->upstream_path,
			     tgt->dst_ip_str, (unsigned)tgt->dst_port);
	}

	if (n <= 0 || (size_t)n >= cap) {
		free(buf);
		return NULL;
	}
	pos = (size_t)n;

	if (tgt->prefix[0]) {
		n = snprintf((char *)buf + pos, cap - pos, "X-Forwarded-Prefix: %s\r\n", tgt->prefix);
		if (n <= 0 || (size_t)n >= cap - pos) {
			free(buf);
			return NULL;
		}
		pos += (size_t)n;
	}

	/* Forward only whitelisted single-line headers with zero bare CR/LF/CTL bytes */
	if (orig_hdrs && orig_hdr_len > 0) {
		const char *end = orig_hdrs + orig_hdr_len;
		const char *line = find_crlf(orig_hdrs, end);

		while (line && line < end) {
			line += 2;
			if (line >= end)
				break;
			const char *eol = find_crlf(line, end);

			if (!eol)
				eol = end;
			size_t llen = (size_t)(eol - line);
			const char *colon = memchr(line, ':', llen);

			if (colon && hdr_allowed(line, (size_t)(colon - line), is_ws)) {
				if (!hdr_line_safe(line, llen)) {
					free(buf);
					return NULL;
				}
				if (pos + llen + 2 < cap) {
					memcpy(buf + pos, line, llen);
					pos += llen;
					buf[pos++] = '\r';
					buf[pos++] = '\n';
				}
			}
			line = eol;
		}
	}

	int needs_cl = (body_len > 0) ||
		       (strcmp(method, "POST") == 0) ||
		       (strcmp(method, "PUT") == 0) ||
		       (strcmp(method, "PATCH") == 0);
	if (needs_cl) {
		n = snprintf((char *)buf + pos, cap - pos, "Content-Length: %zu\r\n", body_len);
		if (n <= 0 || (size_t)n >= cap - pos) {
			free(buf);
			return NULL;
		}
		pos += (size_t)n;
	}

	if (pos + 2 + body_len > cap) {
		free(buf);
		return NULL;
	}
	buf[pos++] = '\r';
	buf[pos++] = '\n';
	if (body_len > 0 && body) {
		memcpy(buf + pos, body, body_len);
		pos += body_len;
	}
	*out_len = pos;
	return buf;
}
