// SPDX-License-Identifier: GPL-2.0-only
/*
 * SigMF v1.x (.sigmf-meta) formatter and bounded HTTP/JSON GPS status fetcher
 * for host/recv/sdr-recv.
 */
#define _GNU_SOURCE
#include "sigmf.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <math.h>
#include <netdb.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define GPS_HTTP_MAX_BYTES 65536u
#define SIGMF_META_BUF_CAP 16384u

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

static void sb_json_str(struct sb *sb, const char *s)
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
		else if (*p < 0x20 || *p == 0x7f)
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

const char *sigmf_native_ci16_datatype(void)
{
	const uint16_t probe = 0x0102u;
	const unsigned char *b = (const unsigned char *)&probe;

	return (b[0] == 0x02u) ? "ci16_le" : "ci16_be";
}

void sigmf_format_utc_now(char *out, size_t cap)
{
	struct timespec ts;
	struct tm tm;

	if (!out || cap == 0)
		return;
	out[0] = '\0';
	if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
		return;
	if (!gmtime_r(&ts.tv_sec, &tm))
		return;
	snprintf(out, cap, "%04d-%02d-%02dT%02d:%02d:%02d.%06ldZ",
		 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
		 tm.tm_hour, tm.tm_min, tm.tm_sec, ts.tv_nsec / 1000L);
}

int sigmf_geo_valid(double lat, double lon)
{
	return isfinite(lat) && isfinite(lon) &&
	       lat >= -90.0 && lat <= 90.0 &&
	       lon >= -180.0 && lon <= 180.0;
}

/* ---- Depth-aware JSON object helpers for GPS status parsing ---------------------------------- */

static const char *obj_find_key(const char *obj, const char *end, const char *key)
{
	size_t klen = strlen(key);
	const char *p = obj;
	int depth = 0;

	while (p < end && isspace((unsigned char)*p))
		p++;
	if (p >= end || *p != '{')
		return NULL;
	while (p < end) {
		if (*p == '"') {
			const char *s = p + 1;
			const char *e = s;

			while (e < end && *e != '"') {
				if (*e == '\\' && e + 1 < end)
					e += 2;
				else
					e++;
			}
			if (e >= end || *e != '"')
				return NULL;
			const char *after = e + 1;

			while (after < end && isspace((unsigned char)*after))
				after++;
			if (depth == 1 && after < end && *after == ':' &&
			    (size_t)(e - s) == klen && memcmp(s, key, klen) == 0) {
				after++;
				while (after < end && isspace((unsigned char)*after))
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

static const char *find_matching_brace(const char *start, const char *end)
{
	if (!start || start >= end || *start != '{')
		return NULL;
	int depth = 0, in_str = 0, esc = 0;

	for (const char *p = start; p < end; p++) {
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
		} else if (*p == '{') {
			depth++;
		} else if (*p == '}') {
			depth--;
			if (depth == 0)
				return p;
		}
	}
	return NULL;
}

static int obj_get_bool(const char *obj, const char *end, const char *key, int *out)
{
	const char *p = obj_find_key(obj, end, key);

	if (!p || p >= end || !out)
		return 0;
	if ((size_t)(end - p) >= 4 && strncmp(p, "true", 4) == 0 &&
	    (p + 4 == end || (!isalnum((unsigned char)p[4]) && p[4] != '_'))) {
		*out = 1;
		return 1;
	}
	if ((size_t)(end - p) >= 5 && strncmp(p, "false", 5) == 0 &&
	    (p + 5 == end || (!isalnum((unsigned char)p[5]) && p[5] != '_'))) {
		*out = 0;
		return 1;
	}
	return 0;
}

static int obj_get_double(const char *obj, const char *end, const char *key, double *out)
{
	const char *p = obj_find_key(obj, end, key);

	if (!p || p >= end || !out)
		return 0;
	if (*p != '-' && *p != '+' && !isdigit((unsigned char)*p))
		return 0;
	char num[64];
	size_t i = 0;

	while (p < end && i + 1 < sizeof(num)) {
		unsigned char c = (unsigned char)*p;

		if (isdigit(c) || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E')
			num[i++] = (char)c;
		else
			break;
		p++;
	}
	num[i] = '\0';
	char *e = NULL;
	double v = strtod(num, &e);

	if (e == num || *e != '\0' || !isfinite(v))
		return 0;
	*out = v;
	return 1;
}

static int obj_get_str(const char *obj, const char *end, const char *key, char *out, size_t cap)
{
	const char *p = obj_find_key(obj, end, key);

	if (!p || p >= end || *p != '"' || cap == 0)
		return 0;
	p++;
	size_t i = 0;

	while (p < end && *p != '"' && i + 1 < cap) {
		if (*p == '\\')
			return 0;
		out[i++] = *p++;
	}
	out[i] = '\0';
	return (p < end && *p == '"');
}

int sigmf_parse_gps_status_json(const char *json, struct sigmf_geo *out,
				char *utc_out, size_t utc_cap)
{
	if (!json || !out)
		return -1;
	memset(out, 0, sizeof(*out));
	if (utc_out && utc_cap > 0)
		utc_out[0] = '\0';

	const char *end = json + strlen(json);
	const char *scope = json;
	const char *scope_end = end;

	/* Prefer w1700k-gpsd nested {"fix": {...}} object if present */
	const char *fix_obj = obj_find_key(json, end, "fix");

	if (fix_obj && fix_obj < end && *fix_obj == '{') {
		const char *fend = find_matching_brace(fix_obj, end);

		if (fend) {
			scope = fix_obj;
			scope_end = fend + 1;
		}
	}

	int valid = 0;

	if (!obj_get_bool(scope, scope_end, "valid", &valid) || !valid)
		return -1;

	double lat = 0.0, lon = 0.0;

	if (!obj_get_double(scope, scope_end, "lat", &lat) ||
	    !obj_get_double(scope, scope_end, "lon", &lon))
		return -1;
	if (!sigmf_geo_valid(lat, lon))
		return -1;

	int have_alt_flag = 1;
	int have_alt_present = obj_get_bool(scope, scope_end, "have_alt", &have_alt_flag);
	double alt = 0.0;
	int got_alt = 0;

	if (!have_alt_present || have_alt_flag) {
		if (obj_get_double(scope, scope_end, "alt_msl", &alt) ||
		    obj_get_double(scope, scope_end, "alt", &alt))
			got_alt = isfinite(alt);
	}

	out->valid = 1;
	out->lat = lat;
	out->lon = lon;
	out->have_alt = got_alt;
	out->alt = got_alt ? alt : 0.0;

	if (utc_out && utc_cap > 0) {
		char dstr[32] = "", tstr[32] = "";

		if (obj_get_str(scope, scope_end, "utc_date", dstr, sizeof(dstr)) &&
		    obj_get_str(scope, scope_end, "utc_time", tstr, sizeof(tstr)) &&
		    strlen(dstr) == 10 && strlen(tstr) >= 8) {
			snprintf(utc_out, utc_cap, "%sT%sZ", dstr, tstr);
		} else {
			char iso[48] = "";

			if (obj_get_str(scope, scope_end, "datetime", iso, sizeof(iso)) && iso[0])
				snprintf(utc_out, utc_cap, "%s", iso);
		}
	}
	return 0;
}

/* ---- Bounded non-blocking HTTP GET for --gps-url --------------------------------------------- */

static uint64_t mono_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static int parse_http_url(const char *url, char *host, size_t host_cap,
			  char *port, size_t port_cap, char *path, size_t path_cap)
{
	if (!url || strncmp(url, "http://", 7) != 0)
		return -1;
	const char *p = url + 7;

	for (const char *c = p; *c; c++) {
		unsigned char u = (unsigned char)*c;

		if (u <= 0x20u || u >= 0x7fu)
			return -1;
	}

	const char *slash = strchr(p, '/');
	const char *hp_end = slash ? slash : (p + strlen(p));
	const char *host_start = p;
	const char *host_end = hp_end;
	const char *port_start = NULL;

	if (p < hp_end && *p == '[') {
		const char *rb = memchr(p, ']', (size_t)(hp_end - p));

		if (!rb)
			return -1;
		host_start = p + 1;
		host_end = rb;
		if (rb + 1 < hp_end) {
			if (rb[1] != ':')
				return -1;
			port_start = rb + 2;
		}
	} else {
		const char *colon = memchr(p, ':', (size_t)(hp_end - p));

		if (colon) {
			host_end = colon;
			port_start = colon + 1;
		}
	}

	size_t hlen = (size_t)(host_end - host_start);

	if (hlen == 0 || hlen >= host_cap)
		return -1;
	memcpy(host, host_start, hlen);
	host[hlen] = '\0';

	if (port_start) {
		size_t plen = (size_t)(hp_end - port_start);

		if (plen == 0 || plen >= port_cap)
			return -1;
		for (size_t i = 0; i < plen; i++) {
			if (!isdigit((unsigned char)port_start[i]))
				return -1;
		}
		memcpy(port, port_start, plen);
		port[plen] = '\0';
		long pv = strtol(port, NULL, 10);

		if (pv <= 0 || pv > 65535)
			return -1;
	} else {
		snprintf(port, port_cap, "80");
	}

	if (slash) {
		if (strlen(slash) >= path_cap)
			return -1;
		snprintf(path, path_cap, "%s", slash);
	} else {
		snprintf(path, path_cap, "/");
	}
	return 0;
}

int sigmf_fetch_gps_url(const char *url, int timeout_ms, struct sigmf_geo *out,
			char *utc_out, size_t utc_cap)
{
	char host[128], port[16], path[256];

	if (!url || !out)
		return -1;
	memset(out, 0, sizeof(*out));
	if (timeout_ms <= 0)
		timeout_ms = 1500;
	if (parse_http_url(url, host, sizeof(host), port, sizeof(port), path, sizeof(path)) != 0)
		return -1;

	struct addrinfo hints, *res = NULL;

	memset(&hints, 0, sizeof(hints));
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_family = AF_UNSPEC;
	if (getaddrinfo(host, port, &hints, &res) != 0 || !res)
		return -1;

	uint64_t deadline = mono_ms() + (uint64_t)timeout_ms;
	int fd = -1;

	for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
		fd = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
		if (fd < 0)
			continue;
		int r = connect(fd, ai->ai_addr, ai->ai_addrlen);

		if (r == 0)
			break;
		if (errno == EINPROGRESS) {
			uint64_t now = mono_ms();
			int rem = (now < deadline) ? (int)(deadline - now) : 0;
			struct pollfd pfd = { .fd = fd, .events = POLLOUT };

			if (rem > 0 && poll(&pfd, 1, rem) > 0) {
				int so_err = 0;
				socklen_t slen = sizeof(so_err);

				if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0)
					break;
			}
		}
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	if (fd < 0)
		return -1;

	char req[512];
	const int is_v6 = strchr(host, ':') != NULL;
	int rlen = snprintf(req, sizeof(req),
			    "GET %s HTTP/1.1\r\n"
			    "Host: %s%s%s:%s\r\n"
			    "Accept: application/json\r\n"
			    "Connection: close\r\n\r\n",
			    path, is_v6 ? "[" : "", host, is_v6 ? "]" : "", port);
	if (rlen <= 0 || (size_t)rlen >= sizeof(req)) {
		close(fd);
		return -1;
	}

	size_t sent = 0;

	while (sent < (size_t)rlen) {
		uint64_t now = mono_ms();

		if (now >= deadline) {
			close(fd);
			return -1;
		}
		struct pollfd pfd = { .fd = fd, .events = POLLOUT };

		if (poll(&pfd, 1, (int)(deadline - now)) <= 0) {
			close(fd);
			return -1;
		}
		ssize_t n = send(fd, req + sent, (size_t)rlen - sent, MSG_NOSIGNAL);

		if (n <= 0) {
			if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
				continue;
			close(fd);
			return -1;
		}
		sent += (size_t)n;
	}

	char *resp = malloc(GPS_HTTP_MAX_BYTES);

	if (!resp) {
		close(fd);
		return -1;
	}
	size_t used = 0;

	while (used + 1 < GPS_HTTP_MAX_BYTES) {
		uint64_t now = mono_ms();

		if (now >= deadline)
			break;
		struct pollfd pfd = { .fd = fd, .events = POLLIN };

		if (poll(&pfd, 1, (int)(deadline - now)) <= 0)
			break;
		ssize_t n = recv(fd, resp + used, GPS_HTTP_MAX_BYTES - 1 - used, 0);

		if (n > 0) {
			used += (size_t)n;
		} else if (n == 0) {
			break;
		} else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
			break;
		}
	}
	close(fd);
	resp[used] = '\0';

	int rc = -1;
	int http_code = 0;
	const char *body = strstr(resp, "\r\n\r\n");

	if (body && sscanf(resp, "HTTP/%*d.%*d %d", &http_code) == 1 && http_code == 200)
		rc = sigmf_parse_gps_status_json(body + 4, out, utc_out, utc_cap);
	free(resp);
	return rc;
}

/* ---- SigMF v1.x JSON formatter --------------------------------------------------------------- */

static void sb_put_geojson_point(struct sb *sb, const struct sigmf_geo *g)
{
	sb_puts(sb, "{\"type\":\"Point\",\"coordinates\":[");
	if (g->have_alt && isfinite(g->alt))
		sb_printf(sb, "%.7f,%.7f,%.3f", g->lon, g->lat, g->alt);
	else
		sb_printf(sb, "%.7f,%.7f", g->lon, g->lat);
	sb_puts(sb, "]}");
}

int sigmf_format_meta_json(const struct sigmf_meta_params *p, char *buf, size_t cap,
			   size_t *out_len)
{
	if (!p || !buf || cap < 64)
		return -1;

	const char *dt = (p->datatype && p->datatype[0]) ? p->datatype : sigmf_native_ci16_datatype();
	const char *hw = (p->hw && p->hw[0]) ? p->hw : "W1700K / MT7996 SDR";
	const char *rec = (p->recorder && p->recorder[0]) ? p->recorder : "w1700k sdr-recv";
	unsigned ch = (p->channels == 2) ? 2u : 1u;
	int full_scale = p->full_scale > 0 ? p->full_scale : 8192;
	int geo_ok = p->geo.valid && sigmf_geo_valid(p->geo.lat, p->geo.lon);

	struct sb sb;

	sb_init(&sb, buf, cap);
	sb_puts(&sb, "{\n  \"global\": {\n    \"core:datatype\": ");
	sb_json_str(&sb, dt);
	if (p->sample_rate > 0.0 && isfinite(p->sample_rate))
		sb_printf(&sb, ",\n    \"core:sample_rate\": %.3f", p->sample_rate);
	sb_puts(&sb, ",\n    \"core:version\": ");
	sb_json_str(&sb, SIGMF_SPEC_VERSION);
	sb_printf(&sb, ",\n    \"core:num_channels\": %u", ch);
	sb_puts(&sb, ",\n    \"core:hw\": ");
	sb_json_str(&sb, hw);
	sb_puts(&sb, ",\n    \"core:recorder\": ");
	sb_json_str(&sb, rec);
	sb_puts(&sb, ",\n    \"core:description\": ");
	if (p->description && p->description[0]) {
		sb_json_str(&sb, p->description);
	} else {
		sb_json_str(&sb, ch == 2
			? "W1700K dual-channel interleaved IQ capture (14-bit scale, full scale 8192)"
			: "W1700K wideband IQ capture (14-bit scale, full scale 8192)");
	}
	if (geo_ok) {
		sb_puts(&sb, ",\n    \"core:geolocation\": ");
		sb_put_geojson_point(&sb, &p->geo);
	}
	sb_printf(&sb, ",\n    \"w1700k:full_scale\": %d", full_scale);
	if (p->packing && p->packing[0]) {
		sb_puts(&sb, ",\n    \"w1700k:packing\": ");
		sb_json_str(&sb, p->packing);
	}
	if (p->gain && p->gain[0]) {
		sb_puts(&sb, ",\n    \"w1700k:gain\": ");
		sb_json_str(&sb, p->gain);
	}
	sb_printf(&sb, ",\n    \"w1700k:slices\": %" PRIu64, p->slices);
	sb_printf(&sb, ",\n    \"w1700k:samples\": %" PRIu64, p->samples);
	sb_printf(&sb, ",\n    \"w1700k:lost_slices\": %" PRIu64, p->lost);
	sb_printf(&sb, ",\n    \"w1700k:overrun_slices\": %" PRIu64, p->overruns);
	sb_printf(&sb, ",\n    \"w1700k:flattened_slices\": %" PRIu64, p->flattened);
	sb_puts(&sb, "\n  },\n  \"captures\": [\n    {\n      \"core:sample_start\": 0");
	if (p->frequency > 0.0 && isfinite(p->frequency))
		sb_printf(&sb, ",\n      \"core:frequency\": %.3f", p->frequency);
	if (p->datetime && p->datetime[0]) {
		sb_puts(&sb, ",\n      \"core:datetime\": ");
		sb_json_str(&sb, p->datetime);
	}
	if (geo_ok) {
		sb_puts(&sb, ",\n      \"core:geolocation\": ");
		sb_put_geojson_point(&sb, &p->geo);
	}
	sb_puts(&sb, "\n    }\n  ],\n  \"annotations\": [\n    {\n      \"core:sample_start\": 0");
	sb_printf(&sb, ",\n      \"core:sample_count\": %" PRIu64, p->samples);
	if (p->frequency > 0.0 && isfinite(p->frequency) &&
	    p->sample_rate > 0.0 && isfinite(p->sample_rate)) {
		double half_bw = p->sample_rate * 0.5;
		double lo_edge = p->frequency > half_bw ? (p->frequency - half_bw) : 0.0;
		double hi_edge = p->frequency + half_bw;

		sb_printf(&sb, ",\n      \"core:freq_lower_edge\": %.3f", lo_edge);
		sb_printf(&sb, ",\n      \"core:freq_upper_edge\": %.3f", hi_edge);
	}
	sb_puts(&sb, ",\n      \"core:label\": \"w1700k-capture\"");
	sb_printf(&sb, ",\n      \"w1700k:full_scale\": %d", full_scale);
	if (p->packing && p->packing[0]) {
		sb_puts(&sb, ",\n      \"w1700k:packing\": ");
		sb_json_str(&sb, p->packing);
	}
	if (p->gain && p->gain[0]) {
		sb_puts(&sb, ",\n      \"w1700k:gain\": ");
		sb_json_str(&sb, p->gain);
	}
	sb_printf(&sb, ",\n      \"w1700k:lost_slices\": %" PRIu64, p->lost);
	sb_printf(&sb, ",\n      \"w1700k:overrun_slices\": %" PRIu64, p->overruns);
	sb_printf(&sb, ",\n      \"w1700k:flattened_slices\": %" PRIu64, p->flattened);
	sb_puts(&sb, "\n    }\n  ]\n}\n");

	if (sb.truncated)
		return -1;
	if (out_len)
		*out_len = sb.len;
	return 0;
}

int sigmf_write_meta_file(const char *path, const struct sigmf_meta_params *p)
{
	if (!path || !p)
		return -1;
	char *buf = malloc(SIGMF_META_BUF_CAP);

	if (!buf)
		return -1;
	size_t len = 0;
	int rc = sigmf_format_meta_json(p, buf, SIGMF_META_BUF_CAP, &len);

	if (rc == 0) {
		FILE *f = fopen(path, "wb");

		if (!f) {
			rc = -1;
		} else {
			if (fwrite(buf, 1, len, f) != len)
				rc = -1;
			if (fclose(f) != 0)
				rc = -1;
		}
	}
	free(buf);
	return rc;
}
