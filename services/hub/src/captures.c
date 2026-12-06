// SPDX-License-Identifier: MIT
/*
 * On-unit /work/captures/ RAM burst recorder for w1700k-hubd (T1-05).
 */
#define _GNU_SOURCE
#include "captures.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <math.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

struct cap_sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

static void csb_init(struct cap_sb *sb, char *buf, size_t cap)
{
	sb->buf = buf;
	sb->cap = cap;
	sb->len = 0;
	sb->truncated = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void csb_puts(struct cap_sb *sb, const char *s)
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

static void csb_printf(struct cap_sb *sb, const char *fmt, ...)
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

static void csb_json_str(struct cap_sb *sb, const char *s)
{
	csb_puts(sb, "\"");
	for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			csb_printf(sb, "\\%c", (char)*p);
		else if (*p == '\n')
			csb_puts(sb, "\\n");
		else if (*p == '\r')
			csb_puts(sb, "\\r");
		else if (*p == '\t')
			csb_puts(sb, "\\t");
		else if (*p < 0x20 || *p == 0x7f)
			csb_printf(sb, "\\u%04x", (unsigned)*p);
		else if (sb->len + 1 < sb->cap) {
			sb->buf[sb->len++] = (char)*p;
			sb->buf[sb->len] = '\0';
		} else {
			sb->truncated = 1;
		}
	}
	csb_puts(sb, "\"");
}

/* ---- Strict validation helpers --------------------------------------------------------------- */

int hub_cap_filename_valid(const char *name)
{
	if (!name || !name[0])
		return 0;
	if (name[0] == '.')
		return 0;
	size_t n = 0;

	for (const char *p = name; *p; p++) {
		unsigned char c = (unsigned char)*p;

		if (!isalnum(c) && c != '.' && c != '-' && c != '_')
			return 0;
		if (c == '.' && p[1] == '.')
			return 0;
		if (++n >= 128)
			return 0;
	}
	return 1;
}

int hub_cap_label_valid(const char *label)
{
	if (!label || !label[0])
		return 1;
	size_t n = 0;

	for (const char *p = label; *p; p++) {
		unsigned char c = (unsigned char)*p;

		if (!isalnum(c) && c != '-' && c != '_')
			return 0;
		if (++n > 32)
			return 0;
	}
	return 1;
}

int hub_cap_source_lookup(const char *source, const struct hub_cap_ports *ports,
			  struct hub_cap_source_info *out)
{
	if (!source || !ports || !out)
		return -1;
	if (strcmp(source, "sniffer") == 0) {
		out->id = "sniffer";
		out->ext = "pcapng";
		out->type = "pcapng";
		out->port = ports->sniffer_port > 0 ? ports->sniffer_port : 57012;
		return 0;
	}
	if (strcmp(source, "esb") == 0) {
		out->id = "esb";
		out->ext = "pcap";
		out->type = "pcap";
		out->port = ports->esb_port > 0 ? ports->esb_port : 57014;
		return 0;
	}
	if (strcmp(source, "gps_rtcm") == 0) {
		out->id = "gps_rtcm";
		out->ext = "rtcm3";
		out->type = "rtcm3";
		out->port = ports->gps_rtcm_port > 0 ? ports->gps_rtcm_port : 57020;
		return 0;
	}
	return -1;
}

static int ends_with(const char *s, const char *suffix)
{
	size_t sl = strlen(s), xl = strlen(suffix);

	return sl >= xl && strcmp(s + sl - xl, suffix) == 0;
}

const char *hub_cap_file_type(const char *filename)
{
	if (!filename)
		return "bin";
	if (ends_with(filename, ".pcapng"))
		return "pcapng";
	if (ends_with(filename, ".pcap"))
		return "pcap";
	if (ends_with(filename, ".rtcm3"))
		return "rtcm3";
	if (ends_with(filename, ".sigmf-meta"))
		return "sigmf-meta";
	if (ends_with(filename, ".sigmf-data"))
		return "sigmf-data";
	if (ends_with(filename, ".json"))
		return "json";
	return "bin";
}

const char *hub_cap_content_type(const char *filename)
{
	if (!filename)
		return "application/octet-stream";
	if (ends_with(filename, ".sigmf-meta") || ends_with(filename, ".json"))
		return "application/json";
	return "application/octet-stream";
}

/* ---- Depth-aware GPS status JSON parser ------------------------------------------------------ */

static const char *j_find_key(const char *obj, const char *end, const char *key)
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

static const char *j_match_brace(const char *start, const char *end)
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
		if (*p == '"')
			in_str = 1;
		else if (*p == '{')
			depth++;
		else if (*p == '}') {
			depth--;
			if (depth == 0)
				return p;
		}
	}
	return NULL;
}

static int j_get_bool(const char *obj, const char *end, const char *key, int *out)
{
	const char *p = j_find_key(obj, end, key);

	if (!p || p >= end || !out)
		return 0;
	if ((size_t)(end - p) >= 4 && strncmp(p, "true", 4) == 0) {
		*out = 1;
		return 1;
	}
	if ((size_t)(end - p) >= 5 && strncmp(p, "false", 5) == 0) {
		*out = 0;
		return 1;
	}
	return 0;
}

static int j_get_double(const char *obj, const char *end, const char *key, double *out)
{
	const char *p = j_find_key(obj, end, key);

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

static int j_get_str(const char *obj, const char *end, const char *key, char *out, size_t cap)
{
	const char *p = j_find_key(obj, end, key);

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

int hub_cap_parse_gps_json(const char *json, struct hub_cap_gps_fix *out)
{
	if (!json || !out)
		return -1;
	memset(out, 0, sizeof(*out));
	const char *end = json + strlen(json);
	const char *scope = json, *scope_end = end;
	const char *fix = j_find_key(json, end, "fix");

	if (fix && fix < end && *fix == '{') {
		const char *fend = j_match_brace(fix, end);

		if (fend) {
			scope = fix;
			scope_end = fend + 1;
		}
	}

	int valid = 0;

	if (!j_get_bool(scope, scope_end, "valid", &valid) || !valid)
		return -1;
	double lat = 0.0, lon = 0.0;

	if (!j_get_double(scope, scope_end, "lat", &lat) ||
	    !j_get_double(scope, scope_end, "lon", &lon))
		return -1;
	if (!isfinite(lat) || !isfinite(lon) || lat < -90.0 || lat > 90.0 ||
	    lon < -180.0 || lon > 180.0)
		return -1;

	int have_alt = 1;
	int have_alt_present = j_get_bool(scope, scope_end, "have_alt", &have_alt);
	double alt = 0.0;
	int got_alt = 0;

	if (!have_alt_present || have_alt) {
		if (j_get_double(scope, scope_end, "alt_msl", &alt) ||
		    j_get_double(scope, scope_end, "alt", &alt))
			got_alt = isfinite(alt);
	}
	out->valid = 1;
	out->lat = lat;
	out->lon = lon;
	out->have_alt = got_alt;
	out->alt = got_alt ? alt : 0.0;

	char dstr[24] = "", tstr[24] = "";

	if (j_get_str(scope, scope_end, "utc_date", dstr, sizeof(dstr)) &&
	    j_get_str(scope, scope_end, "utc_time", tstr, sizeof(tstr)) &&
	    strlen(dstr) == 10 && strlen(tstr) >= 8) {
		snprintf(out->utc, sizeof(out->utc), "%.10sT%.15sZ", dstr, tstr);
	}
	return 0;
}

/* ---- Directory & budget helpers -------------------------------------------------------------- */

static int open_captures_dir(const char *dir, int create)
{
	if (!dir || !dir[0])
		return -1;
	if (create)
		(void)mkdir(dir, 0755);
	return open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

int hub_cap_scan_used(const char *dir, uint64_t *used_out)
{
	if (used_out)
		*used_out = 0;
	int dfd = open_captures_dir(dir, 0);

	if (dfd < 0)
		return (errno == ENOENT) ? 0 : -1;
	DIR *d = fdopendir(dfd);

	if (!d) {
		close(dfd);
		return -1;
	}
	uint64_t total = 0;
	struct dirent *de;

	while ((de = readdir(d)) != NULL) {
		if (!hub_cap_filename_valid(de->d_name))
			continue;
		struct stat st;

		if (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
			continue;
		if (!S_ISREG(st.st_mode) || st.st_size < 0)
			continue;
		total += (uint64_t)st.st_size;
	}
	closedir(d);
	if (used_out)
		*used_out = total;
	return 0;
}

int hub_cap_compute_budget(uint64_t requested_bytes, uint64_t used_bytes, uint64_t limit_bytes,
			   uint64_t *eff_out, int *hit_cap_out)
{
	if (limit_bytes > HUB_CAP_HARD_MAX_BYTES)
		limit_bytes = HUB_CAP_HARD_MAX_BYTES;
	if (used_bytes >= limit_bytes)
		return -1;
	uint64_t rem = limit_bytes - used_bytes;
	uint64_t eff = requested_bytes;
	int hit_cap = 0;

	if (eff == 0 || eff >= rem) {
		eff = rem;
		hit_cap = 1;
	}
	if (eff_out)
		*eff_out = eff;
	if (hit_cap_out)
		*hit_cap_out = hit_cap;
	return 0;
}

static void format_utc_iso(char *out, size_t cap)
{
	struct timespec ts;
	struct tm tm;

	if (!out || cap == 0)
		return;
	out[0] = '\0';
	if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || !gmtime_r(&ts.tv_sec, &tm))
		return;
	snprintf(out, cap, "%04d-%02d-%02dT%02d:%02d:%02dZ",
		 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
		 tm.tm_hour, tm.tm_min, tm.tm_sec);
}

static void format_utc_stamp(char *out, size_t cap)
{
	struct timespec ts;
	struct tm tm;

	if (!out || cap == 0)
		return;
	if (clock_gettime(CLOCK_REALTIME, &ts) == 0 && gmtime_r(&ts.tv_sec, &tm)) {
		snprintf(out, cap, "%04d%02d%02d-%02d%02d%02d",
			 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
			 tm.tm_hour, tm.tm_min, tm.tm_sec);
	} else {
		snprintf(out, cap, "00000000-000000");
	}
}

/* ---- Non-blocking GPS probe ------------------------------------------------------------------ */

static void gps_probe_close(struct hub_capture_mgr *m, int parse_before_close)
{
	if (parse_before_close && m->gps_rx && m->gps_rx_len > 0) {
		int code = 0;
		const char *body = strstr(m->gps_rx, "\r\n\r\n");

		if (body && sscanf(m->gps_rx, "HTTP/%*d.%*d %d", &code) == 1 && code == 200)
			(void)hub_cap_parse_gps_json(body + 4, &m->gps);
	}
	if (m->gps_fd >= 0) {
		close(m->gps_fd);
		m->gps_fd = -1;
	}
	free(m->gps_rx);
	m->gps_rx = NULL;
	m->gps_rx_len = 0;
	m->gps_connecting = 0;
}

static void gps_probe_start(struct hub_capture_mgr *m, uint64_t now_ms)
{
	gps_probe_close(m, 0);
	memset(&m->gps, 0, sizeof(m->gps));
	if (!m->want_sigmf_meta || m->ports.gps_http_port <= 0)
		return;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return;
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)m->ports.gps_http_port);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	int r = connect(fd, (const struct sockaddr *)&sa, sizeof(sa));

	if (r != 0 && errno != EINPROGRESS) {
		close(fd);
		return;
	}
	char *rx = malloc(HUB_CAP_GPS_BUF_SIZE);

	if (!rx) {
		close(fd);
		return;
	}
	rx[0] = '\0';
	int n = snprintf(m->gps_tx, sizeof(m->gps_tx),
			 "GET /api/status HTTP/1.1\r\n"
			 "Host: 127.0.0.1:%d\r\n"
			 "Connection: close\r\n\r\n",
			 m->ports.gps_http_port);

	if (n <= 0 || (size_t)n >= sizeof(m->gps_tx)) {
		free(rx);
		close(fd);
		return;
	}
	m->gps_fd = fd;
	m->gps_connecting = (r != 0);
	m->gps_deadline_ms = now_ms + HUB_CAP_GPS_TIMEOUT_MS;
	m->gps_tx_len = (size_t)n;
	m->gps_tx_sent = 0;
	m->gps_rx = rx;
	m->gps_rx_len = 0;
}

static short gps_probe_step(struct hub_capture_mgr *m, uint64_t now_ms)
{
	if (m->gps_fd < 0)
		return 0;
	if (now_ms >= m->gps_deadline_ms) {
		gps_probe_close(m, 1);
		return 0;
	}
	if (m->gps_connecting) {
		struct pollfd p = { .fd = m->gps_fd, .events = POLLOUT };

		if (poll(&p, 1, 0) > 0) {
			int err = 0;
			socklen_t elen = sizeof(err);

			if (getsockopt(m->gps_fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
				gps_probe_close(m, 0);
				return 0;
			}
			m->gps_connecting = 0;
		} else {
			return POLLOUT;
		}
	}
	while (m->gps_tx_sent < m->gps_tx_len) {
		ssize_t n = send(m->gps_fd, m->gps_tx + m->gps_tx_sent,
				 m->gps_tx_len - m->gps_tx_sent, MSG_NOSIGNAL);

		if (n > 0) {
			m->gps_tx_sent += (size_t)n;
		} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
			return POLLOUT;
		} else {
			gps_probe_close(m, 0);
			return 0;
		}
	}
	while (m->gps_rx_len + 1 < HUB_CAP_GPS_BUF_SIZE) {
		ssize_t n = recv(m->gps_fd, m->gps_rx + m->gps_rx_len,
				 HUB_CAP_GPS_BUF_SIZE - 1 - m->gps_rx_len, 0);

		if (n > 0) {
			m->gps_rx_len += (size_t)n;
			m->gps_rx[m->gps_rx_len] = '\0';
		} else if (n == 0) {
			gps_probe_close(m, 1);
			return 0;
		} else if (errno == EAGAIN || errno == EWOULDBLOCK) {
			break;
		} else if (errno == EINTR) {
			continue;
		} else {
			gps_probe_close(m, 1);
			return 0;
		}
	}
	if (m->gps_rx_len + 1 >= HUB_CAP_GPS_BUF_SIZE) {
		gps_probe_close(m, 1);
		return 0;
	}
	return POLLIN;
}

/* ---- Optional GPS-tagged .sigmf-meta sidecar writer ------------------------------------------ */

static void write_sigmf_sidecar(struct hub_capture_mgr *m, const char *reason)
{
	if (!m->want_sigmf_meta || !m->gps.valid || !m->filename[0])
		return;

	char meta_name[128];
	int mn = snprintf(meta_name, sizeof(meta_name), "%.110s.sigmf-meta", m->filename);

	if (mn <= 0 || (size_t)mn >= sizeof(meta_name) || !hub_cap_filename_valid(meta_name))
		return;

	char *buf = malloc(4096);

	if (!buf)
		return;
	struct cap_sb sb;

	csb_init(&sb, buf, 4096);
	csb_puts(&sb, "{\n  \"global\": {\n"
		      "    \"core:datatype\": \"u8\",\n"
		      "    \"core:version\": \"1.2.0\",\n"
		      "    \"core:hw\": \"W1700K\",\n"
		      "    \"core:recorder\": \"w1700k-hubd\",\n"
		      "    \"core:description\": \"W1700K on-unit RAM burst capture sidecar\",\n"
		      "    \"core:geolocation\": {\"type\":\"Point\",\"coordinates\":[");
	if (m->gps.have_alt)
		csb_printf(&sb, "%.7f,%.7f,%.3f", m->gps.lon, m->gps.lat, m->gps.alt);
	else
		csb_printf(&sb, "%.7f,%.7f", m->gps.lon, m->gps.lat);
	csb_puts(&sb, "]},\n    \"w1700k:source\": ");
	csb_json_str(&sb, m->source);
	csb_puts(&sb, ",\n    \"w1700k:capture_file\": ");
	csb_json_str(&sb, m->filename);
	csb_puts(&sb, ",\n    \"w1700k:capture_type\": ");
	csb_json_str(&sb, m->type);
	csb_printf(&sb, ",\n    \"w1700k:bytes\": %" PRIu64 ",\n    \"w1700k:stop_reason\": ",
		   m->bytes_written);
	csb_json_str(&sb, reason ? reason : "stopped");
	csb_puts(&sb, "\n  },\n  \"captures\": [\n    {\n      \"core:sample_start\": 0");
	const char *dt = m->start_utc[0] ? m->start_utc : (m->gps.utc[0] ? m->gps.utc : NULL);

	if (dt) {
		csb_puts(&sb, ",\n      \"core:datetime\": ");
		csb_json_str(&sb, dt);
	}
	csb_puts(&sb, ",\n      \"core:geolocation\": {\"type\":\"Point\",\"coordinates\":[");
	if (m->gps.have_alt)
		csb_printf(&sb, "%.7f,%.7f,%.3f", m->gps.lon, m->gps.lat, m->gps.alt);
	else
		csb_printf(&sb, "%.7f,%.7f", m->gps.lon, m->gps.lat);
	csb_printf(&sb, "]}\n    }\n  ],\n  \"annotations\": [\n    {\n"
			"      \"core:sample_start\": 0,\n"
			"      \"core:sample_count\": %" PRIu64 ",\n"
			"      \"core:label\": ",
		   m->bytes_written);
	csb_json_str(&sb, m->source);
	csb_puts(&sb, "\n    }\n  ]\n}\n");

	if (!sb.truncated) {
		uint64_t used = 0;

		if (hub_cap_scan_used(m->dir, &used) == 0 && used + sb.len <= m->limit_bytes) {
			int dfd = open_captures_dir(m->dir, 0);

			if (dfd >= 0) {
				int fd = openat(dfd, meta_name,
						O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
						0644);

				if (fd >= 0) {
					size_t off = 0;
					int ok = 1;

					while (off < sb.len) {
						ssize_t w = write(fd, sb.buf + off, sb.len - off);

						if (w > 0) {
							off += (size_t)w;
						} else if (w < 0 && errno == EINTR) {
							continue;
						} else {
							ok = 0;
							break;
						}
					}
					if (close(fd) != 0)
						ok = 0;
					if (ok)
						snprintf(m->last_meta, sizeof(m->last_meta), "%s", meta_name);
					else
						unlinkat(dfd, meta_name, 0);
				}
				close(dfd);
			}
		}
	}
	free(buf);
}

/* ---- Capture lifecycle ----------------------------------------------------------------------- */

void hub_cap_init(struct hub_capture_mgr *m, const char *dir, uint64_t limit_bytes,
		  const struct hub_cap_ports *ports)
{
	if (!m)
		return;
	memset(m, 0, sizeof(*m));
	m->stream_fd = -1;
	m->file_fd = -1;
	m->gps_fd = -1;
	snprintf(m->dir, sizeof(m->dir), "%s", (dir && dir[0]) ? dir : HUB_CAP_DEFAULT_DIR);
	if (limit_bytes == 0 || limit_bytes > HUB_CAP_HARD_MAX_BYTES)
		limit_bytes = HUB_CAP_HARD_MAX_BYTES;
	if (limit_bytes < HUB_CAP_MIN_LIMIT_BYTES)
		limit_bytes = HUB_CAP_MIN_LIMIT_BYTES;
	m->limit_bytes = limit_bytes;
	if (ports) {
		m->ports = *ports;
	} else {
		m->ports.sniffer_port = 57012;
		m->ports.esb_port = 57014;
		m->ports.gps_rtcm_port = 57020;
		m->ports.gps_http_port = 57019;
	}
}

static void gps_probe_drain_short(struct hub_capture_mgr *m)
{
	if (m->gps_fd < 0)
		return;
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	uint64_t end_ms = (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull + 200ull;

	while (m->gps_fd >= 0) {
		clock_gettime(CLOCK_MONOTONIC, &ts);
		uint64_t now = (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;

		if (now >= end_ms)
			break;
		short ev = gps_probe_step(m, now);

		if (m->gps_fd < 0 || !ev)
			break;
		struct pollfd p = { .fd = m->gps_fd, .events = ev };

		if (poll(&p, 1, (int)(end_ms - now)) <= 0)
			break;
	}
}

static void capture_finalize(struct hub_capture_mgr *m, const char *reason,
			     const char *err_msg, int unlink_if_empty)
{
	if (m->stream_fd >= 0) {
		close(m->stream_fd);
		m->stream_fd = -1;
	}
	if (m->file_fd >= 0) {
		close(m->file_fd);
		m->file_fd = -1;
	}
	if (!unlink_if_empty && (!reason || strcmp(reason, "shutdown") != 0))
		gps_probe_drain_short(m);
	gps_probe_close(m, 1);

	int removed = 0;

	if (unlink_if_empty && m->bytes_written == 0 && m->filename[0]) {
		int dfd = open_captures_dir(m->dir, 0);

		if (dfd >= 0) {
			(void)unlinkat(dfd, m->filename, 0);
			close(dfd);
			removed = 1;
		}
	}

	m->last_meta[0] = '\0';
	if (!removed && m->filename[0]) {
		write_sigmf_sidecar(m, reason);
		snprintf(m->last_filename, sizeof(m->last_filename), "%s", m->filename);
	} else {
		m->last_filename[0] = '\0';
	}
	m->last_bytes = m->bytes_written;
	snprintf(m->last_reason, sizeof(m->last_reason), "%s", reason ? reason : "stopped");
	snprintf(m->last_error, sizeof(m->last_error), "%s", err_msg ? err_msg : "");

	m->state = HUB_CAP_IDLE;
	m->filename[0] = '\0';
	m->source[0] = '\0';
	m->type[0] = '\0';
	m->bytes_written = 0;
	m->max_bytes = 0;
}

void hub_cap_cleanup(struct hub_capture_mgr *m)
{
	if (!m)
		return;
	if (m->state != HUB_CAP_IDLE)
		capture_finalize(m, "shutdown", NULL, 0);
	gps_probe_close(m, 0);
	free(m->io_buf);
	m->io_buf = NULL;
}

int hub_cap_start(struct hub_capture_mgr *m, const char *source, int duration_s,
		  int max_mb, const char *label, int want_sigmf_meta, uint64_t now_ms,
		  char *err_out, size_t err_cap)
{
	if (err_out && err_cap > 0)
		err_out[0] = '\0';
	if (!m)
		return 500;
	if (m->state != HUB_CAP_IDLE) {
		if (err_out)
			snprintf(err_out, err_cap, "a capture is already active");
		return 409;
	}
	struct hub_cap_source_info si;

	if (hub_cap_source_lookup(source, &m->ports, &si) != 0) {
		if (err_out)
			snprintf(err_out, err_cap, "source must be sniffer, esb, or gps_rtcm");
		return 400;
	}
	if (duration_s == -1)
		duration_s = HUB_CAP_DEFAULT_DURATION_S;
	if (duration_s < 1 || duration_s > HUB_CAP_MAX_DURATION_S) {
		if (err_out)
			snprintf(err_out, err_cap, "duration_s must be between 1 and %d", HUB_CAP_MAX_DURATION_S);
		return 400;
	}
	if (max_mb == -1)
		max_mb = HUB_CAP_DEFAULT_MAX_MB;
	if (max_mb < 1 || max_mb > HUB_CAP_MAX_PER_CAPTURE_MB) {
		if (err_out)
			snprintf(err_out, err_cap, "max_mb must be between 1 and %d", HUB_CAP_MAX_PER_CAPTURE_MB);
		return 400;
	}
	if (!hub_cap_label_valid(label)) {
		if (err_out)
			snprintf(err_out, err_cap, "label must match [A-Za-z0-9_-]{1,32}");
		return 400;
	}

	uint64_t used = 0;

	if (hub_cap_scan_used(m->dir, &used) != 0) {
		if (err_out)
			snprintf(err_out, err_cap, "cannot inspect captures directory");
		return 500;
	}
	uint64_t req_bytes = (uint64_t)max_mb * 1024ull * 1024ull;
	uint64_t eff_bytes = 0;
	int hit_cap = 0;

	if (hub_cap_compute_budget(req_bytes, used, m->limit_bytes, &eff_bytes, &hit_cap) != 0) {
		if (err_out)
			snprintf(err_out, err_cap, "capture storage cap reached (%llu MiB limit)",
				 (unsigned long long)(m->limit_bytes / (1024ull * 1024ull)));
		return 507;
	}

	if (!m->io_buf) {
		m->io_buf = malloc(HUB_CAP_IO_BUF_SIZE);
		if (!m->io_buf) {
			if (err_out)
				snprintf(err_out, err_cap, "out of memory");
			return 500;
		}
	}

	/* Connect strictly to loopback 127.0.0.1:<allowlisted port> (zero SSRF) */
	int sfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (sfd < 0) {
		if (err_out)
			snprintf(err_out, err_cap, "socket failed");
		return 500;
	}
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)si.port);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	int cr = connect(sfd, (const struct sockaddr *)&sa, sizeof(sa));

	if (cr != 0 && errno != EINPROGRESS) {
		close(sfd);
		if (err_out)
			snprintf(err_out, err_cap, "%s stream not reachable on 127.0.0.1:%d", si.id, si.port);
		return 502;
	}

	int dfd = open_captures_dir(m->dir, 1);

	if (dfd < 0) {
		close(sfd);
		if (err_out)
			snprintf(err_out, err_cap, "cannot open captures directory");
		return 500;
	}

	char stamp[32];

	format_utc_stamp(stamp, sizeof(stamp));
	char fname[128] = "";
	int ffd = -1;

	for (unsigned attempt = 0; attempt < 32; attempt++) {
		int n;

		if (label && label[0]) {
			if (attempt == 0)
				n = snprintf(fname, sizeof(fname), "%s_%s_%s.%s", stamp, si.id, label, si.ext);
			else
				n = snprintf(fname, sizeof(fname), "%s_%s_%s_%u.%s", stamp, si.id, label,
					     m->seq + attempt, si.ext);
		} else {
			if (attempt == 0)
				n = snprintf(fname, sizeof(fname), "%s_%s.%s", stamp, si.id, si.ext);
			else
				n = snprintf(fname, sizeof(fname), "%s_%s_%u.%s", stamp, si.id,
					     m->seq + attempt, si.ext);
		}
		if (n <= 0 || (size_t)n >= sizeof(fname) || !hub_cap_filename_valid(fname))
			break;
		ffd = openat(dfd, fname, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
		if (ffd >= 0)
			break;
		if (errno != EEXIST)
			break;
	}
	close(dfd);
	if (ffd < 0) {
		close(sfd);
		if (err_out)
			snprintf(err_out, err_cap, "cannot create capture file");
		return 500;
	}

	m->seq++;
	m->stream_fd = sfd;
	m->file_fd = ffd;
	m->state = (cr == 0) ? HUB_CAP_RECORDING : HUB_CAP_CONNECTING;
	snprintf(m->source, sizeof(m->source), "%s", si.id);
	snprintf(m->type, sizeof(m->type), "%s", si.type);
	snprintf(m->filename, sizeof(m->filename), "%s", fname);
	format_utc_iso(m->start_utc, sizeof(m->start_utc));
	m->start_ms = now_ms;
	m->deadline_ms = now_ms + (uint64_t)duration_s * 1000ull;
	m->connect_deadline_ms = now_ms + HUB_CAP_CONNECT_MS;
	m->bytes_written = 0;
	m->max_bytes = eff_bytes;
	m->duration_s = duration_s;
	m->hit_global_cap = hit_cap;
	m->want_sigmf_meta = want_sigmf_meta ? 1 : 0;
	m->last_error[0] = '\0';

	gps_probe_start(m, now_ms);
	(void)gps_probe_step(m, now_ms);
	return 200;
}

int hub_cap_stop(struct hub_capture_mgr *m, const char *reason, uint64_t now_ms)
{
	(void)now_ms;
	if (!m || m->state == HUB_CAP_IDLE)
		return 0;
	capture_finalize(m, reason ? reason : "stopped", NULL, 0);
	return 1;
}

void hub_cap_step(struct hub_capture_mgr *m, uint64_t now_ms, short *stream_ev, short *gps_ev)
{
	if (stream_ev)
		*stream_ev = 0;
	if (gps_ev)
		*gps_ev = 0;
	if (!m)
		return;

	if (m->gps_fd >= 0) {
		short gev = gps_probe_step(m, now_ms);

		if (gps_ev)
			*gps_ev = gev;
	}

	if (m->state == HUB_CAP_IDLE)
		return;

	if (m->state == HUB_CAP_CONNECTING) {
		if (now_ms >= m->connect_deadline_ms) {
			capture_finalize(m, "error", "source stream connect timeout", 1);
			return;
		}
		struct pollfd p = { .fd = m->stream_fd, .events = POLLOUT };

		if (poll(&p, 1, 0) > 0) {
			int err = 0;
			socklen_t elen = sizeof(err);

			if (getsockopt(m->stream_fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
				capture_finalize(m, "error", "source stream connection refused", 1);
				return;
			}
			m->state = HUB_CAP_RECORDING;
			m->start_ms = now_ms;
			m->deadline_ms = now_ms + (uint64_t)m->duration_s * 1000ull;
		} else {
			if (stream_ev)
				*stream_ev = POLLOUT;
			return;
		}
	}

	if (m->state == HUB_CAP_RECORDING) {
		if (now_ms >= m->deadline_ms) {
			capture_finalize(m, "duration", NULL, 0);
			return;
		}
		for (int iter = 0; iter < 8; iter++) {
			if (m->bytes_written >= m->max_bytes) {
				capture_finalize(m, m->hit_global_cap ? "cap" : "max_bytes", NULL, 0);
				return;
			}
			uint64_t room = m->max_bytes - m->bytes_written;
			size_t want = room < HUB_CAP_IO_BUF_SIZE ? (size_t)room : HUB_CAP_IO_BUF_SIZE;
			ssize_t n = recv(m->stream_fd, m->io_buf, want, 0);

			if (n > 0) {
				size_t off = 0;

				while (off < (size_t)n) {
					ssize_t w = write(m->file_fd, m->io_buf + off, (size_t)n - off);

					if (w > 0) {
						off += (size_t)w;
					} else if (w < 0 && errno == EINTR) {
						continue;
					} else {
						capture_finalize(m, "error", "capture write failed", 0);
						return;
					}
				}
				m->bytes_written += (uint64_t)n;
				if (m->bytes_written >= m->max_bytes) {
					capture_finalize(m, m->hit_global_cap ? "cap" : "max_bytes", NULL, 0);
					return;
				}
			} else if (n == 0) {
				capture_finalize(m, "eof", NULL, 0);
				return;
			} else if (errno == EAGAIN || errno == EWOULDBLOCK) {
				break;
			} else if (errno == EINTR) {
				continue;
			} else {
				capture_finalize(m, "error", "stream read error", 0);
				return;
			}
		}
		if (stream_ev)
			*stream_ev = POLLIN;
	}
}

/* ---- File list, safe download & safe delete -------------------------------------------------- */

struct cap_file_entry {
	char name[128];
	uint64_t size_bytes;
	int64_t mtime;
	int active;
};

static int cmp_cap_file(const void *a, const void *b)
{
	const struct cap_file_entry *fa = (const struct cap_file_entry *)a;
	const struct cap_file_entry *fb = (const struct cap_file_entry *)b;

	if (fa->mtime != fb->mtime)
		return (fb->mtime > fa->mtime) ? 1 : -1;
	return strcmp(fb->name, fa->name);
}

size_t hub_cap_build_list_json(struct hub_capture_mgr *m, uint64_t now_ms, char *buf, size_t cap)
{
	if (!m || !buf || cap < 256)
		return 0;

	struct cap_file_entry *entries = calloc(HUB_CAP_MAX_LIST_FILES, sizeof(*entries));
	size_t count = 0;
	uint64_t used_bytes = 0;

	if (!entries)
		return 0;

	int dfd = open_captures_dir(m->dir, 0);

	if (dfd >= 0) {
		DIR *d = fdopendir(dfd);

		if (d) {
			struct dirent *de;

			while ((de = readdir(d)) != NULL) {
				if (!hub_cap_filename_valid(de->d_name))
					continue;
				struct stat st;

				if (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
					continue;
				if (!S_ISREG(st.st_mode) || st.st_size < 0)
					continue;
				uint64_t sz = (uint64_t)st.st_size;

				used_bytes += sz;
				if (count < HUB_CAP_MAX_LIST_FILES) {
					snprintf(entries[count].name, sizeof(entries[count].name), "%.127s", de->d_name);
					entries[count].size_bytes = sz;
					entries[count].mtime = (int64_t)st.st_mtime;
					entries[count].active = (m->state != HUB_CAP_IDLE &&
								 strcmp(m->filename, de->d_name) == 0);
					count++;
				}
			}
			closedir(d);
		} else {
			close(dfd);
		}
	}

	if (count > 1)
		qsort(entries, count, sizeof(*entries), cmp_cap_file);

	uint64_t free_bytes = (used_bytes < m->limit_bytes) ? (m->limit_bytes - used_bytes) : 0ull;
	struct cap_sb sb;

	csb_init(&sb, buf, cap);
	csb_puts(&sb, "{\"dir\":");
	csb_json_str(&sb, m->dir);
	csb_printf(&sb, ",\"limit_bytes\":%" PRIu64 ",\"used_bytes\":%" PRIu64 ",\"free_bytes\":%" PRIu64,
		   m->limit_bytes, used_bytes, free_bytes);

	if (m->state != HUB_CAP_IDLE) {
		double elapsed = (now_ms >= m->start_ms) ? ((double)(now_ms - m->start_ms) / 1000.0) : 0.0;
		const char *st_name = (m->state == HUB_CAP_CONNECTING) ? "connecting" : "recording";

		csb_puts(&sb, ",\"active\":{\"recording\":true,\"state\":");
		csb_json_str(&sb, st_name);
		csb_puts(&sb, ",\"source\":");
		csb_json_str(&sb, m->source);
		csb_puts(&sb, ",\"filename\":");
		csb_json_str(&sb, m->filename);
		csb_printf(&sb, ",\"bytes_written\":%" PRIu64 ",\"max_bytes\":%" PRIu64
				",\"elapsed_s\":%.1f,\"duration_s\":%d,\"gps_fix\":%s}",
			   m->bytes_written, m->max_bytes, elapsed, m->duration_s,
			   m->gps.valid ? "true" : "false");
	} else {
		csb_puts(&sb, ",\"active\":{\"recording\":false,\"state\":\"idle\"}");
	}

	if (m->last_reason[0]) {
		csb_puts(&sb, ",\"last\":{\"filename\":");
		csb_json_str(&sb, m->last_filename);
		csb_puts(&sb, ",\"reason\":");
		csb_json_str(&sb, m->last_reason);
		csb_printf(&sb, ",\"bytes\":%" PRIu64 ",\"sigmf_meta\":", m->last_bytes);
		csb_json_str(&sb, m->last_meta);
		csb_puts(&sb, ",\"error\":");
		csb_json_str(&sb, m->last_error);
		csb_puts(&sb, "}");
	} else {
		csb_puts(&sb, ",\"last\":null");
	}

	csb_puts(&sb, ",\"files\":[");
	for (size_t i = 0; i < count; i++) {
		if (i > 0)
			csb_puts(&sb, ",");
		csb_puts(&sb, "{\"name\":");
		csb_json_str(&sb, entries[i].name);
		csb_printf(&sb, ",\"size_bytes\":%" PRIu64 ",\"mtime\":%" PRId64 ",\"type\":",
			   entries[i].size_bytes, entries[i].mtime);
		csb_json_str(&sb, hub_cap_file_type(entries[i].name));
		csb_printf(&sb, ",\"active\":%s}", entries[i].active ? "true" : "false");
	}
	csb_puts(&sb, "]}\n");

	free(entries);
	return sb.truncated ? 0 : sb.len;
}

int hub_cap_open_download(const struct hub_capture_mgr *m, const char *filename, uint64_t *size_out)
{
	if (!m || !hub_cap_filename_valid(filename))
		return -400;
	int dfd = open_captures_dir(m->dir, 0);

	if (dfd < 0)
		return -404;
	int fd = openat(dfd, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	int saved = errno;

	close(dfd);
	if (fd < 0) {
		if (saved == ELOOP)
			return -403;
		if (saved == ENOENT)
			return -404;
		return -403;
	}
	struct stat st;

	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
		close(fd);
		return -403;
	}
	if (size_out)
		*size_out = (uint64_t)st.st_size;
	return fd;
}

int hub_cap_delete_file(const struct hub_capture_mgr *m, const char *filename,
			char *err_out, size_t err_cap)
{
	if (err_out && err_cap > 0)
		err_out[0] = '\0';
	if (!m || !hub_cap_filename_valid(filename)) {
		if (err_out)
			snprintf(err_out, err_cap, "invalid capture filename");
		return 400;
	}
	if (m->state != HUB_CAP_IDLE && strcmp(m->filename, filename) == 0) {
		if (err_out)
			snprintf(err_out, err_cap, "cannot delete currently active capture file");
		return 409;
	}
	int dfd = open_captures_dir(m->dir, 0);

	if (dfd < 0) {
		if (err_out)
			snprintf(err_out, err_cap, "capture file not found");
		return 404;
	}
	struct stat st;

	if (fstatat(dfd, filename, &st, AT_SYMLINK_NOFOLLOW) != 0) {
		int e = errno;

		close(dfd);
		if (err_out)
			snprintf(err_out, err_cap, "%s", e == ENOENT ? "capture file not found" : "cannot access file");
		return e == ENOENT ? 404 : 403;
	}
	if (!S_ISREG(st.st_mode)) {
		close(dfd);
		if (err_out)
			snprintf(err_out, err_cap, "only regular capture files may be deleted");
		return 403;
	}
	if (unlinkat(dfd, filename, 0) != 0) {
		close(dfd);
		if (err_out)
			snprintf(err_out, err_cap, "failed to delete capture file");
		return 500;
	}
	close(dfd);
	return 200;
}
