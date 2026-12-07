// SPDX-License-Identifier: MIT
/*
 * Hardened Single-Thread poll() HTTP/1.1 + SSE + Live s16le PCM Server for w1700k-auracastd.
 *
 * Security & Robustness:
 *   - Strict HTTP header/Content-Length validation (400/413/501)
 *   - Never echoes or logs Broadcast_Code; wipes control request buffers via auracast_secure_zero()
 *   - Bounded per-client output buffers & closing deadlines; slow PCM/SSE clients never stall DSP
 */
#define _GNU_SOURCE

#include "auracast_http.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#define HTTP_REQ_BUF_SZ    4096u
#define HTTP_OUT_BUF_SZ    32768u
#define HTTP_IDLE_MS       5000u
#define HTTP_CLOSE_MS      5000u
#define STREAM_STALL_MS    15000u
#define SSE_INTERVAL_MS    500u

enum client_kind {
	CLI_HTTP = 0,
	CLI_SSE  = 1,
	CLI_PCM  = 2
};

struct http_client {
	int              fd;
	enum client_kind kind;
	int              closing;
	uint64_t         last_activity_ms;
	uint64_t         last_tx_ms;
	uint64_t         close_deadline_ms;
	uint64_t         pcm_read_pos;
	uint32_t         pcm_filter_bid;

	char             req[HTTP_REQ_BUF_SZ];
	size_t           req_len;

	uint8_t          out[HTTP_OUT_BUF_SZ];
	size_t           out_len;
	size_t           out_off;
};

int auracast_app_init(struct auracast_app *app)
{
	if (!app)
		return -1;
	memset(app, 0, sizeof(*app));
	if (pthread_mutex_init(&app->mu, NULL) != 0)
		return -1;
	app->pcm_ring = calloc(1u, AURACAST_PCM_RING_BYTES);
	if (!app->pcm_ring) {
		pthread_mutex_destroy(&app->mu);
		return -1;
	}
	if (pipe2(app->wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
		free(app->pcm_ring);
		app->pcm_ring = NULL;
		pthread_mutex_destroy(&app->mu);
		return -1;
	}

	auracast_ble_init(&app->ble, auracast_app_push_pcm, app);
	app->pcm_sample_rate = 48000u;
	app->pcm_channels = 1u;
	app->center_freq_mhz = 2426u;
	app->radio_sample_rate_hz = 40000000u;
	app->start_ms = auracast_now_ms();
	snprintf(app->radio_state, sizeof(app->radio_state), "idle");
	atomic_store(&app->stop_flag, 0);
	return 0;
}

void auracast_app_destroy(struct auracast_app *app)
{
	if (!app)
		return;
	pthread_mutex_lock(&app->mu);
	auracast_ble_destroy(&app->ble);
	if (app->pcm_ring) {
		free(app->pcm_ring);
		app->pcm_ring = NULL;
	}
	pthread_mutex_unlock(&app->mu);
	if (app->wake_pipe[0] >= 0)
		close(app->wake_pipe[0]);
	if (app->wake_pipe[1] >= 0)
		close(app->wake_pipe[1]);
	pthread_mutex_destroy(&app->mu);
}

/* Called while app->mu is held by DSP thread */
void auracast_app_push_pcm(void *ctx, uint32_t broadcast_id,
			   uint32_t sample_rate, uint8_t channels,
			   const int16_t *pcm, size_t frames)
{
	struct auracast_app *app = (struct auracast_app *)ctx;

	if (!app || !app->pcm_ring || !pcm || frames == 0 || channels == 0)
		return;

	size_t n_samples = frames * (size_t)channels;
	size_t n_bytes = n_samples * sizeof(int16_t);
	double sum_sq = 0.0;

	for (size_t i = 0; i < n_samples; i++) {
		double v = (double)pcm[i] / 32768.0;

		sum_sq += v * v;
	}
	float rms = (float)sqrt(sum_sq / (double)n_samples);

	app->audio_rms = 0.7f * app->audio_rms + 0.3f * rms;
	app->pcm_sample_rate = sample_rate;
	app->pcm_channels = channels;
	app->pcm_broadcast_id = broadcast_id;

	const uint8_t *src = (const uint8_t *)pcm;
	size_t off = 0;

	while (off < n_bytes) {
		size_t pos = (size_t)(app->pcm_write_pos % AURACAST_PCM_RING_BYTES);
		size_t chunk = AURACAST_PCM_RING_BYTES - pos;

		if (chunk > n_bytes - off)
			chunk = n_bytes - off;
		memcpy(app->pcm_ring + pos, src + off, chunk);
		app->pcm_write_pos += chunk;
		off += chunk;
	}

	uint8_t b = 1u;
	ssize_t r = write(app->wake_pipe[1], &b, 1u);

	(void)r;
}

int auracast_http_listen(const char *bind_addr, uint16_t port)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (bind_addr && bind_addr[0] != '\0') {
		if (inet_pton(AF_INET, bind_addr, &sa.sin_addr) != 1) {
			close(fd);
			return -1;
		}
	} else {
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return -1;
	}
	if (listen(fd, 16) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

/* ---- JSON Builders (strictly sanitized, zero secret leakage!) ------------------------------ */

static size_t json_escape_str(const char *src, char *dst, size_t max_len)
{
	size_t j = 0;

	for (size_t i = 0; src && src[i] && j + 2u < max_len; i++) {
		unsigned char c = (unsigned char)src[i];

		if (c == '"' || c == '\\') {
			dst[j++] = '\\';
			dst[j++] = (char)c;
		} else if (c >= 0x20u && c <= 0x7eu) {
			dst[j++] = (char)c;
		}
	}
	if (max_len > 0)
		dst[j] = '\0';
	return j;
}

struct asb {
	char  *buf;
	size_t cap;
	size_t len;
	int    trunc;
};

static void asb_init(struct asb *s, char *buf, size_t cap)
{
	s->buf = buf;
	s->cap = cap;
	s->len = 0;
	s->trunc = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void asb_printf(struct asb *s, const char *fmt, ...)
{
	if (s->trunc || s->len + 1u >= s->cap) {
		s->trunc = 1;
		return;
	}
	va_list ap;

	va_start(ap, fmt);
	int n = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);

	va_end(ap);
	if (n < 0 || (size_t)n >= s->cap - s->len) {
		s->trunc = 1;
		if (s->cap > 0)
			s->buf[s->cap - 1u] = '\0';
		return;
	}
	s->len += (size_t)n;
}

static void append_streams_json(const struct auracast_app *app, uint64_t now_ms, struct asb *s)
{
	int first = 1;

	asb_printf(s, "[");
	for (int i = 0; i < AURACAST_MAX_STREAMS && !s->trunc; i++) {
		const struct auracast_stream *st = &app->ble.streams[i];

		if (!st->in_use)
			continue;
		char ename[AURACAST_MAX_NAME * 2];

		json_escape_str(st->name, ename, sizeof(ename));
		uint32_t bitrate_kbps = 0;

		if (st->frame_us > 0)
			bitrate_kbps = (uint32_t)(((uint64_t)st->octets_per_frame * 8u *
						   (uint64_t)st->channels * 1000u) /
						  (uint64_t)st->frame_us);
		int is_sel = (app->ble.selected_broadcast_id != 0)
				     ? (st->broadcast_id == app->ble.selected_broadcast_id)
				     : (st->broadcast_id == app->pcm_broadcast_id);
		uint64_t age_ms = (now_ms >= st->last_seen_ms) ? (now_ms - st->last_seen_ms) : 0u;
		double rssi = isfinite(st->rssi_dbm) ? (double)st->rssi_dbm : -120.0;

		asb_printf(s,
			   "%s{\"broadcast_id\":%u,\"broadcast_id_hex\":\"0x%06X\","
			   "\"name\":\"%s\",\"sample_rate\":%u,\"frame_us\":%u,"
			   "\"channels\":%u,\"octets_per_frame\":%u,\"bitrate_kbps\":%u,"
			   "\"phy\":\"%uM\",\"encrypted\":%s,\"unlocked\":%s,"
			   "\"selected\":%s,\"rssi_dbm\":%.1f,"
			   "\"adv_packets\":%llu,\"bis_packets\":%llu,"
			   "\"bis_lost\":%llu,\"plc_frames\":%llu,"
			   "\"decrypt_errors\":%llu,\"age_ms\":%llu}",
			   first ? "" : ",",
			   (unsigned)st->broadcast_id, (unsigned)st->broadcast_id,
			   ename, (unsigned)st->sample_rate, (unsigned)st->frame_us,
			   (unsigned)st->channels, (unsigned)st->octets_per_frame,
			   (unsigned)bitrate_kbps, (unsigned)st->phy,
			   st->encrypted ? "true" : "false",
			   st->unlocked ? "true" : "false",
			   is_sel ? "true" : "false",
			   rssi,
			   (unsigned long long)st->adv_packets,
			   (unsigned long long)st->bis_packets,
			   (unsigned long long)st->bis_lost,
			   (unsigned long long)st->plc_frames,
			   (unsigned long long)st->decrypt_errors,
			   (unsigned long long)age_ms);
		first = 0;
	}
	asb_printf(s, "]");
}

static size_t build_status_json(struct auracast_app *app,
				int sse_clients, int pcm_clients,
				int include_streams,
				char *buf, size_t max_len)
{
	uint64_t now_ms = auracast_now_ms();
	struct asb s;

	asb_init(&s, buf, max_len);
	pthread_mutex_lock(&app->mu);
	int streams_count = 0;

	for (int i = 0; i < AURACAST_MAX_STREAMS; i++)
		if (app->ble.streams[i].in_use)
			streams_count++;

	const char *mode_str = "radio";

	if (app->mode == AURACAST_SRC_REPLAY)
		mode_str = "replay";
	else if (app->mode == AURACAST_SRC_DEMO || app->demo_enabled)
		mode_str = "demo";

	uint64_t uptime_ms = now_ms >= app->start_ms ? (now_ms - app->start_ms) : 0u;
	char rstate[64];

	json_escape_str(app->radio_state, rstate, sizeof(rstate));
	double audio_rms = isfinite(app->audio_rms) ? (double)app->audio_rms : 0.0;
	double last_rssi = isfinite(app->ble.last_rssi_dbm) ? (double)app->ble.last_rssi_dbm : -120.0;

	asb_printf(&s,
		   "{\"service\":\"w1700k-auracastd\",\"mode\":\"%s\","
		   "\"demo\":%s,\"radio_state\":\"%s\","
		   "\"center_freq_mhz\":%u,\"sample_rate_hz\":%u,"
		   "\"selected_broadcast_id\":%u,\"active_broadcast_id\":%u,"
		   "\"code_configured\":%s,"
		   "\"audio_sample_rate\":%u,\"audio_channels\":%u,"
		   "\"audio_rms\":%.4f,\"rssi_dbm\":%.1f,"
		   "\"streams_count\":%d,\"active_sse_clients\":%d,\"active_pcm_clients\":%d,"
		   "\"uptime_ms\":%llu,"
		   "\"stats\":{\"iq_slices\":%llu,\"ble_pkts_ok\":%llu,\"ble_crc_err\":%llu,"
		   "\"ext_adv_ok\":%llu,\"biginfo_ok\":%llu,\"bis_ok\":%llu,\"bis_lost\":%llu,"
		   "\"lc3_frames\":%llu,\"plc_frames\":%llu,\"decrypt_ok\":%llu,\"decrypt_err\":%llu}",
		   mode_str,
		   app->demo_enabled ? "true" : "false",
		   rstate,
		   (unsigned)app->center_freq_mhz,
		   (unsigned)app->radio_sample_rate_hz,
		   (unsigned)app->ble.selected_broadcast_id,
		   (unsigned)app->pcm_broadcast_id,
		   app->ble.has_broadcast_code ? "true" : "false",
		   (unsigned)app->pcm_sample_rate,
		   (unsigned)app->pcm_channels,
		   audio_rms,
		   last_rssi,
		   streams_count, sse_clients, pcm_clients,
		   (unsigned long long)uptime_ms,
		   (unsigned long long)app->ble.stats.iq_slices,
		   (unsigned long long)app->ble.stats.ble_pkts_ok,
		   (unsigned long long)app->ble.stats.ble_crc_err,
		   (unsigned long long)app->ble.stats.ext_adv_ok,
		   (unsigned long long)app->ble.stats.biginfo_ok,
		   (unsigned long long)app->ble.stats.bis_ok,
		   (unsigned long long)app->ble.stats.bis_lost,
		   (unsigned long long)app->ble.stats.lc3_frames,
		   (unsigned long long)app->ble.stats.plc_frames,
		   (unsigned long long)app->ble.stats.decrypt_ok,
		   (unsigned long long)app->ble.stats.decrypt_err);

	if (include_streams) {
		asb_printf(&s, ",\"streams\":");
		append_streams_json(app, now_ms, &s);
	}
	asb_printf(&s, "}");
	pthread_mutex_unlock(&app->mu);
	return s.trunc ? 0u : s.len;
}

static size_t build_streams_only_json(struct auracast_app *app, char *buf, size_t max_len)
{
	uint64_t now_ms = auracast_now_ms();
	struct asb s;

	asb_init(&s, buf, max_len);
	pthread_mutex_lock(&app->mu);
	asb_printf(&s, "{\"streams\":");
	append_streams_json(app, now_ms, &s);
	asb_printf(&s, "}");
	pthread_mutex_unlock(&app->mu);
	return s.trunc ? 0u : s.len;
}

/* ---- Strict Single-Pass Top-Level JSON Parser for POST /api/control ------------------------ */

struct control_req {
	int      has_select;
	uint32_t select_stream;
	int      has_code;
	char     broadcast_code[AURACAST_CODE_LEN + 1];
	size_t   broadcast_code_len;
	int      has_clear_code;
	int      clear_code;
	int      has_reset_stats;
	int      reset_stats;
	int      has_demo;
	int      demo;
};

static const char *skip_ws(const char *p)
{
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	return p;
}

/* Parse a JSON string literal starting at *pp == '"'.
 * Writes unescaped bytes into out (if non-NULL, up to max_len-1 + NUL), and records
 * exact unescaped byte length in *len_out. Returns 0 on valid string, -1 on syntax error. */
static int json_scan_string(const char **pp, char *out, size_t max_len, size_t *len_out)
{
	const char *p = *pp;

	if (*p != '"')
		return -1;
	p++;
	size_t total = 0;

	while (*p && *p != '"') {
		unsigned char ch = (unsigned char)*p;

		if (ch < 0x20u)
			return -1;
		if (ch == '\\') {
			p++;
			if (!*p)
				return -1;
			char esc = *p++;

			switch (esc) {
			case '"':  ch = '"'; break;
			case '\\': ch = '\\'; break;
			case '/':  ch = '/'; break;
			case 'b':  ch = '\b'; break;
			case 'f':  ch = '\f'; break;
			case 'n':  ch = '\n'; break;
			case 'r':  ch = '\r'; break;
			case 't':  ch = '\t'; break;
			case 'u': {
				unsigned int code = 0;

				for (int i = 0; i < 4; i++) {
					if (!isxdigit((unsigned char)p[i]))
						return -1;
					char h = p[i];
					unsigned int d = (unsigned int)(isdigit((unsigned char)h)
						? (h - '0')
						: (tolower((unsigned char)h) - 'a' + 10));

					code = (code << 4) | d;
				}
				p += 4;
				if (code == 0 || code > 0x7fu)
					return -1;
				ch = (unsigned char)code;
				break;
			}
			default:
				return -1;
			}
		} else {
			p++;
		}
		if (out && max_len > 0 && total + 1u < max_len)
			out[total] = (char)ch;
		total++;
	}
	if (*p != '"')
		return -1;
	if (out && max_len > 0)
		out[total < max_len ? total : (max_len - 1u)] = '\0';
	if (len_out)
		*len_out = total;
	*pp = p + 1;
	return 0;
}

static int json_skip_value(const char **pp, int depth)
{
	if (depth > 8)
		return -1;
	const char *p = skip_ws(*pp);

	if (*p == '"') {
		if (json_scan_string(&p, NULL, 0, NULL) != 0)
			return -1;
		*pp = p;
		return 0;
	}
	if (*p == '{') {
		p = skip_ws(p + 1);
		if (*p == '}') {
			*pp = p + 1;
			return 0;
		}
		for (;;) {
			p = skip_ws(p);
			if (json_scan_string(&p, NULL, 0, NULL) != 0)
				return -1;
			p = skip_ws(p);
			if (*p != ':')
				return -1;
			p++;
			if (json_skip_value(&p, depth + 1) != 0)
				return -1;
			p = skip_ws(p);
			if (*p == ',') {
				p++;
				continue;
			}
			if (*p == '}') {
				*pp = p + 1;
				return 0;
			}
			return -1;
		}
	}
	if (*p == '[') {
		p = skip_ws(p + 1);
		if (*p == ']') {
			*pp = p + 1;
			return 0;
		}
		for (;;) {
			if (json_skip_value(&p, depth + 1) != 0)
				return -1;
			p = skip_ws(p);
			if (*p == ',') {
				p++;
				continue;
			}
			if (*p == ']') {
				*pp = p + 1;
				return 0;
			}
			return -1;
		}
	}
	if (strncmp(p, "true", 4) == 0) {
		*pp = p + 4;
		return 0;
	}
	if (strncmp(p, "false", 5) == 0) {
		*pp = p + 5;
		return 0;
	}
	if (strncmp(p, "null", 4) == 0) {
		*pp = p + 4;
		return 0;
	}
	if (*p == '-' || isdigit((unsigned char)*p)) {
		if (*p == '-')
			p++;
		if (!isdigit((unsigned char)*p))
			return -1;
		while (isdigit((unsigned char)*p))
			p++;
		if (*p == '.') {
			p++;
			if (!isdigit((unsigned char)*p))
				return -1;
			while (isdigit((unsigned char)*p))
				p++;
		}
		if (*p == 'e' || *p == 'E') {
			p++;
			if (*p == '+' || *p == '-')
				p++;
			if (!isdigit((unsigned char)*p))
				return -1;
			while (isdigit((unsigned char)*p))
				p++;
		}
		*pp = p;
		return 0;
	}
	return -1;
}

static int json_scan_bool(const char **pp, int *out)
{
	const char *p = skip_ws(*pp);

	if (strncmp(p, "true", 4) == 0) {
		*out = 1;
		*pp = p + 4;
		return 0;
	}
	if (strncmp(p, "false", 5) == 0) {
		*out = 0;
		*pp = p + 5;
		return 0;
	}
	return -1;
}

static int json_scan_u32(const char **pp, uint32_t *out)
{
	const char *p = skip_ws(*pp);

	if (*p == '"') {
		char tmp[32];
		size_t slen = 0;

		if (json_scan_string(&p, tmp, sizeof(tmp), &slen) != 0 || slen == 0 || slen >= sizeof(tmp))
			return -1;
		if (!isdigit((unsigned char)tmp[0]))
			return -1;
		char *end = NULL;

		errno = 0;
		unsigned long v = strtoul(tmp, &end, 0);

		if (errno == ERANGE || !end || *end != '\0' || v > UINT32_MAX)
			return -1;
		*out = (uint32_t)v;
		*pp = p;
		return 0;
	}
	if (!isdigit((unsigned char)*p))
		return -1;
	char *end = NULL;

	errno = 0;
	unsigned long v = strtoul(p, &end, 10);

	if (errno == ERANGE || !end || end == p || v > UINT32_MAX)
		return -1;
	*out = (uint32_t)v;
	*pp = end;
	return 0;
}

/* Returns 0 on success, -1 on syntax/type error, -2 on broadcast_code > 16 bytes. */
static int parse_control_json(const char *json, struct control_req *out)
{
	memset(out, 0, sizeof(*out));
	const char *p = skip_ws(json);

	if (*p != '{')
		return -1;
	p = skip_ws(p + 1);
	if (*p == '}') {
		p = skip_ws(p + 1);
		return *p == '\0' ? 0 : -1;
	}

	for (;;) {
		char key[32];
		size_t klen = 0;

		p = skip_ws(p);
		if (json_scan_string(&p, key, sizeof(key), &klen) != 0)
			return -1;
		p = skip_ws(p);
		if (*p != ':')
			return -1;
		p = skip_ws(p + 1);

		if (klen < sizeof(key) && strcmp(key, "select_stream") == 0) {
			if (json_scan_u32(&p, &out->select_stream) != 0)
				return -1;
			out->has_select = 1;
		} else if (klen < sizeof(key) && strcmp(key, "broadcast_code") == 0) {
			size_t clen = 0;

			if (json_scan_string(&p, out->broadcast_code,
					     sizeof(out->broadcast_code), &clen) != 0)
				return -1;
			if (clen > AURACAST_CODE_LEN)
				return -2;
			out->broadcast_code_len = clen;
			out->has_code = 1;
		} else if (klen < sizeof(key) && strcmp(key, "clear_code") == 0) {
			if (json_scan_bool(&p, &out->clear_code) != 0)
				return -1;
			out->has_clear_code = 1;
		} else if (klen < sizeof(key) && strcmp(key, "reset_stats") == 0) {
			if (json_scan_bool(&p, &out->reset_stats) != 0)
				return -1;
			out->has_reset_stats = 1;
		} else if (klen < sizeof(key) && strcmp(key, "demo") == 0) {
			if (json_scan_bool(&p, &out->demo) != 0)
				return -1;
			out->has_demo = 1;
		} else {
			if (json_skip_value(&p, 0) != 0)
				return -1;
		}

		p = skip_ws(p);
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p == '}') {
			p = skip_ws(p + 1);
			return *p == '\0' ? 0 : -1;
		}
		return -1;
	}
}

/* ---- HTTP Output Queueing & Response Helpers ----------------------------------------------- */

static void client_close(struct http_client *c)
{
	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
	auracast_secure_zero(c->req, sizeof(c->req));
	c->req_len = 0;
	c->out_len = 0;
	c->out_off = 0;
	c->closing = 0;
	c->kind = CLI_HTTP;
}

static int client_queue(struct http_client *c, const void *data, size_t len)
{
	int was_empty = (c->out_off == c->out_len);

	if (c->out_off > 0 && c->out_off == c->out_len) {
		c->out_off = 0;
		c->out_len = 0;
	}
	if (c->out_len + len > sizeof(c->out)) {
		if (c->out_off > 0 && (c->out_len - c->out_off) + len <= sizeof(c->out)) {
			memmove(c->out, c->out + c->out_off, c->out_len - c->out_off);
			c->out_len -= c->out_off;
			c->out_off = 0;
		} else {
			return -1;
		}
	}
	memcpy(c->out + c->out_len, data, len);
	c->out_len += len;
	if (was_empty && len > 0)
		c->last_tx_ms = auracast_now_ms();
	return 0;
}

static void client_send_response(struct http_client *c, int code, const char *status,
				 const char *ctype, const void *body, size_t body_len,
				 uint64_t now_ms)
{
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-store\r\n"
			    "X-Content-Type-Options: nosniff\r\n"
			    "Connection: close\r\n\r\n",
			    code, status, ctype, body_len);

	if (hlen <= 0 || (size_t)hlen >= sizeof(hdr) ||
	    (size_t)hlen + body_len > sizeof(c->out)) {
		client_close(c);
		return;
	}
	if (client_queue(c, hdr, (size_t)hlen) != 0 ||
	    (body && body_len > 0 && client_queue(c, body, body_len) != 0)) {
		client_close(c);
		return;
	}
	c->closing = 1;
	c->close_deadline_ms = now_ms + HTTP_CLOSE_MS;
}

static int parse_content_length_and_te(const char *hdr, size_t hdr_len,
				       size_t *cl_out, int *is_chunked_out)
{
	*cl_out = 0;
	*is_chunked_out = 0;
	int seen_cl = 0;
	const char *p = hdr;
	const char *end = hdr + hdr_len;

	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		const char *line_end = nl ? nl : end;
		size_t llen = (size_t)(line_end - p);

		if (llen > 0 && p[llen - 1] == '\r')
			llen--;
		if (llen >= 15u && strncasecmp(p, "Content-Length:", 15u) == 0) {
			if (seen_cl)
				return -1;
			seen_cl = 1;
			const char *v = p + 15u;
			const char *vend = p + llen;

			while (v < vend && (*v == ' ' || *v == '\t'))
				v++;
			if (v >= vend || !isdigit((unsigned char)*v))
				return -1;
			size_t val = 0;

			while (v < vend && isdigit((unsigned char)*v)) {
				size_t d = (size_t)(*v - '0');

				if (val > 1000000u)
					return -2;
				val = val * 10u + d;
				v++;
			}
			while (v < vend && (*v == ' ' || *v == '\t'))
				v++;
			if (v != vend)
				return -1;
			*cl_out = val;
		} else if (llen >= 18u && strncasecmp(p, "Transfer-Encoding:", 18u) == 0) {
			/* Reject any Transfer-Encoding (prevents TE+CL smuggling) */
			*is_chunked_out = 1;
		}
		p = nl ? (nl + 1) : end;
	}
	return 0;
}

static void handle_http_request(struct auracast_app *app, struct http_client *c,
				int sse_clients, int pcm_clients,
				const char *html_ptr, size_t html_len,
				uint64_t now_ms)
{
	char *hdr_end = strstr(c->req, "\r\n\r\n");

	if (!hdr_end) {
		if (c->req_len >= sizeof(c->req) - 1u) {
			const char *msg = "{\"error\":\"headers too large\"}";

			client_send_response(c, 431, "Request Header Fields Too Large",
					     "application/json", msg, strlen(msg), now_ms);
		}
		return;
	}

	size_t hdr_len = (size_t)(hdr_end - c->req);
	size_t want_body = 0;
	int is_chunked = 0;
	int cl_rc = parse_content_length_and_te(c->req, hdr_len, &want_body, &is_chunked);

	if (is_chunked) {
		const char *msg = "{\"error\":\"chunked transfer not supported\"}";

		client_send_response(c, 501, "Not Implemented",
				     "application/json", msg, strlen(msg), now_ms);
		return;
	}
	if (cl_rc == -1) {
		const char *msg = "{\"error\":\"invalid content-length\"}";

		client_send_response(c, 400, "Bad Request",
				     "application/json", msg, strlen(msg), now_ms);
		return;
	}
	if (cl_rc == -2 || hdr_len + 4u + want_body >= sizeof(c->req)) {
		const char *msg = "{\"error\":\"payload too large\"}";

		client_send_response(c, 413, "Payload Too Large",
				     "application/json", msg, strlen(msg), now_ms);
		return;
	}

	size_t total_need = hdr_len + 4u + want_body;

	if (c->req_len < total_need)
		return; /* wait for rest of body */

	char method[12] = { 0 };
	char raw_target[256] = { 0 };

	if (sscanf(c->req, "%11s %255s", method, raw_target) != 2) {
		const char *msg = "{\"error\":\"malformed request\"}";

		client_send_response(c, 400, "Bad Request",
				     "application/json", msg, strlen(msg), now_ms);
		return;
	}

	char *qmark = strchr(raw_target, '?');
	const char *query = NULL;

	if (qmark) {
		*qmark = '\0';
		query = qmark + 1;
	}

	if (strcmp(method, "GET") == 0 &&
	    (strcmp(raw_target, "/") == 0 || strcmp(raw_target, "/index.html") == 0)) {
		/* Serve embedded SPA directly (supports responses > HTTP_OUT_BUF_SZ via chunk write?
		 * Keep SPA <= 24 KiB so it fits cleanly inside HTTP_OUT_BUF_SZ = 32 KiB!) */
		client_send_response(c, 200, "OK", "text/html; charset=utf-8",
				     html_ptr, html_len, now_ms);
	} else if (strcmp(method, "GET") == 0 && strcmp(raw_target, "/api/status") == 0) {
		char json[8192];
		size_t jlen = build_status_json(app, sse_clients, pcm_clients, 1,
						json, sizeof(json));

		if (jlen == 0) {
			const char *err = "{\"error\":\"status buffer overflow\"}";

			client_send_response(c, 500, "Internal Server Error",
					     "application/json", err, strlen(err), now_ms);
		} else {
			client_send_response(c, 200, "OK", "application/json", json, jlen, now_ms);
		}
	} else if (strcmp(method, "GET") == 0 && strcmp(raw_target, "/api/streams") == 0) {
		char json[8192];
		size_t jlen = build_streams_only_json(app, json, sizeof(json));

		if (jlen == 0) {
			const char *err = "{\"error\":\"streams buffer overflow\"}";

			client_send_response(c, 500, "Internal Server Error",
					     "application/json", err, strlen(err), now_ms);
		} else {
			client_send_response(c, 200, "OK", "application/json", json, jlen, now_ms);
		}
	} else if (strcmp(method, "GET") == 0 && strcmp(raw_target, "/events") == 0) {
		const char *hdr =
			"HTTP/1.1 200 OK\r\n"
			"Content-Type: text/event-stream\r\n"
			"Cache-Control: no-cache\r\n"
			"Connection: keep-alive\r\n"
			"X-Accel-Buffering: no\r\n\r\n";

		c->kind = CLI_SSE;
		c->last_tx_ms = now_ms;
		client_queue(c, hdr, strlen(hdr));
		char json[8192];
		size_t jlen = build_status_json(app, sse_clients + 1, pcm_clients, 1,
						json, sizeof(json));
		if (jlen > 0) {
			char prefix[] = "event: status\ndata: ";

			client_queue(c, prefix, sizeof(prefix) - 1u);
			client_queue(c, json, jlen);
			client_queue(c, "\n\n", 2u);
		}
	} else if (strcmp(method, "GET") == 0 && strcmp(raw_target, "/api/audio/pcm") == 0) {
		uint32_t req_bid = 0;

		if (query) {
			const char *sp = strstr(query, "stream=");

			if (sp)
				req_bid = (uint32_t)strtoul(sp + 7, NULL, 0);
		}
		pthread_mutex_lock(&app->mu);
		if (req_bid != 0)
			auracast_ble_select_stream(&app->ble, req_bid);
		uint32_t sr = app->pcm_sample_rate;
		uint8_t ch = app->pcm_channels;

		/* If requested stream already discovered, advertise its exact sample rate & channels */
		for (int i = 0; i < AURACAST_MAX_STREAMS; i++) {
			if (app->ble.streams[i].in_use &&
			    ((req_bid != 0 && app->ble.streams[i].broadcast_id == req_bid) ||
			     (req_bid == 0 && app->ble.selected_broadcast_id != 0 &&
			      app->ble.streams[i].broadcast_id == app->ble.selected_broadcast_id))) {
				sr = app->ble.streams[i].sample_rate;
				ch = app->ble.streams[i].channels;
				break;
			}
		}
		c->pcm_read_pos = app->pcm_write_pos;
		c->pcm_filter_bid = req_bid;
		pthread_mutex_unlock(&app->mu);

		char hdr[384];
		int hlen = snprintf(hdr, sizeof(hdr),
				    "HTTP/1.1 200 OK\r\n"
				    "Content-Type: audio/L16; rate=%u; channels=%u\r\n"
				    "X-Audio-Sample-Rate: %u\r\n"
				    "X-Audio-Channels: %u\r\n"
				    "X-Audio-Format: s16le\r\n"
				    "Cache-Control: no-store\r\n"
				    "Connection: close\r\n\r\n",
				    (unsigned)sr, (unsigned)ch, (unsigned)sr, (unsigned)ch);

		c->kind = CLI_PCM;
		c->last_tx_ms = now_ms;
		if (hlen > 0)
			client_queue(c, hdr, (size_t)hlen);
	} else if (strcmp(method, "POST") == 0 && strcmp(raw_target, "/api/control") == 0) {
		char *body = c->req + hdr_len + 4u;

		body[want_body] = '\0';
		struct control_req creq;
		int prc = parse_control_json(body, &creq);

		/* Immediately wipe request buffer so Broadcast_Code never lingers in RAM */
		auracast_secure_zero(c->req, sizeof(c->req));
		c->req_len = 0;

		if (prc != 0) {
			auracast_secure_zero(&creq, sizeof(creq));
			const char *msg = (prc == -2)
				? "{\"error\":\"broadcast_code exceeds 16 bytes\"}"
				: "{\"error\":\"invalid json\"}";

			client_send_response(c, 400, "Bad Request",
					     "application/json", msg, strlen(msg), now_ms);
			return;
		}

		pthread_mutex_lock(&app->mu);
		if (creq.has_select)
			auracast_ble_select_stream(&app->ble, creq.select_stream);
		if (creq.has_code) {
			if (creq.broadcast_code_len == 0)
				auracast_ble_clear_code(&app->ble);
			else
				auracast_ble_set_code(&app->ble,
						      (const uint8_t *)creq.broadcast_code,
						      creq.broadcast_code_len);
		}
		if (creq.has_clear_code && creq.clear_code)
			auracast_ble_clear_code(&app->ble);
		if (creq.has_reset_stats && creq.reset_stats)
			auracast_ble_reset(&app->ble);
		if (creq.has_demo && app->mode != AURACAST_SRC_REPLAY)
			app->demo_enabled = creq.demo;

		char resp[256];
		int rlen = snprintf(resp, sizeof(resp),
				    "{\"ok\":true,\"code_configured\":%s,"
				    "\"selected_broadcast_id\":%u,\"demo\":%s}",
				    app->ble.has_broadcast_code ? "true" : "false",
				    (unsigned)app->ble.selected_broadcast_id,
				    app->demo_enabled ? "true" : "false");
		pthread_mutex_unlock(&app->mu);

		auracast_secure_zero(&creq, sizeof(creq));
		client_send_response(c, 200, "OK", "application/json",
				     resp, rlen > 0 ? (size_t)rlen : 0u, now_ms);
	} else {
		const char *msg = "{\"error\":\"not found\"}";

		client_send_response(c, 404, "Not Found",
				     "application/json", msg, strlen(msg), now_ms);
	}
}

static void pump_pcm_clients(struct auracast_app *app, struct http_client *clients)
{
	pthread_mutex_lock(&app->mu);
	uint64_t wpos = app->pcm_write_pos;

	for (int i = 0; i < AURACAST_HTTP_MAX_CLIENTS; i++) {
		struct http_client *c = &clients[i];

		if (c->fd < 0 || c->kind != CLI_PCM || c->closing)
			continue;
		if (c->pcm_read_pos >= wpos)
			continue;
		/* Drop oldest audio if client fell > half ring behind */
		if (wpos - c->pcm_read_pos > AURACAST_PCM_RING_BYTES / 2u)
			c->pcm_read_pos = wpos - (AURACAST_PCM_RING_BYTES / 4u);

		size_t avail = (size_t)(wpos - c->pcm_read_pos);
		size_t space = sizeof(c->out) - (c->out_len - c->out_off);

		if (space < 512u) {
			/* Slow client: advance read pointer to stay live without stalling */
			c->pcm_read_pos = wpos;
			continue;
		}
		if (avail > space)
			avail = space;
		if (avail > 8192u)
			avail = 8192u;
		/* Keep s16le sample alignment (multiple of 4 bytes) */
		avail &= ~(size_t)3u;
		if (avail == 0)
			continue;

		size_t pos = (size_t)(c->pcm_read_pos % AURACAST_PCM_RING_BYTES);
		size_t first = AURACAST_PCM_RING_BYTES - pos;

		if (first > avail)
			first = avail;
		if (client_queue(c, app->pcm_ring + pos, first) == 0) {
			c->pcm_read_pos += first;
			size_t rem = avail - first;

			if (rem > 0 && client_queue(c, app->pcm_ring, rem) == 0)
				c->pcm_read_pos += rem;
		}
	}
	pthread_mutex_unlock(&app->mu);
}

int auracast_http_run(struct auracast_app *app, int listen_fd,
		      const char *html_ptr, size_t html_len)
{
	struct http_client *clients = calloc(AURACAST_HTTP_MAX_CLIENTS, sizeof(*clients));

	if (!clients)
		return -1;
	for (int i = 0; i < AURACAST_HTTP_MAX_CLIENTS; i++)
		clients[i].fd = -1;

	uint64_t last_sse_ms = auracast_now_ms();

	while (!atomic_load(&app->stop_flag)) {
		struct pollfd pfds[2 + AURACAST_HTTP_MAX_CLIENTS];
		int map[AURACAST_HTTP_MAX_CLIENTS];
		int nfds = 0;
		int sse_cnt = 0, pcm_cnt = 0;

		pfds[nfds].fd = listen_fd;
		pfds[nfds].events = POLLIN;
		pfds[nfds].revents = 0;
		nfds++;

		pfds[nfds].fd = app->wake_pipe[0];
		pfds[nfds].events = POLLIN;
		pfds[nfds].revents = 0;
		nfds++;

		for (int i = 0; i < AURACAST_HTTP_MAX_CLIENTS; i++) {
			if (clients[i].fd < 0)
				continue;
			if (clients[i].kind == CLI_SSE)
				sse_cnt++;
			else if (clients[i].kind == CLI_PCM)
				pcm_cnt++;
			short ev = 0;

			/* Never poll POLLIN on closing clients or full request buffers */
			if (!clients[i].closing &&
			    (clients[i].kind == CLI_SSE || clients[i].kind == CLI_PCM ||
			     clients[i].req_len < sizeof(clients[i].req) - 1u))
				ev |= POLLIN;
			if (clients[i].out_off < clients[i].out_len)
				ev |= POLLOUT;
			pfds[nfds].fd = clients[i].fd;
			pfds[nfds].events = ev;
			pfds[nfds].revents = 0;
			map[nfds - 2] = i;
			nfds++;
		}

		int pr = poll(pfds, (nfds_t)nfds, 100);

		if (pr < 0 && errno == EINTR)
			continue;
		if (pr < 0)
			break;

		uint64_t now_ms = auracast_now_ms();

		/* Drain wake pipe */
		if (pfds[1].revents & POLLIN) {
			uint8_t drain[64];

			while (read(app->wake_pipe[0], drain, sizeof(drain)) > 0)
				;
		}

		/* Accept new connections */
		if (pfds[0].revents & POLLIN) {
			for (;;) {
				int cfd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

				if (cfd < 0)
					break;
				int slot = -1;

				for (int i = 0; i < AURACAST_HTTP_MAX_CLIENTS; i++) {
					if (clients[i].fd < 0) {
						slot = i;
						break;
					}
				}
				if (slot < 0) {
					close(cfd);
				} else {
					memset(&clients[slot], 0, sizeof(clients[slot]));
					clients[slot].fd = cfd;
					clients[slot].kind = CLI_HTTP;
					clients[slot].last_activity_ms = now_ms;
					clients[slot].last_tx_ms = now_ms;
				}
			}
		}

		/* Handle client IO */
		for (int pi = 2; pi < nfds; pi++) {
			struct http_client *c = &clients[map[pi - 2]];

			if (c->fd < 0)
				continue;
			if (pfds[pi].revents & (POLLERR | POLLNVAL)) {
				client_close(c);
				continue;
			}
			/* Drain POLLIN even when POLLHUP is set (supports half-closed HTTP requests). */
			if ((pfds[pi].revents & (POLLIN | POLLHUP)) && !c->closing) {
				if (c->kind == CLI_SSE || c->kind == CLI_PCM) {
					char tmp[64];
					ssize_t r = recv(c->fd, tmp, sizeof(tmp), 0);

					if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
						client_close(c);
						continue;
					}
				} else {
					size_t avail = sizeof(c->req) - 1u - c->req_len;

					if (avail > 0) {
						ssize_t r = recv(c->fd, c->req + c->req_len, avail, 0);

						if (r == 0) {
							/* Peer closed write half: handle any buffered request,
							 * or close if no complete response is queued. */
							if (c->req_len > 0)
								handle_http_request(app, c, sse_cnt, pcm_cnt,
										    html_ptr, html_len, now_ms);
							if (!c->closing && c->out_off == c->out_len) {
								client_close(c);
								continue;
							}
						} else if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
							client_close(c);
							continue;
						} else if (r > 0) {
							c->last_activity_ms = now_ms;
							c->req_len += (size_t)r;
							c->req[c->req_len] = '\0';
							handle_http_request(app, c, sse_cnt, pcm_cnt,
									    html_ptr, html_len, now_ms);
						}
					}
				}
			}
			if ((pfds[pi].revents & POLLOUT) && c->out_off < c->out_len) {
				ssize_t w = send(c->fd, c->out + c->out_off,
						 c->out_len - c->out_off, MSG_NOSIGNAL);
				if (w < 0) {
					if (errno != EAGAIN && errno != EWOULDBLOCK) {
						client_close(c);
						continue;
					}
				} else if (w > 0) {
					c->last_activity_ms = now_ms;
					c->last_tx_ms = now_ms;
					c->out_off += (size_t)w;
					if (c->out_off == c->out_len) {
						c->out_off = 0;
						c->out_len = 0;
						if (c->closing) {
							client_close(c);
							continue;
						}
					}
				}
			}
			/* Close idle/stalled HTTP request connections (Slowloris protection)
			 * AND write-stalled SSE/PCM clients so 24 stalled readers cannot exhaust slots. */
			if (c->kind == CLI_HTTP && !c->closing &&
			    now_ms >= c->last_activity_ms &&
			    now_ms - c->last_activity_ms >= HTTP_IDLE_MS) {
				client_close(c);
				continue;
			}
			if ((c->kind == CLI_SSE || c->kind == CLI_PCM) &&
			    c->out_off < c->out_len &&
			    now_ms >= c->last_tx_ms &&
			    now_ms - c->last_tx_ms >= STREAM_STALL_MS) {
				client_close(c);
				continue;
			}
			if (c->closing && now_ms >= c->close_deadline_ms)
				client_close(c);
			else if ((pfds[pi].revents & POLLHUP) && c->out_off == c->out_len && !c->closing)
				client_close(c);
		}

		/* Pump live PCM to connected audio clients */
		if (pcm_cnt > 0)
			pump_pcm_clients(app, clients);

		/* Periodic SSE status broadcast */
		if (sse_cnt > 0 && now_ms - last_sse_ms >= SSE_INTERVAL_MS) {
			last_sse_ms = now_ms;
			char json[8192];
			size_t jlen = build_status_json(app, sse_cnt, pcm_cnt, 1,
							json, sizeof(json));
			const char prefix[] = "event: status\ndata: ";

			if (jlen > 0) {
				for (int i = 0; i < AURACAST_HTTP_MAX_CLIENTS; i++) {
					if (clients[i].fd < 0 || clients[i].kind != CLI_SSE)
						continue;
					if (sizeof(clients[i].out) - (clients[i].out_len - clients[i].out_off) <
					    jlen + sizeof(prefix) + 4u)
						continue; /* slow SSE client: skip tick */
					client_queue(&clients[i], prefix, sizeof(prefix) - 1u);
					client_queue(&clients[i], json, jlen);
					client_queue(&clients[i], "\n\n", 2u);
				}
			}
		}
	}

	for (int i = 0; i < AURACAST_HTTP_MAX_CLIENTS; i++)
		client_close(&clients[i]);
	free(clients);
	return 0;
}
