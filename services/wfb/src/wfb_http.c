// SPDX-License-Identifier: MIT
/*
 * Single-thread poll() hardened HTTP/1.1 + RFC 6455 WebSocket + SSE server for w1700k-wfbd (:57031):
 *   GET  /             -> Embedded zero-CDN WebCodecs HD FPV SPA
 *   GET  /ws/video     -> Binary WebSocket streaming Annex-B H.264/H.265 NAL units
 *   GET  /api/status   -> Live JSON telemetry (zero key material ever exposed!)
 *   GET  /events       -> SSE stream pushing live telemetry JSON
 *   POST /api/control  -> Channel filter, stats reset, demo mode, codec hint
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "wfb.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

extern const unsigned char wfb_web_index_html[];
extern const size_t wfb_web_index_html_len;

#define HTTP_REQ_MAX       4096u
#define HTTP_BODY_MAX      2048u
#define HTTP_REQ_TIMEOUT   5000u
#define HTTP_RESP_TIMEOUT  15000u
#define STREAM_STALL_TIMEOUT_DEFAULT 10000u
#define WS_OUT_CAP         (256u * 1024u)
#define WS_IN_CAP          2048u
#define SSE_OUT_CAP        16384u
#define SSE_INTERVAL_MS    500u
#define JSON_BUF_CAP       16384u

/* ---- Overflow-safe string builder ------------------------------------------------------------ */

struct sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

static void sb_init(struct sb *s, char *buf, size_t cap)
{
	s->buf = buf;
	s->cap = cap;
	s->len = 0;
	s->truncated = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void sb_puts(struct sb *s, const char *str)
{
	if (!str || s->cap == 0)
		return;
	while (*str) {
		if (s->len + 1u >= s->cap) {
			s->truncated = 1;
			break;
		}
		s->buf[s->len++] = *str++;
	}
	s->buf[s->len] = '\0';
}

static void sb_printf(struct sb *s, const char *fmt, ...)
{
	va_list ap;

	if (s->cap == 0 || s->len + 1u >= s->cap) {
		s->truncated = 1;
		return;
	}
	va_start(ap, fmt);
	int r = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);
	va_end(ap);
	if (r < 0) {
		s->truncated = 1;
		return;
	}
	if ((size_t)r >= s->cap - s->len) {
		s->len = s->cap - 1u;
		s->buf[s->len] = '\0';
		s->truncated = 1;
	} else {
		s->len += (size_t)r;
	}
}

static void sb_put_json_str(struct sb *s, const char *str)
{
	sb_puts(s, "\"");
	for (const unsigned char *p = (const unsigned char *)(str ? str : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			sb_printf(s, "\\%c", (char)*p);
		else if (*p == '\n')
			sb_puts(s, "\\n");
		else if (*p == '\r')
			sb_puts(s, "\\r");
		else if (*p < 0x20u || *p == 0x7fu)
			sb_printf(s, "\\u%04x", (unsigned)*p);
		else if (s->len + 1u < s->cap) {
			s->buf[s->len++] = (char)*p;
			s->buf[s->len] = '\0';
		} else {
			s->truncated = 1;
		}
	}
	sb_puts(s, "\"");
}

/* ---- Status JSON Builder (NEVER exposes key material) ---------------------------------------- */

static const char *codec_name(enum wfb_codec c)
{
	if (c == WFB_CODEC_H264)
		return "h264";
	if (c == WFB_CODEC_H265)
		return "h265";
	return "unknown";
}

static const char *src_mode_name(enum wfb_src_mode m)
{
	if (m == WFB_SRC_DEMO)
		return "demo";
	if (m == WFB_SRC_REPLAY)
		return "replay";
	return "sniffer";
}

/* ---- HTTP Server Structures ------------------------------------------------------------------ */

enum cli_mode {
	CLI_REQ = 0,
	CLI_RESP,
	CLI_WS,
	CLI_SSE
};

struct http_client {
	int fd;
	enum cli_mode mode;
	uint64_t mode_start_ms;
	char req[HTTP_REQ_MAX];
	size_t req_len;
	size_t body_len;

	/* One-shot HTTP response */
	uint8_t *resp_heap;
	const uint8_t *resp_ptr;
	size_t resp_len;
	size_t resp_sent;

	/* Streaming WS / SSE output ring buffer */
	uint8_t *out_buf;
	size_t out_cap;
	size_t out_len;
	size_t out_sent;
	uint64_t stall_since_ms;

	/* Incoming WS frame parser buffer */
	uint8_t ws_in[WS_IN_CAP];
	size_t ws_in_len;
	int ws_closing;
};

struct wfb_http_srv {
	struct wfb_app *app;
	int listen_fd;
	struct http_client clients[WFB_HTTP_CLIENTS_MAX];
	uint64_t last_sse_ms;
	uint64_t stall_timeout_ms;
	uint64_t ws_drops;
	char json_buf[JSON_BUF_CAP];
	char sse_buf[JSON_BUF_CAP + 128u];
};

int wfb_build_status_json(struct wfb_app *app, char *buf, size_t cap)
{
	struct sb sb;
	struct wfb_engine *e = app->engine;
	const struct wfb_channel_state *act = NULL;

	if (e && e->active_slot >= 0 && e->active_slot < (int)WFB_MAX_CHANNELS &&
	    e->channels[e->active_slot].in_use)
		act = &e->channels[e->active_slot];

	sb_init(&sb, buf, cap);
	sb_puts(&sb, "{\"state\":");
	sb_put_json_str(&sb, app->state_str);
	sb_puts(&sb, ",\"error\":");
	sb_put_json_str(&sb, app->error_str);
	sb_puts(&sb, ",\"mode\":");
	sb_put_json_str(&sb, src_mode_name(app->src_mode));
	sb_printf(&sb, ",\"demo\":%s,\"sniffer_connected\":%s,\"sniffer_host\":",
		  app->demo_enabled ? "true" : "false",
		  app->sniffer_connected ? "true" : "false");
	sb_put_json_str(&sb, app->sniffer_host);
	sb_printf(&sb, ",\"sniffer_port\":%d,\"port\":%d,\"key_configured\":%s",
		  app->sniffer_port, app->bound_port,
		  (e && e->has_gs_key) ? "true" : "false");

	if (e) {
		sb_printf(&sb,
			  ",\"channel_filter\":%u,\"active_channel_id\":%u,"
			  "\"codec\":",
			  e->channel_filter, e->active_channel_id);
		sb_put_json_str(&sb, codec_name(e->video.codec));
		sb_puts(&sb, ",\"codec_str\":");
		sb_put_json_str(&sb, e->video.codec_str);
		sb_printf(&sb,
			  ",\"width\":%u,\"height\":%u,\"fps\":%.1f,"
			  "\"bitrate_kbps\":%.1f,"
			  "\"rssi_dbm\":%d,\"has_rssi\":%s,"
			  "\"snr_db\":%d,\"has_snr\":%s,"
			  "\"freq_mhz\":%u,\"rate_mbps\":%.1f,"
			  "\"fec_k\":%u,\"fec_n\":%u,\"encrypted\":%s,"
			  "\"fec_recovered\":%llu,\"fec_lost\":%llu,"
			  "\"blocks_ok\":%llu,\"blocks_lost\":%llu,\"dup_shards\":%llu,"
			  "\"rx_packets\":%llu,\"rx_bytes\":%llu,"
			  "\"key_packets\":%llu,\"decrypt_errors\":%llu,\"key_errors\":%llu,"
			  "\"nal_count\":%llu,\"idr_count\":%llu,"
			  "\"rtp_packets\":%llu,\"rtp_lost\":%llu,"
			  "\"pcap_packets\":%llu,\"wfb_frames\":%llu,"
			  "\"has_sps\":%s,\"has_pps\":%s,\"has_vps\":%s",
			  (unsigned)e->video.width, (unsigned)e->video.height,
			  e->video.fps,
			  act ? act->bitrate_kbps : 0.0,
			  act ? (int)act->rssi_dbm : 0,
			  (act && act->has_rssi) ? "true" : "false",
			  act ? (int)act->snr_db : 0,
			  (act && act->has_snr) ? "true" : "false",
			  act ? (unsigned)act->freq_mhz : 0u,
			  act ? ((double)act->rate_500kbps * 0.5) : 0.0,
			  act ? (unsigned)act->fec_k : (unsigned)e->fec.k,
			  act ? (unsigned)act->fec_n : (unsigned)e->fec.n,
			  (act && act->encrypted) ? "true" : "false",
			  (unsigned long long)e->fec.fec_recovered,
			  (unsigned long long)e->fec.fec_lost,
			  (unsigned long long)e->fec.blocks_ok,
			  (unsigned long long)e->fec.blocks_lost,
			  (unsigned long long)e->fec.dup_shards,
			  (unsigned long long)e->total_rx_packets,
			  (unsigned long long)e->total_rx_bytes,
			  (unsigned long long)e->total_key_packets,
			  (unsigned long long)e->total_decrypt_errors,
			  (unsigned long long)e->total_key_errors,
			  (unsigned long long)e->video.nal_count,
			  (unsigned long long)e->video.idr_count,
			  (unsigned long long)e->video.rtp_packets,
			  (unsigned long long)e->video.rtp_lost,
			  (unsigned long long)app->pcap.pcap_packets,
			  (unsigned long long)app->pcap.wfb_frames,
			  e->video.sps_len > 0 ? "true" : "false",
			  e->video.pps_len > 0 ? "true" : "false",
			  e->video.vps_len > 0 ? "true" : "false");

		int ws_n = app->http ? wfb_http_ws_client_count(app->http) : 0;
		int sse_n = app->http ? wfb_http_sse_client_count(app->http) : 0;
		uint64_t drops = app->http ? app->http->ws_drops : 0;

		sb_printf(&sb, ",\"ws_clients\":%d,\"sse_clients\":%d,\"ws_drops\":%llu,\"channels\":[",
			  ws_n, sse_n, (unsigned long long)drops);
		int first = 1;

		for (int i = 0; i < (int)WFB_MAX_CHANNELS; i++) {
			const struct wfb_channel_state *ch = &e->channels[i];

			if (!ch->in_use)
				continue;
			if (!first)
				sb_puts(&sb, ",");
			first = 0;
			sb_printf(&sb,
				  "{\"channel_id\":%u,\"link_id\":%u,\"radio_port\":%u,"
				  "\"freq_mhz\":%u,\"rssi_dbm\":%d,\"snr_db\":%d,"
				  "\"rate_mbps\":%.1f,\"bitrate_kbps\":%.1f,"
				  "\"fec_k\":%u,\"fec_n\":%u,\"encrypted\":%s,"
				  "\"rx_packets\":%llu,\"key_packets\":%llu,"
				  "\"decrypt_errors\":%llu,\"active\":%s}",
				  ch->channel_id,
				  ch->channel_id >> 8,
				  ch->channel_id & 0xffu,
				  (unsigned)ch->freq_mhz,
				  (int)ch->rssi_dbm,
				  (int)ch->snr_db,
				  (double)ch->rate_500kbps * 0.5,
				  ch->bitrate_kbps,
				  (unsigned)ch->fec_k,
				  (unsigned)ch->fec_n,
				  ch->encrypted ? "true" : "false",
				  (unsigned long long)ch->rx_packets,
				  (unsigned long long)ch->key_packets,
				  (unsigned long long)ch->decrypt_errors,
				  (i == e->active_slot) ? "true" : "false");
		}
		sb_puts(&sb, "]");
	}
	sb_puts(&sb, "}\n");
	return sb.truncated ? -1 : (int)sb.len;
}

/* ---- Flat JSON Control Parser ---------------------------------------------------------------- */

static const char *json_find_key(const char *body, const char *key)
{
	if (!body || !key)
		return NULL;
	size_t klen = strlen(key);
	const char *p = body;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return NULL;
	int depth = 0;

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
			const char *a = e + 1;

			while (*a && isspace((unsigned char)*a))
				a++;
			if (depth == 1 && *a == ':' &&
			    (size_t)(e - s) == klen && memcmp(s, key, klen) == 0) {
				a++;
				while (*a && isspace((unsigned char)*a))
					a++;
				return a;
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

static int json_get_bool(const char *body, const char *key, int *out)
{
	const char *p = json_find_key(body, key);

	if (!p)
		return 0;
	if (strncmp(p, "true", 4) == 0 && !isalnum((unsigned char)p[4])) {
		*out = 1;
		return 1;
	}
	if (strncmp(p, "false", 5) == 0 && !isalnum((unsigned char)p[5])) {
		*out = 0;
		return 1;
	}
	return -1;
}

static int json_get_u32(const char *body, const char *key, uint32_t *out)
{
	const char *p = json_find_key(body, key);

	if (!p)
		return 0;
	if (!isdigit((unsigned char)*p))
		return -1;
	char *end = NULL;

	errno = 0;
	unsigned long v = strtoul(p, &end, 10);

	if (end == p || errno == ERANGE || v > 0xfffffffful)
		return -1;
	*out = (uint32_t)v;
	return 1;
}

static int json_get_str(const char *body, const char *key, char *out, size_t cap)
{
	const char *p = json_find_key(body, key);

	if (!p)
		return 0;
	if (*p != '"' || cap == 0)
		return -1;
	p++;
	size_t i = 0;

	while (*p && *p != '"' && i + 1u < cap) {
		if (*p == '\\')
			return -1;
		out[i++] = *p++;
	}
	out[i] = '\0';
	return (*p == '"') ? 1 : -1;
}

/* ---- HTTP Client Helpers --------------------------------------------------------------------- */

static void close_client(struct http_client *c)
{
	if (c->fd >= 0)
		close(c->fd);
	free(c->resp_heap);
	free(c->out_buf);
	memset(c, 0, sizeof(*c));
	c->fd = -1;
}

static void set_response(struct http_client *c, int code, const char *reason,
			 const char *ctype, const uint8_t *body, size_t body_len,
			 int copy_body)
{
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-store\r\n"
			    "X-Content-Type-Options: nosniff\r\n"
			    "Connection: close\r\n\r\n",
			    code, reason, ctype, body_len);

	if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
		close_client(c);
		return;
	}
	size_t total = (size_t)hlen + (copy_body ? body_len : 0u);
	uint8_t *buf = malloc(total + 1u);

	if (!buf) {
		close_client(c);
		return;
	}
	memcpy(buf, hdr, (size_t)hlen);
	if (copy_body && body && body_len > 0)
		memcpy(buf + hlen, body, body_len);

	free(c->resp_heap);
	c->resp_heap = buf;
	c->resp_ptr = buf;
	c->resp_len = total;
	c->resp_sent = 0;
	c->mode = CLI_RESP;
	c->mode_start_ms = wfb_now_ms();
}

static void set_static_html(struct http_client *c, const uint8_t *html, size_t html_len)
{
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 200 OK\r\n"
			    "Content-Type: text/html; charset=utf-8\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-cache\r\n"
			    "X-Content-Type-Options: nosniff\r\n"
			    "Connection: close\r\n\r\n",
			    html_len);

	if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
		close_client(c);
		return;
	}
	size_t total = (size_t)hlen + html_len;
	uint8_t *buf = malloc(total);

	if (!buf) {
		close_client(c);
		return;
	}
	memcpy(buf, hdr, (size_t)hlen);
	if (html_len > 0)
		memcpy(buf + hlen, html, html_len);
	free(c->resp_heap);
	c->resp_heap = buf;
	c->resp_ptr = buf;
	c->resp_len = total;
	c->resp_sent = 0;
	c->mode = CLI_RESP;
	c->mode_start_ms = wfb_now_ms();
}

static int out_compact_and_space(struct http_client *c, size_t need)
{
	if (c->out_sent > 0) {
		if (c->out_sent < c->out_len)
			memmove(c->out_buf, c->out_buf + c->out_sent, c->out_len - c->out_sent);
		c->out_len -= c->out_sent;
		c->out_sent = 0;
	}
	return (c->out_cap >= c->out_len && c->out_cap - c->out_len >= need);
}

static int out_append(struct http_client *c, const uint8_t *data, size_t len)
{
	if (!c->out_buf || !out_compact_and_space(c, len))
		return -1;
	if (len > 0 && c->out_sent == c->out_len && c->stall_since_ms == 0)
		c->stall_since_ms = wfb_now_ms();
	memcpy(c->out_buf + c->out_len, data, len);
	c->out_len += len;
	return 0;
}

static void wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)(v & 0xffu);
}

/* Queue a single RFC 6455 binary frame carrying ['W','F','B','V', ...] + 00 00 00 01 + NAL */
static int ws_enqueue_nal(struct http_client *c, enum wfb_codec codec, uint8_t flags,
			  uint8_t nal_type, uint32_t pts_ms,
			  const uint8_t *nal, size_t nal_len)
{
	size_t payload_len = WFB_WS_HDR_LEN + 4u + nal_len;
	uint8_t ws_hdr[10];
	size_t wh_len = 0;

	ws_hdr[0] = 0x82u; /* FIN=1, opcode=2 (binary) */
	if (payload_len < 126u) {
		ws_hdr[1] = (uint8_t)payload_len;
		wh_len = 2u;
	} else if (payload_len <= 65535u) {
		ws_hdr[1] = 126u;
		ws_hdr[2] = (uint8_t)(payload_len >> 8);
		ws_hdr[3] = (uint8_t)(payload_len & 0xffu);
		wh_len = 4u;
	} else {
		ws_hdr[1] = 127u;
		ws_hdr[2] = 0; ws_hdr[3] = 0; ws_hdr[4] = 0; ws_hdr[5] = 0;
		wr_be32(ws_hdr + 6, (uint32_t)payload_len);
		wh_len = 10u;
	}

	size_t total = wh_len + payload_len;

	if (!c->out_buf || !out_compact_and_space(c, total))
		return -1;
	if (c->out_sent == c->out_len && c->stall_since_ms == 0)
		c->stall_since_ms = wfb_now_ms();

	uint8_t vh[WFB_WS_HDR_LEN + 4u];

	vh[0] = 'W'; vh[1] = 'F'; vh[2] = 'B'; vh[3] = 'V';
	vh[4] = (uint8_t)codec;
	vh[5] = flags;
	vh[6] = nal_type;
	vh[7] = 0;
	wr_be32(vh + 8, pts_ms);
	vh[12] = 0; vh[13] = 0; vh[14] = 0; vh[15] = 1u;

	memcpy(c->out_buf + c->out_len, ws_hdr, wh_len);
	c->out_len += wh_len;
	memcpy(c->out_buf + c->out_len, vh, sizeof(vh));
	c->out_len += sizeof(vh);
	memcpy(c->out_buf + c->out_len, nal, nal_len);
	c->out_len += nal_len;
	return 0;
}

static void ws_enqueue_ctrl(struct http_client *c, uint8_t opcode,
			    const uint8_t *payload, size_t len)
{
	if (len > 125u)
		len = 125u;
	uint8_t hdr[2] = { (uint8_t)(0x80u | (opcode & 0x0fu)), (uint8_t)len };

	if (!c->out_buf || !out_compact_and_space(c, 2u + len))
		return;
	if (c->out_sent == c->out_len && c->stall_since_ms == 0)
		c->stall_since_ms = wfb_now_ms();
	memcpy(c->out_buf + c->out_len, hdr, 2u);
	c->out_len += 2u;
	if (len > 0 && payload) {
		memcpy(c->out_buf + c->out_len, payload, len);
		c->out_len += len;
	}
}

static void ws_send_cached_params(struct wfb_http_srv *srv, struct http_client *c)
{
	struct wfb_video *v = &srv->app->engine->video;

	if (v->codec == WFB_CODEC_H265 && v->vps_len > 0)
		(void)ws_enqueue_nal(c, WFB_CODEC_H265, WFB_WS_FLAG_PARAM_SET, 32u, 0, v->vps, v->vps_len);
	if (v->sps_len > 0) {
		enum wfb_codec col = (v->codec != WFB_CODEC_UNKNOWN) ? v->codec : WFB_CODEC_H264;
		uint8_t nt = (col == WFB_CODEC_H265) ? 33u : 7u;

		(void)ws_enqueue_nal(c, col, WFB_WS_FLAG_PARAM_SET, nt, 0, v->sps, v->sps_len);
	}
	if (v->pps_len > 0) {
		enum wfb_codec col = (v->codec != WFB_CODEC_UNKNOWN) ? v->codec : WFB_CODEC_H264;
		uint8_t nt = (col == WFB_CODEC_H265) ? 34u : 8u;

		(void)ws_enqueue_nal(c, col, WFB_WS_FLAG_PARAM_SET, nt, 0, v->pps, v->pps_len);
	}
}

/* ---- HTTP Header Parsing & Routing ----------------------------------------------------------- */

static int find_header_val(const char *hdrs, size_t hdr_len, const char *name,
			   char *out, size_t out_cap)
{
	size_t nlen = strlen(name);
	const char *end = hdrs + hdr_len;
	const char *line = strstr(hdrs, "\r\n");

	while (line && line < end) {
		line += 2;
		if (line >= end)
			break;
		const char *eol = strstr(line, "\r\n");

		if (!eol || eol > end)
			eol = end;
		size_t llen = (size_t)(eol - line);

		if (llen > nlen + 1u && strncasecmp(line, name, nlen) == 0 && line[nlen] == ':') {
			const char *v = line + nlen + 1u;

			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			const char *ve = eol;

			while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
				ve--;
			size_t vlen = (size_t)(ve - v);

			if (vlen >= out_cap)
				return -1;
			memcpy(out, v, vlen);
			out[vlen] = '\0';
			return 1;
		}
		line = eol;
	}
	return 0;
}

static int validate_request_headers(const char *hdrs, size_t hdr_len,
				    size_t *content_len_out, int *err_code_out)
{
	const char *end = hdrs + hdr_len;
	const char *line = strstr(hdrs, "\r\n");
	int seen_cl = 0;
	size_t cl = 0;

	while (line && line < end) {
		line += 2;
		if (line >= end)
			break;
		const char *eol = strstr(line, "\r\n");

		if (!eol || eol > end)
			eol = end;
		size_t llen = (size_t)(eol - line);

		if (llen == 0)
			break;
		if (llen >= 18u && strncasecmp(line, "Transfer-Encoding:", 18) == 0) {
			*err_code_out = 501;
			return -1;
		}
		if (llen >= 15u && strncasecmp(line, "Content-Length:", 15) == 0) {
			if (seen_cl) {
				*err_code_out = 400;
				return -1;
			}
			const char *v = line + 15;

			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v >= eol || !isdigit((unsigned char)*v)) {
				*err_code_out = 400;
				return -1;
			}
			unsigned long parsed = 0;

			while (v < eol && isdigit((unsigned char)*v)) {
				parsed = parsed * 10ul + (unsigned long)(*v - '0');
				if (parsed > HTTP_BODY_MAX) {
					*err_code_out = 413;
					return -1;
				}
				v++;
			}
			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v != eol) {
				*err_code_out = 400;
				return -1;
			}
			cl = (size_t)parsed;
			seen_cl = 1;
		}
		line = eol;
	}
	*content_len_out = cl;
	return 0;
}

static void push_sse_broadcast(struct wfb_http_srv *srv)
{
	int n = wfb_build_status_json(srv->app, srv->json_buf, sizeof(srv->json_buf));

	if (n <= 0)
		return;
	int slen = snprintf(srv->sse_buf, sizeof(srv->sse_buf),
			    "event: status\ndata: %.*s\n", n, srv->json_buf);

	if (slen <= 0 || (size_t)slen >= sizeof(srv->sse_buf))
		return;
	for (int i = 0; i < WFB_HTTP_CLIENTS_MAX; i++) {
		struct http_client *c = &srv->clients[i];

		if (c->fd >= 0 && c->mode == CLI_SSE)
			(void)out_append(c, (const uint8_t *)srv->sse_buf, (size_t)slen);
	}
}

static void handle_control_post(struct wfb_http_srv *srv, struct http_client *c,
				const char *body)
{
	struct wfb_app *app = srv->app;
	uint32_t ch_id = 0;
	int bval = 0;
	char codec_s[16] = "";
	int r;

	r = json_get_u32(body, "channel_id", &ch_id);
	if (r < 0) {
		const char *err = "{\"ok\":false,\"error\":\"invalid channel_id\"}\n";

		set_response(c, 400, "Bad Request", "application/json",
			     (const uint8_t *)err, strlen(err), 1);
		return;
	}
	if (r > 0)
		wfb_engine_set_channel_filter(app->engine, ch_id);

	r = json_get_bool(body, "reset_stats", &bval);
	if (r < 0) {
		const char *err = "{\"ok\":false,\"error\":\"invalid reset_stats\"}\n";

		set_response(c, 400, "Bad Request", "application/json",
			     (const uint8_t *)err, strlen(err), 1);
		return;
	}
	if (r > 0 && bval) {
		wfb_engine_reset_stats(app->engine);
		srv->ws_drops = 0;
	}

	r = json_get_bool(body, "demo", &bval);
	if (r < 0) {
		const char *err = "{\"ok\":false,\"error\":\"invalid demo flag\"}\n";

		set_response(c, 400, "Bad Request", "application/json",
			     (const uint8_t *)err, strlen(err), 1);
		return;
	}
	if (r > 0) {
		app->demo_enabled = bval;
		if (bval) {
			app->src_mode = WFB_SRC_DEMO;
			snprintf(app->state_str, sizeof(app->state_str), "running");
		} else if (app->replay_path[0]) {
			app->src_mode = WFB_SRC_REPLAY;
		} else {
			app->src_mode = WFB_SRC_SNIFFER;
		}
	}

	r = json_get_str(body, "codec", codec_s, sizeof(codec_s));
	if (r < 0) {
		const char *err = "{\"ok\":false,\"error\":\"invalid codec\"}\n";

		set_response(c, 400, "Bad Request", "application/json",
			     (const uint8_t *)err, strlen(err), 1);
		return;
	}
	if (r > 0) {
		if (strcmp(codec_s, "auto") == 0)
			wfb_video_set_codec_hint(&app->engine->video, WFB_CODEC_UNKNOWN);
		else if (strcmp(codec_s, "h264") == 0)
			wfb_video_set_codec_hint(&app->engine->video, WFB_CODEC_H264);
		else if (strcmp(codec_s, "h265") == 0)
			wfb_video_set_codec_hint(&app->engine->video, WFB_CODEC_H265);
		else {
			const char *err = "{\"ok\":false,\"error\":\"unsupported codec\"}\n";

			set_response(c, 400, "Bad Request", "application/json",
				     (const uint8_t *)err, strlen(err), 1);
			return;
		}
	}

	int n = wfb_build_status_json(app, srv->json_buf, sizeof(srv->json_buf));

	if (n <= 0) {
		const char *ok = "{\"ok\":true}\n";

		set_response(c, 200, "OK", "application/json",
			     (const uint8_t *)ok, strlen(ok), 1);
	} else {
		/* Inject "ok":true at front of status object */
		size_t out_cap = (size_t)n + 16u;
		char *resp = malloc(out_cap);

		if (resp && srv->json_buf[0] == '{') {
			int m = snprintf(resp, out_cap, "{\"ok\":true,%s", srv->json_buf + 1);

			if (m > 0 && (size_t)m < out_cap)
				set_response(c, 200, "OK", "application/json",
					     (const uint8_t *)resp, (size_t)m, 1);
			else
				set_response(c, 200, "OK", "application/json",
					     (const uint8_t *)srv->json_buf, (size_t)n, 1);
		} else {
			set_response(c, 200, "OK", "application/json",
				     (const uint8_t *)srv->json_buf, (size_t)n, 1);
		}
		free(resp);
	}
	push_sse_broadcast(srv);
}

static void handle_ws_upgrade(struct wfb_http_srv *srv, struct http_client *c,
			      const char *hdrs, size_t hdr_len)
{
	char ws_key[96] = "";
	char accept_key[40] = "";

	if (find_header_val(hdrs, hdr_len, "Sec-WebSocket-Key", ws_key, sizeof(ws_key)) != 1 ||
	    wfb_ws_accept_key(ws_key, accept_key, sizeof(accept_key)) != 0) {
		const char *err = "{\"error\":\"missing or invalid Sec-WebSocket-Key\"}\n";

		set_response(c, 400, "Bad Request", "application/json",
			     (const uint8_t *)err, strlen(err), 1);
		return;
	}
	uint8_t *obuf = malloc(WS_OUT_CAP);

	if (!obuf) {
		const char *err = "{\"error\":\"out of memory\"}\n";

		set_response(c, 503, "Service Unavailable", "application/json",
			     (const uint8_t *)err, strlen(err), 1);
		return;
	}
	char resp[256];
	int rlen = snprintf(resp, sizeof(resp),
			    "HTTP/1.1 101 Switching Protocols\r\n"
			    "Upgrade: websocket\r\n"
			    "Connection: Upgrade\r\n"
			    "Sec-WebSocket-Accept: %s\r\n\r\n",
			    accept_key);

	if (rlen <= 0 || (size_t)rlen >= sizeof(resp)) {
		free(obuf);
		close_client(c);
		return;
	}
	c->out_buf = obuf;
	c->out_cap = WS_OUT_CAP;
	c->out_len = 0;
	c->out_sent = 0;
	c->ws_in_len = 0;
	c->ws_closing = 0;
	c->mode = CLI_WS;
	c->mode_start_ms = wfb_now_ms();
	(void)out_append(c, (const uint8_t *)resp, (size_t)rlen);
	ws_send_cached_params(srv, c);
}

static void handle_sse_connect(struct wfb_http_srv *srv, struct http_client *c)
{
	uint8_t *obuf = malloc(SSE_OUT_CAP);

	if (!obuf) {
		const char *err = "{\"error\":\"out of memory\"}\n";

		set_response(c, 503, "Service Unavailable", "application/json",
			     (const uint8_t *)err, strlen(err), 1);
		return;
	}
	static const char hdr[] =
		"HTTP/1.1 200 OK\r\n"
		"Content-Type: text/event-stream\r\n"
		"Cache-Control: no-cache\r\n"
		"X-Accel-Buffering: no\r\n"
		"Connection: close\r\n\r\n";

	c->out_buf = obuf;
	c->out_cap = SSE_OUT_CAP;
	c->out_len = 0;
	c->out_sent = 0;
	c->mode = CLI_SSE;
	c->mode_start_ms = wfb_now_ms();
	(void)out_append(c, (const uint8_t *)hdr, sizeof(hdr) - 1u);

	int n = wfb_build_status_json(srv->app, srv->json_buf, sizeof(srv->json_buf));

	if (n > 0) {
		int slen = snprintf(srv->sse_buf, sizeof(srv->sse_buf),
				    "event: status\ndata: %.*s\n", n, srv->json_buf);

		if (slen > 0 && (size_t)slen < sizeof(srv->sse_buf))
			(void)out_append(c, (const uint8_t *)srv->sse_buf, (size_t)slen);
	}
}

static void dispatch_http_request(struct wfb_http_srv *srv, struct http_client *c,
				  const char *hdr_end)
{
	size_t hdr_len = (size_t)(hdr_end - c->req);
	char method[16] = "";
	char target[256] = "";

	if (sscanf(c->req, "%15s %255s", method, target) != 2) {
		const char *err = "{\"error\":\"malformed request\"}\n";

		set_response(c, 400, "Bad Request", "application/json",
			     (const uint8_t *)err, strlen(err), 1);
		return;
	}
	char *q = strchr(target, '?');

	if (q)
		*q = '\0';

	if (strcmp(method, "GET") == 0) {
		if (strcmp(target, "/") == 0 || strcmp(target, "/index.html") == 0) {
			set_static_html(c, wfb_web_index_html, wfb_web_index_html_len);
			return;
		}
		if (strcmp(target, "/api/status") == 0) {
			int n = wfb_build_status_json(srv->app, srv->json_buf, sizeof(srv->json_buf));

			if (n <= 0) {
				const char *err = "{\"error\":\"status overflow\"}\n";

				set_response(c, 500, "Internal Server Error", "application/json",
					     (const uint8_t *)err, strlen(err), 1);
			} else {
				set_response(c, 200, "OK", "application/json",
					     (const uint8_t *)srv->json_buf, (size_t)n, 1);
			}
			return;
		}
		if (strcmp(target, "/events") == 0) {
			handle_sse_connect(srv, c);
			return;
		}
		if (strcmp(target, "/ws/video") == 0) {
			handle_ws_upgrade(srv, c, c->req, hdr_len);
			return;
		}
		const char *err = "{\"error\":\"not found\"}\n";

		set_response(c, 404, "Not Found", "application/json",
			     (const uint8_t *)err, strlen(err), 1);
		return;
	}

	if (strcmp(method, "POST") == 0) {
		if (strcmp(target, "/api/control") == 0) {
			char body[HTTP_BODY_MAX + 1u];
			size_t blen = c->body_len;

			if (blen > HTTP_BODY_MAX)
				blen = HTTP_BODY_MAX;
			memcpy(body, hdr_end + 4, blen);
			body[blen] = '\0';
			handle_control_post(srv, c, body);
			return;
		}
		const char *err = "{\"error\":\"not found\"}\n";

		set_response(c, 404, "Not Found", "application/json",
			     (const uint8_t *)err, strlen(err), 1);
		return;
	}

	const char *err = "{\"error\":\"method not allowed\"}\n";

	set_response(c, 405, "Method Not Allowed", "application/json",
		     (const uint8_t *)err, strlen(err), 1);
}

/* ---- Incoming WebSocket Frame Reader (Ping/Pong/Close) --------------------------------------- */

/* Returns -1 on WebSocket protocol violation (caller must close immediately), 0 otherwise. */
static int ws_consume_input(struct http_client *c, uint64_t now)
{
	while (c->ws_in_len >= 2u) {
		uint8_t b0 = c->ws_in[0];
		uint8_t b1 = c->ws_in[1];
		uint8_t opcode = (uint8_t)(b0 & 0x0fu);
		int masked = (b1 & 0x80u) != 0;
		uint64_t plen = (uint64_t)(b1 & 0x7fu);
		size_t hdr = 2u;

		if (plen == 126u) {
			if (c->ws_in_len < 4u)
				return 0;
			plen = ((uint64_t)c->ws_in[2] << 8) | c->ws_in[3];
			hdr = 4u;
		} else if (plen == 127u) {
			/* Reject huge incoming client frames immediately */
			return -1;
		}
		size_t mlen = masked ? 4u : 0u;

		if (plen > 1024u)
			return -1;
		if (c->ws_in_len < hdr + mlen + (size_t)plen)
			return 0;

		uint8_t payload[128];
		size_t copy_n = (plen < sizeof(payload)) ? (size_t)plen : sizeof(payload);

		if (copy_n > 0) {
			memcpy(payload, c->ws_in + hdr + mlen, copy_n);
			if (masked) {
				const uint8_t *mask = c->ws_in + hdr;

				for (size_t i = 0; i < copy_n; i++)
					payload[i] ^= mask[i & 3u];
			}
		}

		if (opcode == 0x08u) {
			/* Close */
			ws_enqueue_ctrl(c, 0x08u, NULL, 0);
			if (!c->ws_closing) {
				c->ws_closing = 1;
				c->mode_start_ms = now;
			}
		} else if (opcode == 0x09u) {
			/* Ping -> Pong */
			ws_enqueue_ctrl(c, 0x0au, payload, copy_n <= 125u ? copy_n : 125u);
		}

		size_t frame_sz = hdr + mlen + (size_t)plen;

		if (frame_sz < c->ws_in_len)
			memmove(c->ws_in, c->ws_in + frame_sz, c->ws_in_len - frame_sz);
		c->ws_in_len -= frame_sz;
	}
	return 0;
}

/* ---- Public Server API ----------------------------------------------------------------------- */

struct wfb_http_srv *wfb_http_create(struct wfb_app *app)
{
	struct wfb_http_srv *srv = calloc(1, sizeof(*srv));

	if (!srv)
		return NULL;
	srv->app = app;
	srv->listen_fd = -1;
	srv->stall_timeout_ms = STREAM_STALL_TIMEOUT_DEFAULT;
	const char *stall_env = getenv("W1700K_WFB_STALL_MS");

	if (stall_env && isdigit((unsigned char)stall_env[0])) {
		char *end = NULL;
		unsigned long v = strtoul(stall_env, &end, 10);

		if (end && *end == '\0' && v >= 200ul && v <= 60000ul)
			srv->stall_timeout_ms = (uint64_t)v;
	}
	for (int i = 0; i < WFB_HTTP_CLIENTS_MAX; i++)
		srv->clients[i].fd = -1;
	return srv;
}

void wfb_http_destroy(struct wfb_http_srv *srv)
{
	if (!srv)
		return;
	if (srv->listen_fd >= 0)
		close(srv->listen_fd);
	for (int i = 0; i < WFB_HTTP_CLIENTS_MAX; i++)
		close_client(&srv->clients[i]);
	free(srv);
}

int wfb_http_listen(struct wfb_http_srv *srv, const char *addr, int port, int *bound_port_out)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)port);
	if (!addr || !addr[0] || strcmp(addr, "0.0.0.0") == 0) {
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
	} else if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
		close(fd);
		return -1;
	}
	if (bind(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 16) != 0) {
		close(fd);
		return -1;
	}
	socklen_t slen = sizeof(sa);

	if (getsockname(fd, (struct sockaddr *)&sa, &slen) == 0 && bound_port_out)
		*bound_port_out = (int)ntohs(sa.sin_port);
	srv->listen_fd = fd;
	return 0;
}

void wfb_http_broadcast_nal(struct wfb_http_srv *srv, enum wfb_codec codec,
			    uint8_t flags, uint8_t nal_type, uint32_t pts_ms,
			    const uint8_t *nal, size_t nal_len)
{
	if (!srv || !nal || nal_len == 0)
		return;
	for (int i = 0; i < WFB_HTTP_CLIENTS_MAX; i++) {
		struct http_client *c = &srv->clients[i];

		if (c->fd < 0 || c->mode != CLI_WS || c->ws_closing)
			continue;
		if (ws_enqueue_nal(c, codec, flags, nal_type, pts_ms, nal, nal_len) != 0)
			srv->ws_drops++;
	}
}

int wfb_http_ws_client_count(const struct wfb_http_srv *srv)
{
	if (!srv)
		return 0;
	int n = 0;

	for (int i = 0; i < WFB_HTTP_CLIENTS_MAX; i++) {
		if (srv->clients[i].fd >= 0 && srv->clients[i].mode == CLI_WS)
			n++;
	}
	return n;
}

int wfb_http_sse_client_count(const struct wfb_http_srv *srv)
{
	if (!srv)
		return 0;
	int n = 0;

	for (int i = 0; i < WFB_HTTP_CLIENTS_MAX; i++) {
		if (srv->clients[i].fd >= 0 && srv->clients[i].mode == CLI_SSE)
			n++;
	}
	return n;
}

static void accept_clients(struct wfb_http_srv *srv)
{
	for (;;) {
		int cfd = accept4(srv->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

		if (cfd < 0)
			break;
		int one = 1;

		setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		int slot = -1;

		for (int i = 0; i < WFB_HTTP_CLIENTS_MAX; i++) {
			if (srv->clients[i].fd < 0) {
				slot = i;
				break;
			}
		}
		if (slot < 0) {
			close(cfd);
			continue;
		}
		struct http_client *c = &srv->clients[slot];

		memset(c, 0, sizeof(*c));
		c->fd = cfd;
		c->mode = CLI_REQ;
		c->mode_start_ms = wfb_now_ms();
	}
}

static void service_client(struct wfb_http_srv *srv, struct http_client *c,
			   short revents, uint64_t now)
{
	if (revents & (POLLERR | POLLNVAL)) {
		close_client(c);
		return;
	}

	if (c->mode == CLI_REQ) {
		if (now >= c->mode_start_ms && now - c->mode_start_ms >= HTTP_REQ_TIMEOUT) {
			close_client(c);
			return;
		}
		if (revents & (POLLIN | POLLHUP)) {
			ssize_t n = recv(c->fd, c->req + c->req_len,
					 sizeof(c->req) - 1u - c->req_len, 0);

			if (n <= 0) {
				if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
					return;
				close_client(c);
				return;
			}
			c->req_len += (size_t)n;
			c->req[c->req_len] = '\0';
			const char *hdr_end = strstr(c->req, "\r\n\r\n");

			if (!hdr_end) {
				if (c->req_len + 1u >= sizeof(c->req)) {
					const char *err = "{\"error\":\"headers too large\"}\n";

					set_response(c, 431, "Request Header Fields Too Large",
						     "application/json",
						     (const uint8_t *)err, strlen(err), 1);
				}
				return;
			}
			size_t hdr_len = (size_t)(hdr_end - c->req);
			size_t want_body = 0;
			int err_code = 400;

			if (validate_request_headers(c->req, hdr_len, &want_body, &err_code) != 0) {
				const char *reason = (err_code == 501) ? "Not Implemented" :
						     (err_code == 413 ? "Payload Too Large" : "Bad Request");
				const char *err = "{\"error\":\"invalid request\"}\n";

				set_response(c, err_code, reason, "application/json",
					     (const uint8_t *)err, strlen(err), 1);
				return;
			}
			if (hdr_len + 4u + want_body >= sizeof(c->req)) {
				const char *err = "{\"error\":\"payload too large\"}\n";

				set_response(c, 413, "Payload Too Large", "application/json",
					     (const uint8_t *)err, strlen(err), 1);
				return;
			}
			size_t have_body = c->req_len - (hdr_len + 4u);

			if (have_body < want_body)
				return;
			c->body_len = want_body;
			dispatch_http_request(srv, c, hdr_end);
		}
	}

	if (c->mode == CLI_RESP) {
		if (now >= c->mode_start_ms && now - c->mode_start_ms >= HTTP_RESP_TIMEOUT) {
			close_client(c);
			return;
		}
		while (c->resp_sent < c->resp_len) {
			ssize_t n = send(c->fd, c->resp_ptr + c->resp_sent,
					 c->resp_len - c->resp_sent, MSG_NOSIGNAL);

			if (n > 0) {
				c->resp_sent += (size_t)n;
			} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				break;
			} else {
				close_client(c);
				return;
			}
		}
		if (c->resp_sent >= c->resp_len)
			close_client(c);
		return;
	}

	if (c->mode == CLI_WS || c->mode == CLI_SSE) {
		if (c->mode == CLI_WS && c->ws_closing &&
		    now >= c->mode_start_ms && now - c->mode_start_ms >= 2000u) {
			close_client(c);
			return;
		}
		if (revents & (POLLIN | POLLHUP)) {
			if (c->mode == CLI_WS) {
				if (!c->ws_closing && c->ws_in_len < sizeof(c->ws_in)) {
					ssize_t n = recv(c->fd, c->ws_in + c->ws_in_len,
							 sizeof(c->ws_in) - c->ws_in_len, 0);

					if (n == 0) {
						close_client(c);
						return;
					}
					if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
						close_client(c);
						return;
					}
					if (n > 0) {
						c->ws_in_len += (size_t)n;
						if (ws_consume_input(c, now) != 0) {
							close_client(c);
							return;
						}
					}
				}
			} else {
				char drain[64];
				ssize_t n = recv(c->fd, drain, sizeof(drain), 0);

				if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
					close_client(c);
					return;
				}
			}
		}
		while (c->out_sent < c->out_len) {
			ssize_t n = send(c->fd, c->out_buf + c->out_sent,
					 c->out_len - c->out_sent, MSG_NOSIGNAL);

			if (n > 0) {
				c->out_sent += (size_t)n;
				c->stall_since_ms = (c->out_sent < c->out_len) ? now : 0;
			} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				break;
			} else {
				close_client(c);
				return;
			}
		}
		if (c->out_sent == c->out_len) {
			c->out_sent = 0;
			c->out_len = 0;
			c->stall_since_ms = 0;
			if (c->ws_closing)
				close_client(c);
		} else {
			if (c->stall_since_ms == 0) {
				c->stall_since_ms = now;
			} else if (now >= c->stall_since_ms &&
				   now - c->stall_since_ms >= srv->stall_timeout_ms) {
				close_client(c);
				return;
			}
		}
	}
}

void wfb_http_step(struct wfb_http_srv *srv, int extra_fd, short extra_ev,
		   short *extra_rev_out, int timeout_ms)
{
	if (extra_rev_out)
		*extra_rev_out = 0;
	if (!srv)
		return;

	struct pollfd pfds[WFB_HTTP_CLIENTS_MAX + 2];
	int pmap[WFB_HTTP_CLIENTS_MAX + 2];
	nfds_t nfds = 0;
	int listen_idx = -1;
	int extra_idx = -1;

	if (srv->listen_fd >= 0) {
		listen_idx = (int)nfds;
		pfds[nfds].fd = srv->listen_fd;
		pfds[nfds].events = POLLIN;
		pfds[nfds].revents = 0;
		pmap[nfds] = -1;
		nfds++;
	}
	if (extra_fd >= 0 && extra_ev != 0) {
		extra_idx = (int)nfds;
		pfds[nfds].fd = extra_fd;
		pfds[nfds].events = extra_ev;
		pfds[nfds].revents = 0;
		pmap[nfds] = -2;
		nfds++;
	}
	for (int i = 0; i < WFB_HTTP_CLIENTS_MAX; i++) {
		struct http_client *c = &srv->clients[i];

		if (c->fd < 0)
			continue;
		short ev = 0;

		if (c->mode == CLI_REQ) {
			ev = POLLIN;
		} else if (c->mode == CLI_RESP) {
			ev = POLLOUT;
		} else if (c->mode == CLI_WS) {
			if (!c->ws_closing && c->ws_in_len < sizeof(c->ws_in))
				ev |= POLLIN;
			if (c->out_sent < c->out_len)
				ev |= POLLOUT;
		} else {
			ev = POLLIN;
			if (c->out_sent < c->out_len)
				ev |= POLLOUT;
		}
		pfds[nfds].fd = c->fd;
		pfds[nfds].events = ev;
		pfds[nfds].revents = 0;
		pmap[nfds] = i;
		nfds++;
	}

	int r = poll(pfds, nfds, timeout_ms);
	uint64_t now = wfb_now_ms();

	if (r > 0) {
		if (listen_idx >= 0 && (pfds[listen_idx].revents & POLLIN))
			accept_clients(srv);
		if (extra_idx >= 0 && extra_rev_out)
			*extra_rev_out = pfds[extra_idx].revents;
		for (nfds_t k = 0; k < nfds; k++) {
			if (pmap[k] >= 0)
				service_client(srv, &srv->clients[pmap[k]], pfds[k].revents, now);
		}
	} else {
		/* Enforce client request/response/stream stall timeouts even when idle */
		for (int i = 0; i < WFB_HTTP_CLIENTS_MAX; i++) {
			struct http_client *c = &srv->clients[i];

			if (c->fd >= 0)
				service_client(srv, c, 0, now);
		}
	}

	/* Periodic SSE telemetry push */
	if (now >= srv->last_sse_ms + SSE_INTERVAL_MS) {
		srv->last_sse_ms = now;
		if (wfb_http_sse_client_count(srv) > 0)
			push_sse_broadcast(srv);
	}
}
