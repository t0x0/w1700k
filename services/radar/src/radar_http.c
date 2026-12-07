// SPDX-License-Identifier: MIT
/* Compact non-blocking poll() HTTP/1.1 + SSE server for w1700k-radard (radar.h).
 * Zero external dependencies; embeds services/radar/web/index.html.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "radar.h"

extern const unsigned char radar_web_index_html[];
extern const size_t radar_web_index_html_len;

#define HTTP_MAX_CLIENTS   16
#define HTTP_REQ_MAX       4096
#define HTTP_SSE_BUF_CAP   65536
#define HTTP_FRAME_MSG_CAP 20480
#define HTTP_JSON_BUF_CAP  28672
#define HTTP_PING_MS       15000
#define HTTP_REQ_TIMEOUT_MS 5000
#define HTTP_SSE_STALL_MS  15000

struct http_client {
	int fd;
	int is_sse;
	char req[HTTP_REQ_MAX];
	size_t req_len;
	const uint8_t *static_ptr;
	uint8_t *heap_buf;
	size_t out_len;
	size_t out_sent;
	char *sse_buf;
	size_t sse_len;
	uint64_t last_tx_ms;
	uint64_t stall_since_ms;
	uint64_t req_start_ms;
};

struct radar_http {
	int listen_fd;
	int bound_port;
	int wake_pipe[2];
	radar_status_cb on_status;
	radar_control_cb on_control;
	radar_aoa_cb on_aoa;
	void *cb_ctx;
	pthread_mutex_t lock;
	pthread_mutex_t fmt_lock;
	struct http_client cli[HTTP_MAX_CLIENTS];
	int sse_count;
	char *frame_buf;
};

static uint64_t mono_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static const char *http_status_text(int code)
{
	switch (code) {
	case 200: return "OK";
	case 204: return "No Content";
	case 400: return "Bad Request";
	case 404: return "Not Found";
	case 413: return "Payload Too Large";
	case 500: return "Internal Server Error";
	default: return code >= 500 ? "Internal Server Error" : "Bad Request";
	}
}

static const char *state_name(int st)
{
	switch (st) {
	case RADAR_STATE_MICRO:  return "MICRO";
	case RADAR_STATE_MOTION: return "MOTION";
	case RADAR_STATE_ACTIVE: return "ACTIVE";
	default:                 return "STILL";
	}
}

static inline double finite_d(double v)
{
	return isfinite(v) ? v : 0.0;
}

static void json_escape(const char *src, char *dst, size_t cap)
{
	size_t o = 0;

	if (!cap)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	for (size_t i = 0; src[i] && o + 2 < cap; i++) {
		unsigned char ch = (unsigned char)src[i];

		if (ch == '"' || ch == '\\') {
			dst[o++] = '\\';
			dst[o++] = (char)ch;
		} else if (ch >= 0x20) {
			dst[o++] = (char)ch;
		} else {
			dst[o++] = ' ';
		}
	}
	dst[o] = '\0';
}

int radar_format_frame_json(const struct radar_frame *f, char *buf, size_t cap)
{
	if (!f || !buf || cap < 512)
		return 0;
	char src_lbl[64], zone_lbl[80];

	json_escape(f->source_label, src_lbl, sizeof(src_lbl));
	json_escape(f->zone_label, zone_lbl, sizeof(zone_lbl));

	int n = snprintf(buf, cap,
			 "{\"seq\":%llu,\"t_ms\":%llu,\"band\":%d,\"channel\":%d,\"freq_mhz\":%.1f,"
			 "\"dual_rx\":%s,\"csi_mode\":\"%s\",\"sense_mode\":\"%s\","
			 "\"doppler_span_hz\":%.1f,\"max_vel_ms\":%.3f,"
			 "\"locked_source_id\":%d,\"active_source_id\":%d,\"source_label\":\"%s\","
			 "\"source_fps\":%.1f,\"source_snr_db\":%.1f,\"source_rssi_dbfs\":%.1f,"
			 "\"motion_score\":%.1f,\"motion_raw\":%.4f,\"state\":\"%s\","
			 "\"monitored_count\":%d,\"monitored_active\":%d,\"zone_label\":\"%s\","
			 "\"peak_doppler_hz\":%.2f,\"peak_vel_ms\":%.3f,"
			 "\"breath_bpm\":%.1f,\"breath_conf\":%.2f,"
			 "\"heart_bpm\":%.1f,\"heart_conf\":%.2f,"
			 "\"phase_deg\":%.1f,\"coherence\":%.3f,"
			 "\"aoa_valid\":%s,\"aoa_calibrated\":%s,\"aoa_d_mm\":%.2f,\"aoa_phi0_deg\":%.1f,"
			 "\"bearing_deg\":%.1f,\"mirror_deg\":%.1f,\"mirror_ambiguous\":%s,\"doppler_db\":[",
			 (unsigned long long)f->seq, (unsigned long long)f->wall_ms,
			 f->band, f->channel, finite_d(f->freq_mhz),
			 f->dual_rx ? "true" : "false",
			 f->csi_mode == RADAR_CSI_RATIO ? "ratio" : "amp",
			 f->sense_mode == RADAR_MODE_RANGE ? "range" : "detail",
			 finite_d((double)f->doppler_span_hz), finite_d((double)f->max_vel_ms),
			 f->locked_source_id, f->active_source_id, src_lbl,
			 finite_d((double)f->source_fps), finite_d((double)f->source_snr_db),
			 finite_d((double)f->source_rssi_dbfs),
			 finite_d((double)f->motion_score), finite_d((double)f->motion_raw),
			 state_name(f->state),
			 f->monitored_count, f->monitored_active, zone_lbl,
			 finite_d((double)f->peak_doppler_hz), finite_d((double)f->peak_vel_ms),
			 finite_d((double)f->breath_bpm), finite_d((double)f->breath_conf),
			 finite_d((double)f->heart_bpm), finite_d((double)f->heart_conf),
			 finite_d((double)f->phase_deg), finite_d((double)f->coherence),
			 f->aoa_valid ? "true" : "false", f->aoa_calibrated ? "true" : "false",
			 finite_d((double)f->aoa_d_mm), finite_d((double)f->aoa_phi0_deg),
			 finite_d((double)f->bearing_deg), finite_d((double)f->mirror_deg),
			 f->aoa_mirror_ambiguous ? "true" : "false");
	if (n < 0 || (size_t)n >= cap)
		return 0;

	for (int i = 0; i < RADAR_DOPPLER_BINS; i++) {
		int a = snprintf(buf + n, cap - (size_t)n, "%s%.1f", i ? "," : "",
				 finite_d((double)f->doppler_db[i]));

		if (a < 0 || (size_t)a >= cap - (size_t)n)
			return 0;
		n += a;
	}
	int a = snprintf(buf + n, cap - (size_t)n, "],\"csi_amp\":[");

	if (a < 0 || (size_t)a >= cap - (size_t)n)
		return 0;
	n += a;
	for (int i = 0; i < RADAR_SUBCARRIERS; i++) {
		a = snprintf(buf + n, cap - (size_t)n, "%s%.2f", i ? "," : "",
			     finite_d((double)f->csi_amp[i]));
		if (a < 0 || (size_t)a >= cap - (size_t)n)
			return 0;
		n += a;
	}
	a = snprintf(buf + n, cap - (size_t)n, "],\"csi_phase_deg\":[");
	if (a < 0 || (size_t)a >= cap - (size_t)n)
		return 0;
	n += a;
	for (int i = 0; i < RADAR_SUBCARRIERS; i++) {
		a = snprintf(buf + n, cap - (size_t)n, "%s%.0f", i ? "," : "",
			     finite_d((double)f->csi_phase_deg[i]));
		if (a < 0 || (size_t)a >= cap - (size_t)n)
			return 0;
		n += a;
	}
	a = snprintf(buf + n, cap - (size_t)n, "],\"motion_hist\":[");
	if (a < 0 || (size_t)a >= cap - (size_t)n)
		return 0;
	n += a;
	int hist_n = f->hist_n;

	if (hist_n < 0)
		hist_n = 0;
	if (hist_n > RADAR_HIST_LEN)
		hist_n = RADAR_HIST_LEN;
	for (int i = 0; i < hist_n; i++) {
		a = snprintf(buf + n, cap - (size_t)n, "%s%.1f", i ? "," : "",
			     finite_d((double)f->motion_hist[i]));
		if (a < 0 || (size_t)a >= cap - (size_t)n)
			return 0;
		n += a;
	}
	a = snprintf(buf + n, cap - (size_t)n, "],\"sources\":[");
	if (a < 0 || (size_t)a >= cap - (size_t)n)
		return 0;
	n += a;
	int n_src = f->n_sources;

	if (n_src < 0)
		n_src = 0;
	if (n_src > RADAR_MAX_SOURCES)
		n_src = RADAR_MAX_SOURCES;
	for (int i = 0; i < n_src; i++) {
		const struct radar_source_info *s = &f->sources[i];
		char slbl[64];
		char item[512];

		json_escape(s->label, slbl, sizeof(slbl));
		a = snprintf(item, sizeof(item),
			     "%s{\"id\":%d,\"label\":\"%s\",\"have_ta\":%s,\"frames\":%llu,"
			     "\"fps\":%.1f,\"snr_db\":%.1f,\"rssi_dbfs\":%.1f,\"cfo_hz\":%.0f,"
			     "\"motion_score\":%.1f,\"state\":\"%s\",\"peak_doppler_hz\":%.1f,"
			     "\"breath_bpm\":%.1f,\"phase_deg\":%.1f,\"coherence\":%.3f,"
			     "\"aoa_valid\":%s,\"bearing_deg\":%.1f,\"mirror_deg\":%.1f,\"mirror_ambiguous\":%s,"
			     "\"age_s\":%.1f,\"monitored\":%s}",
			     i ? "," : "", s->id, slbl, s->have_ta ? "true" : "false",
			     (unsigned long long)s->frames, finite_d((double)s->fps),
			     finite_d((double)s->snr_db), finite_d((double)s->rssi_dbfs),
			     finite_d((double)s->cfo_hz), finite_d((double)s->motion_score),
			     state_name(s->state), finite_d((double)s->peak_doppler_hz),
			     finite_d((double)s->breath_bpm), finite_d((double)s->phase_deg),
			     finite_d((double)s->coherence),
			     s->aoa_valid ? "true" : "false", finite_d((double)s->bearing_deg),
			     finite_d((double)s->mirror_deg), s->mirror_ambiguous ? "true" : "false",
			     finite_d(s->age_s), s->monitored ? "true" : "false");
		if (a < 0 || (size_t)a >= sizeof(item))
			continue;
		/* Reserve 4 bytes for closing "]}\0". */
		if ((size_t)a + 4u >= cap - (size_t)n)
			break;
		memcpy(buf + n, item, (size_t)a);
		n += a;
	}
	a = snprintf(buf + n, cap - (size_t)n, "]}");
	if (a < 0 || (size_t)a >= cap - (size_t)n)
		return 0;
	return n + a;
}

static void close_client_locked(struct radar_http *h, int idx)
{
	struct http_client *c = &h->cli[idx];

	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
	if (c->is_sse) {
		c->is_sse = 0;
		if (__atomic_load_n(&h->sse_count, __ATOMIC_RELAXED) > 0)
			__atomic_sub_fetch(&h->sse_count, 1, __ATOMIC_RELAXED);
	}
	free(c->heap_buf);
	free(c->sse_buf);
	memset(c, 0, sizeof(*c));
	c->fd = -1;
}

struct radar_http *radar_http_new(const char *listen_ip, int port,
				  radar_status_cb on_status, radar_control_cb on_control, void *cb_ctx)
{
	struct radar_http *h = calloc(1, sizeof(*h));

	if (!h)
		return NULL;
	h->listen_fd = -1;
	h->wake_pipe[0] = h->wake_pipe[1] = -1;
	h->on_status = on_status;
	h->on_control = on_control;
	h->cb_ctx = cb_ctx;
	pthread_mutex_init(&h->lock, NULL);
	pthread_mutex_init(&h->fmt_lock, NULL);
	for (int i = 0; i < HTTP_MAX_CLIENTS; i++)
		h->cli[i].fd = -1;
	h->frame_buf = malloc(HTTP_FRAME_MSG_CAP);
	if (!h->frame_buf)
		goto fail;
	if (pipe2(h->wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0)
		h->wake_pipe[0] = h->wake_pipe[1] = -1;

	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		goto fail;
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)port);
	if (!listen_ip || !*listen_ip || !strcmp(listen_ip, "0.0.0.0")) {
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
	} else if (inet_pton(AF_INET, listen_ip, &sa.sin_addr) != 1) {
		close(fd);
		goto fail;
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(fd, 16) < 0) {
		close(fd);
		goto fail;
	}
	socklen_t slen = sizeof(sa);

	if (getsockname(fd, (struct sockaddr *)&sa, &slen) == 0)
		h->bound_port = ntohs(sa.sin_port);
	else
		h->bound_port = port;
	h->listen_fd = fd;
	return h;

fail:
	radar_http_free(h);
	return NULL;
}

void radar_http_free(struct radar_http *h)
{
	if (!h)
		return;
	pthread_mutex_lock(&h->lock);
	for (int i = 0; i < HTTP_MAX_CLIENTS; i++)
		close_client_locked(h, i);
	pthread_mutex_unlock(&h->lock);
	if (h->listen_fd >= 0)
		close(h->listen_fd);
	if (h->wake_pipe[0] >= 0)
		close(h->wake_pipe[0]);
	if (h->wake_pipe[1] >= 0)
		close(h->wake_pipe[1]);
	pthread_mutex_destroy(&h->fmt_lock);
	pthread_mutex_destroy(&h->lock);
	free(h->frame_buf);
	free(h);
}

void radar_http_set_aoa_cb(struct radar_http *h, radar_aoa_cb on_aoa)
{
	if (h)
		h->on_aoa = on_aoa;
}

int radar_http_bound_port(const struct radar_http *h)
{
	return h ? h->bound_port : 0;
}

int radar_http_client_count(const struct radar_http *h)
{
	return h ? __atomic_load_n(&h->sse_count, __ATOMIC_RELAXED) : 0;
}

static int queue_resp(struct http_client *c, int code, const char *status,
		      const char *ctype, const void *body, size_t body_len)
{
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-store\r\n"
			    "Access-Control-Allow-Origin: *\r\n"
			    "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
			    "Access-Control-Allow-Headers: Content-Type\r\n"
			    "Connection: close\r\n\r\n",
			    code, status, ctype, body_len);
	if (hlen < 0 || (size_t)hlen >= sizeof(hdr))
		return 0;
	uint8_t *buf = malloc((size_t)hlen + body_len);

	if (!buf)
		return 0;
	memcpy(buf, hdr, (size_t)hlen);
	if (body_len && body)
		memcpy(buf + hlen, body, body_len);
	free(c->heap_buf);
	c->heap_buf = buf;
	c->static_ptr = buf;
	c->out_len = (size_t)hlen + body_len;
	c->out_sent = 0;
	return 1;
}

static void sse_append_locked(struct http_client *c, const char *data, size_t len, uint64_t now)
{
	if (!c->sse_buf || !len || len > HTTP_SSE_BUF_CAP)
		return;
	if (c->sse_len + len > HTTP_SSE_BUF_CAP) {
		if (!c->stall_since_ms)
			c->stall_since_ms = now ? now : 1;
		return;
	}
	if (c->sse_len == 0)
		c->stall_since_ms = now ? now : 1;
	memcpy(c->sse_buf + c->sse_len, data, len);
	c->sse_len += len;
	c->last_tx_ms = now;
}

void radar_http_broadcast_frame(struct radar_http *h, const struct radar_frame *f)
{
	if (!h || !f || __atomic_load_n(&h->sse_count, __ATOMIC_RELAXED) <= 0)
		return;
	pthread_mutex_lock(&h->fmt_lock);
	int pfx = snprintf(h->frame_buf, HTTP_FRAME_MSG_CAP, "event: frame\ndata: ");
	int jlen = radar_format_frame_json(f, h->frame_buf + pfx, HTTP_FRAME_MSG_CAP - (size_t)pfx - 8);

	if (jlen <= 0) {
		pthread_mutex_unlock(&h->fmt_lock);
		return;
	}
	int tot = pfx + jlen;

	h->frame_buf[tot++] = '\n';
	h->frame_buf[tot++] = '\n';
	h->frame_buf[tot] = '\0';

	uint64_t now = mono_ms();

	pthread_mutex_lock(&h->lock);
	for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
		if (h->cli[i].fd >= 0 && h->cli[i].is_sse)
			sse_append_locked(&h->cli[i], h->frame_buf, (size_t)tot, now);
	}
	pthread_mutex_unlock(&h->lock);
	pthread_mutex_unlock(&h->fmt_lock);

	if (h->wake_pipe[1] >= 0) {
		char b = 1;
		ssize_t r = write(h->wake_pipe[1], &b, 1);

		(void)r;
	}
}

static void handle_request(struct radar_http *h, int idx)
{
	struct http_client *c = &h->cli[idx];
	char method[16] = "", path[256] = "";

	if (sscanf(c->req, "%15s %255s", method, path) != 2) {
		queue_resp(c, 400, "Bad Request", "text/plain", "bad request\n", 12);
		return;
	}
	char *qmark = strchr(path, '?');

	if (qmark)
		*qmark = '\0';

	if (!strcmp(method, "OPTIONS")) {
		queue_resp(c, 204, "No Content", "text/plain", "", 0);
		return;
	}
	if (!strcmp(method, "GET") && (!strcmp(path, "/") || !strcmp(path, "/index.html"))) {
		queue_resp(c, 200, "OK", "text/html; charset=utf-8",
			   radar_web_index_html, radar_web_index_html_len);
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/api/status")) {
		char *jbuf = malloc(HTTP_JSON_BUF_CAP);

		if (!jbuf) {
			queue_resp(c, 500, "Internal Server Error", "text/plain", "oom\n", 4);
			return;
		}
		int n = h->on_status ? h->on_status(h->cb_ctx, jbuf, HTTP_JSON_BUF_CAP) : 0;

		if (n > 0)
			queue_resp(c, 200, "OK", "application/json", jbuf, (size_t)n);
		else
			queue_resp(c, 500, "Internal Server Error", "application/json", "{\"error\":\"status\"}\n", 19);
		free(jbuf);
		return;
	}
	if (!strcmp(method, "GET") && !strcmp(path, "/events")) {
		static const char sse_hdr[] =
			"HTTP/1.1 200 OK\r\n"
			"Content-Type: text/event-stream\r\n"
			"Cache-Control: no-cache\r\n"
			"Connection: keep-alive\r\n"
			"Access-Control-Allow-Origin: *\r\n"
			"X-Accel-Buffering: no\r\n\r\n"
			"retry: 1000\n\n";
		char *sse_buf = malloc(HTTP_SSE_BUF_CAP);

		pthread_mutex_lock(&h->lock);
		if (!sse_buf) {
			close_client_locked(h, idx);
			pthread_mutex_unlock(&h->lock);
			return;
		}
		if (c->fd < 0) {
			free(sse_buf);
			pthread_mutex_unlock(&h->lock);
			return;
		}
		c->sse_buf = sse_buf;
		c->sse_len = 0;
		c->last_tx_ms = mono_ms();
		sse_append_locked(c, sse_hdr, sizeof(sse_hdr) - 1, c->last_tx_ms);
		c->is_sse = 1;
		__atomic_add_fetch(&h->sse_count, 1, __ATOMIC_RELEASE);
		pthread_mutex_unlock(&h->lock);
		return;
	}
	if (!strcmp(method, "POST") && !strcmp(path, "/api/control")) {
		char *hdr_end = strstr(c->req, "\r\n\r\n");
		const char *body = hdr_end ? hdr_end + 4 : "";
		char err[256] = "";
		int rc = h->on_control ? h->on_control(h->cb_ctx, body, err, sizeof(err)) : -1;

		if (rc == 0) {
			char *jbuf = malloc(HTTP_JSON_BUF_CAP);
			int n = (jbuf && h->on_status) ? h->on_status(h->cb_ctx, jbuf, HTTP_JSON_BUF_CAP) : 0;

			if (n > 0)
				queue_resp(c, 200, "OK", "application/json", jbuf, (size_t)n);
			else
				queue_resp(c, 200, "OK", "application/json", "{\"ok\":true}\n", 12);
			free(jbuf);
		} else {
			char err_esc[241], resp[320];

			json_escape(err[0] ? err : "invalid control request", err_esc, sizeof(err_esc));
			int rlen = snprintf(resp, sizeof(resp), "{\"error\":\"%s\"}\n", err_esc);

			queue_resp(c, 400, "Bad Request", "application/json", resp, (size_t)(rlen > 0 ? rlen : 0));
		}
		return;
	}
	if ((!strcmp(method, "POST") || !strcmp(method, "GET")) && !strcmp(path, "/api/aoa/calibrate")) {
		char *hdr_end = strstr(c->req, "\r\n\r\n");
		const char *body = hdr_end ? hdr_end + 4 : "";
		char resp[2048] = "{\"ok\":false,\"error\":\"no handler\"}\n";
		int code = h->on_aoa ? h->on_aoa(h->cb_ctx, method, body, resp, sizeof(resp)) : 500;

		queue_resp(c, code, http_status_text(code), "application/json", resp, strlen(resp));
		return;
	}
	queue_resp(c, 404, "Not Found", "text/plain", "not found\n", 10);
}

static int parse_content_length(const char *hdr, const char *hdr_end, size_t *out)
{
	const char *p = strstr(hdr, "\r\n");
	int seen = 0;

	*out = 0;
	while (p && p < hdr_end) {
		p += 2;
		if (p >= hdr_end)
			break;
		const char *eol = strstr(p, "\r\n");

		if (!eol || eol > hdr_end)
			eol = hdr_end;
		if ((size_t)(eol - p) >= 15 && !strncasecmp(p, "Content-Length:", 15)) {
			if (seen)
				return -1;
			const char *v = p + 15;

			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v == eol || *v < '0' || *v > '9')
				return -1;
			errno = 0;
			char *end = NULL;
			unsigned long cl = strtoul(v, &end, 10);

			if (errno == ERANGE || !end || end > eol)
				return -1;
			while (end < eol && (*end == ' ' || *end == '\t'))
				end++;
			if (end != eol)
				return -1;
			*out = (size_t)cl;
			seen = 1;
		}
		p = eol;
	}
	return 0;
}

void radar_http_poll_once(struct radar_http *h, int timeout_ms)
{
	if (!h || h->listen_fd < 0)
		return;

	struct pollfd pfds[HTTP_MAX_CLIENTS + 2];
	int cli_map[HTTP_MAX_CLIENTS + 2];
	int nfds = 0;

	pfds[nfds] = (struct pollfd){ .fd = h->listen_fd, .events = POLLIN };
	cli_map[nfds++] = -1;
	if (h->wake_pipe[0] >= 0) {
		pfds[nfds] = (struct pollfd){ .fd = h->wake_pipe[0], .events = POLLIN };
		cli_map[nfds++] = -2;
	}

	uint64_t now = mono_ms();

	pthread_mutex_lock(&h->lock);
	for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
		struct http_client *c = &h->cli[i];

		if (c->fd < 0)
			continue;
		if (!c->is_sse && c->req_start_ms && now - c->req_start_ms >= HTTP_REQ_TIMEOUT_MS) {
			close_client_locked(h, i);
			continue;
		}
		if (c->is_sse && c->sse_len > 0 && c->stall_since_ms &&
		    now >= c->stall_since_ms && now - c->stall_since_ms >= HTTP_SSE_STALL_MS) {
			close_client_locked(h, i);
			continue;
		}
		if (c->is_sse && c->sse_len == 0 && now - c->last_tx_ms >= HTTP_PING_MS)
			sse_append_locked(c, ": ping\n\n", 8, now);
		short ev = POLLIN;

		if ((c->is_sse && c->sse_len > 0) || (!c->is_sse && c->out_sent < c->out_len))
			ev |= POLLOUT;
		pfds[nfds] = (struct pollfd){ .fd = c->fd, .events = ev };
		cli_map[nfds++] = i;
	}
	pthread_mutex_unlock(&h->lock);

	int ready = poll(pfds, (nfds_t)nfds, timeout_ms);

	if (ready <= 0)
		return;

	pthread_mutex_lock(&h->lock);
	for (int p = 0; p < nfds; p++) {
		if (!pfds[p].revents)
			continue;
		int id = cli_map[p];

		if (id == -2) {
			char drain[64];

			while (read(h->wake_pipe[0], drain, sizeof(drain)) > 0)
				;
			continue;
		}
		if (id == -1) {
			for (;;) {
				int cfd = accept4(h->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

				if (cfd < 0)
					break;
				int slot = -1;

				for (int i = 0; i < HTTP_MAX_CLIENTS; i++) {
					if (h->cli[i].fd < 0) {
						slot = i;
						break;
					}
				}
				if (slot < 0) {
					close(cfd);
					continue;
				}
				int one = 1;

				setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
				h->cli[slot].fd = cfd;
				h->cli[slot].req_start_ms = mono_ms();
			}
			continue;
		}
		struct http_client *c = &h->cli[id];

		if (c->fd < 0)
			continue;
		if (pfds[p].revents & (POLLERR | POLLHUP | POLLNVAL)) {
			close_client_locked(h, id);
			continue;
		}
		if (pfds[p].revents & POLLIN) {
			if (c->is_sse) {
				char sink[64];
				ssize_t r = recv(c->fd, sink, sizeof(sink), 0);

				if (r <= 0 && (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))) {
					close_client_locked(h, id);
					continue;
				}
			} else if (c->out_len == 0) {
				ssize_t r = recv(c->fd, c->req + c->req_len, sizeof(c->req) - 1 - c->req_len, 0);

				if (r <= 0) {
					if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
						close_client_locked(h, id);
					continue;
				}
				c->req_len += (size_t)r;
				c->req[c->req_len] = '\0';
				char *hdr_end = strstr(c->req, "\r\n\r\n");

				if (hdr_end) {
					size_t cl = 0;
					size_t hlen = (size_t)((hdr_end + 4) - c->req);

					if (parse_content_length(c->req, hdr_end, &cl) < 0) {
						if (!queue_resp(c, 400, "Bad Request", "text/plain", "bad content-length\n", 19)) {
							close_client_locked(h, id);
							continue;
						}
					} else if (cl > sizeof(c->req) - 1 - hlen) {
						if (!queue_resp(c, 413, "Payload Too Large", "text/plain", "too large\n", 10)) {
							close_client_locked(h, id);
							continue;
						}
					} else if (c->req_len >= hlen + cl) {
						c->req[hlen + cl] = '\0';
						pthread_mutex_unlock(&h->lock);
						handle_request(h, id);
						pthread_mutex_lock(&h->lock);
						if (h->cli[id].fd < 0)
							continue;
						if (!h->cli[id].is_sse && h->cli[id].out_len == 0) {
							close_client_locked(h, id);
							continue;
						}
					}
				} else if (c->req_len >= sizeof(c->req) - 1) {
					if (!queue_resp(c, 413, "Payload Too Large", "text/plain", "too large\n", 10)) {
						close_client_locked(h, id);
						continue;
					}
				}
			}
		}
		if (c->fd >= 0 && ((pfds[p].revents & POLLOUT) || (!c->is_sse && c->out_len > 0) ||
				   (c->is_sse && c->sse_len > 0))) {
			uint64_t ev_now = mono_ms();

			if (c->is_sse && c->sse_len > 0) {
				ssize_t w = send(c->fd, c->sse_buf, c->sse_len, MSG_NOSIGNAL);

				if (w > 0) {
					if ((size_t)w < c->sse_len)
						memmove(c->sse_buf, c->sse_buf + w, c->sse_len - (size_t)w);
					c->sse_len -= (size_t)w;
					c->stall_since_ms = c->sse_len > 0 ? (ev_now ? ev_now : 1) : 0;
				} else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
					if (!c->stall_since_ms)
						c->stall_since_ms = ev_now ? ev_now : 1;
				} else {
					close_client_locked(h, id);
				}
			} else if (!c->is_sse && c->out_sent < c->out_len) {
				ssize_t w = send(c->fd, c->static_ptr + c->out_sent,
						 c->out_len - c->out_sent, MSG_NOSIGNAL);

				if (w > 0) {
					c->out_sent += (size_t)w;
					if (c->out_sent >= c->out_len)
						close_client_locked(h, id);
				} else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
					close_client_locked(h, id);
				}
			}
		}
	}
	pthread_mutex_unlock(&h->lock);
}
