// SPDX-License-Identifier: MIT
/*
 * Hardened Single-Thread poll() HTTP/1.1 SPA/API (:57034) + Live PCAPng-over-IP (:57035)
 * + SigWatch Event Bus Emitter (/tmp/w1700k-events.sock) for w1700k-ismd.
 */
#define _POSIX_C_SOURCE 200809L
#include "ism_http.h"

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
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define ISM_MAX_HTTP_CLIENTS 16
#define ISM_MAX_PCAP_CLIENTS 8
#define ISM_REQ_BUF_SZ       4096u
#define ISM_OUT_BUF_SZ       32768u
#define ISM_HTTP_IDLE_MS     5000u   /* Slowloris header timeout */
#define ISM_HTTP_CLOSE_MS    5000u
#define ISM_PCAP_STALL_MS    15000u  /* Stalled live PCAPng TCP writer timeout */
#define ISM_JSON_BUF_SZ      65536u

struct http_client {
	int      fd;
	int      closing;
	int      dl_fd;              /* open capture file fd for streaming download */
	uint64_t dl_remaining;       /* exact st_size cap so growing captures never overflow Content-Length */
	uint64_t connected_ms;       /* absolute arrival timestamp for Slowloris header+body deadline */
	uint64_t last_activity_ms;
	uint64_t close_deadline_ms;

	char     req[ISM_REQ_BUF_SZ];
	size_t   req_len;

	uint8_t *out;                /* dynamic or fixed output buffer */
	size_t   out_cap;
	size_t   out_len;
	size_t   out_off;
};

struct pcap_client {
	int      fd;
	uint64_t read_pos;
	uint64_t last_tx_ms;
	uint8_t  out[ISM_OUT_BUF_SZ];
	size_t   out_len;
	size_t   out_off;
};

struct sb {
	char  *buf;
	size_t cap;
	size_t len;
	int    trunc;
};

static void sb_init(struct sb *s, char *buf, size_t cap)
{
	s->buf = buf;
	s->cap = cap;
	s->len = 0;
	s->trunc = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void sb_puts(struct sb *s, const char *str)
{
	if (!str || s->cap == 0)
		return;
	while (*str) {
		if (s->len + 1u >= s->cap) {
			s->trunc = 1;
			break;
		}
		s->buf[s->len++] = *str++;
	}
	s->buf[s->len] = '\0';
}

static void sb_printf(struct sb *s, const char *fmt, ...)
{
	if (s->cap == 0 || s->len + 1u >= s->cap) {
		s->trunc = 1;
		return;
	}
	va_list ap;

	va_start(ap, fmt);
	int r = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);

	va_end(ap);
	if (r < 0) {
		s->trunc = 1;
		return;
	}
	if ((size_t)r >= s->cap - s->len) {
		s->len = s->cap - 1u;
		s->buf[s->len] = '\0';
		s->trunc = 1;
	} else {
		s->len += (size_t)r;
	}
}

static void sb_json_str(struct sb *s, const char *str)
{
	sb_puts(s, "\"");
	for (const unsigned char *p = (const unsigned char *)(str ? str : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			sb_printf(s, "\\%c", (char)*p);
		else if (*p == '\n')
			sb_puts(s, "\\n");
		else if (*p == '\r')
			sb_puts(s, "\\r");
		else if (*p == '\t')
			sb_puts(s, "\\t");
		else if (*p >= 0x20u && *p <= 0x7eu)
			sb_printf(s, "%c", (char)*p);
	}
	sb_puts(s, "\"");
}

static int set_nonblock_cloexec(int fd)
{
	int fl = fcntl(fd, F_GETFL, 0);

	if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0)
		return -1;
	int fdfl = fcntl(fd, F_GETFD, 0);

	if (fdfl < 0 || fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC) < 0)
		return -1;
	return 0;
}

static double safe_dbm(float v)
{
	return isfinite(v) ? (double)v : -110.0;
}

static void wake_server(struct ism_app *app)
{
	uint8_t b = 1u;
	ssize_t r = write(app->wake_pipe[1], &b, 1u);

	(void)r;
}

/* ---- SigWatch Event Bus Emitter (/tmp/w1700k-events.sock) ----------------------------------- */

static void emit_sigwatch_event(struct ism_app *app, const char *sev, const char *proto,
				const char *code, uint8_t ch, const char *summary)
{
	if (!app || !app->events_sock_path[0])
		return;
	uint64_t now = ism_now_ms();

	if (now < app->sw_win_ms || now - app->sw_win_ms >= 1000ull) {
		app->sw_win_ms = now;
		app->sw_win_cnt = 0;
	}
	if (app->sw_win_cnt >= 10)
		return;
	app->sw_win_cnt++;

	char buf[384];
	struct sb s;

	sb_init(&s, buf, sizeof(buf));
	sb_puts(&s, "{\"source\":\"ism\",\"event\":");
	sb_json_str(&s, code);
	sb_puts(&s, ",\"severity\":");
	sb_json_str(&s, sev);
	sb_puts(&s, ",\"protocol\":");
	sb_json_str(&s, proto);
	sb_printf(&s, ",\"channel\":%u,\"summary\":", (unsigned)ch);
	sb_json_str(&s, summary);
	sb_puts(&s, "}\n");

	int fd = socket(AF_UNIX, SOCK_DGRAM, 0);

	if (fd < 0)
		return;
	(void)set_nonblock_cloexec(fd);
	struct sockaddr_un su;

	memset(&su, 0, sizeof(su));
	su.sun_family = AF_UNIX;
	size_t sp_len = strlen(app->events_sock_path);

	if (sp_len == 0 || sp_len >= sizeof(su.sun_path)) {
		close(fd);
		return;
	}
	memcpy(su.sun_path, app->events_sock_path, sp_len + 1u);
	ssize_t r = sendto(fd, buf, s.len, MSG_DONTWAIT,
			   (const struct sockaddr *)&su, (socklen_t)sizeof(su));

	(void)r;
	close(fd);
}

/* ---- App Lifecycle & Packet Callbacks ------------------------------------------------------- */

static void push_pcap_block_locked(struct ism_app *app, const uint8_t *blk, size_t len)
{
	if (!app || !app->pcap_ring || !blk || len == 0 || len > ISM_PCAP_RING_BYTES)
		return;

	/* Write to active file recorder if recording */
	if (app->cap.active)
		ism_cap_write_block(&app->cap, blk, len);

	/* Push into live TCP ring */
	size_t off = 0;

	while (off < len) {
		size_t pos = (size_t)(app->pcap_write_pos % ISM_PCAP_RING_BYTES);
		size_t chunk = ISM_PCAP_RING_BYTES - pos;

		if (chunk > len - off)
			chunk = len - off;
		memcpy(app->pcap_ring + pos, blk + off, chunk);
		app->pcap_write_pos += chunk;
		off += chunk;
	}
	app->pcap_blocks_sent++;
	wake_server(app);
}

void ism_app_on_ble_pkt(void *ctx, const struct ism_ble_pkt *pkt)
{
	struct ism_app *app = (struct ism_app *)ctx;

	if (!app || !pkt || !(app->filter_mask & ISM_FILTER_BLE))
		return;
	uint8_t epb[ISM_PCAPNG_EPB_MAX];
	size_t n = ism_pcapng_build_ble_epb(epb, sizeof(epb), pkt);

	if (n > 0)
		push_pcap_block_locked(app, epb, n);
}

void ism_app_on_zb_pkt(void *ctx, const struct ism_zb_pkt *pkt)
{
	struct ism_app *app = (struct ism_app *)ctx;

	if (!app || !pkt || !(app->filter_mask & ISM_FILTER_ZIGBEE))
		return;
	uint8_t epb[ISM_PCAPNG_EPB_MAX];
	size_t n = ism_pcapng_build_zb_epb(epb, sizeof(epb), pkt);

	if (n > 0)
		push_pcap_block_locked(app, epb, n);
}

void ism_app_on_alert(void *ctx, const char *sev, const char *proto,
		      const char *code, uint8_t ch, const char *summary)
{
	struct ism_app *app = (struct ism_app *)ctx;

	if (!app)
		return;
	struct ism_alert *a = &app->alerts[app->alert_head];

	memset(a, 0, sizeof(*a));
	a->ts_ms = ism_now_ms();
	snprintf(a->severity, sizeof(a->severity), "%s", sev ? sev : "info");
	snprintf(a->protocol, sizeof(a->protocol), "%s", proto ? proto : "ism");
	snprintf(a->code, sizeof(a->code), "%s", code ? code : "alert");
	snprintf(a->summary, sizeof(a->summary), "%s", summary ? summary : "");
	a->channel = ch;

	app->alert_head = (app->alert_head + 1u) % ISM_MAX_ALERTS;
	if (app->alert_count < ISM_MAX_ALERTS)
		app->alert_count++;
	app->alert_total++;

	emit_sigwatch_event(app, a->severity, a->protocol, a->code, ch, a->summary);
}

int ism_app_init(struct ism_app *app, const char *cap_dir, uint64_t cap_max_bytes,
		 const char *events_sock_path)
{
	if (!app)
		return -1;
	memset(app, 0, sizeof(*app));
	if (pthread_mutex_init(&app->mu, NULL) != 0)
		return -1;
	app->pcap_ring = calloc(1u, ISM_PCAP_RING_BYTES);
	if (!app->pcap_ring) {
		pthread_mutex_destroy(&app->mu);
		return -1;
	}
	if (pipe(app->wake_pipe) != 0) {
		free(app->pcap_ring);
		app->pcap_ring = NULL;
		pthread_mutex_destroy(&app->mu);
		return -1;
	}
	(void)set_nonblock_cloexec(app->wake_pipe[0]);
	(void)set_nonblock_cloexec(app->wake_pipe[1]);

	ism_ble_init(&app->ble, ism_app_on_ble_pkt, app);
	app->ble.alert_cb = ism_app_on_alert;
	app->ble.alert_ctx = app;

	ism_zb_init(&app->zb, ism_app_on_zb_pkt, app);
	app->zb.alert_cb = ism_app_on_alert;
	app->zb.alert_ctx = app;

	ism_cap_init(&app->cap, cap_dir, cap_max_bytes);
	snprintf(app->events_sock_path, sizeof(app->events_sock_path), "%s",
		 (events_sock_path && events_sock_path[0]) ? events_sock_path : ISM_DEFAULT_EVENTS_SOCK);

	app->lo_mhz = ISM_DEFAULT_LO_MHZ;
	app->sample_rate_hz = ISM_DEFAULT_RATE_HZ;
	app->filter_mask = ISM_FILTER_ALL;
	app->http_port = ISM_DEFAULT_HTTP_PORT;
	app->pcap_port = ISM_DEFAULT_PCAP_PORT;
	app->start_ms = ism_now_ms();
	snprintf(app->radio_state, sizeof(app->radio_state), "idle");
	atomic_store(&app->stop_flag, 0);
	return 0;
}

void ism_app_destroy(struct ism_app *app)
{
	if (!app)
		return;
	pthread_mutex_lock(&app->mu);
	ism_cap_close(&app->cap);
	free(app->pcap_ring);
	app->pcap_ring = NULL;
	pthread_mutex_unlock(&app->mu);
	if (app->wake_pipe[0] >= 0)
		close(app->wake_pipe[0]);
	if (app->wake_pipe[1] >= 0)
		close(app->wake_pipe[1]);
	pthread_mutex_destroy(&app->mu);
}

int ism_tcp_listen(const char *bind_addr, uint16_t port)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);

	if (fd < 0)
		return -1;
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (set_nonblock_cloexec(fd) < 0) {
		close(fd);
		return -1;
	}
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (bind_addr && bind_addr[0]) {
		if (inet_pton(AF_INET, bind_addr, &sa.sin_addr) != 1) {
			close(fd);
			return -1;
		}
	} else {
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(fd, 16) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

/* ---- JSON Formatters ------------------------------------------------------------------------ */

static const char *filter_name(uint32_t mask)
{
	if (mask == ISM_FILTER_BLE)
		return "ble";
	if (mask == ISM_FILTER_ZIGBEE)
		return "zigbee";
	return "all";
}

static const char *mode_name(enum ism_run_mode m)
{
	if (m == ISM_MODE_DEMO)
		return "demo";
	if (m == ISM_MODE_REPLAY)
		return "replay";
	return "radio";
}

static void fmt_mac_le(const uint8_t a[6], char out[20])
{
	snprintf(out, 20u, "%02X:%02X:%02X:%02X:%02X:%02X",
		 a[5], a[4], a[3], a[2], a[1], a[0]);
}

static void fmt_hex8(const uint8_t a[8], char out[24])
{
	snprintf(out, 24u, "%02X:%02X:%02X:%02X:%02X:%02X:%02X:%02X",
		 a[7], a[6], a[5], a[4], a[3], a[2], a[1], a[0]);
}

static size_t build_status_json(struct ism_app *app, char *buf, size_t cap)
{
	struct sb s;
	uint64_t now = ism_now_ms();

	sb_init(&s, buf, cap);
	pthread_mutex_lock(&app->mu);

	size_t ble_conns = 0, ble_devs = 0, zb_pans = 0, zb_nodes = 0;

	for (size_t i = 0; i < ISM_MAX_BLE_CONNS; i++)
		if (app->ble.conns[i].in_use)
			ble_conns++;
	for (size_t i = 0; i < ISM_MAX_BLE_DEVS; i++)
		if (app->ble.devs[i].in_use)
			ble_devs++;
	for (size_t i = 0; i < ISM_MAX_ZB_PANS; i++)
		if (app->zb.pans[i].in_use)
			zb_pans++;
	for (size_t i = 0; i < ISM_MAX_ZB_NODES; i++)
		if (app->zb.nodes[i].in_use)
			zb_nodes++;

	sb_printf(&s,
		  "{\"ok\":true,\"service\":\"ism\",\"state\":");
	sb_json_str(&s, app->radio_state);
	sb_printf(&s,
		  ",\"mode\":\"%s\",\"demo\":%s,\"lo_mhz\":%u,\"sample_rate\":%u,"
		  "\"dual_rx\":%s,\"filter\":\"%s\",\"port\":%u,\"pcap_port\":%u,"
		  "\"pcap_clients\":%d,\"uptime_ms\":%llu,"
		  "\"slices\":%llu,\"slices_lost\":%llu,"
		  "\"ble_pkts\":%llu,\"ble_crc_ok\":%llu,\"ble_crc_err\":%llu,"
		  "\"ble_adv_pkts\":%llu,\"ble_data_pkts\":%llu,\"ble_phy2m_pkts\":%llu,"
		  "\"ble_conns\":%zu,\"ble_devs\":%zu,"
		  "\"zb_pkts\":%llu,\"zb_crc_ok\":%llu,\"zb_crc_err\":%llu,"
		  "\"zb_beacons\":%llu,\"zb_data_pkts\":%llu,\"zb_pans\":%zu,\"zb_nodes\":%zu,"
		  "\"zb_key_in_clear\":%llu,\"zb_rogue_pan\":%llu,"
		  "\"audit_alerts\":%llu,"
		  "\"capture_active\":%s,\"capture_file\":",
		  mode_name(app->mode),
		  app->demo_enabled ? "true" : "false",
		  (unsigned)app->lo_mhz,
		  (unsigned)app->sample_rate_hz,
		  app->dual_rx ? "true" : "false",
		  filter_name(app->filter_mask),
		  (unsigned)app->http_port,
		  (unsigned)app->pcap_port,
		  app->pcap_clients,
		  (unsigned long long)(now >= app->start_ms ? now - app->start_ms : 0u),
		  (unsigned long long)atomic_load(&app->slices),
		  (unsigned long long)atomic_load(&app->slices_lost),
		  (unsigned long long)app->ble.total_pkts,
		  (unsigned long long)app->ble.crc_ok_pkts,
		  (unsigned long long)app->ble.crc_err_pkts,
		  (unsigned long long)app->ble.adv_pkts,
		  (unsigned long long)app->ble.data_pkts,
		  (unsigned long long)app->ble.phy2m_pkts,
		  ble_conns, ble_devs,
		  (unsigned long long)app->zb.total_pkts,
		  (unsigned long long)app->zb.crc_ok_pkts,
		  (unsigned long long)app->zb.crc_err_pkts,
		  (unsigned long long)app->zb.beacons,
		  (unsigned long long)app->zb.data_pkts,
		  zb_pans, zb_nodes,
		  (unsigned long long)app->zb.key_in_clear_cnt,
		  (unsigned long long)app->zb.rogue_pan_cnt,
		  (unsigned long long)app->alert_total,
		  app->cap.active ? "true" : "false");
	sb_json_str(&s, app->cap.active ? app->cap.cur_name : "");
	sb_printf(&s, ",\"capture_bytes\":%llu,\"capture_pkts\":%llu,\"ble_channels\":[",
		  (unsigned long long)(app->cap.active ? app->cap.cur_bytes : 0u),
		  (unsigned long long)(app->cap.active ? app->cap.cur_pkts : 0u));

	for (uint8_t ch = 0; ch < ISM_BLE_NCH; ch++) {
		const struct ism_ch_stat *cs = &app->ble.ch_stats[ch];

		sb_printf(&s, "%s{\"ch\":%u,\"freq_mhz\":%u,\"adv\":%s,\"pkts\":%llu,\"bursts\":%llu,\"rssi\":%.1f}",
			  ch ? "," : "", (unsigned)ch, (unsigned)ism_ble_ch_to_freq_mhz(ch),
			  ch >= 37u ? "true" : "false",
			  (unsigned long long)cs->packets,
			  (unsigned long long)cs->bursts,
			  safe_dbm(cs->last_rssi_dbm));
	}
	sb_puts(&s, "],\"zb_channels\":[");
	for (uint8_t i = 0; i < ISM_ZB_NCH; i++) {
		uint8_t ch = (uint8_t)(ISM_ZB_CH_MIN + i);
		const struct ism_ch_stat *cs = &app->zb.ch_stats[i];

		sb_printf(&s, "%s{\"ch\":%u,\"freq_mhz\":%u,\"pkts\":%llu,\"bursts\":%llu,\"rssi\":%.1f}",
			  i ? "," : "", (unsigned)ch, (unsigned)ism_zb_ch_to_freq_mhz(ch),
			  (unsigned long long)cs->packets,
			  (unsigned long long)cs->bursts,
			  safe_dbm(cs->last_rssi_dbm));
	}
	sb_puts(&s, "]}\n");
	pthread_mutex_unlock(&app->mu);
	return s.trunc ? 0 : s.len;
}

static size_t build_ble_json(struct ism_app *app, char *buf, size_t cap)
{
	struct sb s;
	uint64_t now = ism_now_ms();

	sb_init(&s, buf, cap);
	pthread_mutex_lock(&app->mu);
	sb_puts(&s, "{\"ok\":true,\"connections\":[");
	int first = 1;

	for (size_t i = 0; i < ISM_MAX_BLE_CONNS; i++) {
		const struct ism_ble_conn *c = &app->ble.conns[i];

		if (!c->in_use)
			continue;
		char init_s[20] = "", adv_s[20] = "";

		if (c->has_addrs) {
			fmt_mac_le(c->init_addr, init_s);
			fmt_mac_le(c->adv_addr, adv_s);
		}
		uint64_t age = (now >= c->last_seen_ms) ? (now - c->last_seen_ms) : 0u;

		sb_printf(&s,
			  "%s{\"aa\":\"0x%08X\",\"crc_init\":\"0x%06X\",\"hop\":%u,"
			  "\"chm\":\"%02X%02X%02X%02X%02X\",\"phy\":\"%uM\","
			  "\"init_addr\":\"%s\",\"adv_addr\":\"%s\","
			  "\"user_supplied\":%s,\"encrypted\":%s,"
			  "\"cleartext_gatt\":%s,\"cleartext_gatt_pkts\":%u,"
			  "\"last_att_op\":\"0x%02X\",\"last_att_handle\":\"0x%04X\","
			  "\"pkts\":%llu,\"last_ch\":%u,\"rssi\":%.1f,\"age_ms\":%llu}",
			  first ? "" : ",",
			  (unsigned)c->aa, (unsigned)c->crc_init, (unsigned)c->hop,
			  c->chm[4], c->chm[3], c->chm[2], c->chm[1], c->chm[0],
			  (unsigned)c->phy, init_s, adv_s,
			  c->user_supplied ? "true" : "false",
			  c->encrypted ? "true" : "false",
			  c->cleartext_gatt ? "true" : "false",
			  (unsigned)c->cleartext_gatt_pkts,
			  (unsigned)c->last_att_opcode,
			  (unsigned)c->last_att_handle,
			  (unsigned long long)c->pkts,
			  (unsigned)c->last_ch,
			  safe_dbm(c->last_rssi_dbm),
			  (unsigned long long)age);
		first = 0;
	}
	sb_puts(&s, "],\"devices\":[");
	first = 1;
	for (size_t i = 0; i < ISM_MAX_BLE_DEVS; i++) {
		const struct ism_ble_dev *d = &app->ble.devs[i];

		if (!d->in_use)
			continue;
		char mac[20];

		fmt_mac_le(d->addr, mac);
		uint64_t age = (now >= d->last_seen_ms) ? (now - d->last_seen_ms) : 0u;

		sb_printf(&s, "%s{\"addr\":\"%s\",\"random\":%s,\"adv_type\":%u,\"ch\":%u,\"name\":",
			  first ? "" : ",", mac, d->addr_random ? "true" : "false",
			  (unsigned)d->last_adv_type, (unsigned)d->last_ch);
		sb_json_str(&s, d->name);
		sb_puts(&s, ",\"tracker\":");
		sb_json_str(&s, d->tracker);
		sb_printf(&s, ",\"rssi\":%.1f,\"pkts\":%llu,\"age_ms\":%llu}",
			  safe_dbm(d->last_rssi_dbm), (unsigned long long)d->pkts,
			  (unsigned long long)age);
		first = 0;
	}
	sb_puts(&s, "]}\n");
	pthread_mutex_unlock(&app->mu);
	return s.trunc ? 0 : s.len;
}

static size_t build_zigbee_json(struct ism_app *app, char *buf, size_t cap)
{
	struct sb s;
	uint64_t now = ism_now_ms();

	sb_init(&s, buf, cap);
	pthread_mutex_lock(&app->mu);
	sb_puts(&s, "{\"ok\":true,\"pans\":[");
	int first = 1;

	for (size_t i = 0; i < ISM_MAX_ZB_PANS; i++) {
		const struct ism_zb_pan *p = &app->zb.pans[i];

		if (!p->in_use)
			continue;
		char epid[24] = "";

		if (p->has_ext_pan)
			fmt_hex8(p->ext_pan_id, epid);
		uint64_t age = (now >= p->last_seen_ms) ? (now - p->last_seen_ms) : 0u;

		sb_printf(&s,
			  "%s{\"pan_id\":\"0x%04X\",\"ext_pan_id\":\"%s\","
			  "\"channel\":%u,\"freq_mhz\":%u,\"protocol\":",
			  first ? "" : ",", (unsigned)p->pan_id, epid,
			  (unsigned)p->channel, (unsigned)ism_zb_ch_to_freq_mhz(p->channel));
		sb_json_str(&s, p->protocol);
		sb_printf(&s,
			  ",\"coord_short\":\"0x%04X\",\"unencrypted_nwk\":%s,"
			  "\"key_in_clear\":%s,\"rogue_pan\":%s,"
			  "\"pkts\":%llu,\"beacons\":%llu,\"rssi\":%.1f,\"age_ms\":%llu}",
			  (unsigned)p->coord_short,
			  p->unencrypted_nwk ? "true" : "false",
			  p->key_in_clear ? "true" : "false",
			  p->rogue_pan ? "true" : "false",
			  (unsigned long long)p->pkts,
			  (unsigned long long)p->beacons,
			  safe_dbm(p->last_rssi_dbm),
			  (unsigned long long)age);
		first = 0;
	}
	sb_puts(&s, "],\"nodes\":[");
	first = 1;
	for (size_t i = 0; i < ISM_MAX_ZB_NODES; i++) {
		const struct ism_zb_node *n = &app->zb.nodes[i];

		if (!n->in_use)
			continue;
		char ext_s[24] = "";

		if (n->has_ext)
			fmt_hex8(n->ext_addr, ext_s);
		sb_printf(&s,
			  "%s{\"pan_id\":\"0x%04X\",\"short_addr\":\"0x%04X\","
			  "\"ext_addr\":\"%s\",\"channel\":%u,\"frame_type\":%u,"
			  "\"rssi\":%.1f,\"pkts\":%llu}",
			  first ? "" : ",", (unsigned)n->pan_id, (unsigned)n->short_addr,
			  ext_s, (unsigned)n->channel, (unsigned)n->last_frame_type,
			  safe_dbm(n->last_rssi_dbm), (unsigned long long)n->pkts);
		first = 0;
	}
	sb_puts(&s, "],\"alerts\":[");
	first = 1;
	for (size_t i = 0; i < app->alert_count; i++) {
		size_t idx = (app->alert_head + ISM_MAX_ALERTS - 1u - i) % ISM_MAX_ALERTS;
		const struct ism_alert *a = &app->alerts[idx];

		sb_printf(&s, "%s{\"severity\":", first ? "" : ",");
		sb_json_str(&s, a->severity);
		sb_puts(&s, ",\"protocol\":");
		sb_json_str(&s, a->protocol);
		sb_puts(&s, ",\"code\":");
		sb_json_str(&s, a->code);
		sb_printf(&s, ",\"channel\":%u,\"summary\":", (unsigned)a->channel);
		sb_json_str(&s, a->summary);
		sb_puts(&s, "}");
		first = 0;
	}
	sb_puts(&s, "]}\n");
	pthread_mutex_unlock(&app->mu);
	return s.trunc ? 0 : s.len;
}

static size_t build_capture_json(struct ism_app *app, char *buf, size_t cap)
{
	struct sb s;
	struct ism_cap_file_info files[ISM_CAP_MAX_FILES];
	uint64_t total_bytes = 0;

	sb_init(&s, buf, cap);
	pthread_mutex_lock(&app->mu);
	size_t n = ism_cap_list(&app->cap, files, ISM_CAP_MAX_FILES, &total_bytes);

	sb_puts(&s, "{\"ok\":true,\"active\":");
	sb_puts(&s, app->cap.active ? "true" : "false");
	sb_puts(&s, ",\"dir\":");
	sb_json_str(&s, app->cap.dir);
	sb_puts(&s, ",\"file\":");
	sb_json_str(&s, app->cap.active ? app->cap.cur_name : "");
	sb_printf(&s, ",\"bytes\":%llu,\"packets\":%llu,\"total_bytes\":%llu,\"max_bytes\":%llu,\"files\":[",
		  (unsigned long long)(app->cap.active ? app->cap.cur_bytes : 0u),
		  (unsigned long long)(app->cap.active ? app->cap.cur_pkts : 0u),
		  (unsigned long long)total_bytes,
		  (unsigned long long)app->cap.max_dir_bytes);
	for (size_t i = 0; i < n; i++) {
		sb_printf(&s, "%s{\"name\":", i ? "," : "");
		sb_json_str(&s, files[i].name);
		sb_printf(&s, ",\"bytes\":%llu,\"mtime\":%lld}",
			  (unsigned long long)files[i].bytes, (long long)files[i].mtime);
	}
	sb_puts(&s, "]}\n");
	pthread_mutex_unlock(&app->mu);
	return s.trunc ? 0 : s.len;
}

/* ---- Strict Top-Level JSON Object Parser ---------------------------------------------------- */

static int json_is_delim(char c)
{
	return c == '\0' || c == ',' || c == '}' || c == ']' || isspace((unsigned char)c);
}

static int json_valid_obj(const char *body)
{
	if (!body)
		return 0;
	const char *p = body;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return 0;
	int depth = 0;
	char stack[32];

	while (*p) {
		unsigned char c = (unsigned char)*p;

		if (c == '"') {
			p++;
			while (*p && *p != '"') {
				if (*p == '\\') {
					if (!p[1])
						return 0;
					p += 2;
				} else if ((unsigned char)*p < 0x20u) {
					return 0;
				} else {
					p++;
				}
			}
			if (*p != '"')
				return 0;
			p++;
			continue;
		}
		if (c == '{' || c == '[') {
			if (depth >= (int)sizeof(stack))
				return 0;
			stack[depth++] = (char)c;
			p++;
			continue;
		}
		if (c == '}' || c == ']') {
			if (depth <= 0)
				return 0;
			char open = stack[--depth];

			if ((c == '}' && open != '{') || (c == ']' && open != '['))
				return 0;
			p++;
			if (depth == 0)
				break;
			continue;
		}
		p++;
	}
	if (depth != 0)
		return 0;
	while (*p && isspace((unsigned char)*p))
		p++;
	return *p == '\0';
}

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
			const char *a = e + 1;

			while (*a && isspace((unsigned char)*a))
				a++;
			if (depth == 1 && *a == ':' && (size_t)(e - s) == klen &&
			    memcmp(s, key, klen) == 0) {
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

/* Returns 1 if found and valid, 0 if absent, -1 if present with wrong type or overflow. */
static int json_get_str(const char *json, const char *key, char *out, size_t out_cap)
{
	if (!json || !key || !out || out_cap == 0)
		return 0;
	const char *p = json_find_key(json, key);

	if (!p)
		return 0;
	if (*p != '"')
		return -1;
	p++;
	size_t i = 0;

	while (*p && *p != '"') {
		if (i + 1u >= out_cap)
			return -1;
		if (*p == '\\') {
			if (!p[1])
				return -1;
			p++;
			out[i++] = *p++;
		} else {
			out[i++] = *p++;
		}
	}
	if (*p != '"' || !json_is_delim(p[1]))
		return -1;
	out[i] = '\0';
	return 1;
}

/* Returns 1 if found and valid boolean, 0 if absent, -1 if present with wrong type. */
static int json_get_bool(const char *json, const char *key, int *val_out)
{
	if (!json || !key || !val_out)
		return 0;
	const char *p = json_find_key(json, key);

	if (!p)
		return 0;
	if (strncmp(p, "true", 4) == 0 && json_is_delim(p[4])) {
		*val_out = 1;
		return 1;
	}
	if (strncmp(p, "false", 5) == 0 && json_is_delim(p[5])) {
		*val_out = 0;
		return 1;
	}
	return -1;
}

static int parse_hex_u32(const char *s, uint32_t *out)
{
	if (!s || !s[0] || !out)
		return 0;
	/* Reject leading whitespace, '-', or '+' so negative numbers fail strictly */
	if (!isdigit((unsigned char)s[0]))
		return 0;
	errno = 0;
	char *end = NULL;
	unsigned long v = strtoul(s, &end, 0);

	if (errno != 0 || !end || *end != '\0' || v > 0xfffffffful)
		return 0;
	*out = (uint32_t)v;
	return 1;
}

static int url_decode_strict(const char *src, char *dst, size_t cap)
{
	size_t j = 0;

	for (size_t i = 0; src[i]; i++) {
		if (j + 1u >= cap)
			return -1;
		if (src[i] == '%') {
			if (!isxdigit((unsigned char)src[i + 1]) ||
			    !isxdigit((unsigned char)src[i + 2]))
				return -1;
			char hx[3] = { src[i + 1], src[i + 2], '\0' };
			unsigned long v = strtoul(hx, NULL, 16);

			if (v == 0)
				return -1;
			dst[j++] = (char)v;
			i += 2u;
		} else if (src[i] == '+') {
			dst[j++] = ' ';
		} else {
			dst[j++] = src[i];
		}
	}
	dst[j] = '\0';
	return 0;
}

/* ---- HTTP Response Helpers ------------------------------------------------------------------ */

static void client_close(struct http_client *c)
{
	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
	if (c->dl_fd >= 0) {
		close(c->dl_fd);
		c->dl_fd = -1;
	}
	c->dl_remaining = 0;
	free(c->out);
	c->out = NULL;
	c->out_cap = 0;
	c->out_len = 0;
	c->out_off = 0;
	c->req_len = 0;
	c->closing = 0;
}

static void client_send_resp(struct http_client *c, int code, const char *reason,
			     const char *ctype, const void *body, size_t blen,
			     const char *extra_hdr, uint64_t now_ms)
{
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-store\r\n"
			    "Connection: close\r\n"
			    "%s\r\n",
			    code, reason, ctype, blen, extra_hdr ? extra_hdr : "");
	if (hlen < 0 || (size_t)hlen >= sizeof(hdr)) {
		client_close(c);
		return;
	}
	size_t total = (size_t)hlen + blen;

	free(c->out);
	c->out = malloc(total);
	if (!c->out) {
		client_close(c);
		return;
	}
	memcpy(c->out, hdr, (size_t)hlen);
	if (blen > 0 && body)
		memcpy(c->out + hlen, body, blen);
	c->out_cap = total;
	c->out_len = total;
	c->out_off = 0;
	c->closing = 1;
	c->close_deadline_ms = now_ms + ISM_HTTP_CLOSE_MS;
}

static void client_send_json_err(struct http_client *c, int code, const char *reason,
				 const char *msg, uint64_t now_ms)
{
	char body[256];
	struct sb s;

	sb_init(&s, body, sizeof(body));
	sb_puts(&s, "{\"ok\":false,\"error\":");
	sb_json_str(&s, msg);
	sb_puts(&s, "}\n");
	client_send_resp(c, code, reason, "application/json", body, s.len, NULL, now_ms);
}

static void handle_download(struct ism_app *app, struct http_client *c,
			    const char *raw_name, uint64_t now_ms)
{
	char name[256];

	if (!raw_name || url_decode_strict(raw_name, name, sizeof(name)) != 0 ||
	    !ism_cap_filename_valid(name)) {
		client_send_json_err(c, 400, "Bad Request", "invalid capture filename", now_ms);
		return;
	}
	char path[512];

	pthread_mutex_lock(&app->mu);
	int rok = ism_cap_resolve_path(&app->cap, name, path, sizeof(path));
	pthread_mutex_unlock(&app->mu);
	if (rok != 0) {
		client_send_json_err(c, 400, "Bad Request", "invalid capture path", now_ms);
		return;
	}
	int dfd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);

	if (dfd < 0) {
		client_send_json_err(c, 404, "Not Found", "capture file not found", now_ms);
		return;
	}
	struct stat st;

	if (fstat(dfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
		close(dfd);
		client_send_json_err(c, 404, "Not Found", "capture file not found", now_ms);
		return;
	}
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 200 OK\r\n"
			    "Content-Type: application/octet-stream\r\n"
			    "Content-Disposition: attachment; filename=\"%s\"\r\n"
			    "Content-Length: %llu\r\n"
			    "Cache-Control: no-store\r\n"
			    "Connection: close\r\n\r\n",
			    name, (unsigned long long)st.st_size);
	if (hlen < 0 || (size_t)hlen >= sizeof(hdr) || (size_t)hlen > ISM_OUT_BUF_SZ) {
		close(dfd);
		client_close(c);
		return;
	}
	free(c->out);
	c->out = malloc(ISM_OUT_BUF_SZ);
	if (!c->out) {
		close(dfd);
		client_close(c);
		return;
	}
	memcpy(c->out, hdr, (size_t)hlen);
	c->out_cap = ISM_OUT_BUF_SZ;
	c->out_len = (size_t)hlen;
	c->out_off = 0;
	c->dl_fd = dfd;
	c->dl_remaining = (uint64_t)st.st_size;
	c->closing = 1;
	c->close_deadline_ms = now_ms + 30000u;
}

static void handle_http_request(struct ism_app *app, struct http_client *c,
				const char *method, const char *target,
				const char *body,
				const unsigned char *spa_html, size_t spa_len,
				char *jbuf, uint64_t now_ms)
{
	/* Split path and query string */
	char path[256];
	const char *q = strchr(target, '?');
	size_t plen = q ? (size_t)(q - target) : strlen(target);

	if (plen >= sizeof(path)) {
		client_send_json_err(c, 414, "URI Too Long", "path too long", now_ms);
		return;
	}
	memcpy(path, target, plen);
	path[plen] = '\0';

	/* Reject raw path traversal in any request path */
	if (strstr(path, "..") != NULL) {
		client_send_json_err(c, 400, "Bad Request", "path traversal rejected", now_ms);
		return;
	}

	if (strcmp(method, "GET") == 0) {
		if (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0) {
			client_send_resp(c, 200, "OK", "text/html; charset=utf-8",
					 spa_html, spa_len, NULL, now_ms);
			return;
		}
		if (strcmp(path, "/api/status") == 0) {
			size_t n = build_status_json(app, jbuf, ISM_JSON_BUF_SZ);

			if (n == 0) {
				client_send_json_err(c, 500, "Internal Server Error", "format overflow", now_ms);
				return;
			}
			client_send_resp(c, 200, "OK", "application/json", jbuf, n, NULL, now_ms);
			return;
		}
		if (strcmp(path, "/api/ble") == 0) {
			size_t n = build_ble_json(app, jbuf, ISM_JSON_BUF_SZ);

			if (n == 0) {
				client_send_json_err(c, 500, "Internal Server Error", "format overflow", now_ms);
				return;
			}
			client_send_resp(c, 200, "OK", "application/json", jbuf, n, NULL, now_ms);
			return;
		}
		if (strcmp(path, "/api/zigbee") == 0) {
			size_t n = build_zigbee_json(app, jbuf, ISM_JSON_BUF_SZ);

			if (n == 0) {
				client_send_json_err(c, 500, "Internal Server Error", "format overflow", now_ms);
				return;
			}
			client_send_resp(c, 200, "OK", "application/json", jbuf, n, NULL, now_ms);
			return;
		}
		if (strcmp(path, "/api/capture") == 0) {
			size_t n = build_capture_json(app, jbuf, ISM_JSON_BUF_SZ);

			if (n == 0) {
				client_send_json_err(c, 500, "Internal Server Error", "format overflow", now_ms);
				return;
			}
			client_send_resp(c, 200, "OK", "application/json", jbuf, n, NULL, now_ms);
			return;
		}
		if (strcmp(path, "/api/capture/download") == 0) {
			const char *fp = NULL;

			if (q) {
				const char *cur = q + 1;

				while (*cur) {
					if (strncmp(cur, "file=", 5) == 0) {
						fp = cur + 5;
						break;
					}
					const char *next = strchr(cur, '&');

					if (!next)
						break;
					cur = next + 1;
				}
			}
			if (!fp) {
				client_send_json_err(c, 400, "Bad Request", "missing file parameter", now_ms);
				return;
			}
			char raw_name[256];
			const char *amp = strchr(fp, '&');
			size_t rlen = amp ? (size_t)(amp - fp) : strlen(fp);

			if (rlen >= sizeof(raw_name)) {
				client_send_json_err(c, 400, "Bad Request", "filename too long", now_ms);
				return;
			}
			memcpy(raw_name, fp, rlen);
			raw_name[rlen] = '\0';
			handle_download(app, c, raw_name, now_ms);
			return;
		}
		if (strncmp(path, "/api/capture/", 13) == 0) {
			handle_download(app, c, path + 13, now_ms);
			return;
		}
		client_send_json_err(c, 404, "Not Found", "unknown endpoint", now_ms);
		return;
	}

	if (strcmp(method, "POST") == 0) {
		if (strcmp(path, "/api/control") == 0) {
			if (!json_valid_obj(body)) {
				client_send_json_err(c, 400, "Bad Request",
						     "expected valid JSON object", now_ms);
				return;
			}
			char fstr[32] = "", aa_str[32] = "", crc_str[32] = "", phy_str[16] = "";
			int reset_flag = 0, demo_val = 0;
			int has_flt = json_get_str(body, "filter", fstr, sizeof(fstr));
			int has_aa = json_get_str(body, "add_aa", aa_str, sizeof(aa_str));
			int has_crc = json_get_str(body, "crc_init", crc_str, sizeof(crc_str));
			int has_phy = json_get_str(body, "phy", phy_str, sizeof(phy_str));
			int has_demo = json_get_bool(body, "demo", &demo_val);
			int has_reset = json_get_bool(body, "reset", &reset_flag);

			if (has_flt < 0 || has_aa < 0 || has_crc < 0 || has_phy < 0 ||
			    has_demo < 0 || has_reset < 0) {
				client_send_json_err(c, 400, "Bad Request",
						     "malformed control field", now_ms);
				return;
			}

			/* Validate all fields before mutating any state (atomic commit). */
			uint32_t new_filter = ISM_FILTER_ALL;

			if (has_flt == 1) {
				if (strcmp(fstr, "ble") == 0)
					new_filter = ISM_FILTER_BLE;
				else if (strcmp(fstr, "zigbee") == 0)
					new_filter = ISM_FILTER_ZIGBEE;
				else if (strcmp(fstr, "all") == 0)
					new_filter = ISM_FILTER_ALL;
				else {
					client_send_json_err(c, 400, "Bad Request",
							     "filter must be all|ble|zigbee", now_ms);
					return;
				}
			}

			uint32_t aa = 0, crc_init = 0x555555u;
			uint8_t phy = 1u;

			if (has_aa == 1) {
				if (!parse_hex_u32(aa_str, &aa)) {
					client_send_json_err(c, 400, "Bad Request",
							     "invalid add_aa hex", now_ms);
					return;
				}
				if (aa == 0u || aa == 0xffffffffu || aa == ISM_BLE_ADV_AA) {
					client_send_json_err(c, 400, "Bad Request",
							     "reserved BLE access address", now_ms);
					return;
				}
				if (has_crc == 1 && !parse_hex_u32(crc_str, &crc_init)) {
					client_send_json_err(c, 400, "Bad Request",
							     "invalid crc_init hex", now_ms);
					return;
				}
				if (has_phy == 1) {
					if (strcmp(phy_str, "2M") == 0 || strcmp(phy_str, "2") == 0)
						phy = 2u;
					else if (strcmp(phy_str, "1M") == 0 || strcmp(phy_str, "1") == 0)
						phy = 1u;
					else {
						client_send_json_err(c, 400, "Bad Request",
								     "phy must be 1M or 2M", now_ms);
						return;
					}
				}
			}

			pthread_mutex_lock(&app->mu);
			if (has_aa == 1 &&
			    ism_ble_add_conn(&app->ble, aa, crc_init, phy, 1, ism_now_ms()) != 0) {
				pthread_mutex_unlock(&app->mu);
				client_send_json_err(c, 400, "Bad Request",
						     "reserved BLE access address", now_ms);
				return;
			}
			if (has_flt == 1) {
				app->filter_mask = new_filter;
				if (app->det)
					atomic_store(&app->det->filter_mask, app->filter_mask);
			}
			if (has_demo == 1)
				app->demo_enabled = demo_val;
			if (has_reset == 1 && reset_flag) {
				ism_ble_reset(&app->ble);
				ism_zb_reset(&app->zb);
				app->alert_head = 0;
				app->alert_count = 0;
				app->alert_total = 0;
			}
			pthread_mutex_unlock(&app->mu);

			size_t n = build_status_json(app, jbuf, ISM_JSON_BUF_SZ);

			if (n == 0) {
				client_send_json_err(c, 500, "Internal Server Error", "format overflow", now_ms);
				return;
			}
			client_send_resp(c, 200, "OK", "application/json", jbuf, n, NULL, now_ms);
			return;
		}
		if (strcmp(path, "/api/capture/start") == 0) {
			char label[64] = "", err[128] = "";
			const char *bp = body ? body : "";

			while (*bp && isspace((unsigned char)*bp))
				bp++;
			if (*bp != '\0') {
				if (!json_valid_obj(body) ||
				    json_get_str(body, "label", label, sizeof(label)) < 0) {
					client_send_json_err(c, 400, "Bad Request",
							     "invalid capture label", now_ms);
					return;
				}
			}
			pthread_mutex_lock(&app->mu);
			int rc = ism_cap_start(&app->cap, label, err, sizeof(err));
			pthread_mutex_unlock(&app->mu);
			if (rc != 0) {
				client_send_json_err(c, 500, "Internal Server Error",
						     err[0] ? err : "capture start failed", now_ms);
				return;
			}
			size_t n = build_capture_json(app, jbuf, ISM_JSON_BUF_SZ);

			if (n == 0) {
				client_send_json_err(c, 500, "Internal Server Error", "format overflow", now_ms);
				return;
			}
			client_send_resp(c, 200, "OK", "application/json", jbuf, n, NULL, now_ms);
			return;
		}
		if (strcmp(path, "/api/capture/stop") == 0) {
			pthread_mutex_lock(&app->mu);
			ism_cap_stop(&app->cap);
			pthread_mutex_unlock(&app->mu);
			size_t n = build_capture_json(app, jbuf, ISM_JSON_BUF_SZ);

			if (n == 0) {
				client_send_json_err(c, 500, "Internal Server Error", "format overflow", now_ms);
				return;
			}
			client_send_resp(c, 200, "OK", "application/json", jbuf, n, NULL, now_ms);
			return;
		}
		if (strcmp(path, "/api/capture/delete") == 0) {
			char name[256] = "", err[128] = "";

			if (!json_valid_obj(body) ||
			    json_get_str(body, "file", name, sizeof(name)) != 1 ||
			    !ism_cap_filename_valid(name)) {
				client_send_json_err(c, 400, "Bad Request", "invalid capture filename", now_ms);
				return;
			}
			pthread_mutex_lock(&app->mu);
			int rc = ism_cap_delete(&app->cap, name, err, sizeof(err));
			pthread_mutex_unlock(&app->mu);
			if (rc == -ENOENT) {
				client_send_json_err(c, 404, "Not Found", "capture file not found", now_ms);
				return;
			}
			if (rc != 0) {
				client_send_json_err(c, 400, "Bad Request", err, now_ms);
				return;
			}
			size_t n = build_capture_json(app, jbuf, ISM_JSON_BUF_SZ);

			if (n == 0) {
				client_send_json_err(c, 500, "Internal Server Error", "format overflow", now_ms);
				return;
			}
			client_send_resp(c, 200, "OK", "application/json", jbuf, n, NULL, now_ms);
			return;
		}
		client_send_json_err(c, 404, "Not Found", "unknown POST endpoint", now_ms);
		return;
	}

	if (strcmp(method, "DELETE") == 0 && strncmp(path, "/api/capture/", 13) == 0) {
		char name[256], err[128] = "";

		if (url_decode_strict(path + 13, name, sizeof(name)) != 0 ||
		    !ism_cap_filename_valid(name)) {
			client_send_json_err(c, 400, "Bad Request", "invalid capture filename", now_ms);
			return;
		}
		pthread_mutex_lock(&app->mu);
		int rc = ism_cap_delete(&app->cap, name, err, sizeof(err));
		pthread_mutex_unlock(&app->mu);
		if (rc == -ENOENT) {
			client_send_json_err(c, 404, "Not Found", "capture file not found", now_ms);
			return;
		}
		if (rc != 0) {
			client_send_json_err(c, 400, "Bad Request", err, now_ms);
			return;
		}
		size_t n = build_capture_json(app, jbuf, ISM_JSON_BUF_SZ);

		client_send_resp(c, 200, "OK", "application/json", jbuf, n, NULL, now_ms);
		return;
	}

	client_send_json_err(c, 405, "Method Not Allowed", "method not allowed", now_ms);
}

static void process_http_read(struct ism_app *app, struct http_client *c,
			      const unsigned char *spa_html, size_t spa_len,
			      char *jbuf, uint64_t now_ms)
{
	if (c->closing)
		return;
	ssize_t r = read(c->fd, c->req + c->req_len, sizeof(c->req) - 1u - c->req_len);

	if (r < 0) {
		if (errno != EAGAIN && errno != EWOULDBLOCK)
			client_close(c);
		return;
	}
	if (r == 0) {
		client_close(c);
		return;
	}
	c->req_len += (size_t)r;
	c->req[c->req_len] = '\0';
	c->last_activity_ms = now_ms;

	char *hdr_end = strstr(c->req, "\r\n\r\n");

	if (!hdr_end) {
		if (c->req_len >= sizeof(c->req) - 1u)
			client_send_json_err(c, 431, "Request Header Fields Too Large",
					     "headers too large", now_ms);
		return;
	}

	size_t hdr_len = (size_t)(hdr_end - c->req) + 4u;
	char *line_end = strstr(c->req, "\r\n");

	if (!line_end) {
		client_send_json_err(c, 400, "Bad Request", "malformed request line", now_ms);
		return;
	}

	/* Strictly parse request line within [c->req, line_end): METHOD SP TARGET SP HTTP/1.x */
	const char *sp1 = memchr(c->req, ' ', (size_t)(line_end - c->req));

	if (!sp1 || sp1 == c->req) {
		client_send_json_err(c, 400, "Bad Request", "malformed request line", now_ms);
		return;
	}
	const char *t_start = sp1 + 1;
	const char *sp2 = memchr(t_start, ' ', (size_t)(line_end - t_start));

	if (!sp2 || sp2 == t_start) {
		client_send_json_err(c, 400, "Bad Request", "malformed request line", now_ms);
		return;
	}
	const char *v_start = sp2 + 1;
	size_t mlen = (size_t)(sp1 - c->req);
	size_t tlen = (size_t)(sp2 - t_start);
	size_t vlen = (size_t)(line_end - v_start);

	if (mlen >= 16u || memchr(v_start, ' ', vlen) != NULL ||
	    (vlen != 8u || (strncmp(v_start, "HTTP/1.1", 8) != 0 && strncmp(v_start, "HTTP/1.0", 8) != 0))) {
		client_send_json_err(c, 400, "Bad Request", "malformed request line", now_ms);
		return;
	}
	if (tlen >= 256u) {
		client_send_json_err(c, 414, "URI Too Long", "URI too long", now_ms);
		return;
	}
	char method[16], target[256];

	memcpy(method, c->req, mlen);
	method[mlen] = '\0';
	memcpy(target, t_start, tlen);
	target[tlen] = '\0';

	/* Parse headers strictly: Content-Length (reject duplicates) / Transfer-Encoding */
	size_t content_len = 0;
	int seen_cl = 0;
	const char *hp = line_end + 2;

	while (hp < hdr_end) {
		const char *nl = strstr(hp, "\r\n");

		if (!nl || nl > hdr_end)
			break;
		if (strncasecmp(hp, "Transfer-Encoding:", 18) == 0) {
			client_send_json_err(c, 501, "Not Implemented",
					     "chunked encoding not supported", now_ms);
			return;
		}
		if (strncasecmp(hp, "Content-Length:", 15) == 0) {
			if (seen_cl) {
				client_send_json_err(c, 400, "Bad Request",
						     "duplicate Content-Length", now_ms);
				return;
			}
			seen_cl = 1;
			const char *vp = hp + 15;

			while (vp < nl && (*vp == ' ' || *vp == '\t'))
				vp++;
			if (vp >= nl || !isdigit((unsigned char)*vp)) {
				client_send_json_err(c, 400, "Bad Request",
						     "invalid Content-Length", now_ms);
				return;
			}
			char *ep = NULL;

			errno = 0;
			unsigned long cl = strtoul(vp, &ep, 10);

			if (!ep || ep == vp || errno == ERANGE) {
				client_send_json_err(c, 400, "Bad Request",
						     "invalid Content-Length", now_ms);
				return;
			}
			while (ep < nl && (*ep == ' ' || *ep == '\t'))
				ep++;
			if (ep != nl) {
				client_send_json_err(c, 400, "Bad Request",
						     "invalid Content-Length", now_ms);
				return;
			}
			if (cl > ISM_REQ_BUF_SZ - hdr_len - 1u) {
				client_send_json_err(c, 413, "Payload Too Large",
						     "request body too large", now_ms);
				return;
			}
			content_len = (size_t)cl;
		}
		hp = nl + 2;
	}

	if (c->req_len < hdr_len + content_len)
		return; /* wait for full body */

	if (memchr(c->req, '\0', hdr_len + content_len) != NULL) {
		client_send_json_err(c, 400, "Bad Request", "nul byte in request", now_ms);
		return;
	}
	c->req[hdr_len + content_len] = '\0';
	handle_http_request(app, c, method, target, c->req + hdr_len,
			    spa_html, spa_len, jbuf, now_ms);
}

static void process_http_write(struct http_client *c, uint64_t now_ms)
{
	if (c->out_off < c->out_len) {
		ssize_t w = send(c->fd, c->out + c->out_off,
				 c->out_len - c->out_off, MSG_NOSIGNAL);

		if (w <= 0) {
			if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
				return;
			client_close(c);
			return;
		}
		c->out_off += (size_t)w;
		c->last_activity_ms = now_ms;
	}

	if (c->out_off >= c->out_len) {
		if (c->dl_fd >= 0) {
			size_t want = c->out_cap;

			if ((uint64_t)want > c->dl_remaining)
				want = (size_t)c->dl_remaining;
			ssize_t r = want > 0 ? read(c->dl_fd, c->out, want) : 0;

			if (r > 0) {
				c->out_len = (size_t)r;
				c->out_off = 0;
				c->dl_remaining -= (uint64_t)r;
				return;
			}
			close(c->dl_fd);
			c->dl_fd = -1;
			c->dl_remaining = 0;
		}
		if (c->closing)
			client_close(c);
	}
}

/* ---- Live PCAPng TCP Client Pump (:57035) --------------------------------------------------- */

static void pcap_client_close(struct pcap_client *pc)
{
	if (pc->fd >= 0) {
		close(pc->fd);
		pc->fd = -1;
	}
	pc->out_len = 0;
	pc->out_off = 0;
}

static void pcap_client_pump(struct ism_app *app, struct pcap_client *pc, uint64_t now_ms)
{
	if (pc->fd < 0)
		return;
	if (pc->out_off >= pc->out_len) {
		pc->out_off = 0;
		pc->out_len = 0;
		pthread_mutex_lock(&app->mu);
		uint64_t wp = app->pcap_write_pos;

		if (wp > pc->read_pos) {
			if (wp - pc->read_pos > ISM_PCAP_RING_BYTES) {
				/* Slow reader fell behind ring wrap: disconnect rather than split an EPB */
				pthread_mutex_unlock(&app->mu);
				pcap_client_close(pc);
				return;
			}
			uint64_t avail = wp - pc->read_pos;
			size_t want = avail < sizeof(pc->out) ? (size_t)avail : sizeof(pc->out);
			size_t copied = 0;

			while (copied < want) {
				size_t pos = (size_t)(pc->read_pos % ISM_PCAP_RING_BYTES);
				size_t chunk = ISM_PCAP_RING_BYTES - pos;

				if (chunk > want - copied)
					chunk = want - copied;
				memcpy(pc->out + copied, app->pcap_ring + pos, chunk);
				pc->read_pos += chunk;
				copied += chunk;
			}
			pc->out_len = copied;
			pc->last_tx_ms = now_ms;
		}
		pthread_mutex_unlock(&app->mu);
	}
	if (pc->out_off < pc->out_len) {
		ssize_t w = send(pc->fd, pc->out + pc->out_off,
				 pc->out_len - pc->out_off, MSG_NOSIGNAL | MSG_DONTWAIT);

		if (w <= 0) {
			if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
				return;
			pcap_client_close(pc);
		} else {
			pc->out_off += (size_t)w;
			pc->last_tx_ms = now_ms;
		}
	}
}

static void write_status_file(struct ism_app *app, const char *path, char *jbuf)
{
	if (!path || !path[0])
		return;
	char tmp[PATH_MAX];
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);

	if (n <= 0 || (size_t)n >= sizeof(tmp))
		return;
	size_t len = build_status_json(app, jbuf, ISM_JSON_BUF_SZ);
	FILE *f = fopen(tmp, "wb");

	if (!f)
		return;
	int err = (fwrite(jbuf, 1u, len, f) != len);

	if (fclose(f) != 0 || err) {
		unlink(tmp);
		return;
	}
	(void)rename(tmp, path);
}

/* ---- Main Single-Thread poll() Server Loop -------------------------------------------------- */

void ism_http_serve(struct ism_app *app, int http_fd, int pcap_fd,
		    const unsigned char *spa_html, size_t spa_len,
		    const char *status_file)
{
	struct http_client *hcli = calloc(ISM_MAX_HTTP_CLIENTS, sizeof(*hcli));
	struct pcap_client *pcli = calloc(ISM_MAX_PCAP_CLIENTS, sizeof(*pcli));
	char *jbuf = malloc(ISM_JSON_BUF_SZ);

	if (!hcli || !pcli || !jbuf) {
		free(hcli);
		free(pcli);
		free(jbuf);
		return;
	}
	for (int i = 0; i < ISM_MAX_HTTP_CLIENTS; i++) {
		hcli[i].fd = -1;
		hcli[i].dl_fd = -1;
	}
	for (int i = 0; i < ISM_MAX_PCAP_CLIENTS; i++)
		pcli[i].fd = -1;

	uint64_t last_status_ms = 0;

	while (!atomic_load(&app->stop_flag)) {
		struct pollfd pfds[3 + ISM_MAX_HTTP_CLIENTS + ISM_MAX_PCAP_CLIENTS];
		int pmap_kind[3 + ISM_MAX_HTTP_CLIENTS + ISM_MAX_PCAP_CLIENTS];
		int pmap_idx[3 + ISM_MAX_HTTP_CLIENTS + ISM_MAX_PCAP_CLIENTS];
		nfds_t nfds = 0;

		/* 0: wake pipe */
		pfds[nfds].fd = app->wake_pipe[0];
		pfds[nfds].events = POLLIN;
		pmap_kind[nfds] = 0;
		pmap_idx[nfds] = 0;
		nfds++;

		/* 1: HTTP listen socket */
		if (http_fd >= 0) {
			pfds[nfds].fd = http_fd;
			pfds[nfds].events = POLLIN;
			pmap_kind[nfds] = 1;
			pmap_idx[nfds] = 0;
			nfds++;
		}

		/* 2: PCAPng TCP listen socket */
		if (pcap_fd >= 0) {
			pfds[nfds].fd = pcap_fd;
			pfds[nfds].events = POLLIN;
			pmap_kind[nfds] = 2;
			pmap_idx[nfds] = 0;
			nfds++;
		}

		int active_pcap = 0;

		for (int i = 0; i < ISM_MAX_HTTP_CLIENTS; i++) {
			if (hcli[i].fd < 0)
				continue;
			pfds[nfds].fd = hcli[i].fd;
			pfds[nfds].events = (hcli[i].out_off < hcli[i].out_len || hcli[i].dl_fd >= 0)
						    ? POLLOUT
						    : POLLIN;
			pmap_kind[nfds] = 3;
			pmap_idx[nfds] = i;
			nfds++;
		}

		pthread_mutex_lock(&app->mu);
		uint64_t wp_now = app->pcap_write_pos;
		pthread_mutex_unlock(&app->mu);

		for (int i = 0; i < ISM_MAX_PCAP_CLIENTS; i++) {
			if (pcli[i].fd < 0)
				continue;
			active_pcap++;
			pfds[nfds].fd = pcli[i].fd;
			pfds[nfds].events = 0;
			if (pcli[i].out_off < pcli[i].out_len || wp_now > pcli[i].read_pos)
				pfds[nfds].events |= POLLOUT;
			pmap_kind[nfds] = 4;
			pmap_idx[nfds] = i;
			nfds++;
		}

		pthread_mutex_lock(&app->mu);
		app->pcap_clients = active_pcap;
		pthread_mutex_unlock(&app->mu);

		int pr = poll(pfds, nfds, 250);
		uint64_t now_ms = ism_now_ms();

		if (pr > 0) {
			for (nfds_t k = 0; k < nfds; k++) {
				short ev = pfds[k].revents;

				if (!ev)
					continue;
				int kind = pmap_kind[k];
				int idx = pmap_idx[k];

				if (kind == 0) {
					uint8_t drain[64];

					while (read(app->wake_pipe[0], drain, sizeof(drain)) > 0)
						;
				} else if (kind == 1 && (ev & POLLIN)) {
					int cfd = accept(http_fd, NULL, NULL);

					if (cfd >= 0) {
						(void)set_nonblock_cloexec(cfd);
						int slot = -1;

						for (int i = 0; i < ISM_MAX_HTTP_CLIENTS; i++) {
							if (hcli[i].fd < 0) {
								slot = i;
								break;
							}
						}
						if (slot < 0) {
							close(cfd);
						} else {
							hcli[slot].fd = cfd;
							hcli[slot].dl_fd = -1;
							hcli[slot].dl_remaining = 0;
							hcli[slot].closing = 0;
							hcli[slot].req_len = 0;
							hcli[slot].out_len = 0;
							hcli[slot].out_off = 0;
							hcli[slot].connected_ms = now_ms;
							hcli[slot].last_activity_ms = now_ms;
							hcli[slot].close_deadline_ms = 0;
						}
					}
				} else if (kind == 2 && (ev & POLLIN)) {
					int cfd = accept(pcap_fd, NULL, NULL);

					if (cfd >= 0) {
						int one = 1;

						(void)set_nonblock_cloexec(cfd);
						(void)setsockopt(cfd, SOL_SOCKET, SO_KEEPALIVE,
								 &one, sizeof(one));
						int slot = -1;

						for (int i = 0; i < ISM_MAX_PCAP_CLIENTS; i++) {
							if (pcli[i].fd < 0) {
								slot = i;
								break;
							}
						}
						if (slot < 0) {
							close(cfd);
						} else {
							pcli[slot].fd = cfd;
							pcli[slot].out_off = 0;
							pcli[slot].out_len = ism_pcapng_build_preamble(
								pcli[slot].out, sizeof(pcli[slot].out));
							pcli[slot].last_tx_ms = now_ms;
							pthread_mutex_lock(&app->mu);
							pcli[slot].read_pos = app->pcap_write_pos;
							pthread_mutex_unlock(&app->mu);
						}
					}
				} else if (kind == 3) {
					struct http_client *c = &hcli[idx];

					if (ev & (POLLERR | POLLNVAL)) {
						client_close(c);
					} else if ((ev & POLLHUP) && !(ev & POLLIN) &&
						   !(c->out_off < c->out_len || c->dl_fd >= 0)) {
						client_close(c);
					} else {
						if (ev & POLLIN)
							process_http_read(app, c, spa_html, spa_len,
									  jbuf, now_ms);
						if (c->fd >= 0 && (ev & (POLLOUT | POLLHUP)) &&
						    (c->out_off < c->out_len || c->dl_fd >= 0))
							process_http_write(c, now_ms);
					}
				} else if (kind == 4) {
					struct pcap_client *pc = &pcli[idx];

					if (ev & (POLLERR | POLLNVAL)) {
						pcap_client_close(pc);
					} else if (ev & (POLLOUT | POLLHUP)) {
						/* Half-closed read-only clients (peer SHUT_WR) still receive PCAPng;
						 * full peer close fails on send() with EPIPE/ECONNRESET. */
						pcap_client_pump(app, pc, now_ms);
					}
				}
			}
		}

		/* Enforce absolute Slowloris request deadline, closing deadlines & PCAPng write-stall timeout */
		for (int i = 0; i < ISM_MAX_HTTP_CLIENTS; i++) {
			if (hcli[i].fd < 0)
				continue;
			if (!hcli[i].closing && now_ms > hcli[i].connected_ms + ISM_HTTP_IDLE_MS)
				client_close(&hcli[i]);
			else if (hcli[i].closing && hcli[i].close_deadline_ms &&
				 now_ms > hcli[i].close_deadline_ms)
				client_close(&hcli[i]);
		}
		for (int i = 0; i < ISM_MAX_PCAP_CLIENTS; i++) {
			if (pcli[i].fd < 0)
				continue;
			if (pcli[i].out_off < pcli[i].out_len &&
			    now_ms > pcli[i].last_tx_ms + ISM_PCAP_STALL_MS)
				pcap_client_close(&pcli[i]);
		}

		/* Periodic status.json update for Control Hub */
		if (status_file && status_file[0] &&
		    (last_status_ms == 0 || now_ms >= last_status_ms + 1000u)) {
			write_status_file(app, status_file, jbuf);
			last_status_ms = now_ms;
		}
	}

	for (int i = 0; i < ISM_MAX_HTTP_CLIENTS; i++)
		client_close(&hcli[i]);
	for (int i = 0; i < ISM_MAX_PCAP_CLIENTS; i++)
		pcap_client_close(&pcli[i]);
	free(hcli);
	free(pcli);
	free(jbuf);
}
