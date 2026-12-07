// SPDX-License-Identifier: MIT
/*
 * Hardened Single-Thread poll() HTTP/1.1 API + Live PCAPng-over-IP TCP Server
 * and SigWatch Event Bus Emitter for w1700k-ismd.
 */
#ifndef ISM_HTTP_H
#define ISM_HTTP_H

#include "ism.h"
#include "ism_ble.h"
#include "ism_detect.h"
#include "ism_pcapng.h"
#include "ism_zigbee.h"

#define ISM_PCAP_RING_BYTES (256u * 1024u) /* 256 KiB ring for live Wireshark TCP clients */

struct ism_app {
	pthread_mutex_t        mu;
	struct ism_ble_engine  ble;
	struct ism_zb_engine   zb;
	struct ism_cap_recorder cap;
	struct ism_detector   *det; /* optional live detector pointer for filter updates */

	/* Ring buffer of live PCAPng EPB blocks for :57035 TCP clients */
	uint8_t               *pcap_ring;
	uint64_t               pcap_write_pos;
	uint64_t               pcap_blocks_sent;
	int                    pcap_clients;

	/* Recent security audit alerts ring */
	struct ism_alert       alerts[ISM_MAX_ALERTS];
	size_t                 alert_head;
	size_t                 alert_count;
	uint64_t               alert_total;

	/* Runtime state */
	enum ism_run_mode      mode;
	int                    demo_enabled;
	uint32_t               lo_mhz;
	uint32_t               sample_rate_hz;
	int                    dual_rx;
	uint32_t               filter_mask;
	uint16_t               http_port;
	uint16_t               pcap_port;
	char                   radio_state[32];
	char                   events_sock_path[256];
	uint64_t               start_ms;
	_Atomic uint64_t       slices;
	_Atomic uint64_t       slices_lost;

	/* SigWatch event rate limiter */
	uint64_t               sw_win_ms;
	int                    sw_win_cnt;

	/* Wakeup pipe + stop flag */
	int                    wake_pipe[2];
	atomic_int             stop_flag;
};

int  ism_app_init(struct ism_app *app, const char *cap_dir, uint64_t cap_max_bytes,
		  const char *events_sock_path);
void ism_app_destroy(struct ism_app *app);

/* Must be called with app->mu held (wired as callbacks to ble/zb engines) */
void ism_app_on_ble_pkt(void *ctx, const struct ism_ble_pkt *pkt);
void ism_app_on_zb_pkt(void *ctx, const struct ism_zb_pkt *pkt);
void ism_app_on_alert(void *ctx, const char *sev, const char *proto,
		      const char *code, uint8_t ch, const char *summary);

/* Bind non-blocking TCP listener */
int  ism_tcp_listen(const char *bind_addr, uint16_t port);

/* Run combined HTTP (:57034) + live PCAPng TCP (:57035) poll loop until app->stop_flag */
void ism_http_serve(struct ism_app *app, int http_fd, int pcap_fd,
		    const unsigned char *spa_html, size_t spa_len,
		    const char *status_file);

#endif /* ISM_HTTP_H */
