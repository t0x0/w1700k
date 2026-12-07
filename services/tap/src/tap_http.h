// SPDX-License-Identifier: MIT
/*
 * Hardened single-thread poll() HTTP/1.1 + SSE + PCAPng file streaming server
 * for w1700k-tapd (:57033).
 */
#ifndef W1700K_TAP_HTTP_H
#define W1700K_TAP_HTTP_H

#include "tap.h"
#include "tap_capture.h"
#include "tap_parse.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

extern const unsigned char tap_web_index_html[];
extern const size_t tap_web_index_html_len;

struct tap_app {
	pthread_mutex_t      mu;
	atomic_int           stop_flag;
	char                 listen_addr[64];
	int                  port;
	int                  bound_port;
	char                 status_path[256];
	uint64_t             start_ms;
	struct tap_capture   cap;
	struct tap_inventory inv;
};

/* Initialize / destroy shared application state. */
int tap_app_init(struct tap_app *app, const char *listen_addr, int port,
		 const char *ifaces_csv, const char *captures_dir,
		 uint64_t cap_bytes, uint64_t segment_bytes,
		 int demo_mode, const char *replay_path,
		 const char *status_path);
void tap_app_destroy(struct tap_app *app);

/* Write atomic status.json for Control Hub when status_path is configured. */
void tap_write_status_file(struct tap_app *app);

/* Build JSON strings (caller must hold app->mu). Returns bytes written. */
size_t tap_build_status_json(struct tap_app *app, char *buf, size_t cap);
size_t tap_build_inventory_json(struct tap_app *app, char *buf, size_t cap);

/* Bind listening TCP socket (sets app->bound_port) and run poll() loop until stop_flag. */
int tap_http_serve(struct tap_app *app);

#endif /* W1700K_TAP_HTTP_H */
