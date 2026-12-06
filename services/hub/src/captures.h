// SPDX-License-Identifier: MIT
/*
 * On-unit /work/captures/ RAM burst recorder for w1700k-hubd (T1-05).
 *
 * - Zero NAND writes: stores bounded captures strictly in /work/captures/ (tmpfs)
 * - Hard 512 MiB total cap across the capture directory (never crowds kernel RAM)
 * - Strict loopback-only source allowlist (sniffer, esb, gps_rtcm) — zero SSRF
 * - Non-blocking poll()-driven TCP stream capture & optional GPS-tagged .sigmf-meta sidecar
 * - Strict filename sanitization + openat(O_NOFOLLOW) — zero path traversal / symlink escape
 */
#ifndef W1700K_HUB_CAPTURES_H
#define W1700K_HUB_CAPTURES_H

#include <stddef.h>
#include <stdint.h>

#define HUB_CAP_DEFAULT_DIR "/work/captures"
#define HUB_CAP_HARD_MAX_BYTES (512ull * 1024ull * 1024ull)
#define HUB_CAP_MIN_LIMIT_BYTES 4096ull
#define HUB_CAP_DEFAULT_DURATION_S 30
#define HUB_CAP_MAX_DURATION_S 300
#define HUB_CAP_DEFAULT_MAX_MB 64
#define HUB_CAP_MAX_PER_CAPTURE_MB 256
#define HUB_CAP_IO_BUF_SIZE 16384u
#define HUB_CAP_GPS_BUF_SIZE 16384u
#define HUB_CAP_CONNECT_MS 3000u
#define HUB_CAP_GPS_TIMEOUT_MS 1500u
#define HUB_CAP_MAX_LIST_FILES 256

enum hub_cap_state {
	HUB_CAP_IDLE = 0,
	HUB_CAP_CONNECTING = 1,
	HUB_CAP_RECORDING = 2
};

struct hub_cap_ports {
	int sniffer_port;	/* default 57012 */
	int esb_port;		/* default 57014 */
	int gps_rtcm_port;	/* default 57020 */
	int gps_http_port;	/* default 57019 */
};

struct hub_cap_source_info {
	const char *id;
	const char *ext;
	const char *type;
	int port;
};

struct hub_cap_gps_fix {
	int valid;
	int have_alt;
	double lat;
	double lon;
	double alt;
	char utc[40];
};

struct hub_capture_mgr {
	char dir[256];
	uint64_t limit_bytes;
	struct hub_cap_ports ports;

	enum hub_cap_state state;
	char source[16];
	char type[16];
	char filename[128];
	char start_utc[40];
	int stream_fd;
	int file_fd;
	uint64_t start_ms;
	uint64_t deadline_ms;
	uint64_t connect_deadline_ms;
	uint64_t bytes_written;
	uint64_t max_bytes;
	int duration_s;
	int hit_global_cap;
	int want_sigmf_meta;
	uint8_t *io_buf;

	/* Non-blocking GPS status probe (127.0.0.1:gps_http_port/api/status) */
	int gps_fd;
	int gps_connecting;
	uint64_t gps_deadline_ms;
	char gps_tx[160];
	size_t gps_tx_len;
	size_t gps_tx_sent;
	char *gps_rx;
	size_t gps_rx_len;
	struct hub_cap_gps_fix gps;

	/* Last completed or failed capture summary */
	char last_filename[128];
	char last_meta[128];
	char last_reason[32];
	char last_error[128];
	uint64_t last_bytes;
	uint32_t seq;
};

/* Initialize and release capture manager resources. */
void hub_cap_init(struct hub_capture_mgr *m, const char *dir, uint64_t limit_bytes,
		  const struct hub_cap_ports *ports);
void hub_cap_cleanup(struct hub_capture_mgr *m);

/* Strict validation helpers (also directly unit-tested under ASAN/UBSAN). */
int hub_cap_filename_valid(const char *name);
int hub_cap_label_valid(const char *label);
int hub_cap_source_lookup(const char *source, const struct hub_cap_ports *ports,
			  struct hub_cap_source_info *out);
const char *hub_cap_content_type(const char *filename);
const char *hub_cap_file_type(const char *filename);

/* Parse GPS fix JSON from w1700k-gpsd /api/status (or flat {"valid":true,"lat":...,"lon":...}). */
int hub_cap_parse_gps_json(const char *json, struct hub_cap_gps_fix *out);

/* Compute total regular-file bytes in capture directory (skips symlinks and subdirs). */
int hub_cap_scan_used(const char *dir, uint64_t *used_out);

/* Compute effective byte cap for a new capture given requested_bytes, used_bytes, and limit_bytes.
 * Returns 0 on success (writes *eff_out and *hit_cap_out), -1 if storage is already full. */
int hub_cap_compute_budget(uint64_t requested_bytes, uint64_t used_bytes, uint64_t limit_bytes,
			   uint64_t *eff_out, int *hit_cap_out);

/* Start / stop capture.
 * hub_cap_start returns HTTP status code (200 on start, 400/409/502/507 on error)
 * and formats error message into err_out on failure. */
int hub_cap_start(struct hub_capture_mgr *m, const char *source, int duration_s,
		  int max_mb, const char *label, int want_sigmf_meta, uint64_t now_ms,
		  char *err_out, size_t err_cap);
int hub_cap_stop(struct hub_capture_mgr *m, const char *reason, uint64_t now_ms);

/* Drive non-blocking capture and GPS probe state machines inside main poll() loop. */
void hub_cap_step(struct hub_capture_mgr *m, uint64_t now_ms, short *stream_ev, short *gps_ev);

/* Build GET /api/captures JSON payload. Returns byte length, or 0 on overflow. */
size_t hub_cap_build_list_json(struct hub_capture_mgr *m, uint64_t now_ms, char *buf, size_t cap);

/* Safely open a capture file for read-only streaming download (rejects traversal/symlinks).
 * Returns fd >= 0 and sets *size_out, or returns negative HTTP status code (-400, -403, -404). */
int hub_cap_open_download(const struct hub_capture_mgr *m, const char *filename, uint64_t *size_out);

/* Safely delete a capture file (rejects traversal, symlinks, and active capture file).
 * Returns HTTP status code (200, 400, 403, 404, 409, 500). */
int hub_cap_delete_file(const struct hub_capture_mgr *m, const char *filename,
			char *err_out, size_t err_cap);

#endif /* W1700K_HUB_CAPTURES_H */
