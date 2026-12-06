/* SPDX-License-Identifier: MIT */
/*
 * Authenticated TCP JSON-line unit control server (w1700k-ctld, T2-18).
 *
 * Strictly opt-in: remains completely disabled (listening socket never bound)
 * unless a valid owner-only (0600) bearer token (>= 16 chars) is loaded.
 * Whitelisted RF/status operations only; zero shell execution, constant-time
 * token comparison, bounded 4 KiB line buffers, non-blocking poll() integration.
 */
#ifndef W1700K_HUB_CTLD_H
#define W1700K_HUB_CTLD_H

#include <poll.h>
#include <stddef.h>
#include <stdint.h>

#define CTLD_DEFAULT_PORT      7703
#define CTLD_MAX_CLIENTS       4
#define CTLD_LINE_MAX          4096u
#define CTLD_TX_MAX            4096u
#define CTLD_IDLE_TIMEOUT_MS   30000u
#define CTLD_MAX_AUTH_FAILS    3
#define CTLD_TOKEN_MIN         16u
#define CTLD_TOKEN_MAX         128u
#define CTLD_PROTO_VERSION     1

struct ctld_cfg {
	const char *listen;         /* e.g. "0.0.0.0" or "127.0.0.1" */
	int port;                   /* default 7703; 0 = ephemeral (tests) */
	const char *token_path;     /* explicit --ctl-token path, or NULL for default search */
	const char *port_file;      /* optional file to write bound TCP port */
	const char *state_file;     /* /tmp/w1700k-state.json */
	const char *device_path;    /* default "/dev/w1700k-sdr" */
	int dry_run;                /* 1 = in-memory mock RF backend (no /dev/w1700k-sdr) */
};

/* Pluggable RF execution backend (hardware W1700K_SDR_CTL, dry-run mock, or unit-test stub). */
struct ctld_backend {
	int (*status)(void *ctx, int band, char *json_fields, size_t cap);
	int (*tune)(void *ctx, int band, uint64_t freq_hz, uint64_t *actual_hz,
		    int *locked, char *err, size_t err_cap);
	int (*gain)(void *ctx, int band, int agc, int lna, int lpf, int chain,
		    char *err, size_t err_cap);
	int (*filter)(void *ctx, int band, int mhz, char *err, size_t err_cap);
	int (*rate)(void *ctx, int band, int msps, int bw, char *err, size_t err_cap);
	void *ctx;
};

struct ctld_dry_state {
	uint64_t freq_hz[3];
	int agc[3];
	int lna[3];
	int lpf[3];
	int chain[3];
	int filter_mhz[3];
	int rate_msps[3];
};

struct ctld_client {
	int fd;
	int authed;
	int auth_fails;
	int close_after_tx;
	uint64_t last_io_ms;
	char rx[CTLD_LINE_MAX + 2];
	size_t rx_len;
	char tx[CTLD_TX_MAX];
	size_t tx_len;
	size_t tx_sent;
};

struct ctld_server {
	int enabled;
	int listen_fd;
	int bound_port;
	uint64_t start_ms;
	char token[CTLD_TOKEN_MAX + 1];
	size_t token_len;
	const char *state_file;
	const char *device_path;
	const char *port_file;
	int dry_run;
	struct ctld_dry_state dry;
	struct ctld_backend backend;
	struct ctld_client clients[CTLD_MAX_CLIENTS];
	uint64_t requests_ok;
	uint64_t requests_denied;
};

/* Constant-time byte comparison against secret token of length blen. */
int ctld_ct_eq(const char *a, size_t alen, const char *b, size_t blen);

/* Load and validate a mode-0600 bearer token file (16..128 printable non-ws ASCII chars).
 * Returns 0 on success with length in *out_len, or -1 if absent/unsafe/invalid. */
int ctld_load_token(const char *path, char *out, size_t cap, size_t *out_len);

/* Initialize server; stays cleanly disabled (enabled=0, listen_fd=-1) if no valid token exists. */
int ctld_init(struct ctld_server *s, const struct ctld_cfg *cfg, uint64_t now_ms);

/* Initialize pure in-memory server without binding a socket (for C unit tests). */
int ctld_init_mem(struct ctld_server *s, const char *token, const struct ctld_backend *backend,
		  uint64_t now_ms);

/* Process a single newline-stripped JSON request line for a client.
 * Writes newline-terminated JSON response into resp_out; returns response byte length. */
size_t ctld_process_line(struct ctld_server *s, struct ctld_client *c, const char *line,
			 uint64_t now_ms, char *resp_out, size_t resp_cap);

/* Append active listener and client pollfds to fds[0..max_fds-1]; returns count added. */
int ctld_fill_pollfds(struct ctld_server *s, struct pollfd *fds, int max_fds, uint64_t now_ms);

/* Perform non-blocking accept, read, dispatch, write, and idle-timeout cleanup. */
void ctld_step(struct ctld_server *s, uint64_t now_ms);

/* Close all sockets and wipe bearer token from memory. */
void ctld_cleanup(struct ctld_server *s);

#endif /* W1700K_HUB_CTLD_H */
