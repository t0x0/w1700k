// SPDX-License-Identifier: MIT
/*
 * Authenticated TCP JSON-line unit control server (w1700k-ctld, T2-18).
 *
 * Opt-in security model:
 *   - Disabled (port NOT bound) unless a valid owner-only (mode 0600/0400) bearer
 *     token (>= 16 chars) exists at --ctl-token or /etc/w1700k/ctl.token or
 *     /run/w1700k-ctl.token. Never mounts /durable automatically.
 *   - Constant-time token verification (ctld_ct_eq); never logs or echoes token.
 *   - Strictly whitelisted RF/status ops (auth, ping, status, tune, gain, filter, rate);
 *     zero shell invocation; bounded 4 KiB line buffers; disconnect after 3 auth fails.
 */
#define _GNU_SOURCE
#include "ctld.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "hw/mt7996/probe_page.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "w1700k_sdr.h"

/* Valid LO ranges per band matching host/w1700k/radio.py LO_RANGE. */
static const uint64_t BAND_LO_MIN_HZ[3] = {
	2070000000ull,
	4640000000ull,
	4640000000ull,
};

static const uint64_t BAND_LO_MAX_HZ[3] = {
	2750000000ull,
	8000000000ull,
	8000000000ull,
};

static const int BAND_CHAINS[3] = { 4, 4, 5 };

static void ctld_memzero(void *p, size_t n)
{
	volatile unsigned char *vp = (volatile unsigned char *)p;

	while (n--)
		*vp++ = 0;
}

int ctld_ct_eq(const char *a, size_t alen, const char *b, size_t blen)
{
	if (!a || !b || blen < CTLD_TOKEN_MIN)
		return 0;
	volatile unsigned int diff = (unsigned int)(alen ^ blen);

	for (size_t i = 0; i < blen; i++) {
		unsigned char ca = (i < alen) ? (unsigned char)a[i] : 0u;
		unsigned char cb = (unsigned char)b[i];

		diff |= (unsigned int)(ca ^ cb);
	}
	return diff == 0 ? 1 : 0;
}

int ctld_load_token(const char *path, char *out, size_t cap, size_t *out_len)
{
	if (!path || !*path || !out || cap <= CTLD_TOKEN_MIN)
		return -1;
	out[0] = '\0';
	if (out_len)
		*out_len = 0;

	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);

	if (fd < 0)
		return -1;
	struct stat st;

	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return -1;
	}
	/* Require owner match (geteuid) and strict mode 0600 or 0400 (no group/world/exec/suid). */
	mode_t perms = st.st_mode & 07777;

	if (st.st_uid != geteuid() || (perms != 0600 && perms != 0400)) {
		fprintf(stderr, "w1700k-hubd: ctld: refusing insecure token file ownership/mode (require owner 0600/0400)\n");
		close(fd);
		return -1;
	}
	if (st.st_size < (off_t)CTLD_TOKEN_MIN || st.st_size > 256) {
		close(fd);
		return -1;
	}

	char raw[258];
	ssize_t n = read(fd, raw, sizeof(raw) - 1);

	close(fd);
	if (n < (ssize_t)CTLD_TOKEN_MIN || memchr(raw, '\0', (size_t)n) != NULL) {
		ctld_memzero(raw, sizeof(raw));
		return -1;
	}
	raw[n] = '\0';

	/* Take first line only; strip trailing CR/LF. */
	char *nl = strpbrk(raw, "\r\n");

	if (nl)
		*nl = '\0';
	size_t len = strlen(raw);

	if (len < CTLD_TOKEN_MIN || len > CTLD_TOKEN_MAX || len >= cap) {
		ctld_memzero(raw, sizeof(raw));
		return -1;
	}
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)raw[i];

		if (c < 0x21u || c > 0x7eu || c == '"' || c == '\\') {
			ctld_memzero(raw, sizeof(raw));
			return -1;
		}
	}
	memcpy(out, raw, len + 1);
	if (out_len)
		*out_len = len;
	ctld_memzero(raw, sizeof(raw));
	return 0;
}

/* ---- Direct /dev/w1700k-sdr W1700K_SDR_CTL backend ------------------------------------------- */

struct hw_radio_ctx {
	int fd;
};

static int hw_ctl_cb(void *ctx, const uint32_t *addr, const uint32_t *val, int n,
		     uint32_t read_addr, uint32_t *read_out, int n_read)
{
	struct hw_radio_ctx *hc = (struct hw_radio_ctx *)ctx;
	struct w1700k_sdr_ctl c;

	if (!hc || hc->fd < 0)
		return -EBADF;
	if (n < 0 || (unsigned int)n > W1700K_SDR_CTL_MAX ||
	    n_read < 0 || (unsigned int)n_read > W1700K_SDR_CTL_MAX)
		return -EINVAL;
	memset(&c, 0, sizeof(c));
	c.timeout_ms = 2000u;
	c.count = (uint32_t)n;
	for (int i = 0; i < n; i++) {
		c.address[i] = addr[i];
		c.value[i] = val[i];
	}
	c.read_address = read_addr;
	c.read_count = (uint32_t)n_read;
	if (ioctl(hc->fd, W1700K_SDR_CTL, &c) < 0) {
		int err = errno;
		return err ? -err : -EIO;
	}
	if (c.result != 0)
		return c.result < 0 ? c.result : -EIO;
	for (int i = 0; i < n_read; i++)
		read_out[i] = c.read[i];
	return 0;
}

static void hw_nap_cb(void *ctx, int ms)
{
	(void)ctx;
	if (ms > 0)
		usleep((useconds_t)ms * 1000u);
}

static int open_sdr_device(const struct ctld_server *s, char *err, size_t err_cap)
{
	const char *dev = (s->device_path && s->device_path[0]) ? s->device_path : "/dev/w1700k-sdr";
	int fd = open(dev, O_RDWR | O_CLOEXEC);

	if (fd < 0) {
		snprintf(err, err_cap, "radio device unavailable (%s)", strerror(errno));
		return -1;
	}
	return fd;
}

static int read_state_file_json(const char *path, char *out, size_t cap)
{
	if (!path || !*path || !out || cap < 4)
		return 0;
	FILE *f = fopen(path, "rb");

	if (!f)
		return 0;
	size_t n = fread(out, 1, cap - 1, f);

	fclose(f);
	if (n == 0 || memchr(out, '\0', n) != NULL)
		return 0;
	while (n > 0 && isspace((unsigned char)out[n - 1]))
		n--;
	out[n] = '\0';
	const char *p = out;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{' || n < 2 || out[n - 1] != '}')
		return 0;
	if (p != out) {
		n = strlen(p);
		memmove(out, p, n + 1);
	}
	/* Flatten multi-line JSON to single-line NDJSON and reject raw control chars inside strings. */
	int in_str = 0;

	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)out[i];

		if (in_str) {
			if (c < 0x20u || c == 0x7fu)
				return 0;
			if (c == '\\') {
				if (i + 1 >= n)
					return 0;
				i++;
			} else if (c == '"') {
				in_str = 0;
			}
		} else {
			if (c == '"') {
				in_str = 1;
			} else if (c == '\r' || c == '\n' || c == '\t') {
				out[i] = ' ';
			} else if (c < 0x20u || c == 0x7fu) {
				return 0;
			}
		}
	}
	return in_str ? 0 : 1;
}

static const char *match_autonomous_radio_session(const char *sess, int block_sdr)
{
	static const char *const busy_sessions[] = {
		"sniffer", "elrs", "esb", "droneid", "spectrum",
		"radar", "tx", "ddc", "fpv", "auracast", "ism",
	};

	if (!sess || !sess[0])
		return NULL;
	for (size_t i = 0; i < sizeof(busy_sessions) / sizeof(busy_sessions[0]); i++) {
		if (strcmp(sess, busy_sessions[i]) == 0)
			return busy_sessions[i];
	}
	if (block_sdr && strcmp(sess, "sdr") == 0)
		return "sdr";
	return NULL;
}

/*
 * Extract top-level "session" from state_file JSON; returns 1 if an autonomous on-unit
 * radio daemon owns /dev/w1700k-sdr (and writes its sanitized allowlisted name into owner).
 * Allows "sdr" (w1700k-sdrd idle stream control plane, except rate mutations) and host
 * Controller sessions (8-hex-char session tokens) so w1700k-ctld remains operational.
 */
static int radio_owned_by_service(const struct ctld_server *s, int block_sdr,
				  char *owner, size_t owner_cap,
				  char *st_buf, size_t st_cap, int *have_state_out)
{
	char local_buf[4096];
	char *buf = st_buf ? st_buf : local_buf;
	size_t bcap = st_buf ? st_cap : sizeof(local_buf);
	int have = read_state_file_json(s->state_file, buf, bcap);

	if (have_state_out)
		*have_state_out = have;
	if (owner && owner_cap > 0)
		owner[0] = '\0';
	if (!have)
		return 0;

	/* Flat top-level object key lookup for "session": "..." */
	const char *p = buf;
	int depth = 0;

	while (*p) {
		if (*p == '{' || *p == '[') {
			depth++;
			p++;
			continue;
		}
		if (*p == '}' || *p == ']') {
			depth--;
			p++;
			continue;
		}
		if (*p == '"') {
			const char *ks = p + 1;
			const char *ke = ks;

			while (*ke && *ke != '"') {
				if (*ke == '\\' && ke[1])
					ke += 2;
				else
					ke++;
			}
			const char *after = (*ke == '"') ? (ke + 1) : ke;

			if (depth == 1 && (size_t)(ke - ks) == 7 && memcmp(ks, "session", 7) == 0) {
				while (*after == ' ' || *after == '\t')
					after++;
				if (*after == ':') {
					after++;
					while (*after == ' ' || *after == '\t')
						after++;
					if (*after == '"') {
						after++;
						char sess[32];
						size_t o = 0;

						while (*after && *after != '"' && o + 1 < sizeof(sess)) {
							if (*after == '\\' && after[1])
								after++;
							sess[o++] = *after++;
						}
						sess[o] = '\0';
						const char *matched = match_autonomous_radio_session(sess, block_sdr);

						if (matched) {
							if (owner && owner_cap > 0)
								snprintf(owner, owner_cap, "%s", matched);
							return 1;
						}
					}
					return 0;
				}
			}
			p = after;
			continue;
		}
		p++;
	}
	return 0;
}

static int hw_backend_status(void *ctx, int band, char *out, size_t cap)
{
	struct ctld_server *s = (struct ctld_server *)ctx;
	char st_buf[4096];
	char owner[32] = "";
	int have_state = 0;

	if (radio_owned_by_service(s, 0, owner, sizeof(owner), st_buf, sizeof(st_buf), &have_state)) {
		/* An autonomous radio daemon owns /dev/w1700k-sdr: serve cached state without poking CTL mailbox. */
		snprintf(out, cap, "\"radio_available\":false,\"busy\":true,\"owner\":\"%s\",\"state\":%s",
			 owner, have_state ? st_buf : "null");
		return 0;
	}
	int fd = open((s->device_path && s->device_path[0]) ? s->device_path : "/dev/w1700k-sdr",
		      O_RDWR | O_CLOEXEC);

	if (fd < 0) {
		snprintf(out, cap, "\"radio_available\":false,\"state\":%s",
			 have_state ? st_buf : "null");
		return 0;
	}
	struct hw_radio_ctx hc = { .fd = fd };
	struct radio_io io = { .ctl = hw_ctl_cb, .nap = hw_nap_cb, .ctx = &hc };
	struct radio_err rerr;
	uint32_t outs[MT7996_PROBE_CTL_RF_OUT_MAX];

	memset(outs, 0, sizeof(outs));
	int lock_rc = radio_rf(&io, MT7996_PROBE_CTL_RF_LOCKS, 0, 0, 0, outs, &rerr);

	if (lock_rc >= 0 && band >= 0 && band <= 2) {
		uint32_t bouts[MT7996_PROBE_CTL_RF_OUT_MAX];

		memset(bouts, 0, sizeof(bouts));
		int brc = radio_rf(&io, MT7996_PROBE_CTL_RF_STATUS, (uint32_t)band, 0, 0, bouts, &rerr);

		close(fd);
		if (brc >= 0) {
			snprintf(out, cap,
				 "\"radio_available\":true,\"band\":%d,\"firmware_lo_khz\":%u,"
				 "\"vco_locked\":%s,\"synth_locked\":[%s,%s,%s],\"state\":%s",
				 band, bouts[4],
				 ((bouts[3] & 3u) == 0u) ? "true" : "false",
				 ((outs[0] & 3u) == 0u) ? "true" : "false",
				 ((outs[1] & 3u) == 0u) ? "true" : "false",
				 ((outs[2] & 3u) == 0u) ? "true" : "false",
				 have_state ? st_buf : "null");
			return 0;
		}
	} else {
		close(fd);
	}
	if (lock_rc >= 0) {
		snprintf(out, cap,
			 "\"radio_available\":true,\"synth_locked\":[%s,%s,%s],\"state\":%s",
			 ((outs[0] & 3u) == 0u) ? "true" : "false",
			 ((outs[1] & 3u) == 0u) ? "true" : "false",
			 ((outs[2] & 3u) == 0u) ? "true" : "false",
			 have_state ? st_buf : "null");
	} else {
		snprintf(out, cap, "\"radio_available\":false,\"state\":%s",
			 have_state ? st_buf : "null");
	}
	return 0;
}

static int hw_backend_tune(void *ctx, int band, uint64_t freq_hz, uint64_t *actual_hz,
			   int *locked, char *err, size_t err_cap)
{
	struct ctld_server *s = (struct ctld_server *)ctx;
	char owner[32] = "";

	if (radio_owned_by_service(s, 0, owner, sizeof(owner), NULL, 0, NULL)) {
		snprintf(err, err_cap, "radio busy (owned by %s)", owner);
		return -1;
	}
	int fd = open_sdr_device(s, err, err_cap);

	if (fd < 0)
		return -1;
	struct hw_radio_ctx hc = { .fd = fd };
	struct radio_io io = { .ctl = hw_ctl_cb, .nap = hw_nap_cb, .ctx = &hc };
	struct radio_err rerr;
	uint32_t outs[MT7996_PROBE_CTL_RF_OUT_MAX];

	memset(outs, 0, sizeof(outs));
	int rc = radio_rf(&io, MT7996_PROBE_CTL_RF_TUNE, (uint32_t)band,
			  (uint32_t)(freq_hz & 0xffffffffull),
			  (uint32_t)(freq_hz >> 32), outs, &rerr);

	close(fd);
	if (rc < 0) {
		snprintf(err, err_cap, "%s", rerr.text[0] ? rerr.text : "tune failed");
		return -1;
	}
	if (actual_hz)
		*actual_hz = freq_hz;
	if (locked)
		*locked = (rc == 0) ? 1 : 0;
	return 0;
}

static int hw_backend_gain(void *ctx, int band, int agc, int lna, int lpf, int chain,
			   char *err, size_t err_cap)
{
	struct ctld_server *s = (struct ctld_server *)ctx;
	char owner[32] = "";

	if (chain >= 0) {
		snprintf(err, err_cap, "per-chain gain is not supported by hardware RF_GAIN (omit chain)");
		return -1;
	}
	if (radio_owned_by_service(s, 0, owner, sizeof(owner), NULL, 0, NULL)) {
		snprintf(err, err_cap, "radio busy (owned by %s)", owner);
		return -1;
	}
	int fd = open_sdr_device(s, err, err_cap);

	if (fd < 0)
		return -1;
	struct hw_radio_ctx hc = { .fd = fd };
	struct radio_io io = { .ctl = hw_ctl_cb, .nap = hw_nap_cb, .ctx = &hc };
	struct radio_err rerr;
	uint32_t b = agc ? MT7996_PROBE_CTL_RF_GAIN_AGC : (uint32_t)lna;
	uint32_t c = agc ? 0u : (uint32_t)lpf;
	int rc = radio_rf(&io, MT7996_PROBE_CTL_RF_GAIN, (uint32_t)band, b, c, NULL, &rerr);

	close(fd);
	if (rc < 0) {
		snprintf(err, err_cap, "%s", rerr.text[0] ? rerr.text : "gain failed");
		return -1;
	}
	return 0;
}

static int hw_backend_filter(void *ctx, int band, int mhz, char *err, size_t err_cap)
{
	struct ctld_server *s = (struct ctld_server *)ctx;
	char owner[32] = "";

	if (radio_owned_by_service(s, 0, owner, sizeof(owner), NULL, 0, NULL)) {
		snprintf(err, err_cap, "radio busy (owned by %s)", owner);
		return -1;
	}
	int fd = open_sdr_device(s, err, err_cap);

	if (fd < 0)
		return -1;
	struct hw_radio_ctx hc = { .fd = fd };
	struct radio_io io = { .ctl = hw_ctl_cb, .nap = hw_nap_cb, .ctx = &hc };
	struct radio_err rerr;
	int rc = radio_rf(&io, MT7996_PROBE_CTL_RF_FILTER, (uint32_t)band, (uint32_t)mhz, 0, NULL, &rerr);

	close(fd);
	if (rc < 0) {
		snprintf(err, err_cap, "%s", rerr.text[0] ? rerr.text : "filter failed");
		return -1;
	}
	return 0;
}

static int hw_backend_rate(void *ctx, int band, int msps, int bw, char *err, size_t err_cap)
{
	struct ctld_server *s = (struct ctld_server *)ctx;
	char owner[32] = "";

	(void)msps;
	if (radio_owned_by_service(s, 1, owner, sizeof(owner), NULL, 0, NULL)) {
		snprintf(err, err_cap, "radio busy (owned by %s)", owner);
		return -1;
	}
	int fd = open_sdr_device(s, err, err_cap);

	if (fd < 0)
		return -1;
	struct hw_radio_ctx hc = { .fd = fd };
	struct radio_io io = { .ctl = hw_ctl_cb, .nap = hw_nap_cb, .ctx = &hc };
	struct radio_err rerr;
	int rc = radio_cmd(&io, "rate", RADIO_OP_RATE, (uint32_t)band, (uint32_t)bw, 0, 0, 1500, &rerr);

	if (rc == 0)
		rc = radio_cmd(&io, "capture", RADIO_OP_CAPTURE, (uint32_t)band, (uint32_t)bw, 0, 0, 1500, &rerr);
	close(fd);
	if (rc < 0) {
		snprintf(err, err_cap, "%s", rerr.text[0] ? rerr.text : "rate failed");
		return -1;
	}
	return 0;
}

/* ---- In-memory dry-run backend (--ctl-dry-run for host E2E tests) ---------------------------- */

static void init_dry_state(struct ctld_dry_state *d)
{
	d->freq_hz[0] = 2442000000ull;
	d->freq_hz[1] = 5250000000ull;
	d->freq_hz[2] = 6105000000ull;
	for (int i = 0; i < 3; i++) {
		d->agc[i] = 1;
		d->lna[i] = -1;
		d->lpf[i] = -1;
		d->chain[i] = -1;
		d->filter_mhz[i] = 320;
		d->rate_msps[i] = 160;
	}
}

static int dry_backend_status(void *ctx, int band, char *out, size_t cap)
{
	struct ctld_server *s = (struct ctld_server *)ctx;
	char st_buf[1536];
	int have_state = read_state_file_json(s->state_file, st_buf, sizeof(st_buf));

	if (band >= 0 && band <= 2) {
		snprintf(out, cap,
			 "\"dry_run\":true,\"radio_available\":true,\"band\":%d,"
			 "\"freq_hz\":%llu,\"filter_mhz\":%d,\"rate_msps\":%d,"
			 "\"agc\":%s,\"lna\":%d,\"lpf\":%d,\"chain\":%d,"
			 "\"vco_locked\":true,\"synth_locked\":[true,true,true],\"state\":%s",
			 band, (unsigned long long)s->dry.freq_hz[band],
			 s->dry.filter_mhz[band], s->dry.rate_msps[band],
			 s->dry.agc[band] ? "true" : "false",
			 s->dry.lna[band], s->dry.lpf[band], s->dry.chain[band],
			 have_state ? st_buf : "null");
	} else {
		snprintf(out, cap,
			 "\"dry_run\":true,\"radio_available\":true,"
			 "\"synth_locked\":[true,true,true],\"state\":%s",
			 have_state ? st_buf : "null");
	}
	return 0;
}

static int dry_backend_tune(void *ctx, int band, uint64_t freq_hz, uint64_t *actual_hz,
			    int *locked, char *err, size_t err_cap)
{
	struct ctld_server *s = (struct ctld_server *)ctx;
	(void)err;
	(void)err_cap;

	s->dry.freq_hz[band] = freq_hz;
	if (actual_hz)
		*actual_hz = freq_hz;
	if (locked)
		*locked = 1;
	return 0;
}

static int dry_backend_gain(void *ctx, int band, int agc, int lna, int lpf, int chain,
			    char *err, size_t err_cap)
{
	struct ctld_server *s = (struct ctld_server *)ctx;
	(void)err;
	(void)err_cap;

	s->dry.agc[band] = agc ? 1 : 0;
	s->dry.lna[band] = agc ? -1 : lna;
	s->dry.lpf[band] = agc ? -1 : lpf;
	s->dry.chain[band] = chain;
	return 0;
}

static int dry_backend_filter(void *ctx, int band, int mhz, char *err, size_t err_cap)
{
	struct ctld_server *s = (struct ctld_server *)ctx;
	(void)err;
	(void)err_cap;

	s->dry.filter_mhz[band] = mhz;
	return 0;
}

static int dry_backend_rate(void *ctx, int band, int msps, int bw, char *err, size_t err_cap)
{
	struct ctld_server *s = (struct ctld_server *)ctx;
	(void)bw;
	(void)err;
	(void)err_cap;

	s->dry.rate_msps[band] = msps;
	return 0;
}

/* ---- Flat JSON parser (strict validation, zero nesting / control-char injection) ------------- */

static int validate_flat_json(const char *s, size_t len)
{
	const char *p = s;
	const char *end = s + len;

	while (p < end && (*p == ' ' || *p == '\t'))
		p++;
	while (end > p && (end[-1] == ' ' || end[-1] == '\t'))
		end--;
	if (end - p < 2 || *p != '{' || end[-1] != '}')
		return -1;
	int in_str = 0;

	for (const char *q = p + 1; q < end - 1; q++) {
		unsigned char c = (unsigned char)*q;

		if (c < 0x20u || c == 0x7fu)
			return -1;
		if (in_str) {
			if (c == '\\') {
				if (q + 1 >= end - 1)
					return -1;
				q++;
			} else if (c == '"') {
				in_str = 0;
			}
		} else {
			if (c == '"')
				in_str = 1;
			else if (c == '{' || c == '}' || c == '[' || c == ']')
				return -1; /* Reject nested objects/arrays */
		}
	}
	return in_str ? -1 : 0;
}

/* Locate raw value span [val_start, val_end) for top-level key in flat JSON object. */
static int json_find_key(const char *json, const char *key, const char **val_start, const char **val_end)
{
	size_t klen = strlen(key);
	const char *p = strchr(json, '{');

	if (!p)
		return 0;
	p++;
	while (*p) {
		while (*p && (*p == ' ' || *p == '\t' || *p == ','))
			p++;
		if (*p == '}' || *p == '\0')
			break;
		if (*p != '"')
			return 0;
		const char *ks = p + 1;
		const char *ke = ks;

		while (*ke && *ke != '"') {
			if (*ke == '\\' && ke[1])
				ke += 2;
			else
				ke++;
		}
		if (*ke != '"')
			return 0;
		const char *q = ke + 1;

		while (*q == ' ' || *q == '\t')
			q++;
		if (*q != ':')
			return 0;
		q++;
		while (*q == ' ' || *q == '\t')
			q++;

		const char *vs = q;
		const char *ve = q;

		if (*q == '"') {
			ve = q + 1;
			while (*ve && *ve != '"') {
				if (*ve == '\\' && ve[1])
					ve += 2;
				else
					ve++;
			}
			if (*ve != '"')
				return 0;
			ve++;
		} else {
			while (*ve && *ve != ',' && *ve != '}' && *ve != ' ' && *ve != '\t')
				ve++;
		}
		if ((size_t)(ke - ks) == klen && memcmp(ks, key, klen) == 0) {
			*val_start = vs;
			*val_end = ve;
			return 1;
		}
		p = ve;
	}
	return 0;
}

static int json_get_str(const char *json, const char *key, char *out, size_t cap, size_t *out_len)
{
	const char *vs, *ve;

	if (!json_find_key(json, key, &vs, &ve))
		return 0;
	if (ve - vs < 2 || vs[0] != '"' || ve[-1] != '"')
		return -1;
	size_t pos = 0;

	for (const char *p = vs + 1; p < ve - 1; p++) {
		char ch = *p;

		if (ch == '\\') {
			p++;
			if (p >= ve - 1)
				return -1;
			if (*p == '"' || *p == '\\' || *p == '/')
				ch = *p;
			else
				return -1; /* Reject control escapes */
		}
		if (pos + 1 >= cap)
			return -1;
		out[pos++] = ch;
	}
	out[pos] = '\0';
	if (out_len)
		*out_len = pos;
	return 1;
}

static int json_get_i64(const char *json, const char *key, int64_t *out)
{
	const char *vs, *ve;

	if (!json_find_key(json, key, &vs, &ve))
		return 0;
	size_t n = (size_t)(ve - vs);

	if (n == 0 || n >= 32 || vs[0] == '"')
		return -1;
	char buf[32];

	memcpy(buf, vs, n);
	buf[n] = '\0';
	const char *p = buf;

	if (*p == '-')
		p++;
	if (!isdigit((unsigned char)*p))
		return -1;
	while (*p) {
		if (!isdigit((unsigned char)*p))
			return -1;
		p++;
	}
	errno = 0;
	char *end = NULL;
	long long v = strtoll(buf, &end, 10);

	if (errno != 0 || !end || *end != '\0')
		return -1;
	*out = (int64_t)v;
	return 1;
}

static int json_get_double(const char *json, const char *key, double *out)
{
	const char *vs, *ve;

	if (!json_find_key(json, key, &vs, &ve))
		return 0;
	size_t n = (size_t)(ve - vs);

	if (n == 0 || n >= 48 || vs[0] == '"')
		return -1;
	char buf[48];

	memcpy(buf, vs, n);
	buf[n] = '\0';
	if (!isdigit((unsigned char)buf[0]) && buf[0] != '-')
		return -1;
	errno = 0;
	char *end = NULL;
	double v = strtod(buf, &end);

	if (errno != 0 || !end || *end != '\0' || !isfinite(v))
		return -1;
	*out = v;
	return 1;
}

static int json_get_bool(const char *json, const char *key, int *out)
{
	const char *vs, *ve;

	if (!json_find_key(json, key, &vs, &ve))
		return 0;
	size_t n = (size_t)(ve - vs);

	if (n == 4 && memcmp(vs, "true", 4) == 0) {
		*out = 1;
		return 1;
	}
	if (n == 5 && memcmp(vs, "false", 5) == 0) {
		*out = 0;
		return 1;
	}
	return -1;
}

static void json_escape_str(const char *in, char *out, size_t cap)
{
	size_t pos = 0;

	if (!cap)
		return;
	if (!in) {
		out[0] = '\0';
		return;
	}
	for (const char *p = in; *p && pos + 2 < cap; p++) {
		unsigned char c = (unsigned char)*p;

		if (c == '"' || c == '\\') {
			out[pos++] = '\\';
			out[pos++] = (char)c;
		} else if (c >= 0x20u && c <= 0x7eu) {
			out[pos++] = (char)c;
		}
	}
	out[pos] = '\0';
}

static size_t reply_err(char *out, size_t cap, const char *code, const char *detail)
{
	char esc[192];

	if (detail && detail[0]) {
		json_escape_str(detail, esc, sizeof(esc));
		int n = snprintf(out, cap, "{\"ok\":false,\"error\":\"%s\",\"detail\":\"%s\"}\n", code, esc);

		return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
	}
	int n = snprintf(out, cap, "{\"ok\":false,\"error\":\"%s\"}\n", code);

	return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

/* ---- Core line dispatcher -------------------------------------------------------------------- */

size_t ctld_process_line(struct ctld_server *s, struct ctld_client *c, const char *line,
			 uint64_t now_ms, char *resp_out, size_t resp_cap)
{
	if (!s || !c || !line || !resp_out || resp_cap < 64)
		return 0;

	size_t len = strlen(line);

	if (len == 0)
		return reply_err(resp_out, resp_cap, "bad_json", NULL);
	if (len > CTLD_LINE_MAX)
		return reply_err(resp_out, resp_cap, "line_too_long", NULL);
	if (validate_flat_json(line, len) != 0)
		return reply_err(resp_out, resp_cap, "bad_json", NULL);

	char op[32] = "";
	int op_rc = json_get_str(line, "op", op, sizeof(op), NULL);

	if (op_rc != 1 || !op[0])
		return reply_err(resp_out, resp_cap, "missing_op", NULL);

	/* Constant-time authentication: per-request "token" OR prior authenticated session. */
	char tok[CTLD_TOKEN_MAX + 4];
	size_t tok_len = 0;
	int has_tok = json_get_str(line, "token", tok, sizeof(tok), &tok_len);
	int authed_now = 0;

	if (has_tok < 0) {
		ctld_memzero(tok, sizeof(tok));
		authed_now = 0;
	} else if (has_tok == 1) {
		authed_now = ctld_ct_eq(tok, tok_len, s->token, s->token_len);
		ctld_memzero(tok, sizeof(tok));
	} else if (strcmp(op, "auth") != 0 && c->authed) {
		authed_now = 1;
	}

	if (!authed_now) {
		s->requests_denied++;
		c->auth_fails++;
		if (c->auth_fails >= CTLD_MAX_AUTH_FAILS)
			c->close_after_tx = 1;
		return reply_err(resp_out, resp_cap, "unauthorized", NULL);
	}

	c->auth_fails = 0;
	s->requests_ok++;

	if (strcmp(op, "auth") == 0) {
		c->authed = 1;
		int n = snprintf(resp_out, resp_cap,
				 "{\"ok\":true,\"op\":\"auth\",\"proto\":%d}\n",
				 CTLD_PROTO_VERSION);

		return (n > 0 && (size_t)n < resp_cap) ? (size_t)n : 0;
	}

	if (strcmp(op, "ping") == 0) {
		uint64_t up = (now_ms >= s->start_ms) ? (now_ms - s->start_ms) / 1000ull : 0ull;
		int n = snprintf(resp_out, resp_cap,
				 "{\"ok\":true,\"op\":\"ping\",\"proto\":%d,\"uptime_s\":%llu}\n",
				 CTLD_PROTO_VERSION, (unsigned long long)up);

		return (n > 0 && (size_t)n < resp_cap) ? (size_t)n : 0;
	}

	if (strcmp(op, "status") == 0) {
		int64_t band = -1;
		int brc = json_get_i64(line, "band", &band);

		if (brc < 0 || (brc == 1 && (band < 0 || band > 2)))
			return reply_err(resp_out, resp_cap, "invalid_band", NULL);
		char fields[2048] = "";

		if (!s->backend.status ||
		    s->backend.status(s->backend.ctx, (int)band, fields, sizeof(fields)) != 0)
			return reply_err(resp_out, resp_cap, "status_failed", NULL);
		int n = snprintf(resp_out, resp_cap,
				 "{\"ok\":true,\"op\":\"status\",%s}\n", fields);

		return (n > 0 && (size_t)n < resp_cap) ? (size_t)n : 0;
	}

	if (strcmp(op, "tune") == 0) {
		int64_t band = -1;

		if (json_get_i64(line, "band", &band) != 1 || band < 0 || band > 2)
			return reply_err(resp_out, resp_cap, "invalid_band", NULL);

		uint64_t freq_hz = 0;
		int64_t hz_i = 0;
		double mhz_d = 0.0;
		int r_hz = json_get_i64(line, "freq_hz", &hz_i);
		int r_mhz = json_get_double(line, "freq_mhz", &mhz_d);

		if (r_hz < 0 || r_mhz < 0 || (r_hz == 0 && r_mhz == 0))
			return reply_err(resp_out, resp_cap, "invalid_freq", NULL);
		if (r_hz == 1) {
			if (hz_i <= 0)
				return reply_err(resp_out, resp_cap, "invalid_freq", NULL);
			freq_hz = (uint64_t)hz_i;
		} else {
			if (mhz_d <= 0.0 || mhz_d > 10000.0)
				return reply_err(resp_out, resp_cap, "invalid_freq", NULL);
			freq_hz = (uint64_t)llround(mhz_d * 1e6);
		}
		if (freq_hz < BAND_LO_MIN_HZ[band] || freq_hz > BAND_LO_MAX_HZ[band])
			return reply_err(resp_out, resp_cap, "freq_out_of_range", NULL);

		uint64_t actual = freq_hz;
		int locked = 0;
		char err[192] = "";

		if (!s->backend.tune ||
		    s->backend.tune(s->backend.ctx, (int)band, freq_hz, &actual, &locked, err, sizeof(err)) != 0)
			return reply_err(resp_out, resp_cap, "tune_failed", err);
		int n = snprintf(resp_out, resp_cap,
				 "{\"ok\":true,\"op\":\"tune\",\"band\":%lld,"
				 "\"freq_hz\":%llu,\"freq_mhz\":%.6f,\"locked\":%s}\n",
				 (long long)band, (unsigned long long)actual,
				 (double)actual / 1e6, locked ? "true" : "false");

		return (n > 0 && (size_t)n < resp_cap) ? (size_t)n : 0;
	}

	if (strcmp(op, "gain") == 0) {
		int64_t band = -1, lna = -1, lpf = -1, chain = -1;
		int agc = 0;

		if (json_get_i64(line, "band", &band) != 1 || band < 0 || band > 2)
			return reply_err(resp_out, resp_cap, "invalid_band", NULL);
		int r_agc = json_get_bool(line, "agc", &agc);
		int r_lna = json_get_i64(line, "lna", &lna);
		int r_lpf = json_get_i64(line, "lpf", &lpf);
		int r_ch = json_get_i64(line, "chain", &chain);

		if (r_agc < 0 || r_lna < 0 || r_lpf < 0 || r_ch < 0)
			return reply_err(resp_out, resp_cap, "invalid_gain", NULL);
		if (r_ch == 1 && (chain < 0 || chain >= BAND_CHAINS[band]))
			return reply_err(resp_out, resp_cap, "invalid_chain", NULL);

		if (r_agc == 1 && agc) {
			lna = -1;
			lpf = -1;
		} else if (r_lna == 1 && lna == -1 && (r_lpf == 0 || lpf == -1)) {
			agc = 1;
			lpf = -1;
		} else {
			if (r_lna != 1 || r_lpf != 1 || lna < 0 || lna > 4 || lpf < 0 || lpf > 9)
				return reply_err(resp_out, resp_cap, "invalid_gain", NULL);
			agc = 0;
		}

		char err[192] = "";

		if (!s->backend.gain ||
		    s->backend.gain(s->backend.ctx, (int)band, agc, (int)lna, (int)lpf,
				    (int)chain, err, sizeof(err)) != 0)
			return reply_err(resp_out, resp_cap, "gain_failed", err);
		int n;

		if (agc) {
			n = snprintf(resp_out, resp_cap,
				     "{\"ok\":true,\"op\":\"gain\",\"band\":%lld,\"agc\":true}\n",
				     (long long)band);
		} else if (r_ch == 1) {
			n = snprintf(resp_out, resp_cap,
				     "{\"ok\":true,\"op\":\"gain\",\"band\":%lld,\"agc\":false,"
				     "\"lna\":%lld,\"lpf\":%lld,\"chain\":%lld}\n",
				     (long long)band, (long long)lna, (long long)lpf, (long long)chain);
		} else {
			n = snprintf(resp_out, resp_cap,
				     "{\"ok\":true,\"op\":\"gain\",\"band\":%lld,\"agc\":false,"
				     "\"lna\":%lld,\"lpf\":%lld}\n",
				     (long long)band, (long long)lna, (long long)lpf);
		}
		return (n > 0 && (size_t)n < resp_cap) ? (size_t)n : 0;
	}

	if (strcmp(op, "filter") == 0) {
		int64_t band = -1, mhz = -1;

		if (json_get_i64(line, "band", &band) != 1 || band < 0 || band > 2)
			return reply_err(resp_out, resp_cap, "invalid_band", NULL);
		if (json_get_i64(line, "mhz", &mhz) != 1 ||
		    (mhz != 20 && mhz != 40 && mhz != 80 && mhz != 160 && mhz != 320))
			return reply_err(resp_out, resp_cap, "invalid_filter", NULL);
		char err[192] = "";

		if (!s->backend.filter ||
		    s->backend.filter(s->backend.ctx, (int)band, (int)mhz, err, sizeof(err)) != 0)
			return reply_err(resp_out, resp_cap, "filter_failed", err);
		int n = snprintf(resp_out, resp_cap,
				 "{\"ok\":true,\"op\":\"filter\",\"band\":%lld,\"mhz\":%lld}\n",
				 (long long)band, (long long)mhz);

		return (n > 0 && (size_t)n < resp_cap) ? (size_t)n : 0;
	}

	if (strcmp(op, "rate") == 0) {
		int64_t band = -1, msps = -1;

		if (json_get_i64(line, "band", &band) != 1 || band < 0 || band > 2)
			return reply_err(resp_out, resp_cap, "invalid_band", NULL);
		if (json_get_i64(line, "msps", &msps) != 1)
			return reply_err(resp_out, resp_cap, "invalid_rate", NULL);
		int bw = -1;

		if (msps == 40)
			bw = 0;
		else if (msps == 80)
			bw = 1;
		else if (msps == 160)
			bw = 2;
		else if (msps == 320)
			bw = 3;
		else
			return reply_err(resp_out, resp_cap, "invalid_rate", NULL);

		char err[192] = "";

		if (!s->backend.rate ||
		    s->backend.rate(s->backend.ctx, (int)band, (int)msps, bw, err, sizeof(err)) != 0)
			return reply_err(resp_out, resp_cap, "rate_failed", err);
		int n = snprintf(resp_out, resp_cap,
				 "{\"ok\":true,\"op\":\"rate\",\"band\":%lld,\"msps\":%lld,\"bw\":%d}\n",
				 (long long)band, (long long)msps, bw);

		return (n > 0 && (size_t)n < resp_cap) ? (size_t)n : 0;
	}

	return reply_err(resp_out, resp_cap, "unknown_op", NULL);
}

/* ---- Socket lifecycle & non-blocking poll() loop --------------------------------------------- */

static void reset_clients(struct ctld_server *s)
{
	for (int i = 0; i < CTLD_MAX_CLIENTS; i++) {
		memset(&s->clients[i], 0, sizeof(s->clients[i]));
		s->clients[i].fd = -1;
	}
}

static void close_client(struct ctld_client *c)
{
	if (c->fd >= 0) {
		if (c->close_after_tx) {
			/* Drain bounded residual RX bytes so close() sends clean FIN instead of RST
			 * (preserving the final error JSON line for clients sending oversized lines). */
			char trash[512];

			for (int k = 0; k < 16; k++) {
				if (recv(c->fd, trash, sizeof(trash), MSG_DONTWAIT) <= 0)
					break;
			}
			(void)shutdown(c->fd, SHUT_WR);
		}
		close(c->fd);
		c->fd = -1;
	}
	ctld_memzero(c->rx, sizeof(c->rx));
	c->authed = 0;
	c->auth_fails = 0;
	c->close_after_tx = 0;
	c->rx_len = 0;
	c->tx_len = 0;
	c->tx_sent = 0;
}

static void write_port_file(const char *path, int port)
{
	if (!path || !*path || port <= 0)
		return;
	char tmp[PATH_MAX];
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);

	if (n < 0 || (size_t)n >= sizeof(tmp))
		return;
	FILE *f = fopen(tmp, "wb");

	if (!f)
		return;
	fprintf(f, "%d\n", port);
	if (fclose(f) == 0)
		(void)rename(tmp, path);
	else
		unlink(tmp);
}

int ctld_init_mem(struct ctld_server *s, const char *token, const struct ctld_backend *backend,
		  uint64_t now_ms)
{
	if (!s || !token)
		return -1;
	size_t len = strlen(token);

	if (len < CTLD_TOKEN_MIN || len > CTLD_TOKEN_MAX)
		return -1;
	memset(s, 0, sizeof(*s));
	s->listen_fd = -1;
	reset_clients(s);
	memcpy(s->token, token, len + 1);
	s->token_len = len;
	s->start_ms = now_ms;
	s->enabled = 1;
	init_dry_state(&s->dry);
	if (backend) {
		s->backend = *backend;
	} else {
		s->dry_run = 1;
		s->backend.status = dry_backend_status;
		s->backend.tune = dry_backend_tune;
		s->backend.gain = dry_backend_gain;
		s->backend.filter = dry_backend_filter;
		s->backend.rate = dry_backend_rate;
		s->backend.ctx = s;
	}
	return 0;
}

int ctld_init(struct ctld_server *s, const struct ctld_cfg *cfg, uint64_t now_ms)
{
	if (!s || !cfg)
		return -1;
	memset(s, 0, sizeof(*s));
	s->listen_fd = -1;
	reset_clients(s);
	s->start_ms = now_ms;
	s->state_file = cfg->state_file;
	s->device_path = cfg->device_path ? cfg->device_path : "/dev/w1700k-sdr";
	s->port_file = cfg->port_file;
	s->dry_run = cfg->dry_run ? 1 : 0;
	init_dry_state(&s->dry);

	/* Opt-in security invariant: load token strictly before creating/binding any socket. */
	int got_token = 0;

	if (cfg->token_path && cfg->token_path[0]) {
		got_token = (ctld_load_token(cfg->token_path, s->token, sizeof(s->token), &s->token_len) == 0);
	} else {
		static const char *const defaults[2] = {
			"/etc/w1700k/ctl.token",
			"/run/w1700k-ctl.token",
		};
		for (int i = 0; i < 2; i++) {
			if (ctld_load_token(defaults[i], s->token, sizeof(s->token), &s->token_len) == 0) {
				got_token = 1;
				break;
			}
		}
	}
	if (!got_token) {
		/* Cleanly disabled: port 7703 is NOT bound or listening. */
		s->enabled = 0;
		return 0;
	}

	if (s->dry_run) {
		s->backend.status = dry_backend_status;
		s->backend.tune = dry_backend_tune;
		s->backend.gain = dry_backend_gain;
		s->backend.filter = dry_backend_filter;
		s->backend.rate = dry_backend_rate;
		s->backend.ctx = s;
	} else {
		s->backend.status = hw_backend_status;
		s->backend.tune = hw_backend_tune;
		s->backend.gain = hw_backend_gain;
		s->backend.filter = hw_backend_filter;
		s->backend.rate = hw_backend_rate;
		s->backend.ctx = s;
	}

	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)(cfg->port >= 0 ? cfg->port : CTLD_DEFAULT_PORT));
	const char *addr_s = (cfg->listen && cfg->listen[0]) ? cfg->listen : "0.0.0.0";

	if (inet_pton(AF_INET, addr_s, &sa.sin_addr) != 1) {
		ctld_memzero(s->token, sizeof(s->token));
		s->token_len = 0;
		return -1;
	}

	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		ctld_memzero(s->token, sizeof(s->token));
		s->token_len = 0;
		return -1;
	}
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(fd, 8) < 0) {
		fprintf(stderr, "w1700k-hubd: ctld: bind/listen on %s:%d failed: %s\n",
			addr_s, cfg->port, strerror(errno));
		close(fd);
		ctld_memzero(s->token, sizeof(s->token));
		s->token_len = 0;
		return -1;
	}
	socklen_t slen = sizeof(sa);

	if (getsockname(fd, (struct sockaddr *)&sa, &slen) == 0)
		s->bound_port = ntohs(sa.sin_port);
	else
		s->bound_port = cfg->port;
	s->listen_fd = fd;
	s->enabled = 1;
	if (s->port_file)
		write_port_file(s->port_file, s->bound_port);
	return 0;
}

static void flush_client_tx(struct ctld_client *c, uint64_t now_ms)
{
	while (c->fd >= 0 && c->tx_sent < c->tx_len) {
		ssize_t w = send(c->fd, c->tx + c->tx_sent, c->tx_len - c->tx_sent, MSG_NOSIGNAL);

		if (w > 0) {
			c->tx_sent += (size_t)w;
			c->last_io_ms = now_ms;
		} else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			break;
		} else {
			close_client(c);
			return;
		}
	}
	if (c->fd >= 0 && c->tx_sent >= c->tx_len) {
		c->tx_len = 0;
		c->tx_sent = 0;
		if (c->close_after_tx)
			close_client(c);
	}
}

int ctld_fill_pollfds(struct ctld_server *s, struct pollfd *fds, int max_fds, uint64_t now_ms)
{
	if (!s || !s->enabled || s->listen_fd < 0 || !fds || max_fds <= 0)
		return 0;
	int n = 0;

	fds[n++] = (struct pollfd){ .fd = s->listen_fd, .events = POLLIN };
	for (int i = 0; i < CTLD_MAX_CLIENTS && n < max_fds; i++) {
		struct ctld_client *c = &s->clients[i];

		if (c->fd < 0)
			continue;
		if (now_ms >= c->last_io_ms + CTLD_IDLE_TIMEOUT_MS) {
			close_client(c);
			continue;
		}
		if (c->tx_sent < c->tx_len) {
			fds[n++] = (struct pollfd){ .fd = c->fd, .events = POLLOUT };
		} else if (c->close_after_tx) {
			close_client(c);
		} else {
			fds[n++] = (struct pollfd){ .fd = c->fd, .events = POLLIN };
		}
	}
	return n;
}

static void accept_ctld_clients(struct ctld_server *s, uint64_t now_ms)
{
	for (;;) {
		int cfd = accept4(s->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

		if (cfd < 0)
			break;
		int slot = -1;

		for (int i = 0; i < CTLD_MAX_CLIENTS; i++) {
			if (s->clients[i].fd < 0) {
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
		struct ctld_client *c = &s->clients[slot];

		memset(c, 0, sizeof(*c));
		c->fd = cfd;
		c->last_io_ms = now_ms;
	}
}

static void drain_client_lines(struct ctld_server *s, struct ctld_client *c, uint64_t now_ms)
{
	for (int iter = 0; iter < 8 && c->fd >= 0 && c->tx_len == 0; iter++) {
		char *nl = memchr(c->rx, '\n', c->rx_len);

		if (!nl) {
			if (c->rx_len > CTLD_LINE_MAX) {
				c->tx_len = reply_err(c->tx, sizeof(c->tx), "line_too_long", NULL);
				c->tx_sent = 0;
				c->close_after_tx = 1;
				c->rx_len = 0;
				flush_client_tx(c, now_ms);
			}
			break;
		}
		size_t linelen = (size_t)(nl - c->rx);
		size_t consume = linelen + 1;

		if (linelen > CTLD_LINE_MAX) {
			c->tx_len = reply_err(c->tx, sizeof(c->tx), "line_too_long", NULL);
			c->tx_sent = 0;
			c->close_after_tx = 1;
			c->rx_len = 0;
			flush_client_tx(c, now_ms);
			break;
		}
		if (memchr(c->rx, '\0', linelen) != NULL) {
			c->tx_len = reply_err(c->tx, sizeof(c->tx), "bad_json", NULL);
			c->tx_sent = 0;
		} else {
			*nl = '\0';
			if (linelen > 0 && c->rx[linelen - 1] == '\r')
				c->rx[--linelen] = '\0';

			c->tx_len = ctld_process_line(s, c, c->rx, now_ms, c->tx, sizeof(c->tx));
			c->tx_sent = 0;
		}
		/* Wipe processed line (may contain bearer token) and shift remaining bytes down. */
		size_t rem = c->rx_len - consume;

		if (rem > 0)
			memmove(c->rx, c->rx + consume, rem);
		ctld_memzero(c->rx + rem, consume);
		c->rx_len = rem;
		flush_client_tx(c, now_ms);
	}
}

void ctld_step(struct ctld_server *s, uint64_t now_ms)
{
	if (!s || !s->enabled || s->listen_fd < 0)
		return;
	accept_ctld_clients(s, now_ms);
	for (int i = 0; i < CTLD_MAX_CLIENTS; i++) {
		struct ctld_client *c = &s->clients[i];

		if (c->fd < 0)
			continue;
		if (now_ms >= c->last_io_ms + CTLD_IDLE_TIMEOUT_MS) {
			close_client(c);
			continue;
		}
		if (c->tx_sent < c->tx_len) {
			flush_client_tx(c, now_ms);
			if (c->fd < 0 || c->tx_sent < c->tx_len)
				continue;
		}
		/* Read available bytes while TX buffer is free */
		if (c->rx_len < CTLD_LINE_MAX + 1) {
			ssize_t r = recv(c->fd, c->rx + c->rx_len,
					 (CTLD_LINE_MAX + 1) - c->rx_len, 0);

			if (r > 0) {
				c->rx_len += (size_t)r;
				c->last_io_ms = now_ms;
			} else if (r == 0) {
				close_client(c);
				continue;
			} else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
				close_client(c);
				continue;
			}
		}
		if (c->rx_len > 0)
			drain_client_lines(s, c, now_ms);
	}
}

void ctld_cleanup(struct ctld_server *s)
{
	if (!s)
		return;
	for (int i = 0; i < CTLD_MAX_CLIENTS; i++)
		close_client(&s->clients[i]);
	if (s->listen_fd >= 0) {
		close(s->listen_fd);
		s->listen_fd = -1;
	}
	if (s->port_file && s->enabled)
		unlink(s->port_file);
	ctld_memzero(s->token, sizeof(s->token));
	s->token_len = 0;
	s->enabled = 0;
}
