// SPDX-License-Identifier: MIT
/*
 * w1700k-specd [--device DEV] [--listen ADDRESS] [--port N]
 *              [--bands 2g4|5g|6g|all|MASK] [--perf 1..7]
 *              [--rate 0|1..60] [--avg 1|2|4]
 *              [--gain agc|LNA,LPF] [--load COMMAND] [--eeprom FILE]
 *              [--status FILE] [--state FILE] [--demo]
 *
 * On-unit multi-band spectrum analyzer & waterfall service with 7 performance
 * profiles (1 = Eco low-CPU default .. 7 = Max 2048-pt FFT, 1200 bins, uncapped
 * sweep rate, 4-core parallel FFT workers). Sleeps at ~0% CPU with 0 viewers.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "audio_demod.h"
#include "hw/mt7996/probe_page.h"
#include "micmon.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "spectrum.h"
#include "w1700k_sdr.h"

struct options {
	const char *device;
	const char *listen;
	const char *load;
	const char *eeprom;
	const char *status_path;
	const char *state_path;
	int port;
	int demo;
	struct spec_config cfg;
};

struct device {
	int fd;
	int has_mem;
};

struct pipe_ctx;

struct app_state {
	struct options o;
	struct device dev;
	struct radio_io io;
	struct spec_capture cap;
	struct spec_dsp *dsp;
	struct spec_http *http;
	struct pipe_ctx *pipe;
	pthread_mutex_t lock;
	pthread_t sweep_thr;
	int sweep_started;
	struct spec_config cfg;
	int gain_dirty;
	struct spec_stats stats;
	struct spec_frame last_frame[SPEC_NUM_BANDS];
	int have_frame[SPEC_NUM_BANDS];
	uint64_t frame_seq;
	uint64_t last_emit_ms;
	char state_str[32];
	char error_str[256];

	/* Narrowband waterfall audio demodulator (T2-03) */
	struct audio_demod *audio;
	pthread_mutex_t audio_lock;
	_Atomic int audio_enabled_flag;
	int audio_enabled;
	int audio_band;
	double audio_freq_mhz;
	double audio_offset_hz;
	struct audio_params audio_p;
	uint64_t audio_frames_out;
	uint64_t audio_last_tick_ms;

	/* 2.4 & 5.8 GHz Wireless Audio / Lavalier RF Coordinator (T2-20) */
	struct micmon *micmon;
};

static volatile sig_atomic_t g_stop;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-specd: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static uint64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static uint64_t wall_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static void write_file_atomic(const char *path, const char *text)
{
	char tmp[PATH_MAX];
	FILE *f;

	if (!path || !*path)
		return;
	if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid()) >= (int)sizeof(tmp))
		return;
	f = fopen(tmp, "w");
	if (!f)
		return;
	int werr = (fputs(text, f) == EOF) || ferror(f);
	int cerr = fclose(f);

	if (!werr && cerr == 0)
		rename(tmp, path);
	else
		unlink(tmp);
}

/* ---- Device I/O (W1700K_SDR_CTL only; zero WFDMA / STREAM_RX) -------------------------------- */

static int dev_ctl(void *ctx, const uint32_t *addr, const uint32_t *val, int n, uint32_t read_addr,
		   uint32_t *read, int n_read)
{
	struct device *d = ctx;
	struct w1700k_sdr_ctl c = {
		.count = (uint32_t)n,
		.read_count = (uint32_t)n_read,
		.read_address = read_addr,
		.timeout_ms = 2000,
	};

	for (int i = 0; i < n; i++) {
		c.address[i] = addr[i];
		c.value[i] = val[i];
	}
	if (ioctl(d->fd, W1700K_SDR_CTL, &c) < 0) {
		int err = errno;
		return err ? -err : -EIO;
	}
	for (int i = 0; i < n_read; i++)
		read[i] = c.read[i];
	return 0;
}

static int dev_mem_read(void *ctx, uint32_t addr, uint32_t *out, uint32_t n_words)
{
	struct device *d = ctx;
	struct w1700k_sdr_mem_read req = {
		.address = addr,
		.length = n_words * 4u,
		.data = (uint64_t)(uintptr_t)out,
	};

	if (ioctl(d->fd, W1700K_SDR_READ_MEM, &req) < 0) {
		int err = errno;
		return err ? -err : -EIO;
	}
	return 0;
}

static void dev_nap(void *ctx, int ms)
{
	(void)ctx;
	usleep((useconds_t)ms * 1000u);
}

static int dev_open(struct device *d, const char *path)
{
	struct w1700k_sdr_info info = { 0 };

	d->fd = open(path, O_RDWR | O_CLOEXEC);
	d->has_mem = 0;
	if (d->fd < 0 || ioctl(d->fd, W1700K_SDR_GET_INFO, &info) < 0) {
		say("%s: %s", path, strerror(errno));
		if (d->fd >= 0) {
			close(d->fd);
			d->fd = -1;
		}
		return -1;
	}
	if (info.abi_version != W1700K_SDR_ABI_VERSION || !(info.capabilities & W1700K_SDR_CAP_CTL)) {
		say("%s: driver ABI %u / caps %#x incompatible", path, info.abi_version, info.capabilities);
		close(d->fd);
		d->fd = -1;
		return -1;
	}
	d->has_mem = (info.capabilities & W1700K_SDR_CAP_MEM) != 0;
	return 0;
}

static int run_load_cmd(const char *cmd)
{
	if (!cmd || !*cmd)
		return 0;
	int st = system(cmd);

	if (st < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		say("load command failed (%s)", cmd);
		return -1;
	}
	return 0;
}

static int read_eeprom(const char *path, uint8_t buf[RADIO_EEPROM_BYTES])
{
	FILE *f = fopen(path, "rb");

	if (!f) {
		say("%s: %s", path, strerror(errno));
		return -1;
	}
	size_t got = fread(buf, 1, RADIO_EEPROM_BYTES, f);

	fclose(f);
	if (got != RADIO_EEPROM_BYTES) {
		say("%s: short EEPROM (%zu / %u bytes)", path, got, RADIO_EEPROM_BYTES);
		return -1;
	}
	return 0;
}

static int bring_up_all_bands(struct app_state *app)
{
	uint8_t eeprom[RADIO_EEPROM_BYTES];
	struct radio_err err = { "" };
	const struct spec_band_plan *p0 = spec_band_plan(0);
	struct radio_plan plan = {
		.lo_hz = p0->steps[0].lo_hz,
		.bw = p0->bw_class,
		.filter_mhz = p0->filter_mhz,
		.lna = app->cfg.gain.agc ? -1 : app->cfg.gain.lna,
		.lpf = app->cfg.gain.agc ? 0 : app->cfg.gain.lpf,
	};

	if (run_load_cmd(app->o.load) < 0)
		return -1;
	if (!app->o.eeprom || read_eeprom(app->o.eeprom, eeprom) < 0)
		return -1;
	/* radio_bring_up configures Band 1 @ 320 Msps (5250 MHz), Band 2 @ 320 Msps (6105 MHz),
	 * and Band 0 @ plan (160 Msps, 2448 MHz), then locks synthesizers and selects Band 0. */
	if (radio_bring_up(&app->io, &plan, eeprom, &err) < 0) {
		say("radio bring-up failed: %s", err.text);
		pthread_mutex_lock(&app->lock);
		snprintf(app->error_str, sizeof(app->error_str), "%s", err.text);
		pthread_mutex_unlock(&app->lock);
		return -1;
	}
	app->cap.cur_band = 0;
	app->cap.cur_lo[0] = p0->steps[0].lo_hz;
	app->cap.cur_lo[1] = 5250000000ull;
	app->cap.cur_lo[2] = 6105000000ull;
	char gerr[128] = "";

	if (spec_capture_set_gain(&app->cap, app->cfg.gain, gerr, sizeof(gerr)) < 0)
		say("initial gain warning: %s", gerr);
	return 0;
}

/* ---- Status / State JSON & Control API ------------------------------------------------------- */

static int build_status_json(void *ctx, char *buf, size_t cap)
{
	struct app_state *app = ctx;
	int viewers = spec_http_client_count(app->http);

	pthread_mutex_lock(&app->lock);
	struct spec_config cfg = app->cfg;
	struct spec_stats st = app->stats;
	char state_str[32], err_str[256];

	snprintf(state_str, sizeof(state_str), "%s", app->state_str);
	snprintf(err_str, sizeof(err_str), "%s", app->error_str);
	int have[SPEC_NUM_BANDS];
	struct spec_frame lf[SPEC_NUM_BANDS];

	for (uint32_t b = 0; b < SPEC_NUM_BANDS; b++) {
		have[b] = app->have_frame[b];
		if (have[b])
			lf[b] = app->last_frame[b];
	}
	pthread_mutex_unlock(&app->lock);

	char gain_s[24];

	if (cfg.gain.agc)
		snprintf(gain_s, sizeof(gain_s), "agc");
	else
		snprintf(gain_s, sizeof(gain_s), "%d,%d", cfg.gain.lna, cfg.gain.lpf);

	char err_esc[256];
	size_t eo = 0;

	for (size_t ei = 0; err_str[ei] && eo + 2 < sizeof(err_esc); ei++) {
		unsigned char ch = (unsigned char)err_str[ei];

		if (ch == '"' || ch == '\\') {
			err_esc[eo++] = '\\';
			err_esc[eo++] = (char)ch;
		} else if (ch >= 0x20) {
			err_esc[eo++] = (char)ch;
		} else {
			err_esc[eo++] = ' ';
		}
	}
	err_esc[eo] = '\0';

	const struct spec_perf_profile *prof = spec_perf_profile(cfg.perf);

	int pos = snprintf(buf, cap,
			   "{\"state\":\"%s\",\"demo\":%s,\"error\":\"%s\",\"viewers\":%d,"
			   "\"config\":{\"bands_mask\":%u,\"perf\":%d,\"perf_name\":\"%s\","
			   "\"fft_n\":%u,\"overlap\":%s,\"workers\":%u,"
			   "\"rate_hz\":%d,\"avg_blocks\":%d,"
			   "\"paused\":%s,\"gain\":\"%s\",\"agc\":%s,\"lna\":%d,\"lpf\":%d},"
			   "\"stats\":{\"sweeps_total\":%llu,\"capture_errors\":%llu,\"retunes\":%llu,"
			   "\"last_sweep_ms\":%.2f,\"avg_sweep_ms\":%.2f,\"fps\":%.1f},\"bands\":[",
			   state_str, app->o.demo ? "true" : "false", err_esc, viewers,
			   cfg.bands_mask, prof->level, prof->name,
			   prof->fft_n, prof->overlap ? "true" : "false", prof->workers,
			   cfg.rate_hz, cfg.avg_blocks,
			   cfg.paused ? "true" : "false", gain_s,
			   cfg.gain.agc ? "true" : "false", cfg.gain.lna, cfg.gain.lpf,
			   (unsigned long long)st.sweeps_total,
			   (unsigned long long)st.capture_errors,
			   (unsigned long long)st.retunes,
			   st.last_sweep_ms, st.avg_sweep_ms, st.fps);

	if (pos < 0 || (size_t)pos >= cap)
		return -1;
	for (uint32_t b = 0; b < SPEC_NUM_BANDS; b++) {
		const struct spec_band_plan *pl = spec_band_plan(b);
		uint32_t bins = spec_band_out_bins(b, cfg.perf);
		int en = (cfg.bands_mask & (1u << b)) != 0;
		int n = snprintf(buf + pos, cap - (size_t)pos,
				 "%s{\"band\":%u,\"id\":\"%s\",\"name\":\"%s\",\"enabled\":%s,"
				 "\"start_mhz\":%.1f,\"stop_mhz\":%.1f,\"bins\":%u,\"steps\":%u,"
				 "\"sweeps\":%llu,\"peak_db\":%.1f,\"floor_db\":%.1f,\"occ_pct\":%.1f,\"sweep_ms\":%.1f}",
				 b ? "," : "", b, pl->id, pl->name, en ? "true" : "false",
				 pl->start_mhz, pl->stop_mhz, bins, pl->n_steps,
				 (unsigned long long)st.sweeps_band[b],
				 have[b] ? (double)lf[b].peak_db : (double)SPEC_MIN_DB,
				 have[b] ? (double)lf[b].floor_db : (double)SPEC_MIN_DB,
				 have[b] ? (double)lf[b].occ_pct : 0.0,
				 have[b] ? (double)lf[b].sweep_ms : 0.0);

		if (n < 0 || (size_t)(pos + n) >= cap)
			return -1;
		pos += n;
	}
	int tail = snprintf(buf + pos, cap - (size_t)pos, "]}\n");

	if (tail < 0 || (size_t)(pos + tail) >= cap)
		return -1;
	return pos + tail;
}

static void write_status_and_state(struct app_state *app)
{
	if (app->o.status_path) {
		char buf[4096];
		int n = build_status_json(app, buf, sizeof(buf));

		if (n > 0)
			write_file_atomic(app->o.status_path, buf);
	}
	if (app->o.state_path && app->o.state_path[0] && !app->o.demo) {
		char sbuf[512];
		uint32_t bands_mask;

		pthread_mutex_lock(&app->lock);
		bands_mask = app->cfg.bands_mask;
		pthread_mutex_unlock(&app->lock);
		snprintf(sbuf, sizeof(sbuf),
			 "{\"session\":\"spectrum\",\"owner\":\"w1700k-spectrum\",\"pid\":%ld,"
			 "\"port\":%d,\"bands_mask\":%u}\n",
			 (long)getpid(), spec_http_bound_port(app->http), bands_mask);
		write_file_atomic(app->o.state_path, sbuf);
	}
}

/* Simple JSON field extractors (zero dependencies). */
static int json_get_int(const char *s, const char *key, int *out)
{
	char pat[64];

	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(s, pat);

	if (!p)
		return 0;
	p += strlen(pat);
	while (*p && (*p == ' ' || *p == '\t' || *p == ':'))
		p++;
	char *end = NULL;
	long v = strtol(p, &end, 10);

	if (end == p)
		return 0;
	*out = (int)v;
	return 1;
}

static int json_get_bool(const char *s, const char *key, int *out)
{
	char pat[64];

	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(s, pat);

	if (!p)
		return 0;
	p += strlen(pat);
	while (*p && (*p == ' ' || *p == '\t' || *p == ':'))
		p++;
	if (!strncmp(p, "true", 4)) {
		*out = 1;
		return 1;
	}
	if (!strncmp(p, "false", 5)) {
		*out = 0;
		return 1;
	}
	return 0;
}

static int json_get_str(const char *s, const char *key, char *out, size_t cap)
{
	char pat[64];

	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(s, pat);

	if (!p)
		return 0;
	p += strlen(pat);
	while (*p && (*p == ' ' || *p == '\t' || *p == ':'))
		p++;
	if (*p != '"')
		return 0;
	p++;
	size_t i = 0;

	while (*p && *p != '"' && i + 1 < cap)
		out[i++] = *p++;
	out[i] = '\0';
	return 1;
}

static int parse_gain_str(const char *s, struct spec_gain *out)
{
	if (!strcmp(s, "agc") || !strcmp(s, "auto")) {
		out->agc = 1;
		out->lna = 4;
		out->lpf = 9;
		return 0;
	}
	int lna = -1, lpf = -1, used = 0;

	if (sscanf(s, "%d,%d%n", &lna, &lpf, &used) == 2 && s[used] == '\0' &&
	    lna >= 0 && lna <= 4 && lpf >= 0 && lpf <= 9) {
		out->agc = 0;
		out->lna = lna;
		out->lpf = lpf;
		return 0;
	}
	return -1;
}

static int on_control(void *ctx, const char *body, char *resp, size_t resp_cap)
{
	struct app_state *app = ctx;
	int val;
	char str[32];

	pthread_mutex_lock(&app->lock);
	struct spec_config nc = app->cfg;
	int gain_dirty = 0;

	if (json_get_int(body, "bands_mask", &val)) {
		if (val < 1 || val > (int)SPEC_BAND_MASK_ALL) {
			pthread_mutex_unlock(&app->lock);
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"bands_mask must be 1..7\"}\n");
			return -1;
		}
		nc.bands_mask = (uint32_t)val;
	}
	if (json_get_int(body, "perf", &val)) {
		if (val < SPEC_PERF_MIN || val > SPEC_PERF_MAX) {
			pthread_mutex_unlock(&app->lock);
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"perf must be 1..7\"}\n");
			return -1;
		}
		const struct spec_perf_profile *prof = spec_perf_profile(val);

		nc.perf = prof->level;
		nc.rate_hz = prof->default_rate_hz;
		nc.avg_blocks = prof->default_avg;
	}
	if (json_get_int(body, "rate_hz", &val)) {
		if (val < 0 || val > 60) {
			pthread_mutex_unlock(&app->lock);
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"rate_hz must be 0 (max) or 1..60\"}\n");
			return -1;
		}
		nc.rate_hz = val;
	}
	if (json_get_int(body, "avg_blocks", &val)) {
		if (val != 1 && val != 2 && val != 4) {
			pthread_mutex_unlock(&app->lock);
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"avg_blocks must be 1, 2, or 4\"}\n");
			return -1;
		}
		nc.avg_blocks = val;
	}
	if (json_get_bool(body, "paused", &val))
		nc.paused = val;
	if (json_get_str(body, "gain", str, sizeof(str))) {
		struct spec_gain ng;

		if (parse_gain_str(str, &ng) < 0) {
			pthread_mutex_unlock(&app->lock);
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"gain must be agc or LNA,LPF (0..4,0..9)\"}\n");
			return -1;
		}
		nc.gain = ng;
		gain_dirty = 1;
	}
	app->cfg = nc;
	if (gain_dirty)
		app->gain_dirty = 1;
	pthread_mutex_unlock(&app->lock);

	const struct spec_perf_profile *prof = spec_perf_profile(nc.perf);

	snprintf(resp, resp_cap,
		 "{\"ok\":true,\"bands_mask\":%u,\"perf\":%d,\"perf_name\":\"%s\","
		 "\"fft_n\":%u,\"rate_hz\":%d,\"avg_blocks\":%d,\"paused\":%s}\n",
		 nc.bands_mask, prof->level, prof->name, prof->fft_n,
		 nc.rate_hz, nc.avg_blocks, nc.paused ? "true" : "false");
	return 0;
}

/* ---- Audio Demodulator API (/api/audio, /api/audio/pcm) & Strict JSON Helpers ---------------- */

static int is_audio_active(const struct app_state *app)
{
	if (!app || !app->audio || !app->http)
		return 0;
	return atomic_load_explicit(&app->audio_enabled_flag, memory_order_relaxed) != 0 &&
	       spec_http_audio_client_count(app->http) > 0;
}

static int compute_audio_step_offset(int band, double freq_mhz, double *out_offset_hz, double *out_fs_hz)
{
	const struct spec_band_plan *pl = spec_band_plan((uint32_t)band);

	if (!pl)
		return -1;
	for (uint32_t s = 0; s < pl->n_steps; s++) {
		const struct spec_step *st = &pl->steps[s];

		if (freq_mhz >= st->use_start_mhz && freq_mhz <= st->use_stop_mhz) {
			*out_offset_hz = freq_mhz * 1e6 - (double)st->lo_hz;
			*out_fs_hz = pl->fs_hz;
			return 0;
		}
	}
	/* Fallback to nearest step center inside band */
	const struct spec_step *best = &pl->steps[0];
	double best_d = fabs(freq_mhz * 1e6 - (double)best->lo_hz);

	for (uint32_t s = 1; s < pl->n_steps; s++) {
		double d = fabs(freq_mhz * 1e6 - (double)pl->steps[s].lo_hz);

		if (d < best_d) {
			best_d = d;
			best = &pl->steps[s];
		}
	}
	*out_offset_hz = freq_mhz * 1e6 - (double)best->lo_hz;
	*out_fs_hz = pl->fs_hz;
	return 0;
}

/* Find top-level JSON value pointer for key; returns NULL if absent. */
static const char *json_find_top_val(const char *body, const char *key)
{
	if (!body || !key)
		return NULL;
	size_t klen = strlen(key);
	const char *p = body;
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
			const char *start = p + 1;
			const char *q = start;

			while (*q && *q != '"') {
				if (*q == '\\' && q[1])
					q += 2;
				else
					q++;
			}
			size_t slen = (size_t)(q - start);
			const char *after = (*q == '"') ? (q + 1) : q;

			if (depth == 1 && slen == klen && memcmp(start, key, klen) == 0) {
				while (*after == ' ' || *after == '\t' || *after == '\r' || *after == '\n')
					after++;
				if (*after == ':') {
					after++;
					while (*after == ' ' || *after == '\t' || *after == '\r' || *after == '\n')
						after++;
					return after;
				}
			}
			p = after;
			continue;
		}
		p++;
	}
	return NULL;
}

static int json_delim_ok(char c)
{
	return c == '\0' || c == ',' || c == '}' || c == ']' ||
	       c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int json_parse_bool_val(const char *v, int *out)
{
	if (!v)
		return -1;
	if (!strncmp(v, "true", 4) && json_delim_ok(v[4])) {
		*out = 1;
		return 0;
	}
	if (!strncmp(v, "false", 5) && json_delim_ok(v[5])) {
		*out = 0;
		return 0;
	}
	return -1;
}

static int json_parse_double_val(const char *v, double *out)
{
	if (!v)
		return -1;
	if (!((*v >= '0' && *v <= '9') || *v == '-'))
		return -1;
	char *end = NULL;
	double x = strtod(v, &end);

	if (end == v || !json_delim_ok(*end) || !isfinite(x))
		return -1;
	*out = x;
	return 0;
}

static int json_parse_int_val(const char *v, int *out)
{
	if (!v)
		return -1;
	if (!((*v >= '0' && *v <= '9') || *v == '-'))
		return -1;
	char *end = NULL;
	long x = strtol(v, &end, 10);

	if (end == v || !json_delim_ok(*end) || x < INT_MIN || x > INT_MAX)
		return -1;
	*out = (int)x;
	return 0;
}

static int json_parse_str_val(const char *v, char *out, size_t cap)
{
	if (!v || *v != '"' || cap == 0u)
		return -1;
	v++;
	size_t i = 0;

	while (*v && *v != '"') {
		if (*v == '\\') {
			if (!v[1])
				return -1;
			v++;
		}
		if (i + 1u >= cap)
			return -1;
		out[i++] = *v++;
	}
	if (*v != '"')
		return -1;
	out[i] = '\0';
	return 0;
}

static int format_audio_json(struct app_state *app, int include_ok, char *buf, size_t cap)
{
	struct audio_telemetry tel;
	int enabled, band;
	double freq_mhz, offset_hz;
	struct audio_params ap;
	uint64_t frames_out;

	pthread_mutex_lock(&app->audio_lock);
	enabled = app->audio_enabled;
	band = app->audio_band;
	freq_mhz = app->audio_freq_mhz;
	offset_hz = app->audio_offset_hz;
	ap = app->audio_p;
	frames_out = app->audio_frames_out;
	audio_demod_telemetry(app->audio, &tel);
	pthread_mutex_unlock(&app->audio_lock);

	int clients = spec_http_audio_client_count(app->http);
	uint64_t drops = spec_http_audio_drops(app->http);
	int n = snprintf(buf, cap,
			 "{%s\"enabled\":%s,\"band\":%d,\"freq_mhz\":%.4f,\"offset_hz\":%.1f,"
			 "\"mode\":\"%s\",\"bw_hz\":%.0f,\"squelch_db\":%.1f,\"squelch_open\":%s,"
			 "\"rssi_db\":%.1f,\"agc\":%s,\"deemph_us\":%d,\"gain\":%.2f,"
			 "\"sample_rate\":%u,\"clients\":%d,\"frames_out\":%llu,\"drops\":%llu}\n",
			 include_ok ? "\"ok\":true," : "",
			 enabled ? "true" : "false", band, freq_mhz, offset_hz,
			 audio_mode_name(ap.mode), ap.bw_hz, (double)ap.squelch_db,
			 tel.squelch_open ? "true" : "false",
			 (double)tel.rssi_db, ap.agc ? "true" : "false", ap.deemph_us,
			 (double)ap.gain, (unsigned)AUDIO_SAMPLE_RATE, clients,
			 (unsigned long long)frames_out, (unsigned long long)drops);

	if (n < 0 || (size_t)n >= cap)
		return -1;
	return n;
}

static int on_audio_get(void *ctx, char *buf, size_t cap)
{
	return format_audio_json((struct app_state *)ctx, 0, buf, cap);
}

static int on_audio_post(void *ctx, const char *body, char *resp, size_t resp_cap)
{
	struct app_state *app = ctx;
	const char *p = body ? body : "";

	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != '{') {
		snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"expected JSON object\"}\n");
		return -1;
	}
	/* Verify balanced top-level JSON object braces (reject truncated payloads). */
	{
		int depth = 0, in_str = 0;
		const char *scan = p;

		while (*scan) {
			if (in_str) {
				if (*scan == '\\' && scan[1])
					scan += 2;
				else if (*scan == '"') {
					in_str = 0;
					scan++;
				} else {
					scan++;
				}
				continue;
			}
			if (*scan == '"') {
				in_str = 1;
			} else if (*scan == '{') {
				depth++;
			} else if (*scan == '}') {
				depth--;
				if (depth < 0)
					break;
			}
			scan++;
		}
		if (in_str || depth != 0) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"malformed JSON object\"}\n");
			return -1;
		}
	}

	pthread_mutex_lock(&app->audio_lock);
	int nc_enabled = app->audio_enabled;
	int nc_band = app->audio_band;
	double nc_freq_mhz = app->audio_freq_mhz;
	struct audio_params nc_p = app->audio_p;
	pthread_mutex_unlock(&app->audio_lock);

	int mode_changed = 0;
	int bw_specified = 0;
	const char *v;

	if ((v = json_find_top_val(p, "enabled")) != NULL) {
		if (json_parse_bool_val(v, &nc_enabled) < 0) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"enabled must be boolean\"}\n");
			return -1;
		}
	}
	if ((v = json_find_top_val(p, "freq_mhz")) != NULL) {
		double f = 0.0;

		if (json_parse_double_val(v, &f) < 0) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"freq_mhz must be finite number\"}\n");
			return -1;
		}
		int b = audio_freq_band(f);

		if (b < 0) {
			snprintf(resp, resp_cap,
				 "{\"ok\":false,\"error\":\"freq_mhz outside 2.4/5/6 GHz spectrum bands\"}\n");
			return -1;
		}
		nc_freq_mhz = f;
		nc_band = b;
	}
	if ((v = json_find_top_val(p, "mode")) != NULL) {
		char mstr[24];
		enum audio_mode m;

		if (json_parse_str_val(v, mstr, sizeof(mstr)) < 0 || audio_mode_parse(mstr, &m) < 0) {
			snprintf(resp, resp_cap,
				 "{\"ok\":false,\"error\":\"mode must be am|nbfm|wbfm|usb|lsb|cw|sonify\"}\n");
			return -1;
		}
		if (m != nc_p.mode)
			mode_changed = 1;
		nc_p.mode = m;
	}
	if ((v = json_find_top_val(p, "bw_hz")) != NULL) {
		double bw = 0.0;

		if (json_parse_double_val(v, &bw) < 0 || bw < AUDIO_MIN_BW_HZ || bw > AUDIO_MAX_BW_HZ) {
			snprintf(resp, resp_cap,
				 "{\"ok\":false,\"error\":\"bw_hz must be 100..250000\"}\n");
			return -1;
		}
		nc_p.bw_hz = audio_bw_clamp(nc_p.mode, bw);
		bw_specified = 1;
	} else if (mode_changed) {
		nc_p.bw_hz = audio_mode_default_bw(nc_p.mode);
	}
	if ((v = json_find_top_val(p, "squelch_db")) != NULL) {
		double sq = 0.0;

		if (json_parse_double_val(v, &sq) < 0 ||
		    sq < (double)AUDIO_MIN_SQUELCH_DB || sq > (double)AUDIO_MAX_SQUELCH_DB) {
			snprintf(resp, resp_cap,
				 "{\"ok\":false,\"error\":\"squelch_db must be -140..10\"}\n");
			return -1;
		}
		nc_p.squelch_db = (float)sq;
	}
	if ((v = json_find_top_val(p, "agc")) != NULL) {
		if (json_parse_bool_val(v, &nc_p.agc) < 0) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"agc must be boolean\"}\n");
			return -1;
		}
	}
	if ((v = json_find_top_val(p, "deemph_us")) != NULL) {
		int de = -1;

		if (json_parse_int_val(v, &de) < 0 || (de != 0 && de != 50 && de != 75)) {
			snprintf(resp, resp_cap,
				 "{\"ok\":false,\"error\":\"deemph_us must be 0, 50, or 75\"}\n");
			return -1;
		}
		nc_p.deemph_us = de;
	}
	if ((v = json_find_top_val(p, "gain")) != NULL) {
		double g = 0.0;

		if (json_parse_double_val(v, &g) < 0 ||
		    g < (double)AUDIO_MIN_GAIN || g > (double)AUDIO_MAX_GAIN) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"gain must be 0..10\"}\n");
			return -1;
		}
		nc_p.gain = (float)g;
	}

	double offset_hz = 0.0, fs_hz = 160e6;

	if (compute_audio_step_offset(nc_band, nc_freq_mhz, &offset_hz, &fs_hz) < 0 ||
	    !audio_offset_valid(offset_hz, fs_hz)) {
		snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"frequency offset outside Nyquist span\"}\n");
		return -1;
	}
	(void)bw_specified;

	pthread_mutex_lock(&app->audio_lock);
	if (audio_demod_configure(app->audio, fs_hz, offset_hz, &nc_p) < 0) {
		pthread_mutex_unlock(&app->audio_lock);
		snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"audio configure rejected\"}\n");
		return -1;
	}
	app->audio_enabled = nc_enabled;
	app->audio_band = nc_band;
	app->audio_freq_mhz = nc_freq_mhz;
	app->audio_offset_hz = offset_hz;
	app->audio_p = nc_p;
	atomic_store_explicit(&app->audio_enabled_flag, nc_enabled ? 1 : 0, memory_order_release);
	pthread_mutex_unlock(&app->audio_lock);

	/* Ensure the tuned band is swept while audio is enabled. */
	if (nc_enabled) {
		pthread_mutex_lock(&app->lock);
		app->cfg.bands_mask |= (1u << (uint32_t)nc_band);
		pthread_mutex_unlock(&app->lock);
	}

	if (format_audio_json(app, 1, resp, resp_cap) < 0) {
		snprintf(resp, resp_cap, "{\"ok\":true}\n");
	}
	return 0;
}

static void audio_tap_step(struct app_state *app, const struct spec_band_plan *pl,
			   const struct spec_step *st, const uint32_t *words, uint32_t n_words)
{
	if (!is_audio_active(app) || !pl || !st || !words || n_words == 0u)
		return;
	pthread_mutex_lock(&app->audio_lock);
	if (app->audio_enabled && (uint32_t)app->audio_band == pl->band &&
	    app->audio_freq_mhz >= st->use_start_mhz &&
	    app->audio_freq_mhz <= st->use_stop_mhz) {
		double off = app->audio_freq_mhz * 1e6 - (double)st->lo_hz;

		app->audio_offset_hz = off;
		audio_demod_ingest_snapshot(app->audio, words, n_words, pl->fs_hz, off);
	}
	pthread_mutex_unlock(&app->audio_lock);
}

static void pump_audio_frames(struct app_state *app)
{
	uint64_t now = now_ms();

	if (!is_audio_active(app)) {
		app->audio_last_tick_ms = 0;
		return;
	}
	if (app->audio_last_tick_ms == 0 || now < app->audio_last_tick_ms)
		app->audio_last_tick_ms = now;

	int emitted = 0;
	int16_t pcm[AUDIO_FRAME_SAMPLES];

	while (now - app->audio_last_tick_ms >= 20ull && emitted < 3) {
		app->audio_last_tick_ms += 20ull;
		pthread_mutex_lock(&app->audio_lock);
		size_t n = audio_demod_render_frame(app->audio, pcm, AUDIO_FRAME_SAMPLES);

		if (n > 0u)
			app->audio_frames_out++;
		pthread_mutex_unlock(&app->audio_lock);
		if (n > 0u)
			spec_http_broadcast_pcm(app->http, pcm, n);
		emitted++;
	}
	if (now - app->audio_last_tick_ms >= 100ull)
		app->audio_last_tick_ms = now;
}

/* ---- Wireless Audio / Lavalier RF Coordinator API (/api/micmon) (T2-20) ---------------------- */

static int is_micmon_active(const struct app_state *app)
{
	return app && app->micmon && micmon_is_enabled(app->micmon);
}

static int json_object_balanced(const char *p)
{
	if (!p || *p != '{')
		return 0;
	char stk[32];
	int sp = 0, in_str = 0, done = 0;
	const char *scan = p;

	while (*scan) {
		if (done) {
			if (*scan != ' ' && *scan != '\t' && *scan != '\r' && *scan != '\n')
				return 0;
			scan++;
			continue;
		}
		if (in_str) {
			if (*scan == '\\' && scan[1])
				scan += 2;
			else if (*scan == '"') {
				in_str = 0;
				scan++;
			} else {
				scan++;
			}
			continue;
		}
		if (*scan == '"') {
			in_str = 1;
		} else if (*scan == '{' || *scan == '[') {
			if (sp >= (int)sizeof(stk))
				return 0;
			stk[sp++] = *scan;
		} else if (*scan == '}' || *scan == ']') {
			char want = (*scan == '}') ? '{' : '[';

			if (sp <= 0 || stk[sp - 1] != want)
				return 0;
			sp--;
			if (sp == 0)
				done = 1;
		}
		scan++;
	}
	return !in_str && sp == 0 && done;
}

static int on_micmon_get(void *ctx, char *buf, size_t cap)
{
	struct app_state *app = ctx;

	if (!app || !app->micmon)
		return -1;
	return micmon_build_json(app->micmon, buf, cap);
}

static int on_micmon_post(void *ctx, const char *body, char *resp, size_t resp_cap)
{
	struct app_state *app = ctx;
	const char *p = body ? body : "";

	if (!app || !app->micmon) {
		snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"micmon unavailable\"}\n");
		return -1;
	}
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != '{') {
		snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"expected JSON object\"}\n");
		return -1;
	}
	if (!json_object_balanced(p)) {
		snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"malformed JSON object\"}\n");
		return -1;
	}

	struct micmon_config nc;

	micmon_get_config(app->micmon, &nc);
	int do_reset = 0;
	const char *v;

	if ((v = json_find_top_val(p, "enabled")) != NULL) {
		if (json_parse_bool_val(v, &nc.enabled) < 0) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"enabled must be boolean\"}\n");
			return -1;
		}
	}
	if ((v = json_find_top_val(p, "band")) != NULL) {
		char bstr[16];
		enum micmon_band_mode bm;

		if (json_parse_str_val(v, bstr, sizeof(bstr)) < 0 ||
		    micmon_band_mode_parse(bstr, &bm) < 0) {
			snprintf(resp, resp_cap,
				 "{\"ok\":false,\"error\":\"band must be 2g4|5g8|both\"}\n");
			return -1;
		}
		nc.band = bm;
	}
	if ((v = json_find_top_val(p, "snr_warn_db")) != NULL) {
		double d = 0.0;

		if (json_parse_double_val(v, &d) < 0 ||
		    d < (double)MICMON_MIN_SNR_WARN_DB || d > (double)MICMON_MAX_SNR_WARN_DB) {
			snprintf(resp, resp_cap,
				 "{\"ok\":false,\"error\":\"snr_warn_db must be 3..50\"}\n");
			return -1;
		}
		nc.snr_warn_db = (float)d;
	}
	if ((v = json_find_top_val(p, "fade_warn_db")) != NULL) {
		double d = 0.0;

		if (json_parse_double_val(v, &d) < 0 ||
		    d < (double)MICMON_MIN_FADE_WARN_DB || d > (double)MICMON_MAX_FADE_WARN_DB) {
			snprintf(resp, resp_cap,
				 "{\"ok\":false,\"error\":\"fade_warn_db must be 3..50\"}\n");
			return -1;
		}
		nc.fade_warn_db = (float)d;
	}
	if ((v = json_find_top_val(p, "collision_warn_pct")) != NULL) {
		double d = 0.0;

		if (json_parse_double_val(v, &d) < 0 ||
		    d < (double)MICMON_MIN_COLL_WARN_PCT || d > (double)MICMON_MAX_COLL_WARN_PCT) {
			snprintf(resp, resp_cap,
				 "{\"ok\":false,\"error\":\"collision_warn_pct must be 5..95\"}\n");
			return -1;
		}
		nc.collision_warn_pct = (float)d;
	}
	if ((v = json_find_top_val(p, "reset")) != NULL) {
		if (json_parse_bool_val(v, &do_reset) < 0) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"reset must be boolean\"}\n");
			return -1;
		}
	}

	if (micmon_configure(app->micmon, &nc, do_reset) < 0) {
		snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"micmon configure rejected\"}\n");
		return -1;
	}

	/* Ensure the focused 2.4 / 5.8 GHz band(s) are swept while Production Mode is active. */
	if (nc.enabled) {
		uint32_t req_mask = micmon_required_bands_mask(&nc);

		pthread_mutex_lock(&app->lock);
		app->cfg.bands_mask |= req_mask;
		pthread_mutex_unlock(&app->lock);
	}

	if (micmon_build_config_json(app->micmon, 1, resp, resp_cap) < 0)
		snprintf(resp, resp_cap, "{\"ok\":true}\n");
	return 0;
}

/* ---- Multi-Core Per-Frequency Capture -> DSP / Stitch / SSE Pipeline ------------------------- */

#define PIPE_BAND_SLOTS 4u
#define PIPE_STEP_SLOTS 6u
#define PIPE_WORKERS    (SPEC_MAX_WORKERS - 1u) /* 3 worker cores + 1 capture core = 4 cores */

struct band_job {
	int in_use;
	int failed;
	uint32_t band;
	uint32_t out_bins;
	uint32_t fft_n;
	int perf;
	uint32_t steps_total;
	uint32_t steps_done;
	uint64_t t0_ms;
	uint64_t retunes;
	pthread_mutex_t mu;
	float band_db[SPEC_MAX_BINS];
	float sorted[SPEC_MAX_BINS];
	float filled[SPEC_MAX_BINS];
	struct spec_frame frame;
};

struct step_job {
	int in_use;
	struct band_job *bj;
	const struct spec_band_plan *plan;
	const struct spec_step *step;
	uint32_t n_words;
	uint32_t fft_n;
	uint32_t out_bins;
	int overlap;
	uint32_t iq[SPEC_MAX_SAMPLES];
	float step_db[SPEC_FFT_MAX_N];
};

struct pipe_ctx {
	struct app_state *app;
	pthread_mutex_t mu;
	pthread_cond_t cv_ready;
	pthread_cond_t cv_free;
	int stop;
	uint32_t active_workers; /* 1..PIPE_WORKERS */
	struct band_job bands[PIPE_BAND_SLOTS];
	struct step_job steps[PIPE_STEP_SLOTS];
	uint32_t q[PIPE_STEP_SLOTS];
	uint32_t q_head;
	uint32_t q_tail;
	uint32_t q_count;
	pthread_t thr[PIPE_WORKERS];
	int thr_started;
};

static void publish_completed_frame(struct app_state *app, struct spec_frame *frame, uint64_t retunes)
{
	uint64_t t1 = now_ms();

	pthread_mutex_lock(&app->lock);
	frame->seq = ++app->frame_seq;
	app->last_frame[frame->band] = *frame;
	app->have_frame[frame->band] = 1;
	app->stats.sweeps_total++;
	app->stats.sweeps_band[frame->band]++;
	app->stats.retunes = retunes;
	app->stats.last_sweep_ms = frame->sweep_ms;
	app->stats.avg_sweep_ms = app->stats.sweeps_total == 1
		? frame->sweep_ms : (app->stats.avg_sweep_ms * 0.85 + frame->sweep_ms * 0.15);
	if (app->last_emit_ms > 0 && t1 > app->last_emit_ms) {
		double inst_fps = 1000.0 / (double)(t1 - app->last_emit_ms);

		app->stats.fps = app->stats.fps <= 0.0
			? inst_fps : (app->stats.fps * 0.8 + inst_fps * 0.2);
	}
	app->last_emit_ms = t1;
	app->error_str[0] = '\0';
	pthread_mutex_unlock(&app->lock);

	if (micmon_is_enabled(app->micmon))
		micmon_ingest_frame(app->micmon, frame);
	spec_http_broadcast_frame(app->http, frame);
}

struct pipe_worker_arg {
	struct pipe_ctx *p;
	uint32_t wid; /* 1..PIPE_WORKERS */
};

static void *pipe_worker_main(void *arg)
{
	struct pipe_worker_arg wa = *(struct pipe_worker_arg *)arg;
	struct pipe_ctx *p = wa.p;
	uint32_t wid = wa.wid;

	free(arg);
	for (;;) {
		pthread_mutex_lock(&p->mu);
		while (!p->stop && (p->q_count == 0u || wid > p->active_workers))
			pthread_cond_wait(&p->cv_ready, &p->mu);
		if (p->stop && p->q_count == 0u) {
			pthread_mutex_unlock(&p->mu);
			break;
		}
		uint32_t idx = p->q[p->q_head];

		p->q_head = (p->q_head + 1u) % PIPE_STEP_SLOTS;
		p->q_count--;
		pthread_mutex_unlock(&p->mu);

		struct step_job *sj = &p->steps[idx];
		struct band_job *bj = sj->bj;

		/* Compute FFT for this frequency step on this worker core (zero contention). */
		spec_dsp_psd_slot(p->app->dsp, wid, sj->iq, sj->n_words,
				  sj->fft_n, sj->overlap, sj->step_db);
		audio_tap_step(p->app, sj->plan, sj->step, sj->iq, sj->n_words);

		/* Merge into band_db and check if this was the final frequency step for this band. */
		int finalize_now = 0;
		int failed = 0;

		pthread_mutex_lock(&bj->mu);
		if (!bj->failed)
			spec_dsp_stitch_step(sj->plan, sj->step, sj->fft_n, sj->out_bins,
					     sj->step_db, bj->band_db);
		bj->steps_done++;
		if (bj->steps_done >= bj->steps_total) {
			finalize_now = 1;
			failed = bj->failed;
		}
		pthread_mutex_unlock(&bj->mu);

		/* Release step slot immediately so Core 0 can capture the next frequency step! */
		pthread_mutex_lock(&p->mu);
		sj->in_use = 0;
		pthread_cond_signal(&p->cv_free);
		pthread_mutex_unlock(&p->mu);

		if (finalize_now) {
			if (!failed && !g_stop) {
				float ms = (float)(now_ms() - bj->t0_ms);

				spec_dsp_finalize_buf(spec_band_plan(bj->band), bj->out_bins, bj->fft_n,
						      bj->perf, bj->band_db, bj->sorted, bj->filled,
						      0, wall_ms(), ms, &bj->frame);
				publish_completed_frame(p->app, &bj->frame, bj->retunes);
			}
			pthread_mutex_lock(&p->mu);
			bj->in_use = 0;
			pthread_cond_signal(&p->cv_free);
			pthread_mutex_unlock(&p->mu);
		}
	}
	return NULL;
}

static struct pipe_ctx *pipe_new(struct app_state *app)
{
	struct pipe_ctx *p = calloc(1, sizeof(*p));

	if (!p)
		return NULL;
	p->app = app;
	p->active_workers = PIPE_WORKERS;
	pthread_mutex_init(&p->mu, NULL);
	pthread_cond_init(&p->cv_ready, NULL);
	pthread_cond_init(&p->cv_free, NULL);
	for (uint32_t i = 0; i < PIPE_BAND_SLOTS; i++)
		pthread_mutex_init(&p->bands[i].mu, NULL);
	for (uint32_t i = 0; i < PIPE_WORKERS; i++) {
		struct pipe_worker_arg *wa = malloc(sizeof(*wa));

		if (!wa)
			break;
		wa->p = p;
		wa->wid = i + 1u;
		if (pthread_create(&p->thr[i], NULL, pipe_worker_main, wa) != 0) {
			free(wa);
			break;
		}
		p->thr_started++;
	}
	return p;
}

static void pipe_wake(struct pipe_ctx *p)
{
	if (!p)
		return;
	pthread_mutex_lock(&p->mu);
	p->active_workers = PIPE_WORKERS;
	pthread_cond_broadcast(&p->cv_ready);
	pthread_cond_broadcast(&p->cv_free);
	pthread_mutex_unlock(&p->mu);
}

static void pipe_drain(struct pipe_ctx *p)
{
	if (!p)
		return;
	pthread_mutex_lock(&p->mu);
	p->active_workers = PIPE_WORKERS;
	pthread_cond_broadcast(&p->cv_ready);
	for (;;) {
		int busy = p->q_count > 0u;

		for (uint32_t i = 0; i < PIPE_STEP_SLOTS && !busy; i++)
			if (p->steps[i].in_use)
				busy = 1;
		for (uint32_t i = 0; i < PIPE_BAND_SLOTS && !busy; i++)
			if (p->bands[i].in_use)
				busy = 1;
		if (!busy)
			break;
		pthread_cond_wait(&p->cv_free, &p->mu);
	}
	pthread_mutex_unlock(&p->mu);
}

static void pipe_free(struct pipe_ctx *p)
{
	if (!p)
		return;
	pthread_mutex_lock(&p->mu);
	p->stop = 1;
	p->active_workers = PIPE_WORKERS;
	pthread_cond_broadcast(&p->cv_ready);
	pthread_mutex_unlock(&p->mu);
	for (int i = 0; i < p->thr_started; i++)
		pthread_join(p->thr[i], NULL);
	for (uint32_t i = 0; i < PIPE_BAND_SLOTS; i++)
		pthread_mutex_destroy(&p->bands[i].mu);
	pthread_cond_destroy(&p->cv_free);
	pthread_cond_destroy(&p->cv_ready);
	pthread_mutex_destroy(&p->mu);
	free(p);
}

static struct band_job *pipe_alloc_band(struct pipe_ctx *p, uint32_t band, uint32_t out_bins,
					uint32_t fft_n, int perf, uint32_t steps_total, uint64_t t0_ms)
{
	pthread_mutex_lock(&p->mu);
	for (;;) {
		for (uint32_t i = 0; i < PIPE_BAND_SLOTS; i++) {
			if (!p->bands[i].in_use) {
				struct band_job *bj = &p->bands[i];

				bj->in_use = 1;
				bj->failed = 0;
				bj->band = band;
				bj->out_bins = out_bins;
				bj->fft_n = fft_n;
				bj->perf = perf;
				bj->steps_total = steps_total;
				bj->steps_done = 0;
				bj->t0_ms = t0_ms;
				bj->retunes = 0;
				pthread_mutex_unlock(&p->mu);
				for (uint32_t k = 0; k < out_bins; k++)
					bj->band_db[k] = SPEC_MIN_DB;
				return bj;
			}
		}
		if (g_stop) {
			pthread_mutex_unlock(&p->mu);
			return NULL;
		}
		pthread_cond_wait(&p->cv_free, &p->mu);
	}
}

static struct step_job *pipe_alloc_step(struct pipe_ctx *p, uint32_t *out_idx)
{
	pthread_mutex_lock(&p->mu);
	for (;;) {
		for (uint32_t i = 0; i < PIPE_STEP_SLOTS; i++) {
			if (!p->steps[i].in_use) {
				p->steps[i].in_use = 1;
				*out_idx = i;
				pthread_mutex_unlock(&p->mu);
				return &p->steps[i];
			}
		}
		if (g_stop) {
			pthread_mutex_unlock(&p->mu);
			return NULL;
		}
		pthread_cond_wait(&p->cv_free, &p->mu);
	}
}

static void pipe_submit_step(struct pipe_ctx *p, uint32_t idx, uint32_t desired_workers)
{
	pthread_mutex_lock(&p->mu);
	if (desired_workers < 1u)
		desired_workers = 1u;
	if (desired_workers > PIPE_WORKERS)
		desired_workers = PIPE_WORKERS;
	p->active_workers = desired_workers;
	p->q[p->q_tail] = idx;
	p->q_tail = (p->q_tail + 1u) % PIPE_STEP_SLOTS;
	p->q_count++;
	pthread_cond_broadcast(&p->cv_ready);
	pthread_mutex_unlock(&p->mu);
}

static void pipe_abort_band(struct pipe_ctx *p, struct band_job *bj, uint32_t remaining_steps)
{
	int release_now = 0;

	pthread_mutex_lock(&bj->mu);
	bj->failed = 1;
	bj->steps_done += remaining_steps;
	if (bj->steps_done >= bj->steps_total)
		release_now = 1;
	pthread_mutex_unlock(&bj->mu);
	if (release_now) {
		pthread_mutex_lock(&p->mu);
		bj->in_use = 0;
		pthread_cond_signal(&p->cv_free);
		pthread_mutex_unlock(&p->mu);
	}
}

/* ---- Capture Producer Thread (Core 0) -------------------------------------------------------- */

static void *sweep_main(void *arg)
{
	struct app_state *app = arg;
	uint32_t *iq_buf = malloc(SPEC_MAX_SAMPLES * sizeof(uint32_t));
	float *step_db = malloc(SPEC_FFT_MAX_N * sizeof(float));
	float *band_db = malloc(SPEC_MAX_BINS * sizeof(float));
	struct spec_frame *frame = malloc(sizeof(*frame));

	if (!iq_buf || !step_db || !band_db || !frame) {
		free(iq_buf);
		free(step_db);
		free(band_db);
		free(frame);
		say("out of memory allocating sweep buffers");
		return NULL;
	}

	while (!g_stop) {
		int viewers = spec_http_client_count(app->http);
		int audio_on = is_audio_active(app);
		int micmon_on = is_micmon_active(app);

		pthread_mutex_lock(&app->lock);
		struct spec_config cfg = app->cfg;
		int gain_dirty = app->gain_dirty;

		app->gain_dirty = 0;
		pthread_mutex_unlock(&app->lock);

		if (gain_dirty) {
			char gerr[128] = "";

			if (spec_capture_set_gain(&app->cap, cfg.gain, gerr, sizeof(gerr)) < 0) {
				pthread_mutex_lock(&app->lock);
				snprintf(app->error_str, sizeof(app->error_str), "%s", gerr);
				pthread_mutex_unlock(&app->lock);
			}
		}

		/* Zero-CPU idle sleep when no browser is viewing, no audio listener is active,
		 * mic coordinator is disabled, or sweeper is paused. */
		if (cfg.paused || (viewers <= 0 && !audio_on && !micmon_on)) {
			pipe_drain(app->pipe);
			pthread_mutex_lock(&app->lock);
			snprintf(app->state_str, sizeof(app->state_str), cfg.paused ? "paused" : "idle");
			app->stats.fps = 0.0;
			app->last_emit_ms = 0;
			pthread_mutex_unlock(&app->lock);
			usleep(100000);
			continue;
		}

		const struct spec_perf_profile *prof = spec_perf_profile(cfg.perf);

		app->cap.poll_us = prof->poll_us;
		app->cap.settle_us = prof->settle_us;

		pthread_mutex_lock(&app->lock);
		snprintf(app->state_str, sizeof(app->state_str), "sweeping");
		pthread_mutex_unlock(&app->lock);

		uint64_t cycle_t0 = now_ms();
		uint32_t fft_n = prof->fft_n;
		uint32_t n_words = (uint32_t)cfg.avg_blocks * fft_n;

		if (n_words > SPEC_MAX_SAMPLES)
			n_words = SPEC_MAX_SAMPLES;
		uint64_t target_ms = (cfg.rate_hz > 0) ? (1000ull / (uint64_t)cfg.rate_hz) : 0ull;
		int use_pipe = (app->pipe && app->pipe->thr_started > 0 && prof->workers >= 2u);

		for (uint32_t b = 0; b < SPEC_NUM_BANDS && !g_stop; b++) {
			if (!(cfg.bands_mask & (1u << b)))
				continue;
			const struct spec_band_plan *pl = spec_band_plan(b);
			uint32_t out_bins = prof->out_bins[b];
			uint64_t t0 = now_ms();
			char cerr[200] = "";

			if (use_pipe) {
				struct band_job *bj = pipe_alloc_band(app->pipe, b, out_bins, fft_n,
								      prof->level, pl->n_steps, t0);
				if (!bj)
					break;
				uint32_t submitted = 0;
				int aborted = 0;

				for (uint32_t s = 0; s < pl->n_steps && !g_stop; s++) {
					uint32_t sidx = 0;
					struct step_job *sj = pipe_alloc_step(app->pipe, &sidx);

					if (!sj) {
						pipe_abort_band(app->pipe, bj, pl->n_steps - submitted);
						aborted = 1;
						break;
					}
					const struct spec_step *st = &pl->steps[s];

					if (spec_capture_step(&app->cap, b, st->lo_hz, pl->fs_hz,
							      n_words, sj->iq, cerr, sizeof(cerr)) < 0) {
						pthread_mutex_lock(&app->pipe->mu);
						sj->in_use = 0;
						pthread_cond_signal(&app->pipe->cv_free);
						pthread_mutex_unlock(&app->pipe->mu);
						pipe_abort_band(app->pipe, bj, pl->n_steps - submitted);
						aborted = 1;
						pthread_mutex_lock(&app->lock);
						app->stats.capture_errors++;
						snprintf(app->error_str, sizeof(app->error_str), "%s", cerr);
						pthread_mutex_unlock(&app->lock);
						usleep(50000);
						break;
					}
					bj->retunes = app->cap.retunes;
					sj->bj = bj;
					sj->plan = pl;
					sj->step = st;
					sj->n_words = n_words;
					sj->fft_n = fft_n;
					sj->out_bins = out_bins;
					sj->overlap = prof->overlap;
					pipe_submit_step(app->pipe, sidx, prof->workers - 1u);
					submitted++;
				}
				if (!aborted && submitted < pl->n_steps)
					pipe_abort_band(app->pipe, bj, pl->n_steps - submitted);
				continue;
			}

			/* Low-CPU inline path (Level 1 Eco / Level 2 Light, 1 core). */
			int ok = 1;

			for (uint32_t i = 0; i < out_bins; i++)
				band_db[i] = SPEC_MIN_DB;

			for (uint32_t s = 0; s < pl->n_steps && !g_stop; s++) {
				const struct spec_step *st = &pl->steps[s];

				if (spec_capture_step(&app->cap, b, st->lo_hz, pl->fs_hz,
						      n_words, iq_buf, cerr, sizeof(cerr)) < 0) {
					ok = 0;
					break;
				}
				spec_dsp_psd_slot(app->dsp, 0u, iq_buf, n_words, fft_n,
						  prof->overlap, step_db);
				spec_dsp_stitch_step(pl, st, fft_n, out_bins, step_db, band_db);
				audio_tap_step(app, pl, st, iq_buf, n_words);
			}
			if (g_stop)
				break;
			if (!ok) {
				pthread_mutex_lock(&app->lock);
				app->stats.capture_errors++;
				snprintf(app->error_str, sizeof(app->error_str), "%s", cerr);
				pthread_mutex_unlock(&app->lock);
				usleep(50000);
				continue;
			}
			float ms = (float)(now_ms() - t0);

			spec_dsp_finalize(app->dsp, pl, out_bins, fft_n, prof->level,
					  band_db, 0, wall_ms(), ms, frame);
			publish_completed_frame(app, frame, app->cap.retunes);
		}

		/* Sleep remaining interval (0 ms wait at rate_hz == 0 / Level 7 Max). */
		uint64_t elapsed = now_ms() - cycle_t0;

		if (target_ms > 0 && elapsed < target_ms && !g_stop) {
			uint64_t rem = target_ms - elapsed;

			while (rem > 0 && !g_stop) {
				uint64_t sl = rem > 50 ? 50 : rem;

				usleep((useconds_t)(sl * 1000ull));
				rem -= sl;
			}
		}
	}
	pipe_drain(app->pipe);
	free(frame);
	free(band_db);
	free(step_db);
	free(iq_buf);
	return NULL;
}

/* ---- CLI parsing & main ---------------------------------------------------------------------- */

static int parse_bands_arg(const char *v, uint32_t *mask)
{
	if (!strcmp(v, "all")) {
		*mask = SPEC_BAND_MASK_ALL;
		return 0;
	}
	char *end = NULL;
	long num = strtol(v, &end, 10);

	if (end != v && *end == '\0' && num >= 1 && num <= 7) {
		*mask = (uint32_t)num;
		return 0;
	}
	uint32_t m = 0;
	const char *p = v;

	while (*p) {
		if (!strncmp(p, "2g4", 3) || !strncmp(p, "2.4", 3)) {
			m |= SPEC_BAND_MASK_2G4;
			p += 3;
		} else if (!strncmp(p, "5g", 2) || !strncmp(p, "5", 1)) {
			m |= SPEC_BAND_MASK_5G;
			p += (!strncmp(p, "5g", 2)) ? 2 : 1;
		} else if (!strncmp(p, "6g", 2) || !strncmp(p, "6", 1)) {
			m |= SPEC_BAND_MASK_6G;
			p += (!strncmp(p, "6g", 2)) ? 2 : 1;
		} else if (*p == ',' || *p == '+') {
			p++;
		} else {
			return -1;
		}
	}
	if (!m)
		return -1;
	*mask = m;
	return 0;
}

static int parse_args(int argc, char **argv, struct options *o)
{
	memset(o, 0, sizeof(*o));
	o->device = "/dev/w1700k-sdr";
	o->listen = "0.0.0.0";
	o->port = 57022;
	o->cfg.bands_mask = SPEC_BAND_MASK_2G4;
	o->cfg.perf = 1;
	o->cfg.rate_hz = 5;
	o->cfg.avg_blocks = 2;
	o->cfg.paused = 0;
	o->cfg.gain.agc = 1;
	o->cfg.gain.lna = 4;
	o->cfg.gain.lpf = 9;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;

		if (!strcmp(a, "--demo")) {
			o->demo = 1;
		} else if (!strcmp(a, "--help") || !strcmp(a, "-h")) {
			fprintf(stderr,
				"usage: w1700k-specd [--device DEV] [--listen IP] [--port 57022]\n"
				"       [--bands 2g4,5g,6g|all|1..7] [--perf 1..7]\n"
				"       [--rate 0|1..60] [--avg 1|2|4]\n"
				"       [--gain agc|LNA,LPF] [--load CMD] [--eeprom FILE]\n"
				"       [--status FILE] [--state FILE] [--demo]\n");
			return 1;
		} else if (!v) {
			say("missing value for %s", a);
			return -1;
		} else if (!strcmp(a, "--device")) {
			o->device = v;
			i++;
		} else if (!strcmp(a, "--listen")) {
			o->listen = v;
			i++;
		} else if (!strcmp(a, "--port")) {
			o->port = atoi(v);
			i++;
		} else if (!strcmp(a, "--bands")) {
			if (parse_bands_arg(v, &o->cfg.bands_mask) < 0) {
				say("bad --bands %s", v);
				return -1;
			}
			i++;
		} else if (!strcmp(a, "--perf")) {
			int p = atoi(v);

			if (p < SPEC_PERF_MIN || p > SPEC_PERF_MAX) {
				say("--perf must be 1..7");
				return -1;
			}
			const struct spec_perf_profile *prof = spec_perf_profile(p);

			o->cfg.perf = prof->level;
			o->cfg.rate_hz = prof->default_rate_hz;
			o->cfg.avg_blocks = prof->default_avg;
			i++;
		} else if (!strcmp(a, "--rate")) {
			o->cfg.rate_hz = atoi(v);
			if (o->cfg.rate_hz < 0 || o->cfg.rate_hz > 60) {
				say("--rate must be 0 (max) or 1..60");
				return -1;
			}
			i++;
		} else if (!strcmp(a, "--avg")) {
			o->cfg.avg_blocks = atoi(v);
			if (o->cfg.avg_blocks != 1 && o->cfg.avg_blocks != 2 && o->cfg.avg_blocks != 4) {
				say("--avg must be 1, 2, or 4");
				return -1;
			}
			i++;
		} else if (!strcmp(a, "--gain")) {
			if (parse_gain_str(v, &o->cfg.gain) < 0) {
				say("bad --gain %s", v);
				return -1;
			}
			i++;
		} else if (!strcmp(a, "--load")) {
			o->load = v;
			i++;
		} else if (!strcmp(a, "--eeprom")) {
			o->eeprom = v;
			i++;
		} else if (!strcmp(a, "--status")) {
			o->status_path = v;
			i++;
		} else if (!strcmp(a, "--state")) {
			o->state_path = v;
			i++;
		} else {
			say("unknown option: %s", a);
			return -1;
		}
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct app_state app;

	memset(&app, 0, sizeof(app));
	app.dev.fd = -1;
	pthread_mutex_init(&app.lock, NULL);
	pthread_mutex_init(&app.audio_lock, NULL);
	atomic_init(&app.audio_enabled_flag, 0);
	app.audio_enabled = 0;
	app.audio_band = 0;
	app.audio_freq_mhz = 2437.0;
	app.audio_offset_hz = -11000000.0;
	app.audio_p = (struct audio_params){
		.mode = AUDIO_MODE_NBFM,
		.bw_hz = 12500.0,
		.squelch_db = -95.0f,
		.agc = 1,
		.deemph_us = 75,
		.gain = 1.0f,
	};

	int prc = parse_args(argc, argv, &app.o);

	if (prc != 0) {
		pthread_mutex_destroy(&app.audio_lock);
		pthread_mutex_destroy(&app.lock);
		return prc > 0 ? 0 : 2;
	}
	app.cfg = app.o.cfg;
	snprintf(app.state_str, sizeof(app.state_str), "starting");

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
	signal(SIGPIPE, SIG_IGN);

	app.dsp = spec_dsp_new();
	app.audio = audio_demod_new();
	app.micmon = micmon_new();
	if (!app.dsp || !app.audio || !app.micmon) {
		say("out of memory allocating DSP");
		micmon_free(app.micmon);
		audio_demod_free(app.audio);
		spec_dsp_free(app.dsp);
		pthread_mutex_destroy(&app.audio_lock);
		pthread_mutex_destroy(&app.lock);
		return 1;
	}
	audio_demod_configure(app.audio, 160e6, app.audio_offset_hz, &app.audio_p);

	app.http = spec_http_new(app.o.listen, app.o.port, build_status_json, on_control, &app);
	if (!app.http) {
		say("could not bind %s:%d (%s)", app.o.listen, app.o.port, strerror(errno));
		micmon_free(app.micmon);
		audio_demod_free(app.audio);
		spec_dsp_free(app.dsp);
		pthread_mutex_destroy(&app.audio_lock);
		pthread_mutex_destroy(&app.lock);
		return 1;
	}
	spec_http_set_audio_cbs(app.http, on_audio_get, on_audio_post);
	spec_http_set_micmon_cbs(app.http, on_micmon_get, on_micmon_post);
	say("listening on http://%s:%d/ (%s mode)", app.o.listen, spec_http_bound_port(app.http),
	    app.o.demo ? "demo" : "hardware");

	if (!app.o.demo) {
		if (dev_open(&app.dev, app.o.device) < 0) {
			spec_http_free(app.http);
			micmon_free(app.micmon);
			audio_demod_free(app.audio);
			spec_dsp_free(app.dsp);
			pthread_mutex_destroy(&app.audio_lock);
			pthread_mutex_destroy(&app.lock);
			return 1;
		}
		app.io = (struct radio_io){ .ctl = dev_ctl, .nap = dev_nap, .ctx = &app.dev };
		spec_capture_init(&app.cap, &app.io, 0);
		if (app.dev.has_mem) {
			app.cap.mem_read = dev_mem_read;
			app.cap.mem_ctx = &app.dev;
		}
		write_status_and_state(&app);
		if (bring_up_all_bands(&app) < 0) {
			write_status_and_state(&app);
			close(app.dev.fd);
			spec_http_free(app.http);
			micmon_free(app.micmon);
			audio_demod_free(app.audio);
			spec_dsp_free(app.dsp);
			pthread_mutex_destroy(&app.audio_lock);
			pthread_mutex_destroy(&app.lock);
			return 1;
		}
	} else {
		spec_capture_init(&app.cap, NULL, 1);
	}

	app.pipe = pipe_new(&app);
	snprintf(app.state_str, sizeof(app.state_str), "idle");
	write_status_and_state(&app);

	if (pthread_create(&app.sweep_thr, NULL, sweep_main, &app) == 0)
		app.sweep_started = 1;

	uint64_t last_stat = now_ms();

	while (!g_stop) {
		int active_audio = is_audio_active(&app);

		spec_http_poll(app.http, active_audio ? 10 : 100);
		pump_audio_frames(&app);
		uint64_t now = now_ms();

		if (now - last_stat >= 1000) {
			write_status_and_state(&app);
			last_stat = now;
		}
	}

	pipe_wake(app.pipe);
	if (app.sweep_started)
		pthread_join(app.sweep_thr, NULL);
	pipe_free(app.pipe);
	snprintf(app.state_str, sizeof(app.state_str), "stopped");
	if (app.o.status_path && app.o.status_path[0]) {
		char sbuf[4096];
		if (build_status_json(&app, sbuf, sizeof(sbuf)) > 0)
			write_file_atomic(app.o.status_path, sbuf);
	}
	if (app.o.state_path && app.o.state_path[0] && !app.o.demo)
		unlink(app.o.state_path);
	if (app.dev.fd >= 0)
		close(app.dev.fd);
	spec_http_free(app.http);
	micmon_free(app.micmon);
	audio_demod_free(app.audio);
	spec_dsp_free(app.dsp);
	pthread_mutex_destroy(&app.audio_lock);
	pthread_mutex_destroy(&app.lock);
	return 0;
}
