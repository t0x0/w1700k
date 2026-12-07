// SPDX-License-Identifier: MIT
/*
 * w1700k-radard [--device DEV] [--listen ADDR] [--port N]
 *               [--band 2g4|5g|6g] [--channel CH] [--dual-rx|--single-rx]
 *               [--doppler-span HZ] [--sensitivity F] [--gain auto|LNA,LPF]
 *               [--pump-cpu N] [--load CMD] [--eeprom FILE] [--status FILE]
 *               [--replay FILE [--replay-dual]] [--demo]
 *
 * On-unit Wi-Fi / OFDM Micro-Doppler & Motion Sensing daemon using coherent dual-RX
 * 52-subcarrier L-LTF Channel State Information (CSI) across 2.4 / 5 / 6 GHz.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "hw/mt7996/probe_page.h"
#include "radar.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "w1700k_sdr.h"

#define GAIN_LADDER_N 10
static const int gain_ladder[GAIN_LADDER_N][2] = {
	{ 4, 9 }, { 3, 9 }, { 2, 9 }, { 1, 9 }, { 0, 9 },
	{ 0, 7 }, { 0, 5 }, { 0, 3 }, { 0, 1 }, { 0, 0 },
};

struct options {
	const char *device;
	const char *listen;
	const char *load;
	const char *eeprom;
	const char *status_path;
	const char *state_path;
	const char *replay_path;
	const char *aoa_cal_path;
	int port;
	int pump_cpu;
	int demo;
	int replay_dual;
	struct radar_config cfg;
};

struct device {
	int fd;
	void *map;
	size_t map_len;
	const uint64_t *completed;
	const uint32_t *ctrl;
	const uint8_t *slices;
	uint32_t n_slices;
	uint32_t slots;
	pthread_t pump;
	struct w1700k_sdr_stream_rx rx;
	int rc, err, cpu;
	atomic_int done;
};

struct app_ctx {
	struct options o;
	struct device dev;
	struct radar_csi *csi;
	struct radar_doppler *dopp;
	struct radar_http *http;

	pthread_mutex_t lock;
	struct radar_config cfg;
	struct aoa_cal aoa_cal;
	struct radar_frame last_frame;
	struct radar_stats stats;
	char state_str[32];
	char error_str[256];
	int pending_retune;
	int pending_band_switch;
	int pending_gain;
	int gain_rung;

	pthread_t http_thr;
	int http_started;
	int state_owned;
	pthread_t dsp_thr;
	int dsp_started;
	atomic_int dsp_stop;
	atomic_int dsp_reset_csi;
	uint64_t start_seq;
	_Atomic uint64_t dsp_seq;
};

static volatile sig_atomic_t g_stop;

static void on_sig(int sig)
{
	if (sig != SIGUSR1)
		g_stop = 1;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-radard: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static uint64_t wall_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static double mono_s(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void exclude_pump_cpu(int pump_cpu)
{
	if (pump_cpu < 0 || pump_cpu >= CPU_SETSIZE)
		return;
	cpu_set_t cpus;

	CPU_ZERO(&cpus);
	if (sched_getaffinity(0, sizeof(cpus), &cpus) == 0 && CPU_COUNT(&cpus) > 1 && CPU_ISSET(pump_cpu, &cpus)) {
		CPU_CLR(pump_cpu, &cpus);
		sched_setaffinity(0, sizeof(cpus), &cpus);
	}
}

/* ---- Radio I/O helpers ------------------------------------------------------------------------ */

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

static void dev_nap(void *ctx, int ms)
{
	(void)ctx;
	usleep((useconds_t)ms * 1000u);
}

static int dev_open(struct device *d, const char *path)
{
	struct w1700k_sdr_info info = { 0 };

	d->fd = open(path, O_RDWR | O_CLOEXEC);
	if (d->fd < 0 || ioctl(d->fd, W1700K_SDR_GET_INFO, &info) < 0) {
		say("%s: %s", path, strerror(errno));
		if (d->fd >= 0) {
			close(d->fd);
			d->fd = -1;
		}
		return -1;
	}
	if (info.abi_version != W1700K_SDR_ABI_VERSION ||
	    (info.capabilities & (W1700K_SDR_CAP_STREAM_RX | W1700K_SDR_CAP_CTL)) !=
	    (W1700K_SDR_CAP_STREAM_RX | W1700K_SDR_CAP_CTL)) {
		say("%s: incompatible driver ABI %u", path, info.abi_version);
		close(d->fd);
		d->fd = -1;
		return -1;
	}
	return 0;
}

static int dev_map(struct device *d)
{
	struct w1700k_sdr_stream_rx g = { 0 };
	const struct w1700k_sdr_stream_ring *ring;

	if (d->map) {
		munmap(d->map, d->map_len);
		d->map = NULL;
	}
	if (ioctl(d->fd, W1700K_SDR_STREAM_RX, &g) < 0 || g.slice_bytes != RADAR_SLICE_BYTES) {
		say("stream ring geometry: %s", strerror(errno));
		return -1;
	}
	d->map_len = (size_t)g.header_bytes + (size_t)g.slices * g.slice_bytes;
	d->map = mmap(NULL, d->map_len, PROT_READ, MAP_SHARED, d->fd, 0);
	if (d->map == MAP_FAILED) {
		d->map = NULL;
		say("mmap stream ring: %s", strerror(errno));
		return -1;
	}
	ring = d->map;
	d->completed = (const uint64_t *)&ring->completed;
	d->ctrl = ring->ctrl;
	d->slices = (const uint8_t *)d->map + g.header_bytes;
	d->n_slices = g.slices;
	d->slots = g.slots;
	return 0;
}

static void dev_unmap(struct device *d)
{
	if (d->map)
		munmap(d->map, d->map_len);
	d->map = NULL;
}

static inline uint64_t ring_completed(const struct device *d)
{
	return __atomic_load_n(d->completed, __ATOMIC_ACQUIRE);
}

static inline const uint32_t *ring_slice(const struct device *d, uint64_t seq)
{
	uint64_t done = ring_completed(d);

	if (seq >= done)
		return NULL;
	if (done - seq + d->slots >= d->n_slices)
		return NULL;
	return (const uint32_t *)(const void *)(d->slices + (seq % d->n_slices) * RADAR_SLICE_BYTES);
}

static void *pump_main(void *arg)
{
	struct device *d = arg;
	sigset_t set;

	sigfillset(&set);
	sigdelset(&set, SIGUSR1);
	pthread_sigmask(SIG_SETMASK, &set, NULL);
	if (d->cpu >= 0) {
		cpu_set_t cpus;

		CPU_ZERO(&cpus);
		CPU_SET(d->cpu, &cpus);
		sched_setaffinity(0, sizeof(cpus), &cpus);
	}
	setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), -20);
	d->rc = ioctl(d->fd, W1700K_SDR_STREAM_RX, &d->rx);
	d->err = errno;
	atomic_store(&d->done, 1);
	return NULL;
}

static int read_eeprom(const char *path, uint8_t out[RADIO_EEPROM_BYTES])
{
	int fd = open(path, O_RDONLY);

	if (fd < 0)
		return -1;
	size_t got = 0;

	while (got < RADIO_EEPROM_BYTES) {
		ssize_t r = read(fd, out + got, RADIO_EEPROM_BYTES - got);

		if (r <= 0) {
			close(fd);
			return -1;
		}
		got += (size_t)r;
	}
	close(fd);
	return 0;
}

/* Bring up all 3 bands at bw=0 (40 Msps, 40 MHz filter) and select `init_band`. */
static int radio_bring_up_multiband(const struct radio_io *io, const struct radar_config *cfg,
				    const uint8_t *eeprom, struct radio_err *err)
{
	uint64_t lo[3] = {
		(uint64_t)llround(radar_channel_freq_mhz(0, cfg->band == 0 ? cfg->channel : 6) * 1e6),
		(uint64_t)llround(radar_channel_freq_mhz(1, cfg->band == 1 ? cfg->channel : 36) * 1e6),
		(uint64_t)llround(radar_channel_freq_mhz(2, cfg->band == 2 ? cfg->channel : 37) * 1e6),
	};
	uint32_t outs[MT7996_PROBE_CTL_RF_OUT_MAX];

	if (radio_wait_running(io, 5000, err) || radio_put_eeprom(io, eeprom, err) ||
	    radio_cmd(io, "bringup", RADIO_OP_BRINGUP, 0, 0, 0, 0, 60000, err))
		return -1;
	for (uint32_t b = 0; b < 3; b++) {
		if (radio_rf(io, MT7996_PROBE_CTL_RF_FILTER, b, 40, 0, NULL, err) < 0 ||
		    radio_cmd(io, "setup", RADIO_OP_SETUP, b, (uint32_t)lo[b], (uint32_t)(lo[b] >> 32), 0, 60000, err) ||
		    radio_cmd(io, "capture", RADIO_OP_CAPTURE, b, 0, 0, 0, 60000, err))
			return -1;
	}
	uint32_t band = (uint32_t)cfg->band;

	if (radio_cmd(io, "select", RADIO_OP_SELECT, band, 0, 0, 0, 60000, err))
		return -1;
	int lna = cfg->gain_auto ? gain_ladder[0][0] : cfg->lna;
	int lpf = cfg->gain_auto ? gain_ladder[0][1] : cfg->lpf;

	if (radio_rf(io, MT7996_PROBE_CTL_RF_GAIN, band, (uint32_t)lna, (uint32_t)lpf, NULL, err) < 0)
		return -1;
	if (radio_rf(io, MT7996_PROBE_CTL_RF_LOCKS, band, 0, 0, outs, err) < 0)
		return -1;
	if (outs[0] & 3u) {
		snprintf(err->text, sizeof(err->text), "band %u synthesizer not locked at %.1f MHz",
			 band, cfg->freq_mhz);
		return -1;
	}
	return 0;
}

static void stream_stop(struct device *d, const struct radio_io *io, uint32_t req)
{
	struct radio_err err;
	uint32_t res;

	while (!atomic_load(&d->done)) {
		pthread_kill(d->pump, SIGUSR1);
		usleep(10000);
	}
	pthread_join(d->pump, NULL);
	for (int waited = 0; waited < 4000 && radio_acked(io, req, &res, &err) == 0; waited += 100)
		usleep(100000);
}

static int stream_start(struct device *d, const struct radio_io *io, int dual_rx,
			uint32_t *req, struct radio_err *err)
{
	const uint32_t args[4] = {
		RADIO_PACKING_RAW,
		dual_rx ? RADIO_STREAM_PATHS_TWO : RADIO_STREAM_PATHS_ONE,
		0, 0,
	};
	uint32_t res = 0, word = 0;

	if (radio_post(io, RADIO_OP_STREAM, args, req, err))
		return -1;
	usleep(50000);
	int ack = radio_acked(io, *req, &res, err);

	if (ack != 0) {
		if (ack > 0)
			snprintf(err->text, sizeof(err->text), "WM refused stream (%#x)", res);
		return -1;
	}
	d->rx = (struct w1700k_sdr_stream_rx){
		.timeout_ms = W1700K_SDR_STREAM_TIMEOUT_MAX,
		.idle_ms = 300,
		.go_address = MT7996_PROBE_WM_GO,
		.go_value = MT7996_PROBE_GO_MAGIC,
		.stop_address = MT7996_PROBE_WM_GO,
		.stop_value = MT7996_PROBE_STOP_MAGIC,
	};
	d->rc = 0;
	d->err = 0;
	atomic_store(&d->done, 0);
	if (pthread_create(&d->pump, NULL, pump_main, d) != 0) {
		const uint32_t stop_addr = MT7996_PROBE_WM_GO, stop_val = MT7996_PROBE_STOP_MAGIC;

		io->ctl(io->ctx, &stop_addr, &stop_val, 1, 0, NULL, 0);
		snprintf(err->text, sizeof(err->text), "cannot create pump thread");
		return -1;
	}
	for (int waited = 0; waited < 10000 && !g_stop; waited += 100) {
		usleep(100000);
		if (atomic_load(&d->done))
			break;
		if (!io->ctl(io->ctx, NULL, NULL, 0, MT7996_PROBE_WM_GO, &word, 1) && !word)
			return 0;
	}
	stream_stop(d, io, *req);
	snprintf(err->text, sizeof(err->text), g_stop ? "stopped while starting stream" : "producer did not take go word");
	return -1;
}

/* ---- CSI callback & streaming DSP worker thread ----------------------------------------------- */

static void on_csi_obs(void *ctx, const struct radar_csi_obs *obs)
{
	struct app_ctx *app = ctx;

	radar_doppler_push(app->dopp, obs);
}

static void *dsp_thread_main(void *arg)
{
	struct app_ctx *app = arg;
	struct device *d = &app->dev;
	const struct timespec nap = { 0, 300000 };
	uint64_t seq = app->start_seq;
	double samp_per_slice = app->cfg.dual_rx ? 1024.0 : 2048.0;
	double dt_slice = samp_per_slice / RADAR_RAW_FS_HZ;
	int was_active = 0;

	exclude_pump_cpu(app->o.pump_cpu);
	setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), -5);
	atomic_store_explicit(&app->dsp_seq, seq, memory_order_relaxed);

	while (!atomic_load_explicit(&app->dsp_stop, memory_order_relaxed)) {
		if (atomic_exchange_explicit(&app->dsp_reset_csi, 0, memory_order_acquire)) {
			was_active = 0;
			radar_csi_reset(app->csi);
		}
		uint64_t done = ring_completed(d);

		if (seq >= done) {
			atomic_store_explicit(&app->dsp_seq, seq, memory_order_relaxed);
			nanosleep(&nap, NULL);
			continue;
		}
		if (done - seq + d->slots + 32 >= d->n_slices) {
			uint64_t jump = done - d->slots - 64;

			if (jump > seq) {
				pthread_mutex_lock(&app->lock);
				app->stats.slices_lost += jump - seq;
				pthread_mutex_unlock(&app->lock);
				seq = jump;
				was_active = 0;
				radar_csi_reset(app->csi);
			}
		}
		const uint32_t *w = ring_slice(d, seq);

		if (!w) {
			seq++;
			continue;
		}
		if (radar_csi_slice_active(app->csi, w, RADAR_SLICE_WORDS)) {
			if (!was_active && seq > app->start_seq) {
				const uint32_t *prev = ring_slice(d, seq - 1);

				if (prev)
					radar_csi_feed_raw14(app->csi, prev, RADAR_SLICE_WORDS,
							     (double)(seq - 1 - app->start_seq) * dt_slice);
			}
			double slice_t = (double)(seq - app->start_seq) * dt_slice;

			radar_csi_feed_raw14(app->csi, w, RADAR_SLICE_WORDS, slice_t);
			was_active = 1;
		} else {
			was_active = 0;
		}
		seq++;
		if ((seq & 63u) == 0) {
			atomic_store_explicit(&app->dsp_seq, seq, memory_order_relaxed);
			pthread_mutex_lock(&app->lock);
			app->stats.slices += 64;
			pthread_mutex_unlock(&app->lock);
		}
	}
	return NULL;
}

static int start_dsp_thread(struct app_ctx *app)
{
	pthread_attr_t attr;

	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, 1u << 20);
	atomic_store(&app->dsp_stop, 0);
	atomic_store_explicit(&app->dsp_reset_csi, 0, memory_order_relaxed);
	int rc = pthread_create(&app->dsp_thr, &attr, dsp_thread_main, app);

	pthread_attr_destroy(&attr);
	if (rc == 0)
		app->dsp_started = 1;
	return rc;
}

/* ---- HTTP callbacks --------------------------------------------------------------------------- */

static int is_valid_channel(int band, int ch)
{
	if (band == 0)
		return ch >= 1 && ch <= 14;
	if (band == 1)
		return ch >= 32 && ch <= 177;
	if (band == 2)
		return ch >= 1 && ch <= 233;
	return 0;
}

static void json_escape_str(const char *src, char *dst, size_t cap)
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

static void *http_thread_main(void *arg)
{
	struct app_ctx *app = arg;

	exclude_pump_cpu(app->o.pump_cpu);
	while (!g_stop)
		radar_http_poll_once(app->http, 50);
	return NULL;
}

static int http_on_status(void *ctx, char *buf, size_t cap)
{
	struct app_ctx *app = ctx;
	struct radar_frame *f = malloc(sizeof(*f));
	struct radar_config cfg;
	struct radar_stats st;
	struct aoa_cal aoa_cal;
	char state_s[32], err_s[256], err_esc[241];

	if (!f)
		return 0;
	pthread_mutex_lock(&app->lock);
	*f = app->last_frame;
	cfg = app->cfg;
	st = app->stats;
	aoa_cal = app->aoa_cal;
	memcpy(state_s, app->state_str, sizeof(state_s));
	state_s[sizeof(state_s) - 1] = '\0';
	memcpy(err_s, app->error_str, sizeof(err_s));
	err_s[sizeof(err_s) - 1] = '\0';
	pthread_mutex_unlock(&app->lock);

	json_escape_str(err_s, err_esc, sizeof(err_esc));
	char *fjson = malloc(20480);

	if (!fjson) {
		free(f);
		return 0;
	}
	int flen = radar_format_frame_json(f, fjson, 20480);
	int band = (cfg.band >= 0 && cfg.band < AOA_BAND_COUNT) ? cfg.band : AOA_BAND_5G;
	const struct aoa_band_cal *bc = &aoa_cal.band[band];
	int n = snprintf(buf, cap,
			 "{\"state\":\"%.31s\",\"error\":\"%s\",\"clients\":%d,"
			 "\"config\":{\"band\":%d,\"channel\":%d,\"freq_mhz\":%.1f,"
			 "\"dual_rx\":%s,\"csi_mode\":%d,\"sense_mode\":%d,\"doppler_span_hz\":%.1f,"
			 "\"sensitivity\":%.2f,\"gain_auto\":%s,\"lna\":%d,\"lpf\":%d,"
			 "\"target_source_id\":%d},"
			 "\"aoa\":{\"enabled\":%s,\"band\":%d,\"d_mm\":%.2f,\"phi0_rad\":%.6f,"
			 "\"phi0_deg\":%.1f,\"calibrated\":%s,\"mirror_ambiguous\":true,"
			 "\"valid\":%s,\"bearing_deg\":%.1f,\"mirror_deg\":%.1f,"
			 "\"phase_deg\":%.1f,\"coherence\":%.3f},"
			 "\"stats\":{\"slices\":%llu,\"slices_lost\":%llu,\"triggers\":%llu,"
			 "\"ltf_ok\":%llu,\"mac_decoded\":%llu,\"csi_obs\":%llu,"
			 "\"peak_adc\":%d,\"eff_lna\":%d,\"eff_lpf\":%d},"
			 "\"frame\":%s}\n",
			 state_s, err_esc, radar_http_client_count(app->http),
			 cfg.band, cfg.channel, cfg.freq_mhz,
			 cfg.dual_rx ? "true" : "false", cfg.csi_mode, cfg.sense_mode,
			 (double)cfg.doppler_span_hz, (double)cfg.sensitivity,
			 cfg.gain_auto ? "true" : "false", cfg.lna, cfg.lpf, cfg.target_source_id,
			 cfg.dual_rx ? "true" : "false", band, bc->d_mm, bc->phi0_rad,
			 bc->phi0_rad * (180.0 / M_PI), bc->calibrated ? "true" : "false",
			 f->aoa_valid ? "true" : "false", (double)f->bearing_deg,
			 (double)f->mirror_deg, (double)f->phase_deg, (double)f->coherence,
			 (unsigned long long)st.slices, (unsigned long long)st.slices_lost,
			 (unsigned long long)st.triggers, (unsigned long long)st.ltf_ok,
			 (unsigned long long)st.mac_decoded, (unsigned long long)st.csi_obs,
			 st.peak_adc, st.eff_lna, st.eff_lpf,
			 flen > 0 ? fjson : "{}");
	free(fjson);
	free(f);
	return (n > 0 && (size_t)n < cap) ? n : 0;
}

static const char *json_skip_ws(const char *p)
{
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	return p;
}

static int json_parse_string(const char **pp, char *out, size_t cap)
{
	const char *p = *pp;

	if (*p != '"')
		return 0;
	p++;
	size_t i = 0;

	while (*p && *p != '"') {
		if (*p == '\\') {
			p++;
			if (!*p)
				return 0;
			char ch;

			switch (*p) {
			case '"': ch = '"'; break;
			case '\\': ch = '\\'; break;
			case '/': ch = '/'; break;
			case 'b': ch = '\b'; break;
			case 'f': ch = '\f'; break;
			case 'n': ch = '\n'; break;
			case 'r': ch = '\r'; break;
			case 't': ch = '\t'; break;
			default: return 0;
			}
			if (i + 1 >= cap)
				return 0;
			out[i++] = ch;
			p++;
			continue;
		}
		if ((unsigned char)*p < 0x20 || i + 1 >= cap)
			return 0;
		out[i++] = *p++;
	}
	if (*p != '"')
		return 0;
	out[i] = '\0';
	*pp = p + 1;
	return 1;
}

static int json_parse_bool(const char **pp, int *out)
{
	const char *p = *pp;

	if (!strncmp(p, "true", 4) && !isalnum((unsigned char)p[4]) && p[4] != '_') {
		*out = 1;
		*pp = p + 4;
		return 1;
	}
	if (!strncmp(p, "false", 5) && !isalnum((unsigned char)p[5]) && p[5] != '_') {
		*out = 0;
		*pp = p + 5;
		return 1;
	}
	return 0;
}

static int json_parse_int(const char **pp, int *out)
{
	const char *p = *pp;

	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	errno = 0;
	char *end = NULL;
	long v = strtol(p, &end, 10);

	if (end == p || errno == ERANGE || v < -2147483647L || v > 2147483647L)
		return 0;
	if (*end == '.' || *end == 'e' || *end == 'E' || isalnum((unsigned char)*end) || *end == '_')
		return 0;
	*out = (int)v;
	*pp = end;
	return 1;
}

static int json_parse_double(const char **pp, double *out)
{
	const char *p = *pp;

	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	errno = 0;
	char *end = NULL;
	double v = strtod(p, &end);

	if (end == p || errno == ERANGE || !isfinite(v))
		return 0;
	if (isalnum((unsigned char)*end) || *end == '_' || *end == '.')
		return 0;
	*out = v;
	*pp = end;
	return 1;
}

static int json_parse_flag(const char **pp, int *out)
{
	int bv = 0, iv = 0;

	if (json_parse_bool(pp, &bv)) {
		*out = bv ? 1 : 0;
		return 1;
	}
	if (json_parse_int(pp, &iv) && (iv == 0 || iv == 1)) {
		*out = iv;
		return 1;
	}
	return 0;
}

static int http_on_control(void *ctx, const char *body, char *err, size_t err_cap)
{
	struct app_ctx *app = ctx;
	int has_band = 0, req_band = 0;
	int has_ch = 0, req_ch = 0;
	int has_csi = 0, req_csi = 0;
	int has_sense = 0, req_sense = 0;
	int has_span = 0;
	double req_span = 0.0;
	int has_sens = 0;
	double req_sens = 0.0;
	int has_target = 0, req_target = 0;
	int has_gain_auto = 0, req_gain_auto = 0;
	int has_lna = 0, req_lna = 0;
	int has_lpf = 0, req_lpf = 0;
	int req_reset = 0;

	const char *p = json_skip_ws(body ? body : "");

	if (*p != '{') {
		snprintf(err, err_cap, "invalid JSON object");
		return -1;
	}
	p = json_skip_ws(p + 1);
	if (*p != '}') {
		for (;;) {
			char key[32];
			int iv = 0;
			double dv = 0.0;

			if (!json_parse_string(&p, key, sizeof(key))) {
				snprintf(err, err_cap, "invalid JSON key");
				return -1;
			}
			p = json_skip_ws(p);
			if (*p != ':') {
				snprintf(err, err_cap, "expected ':'");
				return -1;
			}
			p = json_skip_ws(p + 1);

			if (!strcmp(key, "band")) {
				if (!json_parse_int(&p, &iv) || iv < 0 || iv > 2) {
					snprintf(err, err_cap, "band must be 0, 1, or 2");
					return -1;
				}
				has_band = 1;
				req_band = iv;
			} else if (!strcmp(key, "channel")) {
				if (!json_parse_int(&p, &iv)) {
					snprintf(err, err_cap, "channel must be an integer");
					return -1;
				}
				has_ch = 1;
				req_ch = iv;
			} else if (!strcmp(key, "csi_mode")) {
				if (!json_parse_int(&p, &iv) || iv < 0 || iv > 2) {
					snprintf(err, err_cap, "csi_mode must be 0, 1, or 2");
					return -1;
				}
				has_csi = 1;
				req_csi = iv;
			} else if (!strcmp(key, "sense_mode")) {
				if (!json_parse_int(&p, &iv) || (iv != RADAR_MODE_DETAIL && iv != RADAR_MODE_RANGE)) {
					snprintf(err, err_cap, "sense_mode must be 0 (detail) or 1 (range)");
					return -1;
				}
				has_sense = 1;
				req_sense = iv;
			} else if (!strcmp(key, "doppler_span_hz")) {
				if (!json_parse_double(&p, &dv) || dv < 5.0 || dv > 100.0) {
					snprintf(err, err_cap, "doppler_span_hz must be between 5 and 100");
					return -1;
				}
				has_span = 1;
				req_span = dv;
			} else if (!strcmp(key, "sensitivity")) {
				if (!json_parse_double(&p, &dv) || dv < 0.25 || dv > 4.0) {
					snprintf(err, err_cap, "sensitivity must be between 0.25 and 4.0");
					return -1;
				}
				has_sens = 1;
				req_sens = dv;
			} else if (!strcmp(key, "target_source_id")) {
				if (!json_parse_int(&p, &iv) || iv < -1) {
					snprintf(err, err_cap, "target_source_id must be >= -1");
					return -1;
				}
				has_target = 1;
				req_target = iv;
			} else if (!strcmp(key, "gain_auto")) {
				if (!json_parse_flag(&p, &iv)) {
					snprintf(err, err_cap, "gain_auto must be boolean or 0/1");
					return -1;
				}
				has_gain_auto = 1;
				req_gain_auto = iv;
			} else if (!strcmp(key, "lna")) {
				if (!json_parse_int(&p, &iv) || iv < 0 || iv > 4) {
					snprintf(err, err_cap, "lna must be between 0 and 4");
					return -1;
				}
				has_lna = 1;
				req_lna = iv;
			} else if (!strcmp(key, "lpf")) {
				if (!json_parse_int(&p, &iv) || iv < 0 || iv > 9) {
					snprintf(err, err_cap, "lpf must be between 0 and 9");
					return -1;
				}
				has_lpf = 1;
				req_lpf = iv;
			} else if (!strcmp(key, "reset")) {
				if (!json_parse_flag(&p, &iv)) {
					snprintf(err, err_cap, "reset must be boolean or 0/1");
					return -1;
				}
				if (iv)
					req_reset = 1;
			} else {
				snprintf(err, err_cap, "unknown control key: %s", key);
				return -1;
			}

			p = json_skip_ws(p);
			if (*p == ',') {
				p = json_skip_ws(p + 1);
				continue;
			}
			if (*p == '}')
				break;
			snprintf(err, err_cap, "malformed JSON object");
			return -1;
		}
	}
	p = json_skip_ws(p + 1);
	if (*p != '\0') {
		snprintf(err, err_cap, "trailing data after JSON object");
		return -1;
	}

	pthread_mutex_lock(&app->lock);
	struct radar_config nc = app->cfg;
	int band_changed = 0, ch_changed = 0, gain_changed = 0, reset_dopp = req_reset;

	if (has_band && req_band != nc.band) {
		nc.band = req_band;
		nc.channel = radar_default_channel(req_band);
		band_changed = 1;
		reset_dopp = 1;
	}
	if (has_ch) {
		if (!is_valid_channel(nc.band, req_ch)) {
			pthread_mutex_unlock(&app->lock);
			snprintf(err, err_cap, "invalid channel %d for band %d", req_ch, nc.band);
			return -1;
		}
		if (req_ch != nc.channel) {
			nc.channel = req_ch;
			ch_changed = 1;
			reset_dopp = 1;
		}
	}
	nc.freq_mhz = radar_channel_freq_mhz(nc.band, nc.channel);

	if (has_csi)
		nc.csi_mode = req_csi;
	if (has_sense)
		nc.sense_mode = req_sense;
	if (has_span)
		nc.doppler_span_hz = (float)req_span;
	if (has_sens)
		nc.sensitivity = (float)req_sens;
	if (has_target)
		nc.target_source_id = req_target;
	if (has_gain_auto) {
		nc.gain_auto = req_gain_auto;
		gain_changed = 1;
	}
	if (has_lna) {
		nc.lna = req_lna;
		gain_changed = 1;
	}
	if (has_lpf) {
		nc.lpf = req_lpf;
		gain_changed = 1;
	}

	app->cfg = nc;
	if (band_changed)
		app->pending_band_switch = 1;
	else if (ch_changed)
		app->pending_retune = 1;
	if (gain_changed)
		app->pending_gain = 1;
	pthread_mutex_unlock(&app->lock);

	radar_doppler_set_config(app->dopp, &nc);
	if (reset_dopp)
		radar_doppler_reset(app->dopp);
	return 0;
}

static int http_on_aoa(void *ctx, const char *method, const char *body, char *resp, size_t resp_cap)
{
	struct app_ctx *app = ctx;

	if (!strcmp(method, "GET")) {
		pthread_mutex_lock(&app->lock);
		struct aoa_cal cal = app->aoa_cal;
		struct radar_config cfg = app->cfg;
		int valid = app->last_frame.aoa_valid;
		float bearing = app->last_frame.bearing_deg;
		float mirror = app->last_frame.mirror_deg;
		float phase = app->last_frame.phase_deg;
		float coh = app->last_frame.coherence;
		pthread_mutex_unlock(&app->lock);

		int b = (cfg.band >= 0 && cfg.band < AOA_BAND_COUNT) ? cfg.band : AOA_BAND_5G;
		const struct aoa_band_cal *bc = &cal.band[b];

		snprintf(resp, resp_cap,
			 "{\"ok\":true,\"aoa\":{\"enabled\":%s,\"band\":%d,\"d_mm\":%.2f,"
			 "\"phi0_rad\":%.6f,\"phi0_deg\":%.1f,\"calibrated\":%s,"
			 "\"mirror_ambiguous\":true,\"valid\":%s,\"bearing_deg\":%.1f,"
			 "\"mirror_deg\":%.1f,\"phase_deg\":%.1f,\"coherence\":%.3f}}\n",
			 cfg.dual_rx ? "true" : "false", b, bc->d_mm, bc->phi0_rad,
			 bc->phi0_rad * (180.0 / M_PI), bc->calibrated ? "true" : "false",
			 valid ? "true" : "false", (double)bearing, (double)mirror,
			 (double)phase, (double)coh);
		return 200;
	}

	int iv = 0;
	double dv = 0.0;
	int do_reset = 0, reset_sp = 0, do_cal = 0, has_d = 0, has_ph = 0, has_src = 0, any_key = 0;
	int req_band = -1, src_id = -1;
	double new_d_mm = 0.0, cal_phi_rad = 0.0;

	const char *bp = json_skip_ws(body ? body : "");

	if (*bp == '\0') {
		do_cal = 1;
	} else {
		if (*bp != '{') {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"invalid JSON object\"}\n");
			return 400;
		}
		bp = json_skip_ws(bp + 1);
		if (*bp != '}') {
			for (;;) {
				char key[32];

				if (!json_parse_string(&bp, key, sizeof(key))) {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"invalid JSON key\"}\n");
					return 400;
				}
				bp = json_skip_ws(bp);
				if (*bp != ':') {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"expected ':'\"}\n");
					return 400;
				}
				bp = json_skip_ws(bp + 1);

				if (!strcmp(key, "band")) {
					if (!json_parse_int(&bp, &iv) || iv < 0 || iv >= AOA_BAND_COUNT) {
						snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"band must be 0, 1, or 2\"}\n");
						return 400;
					}
					req_band = iv;
				} else if (!strcmp(key, "reset")) {
					if (!json_parse_flag(&bp, &iv)) {
						snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"reset must be boolean or 0/1\"}\n");
						return 400;
					}
					any_key = 1;
					if (iv)
						do_reset = 1;
				} else if (!strcmp(key, "reset_spacing")) {
					if (!json_parse_flag(&bp, &iv)) {
						snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"reset_spacing must be boolean or 0/1\"}\n");
						return 400;
					}
					any_key = 1;
					if (iv)
						reset_sp = 1;
				} else if (!strcmp(key, "d_mm")) {
					if (!json_parse_double(&bp, &dv)) {
						snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"d_mm must be a finite number\"}\n");
						return 400;
					}
					any_key = 1;
					has_d = 1;
					new_d_mm = dv;
				} else if (!strcmp(key, "phase_rad")) {
					if (!json_parse_double(&bp, &dv)) {
						snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"phase_rad must be a finite number\"}\n");
						return 400;
					}
					any_key = 1;
					has_ph = 1;
					cal_phi_rad = dv;
				} else if (!strcmp(key, "phase_deg")) {
					if (!json_parse_double(&bp, &dv)) {
						snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"phase_deg must be a finite number\"}\n");
						return 400;
					}
					any_key = 1;
					has_ph = 1;
					cal_phi_rad = dv * (M_PI / 180.0);
				} else if (!strcmp(key, "source_id")) {
					if (!json_parse_int(&bp, &iv)) {
						snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"source_id must be an integer\"}\n");
						return 400;
					}
					any_key = 1;
					has_src = 1;
					src_id = iv;
				} else if (!strcmp(key, "calibrate")) {
					if (!json_parse_flag(&bp, &iv)) {
						snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"calibrate must be boolean or 0/1\"}\n");
						return 400;
					}
					any_key = 1;
					if (iv)
						do_cal = 1;
				} else if (!strcmp(key, "boresight")) {
					if (!json_parse_flag(&bp, &iv)) {
						snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"boresight must be boolean or 0/1\"}\n");
						return 400;
					}
					any_key = 1;
					if (iv)
						do_cal = 1;
				} else {
					snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"unknown aoa key\"}\n");
					return 400;
				}

				bp = json_skip_ws(bp);
				if (*bp == ',') {
					bp = json_skip_ws(bp + 1);
					continue;
				}
				if (*bp == '}')
					break;
				snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"malformed JSON object\"}\n");
				return 400;
			}
		}
		bp = json_skip_ws(bp + 1);
		if (*bp != '\0') {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"trailing data after JSON object\"}\n");
			return 400;
		}
		if (has_src && !has_ph)
			do_cal = 1;
		if (!any_key) {
			if (req_band >= 0) {
				snprintf(resp, resp_cap,
					 "{\"ok\":false,\"error\":\"specify calibrate, phase_deg/phase_rad, d_mm, or reset\"}\n");
				return 400;
			}
			do_cal = 1;
		}
	}

	pthread_mutex_lock(&app->lock);
	struct aoa_cal cal = app->aoa_cal;
	struct radar_config cfg = app->cfg;
	int active_band = (cfg.band >= 0 && cfg.band < AOA_BAND_COUNT) ? cfg.band : AOA_BAND_5G;
	int band = (req_band >= 0) ? req_band : active_band;

	if (do_cal && !has_ph && req_band >= 0 && req_band != active_band) {
		pthread_mutex_unlock(&app->lock);
		snprintf(resp, resp_cap,
			 "{\"ok\":false,\"error\":\"cannot live-calibrate inactive band\"}\n");
		return 400;
	}

	if (do_reset)
		aoa_cal_reset_band(&cal, band, reset_sp);
	if (has_d) {
		if (aoa_cal_set_spacing(&cal, band, new_d_mm) != 0) {
			pthread_mutex_unlock(&app->lock);
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"d_mm must be between 1 and 2000\"}\n");
			return 400;
		}
	}
	if (has_ph) {
		if (aoa_calibrate_boresight(&cal, band, cal_phi_rad) != 0) {
			pthread_mutex_unlock(&app->lock);
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"invalid calibration phase\"}\n");
			return 400;
		}
	} else if (do_cal) {
		float raw_phi = 0.0f, coh = 0.0f;

		if (radar_doppler_get_source_raw_phase(app->dopp, has_src ? src_id : -1, &raw_phi, &coh) != 0) {
			pthread_mutex_unlock(&app->lock);
			snprintf(resp, resp_cap,
				 "{\"ok\":false,\"error\":\"no coherent dual-RX illuminator available to calibrate\"}\n");
			return 400;
		}
		aoa_calibrate_boresight(&cal, band, (double)raw_phi);
	}
	app->aoa_cal = cal;
	radar_doppler_set_aoa_cal(app->dopp, &cal);
	const char *save_path = (app->o.aoa_cal_path && *app->o.aoa_cal_path)
					? app->o.aoa_cal_path
					: AOA_RUN_CAL_PATH;
	int saved = (aoa_cal_save_atomic(&cal, save_path) == 0);
	pthread_mutex_unlock(&app->lock);

	const struct aoa_band_cal *bc = &cal.band[band];

	snprintf(resp, resp_cap,
		 "{\"ok\":true,\"saved\":%s,\"aoa\":{\"enabled\":%s,\"band\":%d,\"d_mm\":%.2f,"
		 "\"phi0_rad\":%.6f,\"phi0_deg\":%.1f,\"calibrated\":%s,\"mirror_ambiguous\":true}}\n",
		 saved ? "true" : "false", cfg.dual_rx ? "true" : "false", band, bc->d_mm,
		 bc->phi0_rad, bc->phi0_rad * (180.0 / M_PI), bc->calibrated ? "true" : "false");
	return 200;
}

static void write_atomic_str(const char *path, const char *data, size_t len)
{
	char tmp[PATH_MAX];

	if (!path || !*path)
		return;
	if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid()) >= (int)sizeof(tmp))
		return;
	FILE *f = fopen(tmp, "w");

	if (!f)
		return;
	fwrite(data, 1, len, f);
	if (fclose(f) == 0)
		rename(tmp, path);
	else
		unlink(tmp);
}

static int state_owned_by_other(const char *path, const char *self_session, char *owner, size_t owner_cap)
{
	if (owner && owner_cap > 0)
		owner[0] = '\0';
	if (!path || !*path)
		return 0;
	FILE *f = fopen(path, "r");

	if (!f)
		return 0;
	char buf[4096];
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);

	fclose(f);
	buf[n] = '\0';
	if (n == 0)
		return 0;

	char sess[32] = "", fboot[64] = "";
	int pid = 0;
	int have_sess = 0, have_boot = 0, have_pid = 0;
	const char *p = json_skip_ws(buf);

	if (*p != '{')
		return 0;
	p++;
	int depth = 1;
	int expect_key = 1;

	while (*p && depth > 0) {
		p = json_skip_ws(p);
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
		if (depth == 1 && *p == ',') {
			expect_key = 1;
			p++;
			continue;
		}
		if (depth == 1 && *p == ':') {
			expect_key = 0;
			p++;
			continue;
		}
		if (*p == '"') {
			char key[32];
			const char *ks = p;

			if (depth == 1 && expect_key && json_parse_string(&p, key, sizeof(key))) {
				const char *q = json_skip_ws(p);

				expect_key = 0;
				if (*q == ':') {
					q = json_skip_ws(q + 1);
					if (!strcmp(key, "session") && json_parse_string(&q, sess, sizeof(sess))) {
						have_sess = 1;
						p = q;
						continue;
					}
					if (!strcmp(key, "boot_id") && json_parse_string(&q, fboot, sizeof(fboot))) {
						have_boot = 1;
						p = q;
						continue;
					}
					if (!strcmp(key, "pid") && json_parse_int(&q, &pid)) {
						have_pid = 1;
						p = q;
						continue;
					}
				}
			} else {
				p = ks + 1;
				while (*p && *p != '"') {
					if (*p == '\\' && p[1])
						p += 2;
					else
						p++;
				}
				if (*p == '"')
					p++;
			}
			continue;
		}
		p++;
	}
	if (!have_sess || !sess[0])
		return 0;
	if (!strcmp(sess, self_session) && (!have_pid || pid <= 0))
		return 0;
	if (have_boot && fboot[0]) {
		char cur_boot[64] = "";
		FILE *bf = fopen("/proc/sys/kernel/random/boot_id", "r");

		if (bf) {
			if (fscanf(bf, "%63s", cur_boot) != 1)
				cur_boot[0] = '\0';
			fclose(bf);
		}
		if (cur_boot[0] && strcmp(cur_boot, fboot) != 0)
			return 0;
	}
	if (have_pid && pid > 0) {
		if (pid == (int)getpid())
			return 0;
		if (kill((pid_t)pid, 0) < 0 && errno == ESRCH)
			return 0;
	}
	static const char *const busy_sessions[] = {
		"sniffer", "elrs", "esb", "droneid", "spectrum",
		"radar", "tx", "ddc", "fpv", "auracast", "ism", "sdr",
	};

	for (size_t i = 0; i < sizeof(busy_sessions) / sizeof(busy_sessions[0]); i++) {
		if (!strcmp(sess, busy_sessions[i])) {
			if (owner && owner_cap > 0)
				snprintf(owner, owner_cap, "%s", sess);
			return 1;
		}
	}
	return 0;
}

static void write_status_file(struct app_ctx *app)
{
	if (app->o.status_path && *app->o.status_path) {
		char *jbuf = malloc(24576);

		if (jbuf) {
			int n = http_on_status(app, jbuf, 24576);

			if (n > 0)
				write_atomic_str(app->o.status_path, jbuf, (size_t)n);
			free(jbuf);
		}
	}
	if (app->state_owned && app->o.state_path && *app->o.state_path && !app->o.demo) {
		struct radar_config cfg;
		char boot[64] = "";
		FILE *bf = fopen("/proc/sys/kernel/random/boot_id", "r");

		if (bf) {
			if (fscanf(bf, "%63s", boot) != 1)
				boot[0] = '\0';
			fclose(bf);
		}
		pthread_mutex_lock(&app->lock);
		cfg = app->cfg;
		pthread_mutex_unlock(&app->lock);
		char sbuf[512];
		int n = snprintf(sbuf, sizeof(sbuf),
				 "{\"boot_id\":\"%s\",\"session\":\"radar\",\"owner\":\"w1700k-radar\",\"pid\":%ld,"
				 "\"port\":%d,\"band\":%d,\"channel\":%d,\"lo_hz\":%llu,\"dual_rx\":%s}\n",
				 boot, (long)getpid(), radar_http_bound_port(app->http), cfg.band, cfg.channel,
				 (unsigned long long)llround(cfg.freq_mhz * 1e6),
				 cfg.dual_rx ? "true" : "false");

		if (n > 0 && (size_t)n < sizeof(sbuf))
			write_atomic_str(app->o.state_path, sbuf, (size_t)n);
	}
}

/* ---- Demo & Offline Replay Modes -------------------------------------------------------------- */

static int run_demo(struct app_ctx *app)
{
	pthread_mutex_lock(&app->lock);
	snprintf(app->state_str, sizeof(app->state_str), "demo");
	pthread_mutex_unlock(&app->lock);

	double t0 = mono_s();
	double next_pkt = 0.0, next_aux = 0.0, next_frame = 0.0;
	const uint8_t fake_mac[6] = { 0x02, 0x00, 0x00, 0x17, 0x00, 0x01 };
	const uint8_t aux_mac[2][6] = {
		{ 0x02, 0x00, 0x00, 0x17, 0x00, 0x02 },
		{ 0x02, 0x00, 0x00, 0x17, 0x00, 0x03 },
	};
	const float aux_snr[2] = { 21.0f, 18.0f };
	const float aux_cfo[2] = { -4200.0f, 6800.0f };
	const double aux_ph[2] = { 2.1, -1.6 };

	while (!g_stop) {
		double t = mono_s() - t0;

		while (next_pkt <= t) {
			struct radar_csi_obs obs;

			memset(&obs, 0, sizeof(obs));
			obs.t_s = next_pkt;
			memcpy(obs.ta, fake_mac, 6);
			obs.have_ta = 1;
			obs.fc_type = 0;
			obs.fc_subtype = 8;	/* Beacon */
			obs.snr_db = 24.0f;
			obs.rssi0_dbfs = -32.0f;
			obs.rssi1_dbfs = -34.0f;
			obs.cfo_hz = 1250.0f;
			obs.dual_rx = 1;

			/* Cycle between quiet breathing (0..6s), approaching walk (+14 Hz, 6..12s),
			 * and receding walk (-16 Hz, 12..18s). */
			double cyc = fmod(next_pkt, 18.0);
			double phi_lo = fmod(next_pkt * 137.5, 6.2831853);	/* Random per-packet LO phase */
			radar_cf lo_rot = (float)cos(phi_lo) + I * (float)sin(phi_lo);

			for (int k = 0; k < RADAR_SUBCARRIERS; k++) {
				double fk = (double)(k - 26) * 0.08;
				radar_cf h0 = ((float)cos(fk) + I * (float)sin(fk)) * lo_rot;
				radar_cf dyn = 0;

				if (cyc < 6.0) {
					double bph = 0.35 * sin(2.0 * M_PI * 0.28 * next_pkt);

					dyn = 0.12f * ((float)cos(bph) + I * (float)sin(bph));
				} else if (cyc < 12.0) {
					double ph = 2.0 * M_PI * 14.0 * next_pkt + fk * 0.5;

					dyn = 0.45f * ((float)cos(ph) + I * (float)sin(ph));
				} else {
					double ph = -2.0 * M_PI * 16.0 * next_pkt - fk * 0.5;

					dyn = 0.45f * ((float)cos(ph) + I * (float)sin(ph));
				}
				radar_cf h1 = (0.85f * ((float)cos(fk + 0.7) + I * (float)sin(fk + 0.7)) + dyn) * lo_rot;

				obs.h0[k] = h0 * 1200.0f;
				obs.h1[k] = h1 * 1200.0f;
			}
			radar_doppler_push(app->dopp, &obs);
			next_pkt += 0.010;	/* 100 Hz synthetic packet stream */
		}
		while (next_aux <= t) {
			double cyc = fmod(next_aux, 18.0);

			for (int a = 0; a < 2; a++) {
				struct radar_csi_obs obs;

				memset(&obs, 0, sizeof(obs));
				obs.t_s = next_aux + 0.003 * (double)(a + 1);
				memcpy(obs.ta, aux_mac[a], 6);
				obs.have_ta = 1;
				obs.fc_type = 0;
				obs.fc_subtype = 8;	/* Beacon */
				obs.snr_db = aux_snr[a];
				obs.rssi0_dbfs = -38.0f - 4.0f * (float)a;
				obs.rssi1_dbfs = -40.0f - 4.0f * (float)a;
				obs.cfo_hz = aux_cfo[a];
				obs.dual_rx = 1;
				double phi_lo = fmod((next_aux + (double)(a + 1)) * 91.3, 6.2831853);
				radar_cf lo_rot = (float)cos(phi_lo) + I * (float)sin(phi_lo);

				for (int k = 0; k < RADAR_SUBCARRIERS; k++) {
					double fk = (double)(k - 26) * 0.06;
					radar_cf h0 = ((float)cos(fk) + I * (float)sin(fk)) * lo_rot;
					radar_cf dyn = 0;

					if (a == 0 && cyc >= 6.0 && cyc < 12.0) {
						double ph = 2.0 * M_PI * 3.5 * next_aux + fk * 0.3;

						dyn = 0.35f * ((float)cos(ph) + I * (float)sin(ph));
					}
					radar_cf h1 = (0.85f * ((float)cos(fk + aux_ph[a]) + I * (float)sin(fk + aux_ph[a])) + dyn) * lo_rot;

					obs.h0[k] = h0 * 1000.0f;
					obs.h1[k] = h1 * 1000.0f;
				}
				radar_doppler_push(app->dopp, &obs);
			}
			next_aux += 0.100;	/* ~10 Hz auxiliary Beacons for Range spatial map */
		}
		if (t >= next_frame) {
			struct radar_frame *f = malloc(sizeof(*f));

			if (f) {
				radar_doppler_compute(app->dopp, t, f);
				f->wall_ms = wall_ms();
				pthread_mutex_lock(&app->lock);
				app->last_frame = *f;
				app->stats.csi_obs++;
				pthread_mutex_unlock(&app->lock);
				radar_http_broadcast_frame(app->http, f);
				free(f);
			}
			next_frame = t + 0.1;
		}
		usleep(10000);
	}
	return 0;
}

/* Offline deterministic replay of interleaved cf32 20 Msps file (single or dual-RX pairs).
 * Prints final summary JSON to stdout for automated unit tests. */
static int run_replay(struct app_ctx *app)
{
	FILE *fp = fopen(app->o.replay_path, "rb");

	if (!fp) {
		say("cannot open replay file %s: %s", app->o.replay_path, strerror(errno));
		return 1;
	}
	int dual = app->o.replay_dual;
	struct radar_csi *csi = radar_csi_new(dual, RADAR_OFDM_FS_HZ, on_csi_obs, app);

	if (!csi) {
		fclose(fp);
		return 1;
	}

	radar_cf *buf0 = malloc(2048 * sizeof(*buf0));
	radar_cf *buf1 = malloc(2048 * sizeof(*buf1));
	float *raw = malloc(2048 * 4 * sizeof(*raw));
	struct radar_frame *f = calloc(1, sizeof(*f));

	if (!buf0 || !buf1 || !raw || !f) {
		free(buf0);
		free(buf1);
		free(raw);
		free(f);
		radar_csi_free(csi);
		fclose(fp);
		return 1;
	}
	int64_t total_samp = 0;
	double next_eval = 0.5;

	for (;;) {
		size_t floats_per = dual ? 4u : 2u;
		size_t got = fread(raw, sizeof(float) * floats_per, 2048, fp);

		if (got == 0)
			break;
		for (size_t i = 0; i < got; i++) {
			if (dual) {
				float r0 = isfinite(raw[4 * i]) ? raw[4 * i] : 0.0f;
				float i0 = isfinite(raw[4 * i + 1]) ? raw[4 * i + 1] : 0.0f;
				float r1 = isfinite(raw[4 * i + 2]) ? raw[4 * i + 2] : 0.0f;
				float i1 = isfinite(raw[4 * i + 3]) ? raw[4 * i + 3] : 0.0f;

				buf0[i] = r0 + I * i0;
				buf1[i] = r1 + I * i1;
			} else {
				float r0 = isfinite(raw[2 * i]) ? raw[2 * i] : 0.0f;
				float i0 = isfinite(raw[2 * i + 1]) ? raw[2 * i + 1] : 0.0f;

				buf0[i] = r0 + I * i0;
			}
		}
		double t_start = (double)total_samp / RADAR_OFDM_FS_HZ;

		radar_csi_feed_cf20(csi, buf0, dual ? buf1 : NULL, (int)got, t_start);
		total_samp += (int64_t)got;
		double t_now = (double)total_samp / RADAR_OFDM_FS_HZ;

		if (t_now >= next_eval) {
			radar_doppler_compute(app->dopp, t_now, f);
			next_eval = t_now + 0.1;
		}
	}
	fclose(fp);
	double t_end = (double)total_samp / RADAR_OFDM_FS_HZ;

	radar_doppler_compute(app->dopp, t_end, f);
	struct radar_stats st;

	memset(&st, 0, sizeof(st));
	radar_csi_take_stats(csi, &st);

	char *fjson = malloc(20480);

	if (fjson) {
		int n = radar_format_frame_json(f, fjson, 20480);

		printf("{\"triggers\":%llu,\"ltf_ok\":%llu,\"mac_decoded\":%llu,\"csi_obs\":%llu,"
		       "\"duration_s\":%.3f,\"frame\":%s}\n",
		       (unsigned long long)st.triggers, (unsigned long long)st.ltf_ok,
		       (unsigned long long)st.mac_decoded, (unsigned long long)st.csi_obs,
		       t_end, n > 0 ? fjson : "{}");
		free(fjson);
	}
	free(buf0);
	free(buf1);
	free(raw);
	free(f);
	radar_csi_free(csi);
	return 0;
}

/* ---- Live Radio Session ----------------------------------------------------------------------- */

static int run_live_session(struct app_ctx *app)
{
	struct device *d = &app->dev;
	const struct radio_io io = { .ctl = dev_ctl, .nap = dev_nap, .ctx = d };
	struct radio_err err = { "" };
	uint8_t *eeprom = malloc(RADIO_EEPROM_BYTES);
	struct radar_frame *live_f = calloc(1, sizeof(*live_f));
	uint32_t stream_req = 0;
	int streaming = 0, quiet_ticks = 0;

	if (!eeprom || !live_f) {
		free(eeprom);
		free(live_f);
		return 1;
	}

	char foreign_owner[32] = "";

	if (state_owned_by_other(app->o.state_path, "radar", foreign_owner, sizeof(foreign_owner))) {
		free(eeprom);
		free(live_f);
		pthread_mutex_lock(&app->lock);
		snprintf(app->state_str, sizeof(app->state_str), "error");
		snprintf(app->error_str, sizeof(app->error_str), "radio busy: owned by %s", foreign_owner);
		pthread_mutex_unlock(&app->lock);
		write_status_file(app);
		return 1;
	}

	pthread_mutex_lock(&app->lock);
	struct radar_config cfg = app->cfg;

	snprintf(app->state_str, sizeof(app->state_str), "loading");
	app->error_str[0] = '\0';
	app->gain_rung = 0;
	pthread_mutex_unlock(&app->lock);
	write_status_file(app);

	dev_unmap(d);
	if (system(app->o.load) != 0) {
		free(eeprom);
		free(live_f);
		pthread_mutex_lock(&app->lock);
		snprintf(app->state_str, sizeof(app->state_str), "error");
		snprintf(app->error_str, sizeof(app->error_str), "firmware load failed");
		pthread_mutex_unlock(&app->lock);
		write_status_file(app);
		return 1;
	}
	if (read_eeprom(app->o.eeprom, eeprom) != 0) {
		free(eeprom);
		free(live_f);
		pthread_mutex_lock(&app->lock);
		snprintf(app->state_str, sizeof(app->state_str), "error");
		snprintf(app->error_str, sizeof(app->error_str), "cannot read EEPROM %s", app->o.eeprom);
		pthread_mutex_unlock(&app->lock);
		write_status_file(app);
		return 1;
	}
	if (ioctl(d->fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0 && errno != EBUSY) {
		free(eeprom);
		free(live_f);
		pthread_mutex_lock(&app->lock);
		snprintf(app->state_str, sizeof(app->state_str), "error");
		snprintf(app->error_str, sizeof(app->error_str), "acquire host: %s", strerror(errno));
		pthread_mutex_unlock(&app->lock);
		write_status_file(app);
		return 1;
	}
	if (radio_bring_up_multiband(&io, &cfg, eeprom, &err) != 0 || dev_map(d) != 0) {
		free(eeprom);
		free(live_f);
		pthread_mutex_lock(&app->lock);
		snprintf(app->state_str, sizeof(app->state_str), "error");
		snprintf(app->error_str, sizeof(app->error_str), "%s", err.text[0] ? err.text : "bringup failed");
		pthread_mutex_unlock(&app->lock);
		write_status_file(app);
		return 1;
	}
	free(eeprom);

	app->csi = radar_csi_new(cfg.dual_rx, RADAR_RAW_FS_HZ, on_csi_obs, app);
	if (!app->csi) {
		dev_unmap(d);
		free(live_f);
		pthread_mutex_lock(&app->lock);
		snprintf(app->state_str, sizeof(app->state_str), "error");
		snprintf(app->error_str, sizeof(app->error_str), "out of memory for CSI engine");
		pthread_mutex_unlock(&app->lock);
		return 1;
	}

	if (stream_start(d, &io, cfg.dual_rx, &stream_req, &err) != 0) {
		say("stream_start failed: %s", err.text);
		radar_csi_free(app->csi);
		app->csi = NULL;
		dev_unmap(d);
		free(live_f);
		pthread_mutex_lock(&app->lock);
		snprintf(app->state_str, sizeof(app->state_str), "error");
		snprintf(app->error_str, sizeof(app->error_str), "%s", err.text[0] ? err.text : "stream_start failed");
		pthread_mutex_unlock(&app->lock);
		return 1;
	}
	streaming = 1;
	usleep(30000);
	app->start_seq = ring_completed(d);
	if (start_dsp_thread(app) != 0) {
		say("cannot start DSP thread");
		stream_stop(d, &io, stream_req);
		radar_csi_free(app->csi);
		app->csi = NULL;
		dev_unmap(d);
		free(live_f);
		pthread_mutex_lock(&app->lock);
		snprintf(app->state_str, sizeof(app->state_str), "error");
		snprintf(app->error_str, sizeof(app->error_str), "cannot start DSP thread");
		pthread_mutex_unlock(&app->lock);
		return 1;
	}

	int session_rc = 0;

	pthread_mutex_lock(&app->lock);
	snprintf(app->state_str, sizeof(app->state_str), "running");
	app->stats.eff_lna = cfg.gain_auto ? gain_ladder[0][0] : cfg.lna;
	app->stats.eff_lpf = cfg.gain_auto ? gain_ladder[0][1] : cfg.lpf;
	app->state_owned = 1;
	pthread_mutex_unlock(&app->lock);
	write_status_file(app);

	double dt_slice = (cfg.dual_rx ? 1024.0 : 2048.0) / RADAR_RAW_FS_HZ;
	double next_tick = mono_s();
	int tick_cnt = 0;

	while (!g_stop && !atomic_load(&d->done)) {
		double now = mono_s();

		if (now < next_tick) {
			usleep(10000);
			continue;
		}
		next_tick = now + 0.1;	/* 10 Hz Doppler update & control loop */
		tick_cnt++;

		/* Handle live band switch, channel retune, and gain changes. */
		pthread_mutex_lock(&app->lock);
		int do_band = app->pending_band_switch;
		int do_tune = app->pending_retune;
		int do_gain = app->pending_gain;
		struct radar_config ncfg = app->cfg;

		app->pending_band_switch = 0;
		app->pending_retune = 0;
		app->pending_gain = 0;
		pthread_mutex_unlock(&app->lock);

		if (do_band) {
			/* Stop DSP + stream, switch band via RADIO_OP_SELECT, tune, restart stream. */
			if (app->dsp_started) {
				atomic_store(&app->dsp_stop, 1);
				pthread_join(app->dsp_thr, NULL);
				app->dsp_started = 0;
			}
			stream_stop(d, &io, stream_req);
			streaming = 0;

			uint32_t nb = (uint32_t)ncfg.band;
			uint64_t lo = (uint64_t)llround(ncfg.freq_mhz * 1e6);

			if (radio_cmd(&io, "select", RADIO_OP_SELECT, nb, 0, 0, 0, 10000, &err) != 0 ||
			    radio_rf(&io, MT7996_PROBE_CTL_RF_TUNE, nb, (uint32_t)lo, (uint32_t)(lo >> 32), NULL, &err) < 0) {
				say("band %u select/tune failed: %s", nb, err.text);
				pthread_mutex_lock(&app->lock);
				snprintf(app->state_str, sizeof(app->state_str), "error");
				snprintf(app->error_str, sizeof(app->error_str), "%s", err.text[0] ? err.text : "band switch failed");
				pthread_mutex_unlock(&app->lock);
				write_status_file(app);
				session_rc = 1;
				break;
			}
			app->gain_rung = 0;
			int lna = ncfg.gain_auto ? gain_ladder[0][0] : ncfg.lna;
			int lpf = ncfg.gain_auto ? gain_ladder[0][1] : ncfg.lpf;
			int gain_ok = (radio_rf(&io, MT7996_PROBE_CTL_RF_GAIN, nb, (uint32_t)lna, (uint32_t)lpf, NULL, &err) == 0);

			if (!gain_ok)
				say("band %u gain %d,%d failed: %s", nb, lna, lpf, err.text);
			radar_csi_reset(app->csi);
			radar_doppler_reset(app->dopp);
			if (stream_start(d, &io, ncfg.dual_rx, &stream_req, &err) != 0) {
				say("band switch stream_start failed: %s", err.text);
				pthread_mutex_lock(&app->lock);
				snprintf(app->state_str, sizeof(app->state_str), "error");
				snprintf(app->error_str, sizeof(app->error_str), "%s", err.text[0] ? err.text : "band switch stream_start failed");
				pthread_mutex_unlock(&app->lock);
				write_status_file(app);
				session_rc = 1;
				break;
			}
			streaming = 1;
			usleep(30000);
			app->start_seq = ring_completed(d);
			if (start_dsp_thread(app) != 0) {
				say("band switch DSP thread failed");
				pthread_mutex_lock(&app->lock);
				snprintf(app->state_str, sizeof(app->state_str), "error");
				snprintf(app->error_str, sizeof(app->error_str), "cannot start DSP thread");
				pthread_mutex_unlock(&app->lock);
				write_status_file(app);
				session_rc = 1;
				break;
			}
			if (gain_ok) {
				pthread_mutex_lock(&app->lock);
				app->stats.eff_lna = lna;
				app->stats.eff_lpf = lpf;
				pthread_mutex_unlock(&app->lock);
			}
			cfg = ncfg;
			continue;
		}
		if (do_tune) {
			uint64_t lo = (uint64_t)llround(ncfg.freq_mhz * 1e6);

			if (radio_rf(&io, MT7996_PROBE_CTL_RF_TUNE, (uint32_t)ncfg.band,
				     (uint32_t)lo, (uint32_t)(lo >> 32), NULL, &err) < 0) {
				say("retune ch %d failed: %s", ncfg.channel, err.text);
				pthread_mutex_lock(&app->lock);
				if (!app->pending_retune && !app->pending_band_switch) {
					app->cfg.channel = cfg.channel;
					app->cfg.freq_mhz = cfg.freq_mhz;
				}
				pthread_mutex_unlock(&app->lock);
			} else {
				atomic_store_explicit(&app->dsp_reset_csi, 1, memory_order_release);
				radar_doppler_reset(app->dopp);
				cfg = ncfg;
			}
		}
		if (do_gain) {
			int lna = ncfg.gain_auto ? gain_ladder[app->gain_rung][0] : ncfg.lna;
			int lpf = ncfg.gain_auto ? gain_ladder[app->gain_rung][1] : ncfg.lpf;

			if (radio_rf(&io, MT7996_PROBE_CTL_RF_GAIN, (uint32_t)ncfg.band,
				     (uint32_t)lna, (uint32_t)lpf, NULL, &err) == 0) {
				atomic_store_explicit(&app->dsp_reset_csi, 1, memory_order_release);
				pthread_mutex_lock(&app->lock);
				app->stats.eff_lna = lna;
				app->stats.eff_lpf = lpf;
				pthread_mutex_unlock(&app->lock);
				cfg = ncfg;
			} else {
				say("gain %d,%d failed: %s", lna, lpf, err.text);
				pthread_mutex_lock(&app->lock);
				if (!app->pending_gain) {
					app->cfg.gain_auto = cfg.gain_auto;
					app->cfg.lna = cfg.lna;
					app->cfg.lpf = cfg.lpf;
				}
				pthread_mutex_unlock(&app->lock);
			}
		}

		/* Compute 10 Hz radar frame at the DSP thread's current processed stream clock
		 * so brief burst backlogs never shift packets past the STFT window trailing edge. */
		uint64_t cur_seq = atomic_load_explicit(&app->dsp_seq, memory_order_relaxed);
		double stream_t = (cur_seq > app->start_seq) ? (double)(cur_seq - app->start_seq) * dt_slice : 0.0;

		radar_doppler_compute(app->dopp, stream_t, live_f);
		live_f->wall_ms = wall_ms();

		struct radar_stats st;

		memset(&st, 0, sizeof(st));
		radar_csi_take_stats(app->csi, &st);
		int eff_lna = -1, eff_lpf = -1;

		/* Anti-hunt AGC every 1.0 s (10 ticks): step down fast on ADC saturation, only step up
		 * with >6 dB headroom (<2200) for >=8 s, and reset Doppler on LNA phase change. */
		if (cfg.gain_auto && (tick_cnt % 10) == 0) {
			int nr = app->gain_rung;

			if (st.clip_looks >= 25 && nr + 1 < GAIN_LADDER_N) {
				nr++;
				quiet_ticks = 0;
			} else if (st.clip_looks == 0 && st.peak_adc < 2200 && nr > 0) {
				if (++quiet_ticks >= 8) {
					nr--;
					quiet_ticks = 0;
				}
			} else {
				quiet_ticks = 0;
			}
			if (nr != app->gain_rung) {
				int lna = gain_ladder[nr][0], lpf = gain_ladder[nr][1];

				if (radio_rf(&io, MT7996_PROBE_CTL_RF_GAIN, (uint32_t)cfg.band,
					     (uint32_t)lna, (uint32_t)lpf, NULL, &err) == 0) {
					app->gain_rung = nr;
					atomic_store_explicit(&app->dsp_reset_csi, 1, memory_order_release);
					radar_doppler_reset(app->dopp);
					eff_lna = lna;
					eff_lpf = lpf;
				} else {
					say("auto gain %d,%d failed: %s", lna, lpf, err.text);
				}
			}
		}

		pthread_mutex_lock(&app->lock);
		app->last_frame = *live_f;
		app->stats.triggers = st.triggers;
		app->stats.ltf_ok = st.ltf_ok;
		app->stats.mac_decoded = st.mac_decoded;
		app->stats.csi_obs = st.csi_obs;
		app->stats.peak_adc = st.peak_adc;
		app->stats.clip_looks = st.clip_looks;
		if (eff_lna >= 0) {
			app->stats.eff_lna = eff_lna;
			app->stats.eff_lpf = eff_lpf;
		}
		pthread_mutex_unlock(&app->lock);

		radar_http_broadcast_frame(app->http, live_f);
		if ((tick_cnt % 10) == 0)
			write_status_file(app);
	}

	free(live_f);

	if (app->dsp_started) {
		atomic_store(&app->dsp_stop, 1);
		pthread_join(app->dsp_thr, NULL);
		app->dsp_started = 0;
	}
	if (streaming)
		stream_stop(d, &io, stream_req);
	radar_csi_free(app->csi);
	app->csi = NULL;
	dev_unmap(d);
	return session_rc;
}

/* ---- CLI Parsing & Main ----------------------------------------------------------------------- */

static int parse_int_strict(const char *v, int lo, int hi, int *out)
{
	if (!v || !*v)
		return -1;
	errno = 0;
	char *end = NULL;
	long x = strtol(v, &end, 10);

	if (end == v || *end != '\0' || errno == ERANGE || x < lo || x > hi)
		return -1;
	*out = (int)x;
	return 0;
}

static int parse_args(int argc, char **argv, struct options *o)
{
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;

		if (!strcmp(a, "--device") && v) {
			o->device = v; i++;
		} else if (!strcmp(a, "--listen") && v) {
			o->listen = v; i++;
		} else if (!strcmp(a, "--port") && v) {
			int p = 0;

			if (parse_int_strict(v, 0, 65535, &p) != 0) { say("invalid --port: %s", v); return -1; }
			o->port = p; i++;
		} else if (!strcmp(a, "--band") && v) {
			if (!strcmp(v, "2g4") || !strcmp(v, "0")) o->cfg.band = 0;
			else if (!strcmp(v, "5g") || !strcmp(v, "1")) o->cfg.band = 1;
			else if (!strcmp(v, "6g") || !strcmp(v, "2")) o->cfg.band = 2;
			else { say("invalid --band: %s", v); return -1; }
			o->cfg.channel = radar_default_channel(o->cfg.band);
			i++;
		} else if (!strcmp(a, "--channel") && v) {
			int ch = 0;

			if (parse_int_strict(v, 1, 233, &ch) != 0) { say("invalid --channel: %s", v); return -1; }
			o->cfg.channel = ch; i++;
		} else if (!strcmp(a, "--dual-rx")) {
			o->cfg.dual_rx = 1;
		} else if (!strcmp(a, "--single-rx")) {
			o->cfg.dual_rx = 0;
		} else if (!strcmp(a, "--doppler-span") && v) {
			char *end = NULL;
			double sp = strtod(v, &end);

			if (end == v || *end != '\0' || !isfinite(sp) || sp < 5.0 || sp > 100.0) { say("invalid --doppler-span: %s", v); return -1; }
			o->cfg.doppler_span_hz = (float)sp; i++;
		} else if (!strcmp(a, "--sensitivity") && v) {
			char *end = NULL;
			double sens = strtod(v, &end);

			if (end == v || *end != '\0' || !isfinite(sens) || sens < 0.25 || sens > 4.0) { say("invalid --sensitivity: %s", v); return -1; }
			o->cfg.sensitivity = (float)sens; i++;
		} else if (!strcmp(a, "--mode") && v) {
			if (!strcmp(v, "detail") || !strcmp(v, "0")) o->cfg.sense_mode = RADAR_MODE_DETAIL;
			else if (!strcmp(v, "range") || !strcmp(v, "1")) o->cfg.sense_mode = RADAR_MODE_RANGE;
			else { say("invalid --mode: %s (expected detail or range)", v); return -1; }
			i++;
		} else if (!strcmp(a, "--gain") && v) {
			if (!strcmp(v, "auto")) {
				o->cfg.gain_auto = 1;
			} else {
				int lna = -1, lpf = -1, used = 0;

				if (sscanf(v, "%d,%d%n", &lna, &lpf, &used) == 2 && v[used] == '\0' &&
				    lna >= 0 && lna <= 4 && lpf >= 0 && lpf <= 9) {
					o->cfg.gain_auto = 0;
					o->cfg.lna = lna;
					o->cfg.lpf = lpf;
				} else {
					say("invalid --gain: %s (expected auto or LNA,LPF in 0..4,0..9)", v);
					return -1;
				}
			}
			i++;
		} else if (!strcmp(a, "--pump-cpu") && v) {
			int cpu = 0;

			if (parse_int_strict(v, -1, 1024, &cpu) != 0) { say("invalid --pump-cpu: %s", v); return -1; }
			o->pump_cpu = cpu; i++;
		} else if (!strcmp(a, "--load") && v) {
			o->load = v; i++;
		} else if (!strcmp(a, "--eeprom") && v) {
			o->eeprom = v; i++;
		} else if (!strcmp(a, "--status") && v) {
			o->status_path = v; i++;
		} else if (!strcmp(a, "--state") && v) {
			o->state_path = v; i++;
		} else if (!strcmp(a, "--aoa-cal") && v) {
			if (!v[0] || strlen(v) >= 256) { say("invalid --aoa-cal path"); return -1; }
			o->aoa_cal_path = v; i++;
		} else if (!strcmp(a, "--replay") && v) {
			o->replay_path = v; i++;
		} else if (!strcmp(a, "--replay-dual")) {
			o->replay_dual = 1;
		} else if (!strcmp(a, "--demo")) {
			o->demo = 1;
		} else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
			printf("usage: w1700k-radard [--device DEV] [--listen ADDR] [--port 57023] "
			       "[--band 2g4|5g|6g] [--channel CH] [--mode detail|range] "
			       "[--dual-rx|--single-rx] [--doppler-span 25] [--sensitivity 1.0] "
			       "[--gain auto|LNA,LPF] [--pump-cpu 1] [--status FILE] [--state FILE] "
			       "[--aoa-cal FILE] [--replay FILE [--replay-dual]] [--demo]\n");
			exit(0);
		} else {
			say("unknown option: %s", a);
			return -1;
		}
	}
	if (!is_valid_channel(o->cfg.band, o->cfg.channel)) {
		say("invalid --channel %d for band %d", o->cfg.channel, o->cfg.band);
		return -1;
	}
	o->cfg.freq_mhz = radar_channel_freq_mhz(o->cfg.band, o->cfg.channel);
	return 0;
}

int main(int argc, char **argv)
{
	struct app_ctx *app = calloc(1, sizeof(*app));

	if (!app)
		return 1;
	app->dev.fd = -1;
	app->o = (struct options){
		.device = "/dev/w1700k-sdr",
		.listen = "10.77.0.1",
		.load = "/usr/sbin/w1700k-sniffer load",
		.eeprom = "/run/w1700k-sniffer/eeprom.bin",
		.port = RADAR_DEFAULT_PORT,
		.pump_cpu = 1,
		.cfg = {
			.band = 1,
			.channel = 36,
			.freq_mhz = 5180.0,
			.dual_rx = 1,
			.csi_mode = RADAR_CSI_AUTO,
			.doppler_span_hz = 25.0f,
			.sensitivity = 1.0f,
			.gain_auto = 1,
			.lna = 4,
			.lpf = 9,
			.target_source_id = -1,
		},
	};
	if (parse_args(argc, argv, &app->o) != 0) {
		free(app);
		return 1;
	}

	pthread_mutex_init(&app->lock, NULL);
	app->cfg = app->o.cfg;
	snprintf(app->state_str, sizeof(app->state_str), "init");
	aoa_cal_load(&app->aoa_cal,
		     (app->o.aoa_cal_path && *app->o.aoa_cal_path) ? app->o.aoa_cal_path : AOA_RUN_CAL_PATH,
		     AOA_ETC_CAL_PATH);

	app->dopp = radar_doppler_new();
	if (!app->dopp) {
		pthread_mutex_destroy(&app->lock);
		free(app);
		return 1;
	}
	radar_doppler_set_config(app->dopp, &app->cfg);
	radar_doppler_set_aoa_cal(app->dopp, &app->aoa_cal);

	if (app->o.replay_path) {
		int rc = run_replay(app);

		radar_doppler_free(app->dopp);
		pthread_mutex_destroy(&app->lock);
		free(app);
		return rc;
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
	signal(SIGPIPE, SIG_IGN);
	struct sigaction sa = { .sa_handler = on_sig };

	sigaction(SIGUSR1, &sa, NULL);

	app->http = radar_http_new(app->o.listen, app->o.port, http_on_status, http_on_control, app);
	if (!app->http) {
		say("cannot bind HTTP server on %s:%d", app->o.listen, app->o.port);
		radar_doppler_free(app->dopp);
		pthread_mutex_destroy(&app->lock);
		free(app);
		return 1;
	}
	radar_http_set_aoa_cb(app->http, http_on_aoa);
	if (pthread_create(&app->http_thr, NULL, http_thread_main, app) != 0) {
		say("cannot start HTTP thread");
		radar_http_free(app->http);
		radar_doppler_free(app->dopp);
		pthread_mutex_destroy(&app->lock);
		free(app);
		return 1;
	}
	app->http_started = 1;
	say("listening on http://%s:%d/ (band=%d ch=%d %.1f MHz dual_rx=%d)",
	    app->o.listen, radar_http_bound_port(app->http),
	    app->cfg.band, app->cfg.channel, app->cfg.freq_mhz, app->cfg.dual_rx);

	int rc = 0;

	if (app->o.demo) {
		rc = run_demo(app);
	} else {
		char foreign_owner[32] = "";

		app->dev.cpu = app->o.pump_cpu;
		if (state_owned_by_other(app->o.state_path, "radar", foreign_owner, sizeof(foreign_owner))) {
			say("radio busy: owned by %s", foreign_owner);
			pthread_mutex_lock(&app->lock);
			snprintf(app->state_str, sizeof(app->state_str), "error");
			snprintf(app->error_str, sizeof(app->error_str), "radio busy: owned by %s", foreign_owner);
			pthread_mutex_unlock(&app->lock);
			write_status_file(app);
			rc = 1;
		} else if (dev_open(&app->dev, app->o.device) != 0) {
			rc = 1;
		} else {
			rc = run_live_session(app);
			close(app->dev.fd);
			app->dev.fd = -1;
		}
	}

	g_stop = 1;
	if (app->http_started)
		pthread_join(app->http_thr, NULL);
	if (rc == 0 && app->o.status_path && *app->o.status_path)
		unlink(app->o.status_path);
	if (app->state_owned && app->o.state_path && *app->o.state_path && !app->o.demo)
		unlink(app->o.state_path);
	radar_http_free(app->http);
	radar_doppler_free(app->dopp);
	pthread_mutex_destroy(&app->lock);
	free(app);
	return rc;
}
