// SPDX-License-Identifier: MIT
/*
 * w1700k-fpvd: Analog 5.8 GHz & 2.4 GHz FPV / Wireless Camera Live Video Decoder (T2-01).
 *
 * Modes:
 *   1. Live radio:  --device /dev/w1700k-sdr (40 Msps MT7996 Band 1 5.8 GHz / Band 0 2.4 GHz,
 *                   single-RX or dual-RX coherent diversity, 48+16 ch auto-scanner)
 *   2. File replay: --input-file PATH (interleaved int16 I/Q @ 20 or 40 Msps, loops cleanly)
 *   3. Demo mode:   --demo (runs real synthetic NTSC/PAL FM modulator through the full FM
 *                   discriminator -> H/V sync PLL -> luma/chroma -> Baseline JPEG pipeline)
 */
#define _GNU_SOURCE
#include "fpv.h"
#include "hw/mt7996/probe_page.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "w1700k_sdr.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static struct fpv_app *g_app;

static void on_sig(int sig)
{
	(void)sig;
	if (g_app)
		atomic_store(&g_app->stopping, 1);
}

static void on_usr1(int sig)
{
	(void)sig;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-fpvd: ", stderr);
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

static void write_file_atomic(const char *path, const char *text)
{
	char tmp[PATH_MAX];

	if (!path || !path[0])
		return;
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);

	if (n <= 0 || (size_t)n >= sizeof(tmp))
		return;
	FILE *f = fopen(tmp, "w");

	if (!f)
		return;
	int err = (fputs(text, f) == EOF) || ferror(f);

	if (fclose(f) != 0 || err) {
		unlink(tmp);
		return;
	}
	(void)rename(tmp, path);
}

static void write_status_file(struct fpv_app *app)
{
	if (!app->status_file[0])
		return;
	char *buf = malloc(4096);

	if (!buf)
		return;
	if (fpv_build_status_json(app, buf, 4096) > 0)
		write_file_atomic(app->status_file, buf);
	free(buf);
}

static void write_radio_state(struct fpv_app *app)
{
	if (!app->state_file[0] || app->src_mode != FPV_SRC_RADIO)
		return;
	char buf[256];

	pthread_mutex_lock(&app->cfg_lock);
	int band = app->band;
	int freq_mhz = app->freq_mhz;
	pthread_mutex_unlock(&app->cfg_lock);

	snprintf(buf, sizeof(buf),
		 "{\"session\":\"fpv\",\"busy\":\"w1700k-fpvd (Analog FPV)\","
		 "\"loaded\":true,\"band\":%d,\"lo_hz\":%llu,\"sample_rate\":40000000}\n",
		 band, (unsigned long long)freq_mhz * 1000000ull);
	write_file_atomic(app->state_file, buf);
}

static void publish_frame(struct fpv_app *app, struct fpv_demod *d, struct fpv_frame *fr,
			  uint8_t *jtmp, uint64_t *fps_t0, uint64_t *fps_cnt)
{
	pthread_mutex_lock(&app->cfg_lock);
	int quality = app->jpeg_quality;
	int color = app->color_mode;
	int cur_band = app->band;
	int cur_freq = app->freq_mhz;
	pthread_mutex_unlock(&app->cfg_lock);

	size_t jlen = fpv_jpeg_encode(fr->y, fr->u, fr->v, fr->width, fr->height,
				      color, quality, jtmp, FPV_MAX_JPEG_BYTES);
	if (jlen > 0) {
		pthread_mutex_lock(&app->frame_lock);
		if (app->jpeg_buf && jlen <= FPV_MAX_JPEG_BYTES) {
			memcpy(app->jpeg_buf, jtmp, jlen);
			app->jpeg_len = jlen;
			app->jpeg_seq++;
			app->jpeg_w = fr->width;
			app->jpeg_h = fr->height;
		}
		pthread_mutex_unlock(&app->frame_lock);
	}

	uint64_t now = now_ms();

	(*fps_cnt)++;
	float fps_est = -1.0f;

	if (*fps_t0 == 0) {
		*fps_t0 = now;
	} else if (now - *fps_t0 >= 1000u) {
		fps_est = (float)(*fps_cnt) * 1000.0f / (float)(now - *fps_t0);
		*fps_t0 = now;
		*fps_cnt = 0;
	}

	struct fpv_hsync_result hr;

	memset(&hr, 0, sizeof(hr));
	if (d->scan_ring && (d->scan_ring_filled || d->scan_ring_pos >= 4096)) {
		int n = d->scan_ring_filled ? d->scan_ring_cap : d->scan_ring_pos;

		fpv_detect_hsync(d->scan_ring, n, &hr);
		d->last_hsync_score = hr.best_score;
	}

	float r0 = (d->pwr_ema[0] > 1e-10f) ? (-10.0f + 10.0f * log10f(d->pwr_ema[0])) : -110.0f;
	float r1 = (d->pwr_ema[1] > 1e-10f) ? (-10.0f + 10.0f * log10f(d->pwr_ema[1])) : -110.0f;
	float rbest = (r1 > r0) ? r1 : r0;

	pthread_mutex_lock(&app->cfg_lock);
	app->hsync_locked = d->hsync_locked;
	app->vsync_locked = d->vsync_locked;
	app->detected_std = (hr.detected_std != FPV_STD_AUTO) ? hr.detected_std : d->detected_std;
	app->hsync_score = hr.best_score;
	app->rssi_ch0_dbm = r0;
	app->rssi_ch1_dbm = r1;
	app->rssi_dbm = rbest;
	app->active_rx_ch = d->active_ch;
	app->afc_khz = d->afc_khz;
	app->frames_decoded = d->frames_decoded;
	if (fps_est >= 0.0f)
		app->fps = fps_est;
	int ch_idx = fpv_channel_find_by_freq(cur_band, cur_freq);

	if (ch_idx >= 0 && ch_idx < FPV_MAX_CHANNELS) {
		app->scan_table[ch_idx].rssi_dbm = rbest;
		app->scan_table[ch_idx].hsync_score = hr.best_score;
		app->scan_table[ch_idx].video_detected = hr.video_detected;
		app->scan_table[ch_idx].detected_std = hr.detected_std;
		app->scan_table[ch_idx].updated_ms = now;
	}
	pthread_mutex_unlock(&app->cfg_lock);
}

/* ---- MT7996 Hardware Driver Bridge ----------------------------------------------------------- */

struct fpv_device {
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

static int dev_ctl(void *ctx, const uint32_t *waddr, const uint32_t *wval, int n_write,
		   uint32_t read_addr, uint32_t *read_val, int n_read)
{
	struct fpv_device *d = (struct fpv_device *)ctx;
	struct w1700k_sdr_ctl c;

	memset(&c, 0, sizeof(c));
	if (n_write < 0 || (unsigned)n_write > W1700K_SDR_CTL_MAX ||
	    n_read < 0 || (unsigned)n_read > W1700K_SDR_CTL_MAX)
		return -EINVAL;
	for (int i = 0; i < n_write; i++) {
		c.address[i] = waddr[i];
		c.value[i] = wval[i];
	}
	c.count = (uint32_t)n_write;
	c.read_address = read_addr;
	c.read_count = (uint32_t)n_read;
	c.timeout_ms = 2000u;
	if (ioctl(d->fd, W1700K_SDR_CTL, &c) < 0)
		return -errno;
	for (int i = 0; i < n_read; i++)
		read_val[i] = c.read[i];
	return c.result ? c.result : 0;
}

static void dev_nap(void *ctx, int ms)
{
	(void)ctx;
	usleep((useconds_t)ms * 1000u);
}

static void *pump_main(void *arg)
{
	struct fpv_device *d = (struct fpv_device *)arg;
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

static void stop_pump(struct fpv_device *d)
{
	while (!atomic_load(&d->done)) {
		pthread_kill(d->pump, SIGUSR1);
		usleep(10000);
	}
	pthread_join(d->pump, NULL);
}

/* Safe fork+execvp loader (direct argv execution, no shell). */
static int run_load_cmd(const char *cmd)
{
	if (!cmd || !*cmd)
		return 0;
	char copy[256];
	char *argv[16];
	int argc = 0;

	snprintf(copy, sizeof(copy), "%s", cmd);
	char *p = copy;

	while (*p && argc < 15) {
		while (*p && isspace((unsigned char)*p))
			p++;
		if (!*p)
			break;
		argv[argc++] = p;
		while (*p && !isspace((unsigned char)*p))
			p++;
		if (*p)
			*p++ = '\0';
	}
	argv[argc] = NULL;
	if (argc == 0)
		return 0;

	pid_t pid = fork();

	if (pid < 0)
		return -1;
	if (pid == 0) {
		execvp(argv[0], argv);
		_exit(127);
	}
	int st = 0;

	while (waitpid(pid, &st, 0) < 0) {
		if (errno != EINTR)
			return -1;
	}
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		say("load command failed (%s)", cmd);
		return -1;
	}
	return 0;
}

static int read_eeprom_strict(const char *path, uint8_t *buf)
{
	if (!path || !*path)
		return -1;
	FILE *ef = fopen(path, "rb");

	if (!ef)
		return -1;
	size_t got = fread(buf, 1, RADIO_EEPROM_BYTES, ef);

	fclose(ef);
	return (got == RADIO_EEPROM_BYTES) ? 0 : -1;
}

/* ---- Mode 1: Demo Mode (Genuine Synthetic FM NTSC/PAL Mod -> Demod -> JPEG) ------------------ */

static int run_demo_mode(struct fpv_app *app, struct fpv_demod *d,
			 struct fpv_frame *fr, uint8_t *jtmp)
{
	int16_t *iq = malloc(16384 * 2 * sizeof(int16_t));

	if (!iq)
		return 1;

	struct fpv_synth_state synth;

	pthread_mutex_lock(&app->cfg_lock);
	snprintf(app->state_str, sizeof(app->state_str), "demo");
	int init_std = (app->req_std == FPV_STD_PAL) ? FPV_STD_PAL : FPV_STD_NTSC;
	int init_color = app->color_mode;
	char ch_lbl[16];

	snprintf(ch_lbl, sizeof(ch_lbl), "%s", app->channel_id);
	int init_freq = app->freq_mhz;
	/* Pre-populate synthetic scan table: active FPV VTXs on R4 (5769 NTSC), F2 (5760 PAL), 2G3 (2450 NTSC) */
	for (int i = 0; i < fpv_channel_count(); i++) {
		const struct fpv_channel *ch = fpv_channel_at(i);

		app->scan_table[i].rssi_dbm = -94.0f + (float)((i * 7) % 9);
		app->scan_table[i].hsync_score = 0.04f;
		app->scan_table[i].video_detected = 0;
		app->scan_table[i].detected_std = FPV_STD_AUTO;
		if (strcmp(ch->id, "R4") == 0) {
			app->scan_table[i].rssi_dbm = -46.5f;
			app->scan_table[i].hsync_score = 0.91f;
			app->scan_table[i].video_detected = 1;
			app->scan_table[i].detected_std = FPV_STD_NTSC;
		} else if (strcmp(ch->id, "F2") == 0) {
			app->scan_table[i].rssi_dbm = -58.0f;
			app->scan_table[i].hsync_score = 0.84f;
			app->scan_table[i].video_detected = 1;
			app->scan_table[i].detected_std = FPV_STD_PAL;
		} else if (strcmp(ch->id, "2G3") == 0) {
			app->scan_table[i].rssi_dbm = -53.2f;
			app->scan_table[i].hsync_score = 0.87f;
			app->scan_table[i].video_detected = 1;
			app->scan_table[i].detected_std = FPV_STD_NTSC;
		}
	}
	pthread_mutex_unlock(&app->cfg_lock);
	write_status_file(app);

	fpv_synth_init(&synth, init_std, init_color, ch_lbl, init_freq);

	uint64_t fps_t0 = 0, fps_cnt = 0;
	uint64_t last_st = now_ms();
	uint64_t last_scan_step = last_st;

	while (!atomic_load(&app->stopping)) {
		pthread_mutex_lock(&app->cfg_lock);
		int req_std = app->req_std;
		int color = app->color_mode;
		int div = app->diversity;
		int scan = app->scan_active;
		int tune = app->tune_pending;

		app->tune_pending = 0;
		app->band_pending = 0;
		snprintf(ch_lbl, sizeof(ch_lbl), "%s", app->channel_id);
		int freq_mhz = app->freq_mhz;
		pthread_mutex_unlock(&app->cfg_lock);

		int target_std = (req_std == FPV_STD_PAL) ? FPV_STD_PAL :
				 ((req_std == FPV_STD_NTSC) ? FPV_STD_NTSC :
				  (strcmp(ch_lbl, "F2") == 0 ? FPV_STD_PAL : FPV_STD_NTSC));

		if (tune || synth.std != target_std || synth.color != color ||
		    strcmp(synth.ch_label, ch_lbl) != 0) {
			d->req_std = req_std;
			d->color_mode = color;
			fpv_synth_init(&synth, target_std, color, ch_lbl, freq_mhz);
		}
		d->req_std = req_std;
		d->color_mode = color;

		/* Generate 16384 complex IQ samples @ 20 Msps and feed through the real FM+CVBS demod */
		fpv_synth_generate_iq20(&synth, iq, 16384);
		fpv_demod_feed_iq20(d, iq, div ? iq : NULL, 16384, div);

		if (fpv_demod_take_frame(d, fr)) {
			publish_frame(app, d, fr, jtmp, &fps_t0, &fps_cnt);
			/* Pace demo output to ~20 fps so CPU stays tiny on hosts/CI */
			usleep(45000);
		}

		uint64_t now = now_ms();

		if (scan && now - last_scan_step >= 120u) {
			pthread_mutex_lock(&app->cfg_lock);
			app->scan_cursor = (app->scan_cursor + 1) % fpv_channel_count();
			const struct fpv_channel *sc = fpv_channel_at(app->scan_cursor);

			if (sc) {
				app->band = sc->band;
				app->freq_mhz = sc->freq_mhz;
				snprintf(app->channel_id, sizeof(app->channel_id), "%s", sc->id);
			}
			pthread_mutex_unlock(&app->cfg_lock);
			last_scan_step = now;
		}
		if (now - last_st >= 1000u) {
			write_status_file(app);
			last_st = now;
		}
	}
	free(iq);
	return 0;
}

/* ---- Mode 2: Offline ci16 File Replay Mode --------------------------------------------------- */

static int run_file_mode(struct fpv_app *app, struct fpv_demod *d,
			 struct fpv_frame *fr, uint8_t *jtmp, int file_rate_msps)
{
	FILE *f = fopen(app->input_file, "rb");

	if (!f) {
		snprintf(app->error_str, sizeof(app->error_str), "cannot open %.120s", app->input_file);
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		return 1;
	}
	int16_t *iq = malloc(16384 * 2 * sizeof(int16_t));

	if (!iq) {
		fclose(f);
		return 1;
	}
	pthread_mutex_lock(&app->cfg_lock);
	snprintf(app->state_str, sizeof(app->state_str), "streaming");
	pthread_mutex_unlock(&app->cfg_lock);
	write_status_file(app);

	uint64_t fps_t0 = 0, fps_cnt = 0;
	uint64_t last_st = now_ms();

	while (!atomic_load(&app->stopping)) {
		size_t got = fread(iq, sizeof(int16_t) * 2, 16384, f);

		if (got == 0) {
			rewind(f);
			continue;
		}
		pthread_mutex_lock(&app->cfg_lock);
		d->req_std = app->req_std;
		d->color_mode = app->color_mode;
		int div = app->diversity;
		pthread_mutex_unlock(&app->cfg_lock);

		if (file_rate_msps >= 35)
			fpv_demod_feed_iq40(d, iq, NULL, (int)got, div);
		else
			fpv_demod_feed_iq20(d, iq, NULL, (int)got, div);

		if (fpv_demod_take_frame(d, fr)) {
			publish_frame(app, d, fr, jtmp, &fps_t0, &fps_cnt);
			usleep(20000);
		}
		uint64_t now = now_ms();

		if (now - last_st >= 1000u) {
			write_status_file(app);
			last_st = now;
		}
	}
	free(iq);
	fclose(f);
	return 0;
}

/* ---- Mode 3: Live MT7996 Hardware Radio Mode ------------------------------------------------- */

static int run_radio_mode(struct fpv_app *app, struct fpv_demod *d,
			  struct fpv_frame *fr, uint8_t *jtmp)
{
	struct fpv_device dev;

	memset(&dev, 0, sizeof(dev));
	if (run_load_cmd(app->load_cmd) < 0) {
		snprintf(app->error_str, sizeof(app->error_str), "firmware load failed");
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		return 1;
	}

	uint8_t *eeprom = calloc(1, RADIO_EEPROM_BYTES);

	if (!eeprom)
		return 1;
	if (read_eeprom_strict(app->eeprom_path, eeprom) < 0) {
		snprintf(app->error_str, sizeof(app->error_str), "eeprom missing or short");
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		free(eeprom);
		return 1;
	}

	dev.fd = open(app->dev_path, O_RDWR | O_CLOEXEC);
	dev.cpu = app->pump_cpu;
	if (dev.fd < 0) {
		snprintf(app->error_str, sizeof(app->error_str), "open %.80s: %.48s", app->dev_path, strerror(errno));
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		free(eeprom);
		return 1;
	}

	struct w1700k_sdr_info info;

	memset(&info, 0, sizeof(info));
	if (ioctl(dev.fd, W1700K_SDR_GET_INFO, &info) < 0 || info.abi_version != W1700K_SDR_ABI_VERSION) {
		snprintf(app->error_str, sizeof(app->error_str), "driver ABI mismatch");
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		free(eeprom);
		close(dev.fd);
		return 1;
	}
	if (ioctl(dev.fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0 && errno != EBUSY) {
		snprintf(app->error_str, sizeof(app->error_str), "acquire host failed");
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		free(eeprom);
		close(dev.fd);
		return 1;
	}

	struct radio_io io = { .ctl = dev_ctl, .nap = dev_nap, .ctx = &dev };
	struct radio_err rerr;

	memset(&rerr, 0, sizeof(rerr));
	/* 40 Msps (BW20 class = 0) with 20 MHz analog channel filter; dual-RX when diversity enabled */
	uint32_t bw = 0;
	int dual_rx = app->diversity ? 1 : 0;
	uint64_t b0_lo = (app->band == 0) ? ((uint64_t)app->freq_mhz * 1000000ull) : 2450000000ull;
	struct radio_plan plan = {
		.lo_hz = b0_lo,
		.bw = bw,
		.filter_mhz = 20,
		.lna = app->gain_auto ? -1 : app->lna,
		.lpf = app->gain_auto ? -1 : app->lpf,
	};
	if (radio_bring_up(&io, &plan, eeprom, &rerr) != 0) {
		snprintf(app->error_str, sizeof(app->error_str), "%.159s", rerr.text[0] ? rerr.text : "radio_bring_up failed");
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		free(eeprom);
		close(dev.fd);
		return 1;
	}
	free(eeprom);

	/* Also set up Band 1 (5.8 GHz) with gain/AGC & lock check so 5.8G <-> 2.4G switch is instant */
	uint64_t b1_lo = (app->band == 1) ? ((uint64_t)app->freq_mhz * 1000000ull) : 5769000000ull;
	uint32_t lock_outs[MT7996_PROBE_CTL_RF_OUT_MAX];

	memset(lock_outs, 0, sizeof(lock_outs));
	int b1_gain_rc = app->gain_auto
		? radio_rf(&io, MT7996_PROBE_CTL_RF_GAIN, 1u, MT7996_PROBE_CTL_RF_GAIN_AGC, 0, NULL, &rerr)
		: radio_rf(&io, MT7996_PROBE_CTL_RF_GAIN, 1u, (uint32_t)app->lna, (uint32_t)app->lpf, NULL, &rerr);

	if (b1_gain_rc < 0 ||
	    radio_rf(&io, MT7996_PROBE_CTL_RF_FILTER, 1u, 20u, 0, NULL, &rerr) < 0 ||
	    radio_cmd(&io, "setup-b1", RADIO_OP_SETUP, 1u, (uint32_t)b1_lo, (uint32_t)(b1_lo >> 32), bw, 60000, &rerr) ||
	    radio_cmd(&io, "capture-b1", RADIO_OP_CAPTURE, 1u, bw, 0, 0, 60000, &rerr) ||
	    radio_rf(&io, MT7996_PROBE_CTL_RF_LOCKS, 1u, 0, 0, lock_outs, &rerr) < 0 ||
	    (lock_outs[0] & 3u) != 0 ||
	    radio_cmd(&io, "select", RADIO_OP_SELECT, (uint32_t)app->band, 0, 0, 0, 60000, &rerr)) {
		snprintf(app->error_str, sizeof(app->error_str), "%.159s",
			 rerr.text[0] ? rerr.text : "band1 setup/lock failed");
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		close(dev.fd);
		return 1;
	}

	struct w1700k_sdr_stream_rx g;

	memset(&g, 0, sizeof(g));
	if (ioctl(dev.fd, W1700K_SDR_STREAM_RX, &g) < 0 || g.slice_bytes != FPV_SLICE_BYTES) {
		snprintf(app->error_str, sizeof(app->error_str), "stream geometry failed");
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		close(dev.fd);
		return 1;
	}
	dev.map_len = (size_t)g.header_bytes + (size_t)g.slices * g.slice_bytes;
	dev.map = mmap(NULL, dev.map_len, PROT_READ, MAP_SHARED, dev.fd, 0);
	if (dev.map == MAP_FAILED) {
		snprintf(app->error_str, sizeof(app->error_str), "mmap stream ring failed");
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		close(dev.fd);
		return 1;
	}
	const struct w1700k_sdr_stream_ring *ring = (const struct w1700k_sdr_stream_ring *)dev.map;

	dev.completed = (const uint64_t *)&ring->completed;
	dev.ctrl = ring->ctrl;
	dev.slices = (const uint8_t *)dev.map + g.header_bytes;
	dev.n_slices = g.slices;
	dev.slots = g.slots;

	const uint32_t sargs[4] = {
		RADIO_PACKING_RAW,
		dual_rx ? RADIO_STREAM_PATHS_TWO : RADIO_STREAM_PATHS_ONE,
		0, 0,
	};
	uint32_t req = 0, word = 0, ack_res = 0;

	if (radio_post(&io, RADIO_OP_STREAM, sargs, &req, &rerr) != 0) {
		snprintf(app->error_str, sizeof(app->error_str), "RADIO_OP_STREAM failed");
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return 1;
	}
	/* Verify WM did not immediately reject or trap on RADIO_OP_STREAM */
	usleep(50000);
	if (radio_acked(&io, req, &ack_res, &rerr) != 0) {
		snprintf(app->error_str, sizeof(app->error_str), "%.159s",
			 rerr.text[0] ? rerr.text : "RADIO_OP_STREAM refused by WM");
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return 1;
	}
	dev.rx = (struct w1700k_sdr_stream_rx){
		.timeout_ms = W1700K_SDR_STREAM_TIMEOUT_MAX, .idle_ms = 300,
		.go_address = MT7996_PROBE_WM_GO, .go_value = MT7996_PROBE_GO_MAGIC,
		.stop_address = MT7996_PROBE_WM_GO, .stop_value = MT7996_PROBE_STOP_MAGIC,
	};
	atomic_store(&dev.done, 0);
	if (pthread_create(&dev.pump, NULL, pump_main, &dev) != 0) {
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return 1;
	}
	int stream_started = 0;

	for (int w = 0; w < 80 && !atomic_load(&app->stopping) && !atomic_load(&dev.done); w++) {
		usleep(50000);
		if (!dev_ctl(&dev, NULL, NULL, 0, MT7996_PROBE_WM_GO, &word, 1) && word == 0) {
			stream_started = 1;
			break;
		}
	}
	if (!stream_started || atomic_load(&dev.done)) {
		snprintf(app->error_str, sizeof(app->error_str), "stream start timed out or pump exited");
		snprintf(app->state_str, sizeof(app->state_str), "error");
		write_status_file(app);
		stop_pump(&dev);
		for (int waited = 0; waited < 4000 && radio_acked(&io, req, &ack_res, &rerr) == 0; waited += 100)
			usleep(100000);
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return 1;
	}

	int16_t *ch0 = malloc(FPV_SLICE_SAMPLES * 2 * sizeof(int16_t));
	int16_t *ch1 = malloc(FPV_SLICE_SAMPLES * 2 * sizeof(int16_t));

	if (!ch0 || !ch1) {
		free(ch0);
		free(ch1);
		stop_pump(&dev);
		for (int waited = 0; waited < 4000 && radio_acked(&io, req, &ack_res, &rerr) == 0; waited += 100)
			usleep(100000);
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return 1;
	}

	pthread_mutex_lock(&app->cfg_lock);
	snprintf(app->state_str, sizeof(app->state_str), "streaming");
	pthread_mutex_unlock(&app->cfg_lock);
	write_radio_state(app);
	write_status_file(app);

	uint64_t seq = __atomic_load_n(dev.completed, __ATOMIC_ACQUIRE);
	uint64_t fps_t0 = 0, fps_cnt = 0;
	uint64_t last_st = now_ms();
	uint64_t last_scan_ms = last_st;

	while (!atomic_load(&app->stopping) && !atomic_load(&dev.done)) {
		/* Handle pending retune / band switch / auto-scan steps */
		int do_tune = 0, do_band = 0, target_band = 1, target_freq = 5769, scan_on = 0;

		pthread_mutex_lock(&app->cfg_lock);
		d->req_std = app->req_std;
		d->color_mode = app->color_mode;
		scan_on = app->scan_active;
		if (app->tune_pending) {
			do_tune = 1;
			do_band = app->band_pending;
			target_band = app->band;
			target_freq = app->freq_mhz;
			app->tune_pending = 0;
			app->band_pending = 0;
		}
		pthread_mutex_unlock(&app->cfg_lock);

		uint64_t now = now_ms();

		if (scan_on && !do_tune && now - last_scan_ms >= 90u) {
			pthread_mutex_lock(&app->cfg_lock);
			app->scan_cursor = (app->scan_cursor + 1) % fpv_channel_count();
			const struct fpv_channel *sc = fpv_channel_at(app->scan_cursor);

			if (sc) {
				do_band = (sc->band != app->band);
				app->band = sc->band;
				app->freq_mhz = sc->freq_mhz;
				snprintf(app->channel_id, sizeof(app->channel_id), "%s", sc->id);
				target_band = sc->band;
				target_freq = sc->freq_mhz;
				do_tune = 1;
			}
			pthread_mutex_unlock(&app->cfg_lock);
			last_scan_ms = now;
		}

		if (do_tune) {
			uint64_t hz = (uint64_t)target_freq * 1000000ull;

			if (do_band)
				(void)radio_rf(&io, MT7996_PROBE_CTL_RF_BAND, (uint32_t)target_band, 0, 0, NULL, &rerr);
			(void)radio_rf(&io, MT7996_PROBE_CTL_RF_TUNE, (uint32_t)target_band,
				       (uint32_t)hz, (uint32_t)(hz >> 32), NULL, &rerr);
			fpv_demod_reset(d);
			write_radio_state(app);
		}

		uint64_t comp = __atomic_load_n(dev.completed, __ATOMIC_ACQUIRE);

		if (comp <= seq) {
			if (now - last_st >= 1000u) {
				write_status_file(app);
				last_st = now;
			}
			usleep(500);
			continue;
		}
		uint64_t lag = comp - seq;
		uint64_t lim = (dev.n_slices > dev.slots + 16u) ? (uint64_t)(dev.n_slices - dev.slots - 16u) : 64u;

		if (lag > 64u && lag > lim) {
			uint64_t skip = lag - 64u;

			seq += skip;
			pthread_mutex_lock(&app->cfg_lock);
			app->slices_lost += skip;
			pthread_mutex_unlock(&app->cfg_lock);
		}

		uint32_t idx = (uint32_t)(seq % dev.n_slices);
		int n_pairs = 0;

		fpv_unpack_mt7996_slice(dev.slices + (size_t)idx * FPV_SLICE_BYTES,
					ch0, dual_rx ? ch1 : NULL, dual_rx, &n_pairs);
		seq++;

		pthread_mutex_lock(&app->cfg_lock);
		app->slices_total++;
		int use_div = (dual_rx && app->diversity) ? 1 : 0;
		pthread_mutex_unlock(&app->cfg_lock);

		fpv_demod_feed_iq40(d, ch0, use_div ? ch1 : NULL, n_pairs, use_div);
		if (fpv_demod_take_frame(d, fr))
			publish_frame(app, d, fr, jtmp, &fps_t0, &fps_cnt);

		if (now - last_st >= 1000u) {
			write_status_file(app);
			last_st = now;
		}
	}

	stop_pump(&dev);
	for (int waited = 0; waited < 4000 && radio_acked(&io, req, &ack_res, &rerr) == 0; waited += 100)
		usleep(100000);
	free(ch0);
	free(ch1);
	munmap(dev.map, dev.map_len);
	close(dev.fd);
	if (app->state_file[0])
		unlink(app->state_file);
	return 0;
}

static int usage(void)
{
	fprintf(stderr,
		"usage: w1700k-fpvd [options]\n"
		"  --device PATH         radio char device (default /dev/w1700k-sdr)\n"
		"  --input-file PATH     offline ci16 IQ replay file\n"
		"  --input-rate MSPS     input-file sample rate: 20 or 40 (default 20)\n"
		"  --demo                synthetic NTSC/PAL FM modulator demo mode\n"
		"  --listen IP           HTTP bind address (default 0.0.0.0)\n"
		"  --port N              HTTP SPA/API port (default 57030)\n"
		"  --channel ID          initial FPV channel (e.g. R4, F2, 2G3; default R4)\n"
		"  --band 0|1            RF band (0=2.4 GHz, 1=5.8 GHz; default 1)\n"
		"  --freq MHZ            initial center frequency in MHz\n"
		"  --standard STD        auto|ntsc|pal (default auto)\n"
		"  --color | --mono      color (default) or monochrome sharp-OSD mode\n"
		"  --dual-rx|--single-rx enable (default) or disable dual-RX diversity\n"
		"  --quality N           JPEG quality 30..95 (default 78)\n"
		"  --pump-cpu N          CPU core for DMA pump thread (default 1)\n"
		"  --load CMD            firmware load command run before radio bring-up\n"
		"  --eeprom PATH         calibration EEPROM file\n"
		"  --status PATH         status JSON file\n"
		"  --state PATH          shared radio state JSON file\n"
		"  --port-file PATH      write bound HTTP port to PATH\n");
	return 2;
}

int main(int argc, char **argv)
{
	struct fpv_app *app = calloc(1, sizeof(*app));
	struct fpv_demod *demod = calloc(1, sizeof(*demod));
	struct fpv_frame *frame = calloc(1, sizeof(*frame));
	uint8_t *jtmp = malloc(FPV_MAX_JPEG_BYTES);

	if (!app || !demod || !frame || !jtmp) {
		free(app);
		free(demod);
		free(frame);
		free(jtmp);
		return 1;
	}
	app->jpeg_buf = malloc(FPV_MAX_JPEG_BYTES);
	if (!app->jpeg_buf) {
		free(app);
		free(demod);
		free(frame);
		free(jtmp);
		return 1;
	}

	pthread_mutex_init(&app->cfg_lock, NULL);
	pthread_mutex_init(&app->frame_lock, NULL);
	app->src_mode = FPV_SRC_RADIO;
	snprintf(app->dev_path, sizeof(app->dev_path), "/dev/w1700k-sdr");
	snprintf(app->listen_addr, sizeof(app->listen_addr), "0.0.0.0");
	app->http_port = FPV_DEFAULT_PORT;
	app->pump_cpu = 1;
	app->band = 1;
	app->freq_mhz = 5769;
	snprintf(app->channel_id, sizeof(app->channel_id), "R4");
	app->req_std = FPV_STD_AUTO;
	app->detected_std = FPV_STD_NTSC;
	app->color_mode = 1;
	app->diversity = 1;
	app->jpeg_quality = 78;
	app->gain_auto = 1;
	app->lna = -1;
	app->lpf = -1;
	snprintf(app->state_str, sizeof(app->state_str), "starting");
	for (int i = 0; i < FPV_MAX_CHANNELS; i++)
		app->scan_table[i].rssi_dbm = -110.0f;

	int file_rate = 20;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;

		if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
			free(app->jpeg_buf);
			free(app);
			free(demod);
			free(frame);
			free(jtmp);
			return usage();
		} else if (strcmp(a, "--demo") == 0) {
			app->src_mode = FPV_SRC_DEMO;
		} else if (strcmp(a, "--color") == 0) {
			app->color_mode = 1;
		} else if (strcmp(a, "--mono") == 0) {
			app->color_mode = 0;
		} else if (strcmp(a, "--dual-rx") == 0) {
			app->diversity = 1;
		} else if (strcmp(a, "--single-rx") == 0) {
			app->diversity = 0;
		} else if (!v) {
			say("missing value for %s", a);
			goto fail_usage;
		} else if (strcmp(a, "--device") == 0) {
			snprintf(app->dev_path, sizeof(app->dev_path), "%s", v);
			i++;
		} else if (strcmp(a, "--input-file") == 0) {
			snprintf(app->input_file, sizeof(app->input_file), "%s", v);
			app->src_mode = FPV_SRC_FILE;
			i++;
		} else if (strcmp(a, "--input-rate") == 0) {
			file_rate = atoi(v);
			i++;
		} else if (strcmp(a, "--listen") == 0) {
			snprintf(app->listen_addr, sizeof(app->listen_addr), "%s", v);
			i++;
		} else if (strcmp(a, "--port") == 0) {
			app->http_port = atoi(v);
			i++;
		} else if (strcmp(a, "--channel") == 0) {
			const struct fpv_channel *ch = fpv_channel_find(v);

			if (!ch) {
				say("unknown channel '%s'", v);
				goto fail_usage;
			}
			app->band = ch->band;
			app->freq_mhz = ch->freq_mhz;
			snprintf(app->channel_id, sizeof(app->channel_id), "%s", ch->id);
			i++;
		} else if (strcmp(a, "--band") == 0) {
			app->band = atoi(v);
			if (app->band == 0 && !fpv_freq_valid(0, app->freq_mhz)) {
				app->freq_mhz = 2450;
				snprintf(app->channel_id, sizeof(app->channel_id), "2G3");
			}
			i++;
		} else if (strcmp(a, "--freq") == 0) {
			app->freq_mhz = atoi(v);
			int ci = fpv_channel_find_by_freq(app->band, app->freq_mhz);

			if (ci >= 0)
				snprintf(app->channel_id, sizeof(app->channel_id), "%s", fpv_channel_at(ci)->id);
			else
				snprintf(app->channel_id, sizeof(app->channel_id), "%dM", app->freq_mhz);
			i++;
		} else if (strcmp(a, "--standard") == 0) {
			if (fpv_parse_std(v, &app->req_std) != 0) {
				say("invalid --standard '%s'", v);
				goto fail_usage;
			}
			i++;
		} else if (strcmp(a, "--quality") == 0) {
			app->jpeg_quality = atoi(v);
			i++;
		} else if (strcmp(a, "--pump-cpu") == 0) {
			app->pump_cpu = atoi(v);
			i++;
		} else if (strcmp(a, "--load") == 0) {
			snprintf(app->load_cmd, sizeof(app->load_cmd), "%s", v);
			i++;
		} else if (strcmp(a, "--eeprom") == 0) {
			snprintf(app->eeprom_path, sizeof(app->eeprom_path), "%s", v);
			i++;
		} else if (strcmp(a, "--status") == 0) {
			snprintf(app->status_file, sizeof(app->status_file), "%s", v);
			i++;
		} else if (strcmp(a, "--state") == 0) {
			snprintf(app->state_file, sizeof(app->state_file), "%s", v);
			i++;
		} else if (strcmp(a, "--port-file") == 0) {
			snprintf(app->port_file, sizeof(app->port_file), "%s", v);
			i++;
		} else {
			say("unknown option: %s", a);
			goto fail_usage;
		}
	}

	if (app->http_port < 0 || app->http_port > 65535 ||
	    app->jpeg_quality < 30 || app->jpeg_quality > 95 ||
	    !fpv_freq_valid(app->band, (double)app->freq_mhz)) {
		say("invalid band/frequency/port/quality parameters");
		goto fail_usage;
	}

	if (fpv_demod_init(demod, app->req_std, app->color_mode) != 0) {
		say("demod init failed");
		goto fail_err;
	}

	g_app = app;
	struct sigaction sa = { .sa_handler = on_sig };
	struct sigaction sa_usr1 = { .sa_handler = on_usr1 };

	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGUSR1, &sa_usr1, NULL);
	signal(SIGPIPE, SIG_IGN);

	if (pthread_create(&app->http_thread, NULL, fpv_http_thread_main, app) == 0)
		app->http_started = 1;

	int rc = 0;

	if (app->src_mode == FPV_SRC_DEMO)
		rc = run_demo_mode(app, demod, frame, jtmp);
	else if (app->src_mode == FPV_SRC_FILE)
		rc = run_file_mode(app, demod, frame, jtmp, file_rate);
	else
		rc = run_radio_mode(app, demod, frame, jtmp);

	atomic_store(&app->stopping, 1);
	if (app->http_started)
		pthread_join(app->http_thread, NULL);
	if (app->port_file[0])
		unlink(app->port_file);
	fpv_demod_free(demod);
	pthread_mutex_destroy(&app->cfg_lock);
	pthread_mutex_destroy(&app->frame_lock);
	free(app->jpeg_buf);
	free(app);
	free(demod);
	free(frame);
	free(jtmp);
	return rc;

fail_usage:
	pthread_mutex_destroy(&app->cfg_lock);
	pthread_mutex_destroy(&app->frame_lock);
	free(app->jpeg_buf);
	free(app);
	free(demod);
	free(frame);
	free(jtmp);
	return usage();

fail_err:
	pthread_mutex_destroy(&app->cfg_lock);
	pthread_mutex_destroy(&app->frame_lock);
	free(app->jpeg_buf);
	free(app);
	free(demod);
	free(frame);
	free(jtmp);
	return 1;
}
