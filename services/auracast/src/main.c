// SPDX-License-Identifier: MIT
/*
 * w1700k-auracastd: Live Bluetooth LE Audio / Auracast BIS + LC3 Receiver (T2-19, port :57032).
 *
 * Modes:
 *   1. Live radio:  --device /dev/w1700k-sdr (MT7996 Band 0 2.4 GHz BLE 5.x wideband capture)
 *   2. IQ replay:   --replay PATH / --input-file PATH (interleaved int8 I/Q BLE capture)
 *   3. Demo mode:   --demo (two live Auracast streams — plaintext + AES-128-CCM encrypted —
 *                   synthesized through full LC3 encode -> AES-CCM -> BLE PDU -> GFSK mod ->
 *                   GFSK demod -> CRC-24 -> AES-CCM decrypt -> LC3 decode + PLC -> s16le PCM)
 */
#define _GNU_SOURCE
#include "auracast.h"
#include "auracast_ble.h"
#include "auracast_http.h"
#include "auracast_lc3.h"
#include "hw/mt7996/probe_page.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "w1700k_sdr.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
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
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

extern const unsigned char auracast_web_index_html[];
extern const size_t auracast_web_index_html_len;

struct auracast_cfg {
	char     bind_addr[64];
	uint16_t port;
	char     dev_path[256];
	char     eeprom_path[256];
	char     load_cmd[256];
	char     state_file[256];
	char     status_file[256];
	char     replay_path[256];
	uint32_t freq_mhz;
	uint32_t rate_hz;
	uint8_t  channel;
	int      demo;
	int      replay_loop;
};

struct radio_dev {
	int      fd;
	void    *map;
	size_t   map_len;
	const uint64_t *completed;
	const uint8_t  *slices;
	uint32_t n_slices;
	uint32_t slots;
	struct w1700k_sdr_stream_rx rx;
	pthread_t pump;
	atomic_int done;
};

struct worker_args {
	struct auracast_app *app;
	struct auracast_cfg  cfg;
};

static struct auracast_app *g_app;

static void on_sig(int sig)
{
	(void)sig;
	if (g_app) {
		atomic_store(&g_app->stop_flag, 1);
		uint8_t b = 1u;
		ssize_t r = write(g_app->wake_pipe[1], &b, 1u);

		(void)r;
	}
}

static void on_usr1(int sig)
{
	(void)sig;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-auracastd: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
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

static void read_boot_id(char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	FILE *f = fopen("/proc/sys/kernel/random/boot_id", "rb");

	if (!f)
		return;
	size_t n = fread(out, 1u, cap - 1u, f);

	fclose(f);
	out[n] = '\0';
	while (n > 0 && isspace((unsigned char)out[n - 1u]))
		out[--n] = '\0';
}

static int json_top_str(const char *buf, const char *key, char *out, size_t cap)
{
	if (!buf || !key || !out || cap == 0)
		return 0;
	size_t klen = strlen(key);
	const char *p = buf;
	int depth = 0;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return 0;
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
				return 0;
			const char *a = e + 1;

			while (*a && isspace((unsigned char)*a))
				a++;
			if (depth == 1 && *a == ':' && (size_t)(e - s) == klen &&
			    memcmp(s, key, klen) == 0) {
				a++;
				while (*a && isspace((unsigned char)*a))
					a++;
				if (*a != '"')
					return 0;
				a++;
				size_t i = 0;

				while (*a && *a != '"') {
					if (*a == '\\' && a[1])
						a++;
					if (i + 1u < cap)
						out[i++] = *a;
					a++;
				}
				if (*a != '"')
					return 0;
				out[i] = '\0';
				return 1;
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
	return 0;
}

static int json_top_i64(const char *buf, const char *key, long long *out)
{
	if (!buf || !key || !out)
		return 0;
	size_t klen = strlen(key);
	const char *p = buf;
	int depth = 0;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return 0;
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
				return 0;
			const char *a = e + 1;

			while (*a && isspace((unsigned char)*a))
				a++;
			if (depth == 1 && *a == ':' && (size_t)(e - s) == klen &&
			    memcmp(s, key, klen) == 0) {
				a++;
				while (*a && isspace((unsigned char)*a))
					a++;
				if (*a != '-' && !isdigit((unsigned char)*a))
					return 0;
				char *end = NULL;

				errno = 0;
				long long v = strtoll(a, &end, 10);

				if (end == a || errno == ERANGE)
					return 0;
				if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}')
					return 0;
				*out = v;
				return 1;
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
	return 0;
}

static int state_owned_by_other(const char *state_file, const char *self_session,
				char *owner_out, size_t owner_cap)
{
	static const char *const busy_sessions[] = {
		"sniffer", "elrs", "esb", "droneid", "spectrum", "radar",
		"sdr", "tx", "ddc", "fpv", "auracast", "ism", "load"
	};

	if (owner_out && owner_cap > 0)
		owner_out[0] = '\0';
	if (!state_file || !state_file[0])
		return 0;
	FILE *f = fopen(state_file, "rb");

	if (!f)
		return 0;
	char buf[2048];
	size_t n = fread(buf, 1u, sizeof(buf) - 1u, f);

	fclose(f);
	buf[n] = '\0';

	char fboot[64] = "";

	if (json_top_str(buf, "boot_id", fboot, sizeof(fboot)) && fboot[0]) {
		char cur_boot[64];

		read_boot_id(cur_boot, sizeof(cur_boot));
		if (cur_boot[0] && strcmp(cur_boot, fboot) != 0)
			return 0; /* stale from previous boot */
	}

	long long fpid = 0;
	int have_pid = json_top_i64(buf, "pid", &fpid);

	if (have_pid) {
		if (fpid <= 1 || fpid > INT_MAX)
			return 0;
		if ((pid_t)fpid == getpid())
			return 0;
		if (kill((pid_t)fpid, 0) < 0 && errno == ESRCH)
			return 0; /* dead owner */
	}

	char sess[64] = "";

	if (json_top_str(buf, "session", sess, sizeof(sess)) && sess[0]) {
		if (strcmp(sess, self_session) == 0) {
			if (have_pid) {
				if (owner_out && owner_cap > 0)
					snprintf(owner_out, owner_cap, "%s (pid %lld)", sess, fpid);
				return 1;
			}
			return 0;
		}
		for (size_t i = 0; i < sizeof(busy_sessions) / sizeof(busy_sessions[0]); i++) {
			if (strcmp(sess, busy_sessions[i]) == 0) {
				if (owner_out && owner_cap > 0)
					snprintf(owner_out, owner_cap, "%s", sess);
				return 1;
			}
		}
		if (owner_out && owner_cap > 0)
			snprintf(owner_out, owner_cap, "%s", sess);
		return 1;
	}

	char busy[96] = "";

	if (json_top_str(buf, "busy", busy, sizeof(busy)) && busy[0]) {
		if (owner_out && owner_cap > 0)
			snprintf(owner_out, owner_cap, "%s", busy);
		return 1;
	}
	return 0;
}

static void write_status_json(const struct auracast_cfg *cfg, const char *state, const char *mode)
{
	if (!cfg || !cfg->status_file[0])
		return;
	char st[256];

	snprintf(st, sizeof(st), "{\"state\":\"%s\",\"port\":%u,\"mode\":\"%s\"}\n",
		 state, (unsigned)cfg->port, mode);
	write_file_atomic(cfg->status_file, st);
}

static void write_radio_state(const char *state_file, uint32_t freq_mhz, uint32_t rate_hz)
{
	if (!state_file || !state_file[0])
		return;
	char boot_id[64];
	char buf[384];

	read_boot_id(boot_id, sizeof(boot_id));
	if (boot_id[0]) {
		snprintf(buf, sizeof(buf),
			 "{\"session\":\"auracast\",\"busy\":\"w1700k-auracastd (Auracast LE Audio)\","
			 "\"pid\":%ld,\"boot_id\":\"%s\","
			 "\"loaded\":true,\"band\":0,\"lo_hz\":%llu,\"sample_rate\":%u}\n",
			 (long)getpid(), boot_id,
			 (unsigned long long)freq_mhz * 1000000ull, (unsigned)rate_hz);
	} else {
		snprintf(buf, sizeof(buf),
			 "{\"session\":\"auracast\",\"busy\":\"w1700k-auracastd (Auracast LE Audio)\","
			 "\"pid\":%ld,"
			 "\"loaded\":true,\"band\":0,\"lo_hz\":%llu,\"sample_rate\":%u}\n",
			 (long)getpid(),
			 (unsigned long long)freq_mhz * 1000000ull, (unsigned)rate_hz);
	}
	write_file_atomic(state_file, buf);
}

static int dev_ctl(void *ctx, const uint32_t *write_addr, const uint32_t *write_val,
		   int n_write, uint32_t read_addr, uint32_t *read_val, int n_read)
{
	struct radio_dev *d = (struct radio_dev *)ctx;
	struct w1700k_sdr_ctl c;

	memset(&c, 0, sizeof(c));
	if (n_write < 0 || (unsigned)n_write > W1700K_SDR_CTL_MAX ||
	    n_read < 0 || (unsigned)n_read > W1700K_SDR_CTL_MAX)
		return -EINVAL;
	for (int i = 0; i < n_write; i++) {
		c.address[i] = write_addr[i];
		c.value[i] = write_val[i];
	}
	c.count = (uint32_t)n_write;
	c.read_address = read_addr;
	c.read_count = (uint32_t)n_read;
	c.timeout_ms = 2000u;
	if (ioctl(d->fd, W1700K_SDR_CTL, &c) < 0) {
		int err = errno;
		return err ? -err : -EIO;
	}
	for (int i = 0; i < n_read; i++)
		read_val[i] = c.read[i];
	return c.result ? (int)c.result : 0;
}

static void dev_nap(void *ctx, int ms)
{
	(void)ctx;
	usleep((useconds_t)ms * 1000u);
}

static void *pump_main(void *arg)
{
	struct radio_dev *d = (struct radio_dev *)arg;
	sigset_t set;

	sigfillset(&set);
	sigdelset(&set, SIGUSR1);
	pthread_sigmask(SIG_SETMASK, &set, NULL);
	setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), -20);
	(void)ioctl(d->fd, W1700K_SDR_STREAM_RX, &d->rx);
	atomic_store(&d->done, 1);
	return NULL;
}

static void stop_pump(struct radio_dev *d)
{
	while (!atomic_load(&d->done)) {
		pthread_kill(d->pump, SIGUSR1);
		usleep(10000);
	}
	pthread_join(d->pump, NULL);
}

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
	return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

static int read_eeprom_strict(const char *path, uint8_t *buf)
{
	if (!path || !*path)
		return -1;
	FILE *f = fopen(path, "rb");

	if (!f)
		return -1;
	size_t got = fread(buf, 1u, RADIO_EEPROM_BYTES, f);

	fclose(f);
	return (got == RADIO_EEPROM_BYTES) ? 0 : -1;
}

/* ---- Demo Mode Synthesizer (Full GFSK -> BLE -> AES-CCM -> LC3 -> PCM Pipeline) ------------ */

static void gen_demo_audio(int16_t *pcm, size_t n_frames, uint32_t sr,
			   double *phase, double base_hz, uint64_t frame_idx)
{
	/* Pleasant 4-note arpeggio so live audio playback is unmistakable */
	static const double ratios[4] = { 1.0, 1.25, 1.5, 1.875 };
	double f0 = base_hz * ratios[(frame_idx / 40u) & 3u];
	double f1 = f0 * 2.0;
	double step0 = 2.0 * M_PI * f0 / (double)sr;
	double step1 = 2.0 * M_PI * f1 / (double)sr;

	for (size_t i = 0; i < n_frames; i++) {
		double s = 0.42 * sin(*phase) + 0.14 * sin((*phase) * 2.0);
		int32_t v = (int32_t)(s * 24000.0);

		if (v > 32767)
			v = 32767;
		if (v < -32768)
			v = -32768;
		pcm[i] = (int16_t)v;
		*phase += step0;
		if (*phase > 2.0 * M_PI)
			*phase -= 2.0 * M_PI;
		(void)step1;
	}
}

static void run_demo_tick(struct auracast_app *app, uint64_t tick,
			  double *phase_open, double *phase_enc,
			  const struct auracast_biginfo *big_open,
			  const struct auracast_biginfo *big_enc,
			  const uint8_t enc_gsk[16],
			  int8_t *iq_buf, size_t iq_cap)
{
	uint64_t now_ms = auracast_now_ms();
	uint8_t pdu[BLE_MAX_PDU_LEN];
	uint8_t pkt[BLE_MAX_PKT_BYTES];

	/* Broadcast ExtAdv + BIGInfo every 20 ticks (~200 ms) */
	if ((tick % 20u) == 0) {
		struct auracast_biginfo adv_open = *big_open;
		struct auracast_biginfo adv_enc = *big_enc;

		adv_open.bis_payload_cnt = tick;
		adv_enc.bis_payload_cnt = tick;
		size_t plen1 = auracast_build_ext_adv_pdu(
			0x1A2B3Cu, "Airport Gate B12 (Open)", 48000u, 10000u, 1u, 100u,
			&adv_open, pdu, sizeof(pdu));
		size_t klen1 = auracast_ble_frame_packet(
			BLE_ADV_ACCESS_ADDR, 38u, BLE_ADV_CRC_INIT, pdu, plen1, pkt, sizeof(pkt));
		size_t n1 = auracast_gfsk_mod(pkt, klen1, 4, iq_buf, iq_cap);

		size_t plen2 = auracast_build_ext_adv_pdu(
			0x4D5E6Fu, "Lounge Audio (Encrypted)", 24000u, 10000u, 1u, 64u,
			&adv_enc, pdu, sizeof(pdu));
		size_t klen2 = auracast_ble_frame_packet(
			BLE_ADV_ACCESS_ADDR, 38u, BLE_ADV_CRC_INIT, pdu, plen2, pkt, sizeof(pkt));

		pthread_mutex_lock(&app->mu);
		if (n1 > 0)
			auracast_process_iq_slice(&app->ble, iq_buf, n1, 4000000u, 2426u, 38u, now_ms);
		pthread_mutex_unlock(&app->mu);

		size_t n2 = auracast_gfsk_mod(pkt, klen2, 4, iq_buf, iq_cap);

		pthread_mutex_lock(&app->mu);
		if (n2 > 0)
			auracast_process_iq_slice(&app->ble, iq_buf, n2, 4000000u, 2426u, 38u, now_ms);
		pthread_mutex_unlock(&app->mu);
	}

	/* Stream 1 (Open 48 kHz mono): drop 1 BIS packet every 40 frames to exercise PLC! */
	int16_t pcm_open[AURACAST_MAX_SAMPLES];
	uint8_t lc3_open[120];

	gen_demo_audio(pcm_open, 480u, 48000u, phase_open, 440.0, tick);
	if ((tick % 40u) != 39u) {
		int olen = auracast_lc3_encode(48000u, 10000u, 1u, pcm_open, 480u, lc3_open, 100u);

		if (olen > 0) {
			size_t bplen = auracast_build_bis_pdu(big_open, 1u, tick, NULL,
							      lc3_open, (size_t)olen,
							      pdu, sizeof(pdu));
			uint32_t crc_init = ((uint32_t)big_open->base_crc_init << 8) | 1u;
			size_t klen = auracast_ble_frame_packet(big_open->bis_aa[0], 12u, crc_init,
								pdu, bplen, pkt, sizeof(pkt));
			size_t n_iq = auracast_gfsk_mod(pkt, klen, 4, iq_buf, iq_cap);

			pthread_mutex_lock(&app->mu);
			if (n_iq > 0)
				auracast_process_iq_slice(&app->ble, iq_buf, n_iq, 4000000u,
							  ble_channel_freq_mhz(12u), 12u, now_ms);
			pthread_mutex_unlock(&app->mu);
		}
	}

	/* Stream 2 (Encrypted 24 kHz mono, AES-128-CCM with demo Broadcast_Code "AURACAST-DEMO") */
	int16_t pcm_enc[240];
	uint8_t lc3_enc[80];

	gen_demo_audio(pcm_enc, 240u, 24000u, phase_enc, 330.0, tick);
	int elen = auracast_lc3_encode(24000u, 10000u, 1u, pcm_enc, 240u, lc3_enc, 64u);

	if (elen > 0) {
		size_t bplen = auracast_build_bis_pdu(big_enc, 1u, tick, enc_gsk,
						      lc3_enc, (size_t)elen,
						      pdu, sizeof(pdu));
		uint32_t crc_init = ((uint32_t)big_enc->base_crc_init << 8) | 1u;
		size_t klen = auracast_ble_frame_packet(big_enc->bis_aa[0], 15u, crc_init,
							pdu, bplen, pkt, sizeof(pkt));
		size_t n_iq = auracast_gfsk_mod(pkt, klen, 4, iq_buf, iq_cap);

		pthread_mutex_lock(&app->mu);
		if (n_iq > 0)
			auracast_process_iq_slice(&app->ble, iq_buf, n_iq, 4000000u,
						  ble_channel_freq_mhz(15u), 15u, now_ms);
		pthread_mutex_unlock(&app->mu);
	}
}

static void init_demo_bigs(struct auracast_biginfo *big_open,
			   struct auracast_biginfo *big_enc,
			   uint8_t enc_gsk[16])
{
	memset(big_open, 0, sizeof(*big_open));
	big_open->valid = 1;
	big_open->seed_aa = 0x51A2B3C4u;
	big_open->num_bis = 1u;
	big_open->nse = 2u;
	big_open->bn = 1u;
	big_open->iso_interval = 8u;
	big_open->sdu_interval_us = 10000u;
	big_open->max_sdu = 120u;
	big_open->base_crc_init = 0x4219u;
	big_open->phy = 1u;
	big_open->encrypted = 0;
	for (uint8_t b = 0; b < 4; b++)
		big_open->bis_aa[b] = ble_derive_bis_aa(big_open->seed_aa, (uint8_t)(b + 1u));

	memset(big_enc, 0, sizeof(*big_enc));
	big_enc->valid = 1;
	big_enc->seed_aa = 0x73D4E5F6u;
	big_enc->num_bis = 1u;
	big_enc->nse = 2u;
	big_enc->bn = 1u;
	big_enc->iso_interval = 8u;
	big_enc->sdu_interval_us = 10000u;
	big_enc->max_sdu = 80u;
	big_enc->base_crc_init = 0x7831u;
	big_enc->phy = 1u;
	big_enc->encrypted = 1;
	for (int i = 0; i < 8; i++)
		big_enc->giv[i] = (uint8_t)(0x11u + i * 7u);
	for (int i = 0; i < 16; i++)
		big_enc->gskd[i] = (uint8_t)(0xa0u + i);
	for (uint8_t b = 0; b < 4; b++)
		big_enc->bis_aa[b] = ble_derive_bis_aa(big_enc->seed_aa, (uint8_t)(b + 1u));

	/* Demo Broadcast_Code: "AURACAST-DEMO" (zero-padded to 16 B) */
	uint8_t demo_code[16];

	memset(demo_code, 0, sizeof(demo_code));
	memcpy(demo_code, "AURACAST-DEMO", 13);
	auracast_derive_gsk(demo_code, big_enc->gskd, enc_gsk);
	auracast_secure_zero(demo_code, sizeof(demo_code));
}

static void run_demo_loop(struct auracast_app *app, const struct auracast_cfg *cfg, int preserve_err)
{
	const size_t iq_cap = 16384u;
	int8_t *iq_buf = malloc(iq_cap * 2u);

	if (!iq_buf)
		return;
	struct auracast_biginfo big_open, big_enc;
	uint8_t enc_gsk[16];

	init_demo_bigs(&big_open, &big_enc, enc_gsk);

	if (!preserve_err) {
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "demo");
		pthread_mutex_unlock(&app->mu);
		write_status_json(cfg, "streaming", "demo");
	}

	double phase_open = 0.0, phase_enc = 0.0;
	uint64_t tick = 0;

	while (!atomic_load(&app->stop_flag)) {
		pthread_mutex_lock(&app->mu);
		int en = app->demo_enabled;
		pthread_mutex_unlock(&app->mu);
		if (!en) {
			usleep(50000);
			continue;
		}
		if (preserve_err) {
			preserve_err = 0;
			pthread_mutex_lock(&app->mu);
			snprintf(app->radio_state, sizeof(app->radio_state), "demo");
			pthread_mutex_unlock(&app->mu);
			write_status_json(cfg, "streaming", "demo");
		}
		run_demo_tick(app, tick++, &phase_open, &phase_enc,
			      &big_open, &big_enc, enc_gsk, iq_buf, iq_cap);
		usleep(10000); /* 10 ms LC3 frame cadence */
	}

	auracast_secure_zero(enc_gsk, sizeof(enc_gsk));
	free(iq_buf);
}

/* ---- IQ Replay Mode ------------------------------------------------------------------------ */

static void run_replay_loop(struct auracast_app *app, const struct auracast_cfg *cfg)
{
	FILE *f = fopen(cfg->replay_path, "rb");

	if (!f) {
		say("cannot open replay IQ file %s: %s", cfg->replay_path, strerror(errno));
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "replay-error");
		pthread_mutex_unlock(&app->mu);
		return;
	}

	const size_t chunk_pairs = 8192u;
	int8_t *iq = malloc(chunk_pairs * 2u);

	if (!iq) {
		fclose(f);
		return;
	}

	pthread_mutex_lock(&app->mu);
	snprintf(app->radio_state, sizeof(app->radio_state), "replay");
	pthread_mutex_unlock(&app->mu);
	write_status_json(cfg, "streaming", "replay");

	/* Frame-delimited IQ replay OR raw continuous int8 I/Q chunks */
	while (!atomic_load(&app->stop_flag)) {
		/* Check for optional simple W17A framed IQ records ("W17A" + u8 ch + u32 pairs) */
		uint8_t magic[4];
		size_t got = fread(magic, 1u, 4u, f);

		if (got == 0) {
			if (!cfg->replay_loop)
				break;
			rewind(f);
			usleep(10000);
			continue;
		}
		if (got == 4u && memcmp(magic, "W17A", 4u) == 0) {
			uint8_t hdr[5];

			if (fread(hdr, 1u, 5u, f) != 5u)
				break;
			uint8_t ch = hdr[0];
			uint32_t np = (uint32_t)hdr[1] | ((uint32_t)hdr[2] << 8) |
				      ((uint32_t)hdr[3] << 16) | ((uint32_t)hdr[4] << 24);
			if (np == 0 || np > 65536u)
				break;
			int8_t *rec = malloc((size_t)np * 2u);

			if (!rec)
				break;
			size_t rbytes = fread(rec, 2u, np, f);

			if (rbytes > 0) {
				pthread_mutex_lock(&app->mu);
				auracast_process_iq_slice(&app->ble, rec, rbytes,
							  cfg->rate_hz, ble_channel_freq_mhz(ch),
							  ch, auracast_now_ms());
				pthread_mutex_unlock(&app->mu);
			}
			free(rec);
			usleep(10000);
			continue;
		}

		/* Raw int8 I/Q stream: push initial 4 bytes + rest of chunk */
		memcpy(iq, magic, got);
		size_t want = chunk_pairs * 2u - got;
		size_t r2 = fread(iq + got, 1u, want, f);
		size_t total_pairs = (got + r2) / 2u;

		if (total_pairs > 0) {
			pthread_mutex_lock(&app->mu);
			auracast_process_iq_slice(&app->ble, iq, total_pairs,
						  cfg->rate_hz, cfg->freq_mhz,
						  cfg->channel, auracast_now_ms());
			pthread_mutex_unlock(&app->mu);
		}
		usleep(5000);
	}

	free(iq);
	fclose(f);
}

/* ---- Live Band 0 MT7996 Radio Mode --------------------------------------------------------- */

static int run_radio_loop(struct auracast_app *app, const struct auracast_cfg *cfg)
{
	struct radio_dev dev;
	int state_owned = 0;
	char owner[96] = "";

	memset(&dev, 0, sizeof(dev));
	if (state_owned_by_other(cfg->state_file, "auracast", owner, sizeof(owner))) {
		say("radio held by another session (%s); refusing to open %s",
		    owner[0] ? owner : "unknown", cfg->dev_path);
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "radio-busy");
		pthread_mutex_unlock(&app->mu);
		write_status_json(cfg, "radio-busy", "radio");
		return -1;
	}
	if (run_load_cmd(cfg->load_cmd) < 0) {
		say("firmware loader failed (%s)", cfg->load_cmd);
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "load-error");
		pthread_mutex_unlock(&app->mu);
		write_status_json(cfg, "load-error", "radio");
		return -1;
	}

	uint8_t *eeprom = calloc(1u, RADIO_EEPROM_BYTES);

	if (!eeprom)
		return -1;
	if (read_eeprom_strict(cfg->eeprom_path, eeprom) < 0) {
		say("eeprom missing or short (%s)", cfg->eeprom_path);
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "eeprom-error");
		pthread_mutex_unlock(&app->mu);
		write_status_json(cfg, "eeprom-error", "radio");
		free(eeprom);
		return -1;
	}

	dev.fd = open(cfg->dev_path, O_RDWR | O_CLOEXEC);
	if (dev.fd < 0) {
		say("open %s failed: %s", cfg->dev_path, strerror(errno));
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "no-device");
		pthread_mutex_unlock(&app->mu);
		write_status_json(cfg, "no-device", "radio");
		free(eeprom);
		return -1;
	}

	struct w1700k_sdr_info info;

	memset(&info, 0, sizeof(info));
	if (ioctl(dev.fd, W1700K_SDR_GET_INFO, &info) < 0 ||
	    info.abi_version != W1700K_SDR_ABI_VERSION ||
	    ioctl(dev.fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0) {
		say("driver ABI mismatch or busy");
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "radio-busy");
		pthread_mutex_unlock(&app->mu);
		write_status_json(cfg, "radio-busy", "radio");
		free(eeprom);
		close(dev.fd);
		return -1;
	}

	struct radio_io io = { .ctl = dev_ctl, .nap = dev_nap, .ctx = &dev };
	struct radio_err rerr;

	memset(&rerr, 0, sizeof(rerr));
	struct radio_plan plan = {
		.lo_hz = (uint64_t)cfg->freq_mhz * 1000000ull,
		.bw = 0, /* 40 Msps Band 0 */
		.filter_mhz = 20,
		.lna = -1,
		.lpf = -1,
	};
	if (radio_bring_up(&io, &plan, eeprom, &rerr) != 0) {
		say("radio_bring_up failed: %s", rerr.text);
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "radio-error");
		pthread_mutex_unlock(&app->mu);
		write_status_json(cfg, "radio-error", "radio");
		free(eeprom);
		close(dev.fd);
		return -1;
	}
	free(eeprom);

	struct w1700k_sdr_stream_rx g;

	memset(&g, 0, sizeof(g));
	if (ioctl(dev.fd, W1700K_SDR_STREAM_RX, &g) < 0 ||
	    g.slices == 0 || g.slice_bytes != AURACAST_SLICE_BYTES) {
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "radio-error");
		pthread_mutex_unlock(&app->mu);
		write_status_json(cfg, "radio-error", "radio");
		close(dev.fd);
		return -1;
	}
	dev.map_len = (size_t)g.header_bytes + (size_t)g.slices * g.slice_bytes;
	dev.map = mmap(NULL, dev.map_len, PROT_READ, MAP_SHARED, dev.fd, 0);
	if (dev.map == MAP_FAILED) {
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "radio-error");
		pthread_mutex_unlock(&app->mu);
		write_status_json(cfg, "radio-error", "radio");
		close(dev.fd);
		return -1;
	}
	const struct w1700k_sdr_stream_ring *ring = (const struct w1700k_sdr_stream_ring *)dev.map;

	dev.completed = (const uint64_t *)&ring->completed;
	dev.slices = (const uint8_t *)dev.map + g.header_bytes;
	dev.n_slices = g.slices;
	dev.slots = g.slots;

	const uint32_t sargs[4] = { RADIO_PACKING_RAW, RADIO_STREAM_PATHS_ONE, 0, 0 };
	uint32_t req = 0, word = 0, ack_res = 0;

	if (radio_post(&io, RADIO_OP_STREAM, sargs, &req, &rerr) != 0) {
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "radio-error");
		pthread_mutex_unlock(&app->mu);
		write_status_json(cfg, "radio-error", "radio");
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return -1;
	}
	dev.rx = (struct w1700k_sdr_stream_rx){
		.timeout_ms = W1700K_SDR_STREAM_TIMEOUT_MAX, .idle_ms = 300,
		.go_address = MT7996_PROBE_WM_GO, .go_value = MT7996_PROBE_GO_MAGIC,
		.stop_address = MT7996_PROBE_WM_GO, .stop_value = MT7996_PROBE_STOP_MAGIC,
	};
	atomic_store(&dev.done, 0);
	if (pthread_create(&dev.pump, NULL, pump_main, &dev) != 0) {
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "radio-error");
		pthread_mutex_unlock(&app->mu);
		write_status_json(cfg, "radio-error", "radio");
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return -1;
	}

	int started = 0;

	for (int w = 0; w < 80 && !atomic_load(&app->stop_flag) && !atomic_load(&dev.done); w++) {
		usleep(50000);
		if (!dev_ctl(&dev, NULL, NULL, 0, MT7996_PROBE_WM_GO, &word, 1) && word == 0) {
			started = 1;
			break;
		}
	}
	if (!started || atomic_load(&dev.done)) {
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "radio-error");
		pthread_mutex_unlock(&app->mu);
		write_status_json(cfg, "radio-error", "radio");
		stop_pump(&dev);
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return -1;
	}

	pthread_mutex_lock(&app->mu);
	snprintf(app->radio_state, sizeof(app->radio_state), "streaming");
	pthread_mutex_unlock(&app->mu);
	write_radio_state(cfg->state_file, cfg->freq_mhz, 40000000u);
	state_owned = 1;
	write_status_json(cfg, "streaming", "radio");

	int8_t *iq8 = malloc(AURACAST_SLICE_SAMPLES * 2u);
	uint64_t seq = __atomic_load_n(dev.completed, __ATOMIC_ACQUIRE);

	/* Prepare demo fallback if user enables Demo toggle while running */
	struct auracast_biginfo big_open, big_enc;
	uint8_t enc_gsk[16];
	int8_t *demo_iq = malloc(16384u * 2u);
	double p1 = 0.0, p2 = 0.0;
	uint64_t demo_tick = 0;

	init_demo_bigs(&big_open, &big_enc, enc_gsk);

	while (!atomic_load(&app->stop_flag) && !atomic_load(&dev.done) && iq8) {
		pthread_mutex_lock(&app->mu);
		int demo_on = app->demo_enabled;
		pthread_mutex_unlock(&app->mu);

		if (demo_on && demo_iq) {
			run_demo_tick(app, demo_tick++, &p1, &p2,
				      &big_open, &big_enc, enc_gsk, demo_iq, 16384u);
			usleep(10000);
			continue;
		}

		uint64_t comp = __atomic_load_n(dev.completed, __ATOMIC_ACQUIRE);

		if (comp <= seq) {
			usleep(500);
			continue;
		}
		if (comp - seq > 32u)
			seq = comp - 8u;

		uint32_t idx = (uint32_t)(seq % dev.n_slices);
		uint32_t sbytes = (ring->ctrl[idx] >> 16) & 0x3fffu;
		const uint32_t *w = (const uint32_t *)(dev.slices + (size_t)idx * AURACAST_SLICE_BYTES);

		seq++;
		if (sbytes != AURACAST_SLICE_BYTES)
			continue;
		auracast_unpack_mt7996_iq8(w, AURACAST_SLICE_SAMPLES, iq8);

		pthread_mutex_lock(&app->mu);
		auracast_process_iq_slice(&app->ble, iq8, AURACAST_SLICE_SAMPLES,
					  40000000u, cfg->freq_mhz, cfg->channel,
					  auracast_now_ms());
		pthread_mutex_unlock(&app->mu);
	}

	auracast_secure_zero(enc_gsk, sizeof(enc_gsk));
	free(demo_iq);
	free(iq8);
	stop_pump(&dev);
	for (int waited = 0; waited < 4000 && radio_acked(&io, req, &ack_res, &rerr) == 0; waited += 100)
		usleep(100000);
	munmap(dev.map, dev.map_len);
	close(dev.fd);
	if (state_owned && cfg->state_file[0])
		unlink(cfg->state_file);
	return 0;
}

static void *dsp_worker_main(void *arg)
{
	struct worker_args *wa = (struct worker_args *)arg;
	struct auracast_app *app = wa->app;
	struct auracast_cfg cfg = wa->cfg;

	if (app->mode == AURACAST_SRC_DEMO) {
		run_demo_loop(app, &cfg, 0);
	} else if (app->mode == AURACAST_SRC_REPLAY) {
		run_replay_loop(app, &cfg);
	} else {
		if (run_radio_loop(app, &cfg) != 0) {
			/* Keep HTTP server alive without masking hardware error as "demo";
			 * only enter demo if operator explicitly toggles {"demo":true}. */
			run_demo_loop(app, &cfg, 1);
		}
	}
	return NULL;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: w1700k-auracastd [options]\n"
		"  --bind ADDR        HTTP bind address (default 0.0.0.0)\n"
		"  --port PORT        HTTP port (default %d)\n"
		"  --device PATH      radio device (default /dev/w1700k-sdr)\n"
		"  --eeprom PATH      EEPROM path (default /lib/firmware/w1700k-eeprom.bin)\n"
		"  --load-cmd CMD     firmware load command (default /usr/sbin/w1700k-load)\n"
		"  --state-file PATH  radio state JSON (default /tmp/w1700k-state.json)\n"
		"  --status PATH      daemon status JSON file (optional)\n"
		"  --freq MHZ         BLE center frequency MHz (default 2426)\n"
		"  --rate HZ          IQ sample rate Hz (default 40000000 radio / 4000000 replay)\n"
		"  --channel CH       BLE channel hint 0..39 (default 38)\n"
		"  --replay PATH      replay interleaved int8 I/Q capture\n"
		"  --input-file PATH  alias for --replay\n"
		"  --once             do not loop --replay file\n"
		"  --demo             run synthetic BLE + AES-CCM + LC3 demo streams\n",
		AURACAST_DEFAULT_PORT);
}

int main(int argc, char **argv)
{
	struct auracast_cfg cfg;

	memset(&cfg, 0, sizeof(cfg));
	snprintf(cfg.bind_addr, sizeof(cfg.bind_addr), "0.0.0.0");
	cfg.port = AURACAST_DEFAULT_PORT;
	snprintf(cfg.dev_path, sizeof(cfg.dev_path), "/dev/w1700k-sdr");
	snprintf(cfg.eeprom_path, sizeof(cfg.eeprom_path), "/lib/firmware/w1700k-eeprom.bin");
	snprintf(cfg.load_cmd, sizeof(cfg.load_cmd), "/usr/sbin/w1700k-load");
	snprintf(cfg.state_file, sizeof(cfg.state_file), "/tmp/w1700k-state.json");
	cfg.freq_mhz = 2426u;
	cfg.rate_hz = 0u;
	cfg.channel = 38u;
	cfg.replay_loop = 1;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
			snprintf(cfg.bind_addr, sizeof(cfg.bind_addr), "%s", argv[++i]);
		} else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
			cfg.port = (uint16_t)strtoul(argv[++i], NULL, 10);
		} else if (strcmp(argv[i], "--device") == 0 && i + 1 < argc) {
			snprintf(cfg.dev_path, sizeof(cfg.dev_path), "%s", argv[++i]);
		} else if (strcmp(argv[i], "--eeprom") == 0 && i + 1 < argc) {
			snprintf(cfg.eeprom_path, sizeof(cfg.eeprom_path), "%s", argv[++i]);
		} else if (strcmp(argv[i], "--load-cmd") == 0 && i + 1 < argc) {
			snprintf(cfg.load_cmd, sizeof(cfg.load_cmd), "%s", argv[++i]);
		} else if (strcmp(argv[i], "--state-file") == 0 && i + 1 < argc) {
			snprintf(cfg.state_file, sizeof(cfg.state_file), "%s", argv[++i]);
		} else if (strcmp(argv[i], "--status") == 0 && i + 1 < argc) {
			snprintf(cfg.status_file, sizeof(cfg.status_file), "%s", argv[++i]);
		} else if (strcmp(argv[i], "--freq") == 0 && i + 1 < argc) {
			cfg.freq_mhz = (uint32_t)strtoul(argv[++i], NULL, 10);
		} else if (strcmp(argv[i], "--rate") == 0 && i + 1 < argc) {
			cfg.rate_hz = (uint32_t)strtoul(argv[++i], NULL, 10);
		} else if (strcmp(argv[i], "--channel") == 0 && i + 1 < argc) {
			cfg.channel = (uint8_t)strtoul(argv[++i], NULL, 10);
		} else if ((strcmp(argv[i], "--replay") == 0 ||
			    strcmp(argv[i], "--input-file") == 0) && i + 1 < argc) {
			snprintf(cfg.replay_path, sizeof(cfg.replay_path), "%s", argv[++i]);
		} else if (strcmp(argv[i], "--once") == 0) {
			cfg.replay_loop = 0;
		} else if (strcmp(argv[i], "--demo") == 0) {
			cfg.demo = 1;
		} else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			usage();
			return 0;
		} else {
			say("unknown argument: %s", argv[i]);
			usage();
			return 2;
		}
	}

	struct auracast_app *app = calloc(1u, sizeof(*app));

	if (!app || auracast_app_init(app) != 0) {
		free(app);
		return 1;
	}
	g_app = app;

	if (cfg.demo) {
		app->mode = AURACAST_SRC_DEMO;
		app->demo_enabled = 1;
		if (cfg.rate_hz == 0)
			cfg.rate_hz = 4000000u;
	} else if (cfg.replay_path[0] != '\0') {
		app->mode = AURACAST_SRC_REPLAY;
		if (cfg.rate_hz == 0)
			cfg.rate_hz = 4000000u;
	} else {
		app->mode = AURACAST_SRC_RADIO;
		if (cfg.rate_hz == 0)
			cfg.rate_hz = 40000000u;
	}
	app->center_freq_mhz = cfg.freq_mhz;
	app->radio_sample_rate_hz = cfg.rate_hz;

	signal(SIGPIPE, SIG_IGN);
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_sig;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sa.sa_handler = on_usr1;
	sigaction(SIGUSR1, &sa, NULL);

	int lfd = auracast_http_listen(cfg.bind_addr, cfg.port);

	if (lfd < 0) {
		say("failed to bind %s:%u: %s", cfg.bind_addr, (unsigned)cfg.port, strerror(errno));
		auracast_app_destroy(app);
		free(app);
		return 1;
	}
	say("listening on %s:%u (mode=%s)", cfg.bind_addr, (unsigned)cfg.port,
	    app->mode == AURACAST_SRC_DEMO ? "demo" :
	    (app->mode == AURACAST_SRC_REPLAY ? "replay" : "radio"));
	write_status_json(&cfg, "starting",
			  app->mode == AURACAST_SRC_DEMO ? "demo" :
			  (app->mode == AURACAST_SRC_REPLAY ? "replay" : "radio"));

	struct worker_args wa = { .app = app, .cfg = cfg };
	pthread_t worker;

	if (pthread_create(&worker, NULL, dsp_worker_main, &wa) != 0) {
		close(lfd);
		auracast_app_destroy(app);
		free(app);
		return 1;
	}

	auracast_http_run(app, lfd,
			  (const char *)auracast_web_index_html,
			  auracast_web_index_html_len);

	atomic_store(&app->stop_flag, 1);
	pthread_join(worker, NULL);
	close(lfd);
	if (cfg.status_file[0])
		unlink(cfg.status_file);
	auracast_app_destroy(app);
	free(app);
	return 0;
}
