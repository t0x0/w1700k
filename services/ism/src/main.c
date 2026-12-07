// SPDX-License-Identifier: MIT
/*
 * w1700k-ismd: Wideband 2.4 GHz Multi-Protocol ISM Sniffer (T3-05).
 *   - Ports: :57034 HTTP SPA/API, :57035 Live Dual-LinkType PCAPng TCP Stream
 *   - Band 0 LO = 2440 MHz @ 160 Msps (all 40 BLE ch + all 16 IEEE 802.15.4 ch simultaneously)
 *   - Modes: live MT7996 radio (with warm-radio fast handoff), --replay IQ file, or --demo
 */
#define _GNU_SOURCE
#include "ism.h"
#include "ism_ble.h"
#include "ism_ddc.h"
#include "ism_detect.h"
#include "ism_http.h"
#include "ism_pcapng.h"
#include "ism_zigbee.h"

#include "hw/mt7996/probe_page.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "w1700k_sdr.h"
#include "wm/wm.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern const unsigned char ism_web_index_html[];
extern const size_t ism_web_index_html_len;

struct ism_cfg {
	char     bind_addr[64];
	uint16_t http_port;
	uint16_t pcap_port;
	char     dev_path[256];
	char     eeprom_path[256];
	char     load_cmd[256];
	char     state_file[256];
	char     status_file[256];
	char     cap_dir[256];
	uint64_t cap_max_mb;
	char     events_sock[256];
	char     replay_path[256];
	uint32_t lo_mhz;
	uint32_t rate_hz;
	uint32_t filter_mhz;
	int      dual_rx;
	int      demo;
	int      replay_loop;
};

struct radio_dev {
	int             fd;
	void           *map;
	size_t          map_len;
	const uint64_t *completed;
	const uint8_t  *slices;
	uint32_t        n_slices;
	uint32_t        slots;
	struct w1700k_sdr_stream_rx rx;
	pthread_t       pump;
	atomic_int      done;
};

struct worker_args {
	struct ism_app *app;
	struct ism_cfg  cfg;
};

static struct ism_app *g_app;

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
	fputs("w1700k-ismd: ", stderr);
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
			return 0;
	}

	long long fpid = 0;
	int have_pid = json_top_i64(buf, "pid", &fpid);

	if (have_pid) {
		if (fpid <= 1 || fpid > INT_MAX)
			return 0;
		if ((pid_t)fpid == getpid())
			return 0;
		if (kill((pid_t)fpid, 0) < 0 && errno == ESRCH)
			return 0;
	}

	char sess[64] = "";

	if (json_top_str(buf, "session", sess, sizeof(sess)) && sess[0]) {
		if (strcmp(sess, self_session) == 0) {
			if (have_pid) {
				if (owner_out && owner_cap > 0)
					snprintf(owner_out, owner_cap, "%s", sess);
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

	char busy[64] = "";

	if (json_top_str(buf, "busy", busy, sizeof(busy)) && busy[0]) {
		if (owner_out && owner_cap > 0)
			snprintf(owner_out, owner_cap, "%s", busy);
		return 1;
	}
	return 0;
}

static int parse_u64_strict(const char *s, uint64_t *out)
{
	if (!s || !isdigit((unsigned char)*s))
		return -1;
	char *end = NULL;

	errno = 0;
	unsigned long long v = strtoull(s, &end, 10);

	if (end == s || *end != '\0' || errno == ERANGE)
		return -1;
	*out = (uint64_t)v;
	return 0;
}

static void write_radio_state(const char *state_file, uint32_t lo_mhz, uint32_t rate_hz)
{
	if (!state_file || !state_file[0])
		return;
	char buf[384];
	char boot_id[64];

	read_boot_id(boot_id, sizeof(boot_id));
	snprintf(buf, sizeof(buf),
		 "{\"session\":\"ism\",\"busy\":\"w1700k-ismd (2.4 GHz BLE + 802.15.4 ISM Sniffer)\","
		 "\"pid\":%ld,\"boot_id\":\"%s\","
		 "\"loaded\":true,\"band\":0,\"lo_hz\":%llu,\"sample_rate\":%u}\n",
		 (long)getpid(), boot_id,
		 (unsigned long long)lo_mhz * 1000000ull, (unsigned)rate_hz);
	write_file_atomic(state_file, buf);
}

/* ---- MT7996 Radio Control & Warm-Radio Handoff ---------------------------------------------- */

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

static int try_warm_handoff(const struct radio_io *io, const struct radio_plan *plan,
			    struct radio_err *err)
{
	uint32_t st[WM_STATUS_WORDS];
	uint32_t outs[MT7996_PROBE_CTL_RF_OUT_MAX];

	if (radio_status(io, st, err) != 0)
		return -1;
	if (st[WM_MAGIC_AT / 4] != WM_MAGIC ||
	    st[WM_STATE_AT / 4] != WM_STATE_RUNNING ||
	    st[WM_VERSION_AT / 4] != WM_VERSION)
		return -1;

	/* Fast warm reconfigure of Band 0 without cold BRINGUP/EEPROM download */
	if (radio_rf(io, MT7996_PROBE_CTL_RF_FILTER, 0, plan->filter_mhz, 0, NULL, err) < 0 ||
	    radio_cmd(io, "setup", RADIO_OP_SETUP, 0, (uint32_t)plan->lo_hz,
		      (uint32_t)(plan->lo_hz >> 32), plan->bw, 10000, err) != 0 ||
	    radio_cmd(io, "capture", RADIO_OP_CAPTURE, 0, plan->bw, 0, 0, 10000, err) != 0 ||
	    radio_cmd(io, "select", RADIO_OP_SELECT, 0, 0, 0, 0, 10000, err) != 0 ||
	    radio_gain(io, plan->lna, plan->lpf, err) != 0)
		return -1;

	if (radio_rf(io, MT7996_PROBE_CTL_RF_LOCKS, 0, 0, 0, outs, err) < 0 || (outs[0] & 3u) != 0u)
		return -1;
	return 0;
}

/* ---- Demo Mode Real-IQ Synthesizer (BLE 1M/2M Adv+Data + IEEE 802.15.4 Zigbee/Thread) ------- */

static void wr_le16_u(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr_le32_u(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void run_demo_tick(struct ism_app *app, uint64_t tick, float *re, float *im, size_t cap)
{
	uint64_t now_ms = ism_now_ms();
	uint64_t ts_ns = ism_realtime_ns();
	static const uint32_t DEMO_AA_CLEAR = 0x50655723u;
	static const uint32_t DEMO_CRC_CLEAR = 0x123456u;
	static const uint32_t DEMO_AA_ENC = 0x6B7D9171u;
	static const uint32_t DEMO_CRC_ENC = 0x654321u;

	/* Every tick synthesizes real IQ through the actual BLE 1M/2M & IEEE 802.15.4 demodulators! */
	uint32_t step = (uint32_t)(tick % 8u);

	if (step == 0u) {
		/* 1. BLE 1M ADV_NONCONN_IND on ch 37: synthetic Apple FindMy/AirTag tracker beacon */
		uint8_t pdu[32];
		/* Header: ADV_NONCONN_IND (2), TxAdd=1 (random) */
		pdu[0] = 0x42u;
		pdu[1] = 13u;
		/* Synthetic locally administered address 02:00:00:00:01:01 */
		pdu[2] = 0x01; pdu[3] = 0x01; pdu[4] = 0x00; pdu[5] = 0x00; pdu[6] = 0x00; pdu[7] = 0x02;
		/* AD Manufacturer Specific Data: Apple 0x004C, Offline Finding type 0x12 */
		pdu[8] = 6u; pdu[9] = 0xffu; pdu[10] = 0x4cu; pdu[11] = 0x00u; pdu[12] = 0x12u; pdu[13] = 0x19u; pdu[14] = 0x10u;

		size_t n = ism_ble_synth_iq(re, im, cap, ISM_BB_RATE_HZ,
					    ISM_BLE_ADV_AA, ISM_BLE_ADV_CRC_INIT, 37u, 1u,
					    pdu, 15u, 0.8f, 1500.0f);
		pthread_mutex_lock(&app->mu);
		ism_ble_demod_bb(&app->ble, re, im, n, ISM_BB_RATE_HZ, 37u, -54.0f, -95.0f, now_ms, ts_ns);
		pthread_mutex_unlock(&app->mu);
	} else if (step == 1u) {
		/* 2. BLE 1M CONNECT_IND on ch 38 establishing cleartext connection */
		uint8_t pdu[36];

		memset(pdu, 0, sizeof(pdu));
		pdu[0] = 0x45u; /* CONNECT_IND (5), TxAdd=1 */
		pdu[1] = 34u;
		/* InitA: 02:00:00:00:02:10, AdvA: 02:00:00:00:02:20 */
		pdu[2] = 0x10; pdu[3] = 0x02; pdu[7] = 0x02;
		pdu[8] = 0x20; pdu[9] = 0x02; pdu[13] = 0x02;
		/* AA + CRCInit */
		wr_le32_u(pdu + 14u, DEMO_AA_CLEAR);
		pdu[18] = (uint8_t)(DEMO_CRC_CLEAR & 0xffu);
		pdu[19] = (uint8_t)((DEMO_CRC_CLEAR >> 8) & 0xffu);
		pdu[20] = (uint8_t)((DEMO_CRC_CLEAR >> 16) & 0xffu);
		/* ChM: all 37 channels */
		pdu[30] = 0xff; pdu[31] = 0xff; pdu[32] = 0xff; pdu[33] = 0xff; pdu[34] = 0x1f;
		pdu[35] = 7u; /* Hop = 7 */

		size_t n = ism_ble_synth_iq(re, im, cap, ISM_BB_RATE_HZ,
					    ISM_BLE_ADV_AA, ISM_BLE_ADV_CRC_INIT, 38u, 1u,
					    pdu, 36u, 0.8f, -1200.0f);
		pthread_mutex_lock(&app->mu);
		ism_ble_demod_bb(&app->ble, re, im, n, ISM_BB_RATE_HZ, 38u, -48.0f, -95.0f, now_ms, ts_ns);
		pthread_mutex_unlock(&app->mu);
	} else if (step == 2u) {
		/* 3. BLE 1M Data ch 12: Unencrypted ATT/GATT Handle Value Notification (0x1B) */
		uint8_t pdu[16];

		pdu[0] = 0x02u; /* LLID=2 (L2CAP Start) */
		pdu[1] = 11u;
		wr_le16_u(pdu + 2u, 7u);      /* L2CAP len */
		wr_le16_u(pdu + 4u, 0x0004u); /* CID = ATT */
		pdu[6] = 0x1bu;               /* ATT Handle Value Notification */
		wr_le16_u(pdu + 7u, 0x002au); /* Handle */
		pdu[9] = 0x48; pdu[10] = 0x52; pdu[11] = 0x00; pdu[12] = (uint8_t)(72u + (tick & 7u));

		uint8_t dch = (uint8_t)((tick / 8u) % 37u);
		size_t n = ism_ble_synth_iq(re, im, cap, ISM_BB_RATE_HZ,
					    DEMO_AA_CLEAR, DEMO_CRC_CLEAR, dch, 1u,
					    pdu, 13u, 0.8f, 800.0f);
		pthread_mutex_lock(&app->mu);
		ism_ble_demod_bb(&app->ble, re, im, n, ISM_BB_RATE_HZ, dch, -51.0f, -95.0f, now_ms, ts_ns);
		pthread_mutex_unlock(&app->mu);
	} else if (step == 3u) {
		/* 4. BLE 2M Data ch 24: Encrypted connection (LL_ENC_REQ) + BLE 1M ADV_IND on ch 39 */
		pthread_mutex_lock(&app->mu);
		ism_ble_add_conn(&app->ble, DEMO_AA_ENC, DEMO_CRC_ENC, 2u, 0, now_ms);
		pthread_mutex_unlock(&app->mu);

		uint8_t pdu2m[10] = { 0x03u, 5u, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u }; /* LL_START_ENC_REQ */
		size_t n2 = ism_ble_synth_iq(re, im, cap, ISM_BB_RATE_HZ,
					     DEMO_AA_ENC, DEMO_CRC_ENC, 24u, 2u,
					     pdu2m, 7u, 0.8f, 0.0f);
		pthread_mutex_lock(&app->mu);
		ism_ble_demod_bb(&app->ble, re, im, n2, ISM_BB_RATE_HZ, 24u, -57.0f, -95.0f, now_ms, ts_ns);
		pthread_mutex_unlock(&app->mu);

		uint8_t adv39[24] = {
			0x00u, 18u,
			0x03, 0x01, 0x00, 0x00, 0x00, 0x02, /* 02:00:00:00:01:03 */
			11u, 0x09u, 'I', 'S', 'M', '-', 'S', 'e', 'n', 's', 'o', 'r'
		};
		size_t n3 = ism_ble_synth_iq(re, im, cap, ISM_BB_RATE_HZ,
					     ISM_BLE_ADV_AA, ISM_BLE_ADV_CRC_INIT, 39u, 1u,
					     adv39, 20u, 0.8f, -500.0f);
		pthread_mutex_lock(&app->mu);
		ism_ble_demod_bb(&app->ble, re, im, n3, ISM_BB_RATE_HZ, 39u, -60.0f, -95.0f, now_ms, ts_ns);
		pthread_mutex_unlock(&app->mu);
	} else if (step == 4u) {
		/* 5. IEEE 802.15.4 ch 15: Zigbee Coordinator Beacon (PAN 0x1234) */
		uint8_t psdu[32];

		memset(psdu, 0, sizeof(psdu));
		wr_le16_u(psdu + 0u, 0x8000u); /* Beacon, src=short16 */
		psdu[2] = (uint8_t)(tick & 0xffu);
		wr_le16_u(psdu + 3u, 0x1234u); /* Src PAN */
		wr_le16_u(psdu + 5u, 0x0000u); /* Coord short 0x0000 */
		wr_le16_u(psdu + 7u, 0xcfffu); /* Superframe */
		psdu[9] = 0x00u;               /* GTS */
		psdu[10] = 0x00u;              /* Pending */
		/* Zigbee Beacon payload: proto=0x00, stack=0x22, flags=0x84, EPID */
		psdu[11] = 0x00u; psdu[12] = 0x22u; psdu[13] = 0x84u;
		psdu[14] = 0x01; psdu[15] = 0x00; psdu[16] = 0x00; psdu[17] = 0x00;
		psdu[18] = 0x00; psdu[19] = 0x00; psdu[20] = 0x00; psdu[21] = 0x02;
		uint16_t fcs = ism_zb_crc16(psdu, 22u);

		wr_le16_u(psdu + 22u, fcs);
		size_t n = ism_zb_synth_iq(re, im, cap, ISM_BB_RATE_HZ, psdu, 24u, 0.8f, 1200.0f, 0.4f);

		pthread_mutex_lock(&app->mu);
		ism_zb_demod_bb(&app->zb, re, im, n, ISM_BB_RATE_HZ, 15u, -52.0f, -95.0f, now_ms, ts_ns);
		pthread_mutex_unlock(&app->mu);
	} else if (step == 5u) {
		/* 6. IEEE 802.15.4 ch 15: Unencrypted Zigbee NWK + APS Transport-Key-in-the-clear */
		uint8_t psdu[40];

		memset(psdu, 0, sizeof(psdu));
		wr_le16_u(psdu + 0u, 0x8841u); /* Data, PAN comp, dst=short16, src=short16 */
		psdu[2] = (uint8_t)(tick & 0xffu);
		wr_le16_u(psdu + 3u, 0x1234u); /* PAN 0x1234 */
		wr_le16_u(psdu + 5u, 0x1001u); /* Dst short */
		wr_le16_u(psdu + 7u, 0x0000u); /* Src short */
		/* Zigbee NWK Data header (proto_ver=2, sec=0 -> 0x0008) */
		wr_le16_u(psdu + 9u, 0x0008u);
		wr_le16_u(psdu + 11u, 0x1001u);
		wr_le16_u(psdu + 13u, 0x0000u);
		psdu[15] = 0x1eu;              /* radius */
		psdu[16] = (uint8_t)(tick & 0xffu);
		/* APS Command (type=1, sec=0) + APS Counter + Cmd 0x05 (Transport-Key) */
		psdu[17] = 0x01u;
		psdu[18] = 0x01u;
		psdu[19] = 0x05u; /* Transport-Key in the clear! */
		psdu[20] = 0x01u; /* Standard Network Key */
		uint16_t fcs = ism_zb_crc16(psdu, 24u);

		wr_le16_u(psdu + 24u, fcs);
		size_t n = ism_zb_synth_iq(re, im, cap, ISM_BB_RATE_HZ, psdu, 26u, 0.8f, -800.0f, 1.1f);

		pthread_mutex_lock(&app->mu);
		ism_zb_demod_bb(&app->zb, re, im, n, ISM_BB_RATE_HZ, 15u, -53.0f, -95.0f, now_ms, ts_ns);
		pthread_mutex_unlock(&app->mu);
	} else if (step == 6u) {
		/* 7. IEEE 802.15.4 ch 26: Thread / 6LoWPAN Data frame (PAN 0xABCD) */
		uint8_t psdu[28];

		memset(psdu, 0, sizeof(psdu));
		wr_le16_u(psdu + 0u, 0x8841u);
		psdu[2] = (uint8_t)(tick & 0xffu);
		wr_le16_u(psdu + 3u, 0xabcdu);
		wr_le16_u(psdu + 5u, 0x2002u);
		wr_le16_u(psdu + 7u, 0x2001u);
		/* 6LoWPAN LOWPAN_IPHC dispatch 0x7A */
		psdu[9] = 0x7au; psdu[10] = 0x33u; psdu[11] = 0x3au; psdu[12] = 0x01u;
		uint16_t fcs = ism_zb_crc16(psdu, 16u);

		wr_le16_u(psdu + 16u, fcs);
		size_t n = ism_zb_synth_iq(re, im, cap, ISM_BB_RATE_HZ, psdu, 18u, 0.8f, 500.0f, 2.2f);

		pthread_mutex_lock(&app->mu);
		ism_zb_demod_bb(&app->zb, re, im, n, ISM_BB_RATE_HZ, 26u, -58.0f, -95.0f, now_ms, ts_ns);
		pthread_mutex_unlock(&app->mu);
	} else if (step == 7u && tick == 15u) {
		/* 8. Trigger one Rogue PAN conflict beacon on PAN 0x1234 with different EPID */
		uint8_t psdu[32];

		memset(psdu, 0, sizeof(psdu));
		wr_le16_u(psdu + 0u, 0x8000u);
		psdu[2] = 0x77u;
		wr_le16_u(psdu + 3u, 0x1234u);
		wr_le16_u(psdu + 5u, 0x0099u); /* Unexpected second coordinator */
		wr_le16_u(psdu + 7u, 0xcfffu);
		psdu[11] = 0x00u; psdu[12] = 0x22u; psdu[13] = 0x84u;
		psdu[14] = 0x99; psdu[21] = 0x02;
		uint16_t fcs = ism_zb_crc16(psdu, 22u);

		wr_le16_u(psdu + 22u, fcs);
		size_t n = ism_zb_synth_iq(re, im, cap, ISM_BB_RATE_HZ, psdu, 24u, 0.8f, 0.0f, 0.0f);

		pthread_mutex_lock(&app->mu);
		ism_zb_demod_bb(&app->zb, re, im, n, ISM_BB_RATE_HZ, 15u, -49.0f, -95.0f, now_ms, ts_ns);
		pthread_mutex_unlock(&app->mu);
	}
}

static void run_demo_loop(struct ism_app *app, int no_radio)
{
	const size_t cap = 40960u;
	float *re = malloc(cap * sizeof(float));
	float *im = malloc(cap * sizeof(float));

	if (!re || !im) {
		free(re);
		free(im);
		return;
	}

	uint64_t tick = 0;

	while (!atomic_load(&app->stop_flag)) {
		pthread_mutex_lock(&app->mu);
		int demo_on = app->demo_enabled;

		if (demo_on)
			snprintf(app->radio_state, sizeof(app->radio_state), "demo");
		else if (strcmp(app->radio_state, "radio-busy") != 0)
			snprintf(app->radio_state, sizeof(app->radio_state), "%s",
				 no_radio ? "no_radio" : "idle");
		pthread_mutex_unlock(&app->mu);

		if (demo_on)
			run_demo_tick(app, tick++, re, im, cap);
		usleep(120000);
	}
	free(re);
	free(im);
}

static void run_replay_loop(struct ism_app *app, const struct ism_cfg *cfg)
{
	struct ism_detector *det = calloc(1u, sizeof(*det));
	int16_t *iq = malloc(16384u * 2u * sizeof(int16_t));

	if (!det || !iq) {
		free(det);
		free(iq);
		return;
	}
	if (ism_detector_init(det, cfg->rate_hz, cfg->lo_mhz, 0, 0,
			      &app->mu, &app->ble, &app->zb) != 0) {
		free(det);
		free(iq);
		return;
	}
	pthread_mutex_lock(&app->mu);
	app->det = det;
	snprintf(app->radio_state, sizeof(app->radio_state), "replay");
	pthread_mutex_unlock(&app->mu);

	do {
		FILE *f = fopen(cfg->replay_path, "rb");

		if (!f)
			break;
		while (!atomic_load(&app->stop_flag)) {
			size_t got = fread(iq, sizeof(int16_t) * 2u, 16384u, f);

			if (got == 0)
				break;
			ism_detector_feed_i16(det, iq, NULL, got, ism_now_ms(), ism_realtime_ns());
		}
		ism_detector_flush(det, ism_now_ms(), ism_realtime_ns());
		fclose(f);
	} while (cfg->replay_loop && !atomic_load(&app->stop_flag));

	pthread_mutex_lock(&app->mu);
	app->det = NULL;
	pthread_mutex_unlock(&app->mu);
	ism_detector_destroy(det);
	free(det);
	free(iq);
}

static int run_radio_loop(struct ism_app *app, const struct ism_cfg *cfg)
{
	struct radio_dev dev;
	int state_owned = 0;
	char owner[64] = "";

	memset(&dev, 0, sizeof(dev));
	if (state_owned_by_other(cfg->state_file, "ism", owner, sizeof(owner))) {
		say("radio busy (owned by %s)", owner[0] ? owner : "other");
		pthread_mutex_lock(&app->mu);
		snprintf(app->radio_state, sizeof(app->radio_state), "radio-busy");
		pthread_mutex_unlock(&app->mu);
		return -1;
	}
	dev.fd = open(cfg->dev_path, O_RDWR | O_CLOEXEC);
	if (dev.fd < 0) {
		say("cannot open %s: %s", cfg->dev_path, strerror(errno));
		return -1;
	}
	struct w1700k_sdr_info info;

	memset(&info, 0, sizeof(info));
	if (ioctl(dev.fd, W1700K_SDR_GET_INFO, &info) < 0 ||
	    info.abi_version != W1700K_SDR_ABI_VERSION ||
	    ioctl(dev.fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0) {
		int saved = errno;

		say("driver ABI mismatch or host acquire busy: %s", strerror(saved));
		if (saved == EBUSY) {
			pthread_mutex_lock(&app->mu);
			snprintf(app->radio_state, sizeof(app->radio_state), "radio-busy");
			pthread_mutex_unlock(&app->mu);
		}
		close(dev.fd);
		return -1;
	}

	uint32_t bw = (cfg->rate_hz >= 120000000u) ? 2u : (cfg->rate_hz >= 60000000u ? 1u : 0u);
	struct radio_io io = { .ctl = dev_ctl, .nap = dev_nap, .ctx = &dev };
	struct radio_err rerr;

	memset(&rerr, 0, sizeof(rerr));
	struct radio_plan plan = {
		.lo_hz = (uint64_t)cfg->lo_mhz * 1000000ull,
		.bw = bw,
		.filter_mhz = cfg->filter_mhz,
		.lna = -1,
		.lpf = -1,
	};

	/* Try warm-radio fast handoff first; fall back to cold load + BRINGUP */
	if (try_warm_handoff(&io, &plan, &rerr) != 0) {
		if (cfg->load_cmd[0] && run_load_cmd(cfg->load_cmd) != 0) {
			say("firmware load command failed: %s", cfg->load_cmd);
			close(dev.fd);
			return -1;
		}
		uint8_t *eeprom = malloc(RADIO_EEPROM_BYTES);

		if (!eeprom || read_eeprom_strict(cfg->eeprom_path, eeprom) != 0 ||
		    radio_bring_up(&io, &plan, eeprom, &rerr) != 0) {
			say("radio bring-up failed: %s", rerr.text);
			free(eeprom);
			close(dev.fd);
			return -1;
		}
		free(eeprom);
	}

	struct w1700k_sdr_stream_rx g;

	memset(&g, 0, sizeof(g));
	if (ioctl(dev.fd, W1700K_SDR_STREAM_RX, &g) < 0 ||
	    g.slices == 0 || g.slice_bytes != ISM_SLICE_BYTES) {
		close(dev.fd);
		return -1;
	}
	dev.map_len = (size_t)g.header_bytes + (size_t)g.slices * g.slice_bytes;
	dev.map = mmap(NULL, dev.map_len, PROT_READ, MAP_SHARED, dev.fd, 0);
	if (dev.map == MAP_FAILED) {
		close(dev.fd);
		return -1;
	}
	const struct w1700k_sdr_stream_ring *ring = (const struct w1700k_sdr_stream_ring *)dev.map;

	dev.completed = (const uint64_t *)&ring->completed;
	dev.slices = (const uint8_t *)dev.map + g.header_bytes;
	dev.n_slices = g.slices;
	dev.slots = g.slots;

	const uint32_t sargs[4] = {
		RADIO_PACKING_RAW,
		cfg->dual_rx ? RADIO_STREAM_PATHS_TWO : RADIO_STREAM_PATHS_ONE,
		0, 0
	};
	uint32_t req = 0, word = 0, ack_res = 0;

	if (radio_post(&io, RADIO_OP_STREAM, sargs, &req, &rerr) != 0) {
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
		stop_pump(&dev);
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return -1;
	}

	struct ism_detector *det = calloc(1u, sizeof(*det));
	int16_t *iq0 = malloc(ISM_SLICE_SAMPLES_1RX * 2u * sizeof(int16_t));
	int16_t *iq1 = cfg->dual_rx ? malloc(ISM_SLICE_SAMPLES_2RX * 2u * sizeof(int16_t)) : NULL;

	if (!det || !iq0 || (cfg->dual_rx && !iq1) ||
	    ism_detector_init(det, cfg->rate_hz, cfg->lo_mhz, cfg->dual_rx, 1,
			      &app->mu, &app->ble, &app->zb) != 0) {
		free(det);
		free(iq0);
		free(iq1);
		stop_pump(&dev);
		munmap(dev.map, dev.map_len);
		close(dev.fd);
		return -1;
	}

	pthread_mutex_lock(&app->mu);
	app->det = det;
	snprintf(app->radio_state, sizeof(app->radio_state), "streaming");
	pthread_mutex_unlock(&app->mu);
	write_radio_state(cfg->state_file, cfg->lo_mhz, cfg->rate_hz);
	state_owned = 1;

	uint64_t seq = __atomic_load_n(dev.completed, __ATOMIC_ACQUIRE);
	/* Use the full DMA ring window (~800 ms at 160 Msps) minus in-flight DMA slots so
	 * contiguous BLE (376 us) & 802.15.4 (up to 4.3 ms) packets are never chopped by small lag. */
	uint64_t max_lag = (dev.n_slices > dev.slots + 64u)
				   ? (uint64_t)(dev.n_slices - dev.slots - 64u)
				   : 64u;
	uint64_t last_now_ms = ism_now_ms();
	uint64_t last_ts_ns = ism_realtime_ns();
	uint32_t clk_tick = 0;
	const size_t demo_cap = 40960u;
	float *demo_re = NULL;
	float *demo_im = NULL;
	uint64_t demo_tick = 0;
	int in_demo = 0;

	while (!atomic_load(&app->stop_flag) && !atomic_load(&dev.done)) {
		if (in_demo || (clk_tick & 63u) == 0u) {
			pthread_mutex_lock(&app->mu);
			int demo_on = app->demo_enabled;

			if (demo_on && !in_demo) {
				snprintf(app->radio_state, sizeof(app->radio_state), "demo");
				in_demo = 1;
			} else if (!demo_on && in_demo) {
				snprintf(app->radio_state, sizeof(app->radio_state), "streaming");
				in_demo = 0;
				seq = __atomic_load_n(dev.completed, __ATOMIC_ACQUIRE);
				ism_detector_reset_open(det);
			}
			pthread_mutex_unlock(&app->mu);
		}
		if (in_demo) {
			if (!demo_re)
				demo_re = malloc(demo_cap * sizeof(float));
			if (!demo_im)
				demo_im = malloc(demo_cap * sizeof(float));
			if (demo_re && demo_im)
				run_demo_tick(app, demo_tick++, demo_re, demo_im, demo_cap);
			seq = __atomic_load_n(dev.completed, __ATOMIC_ACQUIRE);
			usleep(120000);
			continue;
		}

		uint64_t comp = __atomic_load_n(dev.completed, __ATOMIC_ACQUIRE);

		if (comp <= seq) {
			clk_tick = 0;
			usleep(200);
			continue;
		}
		if (comp - seq > max_lag) {
			uint64_t skip = (comp - seq) - 16u;

			atomic_fetch_add(&app->slices_lost, skip);
			seq = comp - 16u;
			ism_detector_reset_open(det);
		}

		/* Refresh timestamps every 64 slices (~410 us) to avoid 312k syscalls/sec on A53 */
		if ((clk_tick++ & 63u) == 0u) {
			last_now_ms = ism_now_ms();
			last_ts_ns = ism_realtime_ns();
		}

		uint32_t idx = (uint32_t)(seq % dev.n_slices);
		uint32_t sbytes = ring->ctrl[idx];

		seq++;
		if (sbytes == 0)
			continue;
		if (sbytes > ISM_SLICE_BYTES)
			sbytes = ISM_SLICE_BYTES;
		size_t n_words = (size_t)(sbytes / 4u);
		const uint32_t *w = (const uint32_t *)(dev.slices + (size_t)idx * ISM_SLICE_BYTES);

		if (cfg->dual_rx) {
			size_t n_pairs = n_words / 2u;

			if (n_pairs > ISM_SLICE_SAMPLES_2RX)
				n_pairs = ISM_SLICE_SAMPLES_2RX;
			if (n_pairs > 0) {
				ism_unpack_mt7996_2rx(w, n_pairs * 2u, iq0, iq1);
				ism_detector_feed_i16(det, iq0, iq1, n_pairs, last_now_ms, last_ts_ns);
			}
		} else {
			if (n_words > ISM_SLICE_SAMPLES_1RX)
				n_words = ISM_SLICE_SAMPLES_1RX;
			if (n_words > 0) {
				ism_unpack_mt7996_1rx(w, n_words, iq0);
				ism_detector_feed_i16(det, iq0, NULL, n_words, last_now_ms, last_ts_ns);
			}
		}
		atomic_fetch_add(&app->slices, 1u);
	}

	pthread_mutex_lock(&app->mu);
	app->det = NULL;
	pthread_mutex_unlock(&app->mu);
	ism_detector_destroy(det);
	free(det);
	free(demo_re);
	free(demo_im);
	free(iq0);
	free(iq1);
	stop_pump(&dev);
	for (int waited = 0; waited < 4000 && radio_acked(&io, req, &ack_res, &rerr) == 0; waited += 100)
		usleep(100000);
	munmap(dev.map, dev.map_len);
	close(dev.fd);
	if (state_owned && cfg->state_file[0])
		unlink(cfg->state_file);
	return 0;
}

static void *dsp_thread_main(void *arg)
{
	struct worker_args *wa = (struct worker_args *)arg;

	if (wa->app->mode == ISM_MODE_DEMO) {
		run_demo_loop(wa->app, 0);
	} else if (wa->app->mode == ISM_MODE_REPLAY) {
		run_replay_loop(wa->app, &wa->cfg);
	} else {
		if (run_radio_loop(wa->app, &wa->cfg) != 0) {
			/* Keep HTTP API alive in idle/no_radio state; never emit fake alerts
			 * unless operator explicitly enables demo via --demo or /api/control. */
			run_demo_loop(wa->app, 1);
		}
	}
	return NULL;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: w1700k-ismd [options]\n"
		"  --bind ADDR          bind address (default 0.0.0.0)\n"
		"  --port PORT          HTTP SPA/API port (default %u)\n"
		"  --pcap-port PORT     live PCAPng TCP port (default %u)\n"
		"  --device PATH        radio device (default /dev/w1700k-sdr)\n"
		"  --eeprom PATH        EEPROM calibration image\n"
		"  --load-cmd CMD       firmware loader command\n"
		"  --state-file PATH    radio state JSON path\n"
		"  --status PATH        daemon status JSON path\n"
		"  --captures-dir DIR   PCAPng capture directory (default %s)\n"
		"  --captures-cap-mb N  max capture dir MiB (default %u)\n"
		"  --events-sock PATH   SigWatch Unix socket (default %s)\n"
		"  --lo-mhz MHZ         Band 0 LO MHz (default %u)\n"
		"  --rate HZ            sample rate Hz (default %u)\n"
		"  --filter-mhz MHZ     analog RF filter MHz (default %u)\n"
		"  --dual-rx            enable dual-RX MRC\n"
		"  --single-rx          use single-RX path\n"
		"  --replay PATH        replay interleaved int16 IQ file\n"
		"  --once               do not loop --replay\n"
		"  --demo               synthetic BLE 1M/2M + IEEE 802.15.4 IQ demo\n",
		ISM_DEFAULT_HTTP_PORT, ISM_DEFAULT_PCAP_PORT, ISM_DEFAULT_CAP_DIR,
		ISM_DEFAULT_CAP_MAX_MB, ISM_DEFAULT_EVENTS_SOCK,
		ISM_DEFAULT_LO_MHZ, ISM_DEFAULT_RATE_HZ, ISM_DEFAULT_FILTER_MHZ);
}

int main(int argc, char **argv)
{
	struct ism_cfg cfg;

	memset(&cfg, 0, sizeof(cfg));
	snprintf(cfg.bind_addr, sizeof(cfg.bind_addr), "0.0.0.0");
	cfg.http_port = ISM_DEFAULT_HTTP_PORT;
	cfg.pcap_port = ISM_DEFAULT_PCAP_PORT;
	snprintf(cfg.dev_path, sizeof(cfg.dev_path), "/dev/w1700k-sdr");
	snprintf(cfg.eeprom_path, sizeof(cfg.eeprom_path), "/lib/firmware/w1700k-eeprom.bin");
	snprintf(cfg.load_cmd, sizeof(cfg.load_cmd), "/usr/sbin/w1700k-sniffer load");
	snprintf(cfg.state_file, sizeof(cfg.state_file), "/tmp/w1700k-state.json");
	snprintf(cfg.cap_dir, sizeof(cfg.cap_dir), "%s", ISM_DEFAULT_CAP_DIR);
	cfg.cap_max_mb = ISM_DEFAULT_CAP_MAX_MB;
	snprintf(cfg.events_sock, sizeof(cfg.events_sock), "%s", ISM_DEFAULT_EVENTS_SOCK);
	cfg.lo_mhz = ISM_DEFAULT_LO_MHZ;
	cfg.rate_hz = ISM_DEFAULT_RATE_HZ;
	cfg.filter_mhz = ISM_DEFAULT_FILTER_MHZ;
	cfg.dual_rx = 1;
	cfg.replay_loop = 1;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;

		if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
			usage();
			return 0;
		} else if (strcmp(a, "--demo") == 0) {
			cfg.demo = 1;
		} else if (strcmp(a, "--dual-rx") == 0) {
			cfg.dual_rx = 1;
		} else if (strcmp(a, "--single-rx") == 0) {
			cfg.dual_rx = 0;
		} else if (strcmp(a, "--once") == 0) {
			cfg.replay_loop = 0;
		} else if (!v) {
			say("missing value for %s", a);
			return 2;
		} else if (strcmp(a, "--bind") == 0) {
			snprintf(cfg.bind_addr, sizeof(cfg.bind_addr), "%s", v);
			i++;
		} else if (strcmp(a, "--port") == 0) {
			uint64_t val = 0;

			if (parse_u64_strict(v, &val) != 0 || val > 65535u) {
				say("invalid --port '%s'", v);
				return 2;
			}
			cfg.http_port = (uint16_t)val;
			i++;
		} else if (strcmp(a, "--pcap-port") == 0) {
			uint64_t val = 0;

			if (parse_u64_strict(v, &val) != 0 || val > 65535u) {
				say("invalid --pcap-port '%s'", v);
				return 2;
			}
			cfg.pcap_port = (uint16_t)val;
			i++;
		} else if (strcmp(a, "--device") == 0) {
			snprintf(cfg.dev_path, sizeof(cfg.dev_path), "%s", v);
			i++;
		} else if (strcmp(a, "--eeprom") == 0) {
			snprintf(cfg.eeprom_path, sizeof(cfg.eeprom_path), "%s", v);
			i++;
		} else if (strcmp(a, "--load-cmd") == 0) {
			snprintf(cfg.load_cmd, sizeof(cfg.load_cmd), "%s", v);
			i++;
		} else if (strcmp(a, "--state-file") == 0) {
			snprintf(cfg.state_file, sizeof(cfg.state_file), "%s", v);
			i++;
		} else if (strcmp(a, "--status") == 0) {
			snprintf(cfg.status_file, sizeof(cfg.status_file), "%s", v);
			i++;
		} else if (strcmp(a, "--captures-dir") == 0) {
			snprintf(cfg.cap_dir, sizeof(cfg.cap_dir), "%s", v);
			i++;
		} else if (strcmp(a, "--captures-cap-mb") == 0) {
			uint64_t val = 0;

			if (parse_u64_strict(v, &val) != 0 || val < 1u || val > 1048576u) {
				say("invalid --captures-cap-mb '%s'", v);
				return 2;
			}
			cfg.cap_max_mb = val;
			i++;
		} else if (strcmp(a, "--events-sock") == 0) {
			snprintf(cfg.events_sock, sizeof(cfg.events_sock), "%s", v);
			i++;
		} else if (strcmp(a, "--lo-mhz") == 0) {
			uint64_t val = 0;

			if (parse_u64_strict(v, &val) != 0 || val < 2080u || val > 2750u) {
				say("invalid --lo-mhz '%s'", v);
				return 2;
			}
			cfg.lo_mhz = (uint32_t)val;
			i++;
		} else if (strcmp(a, "--rate") == 0) {
			uint64_t val = 0;

			if (parse_u64_strict(v, &val) != 0 || val < 1000000u || val > 320000000u) {
				say("invalid --rate '%s'", v);
				return 2;
			}
			cfg.rate_hz = (uint32_t)val;
			i++;
		} else if (strcmp(a, "--filter-mhz") == 0) {
			uint64_t val = 0;

			if (parse_u64_strict(v, &val) != 0 || val < 1u || val > 320u) {
				say("invalid --filter-mhz '%s'", v);
				return 2;
			}
			cfg.filter_mhz = (uint32_t)val;
			i++;
		} else if (strcmp(a, "--replay") == 0 || strcmp(a, "--input-file") == 0) {
			snprintf(cfg.replay_path, sizeof(cfg.replay_path), "%s", v);
			i++;
		} else {
			say("unknown option: %s", a);
			usage();
			return 2;
		}
	}

	struct ism_app *app = calloc(1u, sizeof(*app));

	if (!app) {
		say("out of memory");
		return 1;
	}
	if (ism_app_init(app, cfg.cap_dir, cfg.cap_max_mb * 1024ull * 1024ull,
			 cfg.events_sock) != 0) {
		say("app init failed");
		free(app);
		return 1;
	}
	app->lo_mhz = cfg.lo_mhz;
	app->sample_rate_hz = cfg.rate_hz;
	app->dual_rx = cfg.dual_rx;
	app->http_port = cfg.http_port;
	app->pcap_port = cfg.pcap_port;
	if (cfg.demo) {
		app->mode = ISM_MODE_DEMO;
		app->demo_enabled = 1;
	} else if (cfg.replay_path[0]) {
		app->mode = ISM_MODE_REPLAY;
	} else {
		app->mode = ISM_MODE_RADIO;
	}

	g_app = app;
	signal(SIGPIPE, SIG_IGN);
	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
	signal(SIGUSR1, on_usr1);

	int http_fd = ism_tcp_listen(cfg.bind_addr, cfg.http_port);

	if (http_fd < 0) {
		say("cannot bind HTTP %s:%u: %s", cfg.bind_addr, cfg.http_port, strerror(errno));
		ism_app_destroy(app);
		free(app);
		return 1;
	}
	int pcap_fd = ism_tcp_listen(cfg.bind_addr, cfg.pcap_port);

	if (pcap_fd < 0) {
		say("cannot bind PCAPng %s:%u: %s", cfg.bind_addr, cfg.pcap_port, strerror(errno));
		close(http_fd);
		ism_app_destroy(app);
		free(app);
		return 1;
	}

	struct sockaddr_in bound_sa;
	socklen_t bound_len = sizeof(bound_sa);

	if (getsockname(http_fd, (struct sockaddr *)&bound_sa, &bound_len) == 0)
		app->http_port = ntohs(bound_sa.sin_port);
	bound_len = sizeof(bound_sa);
	if (getsockname(pcap_fd, (struct sockaddr *)&bound_sa, &bound_len) == 0)
		app->pcap_port = ntohs(bound_sa.sin_port);

	struct worker_args wa = { .app = app, .cfg = cfg };
	pthread_t dsp_thr;

	if (pthread_create(&dsp_thr, NULL, dsp_thread_main, &wa) != 0) {
		say("cannot spawn DSP thread");
		close(pcap_fd);
		close(http_fd);
		ism_app_destroy(app);
		free(app);
		return 1;
	}

	ism_http_serve(app, http_fd, pcap_fd,
		       ism_web_index_html, ism_web_index_html_len,
		       cfg.status_file);

	atomic_store(&app->stop_flag, 1);
	pthread_join(dsp_thr, NULL);
	close(pcap_fd);
	close(http_fd);
	if (cfg.status_file[0])
		unlink(cfg.status_file);
	ism_app_destroy(app);
	free(app);
	return 0;
}
