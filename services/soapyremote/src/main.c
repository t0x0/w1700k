/* SPDX-License-Identifier: MIT */
/*
 * w1700k-soapyremote: Pure-C11 high-performance SoapyRemote v0x000400 RPC daemon
 * for the W1700K MT7996 SDR (RX-only, zero C++/libSoapySDR runtime dependencies).
 */
#define _GNU_SOURCE
#include "soapy_conv.h"
#include "soapy_radio.h"
#include "soapy_rpc.h"
#include "soapy_stream.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define SOAPY_MAX_CLIENTS 16
#define SOAPY_MAX_STREAMS_PER_CLIENT 4
#define SOAPY_SERVER_VERSION "0.5.2-w1700k"

struct soapy_server;

struct soapy_client {
	struct soapy_server *srv;
	int fd;
	bool used;
	bool thread_started;
	bool owns_device;
	bool log_forwarding;
	int next_stream_id;
	struct soapy_stream *streams[SOAPY_MAX_STREAMS_PER_CLIENT];
	pthread_t thr;
};

struct soapy_server {
	/* CLI / config */
	char bind_addr[64];
	int port;
	int bound_port;
	char port_file[256];
	char status_file[256];
	char state_file[256];
	char server_uuid[64];
	enum soapy_sample_fmt native_fmt;
	int worker_cpu;

	struct soapy_radio radio;

	/* Exclusive device owner tracking & status serialization */
	pthread_mutex_t dev_lock;
	pthread_mutex_t status_lock;
	struct soapy_client *dev_owner;
	char last_stream_path[32];

	/* Client table */
	pthread_mutex_t cli_lock;
	struct soapy_client clients[SOAPY_MAX_CLIENTS];

	int listen_fd;
	atomic_int stopping;
};

static struct soapy_server *g_srv;

static void on_sig(int sig)
{
	(void)sig;
	if (g_srv)
		atomic_store_explicit(&g_srv->stopping, 1, memory_order_release);
}

static void on_usr1(int sig)
{
	(void)sig;
}

static void log_msg(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-soapyremote: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static int64_t monotonic_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static void generate_server_uuid(char out[64])
{
	FILE *f = fopen("/proc/sys/kernel/random/uuid", "r");

	if (f) {
		size_t n = fread(out, 1U, 63U, f);

		fclose(f);
		out[n] = '\0';
		while (n > 0 && isspace((unsigned char)out[n - 1U]))
			out[--n] = '\0';
		if (n >= 16U)
			return;
	}
	uint64_t t = (uint64_t)monotonic_ns();
	uint32_t pid = (uint32_t)getpid();

	snprintf(out, 64U, "%08x-%04x-4000-8000-%012llx",
		 (unsigned)(t ^ pid), (unsigned)(pid & 0xffffU),
		 (unsigned long long)(t & 0xffffffffffffULL));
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

static void set_last_stream_path(struct soapy_server *srv, const char *path)
{
	pthread_mutex_lock(&srv->status_lock);
	snprintf(srv->last_stream_path, sizeof(srv->last_stream_path), "%s", path ? path : "idle");
	pthread_mutex_unlock(&srv->status_lock);
}

static void get_last_stream_path(struct soapy_server *srv, char out[32])
{
	pthread_mutex_lock(&srv->status_lock);
	snprintf(out, 32U, "%s", srv->last_stream_path[0] ? srv->last_stream_path : "idle");
	pthread_mutex_unlock(&srv->status_lock);
}

static void write_status_json(struct soapy_server *srv, const char *state)
{
	if (!srv->status_file[0])
		return;
	char buf[512];
	char path[32];

	pthread_mutex_lock(&srv->status_lock);
	snprintf(path, sizeof(path), "%s", srv->last_stream_path[0] ? srv->last_stream_path : "idle");
	snprintf(buf, sizeof(buf),
		 "{\"state\":\"%s\",\"port\":%d,\"mock\":%s,\"freq_hz\":%.0f,\"rate_hz\":%.0f,\"path\":\"%s\"}\n",
		 state, srv->bound_port, srv->radio.mock ? "true" : "false",
		 soapy_radio_get_freq(&srv->radio), soapy_radio_get_rate(&srv->radio), path);
	write_file_atomic(srv->status_file, buf);
	pthread_mutex_unlock(&srv->status_lock);
}

static void client_close_all_streams(struct soapy_client *cli)
{
	for (int i = 0; i < SOAPY_MAX_STREAMS_PER_CLIENT; i++) {
		if (cli->streams[i]) {
			soapy_stream_destroy(cli->streams[i]);
			cli->streams[i] = NULL;
		}
	}
}

static struct soapy_stream *client_find_stream(struct soapy_client *cli, int stream_id)
{
	for (int i = 0; i < SOAPY_MAX_STREAMS_PER_CLIENT; i++) {
		if (cli->streams[i] && cli->streams[i]->id == stream_id)
			return cli->streams[i];
	}
	return NULL;
}

static void client_release_device(struct soapy_client *cli)
{
	struct soapy_server *srv = cli->srv;

	client_close_all_streams(cli);
	pthread_mutex_lock(&srv->dev_lock);
	if (cli->owns_device && srv->dev_owner == cli) {
		soapy_radio_close(&srv->radio);
		srv->dev_owner = NULL;
		cli->owns_device = false;
		set_last_stream_path(srv, "idle");
	}
	pthread_mutex_unlock(&srv->dev_lock);
}

static int parse_u16_port(const char *s, uint16_t *out)
{
	if (!s || !*s) {
		*out = 0;
		return 0;
	}
	char *end = NULL;
	long v = strtol(s, &end, 10);

	if (!end || *end != '\0' || v < 0 || v > 65535)
		return -1;
	*out = (uint16_t)v;
	return 0;
}

static int check_rx_channel(int8_t dir, int32_t ch, struct soapy_packer *p)
{
	if (dir != SOAPY_SDR_RX) {
		soapy_pack_exception(p, "w1700k-soapyremote is RX-only (TX unsupported)");
		return -1;
	}
	if (ch != 0) {
		soapy_pack_exceptionf(p, "invalid RX channel %d (only channel 0 available)", ch);
		return -1;
	}
	return 0;
}

/* Dispatch a single unpacked RPC call. Returns true to continue session, false on HANGUP. */
static bool handle_rpc(struct soapy_client *cli, struct soapy_unpacker *u, struct soapy_packer *p)
{
	struct soapy_server *srv = cli->srv;
	int32_t call = -1;

	if (soapy_unpack_call(u, &call) != 0) {
		soapy_pack_exception(p, "malformed RPC call header");
		return true;
	}

	/* Calls >= GET_DRIVER_KEY require an open device (ClientHandler.cpp:97). */
	if (call >= SOAPY_REMOTE_GET_DRIVER_KEY && !cli->owns_device) {
		soapy_pack_exceptionf(p, "handleOnce(%d) FAIL: no device selected", call);
		return true;
	}

	char errbuf[256] = "";

	switch (call) {
	case SOAPY_REMOTE_FIND: {
		struct soapy_kwargs args;

		if (soapy_unpack_kwargs(u, &args) != 0) {
			soapy_pack_exception(p, "FIND: bad kwargs");
			break;
		}
		const char *drv = soapy_kwargs_find(&args, "driver");
		bool match = (!drv || !drv[0] || strcmp(drv, "w1700k") == 0);

		soapy_kwargs_free(&args);
		if (!match) {
			soapy_pack_kwargs_list_begin(p, 0);
		} else {
			const char *keys[4] = { "driver", "hardware", "label", "remote:prot" };
			const char *vals[4] = {
				"w1700k",
				"W1700K",
				srv->radio.mock ? "W1700K SDR (mock)" : "W1700K SDR (MT7996)",
				"udp"
			};
			soapy_pack_kwargs_list_begin(p, 1);
			soapy_pack_kwargs_pairs(p, keys, vals, 4);
		}
	} break;

	case SOAPY_REMOTE_MAKE: {
		struct soapy_kwargs args;

		if (soapy_unpack_kwargs(u, &args) != 0) {
			soapy_pack_exception(p, "MAKE: bad kwargs");
			break;
		}
		const char *drv = soapy_kwargs_find(&args, "driver");

		if (drv && drv[0] && strcmp(drv, "w1700k") != 0) {
			soapy_kwargs_free(&args);
			soapy_pack_exceptionf(p, "MAKE: unknown driver '%s'", drv);
			break;
		}
		soapy_kwargs_free(&args);

		pthread_mutex_lock(&srv->dev_lock);
		if (cli->owns_device) {
			pthread_mutex_unlock(&srv->dev_lock);
			soapy_pack_void(p);
			break;
		}
		if (srv->dev_owner != NULL) {
			pthread_mutex_unlock(&srv->dev_lock);
			soapy_pack_exception(p, "W1700K SDR busy: held by another client");
			break;
		}
		if (soapy_radio_open(&srv->radio, errbuf, sizeof(errbuf)) != 0) {
			pthread_mutex_unlock(&srv->dev_lock);
			soapy_pack_exception(p, errbuf[0] ? errbuf : "failed to open W1700K SDR");
			break;
		}
		srv->dev_owner = cli;
		cli->owns_device = true;
		pthread_mutex_unlock(&srv->dev_lock);
		write_status_json(srv, "ready");
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_UNMAKE: {
		client_release_device(cli);
		write_status_json(srv, "idle");
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_HANGUP: {
		soapy_pack_void(p);
		return false;
	}

	case SOAPY_REMOTE_GET_SERVER_ID: {
		soapy_pack_string(p, srv->server_uuid);
	} break;

	case SOAPY_REMOTE_START_LOG_FORWARDING: {
		cli->log_forwarding = true;
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_STOP_LOG_FORWARDING: {
		cli->log_forwarding = false;
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_DRIVER_KEY: {
		soapy_pack_string(p, "w1700k");
	} break;

	case SOAPY_REMOTE_GET_HARDWARE_KEY: {
		soapy_pack_string(p, "W1700K");
	} break;

	case SOAPY_REMOTE_GET_HARDWARE_INFO: {
		const char *keys[5] = {
			"hardware", "chip", "mode", "kernel_export", "remote:version"
		};
		const char *vals[5] = {
			"W1700K",
			"MT7996",
			srv->radio.mock ? "mock" : "live",
			srv->radio.kernel_export_enable ? "auto" : "off",
			SOAPY_SERVER_VERSION
		};
		soapy_pack_kwargs_pairs(p, keys, vals, 5);
	} break;

	case SOAPY_REMOTE_SET_FRONTEND_MAPPING: {
		int8_t dir = 0;
		char *mapping = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_string(u, &mapping) != 0) {
			free(mapping);
			soapy_pack_exception(p, "SET_FRONTEND_MAPPING: bad args");
			break;
		}
		if (dir != SOAPY_SDR_RX) {
			free(mapping);
			soapy_pack_exception(p, "TX frontend mapping unsupported");
			break;
		}
		free(mapping);
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_FRONTEND_MAPPING: {
		int8_t dir = 0;

		if (soapy_unpack_char(u, &dir) != 0) {
			soapy_pack_exception(p, "GET_FRONTEND_MAPPING: bad args");
			break;
		}
		soapy_pack_string(p, (dir == SOAPY_SDR_RX) ? "0" : "");
	} break;

	case SOAPY_REMOTE_GET_NUM_CHANNELS: {
		int8_t dir = 0;

		if (soapy_unpack_char(u, &dir) != 0) {
			soapy_pack_exception(p, "GET_NUM_CHANNELS: bad args");
			break;
		}
		soapy_pack_int32(p, (dir == SOAPY_SDR_RX) ? 1 : 0);
	} break;

	case SOAPY_REMOTE_GET_FULL_DUPLEX: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_FULL_DUPLEX: bad args");
			break;
		}
		soapy_pack_bool(p, false);
	} break;

	case SOAPY_REMOTE_GET_CHANNEL_INFO: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_CHANNEL_INFO: bad args");
			break;
		}
		if (dir != SOAPY_SDR_RX || ch != 0) {
			soapy_pack_kwargs_pairs(p, NULL, NULL, 0);
		} else {
			const char *keys[3] = { "antenna", "adc_bits", "direction" };
			const char *vals[3] = { soapy_radio_get_antenna(&srv->radio), "14", "RX" };

			soapy_pack_kwargs_pairs(p, keys, vals, 3);
		}
	} break;

	case SOAPY_REMOTE_GET_STREAM_FORMATS: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_STREAM_FORMATS: bad args");
			break;
		}
		if (dir != SOAPY_SDR_RX) {
			soapy_pack_string_list(p, NULL, 0);
		} else {
			const char *fmts[3] = { "CS16", "CS12", "CF32" };

			soapy_pack_string_list(p, fmts, 3);
		}
	} break;

	case SOAPY_REMOTE_GET_NATIVE_STREAM_FORMAT: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_NATIVE_STREAM_FORMAT: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		if (srv->native_fmt == SOAPY_FMT_CS12) {
			soapy_pack_string(p, "CS12");
			soapy_pack_float64(p, 2048.0);
		} else {
			soapy_pack_string(p, "CS16");
			soapy_pack_float64(p, 32768.0);
		}
	} break;

	case SOAPY_REMOTE_GET_STREAM_ARGS_INFO: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_STREAM_ARGS_INFO: bad args");
			break;
		}
		/* Upstream SoapyRemote client appends remote:* args itself (Streaming.cpp:79-133). */
		soapy_pack_arg_info_list(p, NULL, 0);
	} break;

	case SOAPY_REMOTE_SETUP_STREAM:
	case SOAPY_REMOTE_SETUP_STREAM_BYPASS: {
		bool is_bypass = (call == SOAPY_REMOTE_SETUP_STREAM_BYPASS);
		int8_t dir = 0;
		char *fmt_str = NULL;
		size_t *chs = NULL;
		size_t n_chs = 0;
		struct soapy_kwargs args;
		char *cli_port_str = NULL;
		char *stat_port_str = NULL;

		memset(&args, 0, sizeof(args));
		int bad = soapy_unpack_char(u, &dir) ||
			  soapy_unpack_string(u, &fmt_str) ||
			  soapy_unpack_size_list(u, &chs, &n_chs) ||
			  soapy_unpack_kwargs(u, &args);
		if (!bad && !is_bypass) {
			bad = soapy_unpack_string(u, &cli_port_str) ||
			      soapy_unpack_string(u, &stat_port_str);
		}
		if (bad) {
			free(fmt_str);
			free(chs);
			soapy_kwargs_free(&args);
			free(cli_port_str);
			free(stat_port_str);
			soapy_pack_exception(p, "SETUP_STREAM: malformed arguments");
			break;
		}
		if (dir != SOAPY_SDR_RX) {
			free(fmt_str);
			free(chs);
			soapy_kwargs_free(&args);
			free(cli_port_str);
			free(stat_port_str);
			soapy_pack_exception(p, "SETUP_STREAM: TX is not supported (RX-only)");
			break;
		}
		if (n_chs > 1 || (n_chs == 1 && chs[0] != 0)) {
			free(fmt_str);
			free(chs);
			soapy_kwargs_free(&args);
			free(cli_port_str);
			free(stat_port_str);
			soapy_pack_exception(p, "SETUP_STREAM: only RX channel 0 is supported");
			break;
		}
		enum soapy_sample_fmt fmt = SOAPY_FMT_CS16;

		if (soapy_fmt_parse(fmt_str, &fmt) != 0) {
			soapy_pack_exceptionf(p, "SETUP_STREAM: unsupported format '%s'", fmt_str);
			free(fmt_str);
			free(chs);
			soapy_kwargs_free(&args);
			free(cli_port_str);
			free(stat_port_str);
			break;
		}

		const char *prot = soapy_kwargs_find(&args, "remote:prot");
		bool datagram = (!prot || !prot[0] || strcmp(prot, "udp") == 0);

		if (prot && prot[0] && strcmp(prot, "udp") != 0 &&
		    strcmp(prot, "tcp") != 0 && strcmp(prot, "none") != 0) {
			soapy_pack_exceptionf(p, "SETUP_STREAM: unsupported protocol '%s'", prot);
			free(fmt_str);
			free(chs);
			soapy_kwargs_free(&args);
			free(cli_port_str);
			free(stat_port_str);
			break;
		}

		size_t mtu = datagram ? SOAPY_REMOTE_DEFAULT_MTU : SOAPY_RPC_SOCKET_BUFFMAX;
		const char *mtu_s = soapy_kwargs_find(&args, "remote:mtu");

		if (mtu_s && mtu_s[0]) {
			double mv = strtod(mtu_s, NULL);

			if (isfinite(mv) && mv > 0.0 && mv <= 65500.0)
				mtu = (size_t)mv;
		}

		size_t window = SOAPY_REMOTE_DEFAULT_WINDOW;
		const char *win_s = soapy_kwargs_find(&args, "remote:window");

		if (win_s && win_s[0]) {
			double wv = strtod(win_s, NULL);

			if (isfinite(wv) && wv > 0.0 && wv <= 128e6)
				window = (size_t)wv;
		}

		double prio = 0.5;
		const char *prio_s = soapy_kwargs_find(&args, "remote:priority");

		if (prio_s && prio_s[0]) {
			double pv = strtod(prio_s, NULL);

			if (isfinite(pv))
				prio = pv;
		}

		uint16_t cli_port = 0, stat_port = 0;

		if (!is_bypass && datagram &&
		    (parse_u16_port(cli_port_str, &cli_port) != 0 ||
		     parse_u16_port(stat_port_str, &stat_port) != 0)) {
			soapy_pack_exception(p, "SETUP_STREAM: invalid client UDP ports");
			free(fmt_str);
			free(chs);
			soapy_kwargs_free(&args);
			free(cli_port_str);
			free(stat_port_str);
			break;
		}

		free(fmt_str);
		free(chs);
		soapy_kwargs_free(&args);
		free(cli_port_str);
		free(stat_port_str);

		int slot = -1;

		for (int i = 0; i < SOAPY_MAX_STREAMS_PER_CLIENT; i++) {
			if (!cli->streams[i]) {
				slot = i;
				break;
			}
		}
		if (slot < 0) {
			soapy_pack_exception(p, "SETUP_STREAM: too many active streams");
			break;
		}

		struct soapy_stream_opts sopts = {
			.fmt = fmt,
			.datagram_mode = datagram,
			.bypass_mode = is_bypass,
			.mtu = mtu,
			.window = window,
			.priority = prio,
			.client_data_port = cli_port,
			.client_status_port = stat_port,
			.rpc_fd = cli->fd,
			.rpc_version = u->remote_version,
		};
		int sid = cli->next_stream_id++;
		char srv_port_str[32] = "";
		struct soapy_stream *st = NULL;

		if (soapy_stream_create(&st, sid, &srv->radio, &sopts,
					srv_port_str, sizeof(srv_port_str),
					errbuf, sizeof(errbuf)) != 0) {
			soapy_pack_exception(p, errbuf[0] ? errbuf : "stream setup failed");
			break;
		}
		cli->streams[slot] = st;
		soapy_pack_int32(p, sid);
		if (!is_bypass)
			soapy_pack_string(p, srv_port_str);
	} break;

	case SOAPY_REMOTE_CLOSE_STREAM: {
		int32_t sid = -1;

		if (soapy_unpack_int32(u, &sid) != 0) {
			soapy_pack_exception(p, "CLOSE_STREAM: bad args");
			break;
		}
		bool found = false;

		for (int i = 0; i < SOAPY_MAX_STREAMS_PER_CLIENT; i++) {
			if (cli->streams[i] && cli->streams[i]->id == sid) {
				soapy_stream_destroy(cli->streams[i]);
				cli->streams[i] = NULL;
				found = true;
				break;
			}
		}
		if (!found) {
			soapy_pack_exceptionf(p, "CLOSE_STREAM: unknown streamId %d", sid);
			break;
		}
		set_last_stream_path(srv, "idle");
		write_status_json(srv, "ready");
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_ACTIVATE_STREAM: {
		int32_t sid = -1, flags = 0, num_elems = 0;
		int64_t time_ns = 0;

		if (soapy_unpack_int32(u, &sid) != 0 ||
		    soapy_unpack_int32(u, &flags) != 0 ||
		    soapy_unpack_int64(u, &time_ns) != 0 ||
		    soapy_unpack_int32(u, &num_elems) != 0) {
			soapy_pack_exception(p, "ACTIVATE_STREAM: bad args");
			break;
		}
		struct soapy_stream *st = client_find_stream(cli, sid);

		if (!st) {
			soapy_pack_exceptionf(p, "ACTIVATE_STREAM: unknown streamId %d", sid);
			break;
		}
		if (num_elems < 0)
			num_elems = 0;
		int rc = soapy_stream_activate(st, flags, time_ns, (size_t)num_elems,
					       errbuf, sizeof(errbuf));
		if (rc == 0) {
			set_last_stream_path(srv, soapy_stream_path_name(st->active_path));
			write_status_json(srv, "streaming");
		}
		soapy_pack_int32(p, rc);
	} break;

	case SOAPY_REMOTE_DEACTIVATE_STREAM: {
		int32_t sid = -1, flags = 0;
		int64_t time_ns = 0;

		if (soapy_unpack_int32(u, &sid) != 0 ||
		    soapy_unpack_int32(u, &flags) != 0 ||
		    soapy_unpack_int64(u, &time_ns) != 0) {
			soapy_pack_exception(p, "DEACTIVATE_STREAM: bad args");
			break;
		}
		struct soapy_stream *st = client_find_stream(cli, sid);

		if (!st) {
			soapy_pack_exceptionf(p, "DEACTIVATE_STREAM: unknown streamId %d", sid);
			break;
		}
		int rc = soapy_stream_deactivate(st, flags, time_ns);

		set_last_stream_path(srv, "idle");
		write_status_json(srv, "ready");
		soapy_pack_int32(p, rc);
	} break;

	case SOAPY_REMOTE_LIST_ANTENNAS: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "LIST_ANTENNAS: bad args");
			break;
		}
		if (dir != SOAPY_SDR_RX) {
			soapy_pack_string_list(p, NULL, 0);
		} else {
			const char *ants[3] = { "2.4G", "5G", "6G" };

			soapy_pack_string_list(p, ants, 3);
		}
	} break;

	case SOAPY_REMOTE_SET_ANTENNA: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "SET_ANTENNA: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0) {
			free(name);
			break;
		}
		int rc = soapy_radio_set_antenna(&srv->radio, name, errbuf, sizeof(errbuf));

		free(name);
		if (rc != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_ANTENNA: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_ANTENNA: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		soapy_pack_string(p, soapy_radio_get_antenna(&srv->radio));
	} break;

	case SOAPY_REMOTE_HAS_DC_OFFSET_MODE:
	case SOAPY_REMOTE_GET_DC_OFFSET_MODE:
	case SOAPY_REMOTE_HAS_DC_OFFSET:
	case SOAPY_REMOTE_HAS_IQ_BALANCE_MODE:
	case SOAPY_REMOTE_HAS_IQ_BALANCE_MODE_AUTO:
	case SOAPY_REMOTE_GET_IQ_BALANCE_MODE_AUTO:
	case SOAPY_REMOTE_HAS_FREQUENCY_CORRECTION: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "corrections query: bad args");
			break;
		}
		soapy_pack_bool(p, false);
	} break;

	case SOAPY_REMOTE_GET_FREQUENCY_CORRECTION: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_FREQUENCY_CORRECTION: bad args");
			break;
		}
		soapy_pack_float64(p, 0.0);
	} break;

	case SOAPY_REMOTE_GET_DC_OFFSET: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_DC_OFFSET: bad args");
			break;
		}
		soapy_pack_complex128(p, 0.0, 0.0);
	} break;

	case SOAPY_REMOTE_GET_IQ_BALANCE_MODE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_IQ_BALANCE_MODE: bad args");
			break;
		}
		soapy_pack_complex128(p, 1.0, 0.0);
	} break;

	case SOAPY_REMOTE_LIST_GAINS: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "LIST_GAINS: bad args");
			break;
		}
		if (dir != SOAPY_SDR_RX) {
			soapy_pack_string_list(p, NULL, 0);
		} else {
			const char *gains[2] = { "LNA", "LPF" };

			soapy_pack_string_list(p, gains, 2);
		}
	} break;

	case SOAPY_REMOTE_HAS_GAIN_MODE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "HAS_GAIN_MODE: bad args");
			break;
		}
		soapy_pack_bool(p, dir == SOAPY_SDR_RX && ch == 0);
	} break;

	case SOAPY_REMOTE_SET_GAIN_MODE: {
		int8_t dir = 0;
		int32_t ch = 0;
		bool automatic = false;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_bool(u, &automatic) != 0) {
			soapy_pack_exception(p, "SET_GAIN_MODE: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		if (soapy_radio_set_gain_mode(&srv->radio, automatic, errbuf, sizeof(errbuf)) != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_GAIN_MODE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_GAIN_MODE: bad args");
			break;
		}
		soapy_pack_bool(p, (dir == SOAPY_SDR_RX) ? soapy_radio_get_gain_mode(&srv->radio) : false);
	} break;

	case SOAPY_REMOTE_SET_GAIN: {
		int8_t dir = 0;
		int32_t ch = 0;
		double val = 0.0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_float64(u, &val) != 0) {
			soapy_pack_exception(p, "SET_GAIN: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		if (soapy_radio_set_gain(&srv->radio, val, errbuf, sizeof(errbuf)) != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_SET_GAIN_ELEMENT: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;
		double val = 0.0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0 || soapy_unpack_float64(u, &val) != 0) {
			free(name);
			soapy_pack_exception(p, "SET_GAIN_ELEMENT: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0) {
			free(name);
			break;
		}
		int rc = soapy_radio_set_gain_elem(&srv->radio, name, val, errbuf, sizeof(errbuf));

		free(name);
		if (rc != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_GAIN: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_GAIN: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		soapy_pack_float64(p, soapy_radio_get_gain(&srv->radio));
	} break;

	case SOAPY_REMOTE_GET_GAIN_ELEMENT: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "GET_GAIN_ELEMENT: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0) {
			free(name);
			break;
		}
		double v = soapy_radio_get_gain_elem(&srv->radio, name);

		free(name);
		soapy_pack_float64(p, v);
	} break;

	case SOAPY_REMOTE_GET_GAIN_RANGE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_GAIN_RANGE: bad args");
			break;
		}
		struct soapy_range r = (dir == SOAPY_SDR_RX) ?
				       (struct soapy_range){ 0.0, 42.0, 2.0 } :
				       (struct soapy_range){ 0.0, 0.0, 0.0 };
		soapy_pack_range(p, &r);
	} break;

	case SOAPY_REMOTE_GET_GAIN_RANGE_ELEMENT: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "GET_GAIN_RANGE_ELEMENT: bad args");
			break;
		}
		struct soapy_range r = { 0.0, 0.0, 0.0 };

		if (dir == SOAPY_SDR_RX && name) {
			if (strcmp(name, "LNA") == 0)
				r = (struct soapy_range){ 0.0, 24.0, 6.0 };
			else if (strcmp(name, "LPF") == 0)
				r = (struct soapy_range){ 0.0, 18.0, 2.0 };
		}
		free(name);
		soapy_pack_range(p, &r);
	} break;

	case SOAPY_REMOTE_SET_FREQUENCY: {
		int8_t dir = 0;
		int32_t ch = 0;
		double val = 0.0;
		struct soapy_kwargs args;

		memset(&args, 0, sizeof(args));
		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_float64(u, &val) != 0 || soapy_unpack_kwargs(u, &args) != 0) {
			soapy_kwargs_free(&args);
			soapy_pack_exception(p, "SET_FREQUENCY: bad args");
			break;
		}
		soapy_kwargs_free(&args);
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		if (soapy_radio_set_freq(&srv->radio, val, errbuf, sizeof(errbuf)) != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_SET_FREQUENCY_COMPONENT: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;
		double val = 0.0;
		struct soapy_kwargs args;

		memset(&args, 0, sizeof(args));
		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0 || soapy_unpack_float64(u, &val) != 0 ||
		    soapy_unpack_kwargs(u, &args) != 0) {
			free(name);
			soapy_kwargs_free(&args);
			soapy_pack_exception(p, "SET_FREQUENCY_COMPONENT: bad args");
			break;
		}
		soapy_kwargs_free(&args);
		if (check_rx_channel(dir, ch, p) != 0) {
			free(name);
			break;
		}
		if (strcmp(name, "RF") != 0) {
			soapy_pack_exceptionf(p, "unknown frequency component '%s'", name);
			free(name);
			break;
		}
		free(name);
		if (soapy_radio_set_freq(&srv->radio, val, errbuf, sizeof(errbuf)) != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_FREQUENCY: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_FREQUENCY: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		soapy_pack_float64(p, soapy_radio_get_freq(&srv->radio));
	} break;

	case SOAPY_REMOTE_GET_FREQUENCY_COMPONENT: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "GET_FREQUENCY_COMPONENT: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0) {
			free(name);
			break;
		}
		double v = (name && strcmp(name, "RF") == 0) ? soapy_radio_get_freq(&srv->radio) : 0.0;

		free(name);
		soapy_pack_float64(p, v);
	} break;

	case SOAPY_REMOTE_LIST_FREQUENCIES: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "LIST_FREQUENCIES: bad args");
			break;
		}
		const char *rf[1] = { "RF" };

		soapy_pack_string_list(p, (dir == SOAPY_SDR_RX) ? rf : NULL, (dir == SOAPY_SDR_RX) ? 1 : 0);
	} break;

	case SOAPY_REMOTE_GET_FREQUENCY_RANGE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_FREQUENCY_RANGE: bad args");
			break;
		}
		const struct soapy_range ranges[2] = {
			{ 2080.7e6, 2748.0e6, 0.0 },
			{ 4646.6e6, 7576.2e6, 0.0 }
		};
		soapy_pack_range_list(p, (dir == SOAPY_SDR_RX) ? ranges : NULL,
				      (dir == SOAPY_SDR_RX) ? 2 : 0);
	} break;

	case SOAPY_REMOTE_GET_FREQUENCY_RANGE_COMPONENT: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "GET_FREQUENCY_RANGE_COMPONENT: bad args");
			break;
		}
		bool ok = (dir == SOAPY_SDR_RX && name && strcmp(name, "RF") == 0);

		free(name);
		const struct soapy_range ranges[2] = {
			{ 2080.7e6, 2748.0e6, 0.0 },
			{ 4646.6e6, 7576.2e6, 0.0 }
		};
		soapy_pack_range_list(p, ok ? ranges : NULL, ok ? 2 : 0);
	} break;

	case SOAPY_REMOTE_GET_FREQUENCY_ARGS_INFO: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_FREQUENCY_ARGS_INFO: bad args");
			break;
		}
		soapy_pack_arg_info_list(p, NULL, 0);
	} break;

	case SOAPY_REMOTE_SET_SAMPLE_RATE: {
		int8_t dir = 0;
		int32_t ch = 0;
		double rate = 0.0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_float64(u, &rate) != 0) {
			soapy_pack_exception(p, "SET_SAMPLE_RATE: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		if (soapy_radio_set_rate(&srv->radio, rate, errbuf, sizeof(errbuf)) != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_SAMPLE_RATE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_SAMPLE_RATE: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		soapy_pack_float64(p, soapy_radio_get_rate(&srv->radio));
	} break;

	case SOAPY_REMOTE_LIST_SAMPLE_RATES: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "LIST_SAMPLE_RATES: bad args");
			break;
		}
		const double rates[4] = { 40e6, 80e6, 160e6, 320e6 };

		soapy_pack_float64_list(p, (dir == SOAPY_SDR_RX) ? rates : NULL,
					(dir == SOAPY_SDR_RX) ? 4 : 0);
	} break;

	case SOAPY_REMOTE_GET_SAMPLE_RATE_RANGE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_SAMPLE_RATE_RANGE: bad args");
			break;
		}
		const struct soapy_range rs[4] = {
			{ 40e6, 40e6, 0.0 },
			{ 80e6, 80e6, 0.0 },
			{ 160e6, 160e6, 0.0 },
			{ 320e6, 320e6, 0.0 }
		};
		soapy_pack_range_list(p, (dir == SOAPY_SDR_RX) ? rs : NULL,
				      (dir == SOAPY_SDR_RX) ? 4 : 0);
	} break;

	case SOAPY_REMOTE_SET_BANDWIDTH: {
		int8_t dir = 0;
		int32_t ch = 0;
		double bw = 0.0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_float64(u, &bw) != 0) {
			soapy_pack_exception(p, "SET_BANDWIDTH: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		if (soapy_radio_set_bw(&srv->radio, bw, errbuf, sizeof(errbuf)) != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_BANDWIDTH: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_BANDWIDTH: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		soapy_pack_float64(p, soapy_radio_get_bw(&srv->radio));
	} break;

	case SOAPY_REMOTE_LIST_BANDWIDTHS: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "LIST_BANDWIDTHS: bad args");
			break;
		}
		const double bws[5] = { 20e6, 40e6, 80e6, 160e6, 320e6 };

		soapy_pack_float64_list(p, (dir == SOAPY_SDR_RX) ? bws : NULL,
					(dir == SOAPY_SDR_RX) ? 5 : 0);
	} break;

	case SOAPY_REMOTE_GET_BANDWIDTH_RANGE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_BANDWIDTH_RANGE: bad args");
			break;
		}
		const struct soapy_range rs[5] = {
			{ 20e6, 20e6, 0.0 },
			{ 40e6, 40e6, 0.0 },
			{ 80e6, 80e6, 0.0 },
			{ 160e6, 160e6, 0.0 },
			{ 320e6, 320e6, 0.0 }
		};
		soapy_pack_range_list(p, (dir == SOAPY_SDR_RX) ? rs : NULL,
				      (dir == SOAPY_SDR_RX) ? 5 : 0);
	} break;

	case SOAPY_REMOTE_GET_MASTER_CLOCK_RATE: {
		soapy_pack_float64(p, 160e6);
	} break;

	case SOAPY_REMOTE_GET_MASTER_CLOCK_RATES: {
		const struct soapy_range r = { 160e6, 160e6, 0.0 };

		soapy_pack_range_list(p, &r, 1);
	} break;

	case SOAPY_REMOTE_LIST_CLOCK_SOURCES: {
		const char *srcs[1] = { "internal" };

		soapy_pack_string_list(p, srcs, 1);
	} break;

	case SOAPY_REMOTE_GET_CLOCK_SOURCE: {
		soapy_pack_string(p, "internal");
	} break;

	case SOAPY_REMOTE_LIST_TIME_SOURCES: {
		const char *srcs[1] = { "monotonic" };

		soapy_pack_string_list(p, srcs, 1);
	} break;

	case SOAPY_REMOTE_GET_TIME_SOURCE: {
		soapy_pack_string(p, "monotonic");
	} break;

	case SOAPY_REMOTE_HAS_HARDWARE_TIME: {
		char *what = NULL;

		if (soapy_unpack_string(u, &what) != 0) {
			free(what);
			soapy_pack_exception(p, "HAS_HARDWARE_TIME: bad args");
			break;
		}
		bool has = (!what || !what[0] || strcmp(what, "monotonic") == 0);

		free(what);
		soapy_pack_bool(p, has);
	} break;

	case SOAPY_REMOTE_GET_HARDWARE_TIME: {
		char *what = NULL;

		if (soapy_unpack_string(u, &what) != 0) {
			free(what);
			soapy_pack_exception(p, "GET_HARDWARE_TIME: bad args");
			break;
		}
		free(what);
		soapy_pack_int64(p, monotonic_ns());
	} break;

	case SOAPY_REMOTE_LIST_SENSORS: {
		const char *sensors[2] = { "locked", "stream_path" };

		soapy_pack_string_list(p, sensors, 2);
	} break;

	case SOAPY_REMOTE_LIST_CHANNEL_SENSORS: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "LIST_CHANNEL_SENSORS: bad args");
			break;
		}
		soapy_pack_string_list(p, NULL, 0);
	} break;

	case SOAPY_REMOTE_GET_SENSOR_INFO: {
		char *name = NULL;

		if (soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "GET_SENSOR_INFO: bad args");
			break;
		}
		struct soapy_arg_info ai;

		memset(&ai, 0, sizeof(ai));
		if (name && strcmp(name, "locked") == 0) {
			ai.key = "locked";
			ai.value = srv->radio.synth_locked ? "true" : "false";
			ai.name = "Synthesizer Lock";
			ai.description = "RF synthesizer lock status";
			ai.type = SOAPY_ARG_BOOL;
		} else {
			char spath[32];

			get_last_stream_path(srv, spath);
			ai.key = "stream_path";
			ai.value = spath;
			ai.name = "Stream Path";
			ai.description = "Active IQ transport path (kernel_export, userspace_udp, userspace_tcp, mock)";
			ai.type = SOAPY_ARG_STRING;
			free(name);
			soapy_pack_arg_info(p, &ai);
			break;
		}
		free(name);
		soapy_pack_arg_info(p, &ai);
	} break;

	case SOAPY_REMOTE_READ_SENSOR: {
		char *name = NULL;

		if (soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "READ_SENSOR: bad args");
			break;
		}
		if (name && strcmp(name, "locked") == 0)
			soapy_pack_string(p, srv->radio.synth_locked ? "true" : "false");
		else if (name && strcmp(name, "stream_path") == 0) {
			char spath[32];

			get_last_stream_path(srv, spath);
			soapy_pack_string(p, spath);
		} else
			soapy_pack_exceptionf(p, "unknown sensor '%s'", name ? name : "");
		free(name);
	} break;

	case SOAPY_REMOTE_GET_SETTING_INFO: {
		static const char *const nf_opts[2] = { "CS16", "CS12" };
		struct soapy_arg_info infos[3];

		memset(infos, 0, sizeof(infos));
		infos[0].key = "kernel_export";
		infos[0].value = srv->radio.kernel_export_enable ? "true" : "false";
		infos[0].name = "Kernel UDP Export";
		infos[0].description = "Enable kernel export.c SoapyRemote UDP/CS12 offload when supported";
		infos[0].type = SOAPY_ARG_BOOL;

		infos[1].key = "native_format";
		infos[1].value = soapy_fmt_name(srv->native_fmt);
		infos[1].name = "Native Stream Format";
		infos[1].description = "Advertised native format (CS16 or CS12)";
		infos[1].type = SOAPY_ARG_STRING;
		infos[1].options = nf_opts;
		infos[1].num_options = 2;

		char tone_buf[32];

		snprintf(tone_buf, sizeof(tone_buf), "%.0f", srv->radio.mock_tone_hz);
		infos[2].key = "mock_tone_hz";
		infos[2].value = tone_buf;
		infos[2].name = "Mock Tone Frequency";
		infos[2].description = "Synthetic CW tone offset in Hz (--mock mode)";
		infos[2].units = "Hz";
		infos[2].type = SOAPY_ARG_FLOAT;

		soapy_pack_arg_info_list(p, infos, 3);
	} break;

	case SOAPY_REMOTE_WRITE_SETTING: {
		char *key = NULL, *val = NULL;

		if (soapy_unpack_string(u, &key) != 0 || soapy_unpack_string(u, &val) != 0) {
			free(key);
			free(val);
			soapy_pack_exception(p, "WRITE_SETTING: bad args");
			break;
		}
		if (strcmp(key, "kernel_export") == 0) {
			bool en = (strcmp(val, "true") == 0 || strcmp(val, "1") == 0 || strcmp(val, "on") == 0);

			pthread_mutex_lock(&srv->radio.lock);
			srv->radio.kernel_export_enable = en;
			pthread_mutex_unlock(&srv->radio.lock);
			soapy_pack_void(p);
		} else if (strcmp(key, "native_format") == 0) {
			if (strcmp(val, "CS12") == 0) {
				srv->native_fmt = SOAPY_FMT_CS12;
				soapy_pack_void(p);
			} else if (strcmp(val, "CS16") == 0) {
				srv->native_fmt = SOAPY_FMT_CS16;
				soapy_pack_void(p);
			} else {
				soapy_pack_exceptionf(p, "native_format must be CS16 or CS12");
			}
		} else if (strcmp(key, "mock_tone_hz") == 0) {
			double hz = strtod(val, NULL);

			if (isfinite(hz)) {
				srv->radio.mock_tone_hz = hz;
				soapy_pack_void(p);
			} else {
				soapy_pack_exception(p, "invalid mock_tone_hz");
			}
		} else {
			soapy_pack_exceptionf(p, "unknown setting '%s'", key);
		}
		free(key);
		free(val);
	} break;

	case SOAPY_REMOTE_READ_SETTING: {
		char *key = NULL;

		if (soapy_unpack_string(u, &key) != 0) {
			free(key);
			soapy_pack_exception(p, "READ_SETTING: bad args");
			break;
		}
		if (strcmp(key, "kernel_export") == 0) {
			soapy_pack_string(p, srv->radio.kernel_export_enable ? "true" : "false");
		} else if (strcmp(key, "native_format") == 0) {
			soapy_pack_string(p, soapy_fmt_name(srv->native_fmt));
		} else if (strcmp(key, "mock_tone_hz") == 0) {
			char buf[32];

			snprintf(buf, sizeof(buf), "%.0f", srv->radio.mock_tone_hz);
			soapy_pack_string(p, buf);
		} else {
			soapy_pack_exceptionf(p, "unknown setting '%s'", key);
		}
		free(key);
	} break;

	case SOAPY_REMOTE_GET_CHANNEL_SETTING_INFO: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_CHANNEL_SETTING_INFO: bad args");
			break;
		}
		soapy_pack_arg_info_list(p, NULL, 0);
	} break;

	case SOAPY_REMOTE_LIST_GPIO_BANKS:
	case SOAPY_REMOTE_LIST_REGISTER_INTERFACES:
	case SOAPY_REMOTE_LIST_UARTS: {
		soapy_pack_string_list(p, NULL, 0);
	} break;

	default: {
		soapy_pack_exceptionf(p, "SoapyClientHandler::handleOnce(%d) unsupported call", call);
	} break;
	}
	return true;
}

static void *client_thread_main(void *arg)
{
	struct soapy_client *cli = (struct soapy_client *)arg;
	struct soapy_server *srv = cli->srv;
	struct soapy_packer packer;

	soapy_packer_init(&packer, SOAPY_RPC_VERSION);

	while (!atomic_load_explicit(&srv->stopping, memory_order_acquire)) {
		struct pollfd pfd = { .fd = cli->fd, .events = POLLIN, .revents = 0 };
		int pr = poll(&pfd, 1, 100);

		if (pr < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pr == 0)
			continue;
		if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
			break;

		struct soapy_unpacker unpacker;
		int rc = soapy_unpacker_recv(&unpacker, cli->fd);

		if (rc == -1)
			break;	/* EOF / peer closed */
		if (rc != 0) {
			soapy_packer_reset(&packer, SOAPY_RPC_VERSION);
			soapy_pack_exception(&packer, "malformed SoapyRPC packet");
			(void)soapy_packer_send(&packer, cli->fd);
			break;
		}
		soapy_packer_reset(&packer, unpacker.remote_version);
		bool keep = handle_rpc(cli, &unpacker, &packer);

		soapy_unpacker_free(&unpacker);
		if (soapy_packer_send(&packer, cli->fd) != 0)
			break;
		if (!keep)
			break;
	}

	soapy_packer_free(&packer);
	client_release_device(cli);

	pthread_mutex_lock(&srv->cli_lock);
	if (cli->fd >= 0) {
		close(cli->fd);
		cli->fd = -1;
	}
	cli->used = false;
	pthread_mutex_unlock(&srv->cli_lock);
	return NULL;
}

static int open_listen_socket(const char *bind_addr, int port, int *bound_port_out)
{
	struct addrinfo hints, *res = NULL;
	char port_str[16];

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_PASSIVE;
	snprintf(port_str, sizeof(port_str), "%d", port);

	const char *node = (bind_addr && bind_addr[0] && strcmp(bind_addr, "0.0.0.0") != 0) ?
			   bind_addr : NULL;
	if (bind_addr && strcmp(bind_addr, "0.0.0.0") == 0)
		hints.ai_family = AF_INET;
	int gai = getaddrinfo(node, port_str, &hints, &res);

	if (gai != 0 || !res) {
		log_msg("getaddrinfo(%s:%s): %s", bind_addr, port_str, gai_strerror(gai));
		return -1;
	}
	int fd = -1;

	for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
		fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
		if (fd < 0)
			continue;
		int one = 1;

		(void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 32) == 0)
			break;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	if (fd < 0)
		return -1;

	struct sockaddr_storage ss;
	socklen_t slen = sizeof(ss);

	if (getsockname(fd, (struct sockaddr *)&ss, &slen) == 0) {
		if (ss.ss_family == AF_INET)
			*bound_port_out = ntohs(((struct sockaddr_in *)&ss)->sin_port);
		else if (ss.ss_family == AF_INET6)
			*bound_port_out = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
	}
	return fd;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: w1700k-soapyremote [options]\n"
		"  --bind ADDR               TCP bind address (default 0.0.0.0)\n"
		"  --port PORT               TCP RPC port (default 55132; 0 = ephemeral)\n"
		"  --iface IFACE             Ethernet interface for kernel export offload\n"
		"  --device PATH             SDR char device (default /dev/w1700k-sdr)\n"
		"  --mock                    Run without hardware using deterministic CW+noise IQ\n"
		"  --mock-tone-hz HZ         Mock CW tone offset in Hz (default 1000000)\n"
		"  --native-format cs16|cs12 Advertised native stream format (default cs16)\n"
		"  --kernel-export           Enable kernel export.c SoapyRemote offload (default on)\n"
		"  --no-kernel-export        Disable kernel export.c offload (userspace only)\n"
		"  --kernel-export-raw-cs16  Allow zero-copy kernel raw CS16 offload\n"
		"  --cpu N                   Pin hardware pump thread to CPU N\n"
		"  --load CMD                Optional firmware load command on cold start\n"
		"  --eeprom PATH             Optional EEPROM calibration file path\n"
		"  --port-file PATH          Write bound TCP port to PATH after listen\n"
		"  --status PATH             Write JSON status to PATH\n"
		"  --state PATH              Optional radio state file path\n");
}

int main(int argc, char **argv)
{
	struct soapy_server srv;
	struct soapy_radio_cfg rcfg;

	memset(&srv, 0, sizeof(srv));
	memset(&rcfg, 0, sizeof(rcfg));
	snprintf(srv.bind_addr, sizeof(srv.bind_addr), "0.0.0.0");
	srv.port = SOAPY_REMOTE_DEFAULT_PORT;
	srv.native_fmt = SOAPY_FMT_CS16;
	srv.listen_fd = -1;
	srv.worker_cpu = -1;

	rcfg.dev_path = "/dev/w1700k-sdr";
	rcfg.pump_cpu = -1;
	rcfg.kernel_export_enable = true;
	rcfg.kernel_export_raw_cs16 = false;
	rcfg.mock_tone_hz = 1000000.0;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];

		if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
			usage();
			return 0;
		} else if (strcmp(a, "--bind") == 0 && i + 1 < argc) {
			snprintf(srv.bind_addr, sizeof(srv.bind_addr), "%s", argv[++i]);
		} else if (strcmp(a, "--port") == 0 && i + 1 < argc) {
			srv.port = atoi(argv[++i]);
			if (srv.port < 0 || srv.port > 65535) {
				log_msg("invalid --port");
				return 2;
			}
		} else if (strcmp(a, "--iface") == 0 && i + 1 < argc) {
			rcfg.iface = argv[++i];
		} else if (strcmp(a, "--device") == 0 && i + 1 < argc) {
			rcfg.dev_path = argv[++i];
		} else if (strcmp(a, "--mock") == 0) {
			rcfg.mock = true;
		} else if (strcmp(a, "--mock-tone-hz") == 0 && i + 1 < argc) {
			rcfg.mock_tone_hz = strtod(argv[++i], NULL);
		} else if (strcmp(a, "--native-format") == 0 && i + 1 < argc) {
			const char *nf = argv[++i];

			if (strcasecmp(nf, "cs12") == 0)
				srv.native_fmt = SOAPY_FMT_CS12;
			else if (strcasecmp(nf, "cs16") == 0)
				srv.native_fmt = SOAPY_FMT_CS16;
			else {
				log_msg("invalid --native-format (expected cs16 or cs12)");
				return 2;
			}
		} else if (strcmp(a, "--kernel-export") == 0) {
			rcfg.kernel_export_enable = true;
		} else if (strcmp(a, "--no-kernel-export") == 0) {
			rcfg.kernel_export_enable = false;
		} else if (strcmp(a, "--kernel-export-raw-cs16") == 0) {
			rcfg.kernel_export_raw_cs16 = true;
		} else if (strcmp(a, "--cpu") == 0 && i + 1 < argc) {
			char *end = NULL;
			long v = strtol(argv[++i], &end, 10);

			if (!end || *end != '\0' || v < 0 || v >= CPU_SETSIZE) {
				log_msg("invalid --cpu (must be 0..%d)", CPU_SETSIZE - 1);
				return 2;
			}
			rcfg.pump_cpu = (int)v;
		} else if (strcmp(a, "--load") == 0 && i + 1 < argc) {
			rcfg.load_cmd = argv[++i];
		} else if (strcmp(a, "--eeprom") == 0 && i + 1 < argc) {
			rcfg.eeprom_path = argv[++i];
		} else if (strcmp(a, "--port-file") == 0 && i + 1 < argc) {
			snprintf(srv.port_file, sizeof(srv.port_file), "%s", argv[++i]);
		} else if (strcmp(a, "--status") == 0 && i + 1 < argc) {
			snprintf(srv.status_file, sizeof(srv.status_file), "%s", argv[++i]);
		} else if (strcmp(a, "--state") == 0 && i + 1 < argc) {
			snprintf(srv.state_file, sizeof(srv.state_file), "%s", argv[++i]);
		} else {
			log_msg("unknown option: %s", a);
			usage();
			return 2;
		}
	}

	signal(SIGPIPE, SIG_IGN);
	{
		struct sigaction sa;

		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_sig;
		sigaction(SIGINT, &sa, NULL);
		sigaction(SIGTERM, &sa, NULL);
		sa.sa_handler = on_usr1;
		sigaction(SIGUSR1, &sa, NULL);
	}

	pthread_mutex_init(&srv.dev_lock, NULL);
	pthread_mutex_init(&srv.status_lock, NULL);
	pthread_mutex_init(&srv.cli_lock, NULL);
	for (int i = 0; i < SOAPY_MAX_CLIENTS; i++)
		srv.clients[i].fd = -1;
	generate_server_uuid(srv.server_uuid);
	soapy_radio_init(&srv.radio, &rcfg);
	g_srv = &srv;

	srv.listen_fd = open_listen_socket(srv.bind_addr, srv.port, &srv.bound_port);
	if (srv.listen_fd < 0) {
		log_msg("failed to listen on %s:%d", srv.bind_addr, srv.port);
		soapy_radio_destroy(&srv.radio);
		return 1;
	}
	if (srv.port_file[0]) {
		char pbuf[32];

		snprintf(pbuf, sizeof(pbuf), "%d\n", srv.bound_port);
		write_file_atomic(srv.port_file, pbuf);
	}
	write_status_json(&srv, "idle");
	log_msg("listening on %s:%d (mode=%s, native=%s, kernel_export=%s)",
		srv.bind_addr, srv.bound_port, srv.radio.mock ? "mock" : "live",
		soapy_fmt_name(srv.native_fmt),
		srv.radio.kernel_export_enable ? "auto" : "off");

	while (!atomic_load_explicit(&srv.stopping, memory_order_acquire)) {
		struct pollfd pfd = { .fd = srv.listen_fd, .events = POLLIN, .revents = 0 };
		int pr = poll(&pfd, 1, 200);

		if (pr < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pr == 0)
			continue;
		int cfd = accept4(srv.listen_fd, NULL, NULL, SOCK_CLOEXEC);

		if (cfd < 0) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			continue;
		}
		int one = 1;
		struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };

		(void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		(void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		(void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

		struct soapy_client *slot = NULL;
		pthread_t old_thr;
		bool need_join = false;

		pthread_mutex_lock(&srv.cli_lock);
		for (int i = 0; i < SOAPY_MAX_CLIENTS; i++) {
			if (!srv.clients[i].used) {
				slot = &srv.clients[i];
				if (slot->thread_started) {
					old_thr = slot->thr;
					slot->thread_started = false;
					need_join = true;
				}
				memset(slot, 0, sizeof(*slot));
				slot->srv = &srv;
				slot->fd = cfd;
				slot->used = true;
				break;
			}
		}
		pthread_mutex_unlock(&srv.cli_lock);
		if (need_join)
			pthread_join(old_thr, NULL);

		if (!slot) {
			log_msg("max clients (%d) reached; dropping connection", SOAPY_MAX_CLIENTS);
			close(cfd);
			continue;
		}
		if (pthread_create(&slot->thr, NULL, client_thread_main, slot) != 0) {
			pthread_mutex_lock(&srv.cli_lock);
			slot->fd = -1;
			slot->used = false;
			pthread_mutex_unlock(&srv.cli_lock);
			close(cfd);
		} else {
			pthread_mutex_lock(&srv.cli_lock);
			slot->thread_started = true;
			pthread_mutex_unlock(&srv.cli_lock);
		}
	}

	/* Graceful shutdown: wake any blocked client I/O and join every started thread. */
	close(srv.listen_fd);
	srv.listen_fd = -1;
	pthread_mutex_lock(&srv.cli_lock);
	for (int i = 0; i < SOAPY_MAX_CLIENTS; i++) {
		if (srv.clients[i].used && srv.clients[i].fd >= 0)
			shutdown(srv.clients[i].fd, SHUT_RDWR);
	}
	pthread_mutex_unlock(&srv.cli_lock);

	for (int i = 0; i < SOAPY_MAX_CLIENTS; i++) {
		pthread_t thr;
		bool join_it = false;

		pthread_mutex_lock(&srv.cli_lock);
		if (srv.clients[i].thread_started) {
			thr = srv.clients[i].thr;
			srv.clients[i].thread_started = false;
			join_it = true;
		}
		pthread_mutex_unlock(&srv.cli_lock);
		if (join_it)
			pthread_join(thr, NULL);
	}
	soapy_radio_destroy(&srv.radio);
	pthread_mutex_destroy(&srv.cli_lock);
	pthread_mutex_destroy(&srv.status_lock);
	pthread_mutex_destroy(&srv.dev_lock);
	g_srv = NULL;
	return 0;
}
