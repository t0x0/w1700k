// SPDX-License-Identifier: MIT
/*
 * w1700k-wfbd — OpenIPC / WFB-ng 5.8 GHz Digital HD FPV Live Player Daemon (:57031).
 *
 * Companion to w1700k-sniffd (connects to 127.0.0.1:57012 PCAPng stream with zero
 * /dev/w1700k-sdr contention), plus --replay <file.pcapng> and --demo modes.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "wfb.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stopping;

static void on_signal(int sig)
{
	(void)sig;
	g_stopping = 1;
}

uint64_t wfb_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-wfbd: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static void write_status_file(struct wfb_app *app)
{
	if (!app->status_path[0])
		return;
	char *buf = malloc(16384u);

	if (!buf)
		return;
	int n = wfb_build_status_json(app, buf, 16384u);

	if (n > 0) {
		char tmp[320];
		int tn = snprintf(tmp, sizeof(tmp), "%s.tmp", app->status_path);

		if (tn > 0 && (size_t)tn < sizeof(tmp)) {
			FILE *fp = fopen(tmp, "wb");

			if (fp) {
				int err = (fwrite(buf, 1, (size_t)n, fp) != (size_t)n) || ferror(fp);
				int cerr = fclose(fp);

				if (err || cerr != 0 || rename(tmp, app->status_path) != 0)
					(void)unlink(tmp);
			}
		}
	}
	free(buf);
}

static void write_port_file(const char *path, int port)
{
	if (!path || !path[0])
		return;
	char tmp[320];
	int tn = snprintf(tmp, sizeof(tmp), "%s.tmp", path);

	if (tn <= 0 || (size_t)tn >= sizeof(tmp))
		return;
	FILE *fp = fopen(tmp, "wb");

	if (fp) {
		int err = (fprintf(fp, "%d\n", port) < 0) || ferror(fp);
		int cerr = fclose(fp);

		if (err || cerr != 0 || rename(tmp, path) != 0)
			(void)unlink(tmp);
	}
}

/* ---- Callbacks Connecting Pipeline Stages ---------------------------------------------------- */

static void on_pcap_frame(void *ctx, const struct wfb_rx_frame *f)
{
	struct wfb_app *app = ctx;

	wfb_engine_on_frame(app->engine, f);
}

static void on_video_nal(void *ctx, enum wfb_codec codec, uint8_t flags,
			 uint8_t nal_type, uint32_t pts_ms,
			 const uint8_t *nal, size_t nal_len)
{
	struct wfb_app *app = ctx;

	wfb_http_broadcast_nal(app->http, codec, flags, nal_type, pts_ms, nal, nal_len);
}

/* ---- Non-Blocking TCP Sniffer Client (:57012) ------------------------------------------------ */

static int sniffer_start_connect(const char *host, int port)
{
	char port_s[16];
	struct addrinfo hints, *res = NULL;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	snprintf(port_s, sizeof(port_s), "%d", port);
	if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res)
		return -1;

	int fd = socket(res->ai_family, res->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
			res->ai_protocol);

	if (fd >= 0) {
		int r = connect(fd, res->ai_addr, res->ai_addrlen);

		if (r != 0 && errno != EINPROGRESS) {
			close(fd);
			fd = -1;
		}
	}
	freeaddrinfo(res);
	return fd;
}

static void sniffer_disconnect(struct wfb_app *app, uint64_t now)
{
	if (app->sniffer_fd >= 0) {
		close(app->sniffer_fd);
		app->sniffer_fd = -1;
	}
	app->sniffer_connected = 0;
	app->sniffer_next_retry_ms = now + 1000u;
	wfb_pcap_reset(&app->pcap);
}

/* ---- Hardware-Free --demo Pipeline Generator ------------------------------------------------- */

struct demo_ctx {
	uint8_t idr_buf[20480];
	uint8_t shards[12][WFB_MAX_SHARD_SIZE];
	size_t  shard_lens[8];
	uint8_t wire[WFB_MAX_SHARD_SIZE + 128u];
	uint8_t rtp_buf[WFB_MAX_SHARD_SIZE];
	uint8_t shard_count;
};

static void wr_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xffu);
}

static void wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)(v & 0xffu);
}

static void demo_flush_fec_block(struct wfb_app *app, struct demo_ctx *dc,
				 uint32_t ch_id, uint64_t now)
{
	const uint8_t k = 8u;
	const uint8_t n = 12u;

	if (dc->shard_count == 0)
		return;
	while (dc->shard_count < k) {
		/* Pad remaining shards in block with WFB_PACKET_FEC_ONLY */
		dc->shards[dc->shard_count][0] = WFB_PACKET_FEC_ONLY;
		dc->shards[dc->shard_count][1] = 0;
		dc->shards[dc->shard_count][2] = 0;
		dc->shard_lens[dc->shard_count] = WFB_PKT_HDR_LEN;
		dc->shard_count++;
	}
	size_t max_len = 0;

	for (uint8_t i = 0; i < k; i++) {
		if (dc->shard_lens[i] > max_len)
			max_len = dc->shard_lens[i];
	}
	const uint8_t *dptrs[8];
	uint8_t *pptrs[4];

	for (uint8_t i = 0; i < k; i++) {
		if (dc->shard_lens[i] < max_len)
			memset(dc->shards[i] + dc->shard_lens[i], 0, max_len - dc->shard_lens[i]);
		dptrs[i] = dc->shards[i];
	}
	for (uint8_t p = 0; p < (n - k); p++)
		pptrs[p] = dc->shards[k + p];

	if (wfb_fec_encode(k, n, dptrs, pptrs, max_len) == 0) {
		/* Intentionally drop 2 data shards per block to exercise real RS FEC recovery */
		uint8_t drop_a = (uint8_t)(app->demo_block_idx % k);
		uint8_t drop_b = (uint8_t)((app->demo_block_idx + 3u) % k);

		for (uint8_t idx = 0; idx < n; idx++) {
			if (idx == drop_a || idx == drop_b)
				continue;
			size_t slen = (idx < k) ? dc->shard_lens[idx] : max_len;
			size_t wlen = wfb_pack_data_packet(dc->wire, sizeof(dc->wire),
							   app->demo_block_idx, idx,
							   dc->shards[idx], slen, NULL);

			if (wlen > 0) {
				struct wfb_rx_frame rf;

				memset(&rf, 0, sizeof(rf));
				rf.channel_id = ch_id;
				rf.freq_mhz = 5745u;
				rf.rssi_dbm = (int8_t)(-54 + (int)(app->demo_frame_idx % 5u));
				rf.noise_dbm = -95;
				rf.has_rssi = 1;
				rf.has_noise = 1;
				rf.rate_500kbps = 36u; /* 18.0 Mbps */
				rf.ts_ms = now;
				rf.payload = dc->wire;
				rf.payload_len = wlen;
				wfb_engine_on_frame(app->engine, &rf);
			}
		}
	}
	app->demo_block_idx++;
	dc->shard_count = 0;
}

static void demo_push_rtp(struct wfb_app *app, struct demo_ctx *dc,
			  uint32_t ch_id, const uint8_t *pl, size_t pl_len,
			  int marker, uint64_t now)
{
	if (pl_len + 12u + WFB_PKT_HDR_LEN > WFB_MAX_SHARD_SIZE)
		return;
	uint8_t *dst = dc->shards[dc->shard_count];

	dst[0] = 0; /* flags = normal video packet */
	wr_be16(dst + 1, (uint16_t)(12u + pl_len));
	uint8_t *rtp = dst + WFB_PKT_HDR_LEN;

	rtp[0] = 0x80u;
	rtp[1] = (uint8_t)(96u | (marker ? 0x80u : 0u));
	wr_be16(rtp + 2, app->demo_rtp_seq++);
	wr_be32(rtp + 4, app->demo_rtp_ts);
	wr_be32(rtp + 8, 0x57464231u);
	memcpy(rtp + 12, pl, pl_len);

	dc->shard_lens[dc->shard_count] = WFB_PKT_HDR_LEN + 12u + pl_len;
	dc->shard_count++;
	if (dc->shard_count == 8u)
		demo_flush_fec_block(app, dc, ch_id, now);
}

static void demo_emit_frame(struct wfb_app *app, struct demo_ctx *dc, uint64_t now)
{
	const uint32_t ch_id = 0x76696400u; /* link_id 0x766964, video radio_port 0 */

	/* Periodically emit plaintext WFB_PACKET_KEY session announcement */
	if ((app->demo_frame_idx % 10u) == 0) {
		size_t klen = wfb_pack_key_packet(dc->wire, sizeof(dc->wire),
						  1ull, ch_id, 8u, 12u, NULL, NULL, NULL);
		struct wfb_rx_frame rf;

		memset(&rf, 0, sizeof(rf));
		rf.channel_id = ch_id;
		rf.freq_mhz = 5745u;
		rf.rssi_dbm = -52;
		rf.noise_dbm = -95;
		rf.has_rssi = 1;
		rf.has_noise = 1;
		rf.rate_500kbps = 36u;
		rf.ts_ms = now;
		rf.payload = dc->wire;
		rf.payload_len = klen;
		wfb_engine_on_frame(app->engine, &rf);
	}

	uint8_t sps[64], pps[32];
	size_t sps_len = wfb_demo_build_sps(sps, sizeof(sps));
	size_t pps_len = wfb_demo_build_pps(pps, sizeof(pps));
	size_t idr_len = wfb_demo_build_idr(dc->idr_buf, sizeof(dc->idr_buf), app->demo_frame_idx);

	dc->shard_count = 0;
	if (sps_len > 0)
		demo_push_rtp(app, dc, ch_id, sps, sps_len, 0, now);
	if (pps_len > 0)
		demo_push_rtp(app, dc, ch_id, pps, pps_len, 0, now);

	/* Fragment IDR via RFC 6184 FU-A (1200-byte chunks) */
	if (idr_len > 1u) {
		uint8_t nal_hdr = dc->idr_buf[0];
		size_t pos = 1u;
		const size_t max_frag = 1200u;

		while (pos < idr_len) {
			size_t chunk = idr_len - pos;

			if (chunk > max_frag)
				chunk = max_frag;
			int is_start = (pos == 1u);
			int is_end   = (pos + chunk >= idr_len);

			dc->rtp_buf[0] = (uint8_t)((nal_hdr & 0xe0u) | 28u); /* FU-A */
			dc->rtp_buf[1] = (uint8_t)((is_start ? 0x80u : 0u) |
						   (is_end ? 0x40u : 0u) |
						   (nal_hdr & 0x1fu));
			memcpy(dc->rtp_buf + 2, dc->idr_buf + pos, chunk);
			demo_push_rtp(app, dc, ch_id, dc->rtp_buf, 2u + chunk, is_end, now);
			pos += chunk;
		}
	}
	demo_flush_fec_block(app, dc, ch_id, now);
	app->demo_frame_idx++;
	app->demo_rtp_ts += 9000u; /* 10 fps @ 90 kHz clock */
}

/* ---- CLI & Main Event Loop ------------------------------------------------------------------- */

static void usage(FILE *out)
{
	fprintf(out,
		"usage: w1700k-wfbd [options]\n"
		"  --listen ADDR        HTTP/WS listen address (default 0.0.0.0)\n"
		"  --port N             HTTP/WS port (default 57031; 0 = ephemeral)\n"
		"  --sniffer-host HOST  w1700k-sniffd TCP host (default 127.0.0.1)\n"
		"  --sniffer-port N     w1700k-sniffd PCAPng TCP port (default 57012)\n"
		"  --replay FILE        Read offline PCAPng/PCAP capture file\n"
		"  --loop               Loop --replay file continuously\n"
		"  --demo               Run synthetic H.264 WFB-ng RS FEC demo stream\n"
		"  --channel-id N       Lock to specific WFB-ng channel_id (dec or 0x hex)\n"
		"  --key-file PATH      Optional 32-byte raw or 64-hex GS ChaCha20-Poly1305 key\n"
		"  --status FILE        Write periodic status JSON file\n"
		"  --port-file FILE     Write bound HTTP port to FILE\n");
}

static int parse_int_arg(const char *s, int lo, int hi, int *out)
{
	char *end = NULL;

	errno = 0;
	long v = strtol(s, &end, 10);

	if (!s || !s[0] || end == s || *end != '\0' || errno == ERANGE || v < lo || v > hi)
		return -1;
	*out = (int)v;
	return 0;
}

int main(int argc, char **argv)
{
	struct wfb_app *app = calloc(1, sizeof(*app));
	struct wfb_engine *engine = calloc(1, sizeof(*engine));
	struct demo_ctx *demo = calloc(1, sizeof(*demo));
	uint8_t *io_buf = malloc(16384u);

	if (!app || !engine || !demo || !io_buf) {
		say("out of memory");
		free(app);
		free(engine);
		free(demo);
		free(io_buf);
		return 1;
	}

	app->engine = engine;
	snprintf(app->listen_addr, sizeof(app->listen_addr), "0.0.0.0");
	app->listen_port = WFB_DEFAULT_PORT;
	snprintf(app->sniffer_host, sizeof(app->sniffer_host), "127.0.0.1");
	app->sniffer_port = WFB_DEFAULT_SNIFFER_PORT;
	app->sniffer_fd = -1;
	app->replay_fd = -1;
	snprintf(app->state_str, sizeof(app->state_str), "starting");

	wfb_engine_init(engine, on_video_nal, app);
	if (wfb_pcap_init(&app->pcap) != 0) {
		say("failed to allocate pcap parser");
		goto out_err;
	}

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];

		if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
			usage(stdout);
			goto out_ok;
		} else if (strcmp(a, "--demo") == 0) {
			app->demo_enabled = 1;
			app->src_mode = WFB_SRC_DEMO;
		} else if (strcmp(a, "--loop") == 0) {
			app->replay_loop = 1;
		} else if (i + 1 < argc) {
			const char *v = argv[++i];

			if (strcmp(a, "--listen") == 0) {
				snprintf(app->listen_addr, sizeof(app->listen_addr), "%s", v);
			} else if (strcmp(a, "--port") == 0) {
				if (parse_int_arg(v, 0, 65535, &app->listen_port) != 0) {
					say("invalid --port: %s", v);
					goto out_err;
				}
			} else if (strcmp(a, "--sniffer-host") == 0) {
				snprintf(app->sniffer_host, sizeof(app->sniffer_host), "%s", v);
			} else if (strcmp(a, "--sniffer-port") == 0) {
				if (parse_int_arg(v, 1, 65535, &app->sniffer_port) != 0) {
					say("invalid --sniffer-port: %s", v);
					goto out_err;
				}
			} else if (strcmp(a, "--replay") == 0) {
				snprintf(app->replay_path, sizeof(app->replay_path), "%s", v);
				if (!app->demo_enabled)
					app->src_mode = WFB_SRC_REPLAY;
			} else if (strcmp(a, "--channel-id") == 0) {
				char *end = NULL;

				errno = 0;
				unsigned long cid = strtoul(v, &end, 0);

				if (end == v || *end != '\0' || errno == ERANGE || cid > 0xfffffffful) {
					say("invalid --channel-id: %s", v);
					goto out_err;
				}
				wfb_engine_set_channel_filter(engine, (uint32_t)cid);
			} else if (strcmp(a, "--key-file") == 0) {
				snprintf(app->key_path, sizeof(app->key_path), "%s", v);
			} else if (strcmp(a, "--status") == 0) {
				snprintf(app->status_path, sizeof(app->status_path), "%s", v);
			} else if (strcmp(a, "--port-file") == 0) {
				snprintf(app->port_file, sizeof(app->port_file), "%s", v);
			} else {
				say("unknown option: %s", a);
				goto out_err;
			}
		} else {
			say("missing value or unknown option: %s", a);
			goto out_err;
		}
	}

	if (app->key_path[0]) {
		uint8_t key[WFB_AEAD_KEY_LEN];

		if (wfb_load_key_file(app->key_path, key) != 0) {
			say("failed to load valid 32-byte key from %s", app->key_path);
			wfb_secure_zero(key, sizeof(key));
			goto out_err;
		}
		wfb_engine_set_gs_key(engine, key);
		wfb_secure_zero(key, sizeof(key));
	}

	if (app->replay_path[0]) {
		app->replay_fd = open(app->replay_path, O_RDONLY | O_CLOEXEC);
		if (app->replay_fd < 0) {
			say("cannot open replay file %s: %s", app->replay_path, strerror(errno));
			goto out_err;
		}
	}

	app->http = wfb_http_create(app);
	if (!app->http) {
		say("failed to allocate HTTP server");
		goto out_err;
	}
	if (wfb_http_listen(app->http, app->listen_addr, app->listen_port, &app->bound_port) != 0) {
		say("failed to listen on %s:%d: %s", app->listen_addr, app->listen_port, strerror(errno));
		goto out_err;
	}

	signal(SIGPIPE, SIG_IGN);
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	app->start_ms = wfb_now_ms();
	app->demo_next_ms = app->start_ms;
	snprintf(app->state_str, sizeof(app->state_str), "running");
	write_port_file(app->port_file, app->bound_port);
	write_status_file(app);

	while (!g_stopping) {
		uint64_t now = wfb_now_ms();
		int extra_fd = -1;
		short extra_ev = 0;
		short extra_rev = 0;
		int poll_ms = 50;

		if (app->demo_enabled) {
			if (app->sniffer_fd >= 0)
				sniffer_disconnect(app, now);
			if (now >= app->demo_next_ms) {
				demo_emit_frame(app, demo, now);
				app->demo_next_ms = now + 100u; /* 10 fps synthetic HD demo */
			}
			poll_ms = 25;
		} else if (app->src_mode == WFB_SRC_REPLAY) {
			if (app->sniffer_fd >= 0)
				sniffer_disconnect(app, now);
			if (app->replay_fd >= 0 && !app->replay_eof) {
				ssize_t n = read(app->replay_fd, io_buf, 16384u);

				if (n > 0) {
					wfb_pcap_feed(&app->pcap, io_buf, (size_t)n, now,
						      on_pcap_frame, app);
					poll_ms = 5;
				} else if (n == 0) {
					if (app->replay_loop) {
						lseek(app->replay_fd, 0, SEEK_SET);
						wfb_pcap_reset(&app->pcap);
						wfb_fec_rx_reset(&engine->fec, engine->fec.k, engine->fec.n);
						engine->video.have_seq = 0;
						engine->video.fu_active = 0;
						poll_ms = 25;
					} else {
						app->replay_eof = 1;
					}
				} else if (errno != EINTR) {
					app->replay_eof = 1;
				}
			}
		} else {
			/* Live companion mode: connect/read w1700k-sniffd TCP PCAPng stream */
			if (app->sniffer_fd < 0 && now >= app->sniffer_next_retry_ms) {
				app->sniffer_fd = sniffer_start_connect(app->sniffer_host,
									app->sniffer_port);
				if (app->sniffer_fd < 0)
					app->sniffer_next_retry_ms = now + 1000u;
			}
			if (app->sniffer_fd >= 0) {
				extra_fd = app->sniffer_fd;
				extra_ev = app->sniffer_connected ? POLLIN : (POLLOUT | POLLIN);
			}
		}

		wfb_http_step(app->http, extra_fd, extra_ev, &extra_rev, poll_ms);

		if (extra_fd >= 0 && extra_rev != 0 && app->sniffer_fd == extra_fd) {
			now = wfb_now_ms();
			if (!app->sniffer_connected) {
				int so_err = 0;
				socklen_t slen = sizeof(so_err);

				if ((extra_rev & (POLLERR | POLLHUP)) ||
				    getsockopt(app->sniffer_fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 ||
				    so_err != 0) {
					sniffer_disconnect(app, now);
				} else {
					app->sniffer_connected = 1;
					wfb_pcap_reset(&app->pcap);
				}
			}
			if (app->sniffer_connected && (extra_rev & (POLLIN | POLLHUP))) {
				for (int iter = 0; iter < 8; iter++) {
					ssize_t got = recv(app->sniffer_fd, io_buf, 16384u, 0);

					if (got > 0) {
						wfb_pcap_feed(&app->pcap, io_buf, (size_t)got,
							      now, on_pcap_frame, app);
					} else if (got == 0) {
						sniffer_disconnect(app, now);
						break;
					} else if (errno == EAGAIN || errno == EWOULDBLOCK) {
						break;
					} else if (errno != EINTR) {
						sniffer_disconnect(app, now);
						break;
					}
				}
			}
		}

		now = wfb_now_ms();
		if (now >= app->last_status_write_ms + 1000u) {
			app->last_status_write_ms = now;
			write_status_file(app);
		}
	}

	snprintf(app->state_str, sizeof(app->state_str), "stopped");
	write_status_file(app);

out_ok:
	if (app->sniffer_fd >= 0)
		close(app->sniffer_fd);
	if (app->replay_fd >= 0)
		close(app->replay_fd);
	wfb_http_destroy(app->http);
	wfb_pcap_free(&app->pcap);
	wfb_engine_destroy(engine);
	free(io_buf);
	free(demo);
	free(engine);
	free(app);
	return 0;

out_err:
	if (app->sniffer_fd >= 0)
		close(app->sniffer_fd);
	if (app->replay_fd >= 0)
		close(app->replay_fd);
	wfb_http_destroy(app->http);
	wfb_pcap_free(&app->pcap);
	wfb_engine_destroy(engine);
	free(io_buf);
	free(demo);
	free(engine);
	free(app);
	return 1;
}
