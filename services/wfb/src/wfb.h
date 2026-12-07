// SPDX-License-Identifier: MIT
/*
 * W1700K OpenIPC / WFB-ng 5.8 GHz Digital HD FPV Live Player (w1700k-wfbd).
 * Companion daemon to w1700k-sniffd (127.0.0.1:57012 PCAPng stream) with zero
 * /dev/w1700k-sdr contention, GF(2^8) Cauchy Reed-Solomon FEC erasure recovery,
 * optional RFC 7539 ChaCha20-Poly1305 AEAD decryption, RTP/Annex-B H.264/H.265
 * NAL depacketizer, and single-thread poll() HTTP/WebSocket/SSE server (:57031).
 */
#ifndef W1700K_WFB_H
#define W1700K_WFB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define WFB_DEFAULT_PORT         57031
#define WFB_DEFAULT_SNIFFER_PORT 57012

/* WFB-ng wire packet types */
#define WFB_PACKET_DATA          0x01u
#define WFB_PACKET_KEY           0x02u

/* WFB-ng decrypted data shard header flags */
#define WFB_PACKET_FEC_ONLY      0x01u

/* WFB-ng FEC algorithm identifier */
#define WFB_FEC_TYPE_VDM_RS      0x01u

/* Bounded FEC & buffer limits (zero per-packet malloc) */
#define WFB_FEC_MAX_K            32u
#define WFB_FEC_MAX_N            64u
#define WFB_MAX_SHARD_SIZE       1500u
#define WFB_FEC_WINDOW           8u

/* WFB-ng header sizes */
#define WFB_BLOCK_HDR_LEN        9u   /* packet_type(1) + be64 data_nonce(8) */
#define WFB_KEY_HDR_LEN          13u  /* packet_type(1) + session_nonce(12) */
#define WFB_SESSION_DATA_LEN     48u  /* epoch(8) + ch(4) + fec(1) + k(1) + n(1) + rsv(1) + key(32) */
#define WFB_PKT_HDR_LEN          3u   /* flags(1) + be16 packet_size(2) */
#define WFB_AEAD_KEY_LEN         32u
#define WFB_AEAD_NONCE_LEN       12u
#define WFB_AEAD_TAG_LEN         16u

/* Video depacketizer limits */
#define WFB_MAX_NAL_SIZE         (256u * 1024u)
#define WFB_PARAM_MAX_LEN        512u

/* Multi-channel tracker limits */
#define WFB_MAX_CHANNELS         8u

/* Binary WebSocket frame header ('W','F','B','V', codec, flags, nal_type, rsv, be32 pts_ms) */
#define WFB_WS_HDR_LEN           12u
#define WFB_WS_FLAG_KEYFRAME     0x01u
#define WFB_WS_FLAG_PARAM_SET    0x02u
#define WFB_WS_FLAG_END_OF_AU    0x04u

enum wfb_codec {
	WFB_CODEC_UNKNOWN = 0,
	WFB_CODEC_H264    = 1,
	WFB_CODEC_H265    = 2
};

enum wfb_src_mode {
	WFB_SRC_SNIFFER = 0,
	WFB_SRC_REPLAY  = 1,
	WFB_SRC_DEMO    = 2
};

/* Parsed radio metadata + WFB payload slice from PCAPng / Radiotap / PPI / 802.11 */
struct wfb_rx_frame {
	uint32_t channel_id;
	uint16_t freq_mhz;
	int8_t   rssi_dbm;
	int8_t   noise_dbm;
	int      has_rssi;
	int      has_noise;
	uint16_t rate_500kbps;   /* in 0.5 Mbps units (e.g. 24 = 12.0 Mbps) */
	uint64_t ts_ms;
	const uint8_t *payload;
	size_t   payload_len;
};

/* ---- Crypto (wfb_crypto.c) ------------------------------------------------------------------- */

void wfb_secure_zero(void *ptr, size_t len);
int  wfb_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);

/* RFC 7539 ChaCha20-Poly1305 AEAD */
void wfb_aead_encrypt(const uint8_t key[WFB_AEAD_KEY_LEN],
		      const uint8_t nonce[WFB_AEAD_NONCE_LEN],
		      const uint8_t *aad, size_t aad_len,
		      const uint8_t *pt, size_t pt_len,
		      uint8_t *ct, uint8_t tag[WFB_AEAD_TAG_LEN]);

int  wfb_aead_decrypt(const uint8_t key[WFB_AEAD_KEY_LEN],
		      const uint8_t nonce[WFB_AEAD_NONCE_LEN],
		      const uint8_t *aad, size_t aad_len,
		      const uint8_t *ct, size_t ct_len,
		      const uint8_t tag[WFB_AEAD_TAG_LEN],
		      uint8_t *pt);

/* SHA-1 + Base64 for RFC 6455 WebSocket handshake */
void   wfb_sha1(const uint8_t *data, size_t len, uint8_t digest[20]);
size_t wfb_base64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap);
int    wfb_ws_accept_key(const char *client_key, char *out, size_t out_cap);

/* Hex/raw 32-byte key file loader (never logs key bytes) */
int    wfb_load_key_file(const char *path, uint8_t key_out[WFB_AEAD_KEY_LEN]);

/* ---- GF(2^8) Cauchy Reed-Solomon FEC (wfb_fec.c) --------------------------------------------- */

void wfb_fec_init_tables(void);

int  wfb_fec_encode(uint8_t k, uint8_t n,
		    const uint8_t *const *data_shards,
		    uint8_t *const *parity_shards,
		    size_t shard_len);

int  wfb_fec_decode(uint8_t k, uint8_t n,
		    const uint8_t *rx_indices,
		    const uint8_t *const *rx_shards,
		    uint8_t *const *out_data,
		    size_t shard_len);

typedef void (*wfb_fec_emit_fn)(void *ctx, const uint8_t *shard, size_t shard_len);

struct wfb_fec_block {
	uint64_t block_idx;
	uint64_t seen_mask;
	size_t   max_len;
	uint8_t  rx_count;
	uint8_t  completed;
	uint8_t  in_use;
	uint8_t  rx_idx[WFB_FEC_MAX_K];
	uint16_t rx_len[WFB_FEC_MAX_K];
	uint8_t  shards[WFB_FEC_MAX_K][WFB_MAX_SHARD_SIZE];
};

struct wfb_fec_rx {
	uint8_t  k;
	uint8_t  n;
	int      have_base;
	uint64_t base_block;
	uint64_t fec_recovered;
	uint64_t fec_lost;
	uint64_t blocks_ok;
	uint64_t blocks_lost;
	uint64_t dup_shards;
	struct wfb_fec_block ring[WFB_FEC_WINDOW];
	/* Scratch buffer for recovered shards (avoids stack allocation) */
	uint8_t  scratch[WFB_FEC_MAX_K][WFB_MAX_SHARD_SIZE];
};

void wfb_fec_rx_reset(struct wfb_fec_rx *rx, uint8_t k, uint8_t n);
int  wfb_fec_rx_push(struct wfb_fec_rx *rx, uint64_t block_idx, uint8_t frag_idx,
		     const uint8_t *data, size_t len,
		     wfb_fec_emit_fn emit, void *emit_ctx);
void wfb_fec_rx_flush(struct wfb_fec_rx *rx, wfb_fec_emit_fn emit, void *emit_ctx);

/* ---- RTP & Annex-B H.264/H.265 Depacketizer (wfb_video.c) ------------------------------------ */

typedef void (*wfb_nal_emit_fn)(void *ctx, enum wfb_codec codec, uint8_t flags,
				uint8_t nal_type, uint32_t pts_ms,
				const uint8_t *nal, size_t nal_len);

struct wfb_video {
	enum wfb_codec codec;
	enum wfb_codec forced_codec;
	char     codec_str[32];
	uint16_t width;
	uint16_t height;
	double   fps;
	uint64_t nal_count;
	uint64_t idr_count;
	uint64_t rtp_packets;
	uint64_t rtp_lost;
	uint64_t bytes_out;

	int      have_seq;
	uint16_t last_seq;
	uint32_t last_rtp_ts;
	int      have_rtp_ts;
	uint64_t frame_win_start_ms;
	uint32_t frame_win_count;

	/* Cached parameter sets for instant late-join WebCodecs decode */
	uint8_t  vps[WFB_PARAM_MAX_LEN];
	size_t   vps_len;
	uint8_t  sps[WFB_PARAM_MAX_LEN];
	size_t   sps_len;
	uint8_t  pps[WFB_PARAM_MAX_LEN];
	size_t   pps_len;

	/* Fragmentation Unit (FU-A / FU) reassembly buffer (heap-resident in engine) */
	int      fu_active;
	enum wfb_codec fu_codec;
	uint8_t  fu_nal_type;
	uint32_t fu_pts_ms;
	size_t   fu_len;
	uint8_t  fu_buf[WFB_MAX_NAL_SIZE];

	wfb_nal_emit_fn emit;
	void    *emit_ctx;
};

void wfb_video_init(struct wfb_video *v, wfb_nal_emit_fn emit, void *emit_ctx);
void wfb_video_reset(struct wfb_video *v);
void wfb_video_set_codec_hint(struct wfb_video *v, enum wfb_codec hint);
void wfb_video_feed_packet(struct wfb_video *v, const uint8_t *pkt, size_t len, uint64_t now_ms);
int  wfb_video_parse_h264_sps(const uint8_t *nal, size_t len,
			      uint16_t *width_out, uint16_t *height_out,
			      char *codec_str_out, size_t codec_cap);

/* Build valid minimal H.264 Baseline Annex-B SPS/PPS/IDR units for --demo */
size_t wfb_demo_build_sps(uint8_t *out, size_t cap);
size_t wfb_demo_build_pps(uint8_t *out, size_t cap);
size_t wfb_demo_build_idr(uint8_t *out, size_t cap, uint32_t frame_idx);

/* ---- PCAPng / Radiotap / PPI / 802.11 Parser (wfb_pcap.c) ------------------------------------ */

#define WFB_PCAP_BUF_MAX (256u * 1024u)

typedef void (*wfb_frame_cb)(void *ctx, const struct wfb_rx_frame *frame);

struct wfb_pcap_parser {
	uint8_t *buf;
	size_t   cap;
	size_t   len;
	int      format;      /* 0=detect, 1=pcapng, 2=classic pcap */
	uint32_t linktype;    /* 127=Radiotap, 192=PPI, 105=802.11 */
	uint64_t pcap_packets;
	uint64_t wfb_frames;
	uint64_t malformed_packets;
};

int  wfb_pcap_init(struct wfb_pcap_parser *p);
void wfb_pcap_free(struct wfb_pcap_parser *p);
void wfb_pcap_reset(struct wfb_pcap_parser *p);
void wfb_pcap_feed(struct wfb_pcap_parser *p, const uint8_t *data, size_t len,
		   uint64_t now_ms, wfb_frame_cb cb, void *cb_ctx);
int  wfb_parse_80211_packet(const uint8_t *pkt, size_t len, uint32_t linktype,
			    uint64_t now_ms, struct wfb_rx_frame *out);

/* ---- WFB-ng Protocol Engine & Channel Tracker (wfb_proto.c) ---------------------------------- */

struct wfb_channel_state {
	int      in_use;
	uint32_t channel_id;
	uint64_t epoch;
	uint8_t  fec_k;
	uint8_t  fec_n;
	int      encrypted;
	int      has_session_key;
	uint8_t  session_key[WFB_AEAD_KEY_LEN];

	uint16_t freq_mhz;
	int8_t   rssi_dbm;
	int8_t   snr_db;
	int      has_rssi;
	int      has_snr;
	uint16_t rate_500kbps;

	uint64_t rx_packets;
	uint64_t rx_bytes;
	uint64_t key_packets;
	uint64_t decrypt_errors;
	uint64_t last_seen_ms;
	uint64_t bps_win_start_ms;
	uint64_t bps_win_bytes;
	double   bitrate_kbps;
};

struct wfb_engine {
	int      has_gs_key;
	uint8_t  gs_key[WFB_AEAD_KEY_LEN];
	uint32_t channel_filter;     /* 0 = auto-select first active channel */
	uint32_t active_channel_id;
	int      active_slot;        /* -1 if none */

	uint8_t  default_fec_k;
	uint8_t  default_fec_n;

	uint64_t total_rx_packets;
	uint64_t total_rx_bytes;
	uint64_t total_key_packets;
	uint64_t total_decrypt_errors;
	uint64_t total_key_errors;

	struct wfb_channel_state channels[WFB_MAX_CHANNELS];
	struct wfb_fec_rx fec;
	struct wfb_video  video;

	/* Scratch decryption buffer (zero per-packet malloc, zero stack bloat) */
	uint8_t  dec_buf[WFB_MAX_SHARD_SIZE + 64u];
};

void wfb_engine_init(struct wfb_engine *e, wfb_nal_emit_fn nal_cb, void *nal_ctx);
void wfb_engine_destroy(struct wfb_engine *e);
void wfb_engine_reset_stats(struct wfb_engine *e);
void wfb_engine_set_gs_key(struct wfb_engine *e, const uint8_t key[WFB_AEAD_KEY_LEN]);
void wfb_engine_clear_gs_key(struct wfb_engine *e);
void wfb_engine_set_session_key(struct wfb_engine *e, uint32_t channel_id,
				uint8_t fec_k, uint8_t fec_n,
				const uint8_t session_key[WFB_AEAD_KEY_LEN]);
void wfb_engine_set_channel_filter(struct wfb_engine *e, uint32_t channel_id);
void wfb_engine_on_frame(struct wfb_engine *e, const struct wfb_rx_frame *f);

/* Helpers to pack WFB-ng wire frames (used by --demo and unit tests) */
size_t wfb_pack_key_packet(uint8_t *out, size_t cap,
			   uint64_t epoch, uint32_t channel_id,
			   uint8_t k, uint8_t n,
			   const uint8_t session_key[WFB_AEAD_KEY_LEN],
			   const uint8_t *gs_key, const uint8_t *nonce12);
size_t wfb_pack_data_packet(uint8_t *out, size_t cap,
			    uint64_t block_idx, uint8_t frag_idx,
			    const uint8_t *shard, size_t shard_len,
			    const uint8_t *session_key);

/* ---- Single-Thread HTTP / WebSocket / SSE Server (wfb_http.c) -------------------------------- */

#define WFB_HTTP_CLIENTS_MAX 24

struct wfb_app {
	struct wfb_engine     *engine;
	struct wfb_pcap_parser pcap;

	char     listen_addr[64];
	int      listen_port;
	int      bound_port;
	char     sniffer_host[64];
	int      sniffer_port;
	char     replay_path[256];
	int      replay_loop;
	char     status_path[256];
	char     port_file[256];
	char     key_path[256];

	enum wfb_src_mode src_mode;
	int      demo_enabled;
	int      sniffer_connected;
	int      sniffer_fd;
	uint64_t sniffer_next_retry_ms;

	int      replay_fd;
	int      replay_eof;

	uint32_t demo_frame_idx;
	uint64_t demo_block_idx;
	uint16_t demo_rtp_seq;
	uint32_t demo_rtp_ts;
	uint64_t demo_next_ms;

	char     state_str[32];
	char     error_str[128];
	uint64_t start_ms;
	uint64_t last_status_write_ms;

	struct wfb_http_srv *http;
};

struct wfb_http_srv *wfb_http_create(struct wfb_app *app);
void wfb_http_destroy(struct wfb_http_srv *srv);
int  wfb_http_listen(struct wfb_http_srv *srv, const char *addr, int port, int *bound_port_out);
void wfb_http_broadcast_nal(struct wfb_http_srv *srv, enum wfb_codec codec,
			    uint8_t flags, uint8_t nal_type, uint32_t pts_ms,
			    const uint8_t *nal, size_t nal_len);
int  wfb_http_ws_client_count(const struct wfb_http_srv *srv);
int  wfb_http_sse_client_count(const struct wfb_http_srv *srv);
int  wfb_build_status_json(struct wfb_app *app, char *buf, size_t cap);
void wfb_http_step(struct wfb_http_srv *srv, int extra_fd, short extra_ev,
		   short *extra_rev_out, int timeout_ms);

uint64_t wfb_now_ms(void);

#endif /* W1700K_WFB_H */
