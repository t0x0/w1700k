// SPDX-License-Identifier: MIT
/*
 * WFB-ng Protocol Demux & Multi-Channel Session Tracker (wfb_proto.c):
 *   - Tracks active channel_id sessions (link_id << 8 | radio_port)
 *   - Handles WFB_PACKET_KEY (0x02) and WFB_PACKET_DATA (0x01)
 *   - Supports both plaintext/unencrypted streams and RFC 7539 ChaCha20-Poly1305 AEAD
 *   - Feeds active video channel shards through GF(2^8) RS FEC -> RTP/Annex-B depacketizer
 */
#include "wfb.h"

#include <string.h>

static uint16_t rd_be16(const uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static uint32_t rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint64_t rd_be64(const uint8_t *p)
{
	return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

static void wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)(v & 0xffu);
}

static void wr_be64(uint8_t *p, uint64_t v)
{
	wr_be32(p, (uint32_t)(v >> 32));
	wr_be32(p + 4, (uint32_t)(v & 0xffffffffu));
}

static int is_all_zero(const uint8_t *p, size_t n)
{
	uint8_t acc = 0;

	for (size_t i = 0; i < n; i++)
		acc |= p[i];
	return acc == 0;
}

/* ---- Wire Packers (for --demo and tests) ----------------------------------------------------- */

size_t wfb_pack_key_packet(uint8_t *out, size_t cap,
			   uint64_t epoch, uint32_t channel_id,
			   uint8_t k, uint8_t n,
			   const uint8_t session_key[WFB_AEAD_KEY_LEN],
			   const uint8_t *gs_key, const uint8_t *nonce12)
{
	size_t needed = WFB_KEY_HDR_LEN + WFB_SESSION_DATA_LEN + (gs_key ? WFB_AEAD_TAG_LEN : 0u);

	if (!out || cap < needed)
		return 0;

	uint8_t plain[WFB_SESSION_DATA_LEN];

	memset(plain, 0, sizeof(plain));
	wr_be64(plain + 0, epoch);
	wr_be32(plain + 8, channel_id);
	plain[12] = WFB_FEC_TYPE_VDM_RS;
	plain[13] = k;
	plain[14] = n;
	plain[15] = 0;
	if (session_key)
		memcpy(plain + 16, session_key, WFB_AEAD_KEY_LEN);

	out[0] = WFB_PACKET_KEY;
	if (gs_key && nonce12) {
		memcpy(out + 1, nonce12, WFB_AEAD_NONCE_LEN);
		wfb_aead_encrypt(gs_key, nonce12, out, WFB_KEY_HDR_LEN,
				 plain, sizeof(plain),
				 out + WFB_KEY_HDR_LEN,
				 out + WFB_KEY_HDR_LEN + WFB_SESSION_DATA_LEN);
	} else {
		memset(out + 1, 0, WFB_AEAD_NONCE_LEN);
		memcpy(out + WFB_KEY_HDR_LEN, plain, sizeof(plain));
	}
	wfb_secure_zero(plain, sizeof(plain));
	return needed;
}

size_t wfb_pack_data_packet(uint8_t *out, size_t cap,
			    uint64_t block_idx, uint8_t frag_idx,
			    const uint8_t *shard, size_t shard_len,
			    const uint8_t *session_key)
{
	size_t needed = WFB_BLOCK_HDR_LEN + shard_len + (session_key ? WFB_AEAD_TAG_LEN : 0u);

	if (!out || !shard || shard_len == 0 || cap < needed)
		return 0;

	uint64_t data_nonce = (block_idx << 8) | (uint64_t)frag_idx;

	out[0] = WFB_PACKET_DATA;
	wr_be64(out + 1, data_nonce);

	if (session_key) {
		uint8_t nonce12[WFB_AEAD_NONCE_LEN];

		memset(nonce12, 0, 4);
		memcpy(nonce12 + 4, out + 1, 8);
		wfb_aead_encrypt(session_key, nonce12, out, WFB_BLOCK_HDR_LEN,
				 shard, shard_len,
				 out + WFB_BLOCK_HDR_LEN,
				 out + WFB_BLOCK_HDR_LEN + shard_len);
	} else {
		memcpy(out + WFB_BLOCK_HDR_LEN, shard, shard_len);
	}
	return needed;
}

/* ---- Engine Lifecycle ------------------------------------------------------------------------ */

void wfb_engine_init(struct wfb_engine *e, wfb_nal_emit_fn nal_cb, void *nal_ctx)
{
	if (!e)
		return;
	memset(e, 0, sizeof(*e));
	e->active_slot = -1;
	e->default_fec_k = 8u;
	e->default_fec_n = 12u;
	wfb_fec_init_tables();
	wfb_fec_rx_reset(&e->fec, e->default_fec_k, e->default_fec_n);
	wfb_video_init(&e->video, nal_cb, nal_ctx);
}

void wfb_engine_destroy(struct wfb_engine *e)
{
	if (!e)
		return;
	wfb_secure_zero(e->gs_key, sizeof(e->gs_key));
	for (size_t i = 0; i < WFB_MAX_CHANNELS; i++)
		wfb_secure_zero(e->channels[i].session_key, sizeof(e->channels[i].session_key));
	wfb_secure_zero(e->dec_buf, sizeof(e->dec_buf));
	e->has_gs_key = 0;
}

void wfb_engine_reset_stats(struct wfb_engine *e)
{
	if (!e)
		return;
	e->total_rx_packets = 0;
	e->total_rx_bytes = 0;
	e->total_key_packets = 0;
	e->total_decrypt_errors = 0;
	e->total_key_errors = 0;
	e->fec.fec_recovered = 0;
	e->fec.fec_lost = 0;
	e->fec.blocks_ok = 0;
	e->fec.blocks_lost = 0;
	e->fec.dup_shards = 0;
	for (size_t i = 0; i < WFB_MAX_CHANNELS; i++) {
		if (!e->channels[i].in_use)
			continue;
		e->channels[i].rx_packets = 0;
		e->channels[i].rx_bytes = 0;
		e->channels[i].key_packets = 0;
		e->channels[i].decrypt_errors = 0;
		e->channels[i].bps_win_bytes = 0;
		e->channels[i].bps_win_start_ms = 0;
		e->channels[i].bitrate_kbps = 0.0;
	}
	e->video.nal_count = 0;
	e->video.idr_count = 0;
	e->video.rtp_packets = 0;
	e->video.rtp_lost = 0;
	e->video.bytes_out = 0;
	e->video.fps = 0.0;
	e->video.frame_win_count = 0;
	e->video.frame_win_start_ms = 0;
}

void wfb_engine_set_gs_key(struct wfb_engine *e, const uint8_t key[WFB_AEAD_KEY_LEN])
{
	if (!e || !key)
		return;
	memcpy(e->gs_key, key, WFB_AEAD_KEY_LEN);
	e->has_gs_key = 1;
}

void wfb_engine_clear_gs_key(struct wfb_engine *e)
{
	if (!e)
		return;
	wfb_secure_zero(e->gs_key, sizeof(e->gs_key));
	e->has_gs_key = 0;
}

static struct wfb_channel_state *find_or_alloc_channel(struct wfb_engine *e,
						       uint32_t channel_id,
						       uint64_t now_ms,
						       int *slot_out)
{
	int free_idx = -1;
	int oldest_idx = -1;
	uint64_t oldest_ms = UINT64_MAX;

	for (int i = 0; i < (int)WFB_MAX_CHANNELS; i++) {
		if (e->channels[i].in_use) {
			if (e->channels[i].channel_id == channel_id) {
				if (slot_out)
					*slot_out = i;
				return &e->channels[i];
			}
			if (i != e->active_slot &&
			    (oldest_idx < 0 || e->channels[i].last_seen_ms < oldest_ms)) {
				oldest_ms = e->channels[i].last_seen_ms;
				oldest_idx = i;
			}
		} else if (free_idx < 0) {
			free_idx = i;
		}
	}
	int idx = (free_idx >= 0) ? free_idx : (oldest_idx >= 0 ? oldest_idx : 0);
	struct wfb_channel_state *ch = &e->channels[idx];

	wfb_secure_zero(ch->session_key, sizeof(ch->session_key));
	memset(ch, 0, sizeof(*ch));
	ch->in_use = 1;
	ch->channel_id = channel_id;
	ch->fec_k = e->default_fec_k;
	ch->fec_n = e->default_fec_n;
	ch->last_seen_ms = now_ms;
	ch->bps_win_start_ms = now_ms;
	if (slot_out)
		*slot_out = idx;
	return ch;
}

void wfb_engine_set_session_key(struct wfb_engine *e, uint32_t channel_id,
				uint8_t fec_k, uint8_t fec_n,
				const uint8_t session_key[WFB_AEAD_KEY_LEN])
{
	if (!e || !session_key || fec_k == 0 || fec_k > WFB_FEC_MAX_K ||
	    fec_n < fec_k || fec_n > WFB_FEC_MAX_N)
		return;
	int slot = -1;
	struct wfb_channel_state *ch = find_or_alloc_channel(e, channel_id, 0, &slot);

	ch->fec_k = fec_k;
	ch->fec_n = fec_n;
	memcpy(ch->session_key, session_key, WFB_AEAD_KEY_LEN);
	ch->has_session_key = 1;
	ch->encrypted = 1;
	if (e->active_slot == slot)
		wfb_fec_rx_reset(&e->fec, fec_k, fec_n);
}

void wfb_engine_set_channel_filter(struct wfb_engine *e, uint32_t channel_id)
{
	if (!e)
		return;
	if (e->channel_filter == channel_id)
		return;
	e->channel_filter = channel_id;
	e->active_slot = -1;
	e->active_channel_id = 0;
	wfb_video_reset(&e->video);

	if (channel_id != 0) {
		for (int i = 0; i < (int)WFB_MAX_CHANNELS; i++) {
			if (e->channels[i].in_use && e->channels[i].channel_id == channel_id) {
				e->active_slot = i;
				e->active_channel_id = channel_id;
				wfb_fec_rx_reset(&e->fec, e->channels[i].fec_k, e->channels[i].fec_n);
				break;
			}
		}
	}
}

/* Callback invoked for each recovered WFB-ng data shard */
struct shard_emit_ctx {
	struct wfb_engine *e;
	uint64_t now_ms;
};

static void on_recovered_shard(void *ctx, const uint8_t *shard, size_t shard_len)
{
	struct shard_emit_ctx *sc = ctx;

	if (!shard || shard_len < WFB_PKT_HDR_LEN)
		return;
	uint8_t flags = shard[0];

	if (flags & WFB_PACKET_FEC_ONLY)
		return; /* FEC padding packet */
	uint16_t pkt_len = rd_be16(shard + 1);

	if (pkt_len == 0 || (size_t)pkt_len + WFB_PKT_HDR_LEN > shard_len)
		return;
	wfb_video_feed_packet(&sc->e->video, shard + WFB_PKT_HDR_LEN, pkt_len, sc->now_ms);
}

static void handle_key_packet(struct wfb_engine *e, struct wfb_channel_state *ch,
			      int slot, const struct wfb_rx_frame *f)
{
	const uint8_t *p = f->payload;
	size_t len = f->payload_len;
	uint8_t plain[WFB_SESSION_DATA_LEN];
	int encrypted = 0;

	if (e->has_gs_key) {
		if (len != WFB_KEY_HDR_LEN + WFB_SESSION_DATA_LEN + WFB_AEAD_TAG_LEN) {
			e->total_key_errors++;
			ch->decrypt_errors++;
			return;
		}
		const uint8_t *nonce12 = p + 1;
		const uint8_t *ct = p + WFB_KEY_HDR_LEN;
		const uint8_t *tag = ct + WFB_SESSION_DATA_LEN;

		if (wfb_aead_decrypt(e->gs_key, nonce12, p, WFB_KEY_HDR_LEN,
				     ct, WFB_SESSION_DATA_LEN, tag, plain) != 0) {
			e->total_key_errors++;
			ch->decrypt_errors++;
			return;
		}
		encrypted = !is_all_zero(plain + 16, WFB_AEAD_KEY_LEN);
	} else {
		/* Unencrypted / plaintext session announcement */
		if (len != WFB_KEY_HDR_LEN + WFB_SESSION_DATA_LEN) {
			/* Likely an encrypted key packet received while no GS key is configured */
			e->total_key_errors++;
			return;
		}
		if (!is_all_zero(p + 1, WFB_AEAD_NONCE_LEN)) {
			e->total_key_errors++;
			return;
		}
		memcpy(plain, p + WFB_KEY_HDR_LEN, WFB_SESSION_DATA_LEN);
		encrypted = 0;
	}

	uint64_t epoch   = rd_be64(plain + 0);
	uint32_t ch_id   = rd_be32(plain + 8);
	uint8_t fec_type = plain[12];
	uint8_t fec_k    = plain[13];
	uint8_t fec_n    = plain[14];

	if (ch_id != f->channel_id || fec_type != WFB_FEC_TYPE_VDM_RS ||
	    fec_k == 0 || fec_k > WFB_FEC_MAX_K || fec_n < fec_k || fec_n > WFB_FEC_MAX_N) {
		wfb_secure_zero(plain, sizeof(plain));
		e->total_key_errors++;
		return;
	}
	if (ch->key_packets > 0 && epoch < ch->epoch) {
		wfb_secure_zero(plain, sizeof(plain));
		e->total_key_errors++;
		return;
	}

	int key_changed = (ch->encrypted != encrypted) ||
			  (encrypted && (!ch->has_session_key ||
					 !wfb_ct_memeq(ch->session_key, plain + 16, WFB_AEAD_KEY_LEN)));
	int session_changed = (ch->key_packets == 0 || ch->epoch != epoch ||
			       ch->fec_k != fec_k || ch->fec_n != fec_n ||
			       key_changed);

	ch->epoch = epoch;
	ch->fec_k = fec_k;
	ch->fec_n = fec_n;
	ch->encrypted = encrypted;
	if (encrypted) {
		memcpy(ch->session_key, plain + 16, WFB_AEAD_KEY_LEN);
		ch->has_session_key = 1;
	} else {
		wfb_secure_zero(ch->session_key, sizeof(ch->session_key));
		ch->has_session_key = 0;
	}
	ch->key_packets++;
	e->total_key_packets++;

	if (e->active_slot == slot && session_changed)
		wfb_fec_rx_reset(&e->fec, fec_k, fec_n);

	wfb_secure_zero(plain, sizeof(plain));
}

static void handle_data_packet(struct wfb_engine *e, struct wfb_channel_state *ch,
			       int slot, const struct wfb_rx_frame *f)
{
	const uint8_t *p = f->payload;
	size_t len = f->payload_len;

	if (len <= WFB_BLOCK_HDR_LEN)
		return;
	uint64_t data_nonce = rd_be64(p + 1);
	uint64_t block_idx = data_nonce >> 8;
	uint8_t frag_idx = (uint8_t)(data_nonce & 0xffu);

	const uint8_t *shard = NULL;
	size_t shard_len = 0;

	if (ch->encrypted || ch->has_session_key || e->has_gs_key) {
		if (!ch->has_session_key) {
			/* Encrypted mode configured, waiting for valid WFB_PACKET_KEY */
			e->total_decrypt_errors++;
			ch->decrypt_errors++;
			return;
		}
		if (len <= WFB_BLOCK_HDR_LEN + WFB_AEAD_TAG_LEN) {
			e->total_decrypt_errors++;
			ch->decrypt_errors++;
			return;
		}
		shard_len = len - WFB_BLOCK_HDR_LEN - WFB_AEAD_TAG_LEN;
		if (shard_len > WFB_MAX_SHARD_SIZE) {
			e->total_decrypt_errors++;
			ch->decrypt_errors++;
			return;
		}
		uint8_t nonce12[WFB_AEAD_NONCE_LEN];

		memset(nonce12, 0, 4);
		memcpy(nonce12 + 4, p + 1, 8);
		if (wfb_aead_decrypt(ch->session_key, nonce12, p, WFB_BLOCK_HDR_LEN,
				     p + WFB_BLOCK_HDR_LEN, shard_len,
				     p + WFB_BLOCK_HDR_LEN + shard_len,
				     e->dec_buf) != 0) {
			e->total_decrypt_errors++;
			ch->decrypt_errors++;
			return;
		}
		shard = e->dec_buf;
	} else {
		shard = p + WFB_BLOCK_HDR_LEN;
		shard_len = len - WFB_BLOCK_HDR_LEN;
		if (shard_len > WFB_MAX_SHARD_SIZE)
			return;
	}

	/* Only run FEC + video depacketizer on the selected active video channel */
	if (slot != e->active_slot)
		return;
	if (e->fec.k != ch->fec_k || e->fec.n != ch->fec_n)
		wfb_fec_rx_reset(&e->fec, ch->fec_k, ch->fec_n);

	struct shard_emit_ctx sc = { .e = e, .now_ms = f->ts_ms };

	wfb_fec_rx_push(&e->fec, block_idx, frag_idx, shard, shard_len,
			on_recovered_shard, &sc);
}

void wfb_engine_on_frame(struct wfb_engine *e, const struct wfb_rx_frame *f)
{
	if (!e || !f || !f->payload || f->payload_len < 1u)
		return;

	int slot = -1;
	struct wfb_channel_state *ch = find_or_alloc_channel(e, f->channel_id, f->ts_ms, &slot);

	/* Update radio metrics & per-channel bitrate */
	ch->rx_packets++;
	ch->rx_bytes += f->payload_len;
	ch->last_seen_ms = f->ts_ms;
	if (f->freq_mhz > 0)
		ch->freq_mhz = f->freq_mhz;
	if (f->has_rssi) {
		ch->rssi_dbm = f->rssi_dbm;
		ch->has_rssi = 1;
	}
	if (f->has_rssi && f->has_noise) {
		int snr = (int)f->rssi_dbm - (int)f->noise_dbm;

		if (snr < -128)
			snr = -128;
		if (snr > 127)
			snr = 127;
		ch->snr_db = (int8_t)snr;
		ch->has_snr = 1;
	}
	if (f->rate_500kbps > 0)
		ch->rate_500kbps = f->rate_500kbps;

	ch->bps_win_bytes += f->payload_len;
	if (ch->bps_win_start_ms == 0) {
		ch->bps_win_start_ms = f->ts_ms;
	} else if (f->ts_ms > ch->bps_win_start_ms && f->ts_ms - ch->bps_win_start_ms >= 500u) {
		ch->bitrate_kbps = (double)ch->bps_win_bytes * 8.0 /
				   (double)(f->ts_ms - ch->bps_win_start_ms);
		ch->bps_win_bytes = 0;
		ch->bps_win_start_ms = f->ts_ms;
	}

	e->total_rx_packets++;
	e->total_rx_bytes += f->payload_len;

	/* Auto-select active channel if none selected or matches channel_filter */
	if (e->channel_filter != 0) {
		if (f->channel_id == e->channel_filter && e->active_slot != slot) {
			e->active_slot = slot;
			e->active_channel_id = f->channel_id;
			wfb_fec_rx_reset(&e->fec, ch->fec_k, ch->fec_n);
			wfb_video_reset(&e->video);
		}
	} else if (e->active_slot < 0) {
		e->active_slot = slot;
		e->active_channel_id = f->channel_id;
		wfb_fec_rx_reset(&e->fec, ch->fec_k, ch->fec_n);
	}

	uint8_t ptype = f->payload[0];

	if (ptype == WFB_PACKET_KEY)
		handle_key_packet(e, ch, slot, f);
	else if (ptype == WFB_PACKET_DATA)
		handle_data_packet(e, ch, slot, f);
}
