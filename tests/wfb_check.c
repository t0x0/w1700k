// SPDX-License-Identifier: MIT
/*
 * ASAN+UBSAN C unit & fuzz test harness for services/wfb/ (T2-08):
 *   1. RFC 7539 ChaCha20-Poly1305 AEAD official Section 2.8.2 test vector + tamper/wrong-key reject
 *   2. RFC 6455 WebSocket Sec-WebSocket-Accept test vector
 *   3. GF(2^8) Cauchy RS FEC erasure recovery (k=8/n=12, k=16/n=24, k=32/n=64) + sliding window
 *   4. WFB-ng encrypted & plaintext WFB_PACKET_KEY / WFB_PACKET_DATA + wrong-key reject
 *   5. RTP H.264 (SPS/PPS/STAP-A/FU-A) & H.265 (VPS/SPS/PPS/AP/FU) + Annex-B depacketizer
 *   6. Radiotap/PPI/PCAPng/802.11 malformed/truncated packet fuzzing (zero crashes/leaks)
 */
#include "wfb.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

/* 1. RFC 7539 Section 2.8.2 AEAD ChaCha20-Poly1305 official test vector */
static void test_rfc7539_aead(void)
{
	const uint8_t key[32] = {
		0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
		0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
		0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
		0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
	};
	const uint8_t nonce[12] = {
		0x07, 0x00, 0x00, 0x00,
		0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47
	};
	const uint8_t aad[12] = {
		0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
		0xc4, 0xc5, 0xc6, 0xc7
	};
	const char pt_str[] =
		"Ladies and Gentlemen of the class of '99: "
		"If I could offer you only one tip for the future, sunscreen would be it.";
	const size_t pt_len = sizeof(pt_str) - 1u;

	const uint8_t exp_ct[114] = {
		0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
		0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
		0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
		0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
		0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
		0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
		0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
		0x61, 0x16
	};
	const uint8_t exp_tag[16] = {
		0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
		0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91
	};

	uint8_t ct[114], tag[16], dec[114];

	assert(pt_len == 114u);
	wfb_aead_encrypt(key, nonce, aad, sizeof(aad), (const uint8_t *)pt_str, pt_len, ct, tag);
	assert(memcmp(ct, exp_ct, pt_len) == 0);
	assert(memcmp(tag, exp_tag, 16u) == 0);

	assert(wfb_aead_decrypt(key, nonce, aad, sizeof(aad), ct, pt_len, tag, dec) == 0);
	assert(memcmp(dec, pt_str, pt_len) == 0);

	/* Tamper tag -> reject & zero output */
	tag[0] ^= 0x01u;
	assert(wfb_aead_decrypt(key, nonce, aad, sizeof(aad), ct, pt_len, tag, dec) != 0);
	for (size_t i = 0; i < pt_len; i++)
		assert(dec[i] == 0);
	tag[0] ^= 0x01u;

	/* Tamper ciphertext -> reject */
	ct[50] ^= 0x80u;
	assert(wfb_aead_decrypt(key, nonce, aad, sizeof(aad), ct, pt_len, tag, dec) != 0);
	ct[50] ^= 0x80u;

	/* Wrong key -> reject */
	uint8_t bad_key[32];

	memcpy(bad_key, key, 32u);
	bad_key[31] ^= 0xffu;
	assert(wfb_aead_decrypt(bad_key, nonce, aad, sizeof(aad), ct, pt_len, tag, dec) != 0);

	/* RFC 6455 Sec-WebSocket-Accept test vector */
	char acc[40];

	assert(wfb_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==", acc, sizeof(acc)) == 0);
	assert(strcmp(acc, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);
}

/* 2. GF(2^8) Cauchy RS FEC bit-exact erasure recovery */
static void test_rs_fec_case(uint8_t k, uint8_t n, const uint8_t *rx_idx, size_t shard_len)
{
	uint8_t (*data)[WFB_MAX_SHARD_SIZE] = calloc(k, WFB_MAX_SHARD_SIZE);
	uint8_t (*parity)[WFB_MAX_SHARD_SIZE] = calloc((size_t)(n - k), WFB_MAX_SHARD_SIZE);
	uint8_t (*out)[WFB_MAX_SHARD_SIZE] = calloc(k, WFB_MAX_SHARD_SIZE);
	const uint8_t *dptrs[WFB_FEC_MAX_K];
	uint8_t *pptrs[WFB_FEC_MAX_N];
	const uint8_t *rxptrs[WFB_FEC_MAX_K];
	uint8_t *optrs[WFB_FEC_MAX_K];

	assert(data && parity && out);
	for (uint8_t i = 0; i < k; i++) {
		for (size_t b = 0; b < shard_len; b++)
			data[i][b] = (uint8_t)((i * 73u + b * 29u + 17u) & 0xffu);
		dptrs[i] = data[i];
		optrs[i] = out[i];
	}
	for (uint8_t p = 0; p < n - k; p++)
		pptrs[p] = parity[p];

	assert(wfb_fec_encode(k, n, dptrs, pptrs, shard_len) == 0);

	for (uint8_t i = 0; i < k; i++) {
		uint8_t idx = rx_idx[i];

		rxptrs[i] = (idx < k) ? data[idx] : parity[idx - k];
	}
	assert(wfb_fec_decode(k, n, rx_idx, rxptrs, optrs, shard_len) == 0);
	for (uint8_t i = 0; i < k; i++)
		assert(memcmp(out[i], data[i], shard_len) == 0);

	free(data);
	free(parity);
	free(out);
}

static void test_rs_fec(void)
{
	/* k=8, n=12: lose 4 arbitrary data shards {0, 2, 5, 7} */
	const uint8_t rx1[8] = { 1, 3, 4, 6, 8, 9, 10, 11 };

	test_rs_fec_case(8, 12, rx1, 1373u);

	/* k=8, n=12: lose first 4 data shards {0, 1, 2, 3} */
	const uint8_t rx2[8] = { 4, 5, 6, 7, 8, 9, 10, 11 };

	test_rs_fec_case(8, 12, rx2, 512u);

	/* k=16, n=24: lose 8 mixed data shards */
	const uint8_t rx3[16] = { 0, 2, 4, 6, 8, 10, 12, 14, 16, 17, 18, 19, 20, 21, 22, 23 };

	test_rs_fec_case(16, 24, rx3, 1024u);

	/* k=32, n=64 (max): lose ALL 32 data shards, recover purely from parity 32..63! */
	uint8_t rx4[32];

	for (uint8_t i = 0; i < 32; i++)
		rx4[i] = (uint8_t)(32u + i);
	test_rs_fec_case(32, 64, rx4, 384u);
}

/* 3. WFB-ng encrypted & plaintext key/data + FEC + H.264/H.265 RTP depacketizer */
struct nal_capture {
	int count;
	int sps_seen;
	int pps_seen;
	int vps_seen;
	int idr_seen;
	size_t last_idr_len;
	uint8_t last_idr[32768];
	enum wfb_codec last_codec;
};

static void on_test_nal(void *ctx, enum wfb_codec codec, uint8_t flags,
			uint8_t nal_type, uint32_t pts_ms,
			const uint8_t *nal, size_t nal_len)
{
	(void)pts_ms;
	struct nal_capture *cap = ctx;

	cap->count++;
	cap->last_codec = codec;
	if (codec == WFB_CODEC_H264) {
		if (nal_type == 7u)
			cap->sps_seen++;
		if (nal_type == 8u)
			cap->pps_seen++;
		if (nal_type == 5u && (flags & WFB_WS_FLAG_KEYFRAME)) {
			cap->idr_seen++;
			if (nal_len <= sizeof(cap->last_idr)) {
				memcpy(cap->last_idr, nal, nal_len);
				cap->last_idr_len = nal_len;
			}
		}
	} else if (codec == WFB_CODEC_H265) {
		if (nal_type == 32u)
			cap->vps_seen++;
		if (nal_type == 33u)
			cap->sps_seen++;
		if (nal_type == 34u)
			cap->pps_seen++;
		if ((nal_type == 19u || nal_type == 20u) && (flags & WFB_WS_FLAG_KEYFRAME)) {
			cap->idr_seen++;
			if (nal_len <= sizeof(cap->last_idr)) {
				memcpy(cap->last_idr, nal, nal_len);
				cap->last_idr_len = nal_len;
			}
		}
	}
}

static size_t make_rtp_packet(uint8_t *out, uint16_t seq, uint32_t ts, int marker,
			      const uint8_t *pl, size_t pl_len)
{
	out[0] = 0x80u;
	out[1] = (uint8_t)(96u | (marker ? 0x80u : 0u));
	wr_be16(out + 2, seq);
	wr_be32(out + 4, ts);
	wr_be32(out + 8, 0x11223344u);
	memcpy(out + 12, pl, pl_len);
	return 12u + pl_len;
}

static void test_wfb_encrypted_and_h264_fua(void)
{
	struct wfb_engine *e = calloc(1, sizeof(*e));
	struct nal_capture *cap = calloc(1, sizeof(*cap));

	assert(e && cap);
	wfb_engine_init(e, on_test_nal, cap);

	const uint8_t gs_key[32] = {
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
		0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
		0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
	};
	const uint8_t wrong_gs_key[32] = { 0xaa };
	const uint8_t sess_key[32] = {
		0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
		0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
		0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
		0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50
	};
	const uint8_t key_nonce[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
	const uint32_t ch_id = 0x76696400u;

	uint8_t key_pkt[128];
	size_t klen = wfb_pack_key_packet(key_pkt, sizeof(key_pkt), 42ull, ch_id,
					  4u, 6u, sess_key, gs_key, key_nonce);

	assert(klen == WFB_KEY_HDR_LEN + WFB_SESSION_DATA_LEN + WFB_AEAD_TAG_LEN);

	/* Wrong GS key MUST reject key packet */
	wfb_engine_set_gs_key(e, wrong_gs_key);
	struct wfb_rx_frame rf = {
		.channel_id = ch_id, .freq_mhz = 5745, .rssi_dbm = -55, .noise_dbm = -95,
		.has_rssi = 1, .has_noise = 1, .rate_500kbps = 36, .ts_ms = 1000,
		.payload = key_pkt, .payload_len = klen
	};

	wfb_engine_on_frame(e, &rf);
	assert(e->total_key_errors == 1u);
	assert(e->total_key_packets == 0u);

	/* Install correct GS key -> key packet accepted! */
	wfb_engine_set_gs_key(e, gs_key);
	wfb_engine_on_frame(e, &rf);
	assert(e->total_key_packets == 1u);
	assert(e->channels[0].encrypted == 1);
	assert(e->channels[0].fec_k == 4u && e->channels[0].fec_n == 6u);

	/* Build 4 data shards: SPS, PPS, FU-A start, FU-A end (carrying a 1600-byte IDR) */
	uint8_t sps[64], pps[32];
	size_t sps_len = wfb_demo_build_sps(sps, sizeof(sps));
	size_t pps_len = wfb_demo_build_pps(pps, sizeof(pps));
	uint8_t idr[1600];

	idr[0] = 0x65u;
	for (size_t i = 1; i < sizeof(idr); i++)
		idr[i] = (uint8_t)((i * 37u + 5u) & 0xffu);

	uint8_t shards[6][WFB_MAX_SHARD_SIZE];
	size_t slens[4];

	memset(shards, 0, sizeof(shards));

	/* Shard 0: STAP-A containing SPS + PPS */
	uint8_t stapa[128];
	size_t stapa_len = 0;

	stapa[stapa_len++] = 0x78u; /* NRI=3, type=24 (STAP-A) */
	wr_be16(stapa + stapa_len, (uint16_t)sps_len); stapa_len += 2u;
	memcpy(stapa + stapa_len, sps, sps_len); stapa_len += sps_len;
	wr_be16(stapa + stapa_len, (uint16_t)pps_len); stapa_len += 2u;
	memcpy(stapa + stapa_len, pps, pps_len); stapa_len += pps_len;

	uint8_t rtp[1400];
	size_t rlen = make_rtp_packet(rtp, 100, 9000, 0, stapa, stapa_len);

	shards[0][0] = 0;
	wr_be16(shards[0] + 1, (uint16_t)rlen);
	memcpy(shards[0] + 3, rtp, rlen);
	slens[0] = 3u + rlen;

	/* Shard 1: FU-A start (bytes 1..800 of IDR) */
	uint8_t fua[900];

	fua[0] = (uint8_t)((idr[0] & 0xe0u) | 28u);
	fua[1] = (uint8_t)(0x80u | (idr[0] & 0x1fu));
	memcpy(fua + 2, idr + 1, 800u);
	rlen = make_rtp_packet(rtp, 101, 9000, 0, fua, 802u);
	shards[1][0] = 0;
	wr_be16(shards[1] + 1, (uint16_t)rlen);
	memcpy(shards[1] + 3, rtp, rlen);
	slens[1] = 3u + rlen;

	/* Shard 2: FU-A end (bytes 801..1599 of IDR) */
	fua[0] = (uint8_t)((idr[0] & 0xe0u) | 28u);
	fua[1] = (uint8_t)(0x40u | (idr[0] & 0x1fu));
	memcpy(fua + 2, idr + 801, sizeof(idr) - 801u);
	rlen = make_rtp_packet(rtp, 102, 9000, 1, fua, 2u + sizeof(idr) - 801u);
	shards[2][0] = 0;
	wr_be16(shards[2] + 1, (uint16_t)rlen);
	memcpy(shards[2] + 3, rtp, rlen);
	slens[2] = 3u + rlen;

	/* Shard 3: FEC_ONLY padding */
	shards[3][0] = WFB_PACKET_FEC_ONLY;
	slens[3] = 3u;

	size_t max_len = 0;

	for (int i = 0; i < 4; i++) {
		if (slens[i] > max_len)
			max_len = slens[i];
	}
	const uint8_t *dptrs[4] = { shards[0], shards[1], shards[2], shards[3] };
	uint8_t *pptrs[2] = { shards[4], shards[5] };

	assert(wfb_fec_encode(4, 6, dptrs, pptrs, max_len) == 0);

	/* Drop data shards 0 and 1, send ONLY shards 2, 3, 4, 5 encrypted! */
	uint8_t wire[WFB_MAX_SHARD_SIZE + 64u];

	/* Also send one tampered shard 2 first to verify AEAD rejection */
	size_t bad_len = wfb_pack_data_packet(wire, sizeof(wire), 0, 2, shards[2], slens[2], sess_key);

	wire[WFB_BLOCK_HDR_LEN + 5] ^= 0xffu;
	rf.payload = wire;
	rf.payload_len = bad_len;
	rf.ts_ms = 1050;
	wfb_engine_on_frame(e, &rf);
	assert(e->total_decrypt_errors == 1u);

	const uint8_t send_idx[4] = { 2, 3, 4, 5 };

	for (int i = 0; i < 4; i++) {
		uint8_t idx = send_idx[i];
		size_t sl = (idx < 4) ? slens[idx] : max_len;
		size_t wl = wfb_pack_data_packet(wire, sizeof(wire), 0, idx, shards[idx], sl, sess_key);

		assert(wl > 0);
		rf.payload = wire;
		rf.payload_len = wl;
		rf.ts_ms = 1100 + (uint64_t)i * 10u;
		wfb_engine_on_frame(e, &rf);
	}

	assert(e->fec.blocks_ok == 1u);
	assert(e->fec.fec_recovered == 2u);
	assert(e->video.codec == WFB_CODEC_H264);
	assert(e->video.width == 128u && e->video.height == 96u);
	assert(strcmp(e->video.codec_str, "avc1.42e01e") == 0);
	assert(cap->sps_seen == 1 && cap->pps_seen == 1 && cap->idr_seen == 1);
	assert(cap->last_idr_len == sizeof(idr));
	assert(memcmp(cap->last_idr, idr, sizeof(idr)) == 0);

	wfb_engine_destroy(e);
	free(cap);
	free(e);
}

/* 4. RTP H.265/HEVC (VPS/SPS/PPS/AP/FU) depacketizer */
static void test_h265_fu(void)
{
	struct wfb_video *v = calloc(1, sizeof(*v));
	struct nal_capture *cap = calloc(1, sizeof(*cap));

	assert(v && cap);
	wfb_video_init(v, on_test_nal, cap);

	/* H.265 AP (type 48 = 0x60 0x01) bundling VPS(32), SPS(33), PPS(34) */
	const uint8_t vps[6] = { 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff };
	const uint8_t sps[6] = { 0x42, 0x01, 0x01, 0x01, 0x60, 0x00 };
	const uint8_t pps[6] = { 0x44, 0x01, 0xc1, 0x72, 0xb4, 0x62 };
	uint8_t ap[64];
	size_t alen = 0;

	ap[alen++] = 0x60u; ap[alen++] = 0x01u;
	wr_be16(ap + alen, sizeof(vps)); alen += 2u; memcpy(ap + alen, vps, sizeof(vps)); alen += sizeof(vps);
	wr_be16(ap + alen, sizeof(sps)); alen += 2u; memcpy(ap + alen, sps, sizeof(sps)); alen += sizeof(sps);
	wr_be16(ap + alen, sizeof(pps)); alen += 2u; memcpy(ap + alen, pps, sizeof(pps)); alen += sizeof(pps);

	uint8_t rtp[1024];
	size_t rlen = make_rtp_packet(rtp, 1, 9000, 0, ap, alen);

	wfb_video_feed_packet(v, rtp, rlen, 100);
	assert(v->codec == WFB_CODEC_H265);
	assert(cap->vps_seen == 1 && cap->sps_seen == 1 && cap->pps_seen == 1);
	assert(v->vps_len == sizeof(vps) && v->sps_len == sizeof(sps) && v->pps_len == sizeof(pps));

	/* H.265 FU (type 49 = 0x62 0x01) reassembling IDR_W_RADL (type 19) */
	uint8_t idr_body[500];

	for (size_t i = 0; i < sizeof(idr_body); i++)
		idr_body[i] = (uint8_t)(i ^ 0x5au);

	uint8_t fu[300];

	fu[0] = 0x62u; fu[1] = 0x01u; fu[2] = (uint8_t)(0x80u | 19u); /* Start, type 19 */
	memcpy(fu + 3, idr_body, 250u);
	rlen = make_rtp_packet(rtp, 2, 9000, 0, fu, 253u);
	wfb_video_feed_packet(v, rtp, rlen, 110);

	fu[0] = 0x62u; fu[1] = 0x01u; fu[2] = (uint8_t)(0x40u | 19u); /* End, type 19 */
	memcpy(fu + 3, idr_body + 250, 250u);
	rlen = make_rtp_packet(rtp, 3, 9000, 1, fu, 253u);
	wfb_video_feed_packet(v, rtp, rlen, 120);

	assert(cap->idr_seen == 1);
	assert(cap->last_codec == WFB_CODEC_H265);
	assert(cap->last_idr_len == 2u + sizeof(idr_body));
	assert(((cap->last_idr[0] >> 1) & 0x3fu) == 19u);
	assert(cap->last_idr[1] == 0x01u);
	assert(memcmp(cap->last_idr + 2, idr_body, sizeof(idr_body)) == 0);

	free(cap);
	free(v);
}

/* 5. Malformed & truncated PCAPng / Radiotap / PPI / WFB-ng / RTP fuzzing under ASAN+UBSAN */
static void on_fuzz_frame(void *ctx, const struct wfb_rx_frame *f)
{
	struct wfb_engine *e = ctx;

	wfb_engine_on_frame(e, f);
}

static void test_fuzz_malformed(void)
{
	struct wfb_pcap_parser p;
	struct wfb_engine *e = calloc(1, sizeof(*e));

	assert(e && wfb_pcap_init(&p) == 0);
	wfb_engine_init(e, NULL, NULL);

	uint32_t rng = 0x13579bdfu;
	uint8_t buf[2048];

	for (int iter = 0; iter < 400; iter++) {
		size_t n = (size_t)((rng % 512u) + 1u);

		for (size_t i = 0; i < n; i++) {
			rng ^= rng << 13;
			rng ^= rng >> 17;
			rng ^= rng << 5;
			buf[i] = (uint8_t)(rng & 0xffu);
		}
		/* Exercise PCAPng/PCAP stream parser */
		if ((iter % 3) == 0 && n >= 12) {
			/* Inject SHB/EPB magic occasionally */
			buf[0] = 0x0a; buf[1] = 0x0d; buf[2] = 0x0d; buf[3] = 0x0a;
		}
		wfb_pcap_feed(&p, buf, n, (uint64_t)iter, on_fuzz_frame, e);

		/* Exercise direct 802.11 + Radiotap/PPI/raw parsers */
		struct wfb_rx_frame rf;

		(void)wfb_parse_80211_packet(buf, n, 127u, (uint64_t)iter, &rf);
		(void)wfb_parse_80211_packet(buf, n, 192u, (uint64_t)iter, &rf);
		(void)wfb_parse_80211_packet(buf, n, 105u, (uint64_t)iter, &rf);

		/* Exercise engine & video depacketizer directly on garbage */
		rf.channel_id = 0x57420001u;
		rf.payload = buf;
		rf.payload_len = n;
		rf.ts_ms = (uint64_t)iter;
		wfb_engine_on_frame(e, &rf);
		wfb_video_feed_packet(&e->video, buf, n, (uint64_t)iter);

		uint16_t w = 0, h = 0;
		char cs[32];

		(void)wfb_video_parse_h264_sps(buf, n, &w, &h, cs, sizeof(cs));
	}

	wfb_pcap_free(&p);
	wfb_engine_destroy(e);
	free(e);
}

/* 5b. Radiotap BADFCS (0x40) & PPI BAD_FCS (0x0004) rejection + valid FCS stripping */
static void test_bad_fcs_rejection(void)
{
	/* Build minimal 802.11 Data frame with WFB MAC 57:42:76:69:64:00 + 10B payload + 4B FCS */
	uint8_t dot11[38];

	memset(dot11, 0, sizeof(dot11));
	dot11[0] = 0x08u; /* type=Data, subtype=0 */
	memset(dot11 + 4, 0xff, 6);
	dot11[10] = 0x57u; dot11[11] = 0x42u;
	dot11[12] = 0x76u; dot11[13] = 0x69u; dot11[14] = 0x64u; dot11[15] = 0x00u;
	memcpy(dot11 + 16, dot11 + 10, 6);
	dot11[24] = WFB_PACKET_DATA;

	/* Radiotap header (9 bytes): version=0, len=9, present=Flags(bit1), flags byte at [8] */
	uint8_t rt_pkt[9 + sizeof(dot11)];

	memset(rt_pkt, 0, sizeof(rt_pkt));
	rt_pkt[2] = 9u;
	rt_pkt[4] = (1u << 1); /* Flags present */
	rt_pkt[8] = 0x10u;     /* RADIOTAP_F_FCS present, BADFCS clear */
	memcpy(rt_pkt + 9, dot11, sizeof(dot11));

	struct wfb_rx_frame rf;

	assert(wfb_parse_80211_packet(rt_pkt, sizeof(rt_pkt), 127u, 1000, &rf) == 1);
	assert(rf.channel_id == 0x76696400u);
	assert(rf.payload_len == 10u); /* 4-byte FCS stripped */

	/* Setting RADIOTAP_F_BADFCS (0x40) MUST reject frame */
	rt_pkt[8] = 0x10u | 0x40u;
	assert(wfb_parse_80211_packet(rt_pkt, sizeof(rt_pkt), 127u, 1001, &rf) == 0);

	/* PPI header (32 bytes): 8-byte PPI hdr + 4-byte field hdr (type=2, len=20) + 20-byte Common */
	uint8_t ppi_pkt[32 + sizeof(dot11)];

	memset(ppi_pkt, 0, sizeof(ppi_pkt));
	ppi_pkt[2] = 32u;       /* pph_len = 32 */
	ppi_pkt[8] = 2u;        /* ftype = 802.11-Common */
	ppi_pkt[10] = 20u;      /* flen = 20 */
	ppi_pkt[12 + 8] = 0x01u; /* PPI_COMMON_FCS_PRESENT, BAD_FCS clear */
	ppi_pkt[12 + 12] = (uint8_t)(5745u & 0xffu);
	ppi_pkt[12 + 13] = (uint8_t)(5745u >> 8);
	ppi_pkt[12 + 18] = (uint8_t)(int8_t)-50;
	ppi_pkt[12 + 19] = (uint8_t)(int8_t)-95;
	memcpy(ppi_pkt + 32, dot11, sizeof(dot11));

	assert(wfb_parse_80211_packet(ppi_pkt, sizeof(ppi_pkt), 192u, 1002, &rf) == 1);
	assert(rf.channel_id == 0x76696400u);
	assert(rf.freq_mhz == 5745u && rf.rssi_dbm == -50);
	assert(rf.payload_len == 10u); /* 4-byte FCS stripped */

	/* Setting PPI_COMMON_BAD_FCS (0x0004) MUST reject frame */
	ppi_pkt[12 + 8] = 0x01u | 0x04u;
	assert(wfb_parse_80211_packet(ppi_pkt, sizeof(ppi_pkt), 192u, 1003, &rf) == 0);
}

/* 6. Batch 5 regressions: epoch rollback, same-epoch key rotation, SPS overflow, FEC wrap, truncated RT */
static void test_batch5_regressions(void)
{
	/* 6a. Epoch rollback rejection + same-epoch key rotation FEC flush */
	struct wfb_engine *e = calloc(1, sizeof(*e));

	assert(e != NULL);
	wfb_engine_init(e, NULL, NULL);
	uint8_t gs_key[32], sk1[32], sk2[32], nonce1[12], nonce2[12], nonce3[12];
	uint8_t wire[128];

	memset(gs_key, 0x42, sizeof(gs_key));
	memset(sk1, 0x11, sizeof(sk1));
	memset(sk2, 0x22, sizeof(sk2));
	memset(nonce1, 0x01, sizeof(nonce1));
	memset(nonce2, 0x02, sizeof(nonce2));
	memset(nonce3, 0x03, sizeof(nonce3));
	wfb_engine_set_gs_key(e, gs_key);

	uint32_t ch = 0x76696400u;
	struct wfb_rx_frame rf;

	memset(&rf, 0, sizeof(rf));
	rf.channel_id = ch;
	rf.ts_ms = 1000;

	/* Epoch 10 with sk1 accepted */
	rf.payload_len = wfb_pack_key_packet(wire, sizeof(wire), 10ull, ch, 4, 6, sk1, gs_key, nonce1);
	rf.payload = wire;
	wfb_engine_on_frame(e, &rf);
	assert(e->total_key_packets == 1 && e->total_key_errors == 0);
	assert(e->active_slot >= 0);
	assert(wfb_ct_memeq(e->channels[e->active_slot].session_key, sk1, 32));

	/* Replay of older epoch 9 MUST be rejected */
	rf.payload_len = wfb_pack_key_packet(wire, sizeof(wire), 9ull, ch, 4, 6, sk2, gs_key, nonce2);
	wfb_engine_on_frame(e, &rf);
	assert(e->total_key_packets == 1 && e->total_key_errors == 1);
	assert(wfb_ct_memeq(e->channels[e->active_slot].session_key, sk1, 32));

	/* Same-epoch (10) key rotation to sk2 MUST update key and flush FEC ring */
	e->fec.have_base = 1;
	e->fec.base_block = 55;
	rf.payload_len = wfb_pack_key_packet(wire, sizeof(wire), 10ull, ch, 4, 6, sk2, gs_key, nonce3);
	wfb_engine_on_frame(e, &rf);
	assert(e->total_key_packets == 2 && e->total_key_errors == 1);
	assert(wfb_ct_memeq(e->channels[e->active_slot].session_key, sk2, 32));
	assert(e->fec.have_base == 0); /* FEC ring flushed */

	wfb_engine_destroy(e);
	free(e);

	/* 6b. Malicious H.264 SPS with huge pic_w_mbs (0x0fffffff) must fail cleanly without wrapping */
	/* profile=66, constr=0, level=30, ue(0)=1, ue(0)=1, ue(0)=1, ue(0)=1, ue(0)=1, gaps=0,
	 * ue(0x0fffffff) = 28 zeros + 1 + 28 ones, ue(0)=1, frame_mbs=1, direct8x8=1, crop=0 */
	uint8_t bad_sps[16];

	memset(bad_sps, 0, sizeof(bad_sps));
	bad_sps[0] = 0x67u; bad_sps[1] = 66u; bad_sps[2] = 0u; bad_sps[3] = 30u;
	/* bits: 111110 + 28 zeros + 1 + 28 ones -> byte[4]=0xf8, [5..7]=0x00, [8]=0x03, [9..11]=0xff, [12]=0xff */
	bad_sps[4] = 0xf8u;
	bad_sps[5] = 0x00u; bad_sps[6] = 0x00u; bad_sps[7] = 0x00u;
	bad_sps[8] = 0x03u; bad_sps[9] = 0xffu; bad_sps[10] = 0xffu; bad_sps[11] = 0xffu;
	bad_sps[12] = 0xffu; bad_sps[13] = 0xe0u;
	uint16_t w = 999, h = 999;

	assert(wfb_video_parse_h264_sps(bad_sps, sizeof(bad_sps), &w, &h, NULL, 0) == -1);
	assert(w == 999 && h == 999);

	/* 6c. FEC sliding window near UINT64_MAX must not wrap/overflow */
	struct wfb_fec_rx *rx = calloc(1, sizeof(*rx));
	uint8_t dummy[16] = { 0 };

	assert(rx != NULL);
	wfb_fec_rx_reset(rx, 4, 6);
	assert(wfb_fec_rx_push(rx, UINT64_MAX - 2ull, 0, dummy, sizeof(dummy), NULL, NULL) == 1);
	assert(wfb_fec_rx_push(rx, UINT64_MAX - 1ull, 0, dummy, sizeof(dummy), NULL, NULL) == 1);
	assert(wfb_fec_rx_push(rx, UINT64_MAX, 0, dummy, sizeof(dummy), NULL, NULL) == 1);
	assert(rx->base_block == UINT64_MAX - 2ull);
	free(rx);

	/* 6d. Truncated Radiotap extension bitmap (bit 31 set, hdr_len=8) must be rejected */
	uint8_t bad_rt[40];

	memset(bad_rt, 0, sizeof(bad_rt));
	bad_rt[2] = 8u;         /* hdr_len = 8 */
	bad_rt[7] = 0x80u;      /* bit 31 ext present, but no ext word fits */
	bad_rt[8] = 0x08u;      /* 802.11 Data */
	bad_rt[18] = 0x57u; bad_rt[19] = 0x42u;
	assert(wfb_parse_80211_packet(bad_rt, sizeof(bad_rt), 127u, 1004, &rf) == 0);
}

int main(void)
{
	test_rfc7539_aead();
	test_rs_fec();
	test_wfb_encrypted_and_h264_fua();
	test_h265_fu();
	test_bad_fcs_rejection();
	test_batch5_regressions();
	test_fuzz_malformed();
	puts("wfb_check: ALL PASSED");
	return 0;
}
