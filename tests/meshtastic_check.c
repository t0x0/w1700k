// SPDX-License-Identifier: MIT
/*
 * Deterministic C unit & ASAN/UBSAN test harness for Meshtastic 2.4 GHz
 * LoRa PHY demodulation, AES-128/256-CTR, Protobuf decoding, and state ring (T2-09).
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "elrs.h"
#include "meshtastic.h"

/* ---- Synthetic Standard LoRa TX (matching SX1280 / gr-lora_sdr) ------------------------------- */

static uint8_t hamming_encode(uint8_t nib, int cr)
{
	uint8_t d0 = nib & 1u;
	uint8_t d1 = (nib >> 1) & 1u;
	uint8_t d2 = (nib >> 2) & 1u;
	uint8_t d3 = (nib >> 3) & 1u;

	if (cr == 1) {
		uint8_t p0 = d0 ^ d1 ^ d2 ^ d3;
		return (uint8_t)(d0 | (d1 << 1) | (d2 << 2) | (d3 << 3) | (p0 << 4));
	}
	uint8_t p0 = d0 ^ d1 ^ d2;
	uint8_t p1 = d1 ^ d2 ^ d3;
	uint8_t p2 = d0 ^ d1 ^ d3;
	uint8_t p3 = d0 ^ d2 ^ d3;
	if (cr == 2)
		return (uint8_t)(d0 | (d1 << 1) | (d2 << 2) | (d3 << 3) | (p0 << 4) | (p1 << 5));
	if (cr == 3)
		return (uint8_t)(d0 | (d1 << 1) | (d2 << 2) | (d3 << 3) | (p0 << 4) | (p1 << 5) | (p2 << 6));
	return (uint8_t)(d0 | (d1 << 1) | (d2 << 2) | (d3 << 3) | (p0 << 4) | (p1 << 5) | (p2 << 6) | (p3 << 7));
}

static uint16_t gray_decode_u16(uint16_t g)
{
	uint16_t b = g;

	for (int s = 1; s < 16; s <<= 1)
		b ^= (uint16_t)(b >> s);
	return b;
}

static void interleave_block(const uint8_t *nibbles, int sf, int reduced, int cr, uint16_t *syms_out)
{
	int ppm = reduced ? (sf - 2) : sf;
	int cw_len = 4 + cr;
	int n = 1 << sf;
	uint8_t cws[16];

	for (int k = 0; k < ppm; k++)
		cws[k] = hamming_encode(nibbles[k] & 0x0Fu, cr);

	for (int i = 0; i < cw_len; i++) {
		uint16_t g = 0;

		for (int j = 0; j < ppm; j++) {
			int k = (j - i + ppm * 4) % ppm;
			uint8_t bit = (uint8_t)((cws[k] >> (cw_len - 1 - i)) & 1u);

			g |= (uint16_t)(bit << (ppm - 1 - j));
		}
		uint16_t q = gray_decode_u16(g);
		uint16_t raw = reduced ? (uint16_t)(q << 2) : q;

		syms_out[i] = (uint16_t)((raw + 1u) & (uint16_t)(n - 1));
	}
}

static int synth_lora_packet(enum mesh_preset_id preset, uint8_t sync_word,
			     const uint8_t *payload, int pay_len,
			     double cfo_hz, int flip_payload_bit,
			     cf **out_iq, int *out_n)
{
	const struct mesh_preset_spec *sp = mesh_preset_get(preset);
	const int sf = sp->sf;
	const int cr = sp->cr;
	const int n = 1 << sf;
	const int sym_len = 2 * n;
	const double pi = 3.14159265358979323846;

	/* Header nibbles (explicit header + 5-bit checksum) */
	uint8_t h0 = (uint8_t)((pay_len >> 4) & 0x0Fu);
	uint8_t h1 = (uint8_t)(pay_len & 0x0Fu);
	uint8_t h2 = (uint8_t)(((cr & 0x07) << 1) | 1);
	uint8_t c4 = (uint8_t)(((h0 >> 3) ^ (h0 >> 2) ^ (h0 >> 1) ^ h0) & 1u);
	uint8_t c3 = (uint8_t)(((h0 >> 3) ^ (h1 >> 3) ^ (h1 >> 2) ^ (h1 >> 1) ^ h2) & 1u);
	uint8_t c2 = (uint8_t)(((h0 >> 2) ^ (h1 >> 3) ^ h1 ^ (h2 >> 3) ^ (h2 >> 1)) & 1u);
	uint8_t c1 = (uint8_t)(((h0 >> 1) ^ (h1 >> 2) ^ h1 ^ (h2 >> 2) ^ (h2 >> 1) ^ h2) & 1u);
	uint8_t c0 = (uint8_t)((h0 ^ (h1 >> 1) ^ (h2 >> 3) ^ (h2 >> 2) ^ (h2 >> 1) ^ h2) & 1u);

	uint16_t crc = mesh_lora_crc16(payload, (size_t)pay_len);
	uint8_t raw[MESH_MAX_PAYLOAD + 2];
	uint8_t w = 0xFFu;

	for (int i = 0; i < pay_len; i++) {
		uint8_t b = payload[i];

		if (flip_payload_bit >= 0 && i == flip_payload_bit / 8)
			b ^= (uint8_t)(1u << (flip_payload_bit & 7));
		raw[i] = (uint8_t)(b ^ w);
		uint8_t fb = (uint8_t)(((w >> 7) ^ (w >> 5) ^ (w >> 4) ^ (w >> 3)) & 1u);

		w = (uint8_t)((w << 1) | fb);
	}
	raw[pay_len] = (uint8_t)(crc & 0xFFu);
	raw[pay_len + 1] = (uint8_t)((crc >> 8) & 0xFFu);

	int total_bytes = pay_len + 2;
	uint8_t all_nibs[2 * (MESH_MAX_PAYLOAD + 2) + 32];
	int nn = 0;

	memset(all_nibs, 0, sizeof(all_nibs));
	all_nibs[nn++] = h0;
	all_nibs[nn++] = h1;
	all_nibs[nn++] = h2;
	all_nibs[nn++] = c4;
	all_nibs[nn++] = (uint8_t)((c3 << 3) | (c2 << 2) | (c1 << 1) | c0);
	for (int i = 0; i < total_bytes; i++) {
		all_nibs[nn++] = (uint8_t)(raw[i] & 0x0Fu);
		all_nibs[nn++] = (uint8_t)((raw[i] >> 4) & 0x0Fu);
	}

	uint16_t syms[640];
	int n_syms = 0;
	int hdr_ppm = sf - 2;

	interleave_block(all_nibs, sf, 1, 4, syms);
	n_syms = 8;

	int pay_ppm = sp->ldro ? (sf - 2) : sf;
	int pay_rdd = 4 + cr;
	int pos_n = hdr_ppm;

	while (pos_n < nn) {
		interleave_block(all_nibs + pos_n, sf, sp->ldro, cr, syms + n_syms);
		n_syms += pay_rdd;
		pos_n += pay_ppm;
	}

	int pre = sp->preamble_syms;
	int lead = 4 * sym_len;
	int total_samps = lead + (pre + 2) * sym_len + (4 * n + n / 2) + n_syms * sym_len + 4 * sym_len;
	cf *iq = calloc((size_t)total_samps, sizeof(cf));

	assert(iq != NULL);
	int at = lead;

	/* Emit preamble upchirps */
	for (int s = 0; s < pre; s++) {
		for (int k = 0; k < sym_len; k++) {
			double t = (double)k * 0.5;
			double phi = 2.0 * pi * (t * t / (2.0 * (double)n) - 0.5 * t);

			iq[at++] = (float)cos(phi) + I * (float)sin(phi);
		}
	}
	/* Sync word 2 symbols */
	int sw[2] = { (int)(((sync_word >> 4) & 0x0Fu) * 8u), (int)((sync_word & 0x0Fu) * 8u) };

	for (int si = 0; si < 2; si++) {
		for (int k = 0; k < sym_len; k++) {
			double u = fmod((double)k * 0.5 + (double)sw[si], (double)n);
			double phi = 2.0 * pi * (u * u / (2.0 * (double)n) - 0.5 * u);

			iq[at++] = (float)cos(phi) + I * (float)sin(phi);
		}
	}
	/* 2.25 downchirps SFD */
	int sfd_samps = 4 * n + n / 2;

	for (int k = 0; k < sfd_samps; k++) {
		double t = fmod((double)k * 0.5, (double)n);
		double phi = -2.0 * pi * (t * t / (2.0 * (double)n) - 0.5 * t);

		iq[at++] = (float)cos(phi) + I * (float)sin(phi);
	}
	/* Payload symbols */
	for (int s = 0; s < n_syms; s++) {
		for (int k = 0; k < sym_len; k++) {
			double u = fmod((double)k * 0.5 + (double)syms[s], (double)n);
			double phi = 2.0 * pi * (u * u / (2.0 * (double)n) - 0.5 * u);

			iq[at++] = (float)cos(phi) + I * (float)sin(phi);
		}
	}

	if (fabs(cfo_hz) > 0.1) {
		double wstep = 2.0 * pi * cfo_hz / sp->sample_rate_hz;

		for (int k = 0; k < total_samps; k++) {
			double ang = wstep * (double)k;
			cf rot = (float)cos(ang) + I * (float)sin(ang);

			iq[k] *= rot;
		}
	}

	*out_iq = iq;
	*out_n = total_samps;
	return 0;
}

/* ---- Minimal Protobuf Writer Helpers for Tests ------------------------------------------------ */

struct pb_w {
	uint8_t buf[240];
	size_t len;
};

static void pbw_varint(struct pb_w *w, uint64_t v)
{
	do {
		uint8_t b = (uint8_t)(v & 0x7Fu);

		v >>= 7;
		if (v)
			b |= 0x80u;
		w->buf[w->len++] = b;
	} while (v);
}

static void pbw_tag(struct pb_w *w, uint32_t field, uint32_t wt)
{
	pbw_varint(w, ((uint64_t)field << 3) | wt);
}

static void pbw_bytes(struct pb_w *w, uint32_t field, const void *data, size_t len)
{
	pbw_tag(w, field, 2);
	pbw_varint(w, len);
	memcpy(w->buf + w->len, data, len);
	w->len += len;
}

static void pbw_fixed32(struct pb_w *w, uint32_t field, uint32_t v)
{
	pbw_tag(w, field, 5);
	w->buf[w->len++] = (uint8_t)(v & 0xFFu);
	w->buf[w->len++] = (uint8_t)((v >> 8) & 0xFFu);
	w->buf[w->len++] = (uint8_t)((v >> 16) & 0xFFu);
	w->buf[w->len++] = (uint8_t)((v >> 24) & 0xFFu);
}

static void pbw_float(struct pb_w *w, uint32_t field, float f)
{
	uint32_t u = 0;

	memcpy(&u, &f, 4);
	pbw_fixed32(w, field, u);
}

static int build_mesh_frame(uint32_t from, uint32_t to, uint32_t id, uint8_t ch_hash,
			    uint32_t portnum, const uint8_t *inner, size_t inner_len,
			    const uint8_t *key, int key_len, uint8_t out[MESH_MAX_PAYLOAD])
{
	struct pb_w data = { 0 };

	pbw_tag(&data, 1, 0);
	pbw_varint(&data, portnum);
	pbw_bytes(&data, 2, inner, inner_len);

	memset(out, 0, MESH_HDR_BYTES);
	out[0] = (uint8_t)(to & 0xFFu);
	out[1] = (uint8_t)((to >> 8) & 0xFFu);
	out[2] = (uint8_t)((to >> 16) & 0xFFu);
	out[3] = (uint8_t)((to >> 24) & 0xFFu);
	out[4] = (uint8_t)(from & 0xFFu);
	out[5] = (uint8_t)((from >> 8) & 0xFFu);
	out[6] = (uint8_t)((from >> 16) & 0xFFu);
	out[7] = (uint8_t)((from >> 24) & 0xFFu);
	out[8] = (uint8_t)(id & 0xFFu);
	out[9] = (uint8_t)((id >> 8) & 0xFFu);
	out[10] = (uint8_t)((id >> 16) & 0xFFu);
	out[11] = (uint8_t)((id >> 24) & 0xFFu);
	out[12] = (uint8_t)((3u << 5) | (1u << 3) | 2u);	/* hop_start=3, want_ack=1, hop_limit=2 -> 1 hop away */
	out[13] = ch_hash;
	out[14] = 0;
	out[15] = 0x55;

	uint8_t nonce[16];

	mesh_build_nonce(id, from, nonce);
	mesh_aes_ctr(key, key_len, nonce, data.buf, out + MESH_HDR_BYTES, data.len);
	return (int)(MESH_HDR_BYTES + data.len);
}

/* ---- Tests ------------------------------------------------------------------------------------ */

static void test_aes_fips197_and_ctr(void)
{
	/* FIPS-197 Appendix C.1 AES-128: key=0001..0f, pt=0011..ff -> ct=69c4e0d86a7b0430d8cdb78070b4c55a
	 * Using CTR with nonce=pt and input=zeros yields E_K(nonce) = ct! */
	const uint8_t k128[16] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
				   0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
	const uint8_t n128[16] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
				   0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
	const uint8_t exp128[16] = { 0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
				     0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a };
	uint8_t zeros[16] = { 0 }, out[16];

	mesh_aes_ctr(k128, 16, n128, zeros, out, 16);
	assert(memcmp(out, exp128, 16) == 0);

	/* FIPS-197 Appendix C.3 AES-256 */
	const uint8_t k256[32] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
				   0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
				   0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
				   0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f };
	const uint8_t exp256[16] = { 0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
				     0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89 };

	mesh_aes_ctr(k256, 32, n128, zeros, out, 16);
	assert(memcmp(out, exp256, 16) == 0);

	/* Multi-block CTR roundtrip across 48 bytes */
	uint8_t msg[48], ct[48], dec[48], nonce[16];

	for (int i = 0; i < 48; i++)
		msg[i] = (uint8_t)(i * 7 + 3);
	mesh_build_nonce(0x11223344u, 0xAABBCCDDu, nonce);
	mesh_aes_ctr(k256, 32, nonce, msg, ct, sizeof(msg));
	assert(memcmp(ct, msg, sizeof(msg)) != 0);
	mesh_aes_ctr(k256, 32, nonce, ct, dec, sizeof(dec));
	assert(memcmp(dec, msg, sizeof(msg)) == 0);
	printf("  [PASS] AES-128 & AES-256 FIPS-197 + multi-block CTR\n");
}

static void test_psk_and_base64(void)
{
	const uint8_t exp_default[16] = { 0xd4, 0xf1, 0xbb, 0x3a, 0x20, 0x29, 0x07, 0x59,
					  0xf0, 0xbc, 0xff, 0xab, 0xcf, 0x4e, 0x69, 0x01 };
	uint8_t raw[32], key[32];
	size_t raw_len = 0;
	int klen = 0;

	assert(mesh_base64_decode("AQ==", raw, sizeof(raw), &raw_len) == 0);
	assert(raw_len == 1 && raw[0] == 1);
	assert(mesh_expand_psk(raw, raw_len, key, &klen) == 0);
	assert(klen == 16 && memcmp(key, exp_default, 16) == 0);
	assert(mesh_channel_hash("LongFast", key, 16) == 0x08u);

	assert(mesh_base64_decode("Ag==", raw, sizeof(raw), &raw_len) == 0);
	assert(mesh_expand_psk(raw, raw_len, key, &klen) == 0);
	assert(klen == 16 && key[15] == 0x02u);

	/* Invalid base64 rejected */
	assert(mesh_base64_decode("!!!invalid!!!", raw, sizeof(raw), &raw_len) != 0);
	assert(mesh_base64_decode("ABC", raw, sizeof(raw), &raw_len) != 0);
	printf("  [PASS] PSK expansion (AQ==, Ag==) & base64 validation\n");
}

static int emitted_count = 0;
static char last_ev[1536];

static void on_test_event(void *ctx, const char *json, size_t len)
{
	(void)ctx;
	emitted_count++;
	if (len >= sizeof(last_ev))
		len = sizeof(last_ev) - 1;
	memcpy(last_ev, json, len);
	last_ev[len] = '\0';
}

static void test_all_presets_end_to_end(void)
{
	const uint8_t def_key[16] = { 0xd4, 0xf1, 0xbb, 0x3a, 0x20, 0x29, 0x07, 0x59,
				      0xf0, 0xbc, 0xff, 0xab, 0xcf, 0x4e, 0x69, 0x01 };
	struct mesh_rx *rx = mesh_rx_new();
	struct mesh_state *st = mesh_state_new(MESH_PRESET_SHORT_FAST, on_test_event, NULL);

	assert(rx && st);

	/* 1. SHORT_FAST (SF7 / 812.5k): TEXT_MESSAGE_APP with +14 kHz CFO */
	{
		const char *msg = "Hello 2.4G Meshtastic!";
		uint8_t frame[MESH_MAX_PAYLOAD];
		int flen = build_mesh_frame(0xA1B2C3D4u, 0xFFFFFFFFu, 1001u, 0x0Au,
					    MESH_PORT_TEXT_MESSAGE, (const uint8_t *)msg, strlen(msg),
					    def_key, 16, frame);
		cf *iq = NULL;
		int n = 0;

		synth_lora_packet(MESH_PRESET_SHORT_FAST, MESH_SYNC_WORD, frame, flen, 14000.0, -1, &iq, &n);
		struct mesh_phy_pkt pkt;
		int np = mesh_rx_demod(rx, MESH_PRESET_SHORT_FAST, iq, n, &pkt, 1);

		assert(np == 1 && pkt.len == flen);
		assert(memcmp(pkt.bytes, frame, (size_t)flen) == 0);
		assert(mesh_state_feed(st, &pkt, 2406906250.0, -72.0f, 1700000000000000000ull) == 1);
		assert(strstr(last_ev, "\"text\":\"Hello 2.4G Meshtastic!\"") != NULL);
		assert(strstr(last_ev, "\"hops_away\":1") != NULL);
		free(iq);

		/* 1-bit flip in payload MUST fail CRC-16 */
		synth_lora_packet(MESH_PRESET_SHORT_FAST, MESH_SYNC_WORD, frame, flen, 0.0, 24, &iq, &n);
		assert(mesh_rx_demod(rx, MESH_PRESET_SHORT_FAST, iq, n, &pkt, 1) == 0);
		free(iq);

		/* Wrong sync word (ELRS 0x12) MUST be rejected */
		synth_lora_packet(MESH_PRESET_SHORT_FAST, 0x12u, frame, flen, 0.0, -1, &iq, &n);
		assert(mesh_rx_demod(rx, MESH_PRESET_SHORT_FAST, iq, n, &pkt, 1) == 0);
		free(iq);
	}

	/* 2. SHORT_TURBO (SF7 / 1625k): NODEINFO_APP */
	{
		struct pb_w user = { 0 };

		pbw_bytes(&user, 1, "!a1b2c3d4", 9);
		pbw_bytes(&user, 2, "Alpha Relay", 11);
		pbw_bytes(&user, 3, "ALFA", 4);
		pbw_tag(&user, 5, 0);
		pbw_varint(&user, 43);

		uint8_t frame[MESH_MAX_PAYLOAD];
		int flen = build_mesh_frame(0xA1B2C3D4u, 0xFFFFFFFFu, 1002u, 0x0Au,
					    MESH_PORT_NODEINFO, user.buf, user.len, def_key, 16, frame);
		cf *iq = NULL;
		int n = 0;

		synth_lora_packet(MESH_PRESET_SHORT_TURBO, MESH_SYNC_WORD, frame, flen, -9000.0, -1, &iq, &n);
		struct mesh_phy_pkt pkt;

		assert(mesh_rx_demod(rx, MESH_PRESET_SHORT_TURBO, iq, n, &pkt, 1) == 1);
		assert(mesh_state_feed(st, &pkt, 2410000000.0, -68.0f, 1700000001000000000ull) == 1);
		assert(strstr(last_ev, "\"short_name\":\"ALFA\"") != NULL);
		assert(strstr(last_ev, "\"long_name\":\"Alpha Relay\"") != NULL);
		free(iq);
	}

	/* 3. MEDIUM_FAST (SF9 / 812.5k): POSITION_APP (synthetic coords) */
	{
		struct pb_w pos = { 0 };

		pbw_fixed32(&pos, 1, (uint32_t)(int32_t)123456700);	/* +12.3456700 */
		pbw_fixed32(&pos, 2, (uint32_t)(int32_t)234567800);	/* +23.4567800 */
		pbw_tag(&pos, 3, 0);
		pbw_varint(&pos, 245);
		pbw_fixed32(&pos, 4, 1700000002u);
		pbw_tag(&pos, 19, 0);
		pbw_varint(&pos, 11);
		pbw_tag(&pos, 23, 0);
		pbw_varint(&pos, 32);

		uint8_t frame[MESH_MAX_PAYLOAD];
		int flen = build_mesh_frame(0xA1B2C3D4u, 0xFFFFFFFFu, 1003u, 0x0Au,
					    MESH_PORT_POSITION, pos.buf, pos.len, def_key, 16, frame);
		cf *iq = NULL;
		int n = 0;

		synth_lora_packet(MESH_PRESET_MEDIUM_FAST, MESH_SYNC_WORD, frame, flen, 3500.0, -1, &iq, &n);
		struct mesh_phy_pkt pkt;

		assert(mesh_rx_demod(rx, MESH_PRESET_MEDIUM_FAST, iq, n, &pkt, 1) == 1);
		assert(mesh_state_feed(st, &pkt, 2420000000.0, -75.0f, 1700000002000000000ull) == 1);
		assert(strstr(last_ev, "\"lat\":12.3456700") != NULL);
		assert(strstr(last_ev, "\"lon\":23.4567800") != NULL);
		assert(strstr(last_ev, "\"alt_m\":245") != NULL);
		free(iq);
	}

	/* 4. LONG_FAST (SF11 / 812.5k): TELEMETRY_APP (DeviceMetrics + EnvironmentMetrics) */
	{
		struct pb_w dev = { 0 }, env = { 0 }, tlm = { 0 };

		pbw_tag(&dev, 1, 0); pbw_varint(&dev, 87);
		pbw_float(&dev, 2, 4.12f);
		pbw_float(&dev, 3, 3.5f);
		pbw_float(&dev, 4, 1.2f);
		pbw_tag(&dev, 5, 0); pbw_varint(&dev, 3600);

		pbw_float(&env, 1, 22.5f);
		pbw_float(&env, 2, 48.0f);
		pbw_float(&env, 3, 1013.2f);

		pbw_fixed32(&tlm, 1, 1700000003u);
		pbw_bytes(&tlm, 2, dev.buf, dev.len);
		pbw_bytes(&tlm, 3, env.buf, env.len);

		uint8_t frame[MESH_MAX_PAYLOAD];
		int flen = build_mesh_frame(0xA1B2C3D4u, 0xFFFFFFFFu, 1004u, 0x0Au,
					    MESH_PORT_TELEMETRY, tlm.buf, tlm.len, def_key, 16, frame);
		cf *iq = NULL;
		int n = 0;

		synth_lora_packet(MESH_PRESET_LONG_FAST, MESH_SYNC_WORD, frame, flen, 1200.0, -1, &iq, &n);
		struct mesh_phy_pkt pkt;

		assert(mesh_rx_demod(rx, MESH_PRESET_LONG_FAST, iq, n, &pkt, 1) == 1);
		assert(mesh_state_feed(st, &pkt, 2406906250.0, -81.0f, 1700000003000000000ull) == 1);
		assert(strstr(last_ev, "\"battery_pct\":87") != NULL);
		assert(strstr(last_ev, "\"voltage_v\":4.12") != NULL);
		assert(strstr(last_ev, "\"temp_c\":22.50") != NULL);
		free(iq);
	}

	/* 5. LONG_MODERATE (SF11 / 406.25k, CR 4/8) with custom 256-bit PSK */
	{
		/* 32-byte synthetic key -> base64: AQI... */
		const char *psk_b64 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
		uint8_t custom_key[32];
		size_t klen = 0;

		assert(mesh_base64_decode(psk_b64, custom_key, sizeof(custom_key), &klen) == 0 && klen == 32);
		const char *secret_msg = "Private AES256 channel!";
		uint8_t frame[MESH_MAX_PAYLOAD];
		int flen = build_mesh_frame(0x11223344u, 0xFFFFFFFFu, 2001u, 0x5Au,
					    MESH_PORT_TEXT_MESSAGE, (const uint8_t *)secret_msg, strlen(secret_msg),
					    custom_key, 32, frame);
		cf *iq = NULL;
		int n = 0;

		synth_lora_packet(MESH_PRESET_LONG_MODERATE, MESH_SYNC_WORD, frame, flen, -600.0, -1, &iq, &n);
		struct mesh_phy_pkt pkt;

		assert(mesh_rx_demod(rx, MESH_PRESET_LONG_MODERATE, iq, n, &pkt, 1) == 1);
		/* Without custom PSK loaded, decryption MUST fail cleanly */
		assert(mesh_state_feed(st, &pkt, 2440000000.0, -79.0f, 1700000004000000000ull) == 0);

		/* Load custom PSK -> decryption succeeds and PSK is NEVER echoed in JSON! */
		int bits = 0;

		assert(mesh_state_set_psk_b64(st, psk_b64, &bits) == 0 && bits == 256);
		assert(mesh_state_feed(st, &pkt, 2440000000.0, -79.0f, 1700000004000000000ull) == 1);
		assert(strstr(last_ev, "Private AES256 channel!") != NULL);

		char jbuf[8192];
		size_t jlen = mesh_state_json(st, "meshtastic", jbuf, sizeof(jbuf));

		assert(jlen > 100);
		assert(strstr(jbuf, psk_b64) == NULL);
		assert(strstr(jbuf, "0123456789abcdef") == NULL);
		assert(strstr(jbuf, "\"psk_custom\":true") != NULL);
		assert(strstr(jbuf, "\"ALFA\"") != NULL);
		assert(strstr(jbuf, "Hello 2.4G Meshtastic!") != NULL);
		assert(strstr(jbuf, "Private AES256 channel!") != NULL);
		assert(strstr(jbuf, "\"preset\":\"LONG_MODERATE\"") != NULL);

		/* Verify AUTO preset parsing, naming, state JSON, and safe guard on mesh_rx_demod */
		enum mesh_preset_id parsed = MESH_PRESET_LONG_FAST;

		assert(mesh_preset_from_name("AUTO", &parsed) == 0);
		assert(parsed == MESH_PRESET_AUTO);
		assert(!strcmp(mesh_preset_name(MESH_PRESET_AUTO), "AUTO"));
		assert(mesh_rx_demod(rx, MESH_PRESET_AUTO, iq, n, &pkt, 1) == 0);
		mesh_state_set_preset(st, MESH_PRESET_AUTO);
		assert(mesh_state_get_preset(st) == MESH_PRESET_AUTO);
		mesh_state_json(st, "meshtastic", jbuf, sizeof(jbuf));
		assert(strstr(jbuf, "\"preset\":\"AUTO\"") != NULL);
		/* Concrete preset tags on nodes/messages must remain concrete (not "AUTO"). */
		assert(strstr(jbuf, "\"preset\":\"LONG_MODERATE\"") != NULL);
		assert(strstr(jbuf, "\"preset\":\"SHORT_FAST\"") != NULL);

		/* Small buffer rollback test -> valid closed JSON with truncated:true */
		char tiny[360];

		mesh_state_json(st, "meshtastic", tiny, sizeof(tiny));
		assert(strstr(tiny, "\"truncated\":true") != NULL);
		assert(tiny[strlen(tiny) - 2] == '}');
		free(iq);
	}

	mesh_state_free(st);
	mesh_rx_free(rx);
	printf("  [PASS] All 5 presets (SF7/9/11, 406k/812k/1625k, CR 4/5 & 4/8, AES-128 & AES-256, 4 PortNums)\n");
}

static void test_negative_and_zero_false_positives(void)
{
	struct mesh_rx *rx = mesh_rx_new();

	assert(rx != NULL);

	/* Malformed protobuf / invalid UTF-8 / control chars / out-of-range coords rejected */
	struct mesh_decoded_pkt dec;
	const uint8_t bad_trunc[] = { 0x08, 0x01, 0x12, 0x20, 'A', 'B' };
	const uint8_t bad_ctrl[] = { 0x08, 0x01, 0x12, 0x04, 'H', 0x01, 'i', '!' };
	const uint8_t bad_utf8[] = { 0x08, 0x01, 0x12, 0x03, 0xFF, 0xFE, 0x80 };
	const uint8_t bad_wt[] = { 0x0B, 0x01 };

	memset(&dec, 0, sizeof(dec));
	assert(mesh_decode_protobuf(bad_trunc, sizeof(bad_trunc), &dec) != 0);
	assert(mesh_decode_protobuf(bad_ctrl, sizeof(bad_ctrl), &dec) != 0);
	assert(mesh_decode_protobuf(bad_utf8, sizeof(bad_utf8), &dec) != 0);
	assert(mesh_decode_protobuf(bad_wt, sizeof(bad_wt), &dec) != 0);

	/* 120 random noise & tone bursts across SHORT_FAST & MEDIUM_FAST -> 0 false positives */
	uint32_t rng = 0x13579BDFu;
	cf *noise = malloc(16384 * sizeof(cf));

	assert(noise != NULL);
	int fp = 0;

	for (int trial = 0; trial < 120; trial++) {
		for (int k = 0; k < 16384; k++) {
			rng = rng * 1664525u + 1013904223u;
			float re = ((float)(int32_t)rng) * (1.0f / 2147483648.0f);

			rng = rng * 1664525u + 1013904223u;
			float im = ((float)(int32_t)rng) * (1.0f / 2147483648.0f);
			if (trial % 4 == 0) {
				float ang = 0.37f * (float)k;

				re += 2.0f * cosf(ang);
				im += 2.0f * sinf(ang);
			}
			noise[k] = re + I * im;
		}
		struct mesh_phy_pkt pkt;
		enum mesh_preset_id p = (trial & 1) ? MESH_PRESET_SHORT_FAST : MESH_PRESET_MEDIUM_FAST;

		fp += mesh_rx_demod(rx, p, noise, 16384, &pkt, 1);
	}
	assert(fp == 0);
	free(noise);
	mesh_rx_free(rx);
	printf("  [PASS] Malformed protobuf/UTF-8 rejection & 0 false positives across 120 noise/tone bursts\n");
}

int main(void)
{
	printf("Running Meshtastic 2.4 GHz unit checks...\n");
	test_aes_fips197_and_ctr();
	test_psk_and_base64();
	test_all_presets_end_to_end();
	test_negative_and_zero_false_positives();
	printf("ALL MESHTASTIC C CHECKS PASSED!\n");
	return 0;
}
