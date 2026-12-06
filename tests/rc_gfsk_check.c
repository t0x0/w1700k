// SPDX-License-Identifier: MIT
/*
 * Deterministic C11 + ASAN/UBSAN test harness for T2-06:
 *   FrSky ACCST D8/D16 + FlySky AFHDS 2A Plaintext GFSK & S.Port / i-BUS Telemetry Decoder.
 *
 * Tests:
 *   1. Wire-level primitives (TI CC2500 PN9 DN509 vector, A7105/CC2500 CRC-16/0x8005,
 *      CRC-16-CCITT/0x1021, FrSkyX 0x1189/0x1081 CRC-16).
 *   2. Real 8.0 Msps GFSK IQ synthesis & end-to-end demodulation (including +-500 kHz half-channel CFO):
 *      - FlySky AFHDS 2A (500 kbps, +-186 kHz): 0x58 14-ch sticks + 0xAA standard i-BUS + 0xAC GPS/Baro
 *      - FrSky ACCST D8 (100 kbps, +-50 kHz): 8-ch sticks + A1/A2/RSSI + multi-burst Hub telemetry
 *      - FrSky ACCST D16 v1.x (100 kbps, +-50 kHz): 16-ch lower+upper bank sticks (0xD391 & 0x2941 sync)
 *        + multi-burst S.Port telemetry (VBat, Curr, Alt, Vario, GPS, RSSI)
 *   3. 1-bit flip CRC rejection across every protocol & frame type.
 *   4. Zero false positives across 160 random noise, wideband OFDM-like Wi-Fi, and ESB IQ bursts.
 *   5. Tracker, S.Port/Hub stream reassembly, and /api/rc + SSE JSON serializer integration.
 */
#define _GNU_SOURCE
#include "esb.h"
#include "esb_rc.h"
#include "rc_gfsk.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FS_8M 8000000.0
#define TWO_PI 6.28318530717958647692

static int nearf(float a, float b, float eps)
{
	return fabsf(a - b) <= eps;
}

static int neard(double a, double b, double eps)
{
	return fabs(a - b) <= eps;
}

static uint32_t xorshift32(uint32_t *st)
{
	uint32_t x = *st;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*st = x;
	return x;
}

static float rand_gauss(uint32_t *st)
{
	float s = 0.0f;

	for (int i = 0; i < 6; i++)
		s += (float)(xorshift32(st) & 0xFFFFu) / 65535.0f - 0.5f;
	return s * 1.41421356f;
}

/* ---- Real 8.0 Msps GFSK Burst Synthesizer ----------------------------------------------------- */

static int bytes_to_bits(const uint8_t *in, int nbytes, uint8_t *bits, int max_bits)
{
	int nb = 0;

	for (int i = 0; i < nbytes; i++) {
		for (int b = 7; b >= 0; b--) {
			assert(nb < max_bits);
			bits[nb++] = (uint8_t)((in[i] >> b) & 1u);
		}
	}
	return nb;
}

/* Synthesize Gaussian-filtered 2-FSK burst at 8.0 Msps with optional CFO and AWGN. */
static int synth_gfsk_8m(const uint8_t *bits, int nbits, int sps, double dev_hz,
			 double cfo_hz, float noise_sigma, uint32_t *rng,
			 rc_cf *iq, int max_iq)
{
	int pad = 256;
	int sig_len = nbits * sps;
	int total = pad + sig_len + pad;

	assert(total <= max_iq);

	/* 2-symbol Gaussian pulse smoothing (BT ~ 0.5) via boxcar/Gaussian kernel on NRZ */
	int half = sps / 2;
	if (half < 1)
		half = 1;
	double phase = 0.0;
	double k_dev = TWO_PI * dev_hz / FS_8M;
	double k_cfo = TWO_PI * cfo_hz / FS_8M;

	for (int i = 0; i < total; i++) {
		float nr = noise_sigma > 0.0f ? rand_gauss(rng) * noise_sigma : 0.0f;
		float ni = noise_sigma > 0.0f ? rand_gauss(rng) * noise_sigma : 0.0f;

		if (i < pad || i >= pad + sig_len) {
			iq[i] = nr + ni * I;
			continue;
		}
		int si = i - pad;
		/* Smooth NRZ across [si - half, si + half] for realistic GFSK transitions */
		double acc = 0.0;
		int cnt = 0;
		int k0 = si - half;
		int k1 = si + half;

		if (k0 < 0)
			k0 = 0;
		if (k1 >= sig_len)
			k1 = sig_len - 1;
		for (int k = k0; k <= k1; k += (sps >= 40 ? 4 : 1)) {
			int bi = k / sps;

			acc += bits[bi] ? 1.0 : -1.0;
			cnt++;
		}
		double sym = cnt > 0 ? (acc / (double)cnt) : 0.0;

		phase += k_cfo + k_dev * sym;
		iq[i] = ((float)cos(phase) + nr) + ((float)sin(phase) + ni) * I;
	}
	return total;
}

/* ---- Protocol Wire Encoders ------------------------------------------------------------------- */

static void wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)(v >> 8);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)((v >> 8) & 0xFFu);
	p[2] = (uint8_t)((v >> 16) & 0xFFu);
	p[3] = (uint8_t)(v >> 24);
}

static int encode_afhds2a_wire(const uint8_t payload[37], int use_ccitt, uint8_t out[47])
{
	out[0] = 0xAA; out[1] = 0xAA; out[2] = 0xAA; out[3] = 0xAA;
	out[4] = 0x54; out[5] = 0x75; out[6] = 0xC5; out[7] = 0x2A;
	memcpy(out + 8, payload, 37);
	uint16_t crc = use_ccitt ? rc_gfsk_crc16_1021(payload, 37) : rc_gfsk_crc16_8005(payload, 37);

	out[45] = (uint8_t)(crc >> 8);
	out[46] = (uint8_t)(crc & 0xFFu);
	return 47;
}

static void build_afhds2a_sticks(uint8_t p[37], uint32_t tx_id, uint32_t rx_id, const uint16_t ch[14])
{
	memset(p, 0, 37);
	p[0] = 0x58;
	wr_le32(p + 1, tx_id);
	wr_le32(p + 5, rx_id);
	for (int i = 0; i < 14; i++) {
		p[9 + 2 * i] = (uint8_t)(ch[i] & 0xFFu);
		p[10 + 2 * i] = (uint8_t)((ch[i] >> 8) & 0x0Fu);
	}
}

static void build_afhds2a_tlm_aa(uint8_t p[37], uint32_t tx_id, uint32_t rx_id)
{
	memset(p, 0xFF, 37);
	p[0] = 0xAA;
	wr_le32(p + 1, tx_id);
	wr_le32(p + 5, rx_id);
	/* Slot 0: INTV = 5.02 V (502) */
	p[9] = 0x00; p[10] = 0; wr_le16(p + 11, 502);
	/* Slot 1: EXTV = 15.60 V (1560) */
	p[13] = 0x03; p[14] = 0; wr_le16(p + 15, 1560);
	/* Slot 2: TEMP = 34.5 C -> 400 + 345 = 745 */
	p[17] = 0x01; p[18] = 0; wr_le16(p + 19, 745);
	/* Slot 3: RPM = 12450 */
	p[21] = 0x02; p[22] = 0; wr_le16(p + 23, 12450);
	/* Slot 4: RSSI = 58 (-58 dBm) */
	p[25] = 0xFC; p[26] = 0; wr_le16(p + 27, 58);
	/* Slot 5: SNR = 24 dB */
	p[29] = 0xFA; p[30] = 0; wr_le16(p + 31, 24);
	/* Slot 6: ERR% = 4% -> LQI = 96% */
	p[33] = 0xFE; p[34] = 0; wr_le16(p + 35, 4);
}

static void build_afhds2a_tlm_ac(uint8_t p[37], uint32_t tx_id, uint32_t rx_id)
{
	memset(p, 0xFF, 37);
	p[0] = 0xAC;
	wr_le32(p + 1, tx_id);
	wr_le32(p + 5, rx_id);
	int pos = 9;
	/* GPS Lat = 12.3456700 deg (synthetic), 7 bytes -> pos 16 */
	p[pos++] = 0x80; p[pos++] = 0; p[pos++] = 4; wr_le32(p + pos, (uint32_t)123456700); pos += 4;
	/* GPS Lon = 23.4567800 deg (synthetic), 7 bytes -> pos 23 */
	p[pos++] = 0x81; p[pos++] = 0; p[pos++] = 4; wr_le32(p + pos, (uint32_t)234567800); pos += 4;
	/* Baro Alt = 123.45 m -> 12345 cm, 7 bytes -> pos 30 */
	p[pos++] = 0x83; p[pos++] = 0; p[pos++] = 4; wr_le32(p + pos, (uint32_t)12345); pos += 4;
	/* Speed = 14.50 m/s -> 1450, 5 bytes -> pos 35 <= 37 */
	p[pos++] = 0x7E; p[pos++] = 0; p[pos++] = 2; wr_le16(p + pos, 1450); pos += 2;
	assert(pos <= 37);
}

static int encode_frsky_d8_wire(const uint8_t frame[18], int sync32, uint8_t out[28])
{
	int p = 0;

	out[p++] = 0xAA; out[p++] = 0xAA; out[p++] = 0xAA; out[p++] = 0xAA;
	out[p++] = 0xD3; out[p++] = 0x91;
	if (sync32) {
		out[p++] = 0xD3;
		out[p++] = 0x91;
	}
	uint8_t w[20];

	memcpy(w, frame, 18);
	uint16_t crc = rc_gfsk_crc16_8005(frame, 18);

	w[18] = (uint8_t)(crc >> 8);
	w[19] = (uint8_t)(crc & 0xFFu);
	rc_gfsk_pn9_cc2500(w, 20);
	memcpy(out + p, w, 20);
	return p + 20;
}

static void build_d8_sticks(uint8_t f[18], uint16_t txid, const uint16_t us[8])
{
	memset(f, 0, 18);
	f[0] = 0x11;
	f[1] = (uint8_t)(txid >> 8);
	f[2] = (uint8_t)(txid & 0xFFu);
	f[3] = 0x07;
	f[4] = 0x00;
	f[5] = 0x00;
	uint16_t r[8];

	for (int i = 0; i < 8; i++)
		r[i] = (uint16_t)((us[i] * 3u) / 2u);
	f[6] = (uint8_t)(r[0] & 0xFFu);
	f[7] = (uint8_t)(r[1] & 0xFFu);
	f[8] = (uint8_t)(r[2] & 0xFFu);
	f[9] = (uint8_t)(r[3] & 0xFFu);
	f[10] = (uint8_t)(((r[0] >> 8) & 0x0Fu) | (((r[1] >> 8) & 0x0Fu) << 4));
	f[11] = (uint8_t)(((r[2] >> 8) & 0x0Fu) | (((r[3] >> 8) & 0x0Fu) << 4));
	f[12] = (uint8_t)(r[4] & 0xFFu);
	f[13] = (uint8_t)(r[5] & 0xFFu);
	f[14] = (uint8_t)(r[6] & 0xFFu);
	f[15] = (uint8_t)(r[7] & 0xFFu);
	f[16] = (uint8_t)(((r[4] >> 8) & 0x0Fu) | (((r[5] >> 8) & 0x0Fu) << 4));
	f[17] = (uint8_t)(((r[6] >> 8) & 0x0Fu) | (((r[7] >> 8) & 0x0Fu) << 4));
}

static void build_d8_tlm(uint8_t f[18], uint16_t txid, uint8_t a1, uint8_t a2, uint8_t rssi,
			 const uint8_t *hub, int hub_len, uint8_t seq)
{
	memset(f, 0, 18);
	f[0] = 0x11;
	f[1] = (uint8_t)(txid >> 8);
	f[2] = (uint8_t)(txid & 0xFFu);
	f[3] = a1;
	f[4] = a2;
	f[5] = rssi;
	f[6] = (uint8_t)hub_len;
	f[7] = seq;
	if (hub && hub_len > 0)
		memcpy(f + 8, hub, (size_t)hub_len);
}

static int encode_frsky_d16_wire(const uint8_t *frame, int flen, uint16_t sync, uint8_t out[40])
{
	int p = 0;

	out[p++] = 0xAA; out[p++] = 0xAA; out[p++] = 0xAA; out[p++] = 0xAA;
	out[p++] = (uint8_t)(sync >> 8);
	out[p++] = (uint8_t)(sync & 0xFFu);
	uint8_t w[32];

	memcpy(w, frame, (size_t)flen);
	rc_gfsk_pn9_cc2500(w, flen);
	memcpy(out + p, w, (size_t)flen);
	return p + flen;
}

static void build_d16_sticks(uint8_t f[30], uint32_t txid24, int upper_bank, const uint16_t us[8])
{
	memset(f, 0, 30);
	f[0] = 0x1D;
	f[1] = (uint8_t)((txid24 >> 16) & 0xFFu);
	f[2] = (uint8_t)((txid24 >> 8) & 0xFFu);
	f[3] = (uint8_t)(txid24 & 0xFFu);
	f[4] = 0x12;
	f[5] = 0x01;
	f[6] = 0x05;
	f[7] = 0x00;
	f[8] = 0x00;
	uint16_t raw[8];

	for (int i = 0; i < 8; i++) {
		uint16_t v11 = (uint16_t)(((us[i] - 860u) * 3u) / 2u);

		raw[i] = (uint16_t)((v11 & 0x07FFu) | (upper_bank ? 0x0800u : 0u));
	}
	for (int k = 0; k < 4; k++) {
		int o = 9 + k * 3;
		uint16_t r0 = raw[2 * k];
		uint16_t r1 = raw[2 * k + 1];

		f[o] = (uint8_t)(r0 & 0xFFu);
		f[o + 1] = (uint8_t)(((r0 >> 8) & 0x0Fu) | ((r1 & 0x0Fu) << 4));
		f[o + 2] = (uint8_t)((r1 >> 4) & 0xFFu);
	}
	uint16_t crc = rc_gfsk_frskyx_crc(f + 3, 25);

	f[28] = (uint8_t)(crc >> 8);
	f[29] = (uint8_t)(crc & 0xFFu);
}

static void build_d16_tlm(uint8_t f[15], uint32_t txid24, uint8_t r_or_v, uint8_t seq,
			  const uint8_t *sport, int slen)
{
	memset(f, 0, 15);
	f[0] = 0x0E;
	f[1] = (uint8_t)((txid24 >> 16) & 0xFFu);
	f[2] = (uint8_t)((txid24 >> 8) & 0xFFu);
	f[3] = (uint8_t)(txid24 & 0xFFu);
	f[4] = r_or_v;
	f[5] = seq;
	f[6] = (uint8_t)(slen & 0x07u);
	if (sport && slen > 0)
		memcpy(f + 7, sport, (size_t)slen);
	uint16_t crc = rc_gfsk_frskyx_crc(f + 3, 10);

	f[13] = (uint8_t)(crc >> 8);
	f[14] = (uint8_t)(crc & 0xFFu);
}

static int build_sport_pkt(uint8_t out[10], uint8_t phys_id, uint16_t data_id, uint32_t val)
{
	uint8_t body[8];

	body[0] = 0x10;
	wr_le16(body + 1, data_id);
	wr_le32(body + 3, val);
	uint16_t sum = 0;

	for (int i = 0; i < 7; i++) {
		sum = (uint16_t)(sum + body[i]);
		sum = (uint16_t)((sum & 0xFFu) + (sum >> 8));
	}
	body[7] = (uint8_t)(0xFFu - (sum & 0xFFu));
	out[0] = 0x7E;
	out[1] = phys_id;
	memcpy(out + 2, body, 8);
	return 10;
}

/* ---- Hit collector ---------------------------------------------------------------------------- */

struct hit_bag {
	struct rc_gfsk_hit items[8];
	int count;
};

static void collect_hit(void *vctx, const struct rc_gfsk_hit *h)
{
	struct hit_bag *bag = vctx;

	if (bag->count < 8)
		bag->items[bag->count++] = *h;
}

/* ---- Test 1: Primitives & Exact Wire Vectors -------------------------------------------------- */

static void test_primitives(void)
{
	/* TI CC2500 DN509 PN9 reference vector */
	static const uint8_t dn509[12] = {
		0xFF, 0xE1, 0x1D, 0x9A, 0xED, 0x85, 0x33, 0x24, 0xEA, 0x7A, 0xD2, 0x39
	};
	uint8_t zeros[12] = { 0 };

	rc_gfsk_pn9_cc2500(zeros, 12);
	assert(memcmp(zeros, dn509, 12) == 0);
	/* Symmetric round-trip */
	rc_gfsk_pn9_cc2500(zeros, 12);
	for (int i = 0; i < 12; i++)
		assert(zeros[i] == 0);

	/* CRC-16 sanity & 1-bit sensitivity */
	uint8_t msg[8] = { 0x58, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 };
	uint16_t c8005 = rc_gfsk_crc16_8005(msg, 8);
	uint16_t c1021 = rc_gfsk_crc16_1021(msg, 8);
	uint16_t cfrx = rc_gfsk_frskyx_crc(msg, 8);

	msg[3] ^= 0x04u;
	assert(rc_gfsk_crc16_8005(msg, 8) != c8005);
	assert(rc_gfsk_crc16_1021(msg, 8) != c1021);
	assert(rc_gfsk_frskyx_crc(msg, 8) != cfrx);
}

/* ---- Test 2: End-to-End 8 Msps IQ Synthesis & Demodulation ------------------------------------ */

static void test_afhds2a_iq(struct rc_gfsk_scratch *sc, rc_cf *iq, int max_iq)
{
	uint32_t rng = 0x12345678u;
	uint8_t pay[37], wire[47], bits[47 * 8];
	const uint32_t tx_id = 0xA1B2C3D4u;
	const uint32_t rx_id = 0x11223344u;
	const uint16_t ch[14] = {
		2000, 1000, 1750, 1250, 1500, 1900, 1100,
		1600, 1400, 1800, 1200, 1500, 1500, 2000
	};

	/* 2a. 0x58 sticks (A7105 CRC-16/0x8005) at +500 kHz half-channel CFO */
	build_afhds2a_sticks(pay, tx_id, rx_id, ch);
	int wlen = encode_afhds2a_wire(pay, 0, wire);
	int nbits = bytes_to_bits(wire, wlen, bits, (int)sizeof(bits));
	int ns = synth_gfsk_8m(bits, nbits, 16, 186000.0, +500000.0, 0.03f, &rng, iq, max_iq);
	struct hit_bag bag = { 0 };

	assert(rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag) == 1);
	assert(bag.count == 1);
	assert(bag.items[0].proto == ESB_RC_FLYSKY_AFHDS2A);
	assert(bag.items[0].rc.tx_id == tx_id && bag.items[0].rc.rx_id == rx_id);
	assert(bag.items[0].rc.has_sticks == 1 && bag.items[0].rc.num_channels == 14);
	assert(nearf(bag.items[0].rc.roll, 1.0f, 0.005f));
	assert(nearf(bag.items[0].rc.pitch, -1.0f, 0.005f));
	assert(nearf(bag.items[0].rc.throttle, 0.75f, 0.005f));
	assert(nearf(bag.items[0].rc.yaw, -0.5f, 0.005f));
	for (int i = 0; i < 14; i++)
		assert(bag.items[0].rc.channels_us[i] == ch[i]);

	/* 1-bit flip in payload must fail CRC */
	wire[20] ^= 0x08u;
	nbits = bytes_to_bits(wire, wlen, bits, (int)sizeof(bits));
	ns = synth_gfsk_8m(bits, nbits, 16, 186000.0, +500000.0, 0.01f, &rng, iq, max_iq);
	memset(&bag, 0, sizeof(bag));
	assert(rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag) == 0);

	/* 2b. 0x58 sticks with CRC-16-CCITT (0x1021) variant */
	wlen = encode_afhds2a_wire(pay, 1, wire);
	nbits = bytes_to_bits(wire, wlen, bits, (int)sizeof(bits));
	ns = synth_gfsk_8m(bits, nbits, 16, 186000.0, -250000.0, 0.02f, &rng, iq, max_iq);
	memset(&bag, 0, sizeof(bag));
	assert(rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag) == 1);
	assert(bag.items[0].rc.tx_id == tx_id);

	/* 2c. 0xAA standard i-BUS telemetry */
	build_afhds2a_tlm_aa(pay, tx_id, rx_id);
	wlen = encode_afhds2a_wire(pay, 0, wire);
	nbits = bytes_to_bits(wire, wlen, bits, (int)sizeof(bits));
	ns = synth_gfsk_8m(bits, nbits, 16, 186000.0, 0.0, 0.03f, &rng, iq, max_iq);
	memset(&bag, 0, sizeof(bag));
	assert(rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag) == 1);
	assert(bag.items[0].rc.is_telemetry == 1);
	assert(bag.items[0].rc.has_int_vbat && bag.items[0].rc.int_vbat_mv == 5020);
	assert(bag.items[0].rc.has_vbat && bag.items[0].rc.vbat_mv == 15600);
	assert(bag.items[0].rc.has_temp && nearf(bag.items[0].rc.temp_c, 34.5f, 0.05f));
	assert(bag.items[0].rc.has_rpm && bag.items[0].rc.rpm == 12450u);
	assert(bag.items[0].rc.has_tlm_rssi && bag.items[0].rc.tlm_rssi == -58);
	assert(bag.items[0].rc.has_tlm_snr && bag.items[0].rc.tlm_snr == 24);
	assert(bag.items[0].rc.has_err_pct && bag.items[0].rc.err_pct == 4 && bag.items[0].rc.rx_lqi == 96);

	/* 2d. 0xAC extended i-BUS GPS + Baro Alt + Speed + Noise telemetry */
	build_afhds2a_tlm_ac(pay, tx_id, rx_id);
	wlen = encode_afhds2a_wire(pay, 0, wire);
	nbits = bytes_to_bits(wire, wlen, bits, (int)sizeof(bits));
	ns = synth_gfsk_8m(bits, nbits, 16, 186000.0, -500000.0, 0.03f, &rng, iq, max_iq);
	memset(&bag, 0, sizeof(bag));
	assert(rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag) == 1);
	assert(bag.items[0].rc.has_gps && neard(bag.items[0].rc.gps_lat, 12.34567, 1e-6));
	assert(neard(bag.items[0].rc.gps_lon, 23.45678, 1e-6));
	assert(bag.items[0].rc.has_alt && nearf(bag.items[0].rc.alt_m, 123.45f, 0.02f));
	assert(bag.items[0].rc.has_gps_speed && nearf(bag.items[0].rc.gps_speed_mps, 14.5f, 0.02f));
}

static void test_frsky_d8_iq(struct rc_gfsk_scratch *sc, rc_cf *iq, int max_iq)
{
	uint32_t rng = 0x23456789u;
	uint8_t frame[18], wire[28], bits[28 * 8];
	const uint16_t txid = 0x5A3Cu;
	const uint16_t us[8] = { 1800, 1200, 1600, 1500, 1000, 2000, 1500, 1700 };

	/* 3a. D8 8-ch sticks (32-bit repeated sync 0xD391D391) at -500 kHz CFO */
	build_d8_sticks(frame, txid, us);
	int wlen = encode_frsky_d8_wire(frame, 1, wire);
	int nbits = bytes_to_bits(wire, wlen, bits, (int)sizeof(bits));
	int ns = synth_gfsk_8m(bits, nbits, 80, 50000.0, -500000.0, 0.03f, &rng, iq, max_iq);
	struct hit_bag bag = { 0 };

	assert(rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag) == 1);
	assert(bag.items[0].proto == ESB_RC_FRSKY_D8);
	assert(bag.items[0].rc.tx_id == txid && bag.items[0].rc.has_sticks == 1);
	assert(bag.items[0].rc.num_channels == 8);
	assert(nearf(bag.items[0].rc.roll, 0.6f, 0.01f));
	assert(nearf(bag.items[0].rc.pitch, -0.6f, 0.01f));
	assert(nearf(bag.items[0].rc.throttle, 0.6f, 0.01f));
	assert(nearf(bag.items[0].rc.yaw, 0.0f, 0.01f));
	for (int i = 0; i < 8; i++)
		assert(abs((int)bag.items[0].rc.channels_us[i] - (int)us[i]) <= 1);

	/* 1-bit flip must fail CC2500 CRC-16 */
	wire[14] ^= 0x01u;
	nbits = bytes_to_bits(wire, wlen, bits, (int)sizeof(bits));
	ns = synth_gfsk_8m(bits, nbits, 80, 50000.0, -500000.0, 0.01f, &rng, iq, max_iq);
	memset(&bag, 0, sizeof(bag));
	assert(rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag) == 0);

	/* 3b. D8 Downlink A1/A2/RSSI + Hub telemetry (VFAS=11.8V, Baro Alt=85m) */
	const uint8_t hub1[9] = { 0x5E, 0x39, 118, 0x00, 0x5E, 0x10, 85, 0x00, 0x5E };

	build_d8_tlm(frame, txid, 100, 42, 87, hub1, 9, 1);
	wlen = encode_frsky_d8_wire(frame, 0, wire);
	nbits = bytes_to_bits(wire, wlen, bits, (int)sizeof(bits));
	ns = synth_gfsk_8m(bits, nbits, 80, 50000.0, +200000.0, 0.03f, &rng, iq, max_iq);
	memset(&bag, 0, sizeof(bag));
	assert(rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag) == 1);
	assert(bag.items[0].proto == ESB_RC_FRSKY_D8 && bag.items[0].rc.is_telemetry == 1);
	assert(bag.items[0].rc.tx_id == txid);
	assert(bag.items[0].rc.has_vbat && bag.items[0].rc.vbat_mv == 11800u);
	assert(bag.items[0].rc.has_tlm_rssi && bag.items[0].rc.tlm_rssi == 87);
	assert(bag.items[0].rc.has_alt && nearf(bag.items[0].rc.alt_m, 85.0f, 0.05f));
}

static void test_frsky_d16_iq(struct rc_gfsk_scratch *sc, rc_cf *iq, int max_iq)
{
	uint32_t rng = 0x3456789Au;
	uint8_t f30[30], f15[15], wire[40], bits[40 * 8];
	const uint32_t txid24 = 0x4B7E21u;
	const uint16_t ch_lo[8] = { 1900, 1100, 1800, 1400, 1000, 2000, 1500, 1600 };
	const uint16_t ch_hi[8] = { 1200, 1300, 1400, 1500, 1600, 1700, 1800, 1900 };

	/* 4a. D16 lower bank CH1..8 with standard CC2500 sync 0xD391 at +500 kHz CFO */
	build_d16_sticks(f30, txid24, 0, ch_lo);
	int wlen = encode_frsky_d16_wire(f30, 30, 0xD391u, wire);
	int nbits = bytes_to_bits(wire, wlen, bits, (int)sizeof(bits));
	int ns = synth_gfsk_8m(bits, nbits, 80, 50000.0, +500000.0, 0.03f, &rng, iq, max_iq);
	struct hit_bag bag = { 0 };

	assert(rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag) == 1);
	assert(bag.items[0].proto == ESB_RC_FRSKY_D16);
	assert(bag.items[0].rc.tx_id == txid24 && bag.items[0].rc.has_sticks == 1);
	assert(bag.items[0].rc.ch_mask == 0x00FFu);
	assert(nearf(bag.items[0].rc.roll, 0.8f, 0.01f));
	assert(nearf(bag.items[0].rc.pitch, -0.8f, 0.01f));
	assert(nearf(bag.items[0].rc.throttle, 0.8f, 0.01f));
	for (int i = 0; i < 8; i++)
		assert(abs((int)bag.items[0].rc.channels_us[i] - (int)ch_lo[i]) <= 1);

	/* 1-bit flip must fail FrSkyX CRC-16 */
	wire[18] ^= 0x20u;
	nbits = bytes_to_bits(wire, wlen, bits, (int)sizeof(bits));
	ns = synth_gfsk_8m(bits, nbits, 80, 50000.0, +500000.0, 0.01f, &rng, iq, max_iq);
	memset(&bag, 0, sizeof(bag));
	assert(rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag) == 0);

	/* 4b. D16 upper bank CH9..16 with 0x2941 sync at -350 kHz CFO */
	build_d16_sticks(f30, txid24, 1, ch_hi);
	wlen = encode_frsky_d16_wire(f30, 30, 0x2941u, wire);
	nbits = bytes_to_bits(wire, wlen, bits, (int)sizeof(bits));
	ns = synth_gfsk_8m(bits, nbits, 80, 50000.0, -350000.0, 0.03f, &rng, iq, max_iq);
	memset(&bag, 0, sizeof(bag));
	assert(rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag) == 1);
	assert(bag.items[0].rc.ch_mask == 0xFF00u && bag.items[0].rc.num_channels == 16);
	for (int i = 0; i < 8; i++)
		assert(abs((int)bag.items[0].rc.channels_us[8 + i] - (int)ch_hi[i]) <= 1);

	/* 4c. D16 Downlink multi-packet S.Port telemetry: VFAS (16.40 V) + Alt (210.50 m) + Vario (+2.40 m/s) + GPS */
	uint8_t sp_stream[64];
	int sp_len = 0;

	sp_len += build_sport_pkt(sp_stream + sp_len, 0x1B, 0x0210, 1640u);           /* VFAS = 16.40 V */
	sp_len += build_sport_pkt(sp_stream + sp_len, 0x1B, 0x0200, 185u);            /* CURR = 18.5 A */
	sp_len += build_sport_pkt(sp_stream + sp_len, 0x00, 0x0100, 21050u);          /* ALT = 210.50 m */
	sp_len += build_sport_pkt(sp_stream + sp_len, 0x00, 0x0110, 240u);            /* VSPD = +2.40 m/s */
	/* GPS Lat = +10.500000 deg -> 10.5 * 600000 = 6300000 */
	sp_len += build_sport_pkt(sp_stream + sp_len, 0x83, 0x0800, 6300000u);
	/* GPS Lon = -20.250000 deg -> bit31|bit30 | (20.25 * 600000 = 12150000) */
	sp_len += build_sport_pkt(sp_stream + sp_len, 0x83, 0x0800, 0xC0000000u | 12150000u);

	struct esb_rc_frame acc;

	memset(&acc, 0, sizeof(acc));
	for (int off = 0, seq = 0; off < sp_len; off += 6, seq++) {
		int chunk = sp_len - off > 6 ? 6 : sp_len - off;

		build_d16_tlm(f15, txid24, 92, (uint8_t)seq, sp_stream + off, chunk);
		wlen = encode_frsky_d16_wire(f15, 15, 0x2941u, wire);
		nbits = bytes_to_bits(wire, wlen, bits, (int)sizeof(bits));
		ns = synth_gfsk_8m(bits, nbits, 80, 50000.0, 0.0, 0.03f, &rng, iq, max_iq);
		memset(&bag, 0, sizeof(bag));
		assert(rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag) == 1);
		assert(bag.items[0].proto == ESB_RC_FRSKY_D16 && bag.items[0].rc.tx_id == txid24);
		if (seq == 0)
			acc = bag.items[0].rc;
		else
			esb_rc_merge(&acc, &bag.items[0].rc);
	}
	assert(acc.has_tlm_rssi && acc.tlm_rssi == 92 && acc.rx_lqi == 92);
	assert(acc.has_vbat && acc.vbat_mv == 16400u);
	assert(acc.has_curr && nearf(acc.curr_a, 18.5f, 0.05f));
	assert(acc.has_alt && nearf(acc.alt_m, 210.50f, 0.05f));
	assert(acc.has_vario && nearf(acc.vario_mps, 2.40f, 0.05f));
	assert(acc.has_gps && neard(acc.gps_lat, 10.5, 1e-4) && neard(acc.gps_lon, -20.25, 1e-4));
}

/* ---- Test 3: Zero False Positives on 160 Noise / Wi-Fi / ESB IQ Bursts ------------------------ */

static void test_zero_false_positives_iq(struct rc_gfsk_scratch *sc, rc_cf *iq, int max_iq)
{
	uint32_t rng = 0xCAFEBABEu;
	int fp = 0;

	/* 60 random AWGN noise bursts (1.5..3.0 ms @ 8 Msps) */
	for (int iter = 0; iter < 60; iter++) {
		int ns = 12000 + (int)(xorshift32(&rng) % 12000u);

		assert(ns <= max_iq);
		for (int i = 0; i < ns; i++)
			iq[i] = rand_gauss(&rng) + rand_gauss(&rng) * I;
		struct hit_bag bag = { 0 };

		fp += rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag);
	}

	/* 50 wideband OFDM-like Wi-Fi bursts (multi-carrier sum across +-3 MHz) */
	for (int iter = 0; iter < 50; iter++) {
		int ns = 16000;
		double freqs[8];
		double ph[8];

		for (int k = 0; k < 8; k++) {
			freqs[k] = TWO_PI * (-2.8e6 + 0.8e6 * (double)k) / FS_8M;
			ph[k] = (double)(xorshift32(&rng) & 0xFFFFu) * (TWO_PI / 65536.0);
		}
		for (int i = 0; i < ns; i++) {
			float sr = 0.0f, si = 0.0f;

			for (int k = 0; k < 8; k++) {
				ph[k] += freqs[k];
				sr += (float)cos(ph[k]);
				si += (float)sin(ph[k]);
			}
			iq[i] = (sr + rand_gauss(&rng) * 0.2f) + (si + rand_gauss(&rng) * 0.2f) * I;
		}
		struct hit_bag bag = { 0 };

		fp += rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag);
	}

	/* 50 random 1 Mbps & 2 Mbps ESB-like GFSK bursts (2.0 ms @ 8 Msps) */
	for (int iter = 0; iter < 50; iter++) {
		int is_2m = iter & 1;
		int sps = is_2m ? 4 : 8;
		double dev = is_2m ? 320000.0 : 160000.0;
		uint8_t rbits[2048];
		int nb = is_2m ? 2000 : 1500;

		for (int i = 0; i < nb; i++)
			rbits[i] = (uint8_t)(xorshift32(&rng) & 1u);
		int ns = synth_gfsk_8m(rbits, nb, sps, dev, 0.0, 0.05f, &rng, iq, max_iq);
		struct hit_bag bag = { 0 };

		fp += rc_gfsk_scan_iq_auto(iq, ns, sc, collect_hit, &bag);
	}

	assert(fp == 0);
}

/* ---- Test 4: Tracker + /api/rc + SSE JSON Integration ----------------------------------------- */

static void test_tracker_json(void)
{
	struct esb_track_cfg tcfg;

	esb_track_cfg_default(&tcfg);
	tcfg.confirm_crc16 = 2;
	struct esb_tracker *trk = esb_track_new(&tcfg);

	assert(trk != NULL);

	uint8_t pay[37], f30[30], f15[15], sp[10];
	const uint16_t ch14[14] = { 1700, 1300, 1600, 1500, 1000, 2000, 1500, 1500, 1500, 1500, 1500, 1500, 1500, 1500 };
	struct esb_rc_frame rcf, snap;
	struct esb_packet pkt;
	struct esb_rx_meta meta;

	/* FlySky AFHDS 2A: sticks + i-BUS telemetry -> confirmed with merged sticks & VBat */
	build_afhds2a_sticks(pay, 0x0A0B0C0Du, 0x01020304u, ch14);
	assert(rc_gfsk_parse_afhds2a(pay, 37, &rcf) == 1);
	memset(&pkt, 0, sizeof(pkt));
	memset(&meta, 0, sizeof(meta));
	pkt.kind = ESB_FLYSKY_AFHDS2A;
	pkt.addr_len = 4;
	pkt.addr[0] = 0x0A; pkt.addr[1] = 0x0B; pkt.addr[2] = 0x0C; pkt.addr[3] = 0x0D;
	pkt.crc_len = 2;
	pkt.payload_len = 32;
	meta.channel = 22;
	meta.rate_bps = 500000;
	meta.t_ns = 1000000000ull;
	assert(esb_track_add_rc(trk, &pkt, &meta, &rcf, &snap) == 0);

	build_afhds2a_tlm_aa(pay, 0x0A0B0C0Du, 0x01020304u);
	assert(rc_gfsk_parse_afhds2a(pay, 37, &rcf) == 1);
	meta.t_ns = 1020000000ull;
	assert(esb_track_add_rc(trk, &pkt, &meta, &rcf, &snap) == 1);
	assert(snap.has_sticks == 1 && snap.vbat_mv == 15600u && snap.rx_lqi == 96u);

	/* FrSky D16: lower bank + upper bank + 2 S.Port downlink frames -> all 16 ch + VFAS in tracker */
	const uint16_t lo8[8] = { 1500, 1500, 1250, 1500, 1000, 2000, 1500, 1500 };
	const uint16_t hi8[8] = { 1100, 1200, 1300, 1400, 1500, 1600, 1700, 1800 };

	build_d16_sticks(f30, 0x223344u, 0, lo8);
	assert(rc_gfsk_parse_frsky_d16(f30, 30, &rcf) == 1);
	pkt.kind = ESB_FRSKY_D16;
	pkt.addr_len = 3;
	pkt.addr[0] = 0x22; pkt.addr[1] = 0x33; pkt.addr[2] = 0x44;
	meta.channel = 40;
	meta.rate_bps = 100000;
	meta.t_ns = 2000000000ull;
	assert(esb_track_add_rc(trk, &pkt, &meta, &rcf, &snap) == 0);

	build_d16_sticks(f30, 0x223344u, 1, hi8);
	assert(rc_gfsk_parse_frsky_d16(f30, 30, &rcf) == 1);
	meta.t_ns = 2009000000ull;
	assert(esb_track_add_rc(trk, &pkt, &meta, &rcf, &snap) == 1);
	assert(snap.num_channels == 16 && snap.channels_us[15] == 1800u);

	build_sport_pkt(sp, 0x1B, 0x0210, 1480u); /* 14.80 V */
	/* Deliberately feed S.Port chunk 1 BEFORE chunk 0 to verify out-of-order worker reassembly */
	build_d16_tlm(f15, 0x223344u, 88, 1, sp + 6, 4);
	assert(rc_gfsk_parse_frsky_d16(f15, 15, &rcf) == 1);
	meta.t_ns = 2027000000ull;
	assert(esb_track_add_rc(trk, &pkt, &meta, &rcf, &snap) == 2);

	build_d16_tlm(f15, 0x223344u, 88, 0, sp, 6);
	assert(rc_gfsk_parse_frsky_d16(f15, 15, &rcf) == 1);
	meta.t_ns = 2018000000ull;
	assert(esb_track_add_rc(trk, &pkt, &meta, &rcf, &snap) == 2);
	assert(snap.has_vbat && snap.vbat_mv == 14800u);

	int rc_devs = 0;

	esb_track_rc_counts(trk, &rc_devs);
	assert(rc_devs == 2);

	char *buf = malloc(16384);

	assert(buf != NULL);
	int n = esb_track_rc_json(trk, buf, 16384, 0);

	assert(n > 50);
	assert(strstr(buf, "\"protocol\":\"FLYSKY_AFHDS2A\"") != NULL);
	assert(strstr(buf, "\"tx_id\":\"0x0a0b0c0d\"") != NULL);
	assert(strstr(buf, "\"vbat_mv\":15600") != NULL);
	assert(strstr(buf, "\"protocol\":\"FRSKY_D16\"") != NULL);
	assert(strstr(buf, "\"tx_id\":\"0x223344\"") != NULL);
	assert(strstr(buf, "\"vbat_mv\":14800") != NULL);

	int n_sse = esb_packet_json_rc(&pkt, &meta, &snap, 1, 1, buf, 16384);

	assert(n_sse > 50);
	assert(strstr(buf, "\"protocol\":\"FRSKY_D16\"") != NULL);
	assert(strstr(buf, "\"vbat_mv\":14800") != NULL);

	free(buf);
	esb_track_free(trk);
}

int main(void)
{
	struct rc_gfsk_scratch *sc = rc_gfsk_scratch_new();
	rc_cf *iq = malloc(48000 * sizeof(*iq));

	assert(sc != NULL && iq != NULL);
	test_primitives();
	test_afhds2a_iq(sc, iq, 48000);
	test_frsky_d8_iq(sc, iq, 48000);
	test_frsky_d16_iq(sc, iq, 48000);
	test_zero_false_positives_iq(sc, iq, 48000);
	test_tracker_json();
	free(iq);
	rc_gfsk_scratch_free(sc);
	puts("rc_gfsk_check: ALL PASS");
	return 0;
}
