// SPDX-License-Identifier: MIT
/*
 * Comprehensive ASAN+UBSAN C Verification Harness for w1700k-ismd (T3-05):
 *   1. MT7996 14-bit 1RX & 2RX IQ unpacking
 *   2. BLE 1M Adv (ch 37/38/39, CONNECT_IND, tracker) + BLE 1M & 2M Data (ch 0..36, custom AA/CRCInit,
 *      cleartext GATT audit) + 1-bit CRC-24 corruption rejection
 *   3. IEEE 802.15.4 O-QPSK half-sine 32-chip DSSS (ch 11, 15, 20, 26: Beacon, unencrypted NWK +
 *      APS Transport-Key-in-the-clear, Rogue PAN, Thread/6LoWPAN) + 1-bit CRC-16 corruption rejection
 *   4. Wideband 160 Msps simultaneous BLE + 802.15.4 FFT burst detector + DDC + Dual-RX MRC
 *   5. Dual-IDB PCAPng (SHB + IDB 0 DLT 256 + IDB 1 DLT 195 + EPBs) structural verification
 *   6. Zero false positives on Gaussian AWGN noise
 */
#include "hw/mt7996/iq_format.h"
#include "ism.h"
#include "ism_ble.h"
#include "ism_ddc.h"
#include "ism_detect.h"
#include "ism_pcapng.h"
#include "ism_zigbee.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static uint16_t rd_le16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

/* Deterministic xorshift64* + Box-Muller Gaussian PRNG */
static uint64_t g_rng = 0x9e3779b97f4a7c15ull;

static double rng_u01(void)
{
	uint64_t x = g_rng;

	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	g_rng = x;
	uint64_t v = x * 0x2545f4914f6cdd1dull;

	return ((double)(v >> 11) + 0.5) * (1.0 / 9007199254740992.0);
}

static float rng_gauss(float sigma)
{
	double u1 = rng_u01();
	double u2 = rng_u01();

	return (float)(sigma * sqrt(-2.0 * log(u1)) * cos(2.0 * M_PI * u2));
}

/* ---- Test 1: MT7996 14-bit IQ Unpacking ----------------------------------------------------- */

static void test_mt7996_iq_unpack(void)
{
	const int16_t exp_i[4] = { 0, 8191, -8192, -1234 };
	const int16_t exp_q[4] = { 123, -4567, 8191, -8192 };
	uint32_t words[4];

	for (int k = 0; k < 4; k++)
		words[k] = MT7996_IQ_WORD(exp_i[k], exp_q[k]);

	int16_t out1[8];

	ism_unpack_mt7996_1rx(words, 4u, out1);
	for (int k = 0; k < 4; k++) {
		assert(out1[k * 2] == exp_i[k]);
		assert(out1[k * 2 + 1] == exp_q[k]);
	}

	/* 2-RX beat: w0,w1 -> path 0 (t=0,1); w2,w3 -> path 1 (t=0,1) */
	int16_t p0[4], p1[4];

	ism_unpack_mt7996_2rx(words, 4u, p0, p1);
	assert(p0[0] == exp_i[0] && p0[1] == exp_q[0]);
	assert(p0[2] == exp_i[1] && p0[3] == exp_q[1]);
	assert(p1[0] == exp_i[2] && p1[1] == exp_q[2]);
	assert(p1[2] == exp_i[3] && p1[3] == exp_q[3]);
	printf("[PASS] test_mt7996_iq_unpack\n");
}

/* ---- Test 2: BLE 1M Adv + CONNECT_IND + BLE 1M/2M Data + CRC-24 Reject ---------------------- */

struct ble_cap_ctx {
	int count;
	struct ism_ble_pkt last;
	int alerts;
	char last_alert_code[32];
};

static void on_ble_pkt(void *ctx, const struct ism_ble_pkt *pkt)
{
	struct ble_cap_ctx *c = (struct ble_cap_ctx *)ctx;

	c->count++;
	c->last = *pkt;
}

static void on_ble_alert(void *ctx, const char *sev, const char *proto,
			 const char *code, uint8_t ch, const char *summary)
{
	(void)sev;
	(void)proto;
	(void)ch;
	(void)summary;
	struct ble_cap_ctx *c = (struct ble_cap_ctx *)ctx;

	c->alerts++;
	snprintf(c->last_alert_code, sizeof(c->last_alert_code), "%s", code);
}

static void test_ble_end_to_end(void)
{
	struct ism_ble_engine *eng = calloc(1u, sizeof(*eng));
	struct ble_cap_ctx cap = { 0 };
	const size_t iq_cap = 32768u;
	float *re = malloc(iq_cap * sizeof(float));
	float *im = malloc(iq_cap * sizeof(float));

	assert(eng && re && im);
	ism_ble_init(eng, on_ble_pkt, &cap);
	eng->alert_cb = on_ble_alert;
	eng->alert_ctx = &cap;

	/* Verify channel mapping */
	assert(ism_ble_ch_to_freq_mhz(37u) == 2402u);
	assert(ism_ble_ch_to_freq_mhz(38u) == 2426u);
	assert(ism_ble_ch_to_freq_mhz(39u) == 2480u);
	assert(ism_ble_ch_to_freq_mhz(0u) == 2404u);
	assert(ism_ble_ch_to_freq_mhz(11u) == 2428u);
	assert(ism_ble_freq_to_ch(2402u) == 37);
	assert(ism_ble_freq_to_ch(2426u) == 38);
	assert(ism_ble_freq_to_ch(2480u) == 39);
	assert(ism_ble_ch_to_rf_index(37u) == 0u);
	assert(ism_ble_ch_to_rf_index(38u) == 12u);
	assert(ism_ble_ch_to_rf_index(39u) == 39u);

	/* 2a. BLE 1M Adv ch 37: AirTag/FindMy tracker beacon */
	uint8_t adv37[15] = {
		0x42u, 13u,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x02,
		6u, 0xffu, 0x4cu, 0x00u, 0x12u, 0x19u, 0x00u
	};
	size_t n = ism_ble_synth_iq(re, im, iq_cap, ISM_BB_RATE_HZ,
				    ISM_BLE_ADV_AA, ISM_BLE_ADV_CRC_INIT, 37u, 1u,
				    adv37, sizeof(adv37), 1.0f, 2000.0f);
	assert(n > 0);
	int dec = ism_ble_demod_bb(eng, re, im, n, ISM_BB_RATE_HZ, 37u, -50.0f, -95.0f, 100u, 1000u);
	assert(dec == 1);
	assert(cap.count == 1);
	assert(cap.last.crc_ok == 1 && cap.last.channel == 37u && cap.last.phy == 1u);
	assert(strcmp(eng->devs[0].tracker, "AirTag/FindMy") == 0);

	/* 2b. BLE 1M CONNECT_IND on ch 38 -> auto-learns AA=0x50655723, CRCInit=0x123456 */
	const uint32_t conn_aa = 0x50655723u;
	const uint32_t conn_crc = 0x123456u;
	uint8_t cind[36];

	memset(cind, 0, sizeof(cind));
	cind[0] = 0x45u;
	cind[1] = 34u;
	cind[2] = 0x11; cind[7] = 0x02;
	cind[8] = 0x22; cind[13] = 0x02;
	wr_le32(cind + 14u, conn_aa);
	cind[18] = (uint8_t)(conn_crc & 0xffu);
	cind[19] = (uint8_t)((conn_crc >> 8) & 0xffu);
	cind[20] = (uint8_t)((conn_crc >> 16) & 0xffu);
	cind[30] = 0xff; cind[31] = 0xff; cind[32] = 0xff; cind[33] = 0xff; cind[34] = 0x1f;
	cind[35] = 9u;

	n = ism_ble_synth_iq(re, im, iq_cap, ISM_BB_RATE_HZ,
			     ISM_BLE_ADV_AA, ISM_BLE_ADV_CRC_INIT, 38u, 1u,
			     cind, sizeof(cind), 1.0f, -1500.0f);
	assert(ism_ble_demod_bb(eng, re, im, n, ISM_BB_RATE_HZ, 38u, -48.0f, -95.0f, 200u, 2000u) == 1);
	assert(eng->connect_ind_cnt == 1u);

	/* 2c. BLE 1M Data ch 5 on learned AA + CRCInit carrying cleartext ATT/GATT notification */
	uint8_t gatt[13] = {
		0x02u, 11u,
		0x07u, 0x00u, 0x04u, 0x00u, /* L2CAP len=7, CID=0x0004 (ATT) */
		0x1bu, 0x2au, 0x00u,        /* ATT Handle Value Notification, handle 0x002A */
		'T', 'E', 'S', 'T'
	};
	n = ism_ble_synth_iq(re, im, iq_cap, ISM_BB_RATE_HZ,
			     conn_aa, conn_crc, 5u, 1u, gatt, sizeof(gatt), 1.0f, 1000.0f);
	assert(ism_ble_demod_bb(eng, re, im, n, ISM_BB_RATE_HZ, 5u, -52.0f, -95.0f, 300u, 3000u) == 1);
	assert(eng->data_pkts == 1u);
	assert(cap.alerts == 1);
	assert(strcmp(cap.last_alert_code, "ble_cleartext_gatt") == 0);

	/* 2d. BLE 2M Data ch 22 with operator-supplied AA + CRCInit */
	const uint32_t aa2m = 0x6b7d9171u;
	const uint32_t crc2m = 0xabcdefu;

	assert(ism_ble_add_conn(eng, aa2m, crc2m, 2u, 1, 350u) == 0);
	uint8_t data2m[10] = { 0x03u, 8u, 0x05u, 1, 2, 3, 4, 5, 6, 7 };

	n = ism_ble_synth_iq(re, im, iq_cap, ISM_BB_RATE_HZ,
			     aa2m, crc2m, 22u, 2u, data2m, sizeof(data2m), 1.0f, -2000.0f);
	assert(ism_ble_demod_bb(eng, re, im, n, ISM_BB_RATE_HZ, 22u, -55.0f, -95.0f, 400u, 4000u) == 1);
	assert(eng->phy2m_pkts == 1u);
	assert(cap.last.phy == 2u && cap.last.channel == 22u);

	/* 2e. 1-bit CRC-24 corruption rejection (direct + IQ-corrupted) */
	uint8_t exp_crc[3];

	ism_ble_crc24_encode(ism_ble_crc24(gatt, sizeof(gatt), conn_crc), exp_crc);
	assert(ism_ble_crc24_check(gatt, sizeof(gatt), exp_crc, conn_crc) == 1);
	exp_crc[1] ^= 0x08u; /* flip 1 bit */
	assert(ism_ble_crc24_check(gatt, sizeof(gatt), exp_crc, conn_crc) == 0);

	/* Flip 1 bit cleanly (phase-continuous frequency inversion across symbol 50) -> must fail CRC-24! */
	n = ism_ble_synth_iq(re, im, iq_cap, ISM_BB_RATE_HZ,
			     conn_aa, conn_crc, 5u, 1u, gatt, sizeof(gatt), 1.0f, 0.0f);
	size_t bad_start = 64u + 50u * 8u;
	double ph = atan2((double)im[bad_start - 1u], (double)re[bad_start - 1u]);
	double prev_orig = ph;

	for (size_t k = bad_start; k < n; k++) {
		double cur_orig = atan2((double)im[k], (double)re[k]);
		double dphi = cur_orig - prev_orig;

		while (dphi > M_PI)
			dphi -= 2.0 * M_PI;
		while (dphi < -M_PI)
			dphi += 2.0 * M_PI;
		prev_orig = cur_orig;
		/* Invert instantaneous frequency over symbol 50 (8 samples = 1 bit) */
		if (k < bad_start + 8u)
			ph -= dphi;
		else
			ph += dphi;
		double amp = hypot((double)re[k], (double)im[k]);

		re[k] = (float)(amp * cos(ph));
		im[k] = (float)(amp * sin(ph));
	}
	int bad_dec = ism_ble_demod_bb(eng, re, im, n, ISM_BB_RATE_HZ, 5u, -52.0f, -95.0f, 500u, 5000u);

	assert(bad_dec == 0);

	free(re);
	free(im);
	free(eng);
	printf("[PASS] test_ble_end_to_end\n");
}

/* ---- Test 3: IEEE 802.15.4 O-QPSK DSSS (ch 11, 15, 20, 26) + CRC-16 Reject ------------------ */

struct zb_cap_ctx {
	int count;
	struct ism_zb_pkt last;
	int alerts;
	char alert_codes[8][32];
};

static void on_zb_pkt(void *ctx, const struct ism_zb_pkt *pkt)
{
	struct zb_cap_ctx *c = (struct zb_cap_ctx *)ctx;

	c->count++;
	c->last = *pkt;
}

static void on_zb_alert(void *ctx, const char *sev, const char *proto,
			const char *code, uint8_t ch, const char *summary)
{
	(void)sev;
	(void)proto;
	(void)ch;
	(void)summary;
	struct zb_cap_ctx *c = (struct zb_cap_ctx *)ctx;

	if (c->alerts < 8)
		snprintf(c->alert_codes[c->alerts], sizeof(c->alert_codes[0]), "%s", code);
	c->alerts++;
}

static void test_zigbee_end_to_end(void)
{
	struct ism_zb_engine *eng = calloc(1u, sizeof(*eng));
	struct zb_cap_ctx cap = { 0 };
	const size_t iq_cap = 65536u;
	float *re = malloc(iq_cap * sizeof(float));
	float *im = malloc(iq_cap * sizeof(float));

	assert(eng && re && im);
	ism_zb_init(eng, on_zb_pkt, &cap);
	eng->alert_cb = on_zb_alert;
	eng->alert_ctx = &cap;

	/* Verify channel mapping & official PN table properties */
	assert(ism_zb_ch_to_freq_mhz(11u) == 2405u);
	assert(ism_zb_ch_to_freq_mhz(15u) == 2425u);
	assert(ism_zb_ch_to_freq_mhz(20u) == 2450u);
	assert(ism_zb_ch_to_freq_mhz(26u) == 2480u);
	assert(ism_zb_freq_to_ch(2405u) == 11);
	assert(ism_zb_freq_to_ch(2480u) == 26);

	const uint8_t *p0 = ism_zb_pn_table(0u);
	const uint8_t *p8 = ism_zb_pn_table(8u);

	for (int i = 0; i < 32; i++)
		assert(p8[i] == (uint8_t)(p0[i] ^ (i & 1)));

	/* 3a. Channel 11: Zigbee Coordinator Beacon (PAN 0x1234) */
	uint8_t bcn[24];

	memset(bcn, 0, sizeof(bcn));
	wr_le16(bcn + 0, 0x8000u);
	bcn[2] = 0x10u;
	wr_le16(bcn + 3, 0x1234u);
	wr_le16(bcn + 5, 0x0000u);
	wr_le16(bcn + 7, 0xcfffu);
	bcn[11] = 0x00u; bcn[12] = 0x22u; bcn[13] = 0x84u;
	bcn[14] = 0x01; bcn[21] = 0x02;
	wr_le16(bcn + 22, ism_zb_crc16(bcn, 22u));
	assert(ism_zb_crc16_check(bcn, 24u) == 1);

	size_t n = ism_zb_synth_iq(re, im, iq_cap, ISM_BB_RATE_HZ, bcn, 24u, 1.0f, 3500.0f, 0.73f);
	assert(n > 0);
	assert(ism_zb_demod_bb(eng, re, im, n, ISM_BB_RATE_HZ, 11u, -50.0f, -95.0f, 100u, 1000u) == 1);
	assert(cap.count == 1 && cap.last.psdu_len == 24u);
	assert(memcmp(cap.last.psdu, bcn, 24u) == 0);
	assert(eng->beacons == 1u);

	/* 3b. Channel 15: Unencrypted Zigbee NWK + APS Transport-Key-in-the-clear */
	uint8_t tkey[26];

	memset(tkey, 0, sizeof(tkey));
	wr_le16(tkey + 0, 0x8841u);
	tkey[2] = 0x22u;
	wr_le16(tkey + 3, 0x1234u);
	wr_le16(tkey + 5, 0x1001u);
	wr_le16(tkey + 7, 0x0000u);
	wr_le16(tkey + 9, 0x0008u);  /* NWK Data, proto=2, sec=0 */
	wr_le16(tkey + 11, 0x1001u);
	wr_le16(tkey + 13, 0x0000u);
	tkey[15] = 0x1eu;
	tkey[16] = 0x01u;
	tkey[17] = 0x01u;            /* APS Command, sec=0 */
	tkey[18] = 0x05u;            /* APS Counter */
	tkey[19] = 0x05u;            /* APS Transport-Key */
	tkey[20] = 0x01u;
	wr_le16(tkey + 24, ism_zb_crc16(tkey, 24u));

	n = ism_zb_synth_iq(re, im, iq_cap, ISM_BB_RATE_HZ, tkey, 26u, 1.0f, -4000.0f, 2.15f);
	assert(ism_zb_demod_bb(eng, re, im, n, ISM_BB_RATE_HZ, 15u, -52.0f, -95.0f, 200u, 2000u) == 1);
	assert(eng->key_in_clear_cnt == 1u);
	assert(cap.alerts == 1 && strcmp(cap.alert_codes[0], "zigbee_key_in_clear") == 0);

	/* 3b-bis. Zigbee Pro §3.3.1.1 NWK Multicast (bit 8, +1B) + Source Route (bit 10, +2+2*2=6B)
	 * + End Device Initiator (bit 13, 0B) -> APS Transport-Key MUST still be detected! */
	uint8_t tkey_sr[36];

	memset(tkey_sr, 0, sizeof(tkey_sr));
	wr_le16(tkey_sr + 0, 0x8841u);
	tkey_sr[2] = 0x23u;
	wr_le16(tkey_sr + 3, 0x1234u);
	wr_le16(tkey_sr + 5, 0x1002u);
	wr_le16(tkey_sr + 7, 0x0000u);
	/* NWK FC: type=0, ver=2 (0x0008) | multicast(bit 8=0x0100) | src_route(bit 10=0x0400) | ed_init(bit 13=0x2000) */
	wr_le16(tkey_sr + 9, 0x2508u);
	wr_le16(tkey_sr + 11, 0x1002u);
	wr_le16(tkey_sr + 13, 0x0000u);
	tkey_sr[15] = 0x1eu;
	tkey_sr[16] = 0x02u;
	tkey_sr[17] = 0x00u;           /* 1B Multicast Control */
	tkey_sr[18] = 0x02u;           /* Source Route relay_cnt = 2 */
	tkey_sr[19] = 0x00u;           /* relay_idx = 0 */
	wr_le16(tkey_sr + 20, 0x2001u);
	wr_le16(tkey_sr + 22, 0x2002u);
	tkey_sr[24] = 0x01u;           /* APS Command, sec=0 */
	tkey_sr[25] = 0x06u;           /* APS Counter */
	tkey_sr[26] = 0x05u;           /* APS Transport-Key */
	tkey_sr[27] = 0x01u;
	wr_le16(tkey_sr + 30, ism_zb_crc16(tkey_sr, 30u));

	n = ism_zb_synth_iq(re, im, iq_cap, ISM_BB_RATE_HZ, tkey_sr, 32u, 1.0f, 1500.0f, 0.5f);
	assert(ism_zb_demod_bb(eng, re, im, n, ISM_BB_RATE_HZ, 15u, -51.0f, -95.0f, 250u, 2500u) == 1);
	assert(eng->key_in_clear_cnt == 2u);

	/* 3c. Channel 20: Rogue PAN conflict Beacon on PAN 0x1234 */
	uint8_t rogue[24];

	memcpy(rogue, bcn, sizeof(rogue));
	wr_le16(rogue + 5, 0x0099u);
	rogue[14] = 0x99u;
	wr_le16(rogue + 22, ism_zb_crc16(rogue, 22u));
	n = ism_zb_synth_iq(re, im, iq_cap, ISM_BB_RATE_HZ, rogue, 24u, 1.0f, 0.0f, -1.2f);
	assert(ism_zb_demod_bb(eng, re, im, n, ISM_BB_RATE_HZ, 20u, -48.0f, -95.0f, 300u, 3000u) == 1);
	assert(eng->rogue_pan_cnt == 1u);
	assert(cap.alerts == 2 && strcmp(cap.alert_codes[1], "zigbee_rogue_pan") == 0);

	/* 3d. Channel 26: Thread / 6LoWPAN Data frame */
	uint8_t thr[18];

	memset(thr, 0, sizeof(thr));
	wr_le16(thr + 0, 0x8841u);
	thr[2] = 0x33u;
	wr_le16(thr + 3, 0xabcdu);
	wr_le16(thr + 5, 0x2002u);
	wr_le16(thr + 7, 0x2001u);
	thr[9] = 0x7au; /* LOWPAN_IPHC */
	wr_le16(thr + 16, ism_zb_crc16(thr, 16u));
	n = ism_zb_synth_iq(re, im, iq_cap, ISM_BB_RATE_HZ, thr, 18u, 1.0f, 1500.0f, 0.0f);
	assert(ism_zb_demod_bb(eng, re, im, n, ISM_BB_RATE_HZ, 26u, -58.0f, -95.0f, 400u, 4000u) == 1);
	assert(strcmp(eng->pans[1].protocol, "Thread/6LoWPAN") == 0);

	/* 3e. 1-bit CRC-16 corruption rejection */
	uint8_t bad[24];

	memcpy(bad, bcn, sizeof(bad));
	bad[10] ^= 0x04u; /* flip 1 bit without updating FCS */
	assert(ism_zb_crc16_check(bad, 24u) == 0);
	n = ism_zb_synth_iq(re, im, iq_cap, ISM_BB_RATE_HZ, bad, 24u, 1.0f, 0.0f, 0.0f);
	assert(ism_zb_demod_bb(eng, re, im, n, ISM_BB_RATE_HZ, 11u, -50.0f, -95.0f, 500u, 5000u) == 0);

	free(re);
	free(im);
	free(eng);
	printf("[PASS] test_zigbee_end_to_end\n");
}

/* ---- Test 4: Wideband 160 Msps Simultaneous BLE + 802.15.4 Detector + DDC + Dual-RX MRC ----- */

static void test_wideband_160msps_detector(void)
{
	struct ism_ble_engine *ble = calloc(1u, sizeof(*ble));
	struct ism_zb_engine *zb = calloc(1u, sizeof(*zb));
	struct ism_detector *det = calloc(1u, sizeof(*det));

	assert(ble && zb && det);
	ism_ble_init(ble, NULL, NULL);
	ism_zb_init(zb, NULL, NULL);
	/* Synchronous single-thread mode for deterministic verification, Dual-RX MRC enabled */
	assert(ism_detector_init(det, 160000000u, 2440u, 1, 0, NULL, ble, zb) == 0);

	/* 1. Prime noise floor with 110,000 samples (~0.69 ms @ 160 Msps, >= 16 looks) of low-level noise */
	const size_t prime_n = 110000u;
	int16_t *iq0 = calloc(prime_n * 2u, sizeof(int16_t));
	int16_t *iq1 = calloc(prime_n * 2u, sizeof(int16_t));

	assert(iq0 && iq1);
	for (size_t i = 0; i < prime_n; i++) {
		iq0[i * 2u] = (int16_t)lroundf(rng_gauss(12.0f));
		iq0[i * 2u + 1u] = (int16_t)lroundf(rng_gauss(12.0f));
		iq1[i * 2u] = (int16_t)lroundf(rng_gauss(12.0f));
		iq1[i * 2u + 1u] = (int16_t)lroundf(rng_gauss(12.0f));
	}
	ism_detector_feed_i16(det, iq0, iq1, prime_n, 1000u, 1000000u);
	free(iq0);
	free(iq1);

	/* 2. Synthesize 8 Msps BLE ch 38 (2426 MHz -> -14 MHz off LO) AND
	 *    8 Msps IEEE 802.15.4 ch 20 (2450 MHz -> +10 MHz off LO), upsample 20x to 160 Msps,
	 *    frequency-shift & sum BOTH into one simultaneous wideband 160 Msps Dual-RX capture! */
	uint8_t ble_pdu[12] = { 0x00u, 10u, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02, 3, 0x09, 'W', 'B' };
	uint8_t zb_psdu[14];

	memset(zb_psdu, 0, sizeof(zb_psdu));
	wr_le16(zb_psdu + 0, 0x8841u);
	zb_psdu[2] = 0x42u;
	wr_le16(zb_psdu + 3, 0x5678u);
	wr_le16(zb_psdu + 5, 0x0001u);
	wr_le16(zb_psdu + 7, 0x0002u);
	zb_psdu[9] = 0x7au;
	wr_le16(zb_psdu + 12, ism_zb_crc16(zb_psdu, 12u));

	const size_t bb_cap = 32768u;
	float *ble_re = calloc(bb_cap, sizeof(float));
	float *ble_im = calloc(bb_cap, sizeof(float));
	float *zb_re = calloc(bb_cap, sizeof(float));
	float *zb_im = calloc(bb_cap, sizeof(float));

	assert(ble_re && ble_im && zb_re && zb_im);
	size_t n_ble = ism_ble_synth_iq(ble_re, ble_im, bb_cap, ISM_BB_RATE_HZ,
					ISM_BLE_ADV_AA, ISM_BLE_ADV_CRC_INIT, 38u, 1u,
					ble_pdu, sizeof(ble_pdu), 1.0f, 0.0f);
	size_t n_zb = ism_zb_synth_iq(zb_re, zb_im, bb_cap, ISM_BB_RATE_HZ,
				      zb_psdu, sizeof(zb_psdu), 1.0f, 0.0f, 0.3f);
	assert(n_ble > 0 && n_zb > 0);

	size_t max_bb = (n_ble > n_zb ? n_ble : n_zb) + 200u;
	size_t wb_n = max_bb * 20u + 40000u; /* +0.25 ms quiet tail to close bursts */

	iq0 = calloc(wb_n * 2u, sizeof(int16_t));
	iq1 = calloc(wb_n * 2u, sizeof(int16_t));
	assert(iq0 && iq1);

	double dphi_ble = 2.0 * M_PI * (-14.0e6) / 160.0e6;
	double dphi_zb  = 2.0 * M_PI * (+10.0e6) / 160.0e6;
	/* Path 1 has a +1.1 rad constant RF phase offset to exercise Dual-RX MRC phase alignment */
	double c1 = cos(1.1), s1 = sin(1.1);

	for (size_t i = 0; i < wb_n; i++) {
		size_t bi = i / 20u;
		double sr = 0.0, si = 0.0;

		if (bi < n_ble) {
			double c = cos(dphi_ble * (double)i);
			double s = sin(dphi_ble * (double)i);

			sr += 1800.0 * ((double)ble_re[bi] * c - (double)ble_im[bi] * s);
			si += 1800.0 * ((double)ble_re[bi] * s + (double)ble_im[bi] * c);
		}
		if (bi < n_zb) {
			double c = cos(dphi_zb * (double)i);
			double s = sin(dphi_zb * (double)i);

			sr += 1800.0 * ((double)zb_re[bi] * c - (double)zb_im[bi] * s);
			si += 1800.0 * ((double)zb_re[bi] * s + (double)zb_im[bi] * c);
		}
		double r0 = sr + rng_gauss(12.0f);
		double q0 = si + rng_gauss(12.0f);
		double r1 = (sr * c1 - si * s1) + rng_gauss(12.0f);
		double q1 = (sr * s1 + si * c1) + rng_gauss(12.0f);

		iq0[i * 2u]      = (int16_t)lround(r0);
		iq0[i * 2u + 1u] = (int16_t)lround(q0);
		iq1[i * 2u]      = (int16_t)lround(r1);
		iq1[i * 2u + 1u] = (int16_t)lround(q1);
	}

	/* Feed in realistic 1024-sample dual-RX MT7996 slices */
	for (size_t off = 0; off < wb_n; off += ISM_SLICE_SAMPLES_2RX) {
		size_t chunk = (wb_n - off > ISM_SLICE_SAMPLES_2RX) ? ISM_SLICE_SAMPLES_2RX : (wb_n - off);

		ism_detector_feed_i16(det, iq0 + off * 2u, iq1 + off * 2u, chunk, 2000u, 2000000u);
	}
	ism_detector_flush(det, 2001u, 2001000u);

	assert(ble->crc_ok_pkts >= 1u);
	assert(zb->crc_ok_pkts >= 1u);

	free(iq0);
	free(iq1);
	free(ble_re);
	free(ble_im);
	free(zb_re);
	free(zb_im);
	ism_detector_destroy(det);
	free(det);
	free(ble);
	free(zb);
	printf("[PASS] test_wideband_160msps_detector\n");
}

/* ---- Test 4b: Long Multi-Chunk (>=100B 802.15.4 + >=120B BLE) Wideband 160 Msps Regression --- */

static void test_wideband_160msps_long_multichunk(void)
{
	struct ism_ble_engine *ble = calloc(1u, sizeof(*ble));
	struct ism_zb_engine *zb = calloc(1u, sizeof(*zb));
	struct ism_detector *det = calloc(1u, sizeof(*det));
	struct ble_cap_ctx bcap = { 0 };
	struct zb_cap_ctx zcap = { 0 };

	assert(ble && zb && det);
	ism_ble_init(ble, on_ble_pkt, &bcap);
	ism_zb_init(zb, on_zb_pkt, &zcap);
	const uint32_t long_aa = 0x5a3c96a5u;
	const uint32_t long_crc = 0x334455u;

	assert(ism_ble_add_conn(ble, long_aa, long_crc, 1u, 1, 100u) == 0);
	assert(ism_detector_init(det, 160000000u, 2440u, 1, 0, NULL, ble, zb) == 0);

	/* 1. Prime noise floor (>= 16 looks @ 6144 stride) */
	const size_t prime_n = 110000u;
	int16_t *iq0 = calloc(prime_n * 2u, sizeof(int16_t));
	int16_t *iq1 = calloc(prime_n * 2u, sizeof(int16_t));

	assert(iq0 && iq1);
	for (size_t i = 0; i < prime_n; i++) {
		iq0[i * 2u] = (int16_t)lroundf(rng_gauss(10.0f));
		iq0[i * 2u + 1u] = (int16_t)lroundf(rng_gauss(10.0f));
		iq1[i * 2u] = (int16_t)lroundf(rng_gauss(10.0f));
		iq1[i * 2u + 1u] = (int16_t)lroundf(rng_gauss(10.0f));
	}
	ism_detector_feed_i16(det, iq0, iq1, prime_n, 1000u, 1000000u);
	free(iq0);
	free(iq1);

	/* 2. Build 130-byte BLE 1M data PDU (ch 14 = 2434 MHz -> -6 MHz off LO) and
	 *    108-byte IEEE 802.15.4 PSDU (ch 22 = 2460 MHz -> +20 MHz off LO) */
	uint8_t ble_pdu[130];

	ble_pdu[0] = 0x02u;
	ble_pdu[1] = 128u;
	for (size_t i = 2; i < sizeof(ble_pdu); i++)
		ble_pdu[i] = (uint8_t)((i * 37u + 11u) & 0xffu);

	uint8_t zb_psdu[108];

	memset(zb_psdu, 0, sizeof(zb_psdu));
	wr_le16(zb_psdu + 0, 0x8841u);
	zb_psdu[2] = 0x99u;
	wr_le16(zb_psdu + 3, 0x2468u);
	wr_le16(zb_psdu + 5, 0x0102u);
	wr_le16(zb_psdu + 7, 0x0304u);
	for (size_t i = 9; i < sizeof(zb_psdu) - 2u; i++)
		zb_psdu[i] = (uint8_t)((i * 53u + 7u) & 0xffu);
	wr_le16(zb_psdu + sizeof(zb_psdu) - 2u, ism_zb_crc16(zb_psdu, sizeof(zb_psdu) - 2u));

	const size_t bb_cap = 38000u;
	float *ble_re = calloc(bb_cap, sizeof(float));
	float *ble_im = calloc(bb_cap, sizeof(float));
	float *zb_re = calloc(bb_cap, sizeof(float));
	float *zb_im = calloc(bb_cap, sizeof(float));

	assert(ble_re && ble_im && zb_re && zb_im);
	size_t n_ble = ism_ble_synth_iq(ble_re, ble_im, bb_cap, ISM_BB_RATE_HZ,
					long_aa, long_crc, 14u, 1u,
					ble_pdu, sizeof(ble_pdu), 1.0f, 0.0f);
	size_t n_zb = ism_zb_synth_iq(zb_re, zb_im, bb_cap, ISM_BB_RATE_HZ,
				      zb_psdu, sizeof(zb_psdu), 1.0f, 0.0f, 0.5f);
	assert(n_ble > 8000u && n_zb > 25000u);

	/* Stream wideband 160 Msps directly in 1024-sample slices (no huge contiguous allocation) */
	size_t max_bb = (n_ble > n_zb ? n_ble : n_zb) + 200u;
	size_t wb_n = max_bb * 20u + 40000u;
	int16_t s0[ISM_SLICE_SAMPLES_2RX * 2u];
	int16_t s1[ISM_SLICE_SAMPLES_2RX * 2u];
	double dphi_ble = 2.0 * M_PI * (-6.0e6) / 160.0e6;
	double dphi_zb  = 2.0 * M_PI * (+20.0e6) / 160.0e6;
	double c1 = cos(-0.8), s1_sin = sin(-0.8);

	for (size_t off = 0; off < wb_n; off += ISM_SLICE_SAMPLES_2RX) {
		size_t chunk = (wb_n - off > ISM_SLICE_SAMPLES_2RX) ? ISM_SLICE_SAMPLES_2RX : (wb_n - off);

		for (size_t j = 0; j < chunk; j++) {
			size_t i = off + j;
			size_t bi = i / 20u;
			double sr = 0.0, si = 0.0;

			if (bi < n_ble) {
				double c = cos(dphi_ble * (double)i);
				double s = sin(dphi_ble * (double)i);

				sr += 2000.0 * ((double)ble_re[bi] * c - (double)ble_im[bi] * s);
				si += 2000.0 * ((double)ble_re[bi] * s + (double)ble_im[bi] * c);
			}
			if (bi < n_zb) {
				double c = cos(dphi_zb * (double)i);
				double s = sin(dphi_zb * (double)i);

				sr += 2000.0 * ((double)zb_re[bi] * c - (double)zb_im[bi] * s);
				si += 2000.0 * ((double)zb_re[bi] * s + (double)zb_im[bi] * c);
			}
			s0[j * 2u]      = (int16_t)lround(sr + rng_gauss(10.0f));
			s0[j * 2u + 1u] = (int16_t)lround(si + rng_gauss(10.0f));
			s1[j * 2u]      = (int16_t)lround((sr * c1 - si * s1_sin) + rng_gauss(10.0f));
			s1[j * 2u + 1u] = (int16_t)lround((sr * s1_sin + si * c1) + rng_gauss(10.0f));
		}
		ism_detector_feed_i16(det, s0, s1, chunk, 3000u, 3000000u);
	}
	ism_detector_flush(det, 3001u, 3001000u);

	assert(bcap.count == 1 && bcap.last.raw_len == 4u + sizeof(ble_pdu) + 3u);
	assert(memcmp(bcap.last.raw + 4u, ble_pdu, sizeof(ble_pdu)) == 0);
	assert(zcap.count == 1 && zcap.last.psdu_len == sizeof(zb_psdu));
	assert(memcmp(zcap.last.psdu, zb_psdu, sizeof(zb_psdu)) == 0);

	free(ble_re);
	free(ble_im);
	free(zb_re);
	free(zb_im);
	ism_detector_destroy(det);
	free(det);
	free(ble);
	free(zb);
	printf("[PASS] test_wideband_160msps_long_multichunk\n");
}

/* ---- Test 5: Dual-IDB PCAPng Structural Verification ---------------------------------------- */

static void test_pcapng_dual_idb(void)
{
	uint8_t buf[2048];
	size_t pre = ism_pcapng_build_preamble(buf, sizeof(buf));

	assert(pre > 64u);

	/* Walk SHB + IDB 0 + IDB 1 and verify exact lengths & linktypes */
	size_t pos = 0;
	uint32_t shb_type = rd_le32(buf + pos);
	uint32_t shb_len = rd_le32(buf + pos + 4u);

	assert(shb_type == 0x0a0d0d0au);
	assert(rd_le32(buf + pos + 8u) == 0x1a2b3c4du);
	assert(rd_le32(buf + pos + shb_len - 4u) == shb_len);
	pos += shb_len;

	uint32_t idb0_type = rd_le32(buf + pos);
	uint32_t idb0_len = rd_le32(buf + pos + 4u);

	assert(idb0_type == 0x00000001u);
	assert(rd_le16(buf + pos + 8u) == ISM_DLT_BLE_LL_PHDR); /* 256 */
	assert(rd_le32(buf + pos + idb0_len - 4u) == idb0_len);
	pos += idb0_len;

	uint32_t idb1_type = rd_le32(buf + pos);
	uint32_t idb1_len = rd_le32(buf + pos + 4u);

	assert(idb1_type == 0x00000001u);
	assert(rd_le16(buf + pos + 8u) == ISM_DLT_IEEE802_15_4); /* 195 */
	assert(rd_le32(buf + pos + idb1_len - 4u) == idb1_len);
	pos += idb1_len;
	assert(pos == pre);

	/* BLE EPB (IDB 0) */
	struct ism_ble_pkt bp;

	memset(&bp, 0, sizeof(bp));
	bp.channel = 38u;
	bp.phy = 2u;
	bp.aa = 0x50655723u;
	bp.crc_ok = 1;
	bp.rssi_dbm = -55.0f;
	bp.noise_dbm = -95.0f;
	bp.ts_ns = 1700000000123456789ull;
	bp.raw_len = 12u;
	wr_le32(bp.raw, bp.aa);
	size_t blen = ism_pcapng_build_ble_epb(buf, sizeof(buf), &bp);

	assert(blen > 32u);
	assert(rd_le32(buf) == 0x00000006u);
	assert(rd_le32(buf + 4u) == blen);
	assert(rd_le32(buf + 8u) == 0u); /* interface_id 0 */
	assert(rd_le32(buf + 20u) == 10u + 12u);
	assert(buf[28u] == 12u); /* RF index for ch 38 (2426 MHz) */
	uint16_t bflags = rd_le16(buf + 28u + 8u);

	assert((bflags & 0x0c01u) == 0x0c01u); /* dewhitened + CRC checked + CRC valid */
	assert((bflags & 0x4000u) == 0x4000u); /* 2M PHY */
	assert(rd_le32(buf + blen - 4u) == blen);

	/* IEEE 802.15.4 EPB (IDB 1) */
	struct ism_zb_pkt zp;

	memset(&zp, 0, sizeof(zp));
	zp.channel = 20u;
	zp.psdu_len = 11u;
	zp.crc_ok = 1;
	zp.rssi_dbm = -60.0f;
	zp.ts_ns = 1700000000999999999ull;
	size_t zlen = ism_pcapng_build_zb_epb(buf, sizeof(buf), &zp);

	assert(zlen > 32u);
	assert(rd_le32(buf) == 0x00000006u);
	assert(rd_le32(buf + 4u) == zlen);
	assert(rd_le32(buf + 8u) == 1u); /* interface_id 1 */
	assert(rd_le32(buf + 20u) == 11u);
	assert(rd_le32(buf + zlen - 4u) == zlen);

	/* Capture filename traversal guard */
	assert(ism_cap_filename_valid("ism_20260101_000000_000.pcapng") == 1);
	assert(ism_cap_filename_valid("../etc/passwd") == 0);
	assert(ism_cap_filename_valid("..pcapng") == 0);
	assert(ism_cap_filename_valid("a/b.pcapng") == 0);
	assert(ism_cap_filename_valid("foo.txt") == 0);

	printf("[PASS] test_pcapng_dual_idb\n");
}

/* ---- Test 6: Zero False Positives on Gaussian AWGN Noise ------------------------------------ */

static void test_awgn_zero_false_positives(void)
{
	struct ism_ble_engine *ble = calloc(1u, sizeof(*ble));
	struct ism_zb_engine *zb = calloc(1u, sizeof(*zb));
	const size_t n = 200000u;
	float *re = malloc(n * sizeof(float));
	float *im = malloc(n * sizeof(float));

	assert(ble && zb && re && im);
	ism_ble_init(ble, NULL, NULL);
	ism_zb_init(zb, NULL, NULL);
	ism_ble_add_conn(ble, 0x50655723u, 0x123456u, 1u, 1, 100u);

	for (size_t i = 0; i < n; i++) {
		re[i] = rng_gauss(0.5f);
		im[i] = rng_gauss(0.5f);
	}
	int b_fp = ism_ble_demod_bb(ble, re, im, n, ISM_BB_RATE_HZ, 37u, -90.0f, -95.0f, 100u, 1000u);
	int b_fp2 = ism_ble_demod_bb(ble, re, im, n, ISM_BB_RATE_HZ, 5u, -90.0f, -95.0f, 100u, 1000u);
	int z_fp = ism_zb_demod_bb(zb, re, im, n, ISM_BB_RATE_HZ, 15u, -90.0f, -95.0f, 100u, 1000u);

	assert(b_fp == 0 && b_fp2 == 0 && z_fp == 0);
	assert(ble->crc_ok_pkts == 0u && zb->crc_ok_pkts == 0u);

	free(re);
	free(im);
	free(ble);
	free(zb);
	printf("[PASS] test_awgn_zero_false_positives\n");
}

/* ---- Test 7: Real-Silicon Regressions (CFO + PA Ramp-Up, Pre-Trigger Lookback, Overrun Reset) - */

static void test_real_silicon_regressions(void)
{
	/* 7a. BLE 1M with +80 kHz crystal CFO + corrupted first 4 preamble bits (PA ramp-up) */
	struct ism_ble_engine *ble = calloc(1u, sizeof(*ble));
	struct ble_cap_ctx bcap = { 0 };

	assert(ble);
	ism_ble_init(ble, on_ble_pkt, &bcap);

	uint8_t adv_pdu[22];

	adv_pdu[0] = 0x40u; /* ADV_IND, TxAdd=1 */
	adv_pdu[1] = 20u;
	adv_pdu[2] = 0x02u; adv_pdu[3] = 0x00u; adv_pdu[4] = 0x5eu;
	adv_pdu[5] = 0x10u; adv_pdu[6] = 0x20u; adv_pdu[7] = 0x30u;
	for (size_t i = 8; i < sizeof(adv_pdu); i++)
		adv_pdu[i] = (uint8_t)(0x30u + i);

	float re[8192], im[8192];
	size_t n = ism_ble_synth_iq(re, im, 8192u, ISM_BB_RATE_HZ,
				    ISM_BLE_ADV_AA, ISM_BLE_ADV_CRC_INIT, 37u, 1u,
				    adv_pdu, sizeof(adv_pdu), 1.0f, +80000.0f);

	assert(n > 0);
	/* Simulate PA ramp-up zeroing out first 4 preamble bits (guard=64 + 4*8 = 96 samples) */
	for (size_t i = 0; i < 96u && i < n; i++) {
		re[i] = 0.0f;
		im[i] = 0.0f;
	}
	int dec = ism_ble_demod_bb(ble, re, im, n, ISM_BB_RATE_HZ, 37u, -58.0f, -92.0f, 100u, 1000u);

	assert(dec == 1 && bcap.count == 1 && ble->crc_ok_pkts == 1u);

	/* 7b. Wideband 160 Msps short-preamble ADV_IND starting right after an FFT stride boundary
	 *     + mid-burst DMA ring overrun skip via ism_detector_reset_open() (no cross-gap splice!) */
	struct ism_zb_engine *zb = calloc(1u, sizeof(*zb));
	struct ism_detector *det = calloc(1u, sizeof(*det));

	assert(zb && det);
	ism_ble_reset(ble);
	bcap.count = 0;
	ism_zb_init(zb, NULL, NULL);
	assert(ism_detector_init(det, 160000000u, 2440u, 1, 0, NULL, ble, zb) == 0);

	/* Prime noise floor (16+ looks @ 6144 stride -> 120k samples) */
	const size_t prime_n = 122880u;
	int16_t s0[ISM_SLICE_SAMPLES_2RX * 2u];
	int16_t s1[ISM_SLICE_SAMPLES_2RX * 2u];

	for (size_t off = 0; off < prime_n; off += ISM_SLICE_SAMPLES_2RX) {
		for (size_t j = 0; j < ISM_SLICE_SAMPLES_2RX; j++) {
			s0[j * 2u] = (int16_t)lroundf(rng_gauss(10.0f));
			s0[j * 2u + 1u] = (int16_t)lroundf(rng_gauss(10.0f));
			s1[j * 2u] = (int16_t)lroundf(rng_gauss(10.0f));
			s1[j * 2u + 1u] = (int16_t)lroundf(rng_gauss(10.0f));
		}
		ism_detector_feed_i16(det, s0, s1, ISM_SLICE_SAMPLES_2RX, 1000u, 1000000u);
	}

	/* Synthesize fresh ADV_IND on ch 37 (2402 MHz -> -38 MHz off LO 2440) with zero guard before preamble */
	size_t n_adv = ism_ble_synth_iq(re, im, 8192u, ISM_BB_RATE_HZ,
					ISM_BLE_ADV_AA, ISM_BLE_ADV_CRC_INIT, 37u, 1u,
					adv_pdu, sizeof(adv_pdu), 1.0f, +45000.0f);
	assert(n_adv > 200u);
	/* Strip the 64-sample synthetic leading silence so packet starts abruptly at offset 1200
	 * (~7.5 us after last FFT look, triggering 31 us later -> requires pre-trigger lookback!) */
	const size_t trim_lead = 64u;
	const size_t pkt_bb = n_adv - trim_lead;
	const size_t start_off = 1200u;
	const size_t wb_pkt = pkt_bb * 20u;
	const size_t total_wb = start_off + wb_pkt + 49152u;
	double dphi = 2.0 * M_PI * (-38.0e6) / 160.0e6;

	/* First, start a partial burst and call ism_detector_reset_open() mid-burst (overrun skip!) */
	for (size_t off = 0; off < start_off + wb_pkt / 2u; off += ISM_SLICE_SAMPLES_2RX) {
		size_t chunk = ISM_SLICE_SAMPLES_2RX;

		for (size_t j = 0; j < chunk; j++) {
			size_t i = off + j;
			double sr = 0.0, si = 0.0;

			if (i >= start_off && i < start_off + wb_pkt) {
				size_t bi = trim_lead + (i - start_off) / 20u;
				double c = cos(dphi * (double)i);
				double s = sin(dphi * (double)i);

				sr = 2200.0 * ((double)re[bi] * c - (double)im[bi] * s);
				si = 2200.0 * ((double)re[bi] * s + (double)im[bi] * c);
			}
			s0[j * 2u] = (int16_t)lround(sr + rng_gauss(10.0f));
			s0[j * 2u + 1u] = (int16_t)lround(si + rng_gauss(10.0f));
			s1[j * 2u] = s0[j * 2u];
			s1[j * 2u + 1u] = s0[j * 2u + 1u];
		}
		ism_detector_feed_i16(det, s0, s1, chunk, 1500u, 1500000u);
	}
	assert(det->open_ble_cnt >= 1u);
	ism_detector_reset_open(det);
	assert(det->open_ble_cnt == 0u && det->open_zb_cnt == 0u);
	assert(ble->crc_ok_pkts == 0u); /* partial burst discarded cleanly, zero corrupt decode */

	/* Now feed a complete abrupt-onset ADV_IND right after the overrun reset */
	for (size_t off = 0; off < total_wb; off += ISM_SLICE_SAMPLES_2RX) {
		size_t chunk = (total_wb - off > ISM_SLICE_SAMPLES_2RX) ? ISM_SLICE_SAMPLES_2RX : (total_wb - off);

		for (size_t j = 0; j < chunk; j++) {
			size_t i = off + j;
			double sr = 0.0, si = 0.0;

			if (i >= start_off && i < start_off + wb_pkt) {
				size_t bi = trim_lead + (i - start_off) / 20u;
				double c = cos(dphi * (double)i);
				double s = sin(dphi * (double)i);

				sr = 2200.0 * ((double)re[bi] * c - (double)im[bi] * s);
				si = 2200.0 * ((double)re[bi] * s + (double)im[bi] * c);
			}
			s0[j * 2u] = (int16_t)lround(sr + rng_gauss(10.0f));
			s0[j * 2u + 1u] = (int16_t)lround(si + rng_gauss(10.0f));
			s1[j * 2u] = s0[j * 2u];
			s1[j * 2u + 1u] = s0[j * 2u + 1u];
		}
		ism_detector_feed_i16(det, s0, s1, chunk, 2000u, 2000000u);
	}
	ism_detector_flush(det, 2001u, 2001000u);
	assert(ble->crc_ok_pkts == 1u && bcap.count == 1);
	assert(memcmp(bcap.last.raw + 4u, adv_pdu, sizeof(adv_pdu)) == 0);

	ism_detector_destroy(det);
	free(det);
	free(ble);
	free(zb);
	printf("[PASS] test_real_silicon_regressions\n");
}

int main(void)
{
	test_mt7996_iq_unpack();
	test_ble_end_to_end();
	test_zigbee_end_to_end();
	test_wideband_160msps_detector();
	test_wideband_160msps_long_multichunk();
	test_pcapng_dual_idb();
	test_awgn_zero_false_positives();
	test_real_silicon_regressions();
	printf("ALL ISM_CHECK TESTS PASSED!\n");
	return 0;
}
