// SPDX-License-Identifier: MIT
/*
 * Pure C11 unit tests for T2-05 (Toy / Micro-Drone ESB & XN297 RC Dissector):
 *   - Valid & corrupted-checksum vectors for all 5 protocols:
 *     Bayang (sticks + 0xA2 VBat telemetry), SymaX, Hubsan H107, CX-10 Green/Blue, H8 Mini/3D
 *   - Stick normalization, flag bitmasks, trims, VBat telemetry merge
 *   - Zero false positives across 50,000 random noise payloads
 *   - Tracker + JSON serializer integration (esb_track_add, esb_track_rc_json, esb_packet_json)
 */
#define _GNU_SOURCE
#include "esb.h"
#include "esb_rc.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int nearf(float a, float b, float eps)
{
	return fabsf(a - b) <= eps;
}

static void make_bayang_sticks(uint8_t out[15], uint16_t roll, uint16_t pitch,
			       uint16_t thr, uint16_t yaw, uint8_t fl1, uint8_t fl2, uint8_t fl3)
{
	memset(out, 0, 15);
	out[0] = 0xA5;
	out[1] = fl1;
	out[2] = fl2;
	out[3] = fl3;
	out[4] = (uint8_t)((roll >> 8) & 0x03u);
	out[5] = (uint8_t)(roll & 0xFFu);
	out[6] = (uint8_t)((pitch >> 8) & 0x03u);
	out[7] = (uint8_t)(pitch & 0xFFu);
	out[8] = (uint8_t)((thr >> 8) & 0x03u);
	out[9] = (uint8_t)(thr & 0xFFu);
	out[10] = (uint8_t)((yaw >> 8) & 0x03u);
	out[11] = (uint8_t)(yaw & 0xFFu);
	out[12] = 0x12;
	out[13] = 0x0A;
	uint8_t sum = 0;

	for (int i = 0; i < 14; i++)
		sum = (uint8_t)(sum + out[i]);
	out[14] = sum;
}

static void make_bayang_tlm(uint8_t out[15], uint16_t vbat_10mv, uint8_t lqi)
{
	memset(out, 0, 15);
	out[0] = 0xA2;
	out[3] = (uint8_t)(vbat_10mv >> 8);
	out[4] = (uint8_t)(vbat_10mv & 0xFFu);
	out[5] = (uint8_t)(vbat_10mv >> 8);
	out[6] = (uint8_t)(vbat_10mv & 0xFFu);
	out[7] = lqi;
	uint8_t sum = 0;

	for (int i = 0; i < 14; i++)
		sum = (uint8_t)(sum + out[i]);
	out[14] = sum;
}

static void make_symax(uint8_t out[10], uint8_t thr, uint8_t pitch_sm, uint8_t yaw_sm,
		       uint8_t roll_sm, uint8_t f4, uint8_t f5, uint8_t f6, uint8_t f7)
{
	out[0] = thr;
	out[1] = pitch_sm;
	out[2] = yaw_sm;
	out[3] = roll_sm;
	out[4] = f4;
	out[5] = f5;
	out[6] = f6;
	out[7] = f7;
	out[8] = 0x00;
	uint8_t x = out[0];

	for (int i = 1; i < 9; i++)
		x ^= out[i];
	out[9] = (uint8_t)(x + 0x55u);
}

static void make_hubsan(uint8_t out[16], uint8_t thr, uint8_t yaw, uint8_t pitch,
			uint8_t roll, uint8_t flags)
{
	memset(out, 0, 16);
	out[0] = 0x20;
	out[2] = thr;
	out[4] = yaw;
	out[6] = pitch;
	out[8] = roll;
	out[9] = flags;
	out[10] = 0x64;
	out[11] = 0x11;
	out[12] = 0x22;
	out[13] = 0x33;
	out[14] = 0x44;
	uint8_t sum = 0;

	for (int i = 0; i < 15; i++)
		sum = (uint8_t)(sum + out[i]);
	out[15] = (uint8_t)(256u - sum);
}

static void make_cx10(uint8_t out[15], uint16_t ail, uint16_t ele, uint16_t thr,
		      uint16_t rud, int blue_flip, uint8_t f13, uint8_t f14)
{
	memset(out, 0, 15);
	out[0] = 0x55;
	out[1] = 0xAA;
	out[2] = 0xBB;
	out[3] = 0xCC;
	out[4] = 0xDD;
	out[5] = (uint8_t)(ail & 0xFFu);
	out[6] = (uint8_t)(ail >> 8);
	out[7] = (uint8_t)(ele & 0xFFu);
	out[8] = (uint8_t)(ele >> 8);
	out[9] = (uint8_t)(thr & 0xFFu);
	out[10] = (uint8_t)(thr >> 8);
	out[11] = (uint8_t)(rud & 0xFFu);
	out[12] = (uint8_t)(((rud >> 8) & 0x0Fu) | (blue_flip ? 0x10u : 0u));
	out[13] = f13;
	out[14] = f14;
}

static void make_h8(uint8_t out[20], uint8_t thr, uint8_t yaw_sm, uint8_t pitch, uint8_t roll,
		    uint8_t trim_p, uint8_t trim_r, uint8_t trim_y, uint8_t f17, uint8_t f18)
{
	memset(out, 0, 20);
	out[0] = 0x13;
	out[1] = 0x01;
	out[2] = 0x02;
	out[3] = 0x03;
	out[4] = 0x04;
	out[5] = 0x08;
	out[9] = thr;
	out[10] = yaw_sm;
	out[11] = pitch;
	out[12] = roll;
	out[13] = trim_p;
	out[14] = trim_r;
	out[15] = trim_y;
	out[17] = f17;
	out[18] = f18;
	uint8_t sum = 0;

	for (int i = 9; i <= 18; i++)
		sum = (uint8_t)(sum + out[i]);
	out[19] = sum;
}

static void test_all_five_protocols(void)
{
	struct esb_rc_frame f, merged;

	/* 1. Bayang sticks + telemetry */
	uint8_t bay[15], bay_tlm[15];

	make_bayang_sticks(bay, 1023, 0, 768, 512, 0x80u | 0x08u | 0x02u, 0x01u, 0xFAu);
	assert(esb_rc_decode(bay, 15, &f) == 1);
	assert(f.proto == ESB_RC_BAYANG && strcmp(esb_rc_proto_name(f.proto), "Bayang") == 0);
	assert(f.has_sticks == 1 && f.is_telemetry == 0);
	assert(nearf(f.throttle, 768.0f / 1023.0f, 0.002f));
	assert(nearf(f.roll, 1.0f, 0.002f));
	assert(nearf(f.pitch, -1.0f, 0.002f));
	assert(nearf(f.yaw, 0.0f, 0.002f));
	assert((f.flags & (ESB_RC_FLAG_RTH | ESB_RC_FLAG_FLIP | ESB_RC_FLAG_HEADLESS | ESB_RC_FLAG_EXPERT)) ==
	       (ESB_RC_FLAG_RTH | ESB_RC_FLAG_FLIP | ESB_RC_FLAG_HEADLESS | ESB_RC_FLAG_EXPERT));

	/* Corrupted Bayang checksum must fail */
	bay[14] ^= 0x01u;
	assert(esb_rc_decode(bay, 15, &f) == 0);
	bay[14] ^= 0x01u;
	assert(esb_rc_decode(bay, 15, &merged) == 1);

	/* Bayang 0xA2 VBat telemetry (385 -> 3850 mV, LQI 94) + merge preserves sticks */
	make_bayang_tlm(bay_tlm, 385, 94);
	assert(esb_rc_decode(bay_tlm, 15, &f) == 1);
	assert(f.proto == ESB_RC_BAYANG && f.is_telemetry == 1 && f.has_vbat == 1);
	assert(f.vbat_mv == 3850 && f.rx_lqi == 94);
	esb_rc_merge(&merged, &f);
	assert(merged.has_sticks == 1 && merged.has_vbat == 1 && merged.vbat_mv == 3850);
	assert(nearf(merged.throttle, 768.0f / 1023.0f, 0.002f));
	bay_tlm[14] ^= 0xFFu;
	assert(esb_rc_decode(bay_tlm, 15, &f) == 0);

	/* 2. SymaX */
	uint8_t syma[10];

	make_symax(syma, 128, (uint8_t)(0x80u | 64u), 127u, (uint8_t)(0x80u | 127u),
		   0x80u | 0x40u, 0x00u, 0x40u, 0x80u);
	assert(esb_rc_decode(syma, 10, &f) == 1);
	assert(f.proto == ESB_RC_SYMAX && strcmp(esb_rc_proto_name(f.proto), "SymaX") == 0);
	assert(nearf(f.throttle, 128.0f / 255.0f, 0.003f));
	assert(nearf(f.pitch, -64.0f / 127.0f, 0.005f));
	assert(nearf(f.yaw, 1.0f, 0.003f));
	assert(nearf(f.roll, -1.0f, 0.003f));
	assert((f.flags & (ESB_RC_FLAG_VIDEO | ESB_RC_FLAG_PICTURE | ESB_RC_FLAG_FLIP | ESB_RC_FLAG_HEADLESS)) ==
	       (ESB_RC_FLAG_VIDEO | ESB_RC_FLAG_PICTURE | ESB_RC_FLAG_FLIP | ESB_RC_FLAG_HEADLESS));
	syma[9] ^= 0x10u;
	assert(esb_rc_decode(syma, 10, &f) == 0);

	/* SymaX bind packet rejected */
	make_symax(syma, 0, 0, 0, 0, 0, 0xAA, 0xAA, 0xAA);
	assert(esb_rc_decode(syma, 10, &f) == 0);

	/* 3. Hubsan H107 */
	uint8_t hub[16];

	make_hubsan(hub, 204, 0x00, 0x80, 0xFF, 0x02u | 0x04u | 0x08u);
	assert(esb_rc_decode(hub, 16, &f) == 1);
	assert(f.proto == ESB_RC_HUBSAN && strcmp(esb_rc_proto_name(f.proto), "Hubsan") == 0);
	assert(nearf(f.throttle, 204.0f / 255.0f, 0.003f));
	assert(nearf(f.yaw, 1.0f, 0.005f));
	assert(nearf(f.pitch, 0.0f, 0.005f));
	assert(nearf(f.roll, -1.0f, 0.005f));
	assert((f.flags & (ESB_RC_FLAG_LED | ESB_RC_FLAG_FLIP)) == (ESB_RC_FLAG_LED | ESB_RC_FLAG_FLIP));
	hub[15] ^= 0x01u;
	assert(esb_rc_decode(hub, 16, &f) == 0);

	/* 4. CX-10 Green/Blue */
	uint8_t cx[15];

	make_cx10(cx, 2000, 1000, 1750, 1500, 1, 0x02u | 0x08u, 0x00u);
	assert(esb_rc_decode(cx, 15, &f) == 1);
	assert(f.proto == ESB_RC_CX10 && strcmp(esb_rc_proto_name(f.proto), "CX-10") == 0);
	assert(nearf(f.throttle, 0.75f, 0.002f));
	assert(nearf(f.roll, 1.0f, 0.002f));
	assert(nearf(f.pitch, -1.0f, 0.002f));
	assert(nearf(f.yaw, 0.0f, 0.002f));
	assert((f.flags & (ESB_RC_FLAG_FLIP | ESB_RC_FLAG_EXPERT | ESB_RC_FLAG_HEADLESS)) ==
	       (ESB_RC_FLAG_FLIP | ESB_RC_FLAG_EXPERT | ESB_RC_FLAG_HEADLESS));
	/* Out-of-range stick (2050) must fail */
	make_cx10(cx, 2050, 1500, 1500, 1500, 0, 0x00u, 0x00u);
	assert(esb_rc_decode(cx, 15, &f) == 0);

	/* 5. H8 Mini / H8-3D */
	uint8_t h8[20];

	make_h8(h8, 255, (uint8_t)(0x80u | 30u), 0xC0, 0x40, 0x24, 0x1D, 0x22,
		0x01u | 0x10u | 0x20u, 0x00u);
	assert(esb_rc_decode(h8, 20, &f) == 1);
	assert(f.proto == ESB_RC_H8 && strcmp(esb_rc_proto_name(f.proto), "H8") == 0);
	assert(nearf(f.throttle, 1.0f, 0.002f));
	assert(nearf(f.yaw, -0.5f, 0.005f));
	assert(nearf(f.pitch, (192.0f - 128.0f) / 127.0f, 0.005f));
	assert(nearf(f.roll, (64.0f - 128.0f) / 127.0f, 0.005f));
	assert(f.has_trims == 1 && f.trim_pitch == 4 && f.trim_roll == -3 && f.trim_yaw == 2);
	assert((f.flags & (ESB_RC_FLAG_FLIP | ESB_RC_FLAG_HEADLESS | ESB_RC_FLAG_RTH)) ==
	       (ESB_RC_FLAG_FLIP | ESB_RC_FLAG_HEADLESS | ESB_RC_FLAG_RTH));
	h8[19] ^= 0x02u;
	assert(esb_rc_decode(h8, 20, &f) == 0);
}

static void test_random_noise_zero_false_positives(void)
{
	static const int lens[] = { 10, 15, 16, 20, 22, 32 };
	uint32_t rng = 0x13579BDFu;
	struct esb_rc_frame f;
	int fp = 0;

	for (int iter = 0; iter < 50000; iter++) {
		int len = lens[iter % (int)(sizeof(lens) / sizeof(lens[0]))];
		uint8_t buf[32];

		for (int i = 0; i < len; i++) {
			rng ^= rng << 13;
			rng ^= rng >> 17;
			rng ^= rng << 5;
			buf[i] = (uint8_t)(rng & 0xFFu);
		}
		if (esb_rc_decode(buf, len, &f))
			fp++;
	}
	assert(fp == 0);
}

static void test_tracker_and_json_integration(void)
{
	struct esb_track_cfg cfg;

	esb_track_cfg_default(&cfg);
	cfg.confirm_crc16 = 2;
	cfg.confirm_other = 2;
	struct esb_tracker *trk = esb_track_new(&cfg);

	assert(trk != NULL);

	struct esb_packet pkt;
	struct esb_rx_meta meta;

	memset(&pkt, 0, sizeof(pkt));
	memset(&meta, 0, sizeof(meta));
	pkt.addr[0] = 0x11;
	pkt.addr[1] = 0x22;
	pkt.addr[2] = 0x33;
	pkt.addr[3] = 0x44;
	pkt.addr[4] = 0x55;
	pkt.addr_len = 5;
	pkt.kind = ESB_XN297;
	pkt.crc_len = 2;
	pkt.payload_len = 15;
	make_bayang_sticks(pkt.payload, 768, 512, 600, 256, 0x08u, 0x00u, 0x00u);

	meta.channel = 24;
	meta.rate_bps = 1000000;
	meta.rssi_dbfs = -18.5f;
	meta.noise_dbfs = -65.0f;
	meta.t_ns = 1000000000ull;

	assert(esb_track_add(trk, &pkt, &meta) == 0);
	meta.t_ns = 1020000000ull; /* +20 ms -> 50 Hz */
	assert(esb_track_add(trk, &pkt, &meta) == 1);

	/* Interleaved Bayang 0xA2 VBat telemetry */
	make_bayang_tlm(pkt.payload, 392, 88);
	meta.t_ns = 1040000000ull;
	assert(esb_track_add(trk, &pkt, &meta) == 2);

	int rc_devs = 0;

	esb_track_rc_counts(trk, &rc_devs);
	assert(rc_devs == 1);

	char *buf = malloc(16384);

	assert(buf != NULL);
	int n1 = esb_track_json(trk, buf, 16384, 0);

	assert(n1 > 20);
	assert(strstr(buf, "\"protocol\":\"Bayang\"") != NULL);
	assert(strstr(buf, "\"vbat_mv\":3920") != NULL);
	assert(strstr(buf, "\"pkt_rate_hz\":50.0") != NULL);
	assert(strstr(buf, "\"flags\":[\"flip\"]") != NULL);

	int n2 = esb_track_rc_json(trk, buf, 16384, 0);

	assert(n2 > 20);
	assert(strstr(buf, "\"addr\":\"1122334455\"") != NULL);
	assert(strstr(buf, "\"protocol\":\"Bayang\"") != NULL);
	assert(strstr(buf, "\"vbat_mv\":3920") != NULL);

	/* SSE single-packet JSON includes decoded rc object */
	make_bayang_sticks(pkt.payload, 1023, 0, 512, 512, 0x80u, 0x00u, 0x00u);
	int n3 = esb_packet_json(&pkt, &meta, 1, 1, buf, 16384);

	assert(n3 > 20);
	assert(strstr(buf, "\"rc\":{\"protocol\":\"Bayang\"") != NULL);
	assert(strstr(buf, "\"rth\"") != NULL);

	/* Out-of-order worker packets: delayed older sticks must NOT overwrite newer sticks,
	 * while delayed older VBat telemetry backfills missing VBat on a new device. */
	struct esb_packet pkt2 = pkt;
	struct esb_rx_meta meta2 = meta;

	pkt2.addr[4] = 0x66;
	/* Newer control packet arrives first at t=2000ms (throttle=1023 -> 1.000) */
	make_bayang_sticks(pkt2.payload, 512, 512, 1023, 512, 0x00u, 0x00u, 0x00u);
	meta2.t_ns = 2000000000ull;
	assert(esb_track_add(trk, &pkt2, &meta2) == 0);
	meta2.t_ns = 2020000000ull;
	assert(esb_track_add(trk, &pkt2, &meta2) == 1);

	/* Older delayed control packet at t=1500ms (throttle=0 -> 0.000) must NOT revert throttle */
	make_bayang_sticks(pkt2.payload, 512, 512, 0, 512, 0x08u, 0x00u, 0x00u);
	meta2.t_ns = 1500000000ull;
	assert(esb_track_add(trk, &pkt2, &meta2) == 2);

	/* Older delayed telemetry packet at t=1600ms backfills missing vbat_mv=3760 */
	make_bayang_tlm(pkt2.payload, 376, 90);
	meta2.t_ns = 1600000000ull;
	assert(esb_track_add(trk, &pkt2, &meta2) == 2);

	int n4 = esb_track_rc_json(trk, buf, 16384, 0);

	assert(n4 > 20);
	const char *p66 = strstr(buf, "\"addr\":\"1122334466\"");

	assert(p66 != NULL);
	assert(strstr(p66, "\"throttle\":1.000") != NULL);
	assert(strstr(p66, "\"vbat_mv\":3760") != NULL);

	/* Expiry count consistency: expire via esb_track_rc_json -> count drops to 0 matching [] */
	uint64_t far_future_ns = 2020000000ull + (uint64_t)(cfg.expire_ms * 1e6) + 1000000000ull;
	int n5 = esb_track_rc_json(trk, buf, 16384, far_future_ns);

	assert(n5 == 2 && strcmp(buf, "[]") == 0);
	esb_track_rc_counts(trk, &rc_devs);
	assert(rc_devs == 0);

	free(buf);
	esb_track_free(trk);
}

int main(void)
{
	test_all_five_protocols();
	test_random_noise_zero_false_positives();
	test_tracker_and_json_integration();
	puts("esb_rc_check: ALL PASS");
	return 0;
}
