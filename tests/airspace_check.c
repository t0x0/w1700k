// SPDX-License-Identifier: MIT
/* ASAN + UBSAN unit tests for T2-10 Live Tri-Band Wi-Fi Airspace Explorer.
 *
 * Uses ONLY synthetic locally-administered MACs (02:00:00:...) and synthetic TestAP-* / TestClient-* names.
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sigwatch.h"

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

static void wr_le64(uint8_t *p, uint64_t v)
{
	for (int i = 0; i < 8; i++)
		p[i] = (uint8_t)((v >> (8 * i)) & 0xffu);
}

/* Build a minimal PPI header (linktype 192, 32 bytes: 8B hdr + 4B field hdr + 20B 802.11-Common). */
static size_t build_ppi(uint8_t *buf, uint16_t freq_mhz, int8_t rssi_dbm)
{
	memset(buf, 0, 32);
	wr_le16(buf + 2, 32);
	wr_le32(buf + 4, 105);
	/* Field 2: 802.11-Common (20 bytes) */
	wr_le16(buf + 8, 2);
	wr_le16(buf + 10, 20);
	wr_le16(buf + 12 + 12, freq_mhz);
	buf[12 + 18] = (uint8_t)rssi_dbm;
	return 32;
}

static size_t build_beacon_ppi(uint8_t *buf, size_t cap, uint16_t freq_mhz, int8_t rssi_dbm,
			       const uint8_t bssid[6], const char *ssid)
{
	size_t slen = ssid ? strlen(ssid) : 0;
	size_t hdr = build_ppi(buf, freq_mhz, rssi_dbm);
	size_t need = hdr + 24 + 12 + 2 + slen + 4;

	assert(need <= cap);
	uint8_t *f = buf + hdr;

	memset(f, 0, need - hdr);
	f[0] = (uint8_t)(0x08u << 4); /* Mgmt Beacon */
	memset(f + 4, 0xff, 6);
	memcpy(f + 10, bssid, 6);
	memcpy(f + 16, bssid, 6);
	wr_le64(f + 24, 10000000ull);
	wr_le16(f + 32, 100);
	wr_le16(f + 34, 0x0411);
	f[36] = 0;
	f[37] = (uint8_t)slen;
	if (slen > 0)
		memcpy(f + 38, ssid, slen);
	return need;
}

static size_t build_probe_ppi(uint8_t *buf, size_t cap, uint16_t freq_mhz, int8_t rssi_dbm,
			      const uint8_t client[6], const uint8_t *ssid_bytes, size_t slen)
{
	size_t hdr = build_ppi(buf, freq_mhz, rssi_dbm);
	size_t need = hdr + 24 + 2 + slen + 4;

	assert(need <= cap);
	uint8_t *f = buf + hdr;

	memset(f, 0, need - hdr);
	f[0] = (uint8_t)(0x04u << 4); /* Mgmt Probe Request */
	memset(f + 4, 0xff, 6);
	memcpy(f + 10, client, 6);
	memset(f + 16, 0xff, 6);
	f[24] = 0;
	f[25] = (uint8_t)slen;
	if (slen > 0)
		memcpy(f + 26, ssid_bytes, slen);
	return need;
}

static size_t build_data_ppi(uint8_t *buf, size_t cap, uint16_t freq_mhz, int8_t rssi_dbm,
			     uint8_t subtype, uint8_t ds_flags,
			     const uint8_t addr1[6], const uint8_t addr2[6], const uint8_t addr3[6])
{
	size_t hdr = build_ppi(buf, freq_mhz, rssi_dbm);
	size_t need = hdr + 26 + 4;

	assert(need <= cap);
	uint8_t *f = buf + hdr;

	memset(f, 0, need - hdr);
	f[0] = (uint8_t)((subtype << 4) | (2u << 2)); /* Data frame */
	f[1] = ds_flags & 0x03u;
	memcpy(f + 4, addr1, 6);
	memcpy(f + 10, addr2, 6);
	memcpy(f + 16, addr3, 6);
	return need;
}

static size_t build_ctrl_ppi(uint8_t *buf, size_t cap, uint16_t freq_mhz, int8_t rssi_dbm,
			     uint8_t subtype, const uint8_t ra[6], const uint8_t *ta)
{
	size_t hdr = build_ppi(buf, freq_mhz, rssi_dbm);
	size_t flen = ta ? (16 + 4) : (10 + 4);
	size_t need = hdr + flen;

	assert(need <= cap);
	uint8_t *f = buf + hdr;

	memset(f, 0, flen);
	f[0] = (uint8_t)((subtype << 4) | (1u << 2)); /* Control frame */
	memcpy(f + 4, ra, 6);
	if (ta)
		memcpy(f + 10, ta, 6);
	return need;
}

static void assert_no_raw_ctrl_chars(const char *json)
{
	for (const unsigned char *p = (const unsigned char *)json; *p; p++) {
		assert(*p >= 0x20u);
		assert(*p < 0x7fu);
	}
}

/* Verify balanced braces/brackets, properly closed strings, and clean root object termination. */
static void assert_balanced_json_object(const char *json)
{
	char stack[32];
	int depth = 0;
	int in_str = 0;
	int esc = 0;
	size_t len = strlen(json);

	assert(len >= 2);
	assert(json[0] == '{');
	assert(json[len - 1] == '}');
	assert_no_raw_ctrl_chars(json);

	for (size_t i = 0; i < len; i++) {
		char c = json[i];

		if (in_str) {
			if (esc) {
				esc = 0;
			} else if (c == '\\') {
				esc = 1;
			} else if (c == '"') {
				in_str = 0;
			}
			continue;
		}
		if (c == '"') {
			in_str = 1;
		} else if (c == '{' || c == '[') {
			assert(depth < (int)sizeof(stack));
			stack[depth++] = c;
		} else if (c == '}' || c == ']') {
			assert(depth > 0);
			char open = stack[--depth];

			assert((open == '{' && c == '}') || (open == '[' && c == ']'));
			if (depth == 0)
				assert(i + 1 == len);
		}
	}
	assert(!in_str && !esc && depth == 0);
}

static void test_triband_channels_and_links(void)
{
	struct sw_engine *e = calloc(1, sizeof(*e));

	assert(e != NULL);
	sw_engine_init(e, NULL);

	const uint8_t ap_2g[6] = { 0x02, 0x00, 0x00, 0x10, 0x01, 0x01 };
	const uint8_t ap_5g[6] = { 0x02, 0x00, 0x00, 0x10, 0x02, 0x01 };
	const uint8_t ap_6g[6] = { 0x02, 0x00, 0x00, 0x10, 0x03, 0x01 };
	const uint8_t cl_1[6] = { 0x02, 0x00, 0x00, 0x20, 0x00, 0x01 };
	const uint8_t cl_2[6] = { 0x02, 0x00, 0x00, 0x20, 0x00, 0x02 };
	const uint8_t dst_other[6] = { 0x02, 0x00, 0x00, 0x99, 0x00, 0x01 };
	const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	const uint8_t mcast[6] = { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01 };

	uint8_t pkt[256];
	struct sw_wifi_frame wf;

	/* 2.4 GHz ch 1 (2412 MHz) Beacon */
	size_t n = build_beacon_ppi(pkt, sizeof(pkt), 2412, -52, ap_2g, "TestAP-2G4");

	assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 10000, &wf) == 1);
	assert(wf.frame_type == 0 && wf.band == SW_BAND_2G && wf.channel == 1);
	sw_engine_on_wifi(e, &wf);

	/* 5 GHz ch 36 (5180 MHz) Beacon */
	n = build_beacon_ppi(pkt, sizeof(pkt), 5180, -48, ap_5g, "TestAP-5G");
	assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 10100, &wf) == 1);
	assert(wf.band == SW_BAND_5G && wf.channel == 36);
	sw_engine_on_wifi(e, &wf);

	/* 6 GHz ch 1 (5955 MHz) Beacon — must NOT collide with 2.4 GHz ch 1! */
	n = build_beacon_ppi(pkt, sizeof(pkt), 5955, -60, ap_6g, "TestAP-6G");
	assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 10200, &wf) == 1);
	assert(wf.band == SW_BAND_6G && wf.channel == 1);
	sw_engine_on_wifi(e, &wf);

	/* Uplink QoS Data (ToDS=1, FromDS=0): Addr1=AP(ap_5g), Addr2=Client(cl_1), Addr3=dst_other */
	n = build_data_ppi(pkt, sizeof(pkt), 5180, -66, 0x08, 0x01, ap_5g, cl_1, dst_other);
	assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 10300, &wf) == 1);
	assert(wf.frame_type == 2 && wf.ds_flags == 0x01);
	sw_engine_on_wifi(e, &wf);

	/* Downlink Data (ToDS=0, FromDS=1): Addr1=Client(cl_1), Addr2=AP(ap_5g), Addr3=dst_other */
	n = build_data_ppi(pkt, sizeof(pkt), 5180, -49, 0x00, 0x02, cl_1, ap_5g, dst_other);
	assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 10400, &wf) == 1);
	assert(wf.frame_type == 2 && wf.ds_flags == 0x02);
	sw_engine_on_wifi(e, &wf);

	/* Multicast & Broadcast Downlink Data (ToDS=0, FromDS=1) must NOT create fake clients */
	n = build_data_ppi(pkt, sizeof(pkt), 5180, -50, 0x00, 0x02, bcast, ap_5g, dst_other);
	assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 10450, &wf) == 1);
	sw_engine_on_wifi(e, &wf);

	n = build_data_ppi(pkt, sizeof(pkt), 5180, -50, 0x00, 0x02, mcast, ap_5g, dst_other);
	assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 10460, &wf) == 1);
	sw_engine_on_wifi(e, &wf);

	/* IBSS (ToDS=0, FromDS=0) and WDS (ToDS=1, FromDS=1) counted as data, no client<->AP link */
	n = build_data_ppi(pkt, sizeof(pkt), 2412, -55, 0x00, 0x00, cl_2, cl_1, ap_2g);
	assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 10470, &wf) == 1);
	sw_engine_on_wifi(e, &wf);

	n = build_data_ppi(pkt, sizeof(pkt), 2412, -55, 0x00, 0x03, ap_2g, ap_5g, dst_other);
	assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 10480, &wf) == 1);
	sw_engine_on_wifi(e, &wf);

	/* Control frames: 10B ACK (subtype 0x0d) and 16B RTS (subtype 0x0b) on 6 GHz ch 1 */
	n = build_ctrl_ppi(pkt, sizeof(pkt), 5955, -58, 0x0d, ap_6g, NULL);
	assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 10500, &wf) == 1);
	assert(wf.frame_type == 1 && wf.has_ta == 0);
	sw_engine_on_wifi(e, &wf);

	n = build_ctrl_ppi(pkt, sizeof(pkt), 5955, -57, 0x0b, ap_6g, cl_2);
	assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 10510, &wf) == 1);
	assert(wf.frame_type == 1 && wf.has_ta == 1);
	sw_engine_on_wifi(e, &wf);

	/* 20 QoS Null Data frames (type=2, subtype=0x0c) must NOT false-trigger Deauth flood! */
	for (int i = 0; i < 20; i++) {
		n = build_data_ppi(pkt, sizeof(pkt), 5955, -63, 0x0c, 0x01, ap_6g, cl_2, dst_other);
		assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 10600 + (uint64_t)i * 10, &wf) == 1);
		sw_engine_on_wifi(e, &wf);
	}
	assert(e->st.deauth_frames == 0);
	assert(e->st.cat_hits[SW_CAT_RF_ATTACK] == 0);

	/* Verify summary counts */
	struct sw_air_summary sum;

	pthread_mutex_lock(&e->lock);
	sw_airspace_summary_locked(e, &sum);
	pthread_mutex_unlock(&e->lock);

	assert(sum.channels_2g4 == 1);
	assert(sum.channels_5g == 1);
	assert(sum.channels_6g == 1);
	assert(sum.aps == 3);
	assert(sum.clients == 2); /* cl_1 + cl_2 ONLY (no bcast/mcast/dst_other) */
	assert(sum.links == 2);   /* (cl_1 <-> ap_5g) and (cl_2 <-> ap_6g) */
	assert(sum.mgmt_frames == 3);
	assert(sum.ctrl_frames == 2);
	assert(sum.data_frames == 26); /* 4 on 5G + 2 on 2.4G + 20 on 6G */

	/* Verify RF RSSI attribution: ap_5g keeps AP RSSI (-49/-50), cl_1 keeps Client RSSI (-66) */
	char *buf = malloc(65536);

	assert(buf != NULL);
	struct sw_sb sb;

	sw_sb_init(&sb, buf, 65536);
	sw_json_airspace_at(e, &sb, 11000);
	assert(!sb.truncated);
	assert_no_raw_ctrl_chars(sb.buf);
	assert(strstr(sb.buf, "\"2g4\":[{\"channel\":1,\"freq_mhz\":2412") != NULL);
	assert(strstr(sb.buf, "\"5g\":[{\"channel\":36,\"freq_mhz\":5180") != NULL);
	assert(strstr(sb.buf, "\"6g\":[{\"channel\":1,\"freq_mhz\":5955") != NULL);
	assert(strstr(sb.buf, "\"client_mac\":\"02:00:00:20:00:01\",\"ap_bssid\":\"02:00:00:10:02:01\",\"ap_ssid\":\"TestAP-5G\"") != NULL);
	assert(strstr(sb.buf, "\"tx_frames\":1,\"rx_frames\":1,\"total_frames\":2") != NULL);
	assert(strstr(sb.buf, "\"rssi_client\":-66,\"rssi_ap\":-49") != NULL);
	assert(strstr(sb.buf, "ff:ff:ff:ff:ff:ff") == NULL);
	assert(strstr(sb.buf, "01:00:5e:00:00:01") == NULL);

	free(buf);
	sw_engine_destroy(e);
	free(e);
}

static void test_probes_escaping_dedup_and_ring_wrap(void)
{
	struct sw_engine *e = calloc(1, sizeof(*e));

	assert(e != NULL);
	sw_engine_init(e, NULL);

	const uint8_t cl[6] = { 0x02, 0x00, 0x00, 0x30, 0x00, 0x01 };
	uint8_t pkt[256];
	struct sw_wifi_frame wf;

	/* 1. Raw 802.11 probe with quotes, backslash, HTML, and control bytes in SSID IE */
	const uint8_t raw_ssid[] = { 'T', 'e', 's', 't', '"', '\\', '<', 's', '>', 0x01, '\n', 'A', 'P' };
	size_t n = build_probe_ppi(pkt, sizeof(pkt), 2437, -55, cl, raw_ssid, sizeof(raw_ssid));

	assert(sw_wifi_parse_packet(pkt, n, 192, NULL, 20000, &wf) == 1);
	sw_engine_on_wifi(e, &wf);

	/* Deduplication: repeat identical probe 4 more times within 5s -> stays 1 ring entry with count=5 */
	for (int i = 1; i <= 4; i++) {
		wf.ts_ms = 20000u + (uint64_t)i * 500u;
		sw_engine_on_wifi(e, &wf);
	}
	assert(e->airspace.probe_count == 1);
	assert(e->airspace.probes[0].count == 5);

	/* 2. Direct sw_wifi_frame carrying raw control chars & non-ASCII to verify JSON escaping */
	struct sw_wifi_frame direct;

	memset(&direct, 0, sizeof(direct));
	direct.ts_ms = 21000;
	direct.band = SW_BAND_5G;
	direct.freq_mhz = 5745;
	direct.channel = 149;
	direct.rssi_dbm = -61;
	direct.frame_type = 0;
	direct.subtype = 0x04;
	memcpy(direct.sa, cl, 6);
	memcpy(direct.ssid, "Bad\"\\\n\r\t\x01\x7f\x80", 11);
	direct.ssid[11] = '\0';
	direct.ssid_len = 11;
	sw_engine_on_wifi(e, &direct);

	char *buf = malloc(65536);

	assert(buf != NULL);
	struct sw_sb sb;

	sw_sb_init(&sb, buf, 65536);
	sw_json_airspace_at(e, &sb, 22000);
	assert(!sb.truncated);
	assert_no_raw_ctrl_chars(sb.buf);
	assert(strstr(sb.buf, "\"ssid\":\"Test\\\"\\\\<s>AP\"") != NULL);
	assert(strstr(sb.buf, "\"count\":5") != NULL);
	assert(strstr(sb.buf, "\"ssid\":\"Bad\\\"\\\\\\n\\r\\t\\u0001\\u007f\\u0080\"") != NULL);

	/* 3. Ring wrap: push 90 distinct probes -> bounded strictly at SW_AIR_MAX_PROBES (64) */
	for (int i = 0; i < 90; i++) {
		struct sw_wifi_frame pf;

		memset(&pf, 0, sizeof(pf));
		pf.ts_ms = 30000u + (uint64_t)i * 100u;
		pf.band = SW_BAND_2G;
		pf.freq_mhz = 2462;
		pf.channel = 11;
		pf.rssi_dbm = -64;
		pf.frame_type = 0;
		pf.subtype = 0x04;
		memcpy(pf.sa, cl, 6);
		pf.sa[5] = (uint8_t)(i + 1);
		snprintf(pf.ssid, sizeof(pf.ssid), "TestClient-SSID-%03d", i);
		pf.ssid_len = (int)strlen(pf.ssid);
		sw_engine_on_wifi(e, &pf);
	}
	assert(e->airspace.probe_count == SW_AIR_MAX_PROBES);
	assert(e->airspace.probe_seq == 92);

	sw_sb_init(&sb, buf, 65536);
	sw_json_airspace_at(e, &sb, 40000);
	assert(!sb.truncated);
	assert_no_raw_ctrl_chars(sb.buf);
	const char *p_start = strstr(sb.buf, "\"probes\":[");
	const char *p_end = strstr(sb.buf, "],\"aps\":[");

	assert(p_start != NULL && p_end != NULL && p_end > p_start);
	const char *hit_new = strstr(p_start, "TestClient-SSID-089");
	const char *hit_old = strstr(p_start, "TestClient-SSID-000");

	assert(hit_new != NULL && hit_new < p_end);
	assert(hit_old == NULL || hit_old > p_end); /* Wrapped out of 64-entry probes ring */

	/* 4. Tiny buffer truncation safety under ASAN */
	char tiny[64];

	sw_sb_init(&sb, tiny, sizeof(tiny));
	sw_json_airspace_at(e, &sb, 40000);
	assert(sb.truncated == 1);
	assert(tiny[sizeof(tiny) - 1] == '\0' || sb.len < sizeof(tiny));

	free(buf);
	sw_engine_destroy(e);
	free(e);
}

static void test_stale_eviction_and_assoc_and_clear(void)
{
	struct sw_engine *e = calloc(1, sizeof(*e));

	assert(e != NULL);
	sw_engine_init(e, NULL);
	sw_airspace_set_stale_ms(e, 10000u);

	const uint8_t ap_old[6] = { 0x02, 0x00, 0x00, 0x40, 0x01, 0x01 };
	const uint8_t cl_old[6] = { 0x02, 0x00, 0x00, 0x40, 0x02, 0x01 };
	const uint8_t ap_new[6] = { 0x02, 0x00, 0x00, 0x40, 0x01, 0x02 };
	const uint8_t cl_new[6] = { 0x02, 0x00, 0x00, 0x40, 0x02, 0x02 };

	/* AssocReq at t=10000 (old) */
	struct sw_wifi_frame f;

	memset(&f, 0, sizeof(f));
	f.ts_ms = 10000;
	f.band = SW_BAND_2G;
	f.freq_mhz = 2437;
	f.channel = 6;
	f.rssi_dbm = -58;
	f.frame_type = 0;
	f.subtype = 0x00; /* Assoc Request */
	memcpy(f.da, ap_old, 6);
	memcpy(f.sa, cl_old, 6);
	memcpy(f.bssid, ap_old, 6);
	sw_engine_on_wifi(e, &f);

	/* Auth response at t=18000 (fresh) */
	memset(&f, 0, sizeof(f));
	f.ts_ms = 18000;
	f.band = SW_BAND_5G;
	f.freq_mhz = 5220;
	f.channel = 44;
	f.rssi_dbm = -51;
	f.frame_type = 0;
	f.subtype = 0x0b; /* Auth: AP -> Client */
	memcpy(f.da, cl_new, 6);
	memcpy(f.sa, ap_new, 6);
	memcpy(f.bssid, ap_new, 6);
	sw_engine_on_wifi(e, &f);

	struct sw_air_summary sum;

	pthread_mutex_lock(&e->lock);
	sw_airspace_summary_locked(e, &sum);
	pthread_mutex_unlock(&e->lock);
	assert(sum.aps == 2 && sum.clients == 2 && sum.links == 2);

	/* Tick at t=22000: old (age 12s >= 10s) evicted, fresh (age 4s < 10s) survives */
	sw_engine_tick(e, 22000);
	pthread_mutex_lock(&e->lock);
	sw_airspace_summary_locked(e, &sum);
	pthread_mutex_unlock(&e->lock);
	assert(sum.aps == 1 && sum.clients == 1 && sum.links == 1);
	assert(sum.channels_2g4 == 0 && sum.channels_5g == 1);
	assert(sum.evicted_aps == 1 && sum.evicted_clients == 1 && sum.evicted_links == 1);

	/* Clear resets everything cleanly */
	sw_engine_clear(e);
	pthread_mutex_lock(&e->lock);
	sw_airspace_summary_locked(e, &sum);
	pthread_mutex_unlock(&e->lock);
	assert(sum.aps == 0 && sum.clients == 0 && sum.links == 0);
	assert(sum.channels_2g4 == 0 && sum.channels_5g == 0 && sum.channels_6g == 0);
	assert(sum.total_frames == 0);

	sw_engine_destroy(e);
	free(e);
}

static void test_json_truncation_and_stress_valid_json(void)
{
	struct sw_engine *e = calloc(1, sizeof(*e));

	assert(e != NULL);
	sw_engine_init(e, NULL);

	/* Fill every table to capacity with worst-case 32-byte escaped SSIDs (quotes/backslashes/high bytes) */
	char worst_ssid[33];

	for (int i = 0; i < 32; i++)
		worst_ssid[i] = (i % 3 == 0) ? '"' : ((i % 3 == 1) ? '\\' : (char)0x81);
	worst_ssid[32] = '\0';

	/* 53+ channels across 2.4 / 5 / 6 GHz + 128 APs */
	for (int i = 0; i < SW_AIR_MAX_APS; i++) {
		struct sw_wifi_frame f;

		memset(&f, 0, sizeof(f));
		f.ts_ms = 50000u + (uint64_t)i * 10u;
		if (i < 13) {
			f.band = SW_BAND_2G;
			f.channel = (uint8_t)(i + 1);
			f.freq_mhz = (uint16_t)(2407u + 5u * f.channel);
		} else if (i < 38) {
			f.band = SW_BAND_5G;
			f.channel = (uint8_t)(36 + (i - 13) * 4);
			f.freq_mhz = (uint16_t)(5000u + 5u * f.channel);
		} else {
			f.band = SW_BAND_6G;
			f.channel = (uint8_t)(1 + ((i - 38) % 58) * 4);
			f.freq_mhz = (uint16_t)(5950u + 5u * f.channel);
		}
		f.rssi_dbm = -55;
		f.frame_type = 0;
		f.subtype = 0x08;
		f.sa[0] = 0x02; f.sa[4] = (uint8_t)(i >> 8); f.sa[5] = (uint8_t)(i & 0xff);
		memcpy(f.bssid, f.sa, 6);
		memcpy(f.ssid, worst_ssid, 33);
		f.ssid_len = 32;
		sw_engine_on_wifi(e, &f);
	}

	/* 256 clients + 256 links + 64 worst-case probes */
	for (int i = 0; i < SW_AIR_MAX_LINKS; i++) {
		struct sw_wifi_frame f;

		memset(&f, 0, sizeof(f));
		f.ts_ms = 52000u + (uint64_t)i * 5u;
		f.band = SW_BAND_5G;
		f.channel = 36;
		f.freq_mhz = 5180;
		f.rssi_dbm = -64;
		f.frame_type = 2;
		f.subtype = 0x08;
		f.ds_flags = 0x01; /* Client -> AP */
		int ap_i = i % SW_AIR_MAX_APS;
		f.da[0] = 0x02; f.da[4] = (uint8_t)(ap_i >> 8); f.da[5] = (uint8_t)(ap_i & 0xff);
		f.sa[0] = 0x02; f.sa[3] = 0xee; f.sa[4] = (uint8_t)(i >> 8); f.sa[5] = (uint8_t)(i & 0xff);
		sw_engine_on_wifi(e, &f);

		if (i < SW_AIR_MAX_PROBES) {
			memset(&f, 0, sizeof(f));
			f.ts_ms = 53000u + (uint64_t)i * 5u;
			f.band = SW_BAND_2G;
			f.channel = 6;
			f.freq_mhz = 2437;
			f.rssi_dbm = -60;
			f.frame_type = 0;
			f.subtype = 0x04;
			f.sa[0] = 0x02; f.sa[3] = 0xee; f.sa[4] = (uint8_t)(i >> 8); f.sa[5] = (uint8_t)(i & 0xff);
			memcpy(f.ssid, worst_ssid, 33);
			f.ssid_len = 32;
			sw_engine_on_wifi(e, &f);
		}
	}

	/* Test tight 512 B, 4096 B, 256 KiB, and 384 KiB buffers: ALL must produce valid closed JSON! */
	const size_t caps[] = { 512u, 4096u, 262144u, 393216u };

	for (size_t ci = 0; ci < sizeof(caps) / sizeof(caps[0]); ci++) {
		char *buf = malloc(caps[ci]);

		assert(buf != NULL);
		struct sw_sb sb;

		sw_sb_init(&sb, buf, caps[ci]);
		sw_json_airspace_at(e, &sb, 54000u);
		assert(sb.len < caps[ci]);
		assert_balanced_json_object(sb.buf);
		assert(strstr(sb.buf, "\"channels\":{\"2g4\":[") != NULL);
		assert(strstr(sb.buf, "\"probes\":[") != NULL);
		assert(strstr(sb.buf, "\"aps\":[") != NULL);
		assert(strstr(sb.buf, "\"clients\":[") != NULL);
		assert(strstr(sb.buf, "\"links\":[") != NULL);
		if (caps[ci] <= 4096u) {
			assert(sb.truncated == 1);
			assert(strstr(sb.buf, "\"truncated\":true}") != NULL);
		} else {
			assert(strstr(sb.buf, "\"truncated\":") != NULL);
		}
		free(buf);
	}

	sw_engine_destroy(e);
	free(e);
}

int main(void)
{
	test_triband_channels_and_links();
	test_probes_escaping_dedup_and_ring_wrap();
	test_stale_eviction_and_assoc_and_clear();
	test_json_truncation_and_stress_valid_json();
	puts("airspace_check: ALL TESTS PASSED");
	return 0;
}
