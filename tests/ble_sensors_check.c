// SPDX-License-Identifier: MIT
/* ASAN + UBSAN unit tests for T2-11 Live BLE Neighborhood IoT & Environmental Sensor Wall.
 *
 * Uses ONLY synthetic locally-administered MACs (02:00:00:...) and synthetic sensor test vectors.
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sigwatch.h"

static int near_f(float a, float b, float eps)
{
	return fabsf(a - b) <= eps;
}

static void assert_balanced_json(const char *json)
{
	char stack[32];
	int depth = 0, in_str = 0, esc = 0;
	size_t len = strlen(json);

	assert(len >= 2 && json[0] == '{' && json[len - 1] == '}');
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)json[i];

		assert(c >= 0x20u && c < 0x7fu);
		if (in_str) {
			if (esc)
				esc = 0;
			else if (c == '\\')
				esc = 1;
			else if (c == '"')
				in_str = 0;
			continue;
		}
		if (c == '"') {
			in_str = 1;
		} else if (c == '{' || c == '[') {
			assert(depth < (int)sizeof(stack));
			stack[depth++] = (char)c;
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

static void test_bthome_v2_vectors(void)
{
	struct sw_ble_sensor_sample s;

	/* Unencrypted BTHome v2: info=0x40, batt=87%, temp=23.45C (0x0929), hum=50.55% (0x13BF),
	 * pressure=1013.25hPa (0x018BCD), lux=123.45lx (0x003039), volt=3015mV (0x0BC7),
	 * pm2.5=14, co2=642, motion=1, window=0 */
	const uint8_t bth[] = {
		0x40,
		0x01, 87,
		0x02, 0x29, 0x09,
		0x03, 0xbf, 0x13,
		0x04, 0xcd, 0x8b, 0x01,
		0x05, 0x39, 0x30, 0x00,
		0x0c, 0xc7, 0x0b,
		0x0d, 0x0e, 0x00,
		0x12, 0x82, 0x02,
		0x21, 0x01,
		0x2d, 0x00,
	};
	assert(sw_sensor_parse_bthome_v2(bth, sizeof(bth), &s) == 1);
	assert(s.valid == 1 && s.proto == SW_SENSOR_BTHOME_V2);
	assert(s.battery_pct == 87);
	assert(near_f(s.temp_c, 23.45f, 0.01f));
	assert(near_f(s.humidity_pct, 50.55f, 0.01f));
	assert(near_f(s.pressure_hpa, 1013.25f, 0.02f));
	assert(near_f(s.illuminance_lx, 123.45f, 0.02f));
	assert(s.battery_mv == 3015);
	assert(s.pm25_ugm3 == 14);
	assert(s.co2_ppm == 642);
	assert((s.fields & SW_SF_MOTION) && s.motion == 1);
	assert((s.fields & SW_SF_WINDOW) && s.window_open == 0);

	/* Negative temperature (-12.34C = -1234 = 0xFB2E LE -> 2E FB) */
	const uint8_t bth_neg[] = { 0x40, 0x02, 0x2e, 0xfb };

	assert(sw_sensor_parse_bthome_v2(bth_neg, sizeof(bth_neg), &s) == 1);
	assert(near_f(s.temp_c, -12.34f, 0.01f));

	/* Encrypted BTHome v2 (info=0x41 -> bit 0 set) MUST be rejected cleanly */
	const uint8_t bth_enc[] = { 0x41, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04 };

	assert(sw_sensor_parse_bthome_v2(bth_enc, sizeof(bth_enc), &s) == 0);
	assert(s.valid == 0 && s.encrypted_skipped == 1);

	/* Wrong version (v1 = 0x20) rejected with encrypted_skipped == 0 even over pre-dirtied output */
	const uint8_t bth_v1[] = { 0x20, 0x01, 50 };

	memset(&s, 0xff, sizeof(s));
	assert(sw_sensor_parse_bthome_v2(bth_v1, sizeof(bth_v1), &s) == 0);
	assert(s.valid == 0 && s.encrypted_skipped == 0);

	/* Regression for dirty-stack uninitialized tmp: short (len=1), BTHome v1 (0x20),
	 * and unencrypted packet-ID-only (0x40 0x00 0x42) 0xFCD2 frames MUST NOT set encrypted_skipped! */
	const uint8_t ad_short[] = { 0x04, 0x16, 0xd2, 0xfc, 0x40 };
	const uint8_t ad_v1[] = { 0x05, 0x16, 0xd2, 0xfc, 0x20, 0x01 };
	const uint8_t ad_pktid[] = { 0x06, 0x16, 0xd2, 0xfc, 0x40, 0x00, 0x42 };

	assert(sw_sensor_parse_ad(ad_short, sizeof(ad_short), &s) == 0 && s.encrypted_skipped == 0);
	assert(sw_sensor_parse_ad(ad_v1, sizeof(ad_v1), &s) == 0 && s.encrypted_skipped == 0);
	assert(sw_sensor_parse_ad(ad_pktid, sizeof(ad_pktid), &s) == 0 && s.encrypted_skipped == 0);

	struct sw_ble_adv adv_nonenc;

	memset(&adv_nonenc, 0, sizeof(adv_nonenc));
	adv_nonenc.has_svc_data16 = 1;
	adv_nonenc.svc_data_uuid16 = 0xfcd2u;
	adv_nonenc.svc_data[0] = 0x40;
	adv_nonenc.svc_data[1] = 0x00;
	adv_nonenc.svc_data[2] = 0x42;
	adv_nonenc.svc_data_len = 3;
	assert(sw_sensor_parse_adv_fields(&adv_nonenc, &s) == 0 && s.encrypted_skipped == 0);

	/* Out-of-bounds lengths in sw_ble_adv must be clamped safely */
	adv_nonenc.n_uuid16 = 999;
	adv_nonenc.svc_data_len = 999;
	adv_nonenc.mfg_len = 999;
	(void)sw_sensor_parse_adv_fields(&adv_nonenc, &s);
}

static void test_ruuvi_vectors(void)
{
	struct sw_ble_sensor_sample s;

	/* Official Ruuvi RAWv2 (format 0x05) spec vector with synthetic MAC 02:00:00:00:01:01 */
	const uint8_t raw2[24] = {
		0x05, 0x12, 0xfc, 0x53, 0x94, 0xc3, 0x7c,
		0x00, 0x04, 0xff, 0xfc, 0x04, 0x0c,
		0xac, 0x36, 0x42, 0x00, 0xcd,
		0x02, 0x00, 0x00, 0x00, 0x01, 0x01,
	};
	assert(sw_sensor_parse_ruuvi(raw2, sizeof(raw2), &s) == 1);
	assert(s.proto == SW_SENSOR_RUUVI_V2);
	assert(near_f(s.temp_c, 24.30f, 0.01f));
	assert(near_f(s.humidity_pct, 53.49f, 0.02f));
	assert(near_f(s.pressure_hpa, 1000.44f, 0.02f));
	assert(s.accel_x_mg == 4 && s.accel_y_mg == -4 && s.accel_z_mg == 1036);
	assert(s.battery_mv == 2977);
	assert(s.tx_power_dbm == 4);
	assert(s.movement_cnt == 66);

	/* Official Ruuvi RAWv1 (format 0x03) spec vector */
	const uint8_t raw1[14] = {
		0x03, 0x29, 0x1a, 0x1e, 0xce, 0x1e,
		0xfc, 0x18, 0xf9, 0x42, 0x02, 0xca, 0x0b, 0x53,
	};
	assert(sw_sensor_parse_ruuvi(raw1, sizeof(raw1), &s) == 1);
	assert(s.proto == SW_SENSOR_RUUVI_V1);
	assert(near_f(s.humidity_pct, 20.5f, 0.05f));
	assert(near_f(s.temp_c, 26.30f, 0.01f));
	assert(near_f(s.pressure_hpa, 1027.66f, 0.02f));
	assert(s.accel_x_mg == -1000 && s.accel_y_mg == -1726 && s.accel_z_mg == 714);
	assert(s.battery_mv == 2899);

	/* RAWv1 negative temp (-5.25C -> 0x85 0x19) */
	uint8_t raw1_neg[14];

	memcpy(raw1_neg, raw1, sizeof(raw1));
	raw1_neg[2] = 0x85;
	raw1_neg[3] = 25;
	assert(sw_sensor_parse_ruuvi(raw1_neg, sizeof(raw1_neg), &s) == 1);
	assert(near_f(s.temp_c, -5.25f, 0.01f));

	/* Truncated RAWv2 (23 bytes) rejected cleanly */
	assert(sw_sensor_parse_ruuvi(raw2, 23, &s) == 0);
}

static void test_govee_xiaomi_tpms_vectors(void)
{
	struct sw_ble_sensor_sample s;

	/* Govee H5075 (0xEC88): 23.9C, 45.5% -> 239*1000 + 455 = 239455 = 0x03A75F, batt=88% */
	const uint8_t g5075[6] = { 0x00, 0x03, 0xa7, 0x5f, 88, 0x00 };

	assert(sw_sensor_parse_govee(0xec88, g5075, sizeof(g5075), &s) == 1);
	assert(s.proto == SW_SENSOR_GOVEE);
	assert(near_f(s.temp_c, 23.9f, 0.05f));
	assert(near_f(s.humidity_pct, 45.5f, 0.05f));
	assert(s.battery_pct == 88);

	/* Govee H5075 negative (-5.2C, 61.3% -> 0x800000 | 52613 = 0x80CD85) */
	const uint8_t g5075_neg[6] = { 0x00, 0x80, 0xcd, 0x85, 72, 0x00 };

	assert(sw_sensor_parse_govee(0xec88, g5075_neg, sizeof(g5075_neg), &s) == 1);
	assert(near_f(s.temp_c, -5.2f, 0.05f));
	assert(near_f(s.humidity_pct, 61.3f, 0.05f));

	/* Govee H5102 (0x0001): 21.5C, 50.2% -> 215502 = 0x0349CE, batt=95% */
	const uint8_t g5102[6] = { 0x01, 0x01, 0x03, 0x49, 0xce, 95 };

	assert(sw_sensor_parse_govee(0x0001, g5102, sizeof(g5102), &s) == 1);
	assert(near_f(s.temp_c, 21.5f, 0.05f));
	assert(near_f(s.humidity_pct, 50.2f, 0.05f));
	assert(s.battery_pct == 95);

	/* Xiaomi ATC1441 (13B BE): temp=23.4C (234 = 0x00EA), hum=54%, batt=89%, 2995mV (0x0BB3) */
	const uint8_t atc[13] = {
		0x02, 0x00, 0x00, 0x00, 0x02, 0x01,
		0x00, 0xea, 54, 89, 0x0b, 0xb3, 0x07,
	};
	assert(sw_sensor_parse_xiaomi_181a(atc, sizeof(atc), &s) == 1);
	assert(s.proto == SW_SENSOR_XIAOMI_ATC);
	assert(near_f(s.temp_c, 23.4f, 0.05f));
	assert(near_f(s.humidity_pct, 54.0f, 0.1f));
	assert(s.battery_pct == 89 && s.battery_mv == 2995);

	/* Xiaomi PVVX (15B LE): temp=-3.45C (-345 = 0xFEA7 -> A7 FE), hum=67.89% (6789 = 0x1A85 -> 85 1A),
	 * batt_mv=2876 (0x0B3C -> 3C 0B), batt=77% */
	const uint8_t pvvx[15] = {
		0x02, 0x02, 0x00, 0x00, 0x00, 0x02,
		0xa7, 0xfe, 0x85, 0x1a, 0x3c, 0x0b, 77, 0x11, 0x04,
	};
	assert(sw_sensor_parse_xiaomi_181a(pvvx, sizeof(pvvx), &s) == 1);
	assert(s.proto == SW_SENSOR_XIAOMI_PVVX);
	assert(near_f(s.temp_c, -3.45f, 0.01f));
	assert(near_f(s.humidity_pct, 67.89f, 0.02f));
	assert(s.battery_mv == 2876 && s.battery_pct == 77);

	/* BLE TPMS (0x00AC + 16B payload = 18B mfg frame): 225000 Pa (225.0 kPa), 28.50C (2850), batt=91%, alarm=0 */
	const uint8_t tpms16[16] = {
		0x80, 0x02, 0x00, 0x00, 0x03, 0x01,
		0xe8, 0x6e, 0x03, 0x00, /* 225000 LE */
		0x22, 0x0b, 0x00, 0x00, /* 2850 LE */
		91, 0,
	};
	assert(sw_sensor_parse_tpms(0x00ac, 1, tpms16, sizeof(tpms16), &s) == 1);
	assert(s.proto == SW_SENSOR_TPMS);
	assert(near_f(s.tire_kpa, 225.0f, 0.1f));
	assert(near_f(s.tire_psi, 32.63f, 0.1f));
	assert(near_f(s.temp_c, 28.50f, 0.05f));
	assert(s.battery_pct == 91 && s.tpms_alarm == 0);

	/* BLE TPMS 18B post-CID variant with alarm=1 */
	uint8_t tpms18[18] = { 0x00, 0x00 };

	memcpy(tpms18 + 2, tpms16, 16);
	tpms18[17] = 1;
	assert(sw_sensor_parse_tpms(0x0100, 0, tpms18, sizeof(tpms18), &s) == 1);
	assert(s.tpms_alarm == 1);
}

static void test_fuzz_malformed_ad_and_engine_lifecycle(void)
{
	struct sw_ble_sensor_sample s;

	/* Malformed & truncated AD buffers must never OOB read under ASAN */
	const uint8_t fuzz1[] = { 0x00 };
	const uint8_t fuzz2[] = { 0xff, 0x16, 0xd2, 0xfc };
	const uint8_t fuzz3[] = { 0x02, 0x16, 0xd2 };
	const uint8_t fuzz4[] = { 0x05, 0x16, 0xd2, 0xfc, 0x40, 0x02 }; /* truncated temp */
	const uint8_t fuzz5[] = { 0x05, 0x16, 0xd2, 0xfc, 0x40, 0xfe }; /* unknown OID */
	const uint8_t fuzz6[] = { 0x02, 0xff, 0x99 };

	assert(sw_sensor_parse_ad(fuzz1, sizeof(fuzz1), &s) == 0);
	assert(sw_sensor_parse_ad(fuzz2, sizeof(fuzz2), &s) == 0);
	assert(sw_sensor_parse_ad(fuzz3, sizeof(fuzz3), &s) == 0);
	assert(sw_sensor_parse_ad(fuzz4, sizeof(fuzz4), &s) == 0);
	assert(sw_sensor_parse_ad(fuzz5, sizeof(fuzz5), &s) == 0);
	assert(sw_sensor_parse_ad(fuzz6, sizeof(fuzz6), &s) == 0);

	/* Engine lifecycle: sparkline wrap, stale eviction, full-table JSON truncation, clear */
	struct sw_engine *e = calloc(1, sizeof(*e));

	assert(e != NULL);
	sw_engine_init(e, NULL);
	sw_sensors_set_stale_ms(e, 10000u);

	/* Feed 20 readings to sensor #0 -> sparkline wraps cleanly at 16 */
	for (int i = 0; i < 20; i++) {
		struct sw_ble_adv adv;

		memset(&adv, 0, sizeof(adv));
		adv.ts_ms = 10000u + (uint64_t)i * 100u;
		adv.mac[0] = 0x02; adv.mac[5] = 0x01;
		adv.rssi_dbm = -55;
		adv.channel = 37;
		snprintf(adv.name, sizeof(adv.name), "Test\"Sensor\\<%d>", i);
		adv.has_svc_data16 = 1;
		adv.svc_data_uuid16 = 0xfcd2u;
		int16_t t100 = (int16_t)(2000 + i * 25);
		adv.svc_data[0] = 0x40;
		adv.svc_data[1] = 0x02;
		adv.svc_data[2] = (uint8_t)(t100 & 0xff);
		adv.svc_data[3] = (uint8_t)((t100 >> 8) & 0xff);
		adv.svc_data_len = 4;
		sw_engine_on_ble(e, &adv);
	}
	assert(e->sensors.entries[0].hist_count == SW_SENSOR_HIST_LEN);
	assert(e->sensors.entries[0].readings == 20);

	/* Feed encrypted BTHome v2 -> increments encrypted_skipped */
	struct sw_ble_adv enc_adv;

	memset(&enc_adv, 0, sizeof(enc_adv));
	enc_adv.ts_ms = 12500u;
	enc_adv.mac[0] = 0x02; enc_adv.mac[5] = 0xfe;
	enc_adv.has_svc_data16 = 1;
	enc_adv.svc_data_uuid16 = 0xfcd2u;
	enc_adv.svc_data[0] = 0x41;
	enc_adv.svc_data[1] = 0xaa;
	enc_adv.svc_data_len = 2;
	sw_engine_on_ble(e, &enc_adv);
	assert(e->sensors.encrypted_skipped == 1);

	/* Fill all 128 sensor slots and verify rollback-safe valid JSON at 512 B, 4096 B, and 128 KiB */
	for (int i = 1; i < SW_MAX_SENSORS; i++) {
		struct sw_ble_adv adv;

		memset(&adv, 0, sizeof(adv));
		adv.ts_ms = 15000u + (uint64_t)i * 10u;
		adv.mac[0] = 0x02; adv.mac[4] = (uint8_t)(i >> 8); adv.mac[5] = (uint8_t)(i + 2);
		adv.rssi_dbm = -62;
		adv.channel = 38;
		snprintf(adv.name, sizeof(adv.name), "TestSensor-\"%03d\"\\", i);
		adv.has_company = 1;
		adv.company_id = 0xec88u;
		uint8_t g[6] = { 0x00, 0x03, 0xa7, 0x5f, 80, 0x00 };
		memcpy(adv.mfg_data, g, 6);
		adv.mfg_len = 6;
		sw_engine_on_ble(e, &adv);
	}

	const size_t caps[] = { 512u, 4096u, 131072u };

	for (size_t ci = 0; ci < sizeof(caps) / sizeof(caps[0]); ci++) {
		char *buf = malloc(caps[ci]);

		assert(buf != NULL);
		struct sw_sb sb;

		sw_sb_init(&sb, buf, caps[ci]);
		sw_json_sensors_at(e, &sb, 17000u);
		assert(sb.len < caps[ci]);
		assert_balanced_json(sb.buf);
		assert(strstr(sb.buf, "\"sensors\":[") != NULL);
		if (caps[ci] <= 4096u) {
			assert(sb.truncated == 1);
			assert(strstr(sb.buf, "\"truncated\":true}") != NULL);
		} else {
			assert(sb.truncated == 0);
			assert(strstr(sb.buf, "\"truncated\":false}") != NULL);
		}
		free(buf);
	}

	/* Stale eviction: at t=24000, sensor #0 (last_seen=11900, age=12.1s >= 10s) evicted; newer survive */
	sw_engine_tick(e, 24000u);
	struct sw_sensors_summary sum;

	pthread_mutex_lock(&e->lock);
	sw_sensors_summary_locked(e, &sum);
	pthread_mutex_unlock(&e->lock);
	assert(sum.active_sensors == SW_MAX_SENSORS - 1);
	assert(sum.evicted_sensors == 1);

	/* Clear resets everything cleanly */
	sw_engine_clear(e);
	pthread_mutex_lock(&e->lock);
	sw_sensors_summary_locked(e, &sum);
	pthread_mutex_unlock(&e->lock);
	assert(sum.active_sensors == 0 && sum.total_readings == 0 && sum.encrypted_skipped == 0);

	sw_engine_destroy(e);
	free(e);
}

static void test_multipacket_bthome_sparkline_continuity(void)
{
	struct sw_engine *e = calloc(1, sizeof(*e));

	assert(e != NULL);
	sw_engine_init(e, NULL);

	struct sw_ble_adv adv;

	/* Packet 1: Temperature-only (22.00C) */
	memset(&adv, 0, sizeof(adv));
	adv.ts_ms = 10000u;
	adv.mac[0] = 0x02; adv.mac[5] = 0x55;
	adv.rssi_dbm = -56;
	adv.has_svc_data16 = 1;
	adv.svc_data_uuid16 = 0xfcd2u;
	adv.svc_data[0] = 0x40; adv.svc_data[1] = 0x02; adv.svc_data[2] = 0x98; adv.svc_data[3] = 0x08; /* 2200 */
	adv.svc_data_len = 4;
	sw_engine_on_ble(e, &adv);

	/* Packet 2: Battery-only (91%) — must merge battery WITHOUT wiping temp sparkline! */
	adv.ts_ms = 11000u;
	adv.svc_data[0] = 0x40; adv.svc_data[1] = 0x01; adv.svc_data[2] = 91;
	adv.svc_data_len = 3;
	sw_engine_on_ble(e, &adv);

	/* Packet 3: Temperature-only (22.50C) — must append cleanly to sparkline (count == 2) */
	adv.ts_ms = 12000u;
	adv.svc_data[0] = 0x40; adv.svc_data[1] = 0x02; adv.svc_data[2] = 0xca; adv.svc_data[3] = 0x08; /* 2250 */
	adv.svc_data_len = 4;
	sw_engine_on_ble(e, &adv);

	const struct sw_sensor_entry *se = &e->sensors.entries[0];

	assert(se->used == 1);
	assert(se->readings == 3);
	assert(se->battery_pct == 91);
	assert(near_f(se->temp_c, 22.50f, 0.01f));
	assert(strcmp(se->hist_unit, "C") == 0);
	assert(se->hist_count == 2);
	assert(near_f(se->hist_vals[0], 22.00f, 0.01f));
	assert(near_f(se->hist_vals[1], 22.50f, 0.01f));

	/* Also verify battery-first -> temp promotion -> battery-only preserves temp sparkline */
	memset(&adv, 0, sizeof(adv));
	adv.ts_ms = 13000u;
	adv.mac[0] = 0x02; adv.mac[5] = 0x56;
	adv.rssi_dbm = -58;
	adv.has_svc_data16 = 1;
	adv.svc_data_uuid16 = 0xfcd2u;
	adv.svc_data[0] = 0x40; adv.svc_data[1] = 0x01; adv.svc_data[2] = 88;
	adv.svc_data_len = 3;
	sw_engine_on_ble(e, &adv);
	adv.ts_ms = 14000u;
	adv.svc_data[0] = 0x40; adv.svc_data[1] = 0x02; adv.svc_data[2] = 0x98; adv.svc_data[3] = 0x08;
	adv.svc_data_len = 4;
	sw_engine_on_ble(e, &adv);
	adv.ts_ms = 15000u;
	adv.svc_data[0] = 0x40; adv.svc_data[1] = 0x01; adv.svc_data[2] = 87;
	adv.svc_data_len = 3;
	sw_engine_on_ble(e, &adv);
	adv.ts_ms = 16000u;
	adv.svc_data[0] = 0x40; adv.svc_data[1] = 0x02; adv.svc_data[2] = 0xca; adv.svc_data[3] = 0x08;
	adv.svc_data_len = 4;
	sw_engine_on_ble(e, &adv);

	const struct sw_sensor_entry *se2 = &e->sensors.entries[1];

	assert(strcmp(se2->hist_unit, "C") == 0);
	assert(se2->hist_count == 2);
	assert(se2->battery_pct == 87);

	sw_engine_destroy(e);
	free(e);
}

int main(void)
{
	test_bthome_v2_vectors();
	test_ruuvi_vectors();
	test_govee_xiaomi_tpms_vectors();
	test_fuzz_malformed_ad_and_engine_lifecycle();
	test_multipacket_bthome_sparkline_continuity();
	puts("ble_sensors_check: ALL TESTS PASSED");
	return 0;
}
