// SPDX-License-Identifier: MIT
/* Live BLE Neighborhood IoT & Environmental Sensor Wall (T2-11).
 *
 * Strictly passive receive-only BLE advertisement parsers (zero MT7996 radio contention):
 *   1. BTHome v2 (Service Data 0xFCD2, unencrypted only)
 *   2. RuuviTag RAWv2 (format 0x05) & RAWv1 (format 0x03) (Manufacturer ID 0x0499)
 *   3. Govee H5075 (0xEC88) & H5102 (0x0001)
 *   4. Xiaomi ATC1441 (13B BE) & PVVX (15B LE) (Service Data 0x181A)
 *   5. Passive BLE TPMS (UUID 0xFBB0 / Manufacturer ID 0x00AC, 0x0100)
 *
 * Bounded in-RAM table (SW_MAX_SENSORS=128) with stale eviction, 16-sample sparkline
 * history per sensor, and rollback-safe JSON serialization guaranteeing valid closed JSON.
 */
#define _POSIX_C_SOURCE 200809L
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "sigwatch.h"

static uint16_t rd_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static int16_t rd_le16s(const uint8_t *p)
{
	return (int16_t)rd_le16(p);
}

static uint32_t rd_le24(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

static uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int32_t rd_le32s(const uint8_t *p)
{
	return (int32_t)rd_le32(p);
}

static uint16_t rd_be16(const uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static int16_t rd_be16s(const uint8_t *p)
{
	return (int16_t)rd_be16(p);
}

static uint32_t rd_be24(const uint8_t *p)
{
	return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}

const char *sw_sensor_proto_name(enum sw_sensor_proto p)
{
	switch (p) {
	case SW_SENSOR_BTHOME_V2: return "BTHome v2";
	case SW_SENSOR_RUUVI_V2: return "RuuviTag RAWv2";
	case SW_SENSOR_RUUVI_V1: return "RuuviTag RAWv1";
	case SW_SENSOR_GOVEE: return "Govee";
	case SW_SENSOR_XIAOMI_ATC: return "Xiaomi ATC1441";
	case SW_SENSOR_XIAOMI_PVVX: return "Xiaomi PVVX";
	case SW_SENSOR_TPMS: return "BLE TPMS";
	default: return "Unknown";
	}
}

const char *sw_sensor_proto_id(enum sw_sensor_proto p)
{
	switch (p) {
	case SW_SENSOR_BTHOME_V2: return "bthome_v2";
	case SW_SENSOR_RUUVI_V2: return "ruuvi_v2";
	case SW_SENSOR_RUUVI_V1: return "ruuvi_v1";
	case SW_SENSOR_GOVEE: return "govee";
	case SW_SENSOR_XIAOMI_ATC: return "xiaomi_atc";
	case SW_SENSOR_XIAOMI_PVVX: return "xiaomi_pvvx";
	case SW_SENSOR_TPMS: return "tpms";
	default: return "unknown";
	}
}

/* ---- 1. BTHome v2 (Service Data UUID 0xFCD2) -------------------------------------------------- */

static int bthome_v2_obj_len(uint8_t oid)
{
	switch (oid) {
	/* 1-byte objects (packet id, battery, uint8 humidity/moisture/binary sensors, button) */
	case 0x00: case 0x01: case 0x09: case 0x0f: case 0x10: case 0x11:
	case 0x15: case 0x16: case 0x17: case 0x18: case 0x19: case 0x1a:
	case 0x1b: case 0x1c: case 0x1d: case 0x1e: case 0x1f: case 0x20:
	case 0x21: case 0x22: case 0x23: case 0x24: case 0x25: case 0x26:
	case 0x27: case 0x28: case 0x29: case 0x2a: case 0x2b: case 0x2c:
	case 0x2d: case 0x2e: case 0x2f: case 0x3a: case 0x46:
		return 1;
	/* 2-byte objects (temp, humidity, voltage, pm2.5, pm10, co2, tvoc, mass, dewpoint, etc.) */
	case 0x02: case 0x03: case 0x06: case 0x07: case 0x08: case 0x0c:
	case 0x0d: case 0x0e: case 0x12: case 0x13: case 0x14: case 0x3c:
	case 0x3d: case 0x3f: case 0x40: case 0x41: case 0x43: case 0x44:
	case 0x45: case 0x47: case 0x48: case 0x49: case 0x4a:
		return 2;
	/* 3-byte objects (pressure, illuminance, energy, power, duration, gas) */
	case 0x04: case 0x05: case 0x0a: case 0x0b: case 0x42: case 0x4b:
		return 3;
	/* 4-byte objects (count, gas, energy, volume, timestamp) */
	case 0x3e: case 0x4c: case 0x4d: case 0x4e: case 0x4f: case 0x50:
		return 4;
	default:
		return -1;
	}
}

int sw_sensor_parse_bthome_v2(const uint8_t *data, size_t len, struct sw_ble_sensor_sample *out)
{
	if (out)
		memset(out, 0, sizeof(*out));
	if (!data || !out || len < 2)
		return 0;

	uint8_t info = data[0];
	uint8_t ver = (uint8_t)(info >> 5);

	if (ver != 2u)
		return 0;
	if (info & 0x01u) {
		/* Encrypted BTHome v2 payload: reject cleanly without guessing */
		out->encrypted_skipped = 1;
		return 0;
	}

	struct sw_ble_sensor_sample s;

	memset(&s, 0, sizeof(s));
	s.proto = SW_SENSOR_BTHOME_V2;

	size_t pos = 1;

	while (pos < len) {
		uint8_t oid = data[pos++];
		int olen = bthome_v2_obj_len(oid);

		if (olen < 0 || pos + (size_t)olen > len)
			break;
		const uint8_t *v = data + pos;

		switch (oid) {
		case 0x01: /* Battery (%) */
			if (v[0] <= 100u) {
				s.battery_pct = v[0];
				s.fields |= SW_SF_BATTERY_PCT;
			}
			break;
		case 0x02: /* Temperature (int16 * 0.01 C) */
			s.temp_c = (float)rd_le16s(v) * 0.01f;
			s.fields |= SW_SF_TEMP;
			break;
		case 0x45: /* Temperature (int16 * 0.1 C) */
			s.temp_c = (float)rd_le16s(v) * 0.1f;
			s.fields |= SW_SF_TEMP;
			break;
		case 0x03: { /* Humidity (uint16 * 0.01 %) */
			float h = (float)rd_le16(v) * 0.01f;

			if (h >= 0.0f && h <= 100.0f) {
				s.humidity_pct = h;
				s.fields |= SW_SF_HUMIDITY;
			}
			break;
		}
		case 0x2e: /* Humidity (uint8 %) */
			if (v[0] <= 100u) {
				s.humidity_pct = (float)v[0];
				s.fields |= SW_SF_HUMIDITY;
			}
			break;
		case 0x04: /* Pressure (uint24 * 0.01 hPa) */
			s.pressure_hpa = (float)rd_le24(v) * 0.01f;
			s.fields |= SW_SF_PRESSURE;
			break;
		case 0x05: /* Illuminance (uint24 * 0.01 lx) */
			s.illuminance_lx = (float)rd_le24(v) * 0.01f;
			s.fields |= SW_SF_ILLUMINANCE;
			break;
		case 0x0c: /* Voltage (uint16 * 0.001 V = mV) */
			s.battery_mv = rd_le16(v);
			s.fields |= SW_SF_BATTERY_MV;
			break;
		case 0x4a: { /* Voltage (uint16 * 0.1 V -> mV) */
			uint32_t mv = (uint32_t)rd_le16(v) * 100u;

			s.battery_mv = mv > 65535u ? 65535u : (uint16_t)mv;
			s.fields |= SW_SF_BATTERY_MV;
			break;
		}
		case 0x0d: /* PM2.5 (uint16 ug/m3) */
			s.pm25_ugm3 = rd_le16(v);
			s.fields |= SW_SF_PM25;
			break;
		case 0x12: /* CO2 (uint16 ppm) */
			s.co2_ppm = rd_le16(v);
			s.fields |= SW_SF_CO2;
			break;
		case 0x21: /* Motion binary */
			s.motion = v[0] ? 1u : 0u;
			s.fields |= SW_SF_MOTION;
			break;
		case 0x2d: /* Window binary */
			s.window_open = v[0] ? 1u : 0u;
			s.fields |= SW_SF_WINDOW;
			break;
		default:
			break;
		}
		pos += (size_t)olen;
	}

	if (s.fields == 0)
		return 0;
	s.valid = 1;
	*out = s;
	return 1;
}

/* ---- 2. RuuviTag RAWv2 (0x05) & RAWv1 (0x03) (Company ID 0x0499) ------------------------------ */

int sw_sensor_parse_ruuvi(const uint8_t *data, size_t len, struct sw_ble_sensor_sample *out)
{
	if (out)
		memset(out, 0, sizeof(*out));
	if (!data || !out || len < 14)
		return 0;

	struct sw_ble_sensor_sample s;

	memset(&s, 0, sizeof(s));

	if (data[0] == 0x05u && len >= 24) {
		s.proto = SW_SENSOR_RUUVI_V2;
		int16_t traw = rd_be16s(data + 1);
		uint16_t hraw = rd_be16(data + 3);
		uint16_t praw = rd_be16(data + 5);
		int16_t ax = rd_be16s(data + 7);
		int16_t ay = rd_be16s(data + 9);
		int16_t az = rd_be16s(data + 11);
		uint16_t pwr = rd_be16(data + 13);
		uint8_t mov = data[15];

		if (traw != (int16_t)0x8000) {
			s.temp_c = (float)traw * 0.005f;
			s.fields |= SW_SF_TEMP;
		}
		if (hraw != 0xffffu && hraw <= 40000u) {
			s.humidity_pct = (float)hraw * 0.0025f;
			s.fields |= SW_SF_HUMIDITY;
		}
		if (praw != 0xffffu) {
			s.pressure_hpa = (float)((uint32_t)praw + 50000u) * 0.01f;
			s.fields |= SW_SF_PRESSURE;
		}
		if (ax != (int16_t)0x8000 && ay != (int16_t)0x8000 && az != (int16_t)0x8000) {
			s.accel_x_mg = ax;
			s.accel_y_mg = ay;
			s.accel_z_mg = az;
			s.fields |= SW_SF_ACCEL;
		}
		uint16_t bbits = (uint16_t)(pwr >> 5);

		if (bbits != 2047u) {
			s.battery_mv = (uint16_t)(1600u + bbits);
			s.fields |= SW_SF_BATTERY_MV;
		}
		uint8_t txbits = (uint8_t)(pwr & 0x1fu);

		if (txbits != 31u) {
			s.tx_power_dbm = (int8_t)(-40 + 2 * (int)txbits);
			s.fields |= SW_SF_TX_POWER;
		}
		if (mov != 0xffu) {
			s.movement_cnt = mov;
			s.fields |= SW_SF_MOVEMENT;
		}
	} else if (data[0] == 0x03u && len >= 14) {
		s.proto = SW_SENSOR_RUUVI_V1;
		float hum = (float)data[1] * 0.5f;

		if (hum <= 100.0f) {
			s.humidity_pct = hum;
			s.fields |= SW_SF_HUMIDITY;
		}
		int neg = (data[2] & 0x80u) != 0;
		int tint = (int)(data[2] & 0x7fu);
		int tfrac = (int)data[3];

		if (tfrac < 100) {
			float tc = (float)tint + (float)tfrac * 0.01f;

			s.temp_c = neg ? -tc : tc;
			s.fields |= SW_SF_TEMP;
		}
		s.pressure_hpa = (float)((uint32_t)rd_be16(data + 4) + 50000u) * 0.01f;
		s.fields |= SW_SF_PRESSURE;
		s.accel_x_mg = rd_be16s(data + 6);
		s.accel_y_mg = rd_be16s(data + 8);
		s.accel_z_mg = rd_be16s(data + 10);
		s.fields |= SW_SF_ACCEL;
		s.battery_mv = rd_be16(data + 12);
		s.fields |= SW_SF_BATTERY_MV;
	} else {
		return 0;
	}

	if (s.fields == 0)
		return 0;
	s.valid = 1;
	*out = s;
	return 1;
}

/* ---- 3. Govee H5075 (0xEC88) & H5102 (0x0001) ------------------------------------------------- */

int sw_sensor_parse_govee(uint16_t company_id, const uint8_t *data, size_t len, struct sw_ble_sensor_sample *out)
{
	if (out)
		memset(out, 0, sizeof(*out));
	if (!data || !out || len < 6)
		return 0;

	uint32_t raw24 = 0;
	uint8_t batt = 0;

	if (company_id == 0xec88u) {
		/* H5075: [0]=0x00, [1..3]=24-bit packed temp/hum, [4]=battery %, [5]=err */
		if (data[0] != 0x00u)
			return 0;
		raw24 = rd_be24(data + 1);
		batt = data[4];
	} else if (company_id == 0x0001u) {
		/* H5102: [0]=0x01, [1]=0x01, [2..4]=24-bit packed temp/hum, [5]=battery % */
		if (data[0] != 0x01u || data[1] != 0x01u)
			return 0;
		raw24 = rd_be24(data + 2);
		batt = data[5];
	} else {
		return 0;
	}

	int neg = (raw24 & 0x800000u) != 0;
	uint32_t mag = raw24 & 0x7fffffu;
	float temp_c = (float)(mag / 1000u) * 0.1f;

	if (neg)
		temp_c = -temp_c;
	float hum = (float)(mag % 1000u) * 0.1f;

	if (temp_c < -40.0f || temp_c > 85.0f || hum < 0.0f || hum > 100.0f || batt > 100u)
		return 0;

	struct sw_ble_sensor_sample s;

	memset(&s, 0, sizeof(s));
	s.valid = 1;
	s.proto = SW_SENSOR_GOVEE;
	s.temp_c = temp_c;
	s.humidity_pct = hum;
	s.battery_pct = batt;
	s.fields = SW_SF_TEMP | SW_SF_HUMIDITY | SW_SF_BATTERY_PCT;
	*out = s;
	return 1;
}

/* ---- 4. Xiaomi ATC1441 (13B BE) & PVVX (15B LE) (Service Data UUID 0x181A) -------------------- */

int sw_sensor_parse_xiaomi_181a(const uint8_t *data, size_t len, struct sw_ble_sensor_sample *out)
{
	if (out)
		memset(out, 0, sizeof(*out));
	if (!data || !out)
		return 0;

	struct sw_ble_sensor_sample s;

	memset(&s, 0, sizeof(s));

	if (len == 13) {
		/* ATC1441: [0..5]=MAC BE, [6..7]=temp*10 BE, [8]=hum%, [9]=batt%, [10..11]=batt_mV BE, [12]=cnt */
		float tc = (float)rd_be16s(data + 6) * 0.1f;
		uint8_t hum = data[8];
		uint8_t batt = data[9];
		uint16_t mv = rd_be16(data + 10);

		if (tc < -50.0f || tc > 100.0f || hum > 100u || batt > 100u)
			return 0;
		s.proto = SW_SENSOR_XIAOMI_ATC;
		s.temp_c = tc;
		s.humidity_pct = (float)hum;
		s.battery_pct = batt;
		s.battery_mv = mv;
		s.fields = SW_SF_TEMP | SW_SF_HUMIDITY | SW_SF_BATTERY_PCT | SW_SF_BATTERY_MV;
	} else if (len == 15) {
		/* PVVX: [0..5]=MAC LE, [6..7]=temp*100 LE, [8..9]=hum*100 LE, [10..11]=batt_mV LE, [12]=batt%, [13]=cnt, [14]=flags */
		float tc = (float)rd_le16s(data + 6) * 0.01f;
		float hum = (float)rd_le16(data + 8) * 0.01f;
		uint16_t mv = rd_le16(data + 10);
		uint8_t batt = data[12];

		if (tc < -50.0f || tc > 100.0f || hum < 0.0f || hum > 100.0f || batt > 100u)
			return 0;
		s.proto = SW_SENSOR_XIAOMI_PVVX;
		s.temp_c = tc;
		s.humidity_pct = hum;
		s.battery_mv = mv;
		s.battery_pct = batt;
		s.fields = SW_SF_TEMP | SW_SF_HUMIDITY | SW_SF_BATTERY_PCT | SW_SF_BATTERY_MV;
	} else {
		return 0;
	}

	s.valid = 1;
	*out = s;
	return 1;
}

/* ---- 5. Passive BLE TPMS (UUID 0xFBB0 / Manufacturer ID 0x00AC, 0x0100) ----------------------- */

int sw_sensor_parse_tpms(uint16_t company_id, int has_fbb0_uuid, const uint8_t *data, size_t len,
			 struct sw_ble_sensor_sample *out)
{
	if (out)
		memset(out, 0, sizeof(*out));
	if (!data || !out)
		return 0;
	if (!has_fbb0_uuid && company_id != 0x00acu && company_id != 0x0100u)
		return 0;

	/* Standard unencrypted 18-byte manufacturer frame = 2B CID + 16B payload;
	 * also accept 18B post-CID layout (2B vendor/prefix + 16B body). */
	const uint8_t *body = NULL;

	if (len == 16)
		body = data;
	else if (len == 18)
		body = data + 2;
	else
		return 0;

	/* [0..5]=sensor_addr, [6..9]=pressure_pa (int32 LE), [10..13]=temp_c*100 (int32 LE),
	 * [14]=battery %, [15]=alarm flag */
	int32_t press_pa = rd_le32s(body + 6);
	int32_t temp_c100 = rd_le32s(body + 10);
	uint8_t batt = body[14];
	uint8_t alarm = body[15];

	if (press_pa < 0 || press_pa > 1500000 || temp_c100 < -4000 || temp_c100 > 12500 || batt > 100u)
		return 0;

	struct sw_ble_sensor_sample s;

	memset(&s, 0, sizeof(s));
	s.valid = 1;
	s.proto = SW_SENSOR_TPMS;
	s.tire_kpa = (float)press_pa * 0.001f;
	s.tire_psi = s.tire_kpa * 0.14503774f;
	s.temp_c = (float)temp_c100 * 0.01f;
	s.battery_pct = batt;
	s.tpms_alarm = alarm ? 1u : 0u;
	s.fields = SW_SF_TPMS | SW_SF_TEMP | SW_SF_BATTERY_PCT;
	*out = s;
	return 1;
}

/* ---- Raw BLE AD Scanner (handles multiple 0x16 / 0xFF elements cleanly) ----------------------- */

int sw_sensor_parse_ad(const uint8_t *ad, size_t ad_len, struct sw_ble_sensor_sample *out)
{
	if (!ad || !out || ad_len == 0)
		return 0;

	memset(out, 0, sizeof(*out));
	int has_fbb0 = 0;

	/* First pass: detect 16-bit Service UUID 0xFBB0 (TPMS) */
	size_t pos = 0;

	while (pos < ad_len) {
		uint8_t elen = ad[pos++];

		if (elen == 0 || pos + elen > ad_len)
			break;
		uint8_t etype = ad[pos];
		const uint8_t *val = ad + pos + 1;
		size_t vlen = elen - 1u;

		if (etype == 0x02u || etype == 0x03u) {
			for (size_t i = 0; i + 2 <= vlen; i += 2) {
				if (rd_le16(val + i) == 0xfbb0u)
					has_fbb0 = 1;
			}
		}
		pos += elen;
	}

	/* Second pass: decode Service Data (0x16) and Manufacturer Specific Data (0xFF) */
	pos = 0;
	while (pos < ad_len) {
		uint8_t elen = ad[pos++];

		if (elen == 0 || pos + elen > ad_len)
			break;
		uint8_t etype = ad[pos];
		const uint8_t *val = ad + pos + 1;
		size_t vlen = elen - 1u;

		if (etype == 0x16u && vlen >= 2) {
			uint16_t u16 = rd_le16(val);

			if (u16 == 0xfcd2u) {
				struct sw_ble_sensor_sample tmp = { 0 };

				if (sw_sensor_parse_bthome_v2(val + 2, vlen - 2u, &tmp)) {
					*out = tmp;
					return 1;
				}
				if (tmp.encrypted_skipped)
					out->encrypted_skipped = 1;
			} else if (u16 == 0x181au) {
				if (sw_sensor_parse_xiaomi_181a(val + 2, vlen - 2u, out))
					return 1;
			} else if (u16 == 0xfbb0u) {
				if (sw_sensor_parse_tpms(0, 1, val + 2, vlen - 2u, out))
					return 1;
			}
		} else if (etype == 0xffu && vlen >= 2) {
			uint16_t cid = rd_le16(val);

			if (cid == 0x0499u) {
				if (sw_sensor_parse_ruuvi(val + 2, vlen - 2u, out))
					return 1;
			} else if (cid == 0xec88u || cid == 0x0001u) {
				if (sw_sensor_parse_govee(cid, val + 2, vlen - 2u, out))
					return 1;
			} else if (cid == 0x00acu || cid == 0x0100u || has_fbb0) {
				if (sw_sensor_parse_tpms(cid, has_fbb0, val + 2, vlen - 2u, out))
					return 1;
			}
		}
		pos += elen;
	}
	return 0;
}

int sw_sensor_parse_adv_fields(const struct sw_ble_adv *a, struct sw_ble_sensor_sample *out)
{
	if (!a || !out)
		return 0;

	memset(out, 0, sizeof(*out));
	int has_fbb0 = 0;
	int n_u16 = a->n_uuid16 < 0 ? 0 : (a->n_uuid16 > SW_MAX_UUID16 ? SW_MAX_UUID16 : a->n_uuid16);

	for (int i = 0; i < n_u16; i++) {
		if (a->uuid16[i] == 0xfbb0u)
			has_fbb0 = 1;
	}
	if (a->has_svc_data16 && a->svc_data_len > 0) {
		size_t svc_len = (size_t)a->svc_data_len;

		if (svc_len > sizeof(a->svc_data))
			svc_len = sizeof(a->svc_data);
		if (a->svc_data_uuid16 == 0xfcd2u) {
			struct sw_ble_sensor_sample tmp = { 0 };

			if (sw_sensor_parse_bthome_v2(a->svc_data, svc_len, &tmp)) {
				*out = tmp;
				return 1;
			}
			if (tmp.encrypted_skipped)
				out->encrypted_skipped = 1;
		} else if (a->svc_data_uuid16 == 0x181au) {
			if (sw_sensor_parse_xiaomi_181a(a->svc_data, svc_len, out))
				return 1;
		} else if (a->svc_data_uuid16 == 0xfbb0u) {
			if (sw_sensor_parse_tpms(0, 1, a->svc_data, svc_len, out))
				return 1;
		}
	}
	if (a->has_company && a->mfg_len > 0) {
		size_t mfg_len = (size_t)a->mfg_len;

		if (mfg_len > sizeof(a->mfg_data))
			mfg_len = sizeof(a->mfg_data);
		if (a->company_id == 0x0499u) {
			if (sw_sensor_parse_ruuvi(a->mfg_data, mfg_len, out))
				return 1;
		} else if (a->company_id == 0xec88u || a->company_id == 0x0001u) {
			if (sw_sensor_parse_govee(a->company_id, a->mfg_data, mfg_len, out))
				return 1;
		} else if (a->company_id == 0x00acu || a->company_id == 0x0100u || has_fbb0) {
			if (sw_sensor_parse_tpms(a->company_id, has_fbb0, a->mfg_data, mfg_len, out))
				return 1;
		}
	}
	return 0;
}

/* ---- Bounded Sensor Table & Sparkline History ------------------------------------------------- */

static struct sw_sensor_entry *find_or_alloc_sensor_locked(struct sw_sensors *st, const uint8_t mac[6],
							   uint64_t now_ms)
{
	int free_i = -1;
	int oldest_i = 0;
	uint64_t oldest_ts = ~0ull;

	for (int i = 0; i < SW_MAX_SENSORS; i++) {
		struct sw_sensor_entry *e = &st->entries[i];

		if (!e->used) {
			if (free_i < 0)
				free_i = i;
			continue;
		}
		if (memcmp(e->mac, mac, 6) == 0)
			return e;
		if (e->last_seen_ms < oldest_ts) {
			oldest_ts = e->last_seen_ms;
			oldest_i = i;
		}
	}

	int idx = free_i >= 0 ? free_i : oldest_i;
	struct sw_sensor_entry *e = &st->entries[idx];

	if (e->used)
		st->evicted_sensors++;
	memset(e, 0, sizeof(*e));
	e->used = 1;
	memcpy(e->mac, mac, 6);
	e->first_seen_ms = now_ms;
	e->last_seen_ms = now_ms;
	e->rssi_last = -128;
	e->rssi_max = -128;
	return e;
}

static int extract_metric_for_field(const struct sw_ble_sensor_sample *sm, uint32_t field, float *out_val)
{
	if (!(sm->fields & field))
		return 0;
	switch (field) {
	case SW_SF_TPMS: *out_val = sm->tire_kpa; return 1;
	case SW_SF_TEMP: *out_val = sm->temp_c; return 1;
	case SW_SF_CO2: *out_val = (float)sm->co2_ppm; return 1;
	case SW_SF_PM25: *out_val = (float)sm->pm25_ugm3; return 1;
	case SW_SF_HUMIDITY: *out_val = sm->humidity_pct; return 1;
	case SW_SF_ILLUMINANCE: *out_val = sm->illuminance_lx; return 1;
	case SW_SF_BATTERY_PCT: *out_val = (float)sm->battery_pct; return 1;
	default: return 0;
	}
}

static void sensor_push_sparkline(struct sw_sensor_entry *se, const struct sw_ble_sensor_sample *sm)
{
	static const struct {
		uint32_t field;
		uint8_t rank;
		const char *unit;
	} prio[] = {
		{ SW_SF_TPMS,        7, "kPa"   },
		{ SW_SF_TEMP,        6, "C"     },
		{ SW_SF_CO2,         5, "ppm"   },
		{ SW_SF_PM25,        4, "ug/m3" },
		{ SW_SF_HUMIDITY,    3, "%"     },
		{ SW_SF_ILLUMINANCE, 2, "lx"    },
		{ SW_SF_BATTERY_PCT, 1, "%"     },
	};

	/* Pick highest-priority metric carried by this packet */
	uint32_t cand_field = 0;
	uint8_t cand_rank = 0;
	const char *cand_unit = NULL;

	for (size_t i = 0; i < sizeof(prio) / sizeof(prio[0]); i++) {
		if (sm->fields & prio[i].field) {
			cand_field = prio[i].field;
			cand_rank = prio[i].rank;
			cand_unit = prio[i].unit;
			break;
		}
	}
	if (cand_field == 0)
		return;

	float val = 0.0f;

	if (se->hist_field == 0 || cand_rank > se->hist_rank) {
		/* Initialize or promote ONCE to a higher-priority metric */
		se->hist_field = cand_field;
		se->hist_rank = cand_rank;
		snprintf(se->hist_unit, sizeof(se->hist_unit), "%s", cand_unit);
		se->hist_head = 0;
		se->hist_count = 0;
		extract_metric_for_field(sm, se->hist_field, &val);
	} else if (extract_metric_for_field(sm, se->hist_field, &val)) {
		/* Continue recording our established primary metric */
	} else {
		/* Secondary-only packet (e.g. battery/humidity on a temp sensor): preserve sparkline */
		return;
	}

	se->hist_vals[se->hist_head] = val;
	se->hist_head = (uint8_t)((se->hist_head + 1u) % SW_SENSOR_HIST_LEN);
	if (se->hist_count < SW_SENSOR_HIST_LEN)
		se->hist_count++;
}

void sw_sensors_init_locked(struct sw_engine *e)
{
	if (!e)
		return;
	memset(&e->sensors, 0, sizeof(e->sensors));
	e->sensors.stale_ms = SW_SENSOR_DEFAULT_STALE_MS;
}

void sw_sensors_clear_locked(struct sw_engine *e)
{
	if (!e)
		return;
	uint64_t stale = e->sensors.stale_ms ? e->sensors.stale_ms : SW_SENSOR_DEFAULT_STALE_MS;

	memset(&e->sensors, 0, sizeof(e->sensors));
	e->sensors.stale_ms = stale;
}

void sw_sensors_set_stale_ms(struct sw_engine *e, uint64_t stale_ms)
{
	if (!e)
		return;
	pthread_mutex_lock(&e->lock);
	e->sensors.stale_ms = stale_ms ? stale_ms : SW_SENSOR_DEFAULT_STALE_MS;
	pthread_mutex_unlock(&e->lock);
}

void sw_sensors_tick_locked(struct sw_engine *e, uint64_t now_ms)
{
	if (!e)
		return;
	struct sw_sensors *st = &e->sensors;
	uint64_t stale = st->stale_ms ? st->stale_ms : SW_SENSOR_DEFAULT_STALE_MS;

	for (int i = 0; i < SW_MAX_SENSORS; i++) {
		struct sw_sensor_entry *se = &st->entries[i];

		if (se->used && now_ms > se->last_seen_ms && (now_ms - se->last_seen_ms) >= stale) {
			se->used = 0;
			st->evicted_sensors++;
		}
	}
}

void sw_sensors_on_ble_locked(struct sw_engine *e, const struct sw_ble_adv *a)
{
	if (!e || !a)
		return;

	struct sw_ble_sensor_sample sm;

	if (a->sensor.valid || a->sensor.encrypted_skipped) {
		sm = a->sensor;
	} else {
		sw_sensor_parse_adv_fields(a, &sm);
	}

	if (sm.encrypted_skipped && !sm.valid) {
		e->sensors.encrypted_skipped++;
		return;
	}
	if (!sm.valid)
		return;

	struct sw_sensors *st = &e->sensors;
	struct sw_sensor_entry *se = find_or_alloc_sensor_locked(st, a->mac, a->ts_ms);

	se->last_seen_ms = a->ts_ms;
	se->proto = sm.proto;
	se->channel = a->channel;
	se->readings++;
	st->total_readings++;

	if (a->name[0])
		snprintf(se->name, sizeof(se->name), "%s", a->name);
	if (a->rssi_dbm != -128) {
		se->rssi_last = a->rssi_dbm;
		if (se->rssi_max == -128 || a->rssi_dbm > se->rssi_max)
			se->rssi_max = a->rssi_dbm;
	}

	/* Merge decoded fields so multi-packet BTHome sensors retain recent measurements */
	se->fields |= sm.fields;
	if (sm.fields & SW_SF_TEMP) se->temp_c = sm.temp_c;
	if (sm.fields & SW_SF_HUMIDITY) se->humidity_pct = sm.humidity_pct;
	if (sm.fields & SW_SF_PRESSURE) se->pressure_hpa = sm.pressure_hpa;
	if (sm.fields & SW_SF_BATTERY_PCT) se->battery_pct = sm.battery_pct;
	if (sm.fields & SW_SF_BATTERY_MV) se->battery_mv = sm.battery_mv;
	if (sm.fields & SW_SF_ILLUMINANCE) se->illuminance_lx = sm.illuminance_lx;
	if (sm.fields & SW_SF_PM25) se->pm25_ugm3 = sm.pm25_ugm3;
	if (sm.fields & SW_SF_CO2) se->co2_ppm = sm.co2_ppm;
	if (sm.fields & SW_SF_MOTION) se->motion = sm.motion;
	if (sm.fields & SW_SF_WINDOW) se->window_open = sm.window_open;
	if (sm.fields & SW_SF_ACCEL) {
		se->accel_x_mg = sm.accel_x_mg;
		se->accel_y_mg = sm.accel_y_mg;
		se->accel_z_mg = sm.accel_z_mg;
	}
	if (sm.fields & SW_SF_TX_POWER) se->tx_power_dbm = sm.tx_power_dbm;
	if (sm.fields & SW_SF_MOVEMENT) se->movement_cnt = sm.movement_cnt;
	if (sm.fields & SW_SF_TPMS) {
		se->tire_kpa = sm.tire_kpa;
		se->tire_psi = sm.tire_psi;
		se->tpms_alarm = sm.tpms_alarm;
	}

	sensor_push_sparkline(se, &sm);
}

void sw_sensors_summary_locked(const struct sw_engine *e, struct sw_sensors_summary *out)
{
	memset(out, 0, sizeof(*out));
	if (!e)
		return;
	const struct sw_sensors *st = &e->sensors;

	out->total_readings = st->total_readings;
	out->encrypted_skipped = st->encrypted_skipped;
	out->evicted_sensors = st->evicted_sensors;

	for (int i = 0; i < SW_MAX_SENSORS; i++) {
		const struct sw_sensor_entry *se = &st->entries[i];

		if (!se->used)
			continue;
		out->active_sensors++;
		switch ((enum sw_sensor_proto)se->proto) {
		case SW_SENSOR_BTHOME_V2: out->bthome_v2++; break;
		case SW_SENSOR_RUUVI_V2:
		case SW_SENSOR_RUUVI_V1: out->ruuvi++; break;
		case SW_SENSOR_GOVEE: out->govee++; break;
		case SW_SENSOR_XIAOMI_ATC:
		case SW_SENSOR_XIAOMI_PVVX: out->xiaomi++; break;
		case SW_SENSOR_TPMS: out->tpms++; break;
		default: break;
		}
	}
}

/* ---- Rollback-Safe JSON Serializer (GET /api/sensors) ----------------------------------------- */

static int sb_try_commit_sensor(struct sw_sb *sb, size_t mark, size_t tail_reserve, int *any_trunc)
{
	if (sb->truncated || sb->len + tail_reserve >= sb->cap) {
		sb->len = mark;
		if (sb->cap > 0 && mark < sb->cap)
			sb->buf[mark] = '\0';
		sb->truncated = 0;
		*any_trunc = 1;
		return 0;
	}
	return 1;
}

void sw_json_sensors_at(struct sw_engine *e, struct sw_sb *sb, uint64_t now_ms)
{
	pthread_mutex_lock(&e->lock);
	sw_sensors_tick_locked(e, now_ms);

	const struct sw_sensors *st = &e->sensors;
	struct sw_sensors_summary sum;

	sw_sensors_summary_locked(e, &sum);
	int bc = atomic_load(&e->ble_connected);
	int any_trunc = 0;

	sw_sb_printf(sb,
		     "{\"passive_only\":true,\"ble_connected\":%s,\"stale_timeout_s\":%llu,"
		     "\"summary\":{\"active_sensors\":%d,\"total_readings\":%llu,"
		     "\"encrypted_skipped\":%llu,\"evicted_sensors\":%llu,"
		     "\"by_protocol\":{\"bthome_v2\":%d,\"ruuvi\":%d,\"govee\":%d,\"xiaomi\":%d,\"tpms\":%d}},"
		     "\"sensors\":[",
		     bc ? "true" : "false",
		     (unsigned long long)(st->stale_ms / 1000ull),
		     sum.active_sensors,
		     (unsigned long long)sum.total_readings,
		     (unsigned long long)sum.encrypted_skipped,
		     (unsigned long long)sum.evicted_sensors,
		     sum.bthome_v2, sum.ruuvi, sum.govee, sum.xiaomi, sum.tpms);

	/* Sort active sensors by most recently seen descending */
	uint16_t idxs[SW_MAX_SENSORS];
	int n = 0;

	for (int i = 0; i < SW_MAX_SENSORS; i++) {
		if (st->entries[i].used)
			idxs[n++] = (uint16_t)i;
	}
	for (int i = 1; i < n; i++) {
		uint16_t key = idxs[i];
		uint64_t kts = st->entries[key].last_seen_ms;
		int j = i - 1;

		while (j >= 0 && st->entries[idxs[j]].last_seen_ms < kts) {
			idxs[j + 1] = idxs[j];
			j--;
		}
		idxs[j + 1] = key;
	}

	for (int k = 0; k < n; k++) {
		size_t mark = sb->len;
		const struct sw_sensor_entry *se = &st->entries[idxs[k]];
		char mac[18];

		sw_mac_str(se->mac, mac);
		double age_s = now_ms >= se->last_seen_ms ? (double)(now_ms - se->last_seen_ms) / 1000.0 : 0.0;

		if (k > 0)
			sw_sb_puts(sb, ",");
		sw_sb_printf(sb, "{\"mac\":\"%s\",\"name\":", mac);
		sw_sb_put_json_str(sb, se->name);
		sw_sb_printf(sb,
			     ",\"protocol\":\"%s\",\"proto_id\":\"%s\","
			     "\"rssi\":%d,\"rssi_max\":%d,\"channel\":%u,"
			     "\"readings\":%llu,\"age_s\":%.1f",
			     sw_sensor_proto_name((enum sw_sensor_proto)se->proto),
			     sw_sensor_proto_id((enum sw_sensor_proto)se->proto),
			     (int)se->rssi_last, (int)se->rssi_max, se->channel,
			     (unsigned long long)se->readings, age_s);

		if (se->fields & SW_SF_TEMP)
			sw_sb_printf(sb, ",\"temp_c\":%.2f", (double)se->temp_c);
		if (se->fields & SW_SF_HUMIDITY)
			sw_sb_printf(sb, ",\"humidity_pct\":%.2f", (double)se->humidity_pct);
		if (se->fields & SW_SF_PRESSURE)
			sw_sb_printf(sb, ",\"pressure_hpa\":%.2f", (double)se->pressure_hpa);
		if (se->fields & SW_SF_BATTERY_PCT)
			sw_sb_printf(sb, ",\"battery_pct\":%u", (unsigned)se->battery_pct);
		if (se->fields & SW_SF_BATTERY_MV)
			sw_sb_printf(sb, ",\"battery_mv\":%u", (unsigned)se->battery_mv);
		if (se->fields & SW_SF_ILLUMINANCE)
			sw_sb_printf(sb, ",\"illuminance_lx\":%.2f", (double)se->illuminance_lx);
		if (se->fields & SW_SF_PM25)
			sw_sb_printf(sb, ",\"pm25_ugm3\":%u", (unsigned)se->pm25_ugm3);
		if (se->fields & SW_SF_CO2)
			sw_sb_printf(sb, ",\"co2_ppm\":%u", (unsigned)se->co2_ppm);
		if (se->fields & SW_SF_MOTION)
			sw_sb_printf(sb, ",\"motion\":%s", se->motion ? "true" : "false");
		if (se->fields & SW_SF_WINDOW)
			sw_sb_printf(sb, ",\"window_open\":%s", se->window_open ? "true" : "false");
		if (se->fields & SW_SF_ACCEL)
			sw_sb_printf(sb, ",\"accel_mg\":[%d,%d,%d]",
				     (int)se->accel_x_mg, (int)se->accel_y_mg, (int)se->accel_z_mg);
		if (se->fields & SW_SF_TX_POWER)
			sw_sb_printf(sb, ",\"tx_power_dbm\":%d", (int)se->tx_power_dbm);
		if (se->fields & SW_SF_MOVEMENT)
			sw_sb_printf(sb, ",\"movement_cnt\":%u", (unsigned)se->movement_cnt);
		if (se->fields & SW_SF_TPMS)
			sw_sb_printf(sb, ",\"tire_kpa\":%.1f,\"tire_psi\":%.1f,\"tpms_alarm\":%s",
				     (double)se->tire_kpa, (double)se->tire_psi,
				     se->tpms_alarm ? "true" : "false");

		sw_sb_puts(sb, ",\"sparkline_unit\":");
		sw_sb_put_json_str(sb, se->hist_unit);
		sw_sb_puts(sb, ",\"history\":[");
		int start = (se->hist_head - se->hist_count + SW_SENSOR_HIST_LEN) % SW_SENSOR_HIST_LEN;

		for (int h = 0; h < se->hist_count; h++) {
			int idx = (start + h) % SW_SENSOR_HIST_LEN;

			if (h > 0)
				sw_sb_puts(sb, ",");
			sw_sb_printf(sb, "%.2f", (double)se->hist_vals[idx]);
		}
		sw_sb_puts(sb, "]}");

		if (!sb_try_commit_sensor(sb, mark, 48u, &any_trunc))
			break;
	}
	sw_sb_printf(sb, "],\"truncated\":%s}", any_trunc ? "true" : "false");
	if (any_trunc)
		sb->truncated = 1;
	pthread_mutex_unlock(&e->lock);
}

void sw_json_sensors(struct sw_engine *e, struct sw_sb *sb)
{
	sw_json_sensors_at(e, sb, sw_now_ms());
}
