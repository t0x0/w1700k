// SPDX-License-Identifier: MIT
/*
 * CC2500 & 2.4 GHz GFSK RC Protocol Extensions + Unified rc_proto_ops Dispatch (T2-07).
 *
 * Implements Graupner HoTT (115.2k), Futaba S-FHSS (125k), Futaba T-FHSS (250k),
 * and Jeti Duplex EX (250k) using only TWO decimation passes on the shared worker
 * scratch buffer (4x -> 2.0 Msps for HoTT/S-FHSS; 2x -> 4.0 Msps for T-FHSS/Jeti EX).
 */
#include "rc_cc2500_ext.h"
#include "rc_spektrum.h"

#include <math.h>
#include <string.h>

#define EXT_FS_IN_HZ         8000000.0
#define EXT_TWO_PI           6.28318530717958647692
#define EXT_250K_MIN_ACT     6400	/* ~800 us @ 8 Msps (250k 24B+6B frame = 960 us) */
#define EXT_125K_MIN_ACT     11000	/* ~1.375 ms @ 8 Msps (125k 20B+6B = 1.66 ms) */

static inline float clampf(float v, float lo, float hi)
{
	if (v < lo)
		return lo;
	if (v > hi)
		return hi;
	return v;
}

static inline uint16_t rd_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint32_t rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline float fast_atan2f(float y, float x)
{
	const float pi = 3.14159265f;
	const float pi2 = 1.57079633f;
	float ax = fabsf(x), ay = fabsf(y);

	if (ax < 1e-20f && ay < 1e-20f)
		return 0.0f;
	float a = (ax < ay) ? (ax / ay) : (ay / ax);
	float s = a * a;
	float r = ((-0.0464964749f * s + 0.15931422f) * s - 0.327622764f) * s * a + a;

	if (ay > ax)
		r = pi2 - r;
	if (x < 0.0f)
		r = pi - r;
	return y < 0.0f ? -r : r;
}

static inline float interp_f(const float *arr, int n, float pos)
{
	int i = (int)pos;

	if (i < 0)
		return arr[0];
	if (i + 1 >= n)
		return arr[n - 1];
	float frac = pos - (float)i;

	return arr[i] + frac * (arr[i + 1] - arr[i]);
}

static inline uint8_t pack_byte(const uint8_t *bits, int pos, int inv)
{
	uint8_t v = 0;

	for (int b = 0; b < 8; b++)
		v = (uint8_t)((v << 1) | ((bits[pos + b] ^ (uint8_t)inv) & 1u));
	return v;
}

static void unpack_12bit_pair(const uint8_t *p, uint16_t *c0, uint16_t *c1)
{
	*c0 = (uint16_t)((uint16_t)p[0] | ((uint16_t)(p[1] & 0x0Fu) << 8));
	*c1 = (uint16_t)(((uint16_t)(p[1] >> 4)) | ((uint16_t)p[2] << 4));
}

static void apply_aetr_sticks(struct esb_rc_frame *out)
{
	if ((out->ch_mask & 0x0Fu) != 0x0Fu)
		return;
	out->has_sticks = 1;
	out->roll = clampf(((float)out->channels_us[0] - 1500.0f) / 500.0f, -1.0f, 1.0f);
	out->pitch = clampf(((float)out->channels_us[1] - 1500.0f) / 500.0f, -1.0f, 1.0f);
	out->throttle = clampf(((float)out->channels_us[2] - 1000.0f) / 1000.0f, 0.0f, 1.0f);
	out->yaw = clampf(((float)out->channels_us[3] - 1500.0f) / 500.0f, -1.0f, 1.0f);
}

/* ---- Jeti Duplex EX CRC-8 (poly 0x07, init 0x00, MSB-first) ----------------------------------- */

uint8_t rc_jeti_ex_crc8(const uint8_t *data, int len)
{
	uint8_t crc = 0;

	if (!data || len <= 0)
		return 0;
	for (int i = 0; i < len; i++) {
		crc ^= data[i];
		for (int b = 0; b < 8; b++) {
			if (crc & 0x80u)
				crc = (uint8_t)((crc << 1) ^ 0x07u);
			else
				crc = (uint8_t)(crc << 1);
		}
	}
	return crc;
}

/* ---- 1. Graupner HoTT parser (24-byte payload) ------------------------------------------------ */

int rc_parse_hott(const uint8_t *b, int len, struct esb_rc_frame *out)
{
	if (!b || !out || len != 24)
		return 0;
	uint8_t ptype = b[0];
	uint32_t tx_id = rd_be32(b + 1);

	if (tx_id == 0u || tx_id == 0xFFFFFFFFu)
		return 0;

	if (ptype == 0x80u || ptype == 0x81u) {
		/* Control sticks: 0x80 = CH1..CH8 (12 bytes @ b[5..16]), 0x81 = CH9..CH12 (@ b[5..10]). */
		int n_ch = (ptype == 0x80u) ? 8 : 4;
		int base = (ptype == 0x80u) ? 0 : 8;
		struct esb_rc_frame tmp;

		memset(&tmp, 0, sizeof(tmp));
		tmp.proto = ESB_RC_HOTT;
		tmp.is_telemetry = 0;
		tmp.has_tx_id = 1;
		tmp.tx_id = tx_id;
		tmp.tx_id_bytes = 4;

		for (int i = 0; i < n_ch; i += 2) {
			uint16_t v0 = 0, v1 = 0;

			unpack_12bit_pair(b + 5 + (i / 2) * 3, &v0, &v1);
			if (v0 < 800u || v0 > 2200u || v1 < 800u || v1 > 2200u)
				return 0;
			tmp.channels_us[base + i] = v0;
			tmp.channels_us[base + i + 1] = v1;
			tmp.ch_mask |= (uint16_t)((1u << (base + i)) | (1u << (base + i + 1)));
		}
		tmp.num_channels = (uint8_t)(base + n_ch);
		apply_aetr_sticks(&tmp);
		*out = tmp;
		return 1;
	}

	struct esb_rc_frame tmp;

	memset(&tmp, 0, sizeof(tmp));
	tmp.proto = ESB_RC_HOTT;
	tmp.is_telemetry = 1;
	tmp.has_tx_id = 1;
	tmp.tx_id = tx_id;
	tmp.tx_id_bytes = 4;

	if (ptype == 0x7Fu) {
		/* HoTT RX telemetry: b[5]=rx_v (0.1V), b[6]=temp (C+20), b[7]=lq (0..100), b[8]=rssi (-dBm). */
		uint8_t rxv = b[5];
		uint8_t temp_raw = b[6];
		uint8_t lq = b[7];
		uint8_t rssi_mag = b[8];

		if (rxv < 20u || rxv > 120u || lq > 100u || rssi_mag > 130u)
			return 0;
		tmp.has_int_vbat = 1;
		tmp.int_vbat_mv = (uint16_t)(rxv * 100u);
		tmp.has_vbat = 1;
		tmp.vbat_mv = tmp.int_vbat_mv;
		tmp.has_temp = 1;
		tmp.temp_c = (float)((int)temp_raw - 20);
		tmp.has_lqi = 1;
		tmp.rx_lqi = lq;
		if (rssi_mag > 0u) {
			tmp.has_tlm_rssi = 1;
			tmp.tlm_rssi = (int16_t)(-(int)rssi_mag);
		}
		*out = tmp;
		return 1;
	}

	if (ptype == 0x8Du || ptype == 0x8Eu) {
		/* HoTT GAM/EAM telemetry: vbat (0.1V), curr (0.1A), alt (m + 500), vario (0.01 m/s), temp (C+20), rpm (x10), lq. */
		uint16_t v01 = rd_be16(b + 5);
		uint16_t c01 = rd_be16(b + 7);
		uint16_t alt_raw = rd_be16(b + 9);
		int16_t var_raw = (int16_t)rd_be16(b + 11);
		uint8_t temp_raw = b[13];
		uint16_t rpm10 = rd_be16(b + 14);
		uint8_t lq = b[16];

		if (v01 < 10u || v01 > 600u || c01 > 3000u || alt_raw > 15500u || lq > 100u)
			return 0;
		tmp.has_vbat = 1;
		tmp.vbat_mv = (uint16_t)(v01 * 100u);
		tmp.has_curr = 1;
		tmp.curr_a = (float)c01 * 0.1f;
		tmp.has_alt = 1;
		tmp.alt_m = (float)((int)alt_raw - 500);
		tmp.has_vario = 1;
		tmp.vario_mps = (float)var_raw * 0.01f;
		tmp.has_temp = 1;
		tmp.temp_c = (float)((int)temp_raw - 20);
		if (rpm10 > 0u) {
			tmp.has_rpm = 1;
			tmp.rpm = (uint32_t)rpm10 * 10u;
		}
		tmp.has_lqi = 1;
		tmp.rx_lqi = lq;
		*out = tmp;
		return 1;
	}

	if (ptype == 0x89u) {
		/* HoTT GPS telemetry: lat_1e7 (BE32), lon_1e7 (BE32), alt (m + 500), speed (0.1 m/s), lq. */
		double lat = (double)(int32_t)rd_be32(b + 5) * 1e-7;
		double lon = (double)(int32_t)rd_be32(b + 9) * 1e-7;
		uint16_t alt_raw = rd_be16(b + 13);
		uint16_t spd01 = rd_be16(b + 15);
		uint8_t lq = b[17];

		if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0 ||
		    (fabs(lat) < 1e-6 && fabs(lon) < 1e-6) || alt_raw > 15500u || spd01 > 2000u || lq > 100u)
			return 0;
		tmp.has_gps = 1;
		tmp.has_gps_lat = 1;
		tmp.has_gps_lon = 1;
		tmp.gps_lat = lat;
		tmp.gps_lon = lon;
		tmp.has_gps_alt = 1;
		tmp.gps_alt_m = (float)((int)alt_raw - 500);
		tmp.has_gps_speed = 1;
		tmp.gps_speed_mps = (float)spd01 * 0.1f;
		tmp.has_lqi = 1;
		tmp.rx_lqi = lq;
		*out = tmp;
		return 1;
	}

	return 0;
}

/* ---- 2. Futaba S-FHSS parser (20-byte payload) ------------------------------------------------ */

int rc_parse_sfhss(const uint8_t *b, int len, struct esb_rc_frame *out)
{
	if (!b || !out || len != 20)
		return 0;
	if (b[0] != 0x55u && b[0] != 0x56u)
		return 0;
	uint16_t tx_id = rd_be16(b + 1);

	if (tx_id == 0u || tx_id == 0xFFFFu)
		return 0;

	int n_ch = (b[0] == 0x55u) ? 8 : 4;
	int base = (b[0] == 0x55u) ? 0 : 8;
	struct esb_rc_frame tmp;

	memset(&tmp, 0, sizeof(tmp));
	tmp.proto = ESB_RC_SFHSS;
	tmp.is_telemetry = 0;
	tmp.has_tx_id = 1;
	tmp.tx_id = tx_id;
	tmp.tx_id_bytes = 2;

	for (int i = 0; i < n_ch; i += 2) {
		uint16_t v0 = 0, v1 = 0;

		unpack_12bit_pair(b + 4 + (i / 2) * 3, &v0, &v1);
		if (v0 < 800u || v0 > 2200u || v1 < 800u || v1 > 2200u)
			return 0;
		tmp.channels_us[base + i] = v0;
		tmp.channels_us[base + i + 1] = v1;
		tmp.ch_mask |= (uint16_t)((1u << (base + i)) | (1u << (base + i + 1)));
	}
	tmp.num_channels = (uint8_t)(base + n_ch);
	apply_aetr_sticks(&tmp);
	*out = tmp;
	return 1;
}

/* ---- 3. Futaba T-FHSS parser (24-byte payload) ------------------------------------------------ */

int rc_parse_tfhss(const uint8_t *b, int len, struct esb_rc_frame *out)
{
	if (!b || !out || len != 24)
		return 0;
	uint8_t ptype = b[0];
	uint32_t tx_id = rd_be32(b + 1);

	if (tx_id == 0u || tx_id == 0xFFFFFFFFu)
		return 0;

	if (ptype == 0x0Fu) {
		/* 12-ch 12-bit packed sticks (18 bytes @ b[5..22]). */
		struct esb_rc_frame tmp;

		memset(&tmp, 0, sizeof(tmp));
		tmp.proto = ESB_RC_TFHSS;
		tmp.is_telemetry = 0;
		tmp.has_tx_id = 1;
		tmp.tx_id = tx_id;
		tmp.tx_id_bytes = 4;

		for (int i = 0; i < 12; i += 2) {
			uint16_t v0 = 0, v1 = 0;

			unpack_12bit_pair(b + 5 + (i / 2) * 3, &v0, &v1);
			if (i < 4) {
				if (v0 < 800u || v0 > 2200u || v1 < 800u || v1 > 2200u)
					return 0;
			} else {
				if ((v0 != 0u && (v0 < 750u || v0 > 2250u)) ||
				    (v1 != 0u && (v1 < 750u || v1 > 2250u)))
					return 0;
			}
			tmp.channels_us[i] = v0;
			tmp.channels_us[i + 1] = v1;
			tmp.ch_mask |= (uint16_t)((1u << i) | (1u << (i + 1)));
		}
		tmp.num_channels = 12;
		apply_aetr_sticks(&tmp);
		*out = tmp;
		return 1;
	}

	if (ptype == 0x1Fu) {
		/* T-FHSS S.BUS2 telemetry downlink:
		 * b[5..6]=rx_v (0.01V), b[7..8]=ext_v (0.01V), b[9..10]=curr (0.1A),
		 * b[11..12]=alt (0.1m signed), b[13..14]=vario (0.1m/s signed),
		 * b[15..16]=temp (0.1C signed), b[17..18]=rpm, b[19]=lq (0..100). */
		uint16_t rxv = rd_be16(b + 5);
		uint16_t extv = rd_be16(b + 7);
		uint16_t curr = rd_be16(b + 9);
		int16_t alt = (int16_t)rd_be16(b + 11);
		int16_t vario = (int16_t)rd_be16(b + 13);
		int16_t temp = (int16_t)rd_be16(b + 15);
		uint16_t rpm = rd_be16(b + 17);
		uint8_t lq = b[19];

		if (rxv < 200u || rxv > 1200u || extv > 6000u || curr > 3500u ||
		    alt < -5000 || alt > 30000 || temp < -400 || temp > 1500 || lq > 100u)
			return 0;

		struct esb_rc_frame tmp;

		memset(&tmp, 0, sizeof(tmp));
		tmp.proto = ESB_RC_TFHSS;
		tmp.is_telemetry = 1;
		tmp.has_tx_id = 1;
		tmp.tx_id = tx_id;
		tmp.tx_id_bytes = 4;
		tmp.has_int_vbat = 1;
		tmp.int_vbat_mv = (uint16_t)(rxv * 10u);
		tmp.has_vbat = 1;
		tmp.vbat_mv = extv >= 100u ? (uint16_t)(extv * 10u) : tmp.int_vbat_mv;
		if (curr > 0u) {
			tmp.has_curr = 1;
			tmp.curr_a = (float)curr * 0.1f;
		}
		tmp.has_alt = 1;
		tmp.alt_m = (float)alt * 0.1f;
		tmp.has_vario = 1;
		tmp.vario_mps = (float)vario * 0.1f;
		tmp.has_temp = 1;
		tmp.temp_c = (float)temp * 0.1f;
		if (rpm > 0u) {
			tmp.has_rpm = 1;
			tmp.rpm = rpm;
		}
		tmp.has_lqi = 1;
		tmp.rx_lqi = lq;
		*out = tmp;
		return 1;
	}

	return 0;
}

/* ---- 4. Jeti Duplex EX parser (variable length 12..34 bytes) ---------------------------------- */

static double jeti_scale(int32_t val, int dec_pts)
{
	static const double div_tab[4] = { 1.0, 10.0, 100.0, 1000.0 };

	return (double)val / div_tab[dec_pts & 3];
}

int rc_parse_jeti_ex(const uint8_t *b, int len, struct esb_rc_frame *out)
{
	if (!b || !out || len < 12 || len > 34)
		return 0;

	if (b[0] == 0x3Eu) {
		/* Jeti control sticks: b[1]=n_ch (6..16 even), b[2..5]=tx_id, 12-bit packed channels. */
		int n_ch = (int)b[1];

		if (n_ch < 6 || n_ch > 16 || (n_ch & 1))
			return 0;
		if (len < 6 + (n_ch / 2) * 3)
			return 0;
		uint32_t tx_id = rd_be32(b + 2);

		if (tx_id == 0u || tx_id == 0xFFFFFFFFu)
			return 0;

		struct esb_rc_frame tmp;

		memset(&tmp, 0, sizeof(tmp));
		tmp.proto = ESB_RC_JETI_EX;
		tmp.is_telemetry = 0;
		tmp.has_tx_id = 1;
		tmp.tx_id = tx_id;
		tmp.tx_id_bytes = 4;

		for (int i = 0; i < n_ch; i += 2) {
			uint16_t v0 = 0, v1 = 0;

			unpack_12bit_pair(b + 6 + (i / 2) * 3, &v0, &v1);
			if (v0 < 800u || v0 > 2200u || v1 < 800u || v1 > 2200u)
				return 0;
			tmp.channels_us[i] = v0;
			tmp.channels_us[i + 1] = v1;
			tmp.ch_mask |= (uint16_t)((1u << i) | (1u << (i + 1)));
		}
		tmp.num_channels = (uint8_t)n_ch;
		apply_aetr_sticks(&tmp);
		*out = tmp;
		return 1;
	}

	if (b[0] != 0x7Eu && b[0] != 0x9Fu)
		return 0;

	/* Authentic Jeti EX Telemetry block:
	 * b[1]: bits 7..6 = type (1 = data), bits 5..0 = ex_len (bytes from b[1]..b[ex_len], inclusive of CRC-8)
	 * b[2..5]: 4-byte manufacturer/device serial (tx_id)
	 * b[6]: reserved (0x00)
	 * b[7..ex_len-1]: typed EX TLV sensor records
	 * b[ex_len]: Jeti EX CRC-8 (poly 0x07) over b[1..ex_len-1] */
	uint8_t ex_type = (uint8_t)(b[1] >> 6);
	int ex_len = (int)(b[1] & 0x3Fu);

	if (ex_type != 1u || ex_len < 9 || ex_len >= len)
		return 0;
	if (b[6] != 0x00u)
		return 0;
	if (rc_jeti_ex_crc8(b + 1, ex_len - 1) != b[ex_len])
		return 0;

	uint32_t tx_id = rd_be32(b + 2);

	if (tx_id == 0u || tx_id == 0xFFFFFFFFu)
		return 0;

	struct esb_rc_frame tmp;

	memset(&tmp, 0, sizeof(tmp));
	tmp.proto = ESB_RC_JETI_EX;
	tmp.is_telemetry = 1;
	tmp.has_tx_id = 1;
	tmp.tx_id = tx_id;
	tmp.tx_id_bytes = 4;

	int pos = 7;
	int valid_vals = 0;

	while (pos < ex_len) {
		uint8_t tag = b[pos++];
		uint8_t sid = (uint8_t)(tag >> 4);
		uint8_t dtype = (uint8_t)(tag & 0x0Fu);

		if (sid == 0u) {
			if (pos >= ex_len)
				return 0;
			sid = b[pos++];
		}

		double val = 0.0;
		int is_gps = 0;
		int gps_is_lon = 0;

		if (dtype == 0u) { /* int6_t: 1 byte (bit7=sign, bits6..5=dec, bits4..0=mag) */
			if (pos + 1 > ex_len)
				return 0;
			uint8_t v = b[pos++];
			int32_t mag = (int32_t)(v & 0x1Fu);

			if (v & 0x80u)
				mag = -mag;
			val = jeti_scale(mag, (v >> 5) & 3);
		} else if (dtype == 1u) { /* int14_t: 2 bytes LE (hi bit7=sign, bits6..5=dec) */
			if (pos + 2 > ex_len)
				return 0;
			uint8_t lo = b[pos++];
			uint8_t hi = b[pos++];
			int32_t mag = (int32_t)((uint32_t)lo | (((uint32_t)(hi & 0x1Fu)) << 8));

			if (hi & 0x80u)
				mag = -mag;
			val = jeti_scale(mag, (hi >> 5) & 3);
		} else if (dtype == 4u) { /* int22_t: 3 bytes LE */
			if (pos + 3 > ex_len)
				return 0;
			uint32_t lo = (uint32_t)b[pos] | ((uint32_t)b[pos + 1] << 8);
			uint8_t hi = b[pos + 2];

			pos += 3;
			int32_t mag = (int32_t)(lo | (((uint32_t)(hi & 0x1Fu)) << 16));

			if (hi & 0x80u)
				mag = -mag;
			val = jeti_scale(mag, (hi >> 5) & 3);
		} else if (dtype == 8u) { /* int30_t: 4 bytes LE */
			if (pos + 4 > ex_len)
				return 0;
			uint32_t raw = rd_le32(b + pos);

			pos += 4;
			int32_t mag = (int32_t)(raw & 0x1FFFFFFFu);

			if (raw & 0x80000000u)
				mag = -mag;
			val = jeti_scale(mag, (int)((raw >> 29) & 3u));
		} else if (dtype == 9u) { /* GPS: 4 bytes LE (bit31=lon, bit30=S/W, bits29..16=deg, bits15..0=min*1000) */
			if (pos + 4 > ex_len)
				return 0;
			uint32_t raw = rd_le32(b + pos);

			pos += 4;
			is_gps = 1;
			gps_is_lon = (raw & 0x80000000u) ? 1 : 0;
			int neg = (raw & 0x40000000u) ? 1 : 0;
			int deg = (int)((raw >> 16) & 0x1FFu);
			double mins = (double)(raw & 0xFFFFu) / 1000.0;

			val = (double)deg + mins / 60.0;
			if (neg)
				val = -val;
		} else {
			return 0;
		}

		/* Map canonical Jeti EX sensor IDs (1=VBat, 2=Curr, 3=Alt, 4=Vario, 5=Temp, 6=RPM, 7=LQ, 8=IntV, 9/10=GPS). */
		if (is_gps) {
			if (gps_is_lon && val >= -180.0 && val <= 180.0) {
				tmp.has_gps_lon = 1;
				tmp.gps_lon = val;
				valid_vals++;
			} else if (!gps_is_lon && val >= -90.0 && val <= 90.0) {
				tmp.has_gps_lat = 1;
				tmp.gps_lat = val;
				valid_vals++;
			}
			continue;
		}

		switch (sid) {
		case 1u: /* Main VBat (V) */
			if (val >= 1.0 && val <= 60.0) {
				tmp.has_vbat = 1;
				tmp.vbat_mv = (uint16_t)llround(val * 1000.0);
				valid_vals++;
			}
			break;
		case 2u: /* Current (A) */
			if (val >= 0.0 && val <= 350.0) {
				tmp.has_curr = 1;
				tmp.curr_a = (float)val;
				valid_vals++;
			}
			break;
		case 3u: /* Baro Altitude (m) */
			if (val >= -500.0 && val <= 15000.0) {
				tmp.has_alt = 1;
				tmp.alt_m = (float)val;
				valid_vals++;
			}
			break;
		case 4u: /* Vario (m/s) */
			if (val >= -50.0 && val <= 50.0) {
				tmp.has_vario = 1;
				tmp.vario_mps = (float)val;
				valid_vals++;
			}
			break;
		case 5u: /* Temperature (C) */
			if (val >= -40.0 && val <= 150.0) {
				tmp.has_temp = 1;
				tmp.temp_c = (float)val;
				valid_vals++;
			}
			break;
		case 6u: /* RPM */
			if (val >= 0.0 && val <= 200000.0) {
				tmp.has_rpm = 1;
				tmp.rpm = (uint32_t)llround(val);
				valid_vals++;
			}
			break;
		case 7u: /* Link Quality (%) */
			if (val >= 0.0 && val <= 100.0) {
				tmp.has_lqi = 1;
				tmp.rx_lqi = (uint8_t)llround(val);
				valid_vals++;
			}
			break;
		case 8u: /* RX Internal VBat (V) */
			if (val >= 2.0 && val <= 12.0) {
				tmp.has_int_vbat = 1;
				tmp.int_vbat_mv = (uint16_t)llround(val * 1000.0);
				if (!tmp.has_vbat) {
					tmp.has_vbat = 1;
					tmp.vbat_mv = tmp.int_vbat_mv;
				}
				valid_vals++;
			}
			break;
		default:
			break;
		}
	}

	if (tmp.has_gps_lat && tmp.has_gps_lon)
		tmp.has_gps = 1;
	if (valid_vals == 0)
		return 0;
	*out = tmp;
	return 1;
}

/* ---- Generic 32-bit sync + CRC-16 bitstream scanner helper ------------------------------------ */

static int scan_fixed_sync_crc16(const uint8_t *bits, int nbits, uint32_t sync_word,
				 int payload_len, int use_ccitt, int rate_bps,
				 int (*parser)(const uint8_t *, int, struct esb_rc_frame *),
				 rc_gfsk_found_fn cb, void *ctx)
{
	int frame_bits = (payload_len + 2) * 8;

	if (!bits || nbits < 32 + frame_bits)
		return 0;

	uint32_t inv_sync = ~sync_word;
	uint32_t win = 0;

	for (int i = 0; i < 32; i++)
		win = (win << 1) | (uint32_t)(bits[i] & 1u);

	int found = 0;
	int max_pos = nbits - 32 - frame_bits;

	for (int pos = 0; pos <= max_pos; pos++) {
		if (pos > 0)
			win = (win << 1) | (uint32_t)(bits[pos + 31] & 1u);

		int inv = -1;

		if (win == sync_word)
			inv = 0;
		else if (win == inv_sync)
			inv = 1;
		else
			continue;

		uint8_t raw[36];
		int b_at = pos + 32;

		for (int i = 0; i < payload_len + 2; i++)
			raw[i] = pack_byte(bits, b_at + i * 8, inv);

		uint16_t wire_crc = rd_be16(raw + payload_len);
		uint16_t calc_crc = use_ccitt
					? rc_gfsk_crc16_1021(raw, payload_len)
					: rc_gfsk_crc16_8005(raw, payload_len);

		if (wire_crc != calc_crc)
			continue;

		struct esb_rc_frame rcf;

		if (!parser(raw, payload_len, &rcf))
			continue;

		if (cb) {
			struct rc_gfsk_hit hit;

			memset(&hit, 0, sizeof(hit));
			hit.proto = rcf.proto;
			hit.rate_bps = rate_bps;
			if (rcf.tx_id_bytes == 2) {
				hit.addr[0] = (uint8_t)(rcf.tx_id >> 8);
				hit.addr[1] = (uint8_t)(rcf.tx_id & 0xFFu);
				hit.addr_len = 2;
			} else {
				hit.addr[0] = (uint8_t)(rcf.tx_id >> 24);
				hit.addr[1] = (uint8_t)(rcf.tx_id >> 16);
				hit.addr[2] = (uint8_t)(rcf.tx_id >> 8);
				hit.addr[3] = (uint8_t)(rcf.tx_id & 0xFFu);
				hit.addr_len = 4;
			}
			memcpy(hit.raw, raw, (size_t)payload_len);
			hit.raw_len = payload_len;
			hit.crc = wire_crc;
			hit.sample_offset = pos;
			hit.rc = rcf;
			cb(ctx, &hit);
		}
		found++;
		pos += 32 + frame_bits - 1;
		if (pos <= max_pos) {
			win = 0;
			for (int i = 0; i < 32; i++)
				win = (win << 1) | (uint32_t)(bits[pos + i] & 1u);
		}
	}
	return found;
}

int rc_scan_hott_bits(const uint8_t *bits, int nbits, rc_gfsk_found_fn cb, void *ctx)
{
	return scan_fixed_sync_crc16(bits, nbits, RC_HOTT_SYNC, 24, 0, 115200,
				     rc_parse_hott, cb, ctx);
}

int rc_scan_sfhss_bits(const uint8_t *bits, int nbits, rc_gfsk_found_fn cb, void *ctx)
{
	return scan_fixed_sync_crc16(bits, nbits, RC_SFHSS_SYNC, 20, 0, 125000,
				     rc_parse_sfhss, cb, ctx);
}

int rc_scan_tfhss_bits(const uint8_t *bits, int nbits, rc_gfsk_found_fn cb, void *ctx)
{
	return scan_fixed_sync_crc16(bits, nbits, RC_TFHSS_SYNC, 24, 1, 250000,
				     rc_parse_tfhss, cb, ctx);
}

int rc_scan_jeti_ex_bits(const uint8_t *bits, int nbits, rc_gfsk_found_fn cb, void *ctx)
{
	if (!bits || nbits < 32 + (1 + 12 + 2) * 8)
		return 0;

	uint32_t sync_word = RC_JETI_EX_SYNC;
	uint32_t inv_sync = ~sync_word;
	uint32_t win = 0;

	for (int i = 0; i < 32; i++)
		win = (win << 1) | (uint32_t)(bits[i] & 1u);

	int found = 0;
	int max_pos = nbits - 32 - 15 * 8;

	for (int pos = 0; pos <= max_pos; pos++) {
		if (pos > 0)
			win = (win << 1) | (uint32_t)(bits[pos + 31] & 1u);

		int inv = -1;

		if (win == sync_word)
			inv = 0;
		else if (win == inv_sync)
			inv = 1;
		else
			continue;

		int b_at = pos + 32;
		uint8_t flen = pack_byte(bits, b_at, inv);

		if (flen < 12u || flen > 34u)
			continue;
		if (b_at + (1 + (int)flen + 2) * 8 > nbits)
			continue;

		uint8_t raw[37];

		raw[0] = flen;
		for (int i = 0; i < (int)flen + 2; i++)
			raw[1 + i] = pack_byte(bits, b_at + (1 + i) * 8, inv);

		uint16_t wire_crc = rd_be16(raw + 1 + flen);
		uint16_t calc_crc = rc_gfsk_crc16_1021(raw, 1 + (int)flen);

		if (wire_crc != calc_crc)
			continue;

		struct esb_rc_frame rcf;

		if (!rc_parse_jeti_ex(raw + 1, (int)flen, &rcf))
			continue;

		if (cb) {
			struct rc_gfsk_hit hit;

			memset(&hit, 0, sizeof(hit));
			hit.proto = ESB_RC_JETI_EX;
			hit.rate_bps = 250000;
			hit.addr[0] = (uint8_t)(rcf.tx_id >> 24);
			hit.addr[1] = (uint8_t)(rcf.tx_id >> 16);
			hit.addr[2] = (uint8_t)(rcf.tx_id >> 8);
			hit.addr[3] = (uint8_t)(rcf.tx_id & 0xFFu);
			hit.addr_len = 4;
			memcpy(hit.raw, raw + 1, flen);
			hit.raw_len = (int)flen;
			hit.crc = wire_crc;
			hit.sample_offset = pos;
			hit.rc = rcf;
			cb(ctx, &hit);
		}
		found++;
		pos += 32 + (1 + (int)flen + 2) * 8 - 1;
		if (pos <= max_pos) {
			win = 0;
			for (int i = 0; i < 32; i++)
				win = (win << 1) | (uint32_t)(bits[pos + i] & 1u);
		}
	}
	return found;
}

/* ---- Shared decimation + fractional-SPS Gardner demodulator (zero heap alloc) ----------------- */

static int ext_mix_decimate(const rc_cf *iq, int lo, int hi, double mean_w, int dec,
			    rc_cf *out, int max_out)
{
	int n_in = hi - lo;
	int n_out = n_in / dec;

	if (n_out > max_out)
		n_out = max_out;
	if (n_out < 32)
		return 0;

	double c_step = cos(-mean_w);
	double s_step = sin(-mean_w);
	double wr = 1.0, wi = 0.0;
	double inv_dec = 1.0 / (double)dec;

	for (int k = 0; k < n_out; k++) {
		double ar = 0.0, ai = 0.0;

		for (int j = 0; j < dec; j++) {
			rc_cf z = iq[lo + k * dec + j];
			double zr = (double)crealf(z);
			double zi = (double)cimagf(z);

			ar += zr * wr - zi * wi;
			ai += zr * wi + zi * wr;
			double nr = wr * c_step - wi * s_step;
			double ni = wr * s_step + wi * c_step;

			wr = nr;
			wi = ni;
		}
		out[k] = (float)(ar * inv_dec) + I * (float)(ai * inv_dec);
		if ((k & 63) == 63) {
			double inv = 1.0 / sqrt(wr * wr + wi * wi + 1e-30);

			wr *= inv;
			wi *= inv;
		}
	}
	return n_out;
}

/* Prepare decimated FM discriminator & 2-means FSK rail midpoint once per decimation pass. */
static int ext_prep_disc(struct rc_gfsk_scratch *sc, int n_dec, float min_dev_rad, float max_dev_rad,
			 int *af_out, int *al_out, float *mid_out, float *p_thr_out)
{
	int nf = n_dec - 1;

	if (nf < 256)
		return 0;

	float peak_p = 0.0f;

	for (int i = 0; i < nf; i++) {
		float ar = crealf(sc->iq_dec[i + 1]), ai = cimagf(sc->iq_dec[i + 1]);
		float pr = crealf(sc->iq_dec[i]), pi = cimagf(sc->iq_dec[i]);
		float pv = ar * ar + ai * ai;

		sc->freq[i] = fast_atan2f(ai * pr - ar * pi, ar * pr + ai * pi);
		sc->pwr[i] = pv;
		if (pv > peak_p)
			peak_p = pv;
	}
	if (peak_p <= 1e-12f)
		return 0;

	float p_thr = 0.15f * peak_p;
	int af = 0, al = nf;

	while (af < nf && sc->pwr[af] < p_thr)
		af++;
	while (al > af && sc->pwr[al - 1] < p_thr)
		al--;
	if (al - af < 256)
		return 0;

	float fbuf[512];
	int step = (al - af) > 512 ? (((al - af) + 511) / 512) : 1;
	int vn = 0;
	float fsum = 0.0f;

	for (int i = af; i < al && vn < 512; i += step) {
		if (sc->pwr[i] >= p_thr && fabsf(sc->freq[i]) <= 1.8f) {
			fbuf[vn++] = sc->freq[i];
			fsum += sc->freq[i];
		}
	}
	if (vn < 16)
		return 0;

	float mid = fsum / (float)vn;

	for (int iter = 0; iter < 6; iter++) {
		float ls = 0.0f, hs = 0.0f;
		int ln = 0, hn = 0;

		for (int i = 0; i < vn; i++) {
			if (fabsf(fbuf[i] - mid) > (iter == 0 ? 1.6f : 0.9f))
				continue;
			if (fbuf[i] <= mid) {
				ls += fbuf[i];
				ln++;
			} else {
				hs += fbuf[i];
				hn++;
			}
		}
		if (ln == 0 || hn == 0)
			break;
		mid = 0.5f * (ls / (float)ln + hs / (float)hn);
	}

	float dsum = 0.0f;

	for (int i = 0; i < vn; i++)
		dsum += fabsf(fbuf[i] - mid);
	float mean_dev = dsum / (float)vn;

	if (mean_dev < min_dev_rad || mean_dev > max_dev_rad)
		return 0;

	*af_out = af;
	*al_out = al;
	*mid_out = mid;
	*p_thr_out = p_thr;
	return nf;
}

static int ext_slice_fsps(struct rc_gfsk_scratch *sc, int nf, int af, int al,
			  float fsps, float mid, float p_thr, int *start_dec_out)
{
	int isps = (int)(fsps + 0.5f);

	if (isps < 4 || isps > 24 || al - af < 36 * isps)
		return 0;

	int pad = 2 * isps;
	int lo = af > pad ? af - pad : 0;
	int hi = al + pad < nf ? al + pad : nf;
	int search_hi = lo + 96 * isps;

	if (search_hi > hi)
		search_hi = hi;

	/* Coarse symbol phase search over 0..isps-1. */
	int best_ph = 0;
	float best_m = -1.0f;
	int j0 = isps >> 2;
	int j1 = isps - j0;

	for (int ph = 0; ph < isps; ph++) {
		float m = 0.0f;
		int n = 0;

		for (float p = (float)(lo + ph); p + fsps <= (float)search_hi; p += fsps) {
			int i0 = (int)(p + 0.5f);

			if (i0 + isps > nf)
				break;
			if (sc->pwr[i0 + (isps >> 1)] < p_thr)
				continue;
			float acc = 0.0f;

			for (int j = j0; j < j1; j++)
				acc += sc->freq[i0 + j] - mid;
			m += fabsf(acc);
			n++;
		}
		if (n > 0 && m / (float)n > best_m) {
			best_m = m / (float)n;
			best_ph = ph;
		}
	}

	int s0 = lo + best_ph;
	float pos = (float)s0;
	const float fhi = (float)hi;
	float inv_cnt = 1.0f / (float)(j1 - j0);
	float prev_sym = 0.0f;
	int have_prev = 0;
	int nbits = 0;

	if (start_dec_out)
		*start_dec_out = s0;

	while (pos + fsps <= fhi && nbits < RC_GFSK_BITS_MAX) {
		int i0 = (int)(pos + 0.5f);

		if (i0 < 0)
			i0 = 0;
		if (i0 + isps > nf)
			break;
		float acc = 0.0f;

		for (int j = j0; j < j1; j++)
			acc += sc->freq[i0 + j];
		float sym = acc * inv_cnt - mid;

		sc->bits[nbits++] = sym > 0.0f ? 1u : 0u;
		if (have_prev) {
			float mid_p = pos - 0.5f;
			int mi = (int)(mid_p + 0.5f);

			if (mi >= 0 && mi < nf && sc->pwr[mi] >= p_thr) {
				float y_mid = interp_f(sc->freq, nf, mid_p) - mid;

				if ((sym > 0.0f) != (prev_sym > 0.0f)) {
					float denom = fabsf(sym - prev_sym) + 0.15f;
					float err = y_mid / denom;

					if (sym > prev_sym)
						err = -err;
					if (err > 0.5f)
						err = 0.5f;
					else if (err < -0.5f)
						err = -0.5f;
					pos += 0.16f * fsps * err;
				}
			}
		}
		prev_sym = sym;
		have_prev = 1;
		pos += fsps;
	}
	return nbits;
}

struct ext_scale_ctx {
	rc_gfsk_found_fn cb;
	void *ctx;
	int lo_in;
	int start_dec;
	int dec;
	float fsps;
	double cfo_hz;
};

static void on_ext_scaled_hit(void *vctx, const struct rc_gfsk_hit *in)
{
	struct ext_scale_ctx *s = vctx;
	struct rc_gfsk_hit out = *in;

	out.sample_offset = s->lo_in + (s->start_dec + (int)((float)in->sample_offset * s->fsps)) * s->dec;
	out.cfo_hz = s->cfo_hz;
	if (s->cb)
		s->cb(s->ctx, &out);
}

int rc_cc2500_ext_scan_iq(const rc_cf *iq, int nsamp, int act_first, int act_last,
			  double mean_w, float p_thr, struct rc_gfsk_scratch *sc,
			  rc_gfsk_found_fn cb, void *ctx)
{
	(void)p_thr;
	if (!iq || !sc || nsamp < EXT_250K_MIN_ACT)
		return 0;
	if (act_first < 0)
		act_first = 0;
	if (act_last <= act_first || act_last > nsamp)
		act_last = nsamp;

	int act_len = act_last - act_first;

	if (act_len < EXT_250K_MIN_ACT)
		return 0;

	double base_cfo_hz = mean_w * (EXT_FS_IN_HZ / EXT_TWO_PI);

	if (fabs(base_cfo_hz) > 850000.0)
		return 0;

	int pad = 128;
	int lo = act_first > pad ? act_first - pad : 0;
	int hi = act_last + pad < nsamp ? act_last + pad : nsamp;
	int total = 0;

	/* Pass 1: 2x decimation -> 4.0 Msps (sps = 16.0 @ 250 kbps) for Futaba T-FHSS & Jeti Duplex EX. */
	{
		int n_dec = ext_mix_decimate(iq, lo, hi, mean_w, 2, sc->iq_dec, RC_GFSK_DEC_MAX);
		int af = 0, al = 0;
		float mid = 0.0f, thr = 0.0f;
		int nf = ext_prep_disc(sc, n_dec, 0.06f, 0.75f, &af, &al, &mid, &thr);

		if (nf > 0) {
			int start_dec = 0;
			int nbits = ext_slice_fsps(sc, nf, af, al, 16.0f, mid, thr, &start_dec);

			if (nbits >= 32 + 15 * 8) {
				struct ext_scale_ctx sctx = {
					.cb = cb,
					.ctx = ctx,
					.lo_in = lo,
					.start_dec = start_dec,
					.dec = 2,
					.fsps = 16.0f,
					.cfo_hz = base_cfo_hz + (double)mid * ((EXT_FS_IN_HZ / 2.0) / EXT_TWO_PI),
				};

				total += rc_scan_tfhss_bits(sc->bits, nbits, on_ext_scaled_hit, &sctx);
				if (total == 0)
					total += rc_scan_jeti_ex_bits(sc->bits, nbits, on_ext_scaled_hit, &sctx);
			}
		}
	}

	/* Pass 2: 4x decimation -> 2.0 Msps for Graupner HoTT (115.2k, fsps=17.361) & Futaba S-FHSS (125k, fsps=16.0). */
	if (total == 0 && act_len >= EXT_125K_MIN_ACT) {
		int n_dec = ext_mix_decimate(iq, lo, hi, mean_w, 4, sc->iq_dec, RC_GFSK_DEC_MAX);
		int af = 0, al = 0;
		float mid = 0.0f, thr = 0.0f;
		int nf = ext_prep_disc(sc, n_dec, 0.06f, 0.80f, &af, &al, &mid, &thr);

		if (nf > 0) {
			double cfo2 = base_cfo_hz + (double)mid * ((EXT_FS_IN_HZ / 4.0) / EXT_TWO_PI);
			int start_dec = 0;
			int nbits = ext_slice_fsps(sc, nf, af, al, 16.0f, mid, thr, &start_dec);

			if (nbits >= 32 + 22 * 8) {
				struct ext_scale_ctx sctx = {
					.cb = cb,
					.ctx = ctx,
					.lo_in = lo,
					.start_dec = start_dec,
					.dec = 4,
					.fsps = 16.0f,
					.cfo_hz = cfo2,
				};

				total += rc_scan_sfhss_bits(sc->bits, nbits, on_ext_scaled_hit, &sctx);
			}
			if (total == 0) {
				const float hott_fsps = 2000000.0f / 115200.0f;

				nbits = ext_slice_fsps(sc, nf, af, al, hott_fsps, mid, thr, &start_dec);
				if (nbits >= 32 + 26 * 8) {
					struct ext_scale_ctx sctx = {
						.cb = cb,
						.ctx = ctx,
						.lo_in = lo,
						.start_dec = start_dec,
						.dec = 4,
						.fsps = hott_fsps,
						.cfo_hz = cfo2,
					};

					total += rc_scan_hott_bits(sc->bits, nbits, on_ext_scaled_hit, &sctx);
				}
			}
		}
	}

	return total;
}

int rc_cc2500_ext_scan_iq_auto(const rc_cf *iq, int nsamp, struct rc_gfsk_scratch *sc,
			       rc_gfsk_found_fn cb, void *ctx)
{
	if (!iq || !sc || nsamp < EXT_250K_MIN_ACT)
		return 0;

	float peak_p = 0.0f;

	for (int i = 0; i < nsamp; i += 4) {
		float r = crealf(iq[i]), im = cimagf(iq[i]);
		float p = r * r + im * im;

		if (p > peak_p)
			peak_p = p;
	}
	if (peak_p <= 1e-12f)
		return 0;

	float thr = 0.20f * peak_p;
	int af = 0, al = nsamp;

	while (af < nsamp && (crealf(iq[af]) * crealf(iq[af]) + cimagf(iq[af]) * cimagf(iq[af])) < thr)
		af++;
	while (al > af && (crealf(iq[al - 1]) * crealf(iq[al - 1]) + cimagf(iq[al - 1]) * cimagf(iq[al - 1])) < thr)
		al--;
	if (al - af < EXT_250K_MIN_ACT)
		return 0;

	int step = (al - af) > 1024 ? (((al - af) / 1024) | 1) : 1;
	double fsum = 0.0;
	int fn = 0;

	for (int i = af; i + 1 < al; i += step) {
		float ar = crealf(iq[i + 1]), ai = cimagf(iq[i + 1]);
		float pr = crealf(iq[i]), pi = cimagf(iq[i]);

		if (ar * ar + ai * ai >= thr) {
			float f = fast_atan2f(ai * pr - ar * pi, ar * pr + ai * pi);

			if (fabsf(f) <= 1.2f) {
				fsum += (double)f;
				fn++;
			}
		}
	}
	double mean_w = fn > 0 ? (fsum / (double)fn) : 0.0;

	return rc_cc2500_ext_scan_iq(iq, nsamp, af, al, mean_w, thr, sc, cb, ctx);
}

/* ---- Unified rc_proto_ops dispatch table (T2-06 + T2-07) -------------------------------------- */

static const struct rc_proto_ops rc_multi_ops[] = {
	{ "afhds2a_frsky", 0, 4800, 0,     850000.0, rc_gfsk_scan_iq },
	{ "cc2500_ext",    0, 6400, 0,     850000.0, rc_cc2500_ext_scan_iq },
	{ "spektrum_dsss", 1, 6000, 24000, 750000.0, rc_spektrum_scan_iq },
};

int rc_multi_scan_iq(const rc_cf *iq, int nsamp, int act_first, int act_last,
		     double mean_w, float p_thr, int enable_gfsk, int enable_dsss,
		     struct rc_gfsk_scratch *sc, rc_gfsk_found_fn cb, void *ctx)
{
	if (!iq || !sc || act_last <= act_first)
		return 0;

	int act_len = act_last - act_first;
	double cfo_hz = fabs(mean_w * (EXT_FS_IN_HZ / EXT_TWO_PI));

	for (size_t i = 0; i < sizeof(rc_multi_ops) / sizeof(rc_multi_ops[0]); i++) {
		const struct rc_proto_ops *op = &rc_multi_ops[i];

		if (op->is_dsss && !enable_dsss)
			continue;
		if (!op->is_dsss && !enable_gfsk)
			continue;
		if (act_len < op->min_act_samp)
			continue;
		if (op->max_act_samp > 0 && act_len > op->max_act_samp)
			continue;
		if (cfo_hz > op->max_cfo_hz)
			continue;
		int hits = op->scan_iq(iq, nsamp, act_first, act_last, mean_w, p_thr, sc, cb, ctx);

		if (hits > 0)
			return hits;
	}
	return 0;
}
