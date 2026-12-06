// SPDX-License-Identifier: MIT
/*
 * Wideband Plaintext GFSK RC Demodulator & Protocol Parsers (T2-06).
 *
 * Reuses the 8.0 Msps complex baseband burst already extracted by esb_ddc.c:
 *   - FlySky AFHDS 2A (500 kbps, +-186 kHz): CFO-centered 2x decimation -> 4.0 Msps (sps = 8)
 *   - FrSky ACCST D8/D16 (100 kbps, +-50 kHz): CFO-centered 8x decimation -> 1.0 Msps (sps = 10)
 *
 * Strict duration, deviation, preamble, sync-word, CRC-16, and field-plausibility checks
 * ensure zero false positives on 2.4 GHz Wi-Fi / BLE / ESB traffic and zero dynamic allocations
 * on the hot burst path.
 */
#include "rc_gfsk.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define RC_FS_IN_HZ 8000000.0
#define RC_TWO_PI   6.28318530717958647692

/* Minimum active sample counts at 8.0 Msps before running protocol demodulators:
 * - FlySky AFHDS 2A: 44B min (1B pre + 4B sync + 37B payload + 2B CRC) = 352b @ 500k = 704 us (5632 samp)
 * - FrSky D16 downlink: 18B min (1B pre + 2B sync + 15B frame) = 144b @ 100k = 1440 us (11520 samp) */
#define AFHDS2A_MIN_ACT_SAMP 4800
#define FRSKY_MIN_ACT_SAMP   10000

static inline float clampf(float v, float lo, float hi)
{
	if (v < lo)
		return lo;
	if (v > hi)
		return hi;
	return v;
}

static inline uint16_t rd_le16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline int popcnt8(uint8_t x)
{
	int c = 0;

	while (x) {
		x &= (uint8_t)(x - 1u);
		c++;
	}
	return c;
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

struct rc_gfsk_scratch *rc_gfsk_scratch_new(void)
{
	return calloc(1, sizeof(struct rc_gfsk_scratch));
}

void rc_gfsk_scratch_free(struct rc_gfsk_scratch *sc)
{
	free(sc);
}

/* ---- Wire-level PN9 whitening & CRC-16 engines ------------------------------------------------ */

void rc_gfsk_pn9_cc2500(uint8_t *buf, int len)
{
	if (!buf || len <= 0)
		return;
	uint16_t lfsr = 0x1FFu;

	for (int i = 0; i < len; i++) {
		buf[i] ^= (uint8_t)(lfsr & 0xFFu);
		for (int b = 0; b < 8; b++) {
			uint16_t fb = (uint16_t)(((lfsr >> 0) ^ (lfsr >> 5)) & 1u);

			lfsr = (uint16_t)((lfsr >> 1) | (fb << 8));
		}
	}
}

static uint16_t crc16_msb(const uint8_t *data, int len, uint16_t poly, uint16_t init)
{
	uint16_t crc = init;

	for (int i = 0; i < len; i++) {
		crc ^= (uint16_t)((uint16_t)data[i] << 8);
		for (int b = 0; b < 8; b++) {
			if (crc & 0x8000u)
				crc = (uint16_t)((crc << 1) ^ poly);
			else
				crc = (uint16_t)(crc << 1);
		}
	}
	return crc;
}

uint16_t rc_gfsk_crc16_8005(const uint8_t *data, int len)
{
	if (!data || len < 0)
		return 0;
	return crc16_msb(data, len, 0x8005u, 0xFFFFu);
}

uint16_t rc_gfsk_crc16_1021(const uint8_t *data, int len)
{
	if (!data || len < 0)
		return 0;
	return crc16_msb(data, len, 0x1021u, 0xFFFFu);
}

uint16_t rc_gfsk_frskyx_crc(const uint8_t *data, int len)
{
	static const uint16_t crc_short[16] = {
		0x0000u, 0x1189u, 0x2312u, 0x329Bu, 0x4624u, 0x57ADu, 0x6536u, 0x74BFu,
		0x8C48u, 0x9DC1u, 0xAF5Au, 0xBED3u, 0xCA6Cu, 0xDBE5u, 0xE97Eu, 0xF8F7u
	};

	if (!data || len < 0)
		return 0;
	uint16_t crc = 0;

	for (int i = 0; i < len; i++) {
		uint8_t val = (uint8_t)((crc >> 8) ^ data[i]);
		uint16_t word = (uint16_t)(crc_short[val & 0x0Fu] ^ (uint16_t)(0x1081u * (uint16_t)(val >> 4)));

		crc = (uint16_t)((crc << 8) ^ word);
	}
	return crc;
}

/* ---- 1. FlySky AFHDS 2A payload parser (37 bytes) --------------------------------------------- */

static int afhds2a_apply_sensor(struct esb_rc_frame *out, uint8_t id, const uint8_t *data, int slen)
{
	if (slen == 2) {
		uint16_t u16 = rd_le16(data);
		int16_t s16 = (int16_t)u16;

		switch (id) {
		case 0x00u: /* INTV: Internal RX voltage in 10 mV */
			if (u16 < 100u || u16 > 6000u)
				return 0;
			out->has_int_vbat = 1;
			out->int_vbat_mv = (uint16_t)(u16 * 10u);
			if (!out->has_vbat) {
				out->has_vbat = 1;
				out->vbat_mv = (uint16_t)(u16 * 10u);
			}
			return 1;
		case 0x01u: /* TEMP: 0.1 deg C offset by -400 */
			if (s16 < 0 || s16 > 1900)
				return 0;
			out->has_temp = 1;
			out->temp_c = ((float)s16 - 400.0f) * 0.1f;
			return 1;
		case 0x02u: /* RPM */
			out->has_rpm = 1;
			out->rpm = u16;
			return 1;
		case 0x03u: /* EXTV: External battery voltage in 10 mV */
			if (u16 < 100u || u16 > 6000u)
				return 0;
			out->has_vbat = 1;
			out->vbat_mv = (uint16_t)(u16 * 10u);
			return 1;
		case 0x7Eu: /* SPE: Ground speed in 0.01 m/s */
			if (u16 > 30000u)
				return 0;
			out->has_gps_speed = 1;
			out->gps_speed_mps = (float)u16 * 0.01f;
			return 1;
		case 0x83u: /* Baro Alt 2-byte cm */
		case 0xF9u:
			out->has_alt = 1;
			out->alt_m = (float)s16 * 0.01f;
			return 1;
		case 0xFAu: /* RX SNR (dB) */
			if (u16 > 120u)
				return 0;
			out->has_tlm_snr = 1;
			out->tlm_snr = (int16_t)u16;
			return 1;
		case 0xFBu: /* RX Noise (dBm) */
			if (s16 < -130 || s16 > 130)
				return 0;
			out->has_tlm_noise = 1;
			out->tlm_noise = s16 > 0 ? (int16_t)(-s16) : s16;
			return 1;
		case 0xFCu: /* RX RSSI (dBm) */
			if (s16 < -130 || s16 > 130)
				return 0;
			out->has_tlm_rssi = 1;
			out->tlm_rssi = s16 > 0 ? (int16_t)(-s16) : s16;
			return 1;
		case 0xFEu: /* Link Error Rate (%) */
			if (u16 > 100u)
				return 0;
			out->has_err_pct = 1;
			out->err_pct = (uint8_t)u16;
			out->has_lqi = 1;
			out->rx_lqi = (uint8_t)(100u - u16);
			return 1;
		default:
			return 0;
		}
	}
	if (slen == 4) {
		int32_t s32 = (int32_t)rd_le32(data);

		switch (id) {
		case 0x80u: { /* GPS Latitude: deg * 1e7 */
			double lat = (double)s32 * 1e-7;

			if (lat < -90.0 || lat > 90.0)
				return 0;
			out->has_gps_lat = 1;
			out->gps_lat = lat;
			if (out->has_gps_lon)
				out->has_gps = 1;
			return 1;
		}
		case 0x81u: { /* GPS Longitude: deg * 1e7 */
			double lon = (double)s32 * 1e-7;

			if (lon < -180.0 || lon > 180.0)
				return 0;
			out->has_gps_lon = 1;
			out->gps_lon = lon;
			if (out->has_gps_lat)
				out->has_gps = 1;
			return 1;
		}
		case 0x82u: /* GPS Altitude: cm (0.01 m) */
			if (s32 < -50000 || s32 > 1500000)
				return 0;
			out->has_gps_alt = 1;
			out->gps_alt_m = (float)s32 * 0.01f;
			return 1;
		case 0x83u: /* Baro Altitude: cm (0.01 m) */
		case 0xF9u:
			if (s32 < -50000 || s32 > 1500000)
				return 0;
			out->has_alt = 1;
			out->alt_m = (float)s32 * 0.01f;
			return 1;
		case 0x41u: /* Baro Pressure / Alt cm */
			if (s32 < -50000 || s32 > 1500000)
				return 0;
			out->has_alt = 1;
			out->alt_m = (float)s32 * 0.01f;
			return 1;
		default:
			return 0;
		}
	}
	return 0;
}

int rc_gfsk_parse_afhds2a(const uint8_t *b, int len, struct esb_rc_frame *out)
{
	if (!b || !out || len != 37)
		return 0;
	uint8_t ptype = b[0];

	if (ptype != 0x58u && ptype != 0xAAu && ptype != 0xACu)
		return 0;
	uint32_t tx_id = rd_le32(b + 1);
	uint32_t rx_id = rd_le32(b + 5);

	if (tx_id == 0u || tx_id == 0xFFFFFFFFu)
		return 0;

	if (ptype == 0x58u) {
		uint16_t ch[14];

		for (int i = 0; i < 14; i++) {
			uint16_t v = (uint16_t)((uint16_t)b[9 + 2 * i] | ((uint16_t)(b[10 + 2 * i] & 0x0Fu) << 8));

			if (i < 4) {
				if (v < 800u || v > 2200u)
					return 0;
			} else {
				if (v != 0u && (v < 750u || v > 2250u))
					return 0;
			}
			ch[i] = v;
		}
		memset(out, 0, sizeof(*out));
		out->proto = ESB_RC_FLYSKY_AFHDS2A;
		out->is_telemetry = 0;
		out->has_tx_id = 1;
		out->tx_id = tx_id;
		out->tx_id_bytes = 4;
		out->has_rx_id = 1;
		out->rx_id = rx_id;
		out->has_sticks = 1;
		out->roll = clampf(((float)ch[0] - 1500.0f) / 500.0f, -1.0f, 1.0f);
		out->pitch = clampf(((float)ch[1] - 1500.0f) / 500.0f, -1.0f, 1.0f);
		out->throttle = clampf(((float)ch[2] - 1000.0f) / 1000.0f, 0.0f, 1.0f);
		out->yaw = clampf(((float)ch[3] - 1500.0f) / 500.0f, -1.0f, 1.0f);
		out->num_channels = 14;
		out->ch_mask = 0x3FFFu;
		for (int i = 0; i < 14; i++)
			out->channels_us[i] = ch[i];
		return 1;
	}

	if (ptype == 0xAAu) {
		if (b[9] == 0xFDu) /* AFHDS 2A config/bind reply, not sensor telemetry */
			return 0;
		struct esb_rc_frame tmp;

		memset(&tmp, 0, sizeof(tmp));
		tmp.proto = ESB_RC_FLYSKY_AFHDS2A;
		tmp.is_telemetry = 1;
		tmp.has_tx_id = 1;
		tmp.tx_id = tx_id;
		tmp.tx_id_bytes = 4;
		tmp.has_rx_id = 1;
		tmp.rx_id = rx_id;

		int valid_slots = 0;

		for (int s = 0; s < 7; s++) {
			int off = 9 + s * 4;
			uint8_t id = b[off];
			uint8_t idx = b[off + 1];

			if (id == 0xFFu)
				break;
			if (idx > 15u)
				return 0;
			if (afhds2a_apply_sensor(&tmp, id, b + off + 2, 2))
				valid_slots++;
		}
		if (valid_slots == 0)
			return 0;
		*out = tmp;
		return 1;
	}

	/* 0xAC: Extended i-BUS variable-length TLV telemetry */
	struct esb_rc_frame tmp;

	memset(&tmp, 0, sizeof(tmp));
	tmp.proto = ESB_RC_FLYSKY_AFHDS2A;
	tmp.is_telemetry = 1;
	tmp.has_tx_id = 1;
	tmp.tx_id = tx_id;
	tmp.tx_id_bytes = 4;
	tmp.has_rx_id = 1;
	tmp.rx_id = rx_id;

	int pos = 9;
	int valid_slots = 0;

	while (pos + 3 <= 37) {
		uint8_t id = b[pos];

		if (id == 0xFFu)
			break;
		uint8_t idx = b[pos + 1];
		uint8_t slen = b[pos + 2];

		if (idx > 15u || slen == 0u || slen > 16u || pos + 3 + (int)slen > 37)
			return 0;
		if (afhds2a_apply_sensor(&tmp, id, b + pos + 3, (int)slen))
			valid_slots++;
		pos += 3 + (int)slen;
	}
	if (valid_slots == 0)
		return 0;
	*out = tmp;
	return 1;
}

/* ---- 2. FrSky ACCST D8 parser (18 bytes dewhitened: 0x11 + 17 bytes) -------------------------- */

int rc_gfsk_parse_frsky_d8(const uint8_t *b, int len, struct esb_rc_frame *out)
{
	if (!b || !out || len < 18 || b[0] != 0x11u)
		return 0;
	uint16_t txid = (uint16_t)(((uint16_t)b[1] << 8) | b[2]);

	if (txid == 0u || txid == 0xFFFFu)
		return 0;

	/* Try D8 Uplink (8 channels, b[5] == 0x00, 12-bit channels = 1.5 * us in [1125..3375]). */
	if (b[5] == 0x00u) {
		uint16_t raw[8];
		uint16_t us[8];
		int ok = 1;

		raw[0] = (uint16_t)(b[6]  | ((uint16_t)(b[10] & 0x0Fu) << 8));
		raw[1] = (uint16_t)(b[7]  | ((uint16_t)(b[10] >> 4)    << 8));
		raw[2] = (uint16_t)(b[8]  | ((uint16_t)(b[11] & 0x0Fu) << 8));
		raw[3] = (uint16_t)(b[9]  | ((uint16_t)(b[11] >> 4)    << 8));
		raw[4] = (uint16_t)(b[12] | ((uint16_t)(b[16] & 0x0Fu) << 8));
		raw[5] = (uint16_t)(b[13] | ((uint16_t)(b[16] >> 4)    << 8));
		raw[6] = (uint16_t)(b[14] | ((uint16_t)(b[17] & 0x0Fu) << 8));
		raw[7] = (uint16_t)(b[15] | ((uint16_t)(b[17] >> 4)    << 8));

		for (int i = 0; i < 8; i++) {
			if (raw[i] < 1125u || raw[i] > 3375u) {
				ok = 0;
				break;
			}
			us[i] = (uint16_t)((raw[i] * 2u + 1u) / 3u);
		}
		if (ok) {
			memset(out, 0, sizeof(*out));
			out->proto = ESB_RC_FRSKY_D8;
			out->is_telemetry = 0;
			out->has_tx_id = 1;
			out->tx_id = txid;
			out->tx_id_bytes = 2;
			out->has_sticks = 1;
			out->roll = clampf(((float)us[0] - 1500.0f) / 500.0f, -1.0f, 1.0f);
			out->pitch = clampf(((float)us[1] - 1500.0f) / 500.0f, -1.0f, 1.0f);
			out->throttle = clampf(((float)us[2] - 1000.0f) / 1000.0f, 0.0f, 1.0f);
			out->yaw = clampf(((float)us[3] - 1500.0f) / 500.0f, -1.0f, 1.0f);
			out->num_channels = 8;
			out->ch_mask = 0x00FFu;
			for (int i = 0; i < 8; i++)
				out->channels_us[i] = us[i];
			return 1;
		}
	}

	/* D8 Downlink telemetry: b[3]=A1, b[4]=A2, b[5]=RSSI (1..120), b[6]=hub_len (0..10),
	 * b[7]=hub_seq, b[8..17]=Hub stream bytes. */
	uint8_t a1 = b[3];
	uint8_t rssi = b[5];
	uint8_t hub_len = b[6];

	if (rssi < 1u || rssi > 120u || hub_len > 10u)
		return 0;

	if (hub_len == 0u) {
		/* Pure A1/A2/RSSI frame: require plausible RX A1 voltage (~2.6..13.2V) and clean unused tail */
		int tail_clean = 1;

		for (int i = 8; i < 18; i++) {
			if (b[i] != 0x00u && b[i] != 0xFFu) {
				tail_clean = 0;
				break;
			}
		}
		if (a1 < 50u || !tail_clean)
			return 0;
	} else {
		/* Hub telemetry bytes must contain a valid 0x5E frame delimiter or follow an ongoing sequence */
		int has_delim = 0;

		for (int i = 0; i < (int)hub_len; i++) {
			if (b[8 + i] == 0x5Eu) {
				has_delim = 1;
				break;
			}
		}
		if (!has_delim && hub_len < 6u)
			return 0;
	}

	memset(out, 0, sizeof(*out));
	out->proto = ESB_RC_FRSKY_D8;
	out->is_telemetry = 1;
	out->has_tx_id = 1;
	out->tx_id = txid;
	out->tx_id_bytes = 2;
	if (a1 >= 20u) {
		uint16_t a1_mv = (uint16_t)(((uint32_t)a1 * 13200u + 127u) / 255u);

		out->has_int_vbat = 1;
		out->int_vbat_mv = a1_mv;
		out->has_vbat = 1;
		out->vbat_mv = a1_mv;
	}
	out->has_tlm_rssi = 1;
	out->tlm_rssi = (int16_t)rssi;
	out->has_lqi = 1;
	out->rx_lqi = (uint8_t)(rssi <= 100u ? rssi : 100u);
	if (hub_len > 0u) {
		memcpy(out->hub_raw, b + 8, hub_len);
		out->hub_raw_len = hub_len;
		rc_gfsk_hub_feed(out, out->hub_raw, (int)hub_len);
	}
	return 1;
}

/* ---- 3. FrSky ACCST D16 v1.x parser (30B uplink 0x1D / 15B downlink 0x0E) --------------------- */

int rc_gfsk_parse_frsky_d16(const uint8_t *b, int len, struct esb_rc_frame *out)
{
	if (!b || !out)
		return 0;

	if (len >= 30 && b[0] == 0x1Du) {
		uint32_t txid = ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | (uint32_t)b[3];

		if (txid == 0u || txid == 0xFFFFFFu)
			return 0;
		/* Reject bind packets (b[7] bit 0) and out-of-range rx_num (> 63) */
		if ((b[7] & 0x01u) != 0u || b[6] > 63u)
			return 0;

		uint16_t raw[8];
		uint16_t us[8];
		uint8_t idx[8];

		for (int k = 0; k < 4; k++) {
			int o = 9 + k * 3;
			uint16_t r0 = (uint16_t)(b[o] | ((uint16_t)(b[o + 1] & 0x0Fu) << 8));
			uint16_t r1 = (uint16_t)((b[o + 1] >> 4) | ((uint16_t)b[o + 2] << 4));

			raw[2 * k] = r0;
			raw[2 * k + 1] = r1;
		}
		for (int i = 0; i < 8; i++) {
			uint16_t v11 = (uint16_t)(raw[i] & 0x07FFu);

			if (v11 < 64u || v11 > 1984u)
				return 0;
			us[i] = (uint16_t)((v11 * 2u + 1u) / 3u + 860u);
			idx[i] = (uint8_t)(i + ((raw[i] & 0x0800u) ? 8 : 0));
		}

		memset(out, 0, sizeof(*out));
		out->proto = ESB_RC_FRSKY_D16;
		out->is_telemetry = 0;
		out->has_tx_id = 1;
		out->tx_id = txid;
		out->tx_id_bytes = 3;
		for (int i = 0; i < 8; i++) {
			uint8_t ci = idx[i];

			if (ci < ESB_RC_MAX_CHANNELS) {
				out->channels_us[ci] = us[i];
				out->ch_mask |= (uint16_t)(1u << ci);
				if ((uint8_t)(ci + 1u) > out->num_channels)
					out->num_channels = (uint8_t)(ci + 1u);
			}
		}
		if ((out->ch_mask & 0x000Fu) == 0x000Fu) {
			out->has_sticks = 1;
			out->roll = clampf(((float)out->channels_us[0] - 1500.0f) / 500.0f, -1.0f, 1.0f);
			out->pitch = clampf(((float)out->channels_us[1] - 1500.0f) / 500.0f, -1.0f, 1.0f);
			out->throttle = clampf(((float)out->channels_us[2] - 1000.0f) / 1000.0f, 0.0f, 1.0f);
			out->yaw = clampf(((float)out->channels_us[3] - 1500.0f) / 500.0f, -1.0f, 1.0f);
		}
		return 1;
	}

	if (len >= 15 && b[0] == 0x0Eu) {
		uint32_t txid = ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | (uint32_t)b[3];

		if (txid == 0u || txid == 0xFFFFFFu)
			return 0;
		uint8_t slen = (uint8_t)(b[6] & 0x07u);

		if (slen > 6u || (b[6] & 0xC0u) != 0u)
			return 0;
		uint8_t r_or_v = b[4];

		if ((r_or_v & 0x80u) == 0u && (r_or_v == 0u || r_or_v > 120u))
			return 0;

		memset(out, 0, sizeof(*out));
		out->proto = ESB_RC_FRSKY_D16;
		out->is_telemetry = 1;
		out->has_tx_id = 1;
		out->tx_id = txid;
		out->tx_id_bytes = 3;
		if ((r_or_v & 0x80u) == 0u) {
			out->has_tlm_rssi = 1;
			out->tlm_rssi = (int16_t)r_or_v;
			out->has_lqi = 1;
			out->rx_lqi = (uint8_t)(r_or_v <= 100u ? r_or_v : 100u);
		} else {
			uint16_t rx_mv = (uint16_t)(((uint32_t)(r_or_v & 0x7Fu) * 13200u + 64u) / 128u);

			if (rx_mv >= 1000u && rx_mv <= 25000u) {
				out->has_int_vbat = 1;
				out->int_vbat_mv = rx_mv;
				out->has_vbat = 1;
				out->vbat_mv = rx_mv;
			}
		}
		if (slen > 0u) {
			memcpy(out->sport_raw, b + 7, slen);
			out->sport_raw_len = slen;
			rc_gfsk_sport_feed(out, out->sport_raw, (int)slen);
		}
		return 1;
	}

	return 0;
}

/* ---- Bitstream Scanners ----------------------------------------------------------------------- */

static inline uint8_t bits_byte_msb(const uint8_t *bits, int pos)
{
	return (uint8_t)((bits[pos + 0] << 7) | (bits[pos + 1] << 6) | (bits[pos + 2] << 5) |
			 (bits[pos + 3] << 4) | (bits[pos + 4] << 3) | (bits[pos + 5] << 2) |
			 (bits[pos + 6] << 1) | bits[pos + 7]);
}

static inline int preamble_alt_ok(const uint8_t *bits, int sync_start)
{
	if (sync_start < 8)
		return 0;
	uint8_t pre = bits_byte_msb(bits, sync_start - 8);

	return (popcnt8((uint8_t)(pre ^ 0x55u)) <= 1) || (popcnt8((uint8_t)(pre ^ 0xAAu)) <= 1);
}

int rc_gfsk_scan_afhds2a_bits(const uint8_t *bits, int nbits, rc_gfsk_found_fn cb, void *ctx)
{
	if (!bits || nbits < 8 + 32 + 39 * 8)
		return 0;
	int found = 0;
	uint32_t reg = 0;

	for (int i = 0; i < nbits; i++) {
		reg = (reg << 1) | (uint32_t)(bits[i] & 1u);
		if (i < 39)
			continue;
		if (reg != 0x5475C52Au)
			continue;
		int sync_end = i + 1;
		int sync_start = sync_end - 32;

		if (sync_end + 39 * 8 > nbits)
			break;
		if (!preamble_alt_ok(bits, sync_start))
			continue;

		uint8_t raw[39];

		for (int k = 0; k < 39; k++)
			raw[k] = bits_byte_msb(bits, sync_end + k * 8);
		uint16_t rx_crc = (uint16_t)(((uint16_t)raw[37] << 8) | raw[38]);
		uint16_t c_a7105 = rc_gfsk_crc16_8005(raw, 37);
		uint16_t c_ccitt = rc_gfsk_crc16_1021(raw, 37);

		if (rx_crc != c_a7105 && rx_crc != c_ccitt)
			continue;

		struct rc_gfsk_hit hit;

		memset(&hit, 0, sizeof(hit));
		if (!rc_gfsk_parse_afhds2a(raw, 37, &hit.rc))
			continue;
		hit.proto = ESB_RC_FLYSKY_AFHDS2A;
		hit.rate_bps = 500000;
		hit.addr_len = 4;
		hit.addr[0] = (uint8_t)(hit.rc.tx_id >> 24);
		hit.addr[1] = (uint8_t)(hit.rc.tx_id >> 16);
		hit.addr[2] = (uint8_t)(hit.rc.tx_id >> 8);
		hit.addr[3] = (uint8_t)(hit.rc.tx_id & 0xFFu);
		memcpy(hit.raw, raw, 37);
		hit.raw_len = 37;
		hit.crc = rx_crc;
		hit.sample_offset = sync_start; /* bit index; caller scales to 8 Msps samples */
		found++;
		if (cb)
			cb(ctx, &hit);
		i = sync_end + 39 * 8 - 1;
		reg = 0;
	}
	return found;
}

int rc_gfsk_scan_frsky_bits(const uint8_t *bits, int nbits, rc_gfsk_found_fn cb, void *ctx)
{
	if (!bits || nbits < 8 + 16 + 15 * 8)
		return 0;
	int found = 0;
	uint32_t reg32 = 0;

	for (int i = 0; i < nbits; i++) {
		reg32 = (reg32 << 1) | (uint32_t)(bits[i] & 1u);
		if (i < 23)
			continue;
		uint16_t w16 = (uint16_t)(reg32 & 0xFFFFu);

		if (w16 != 0xD391u && w16 != 0x2941u)
			continue;
		int sync_end = i + 1;
		int sync_start = sync_end - 16;
		uint16_t prev16 = (uint16_t)((reg32 >> 16) & 0xFFFFu);
		int pre_ok = preamble_alt_ok(bits, sync_start) ||
			     (sync_start >= 24 && prev16 == w16 && preamble_alt_ok(bits, sync_start - 16));

		if (!pre_ok)
			continue;
		int avail_bytes = (nbits - sync_end) / 8;

		if (avail_bytes < 15)
			break;
		int take = avail_bytes > 30 ? 30 : avail_bytes;
		uint8_t buf[30];

		for (int k = 0; k < take; k++)
			buf[k] = bits_byte_msb(bits, sync_end + k * 8);
		rc_gfsk_pn9_cc2500(buf, take);

		struct rc_gfsk_hit hit;

		/* Case 1: FrSky D8 (0xD391 sync, length 0x11 -> 18B + 2B CC2500 CRC-16/0x8005) */
		if (w16 == 0xD391u && buf[0] == 0x11u && take >= 20) {
			uint16_t rx_crc = (uint16_t)(((uint16_t)buf[18] << 8) | buf[19]);

			if (rx_crc == rc_gfsk_crc16_8005(buf, 18)) {
				memset(&hit, 0, sizeof(hit));
				if (rc_gfsk_parse_frsky_d8(buf, 18, &hit.rc)) {
					hit.proto = ESB_RC_FRSKY_D8;
					hit.rate_bps = 100000;
					hit.addr_len = 2;
					hit.addr[0] = buf[1];
					hit.addr[1] = buf[2];
					memcpy(hit.raw, buf, 18);
					hit.raw_len = 18;
					hit.crc = rx_crc;
					hit.sample_offset = sync_start;
					found++;
					if (cb)
						cb(ctx, &hit);
					i = sync_end + 20 * 8 - 1;
					reg32 = 0;
					continue;
				}
			}
		}

		/* Case 2: FrSky D16 Uplink (0xD391 or 0x2941 sync, length 0x1D -> 30B with FrSkyX CRC at 28..29) */
		if (buf[0] == 0x1Du && take >= 30) {
			uint16_t rx_crc = (uint16_t)(((uint16_t)buf[28] << 8) | buf[29]);

			if (rx_crc == rc_gfsk_frskyx_crc(buf + 3, 25)) {
				memset(&hit, 0, sizeof(hit));
				if (rc_gfsk_parse_frsky_d16(buf, 30, &hit.rc)) {
					hit.proto = ESB_RC_FRSKY_D16;
					hit.rate_bps = 100000;
					hit.addr_len = 3;
					hit.addr[0] = buf[1];
					hit.addr[1] = buf[2];
					hit.addr[2] = buf[3];
					memcpy(hit.raw, buf, 30);
					hit.raw_len = 30;
					hit.crc = rx_crc;
					hit.sample_offset = sync_start;
					found++;
					if (cb)
						cb(ctx, &hit);
					i = sync_end + 30 * 8 - 1;
					reg32 = 0;
					continue;
				}
			}
		}

		/* Case 3: FrSky D16 Downlink (0xD391 or 0x2941 sync, length 0x0E -> 15B with FrSkyX CRC at 13..14) */
		if (buf[0] == 0x0Eu && take >= 15) {
			uint16_t rx_crc = (uint16_t)(((uint16_t)buf[13] << 8) | buf[14]);

			if (rx_crc == rc_gfsk_frskyx_crc(buf + 3, 10)) {
				memset(&hit, 0, sizeof(hit));
				if (rc_gfsk_parse_frsky_d16(buf, 15, &hit.rc)) {
					hit.proto = ESB_RC_FRSKY_D16;
					hit.rate_bps = 100000;
					hit.addr_len = 3;
					hit.addr[0] = buf[1];
					hit.addr[1] = buf[2];
					hit.addr[2] = buf[3];
					memcpy(hit.raw, buf, 15);
					hit.raw_len = 15;
					hit.crc = rx_crc;
					hit.sample_offset = sync_start;
					found++;
					if (cb)
						cb(ctx, &hit);
					i = sync_end + 15 * 8 - 1;
					reg32 = 0;
					continue;
				}
			}
		}
	}
	return found;
}

/* ---- CFO-Centered Decimating GFSK Demodulator ------------------------------------------------- */

static inline float interp_f(const float *arr, int n, float pos)
{
	if (pos <= 0.0f)
		return arr[0];
	if (pos >= (float)(n - 1))
		return arr[n - 1];
	int i = (int)pos;
	float f = pos - (float)i;

	return arr[i] + f * (arr[i + 1] - arr[i]);
}

/* Mix [lo, hi) by exp(-j * mean_w * n) and boxcar-decimate by `dec` into sc->iq_dec[]. */
static int mix_and_decimate(const rc_cf *iq, int lo, int hi, double mean_w, int dec, rc_cf *out, int max_out)
{
	int n_in = hi - lo;
	int n_out = n_in / dec;

	if (n_out > max_out)
		n_out = max_out;
	if (n_out < 16)
		return 0;

	double step_re = cos(-mean_w);
	double step_im = sin(-mean_w);
	double osc_re = 1.0, osc_im = 0.0;
	const float inv_dec = 1.0f / (float)dec;

	for (int k = 0; k < n_out; k++) {
		float sr = 0.0f, si = 0.0f;
		int base = lo + k * dec;

		for (int j = 0; j < dec; j++) {
			float xr = crealf(iq[base + j]);
			float xi = cimagf(iq[base + j]);
			float cr = (float)osc_re;
			float ci = (float)osc_im;

			sr += xr * cr - xi * ci;
			si += xr * ci + xi * cr;
			double nr = osc_re * step_re - osc_im * step_im;
			double ni = osc_re * step_im + osc_im * step_re;

			osc_re = nr;
			osc_im = ni;
		}
		out[k] = (sr * inv_dec) + (si * inv_dec) * I;
		if ((k & 255) == 255) {
			double norm = 1.0 / sqrt(osc_re * osc_re + osc_im * osc_im + 1e-30);

			osc_re *= norm;
			osc_im *= norm;
		}
	}
	return n_out;
}

/* Discriminate, refine residual CFO, gate deviation, and slice symbols with Gardner timing. */
static int demod_decimated(struct rc_gfsk_scratch *sc, int n_dec, int sps,
			   float min_dev_rad, float max_dev_rad,
			   double *res_w_out, int *start_dec_out)
{
	int nf = n_dec - 1;

	if (nf < 40 * sps)
		return 0;

	float peak_p = 0.0f;

	for (int i = 0; i < nf; i++) {
		float ar = crealf(sc->iq_dec[i + 1]), ai = cimagf(sc->iq_dec[i + 1]);
		float pr = crealf(sc->iq_dec[i]), pi = cimagf(sc->iq_dec[i]);
		float re = ar * pr + ai * pi;
		float im = ai * pr - ar * pi;
		float pv = ar * ar + ai * ai;

		sc->freq[i] = fast_atan2f(im, re);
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
	if (al - af < 36 * sps)
		return 0;

	/* 2-means FSK rail midpoint clustering over active decimated samples (L1-small <= 512 samples). */
	float fbuf[512];
	int act_len = al - af;
	int step = act_len > 512 ? (((act_len + 511) / 512) | 1) : 1;
	int vn = 0;
	float fsum = 0.0f;

	for (int i = af; i < al; i += step) {
		if (sc->pwr[i] >= p_thr && fabsf(sc->freq[i]) <= 1.8f && vn < 512) {
			fbuf[vn++] = sc->freq[i];
			fsum += sc->freq[i];
		}
	}
	if (vn < 16)
		return 0;

	float mid = fsum / (float)vn;

	for (int iter = 0; iter < 6; iter++) {
		float lo_s = 0.0f, hi_s = 0.0f;
		int lo_n = 0, hi_n = 0;
		float max_d = iter == 0 ? 1.6f : 0.90f;

		for (int i = 0; i < vn; i++) {
			float d = fabsf(fbuf[i] - mid);

			if (d > max_d)
				continue;
			if (fbuf[i] <= mid) {
				lo_s += fbuf[i];
				lo_n++;
			} else {
				hi_s += fbuf[i];
				hi_n++;
			}
		}
		if (lo_n == 0 || hi_n == 0)
			break;
		float next_mid = 0.5f * (lo_s / (float)lo_n + hi_s / (float)hi_n);

		if (fabsf(next_mid - mid) < 0.002f) {
			mid = next_mid;
			break;
		}
		mid = next_mid;
	}

	/* Mean frequency deviation gate: rejects wideband OFDM/noise and unmodulated CW. */
	float dsum = 0.0f;

	for (int i = 0; i < vn; i++)
		dsum += fabsf(fbuf[i] - mid);
	float mean_dev = dsum / (float)vn;

	if (mean_dev < min_dev_rad || mean_dev > max_dev_rad)
		return 0;

	if (res_w_out)
		*res_w_out = (double)mid;

	/* Optimal symbol phase search over up to 128 active symbols. */
	int pad = 2 * sps;
	int lo = af > pad ? af - pad : 0;
	int hi = al + pad < nf ? al + pad : nf;
	int search_hi = lo + 128 * sps;

	if (search_hi > hi)
		search_hi = hi;

	float metric[16] = { 0 };
	int nsym[16] = { 0 };
	float bias = (float)sps * mid;
	float p_thr_sym = p_thr * (float)sps * 0.5f;
	float win_f = 0.0f, win_p = 0.0f;

	for (int j = 0; j < sps; j++) {
		win_f += sc->freq[lo + j];
		win_p += sc->pwr[lo + j];
	}
	int ph = 0;

	for (int s = lo; s + sps <= search_hi; s++) {
		if (win_p >= p_thr_sym) {
			metric[ph] += fabsf(win_f - bias);
			nsym[ph]++;
		}
		if (++ph == sps)
			ph = 0;
		if (s + sps < search_hi) {
			win_f += sc->freq[s + sps] - sc->freq[s];
			win_p += sc->pwr[s + sps] - sc->pwr[s];
		}
	}

	int best_ph = 0;
	float best_m = -1.0f;

	for (int p = 0; p < sps; p++) {
		if (nsym[p] > 0) {
			float m = metric[p] / (float)nsym[p];

			if (m > best_m) {
				best_m = m;
				best_ph = p;
			}
		}
	}

	/* Slice symbols with Gardner zero-crossing timing recovery. */
	int s0 = lo + best_ph;
	float pos = (float)s0;
	const float fsps = (float)sps;
	const float fhi = (float)hi;
	int j0 = sps >> 2;
	int j1 = sps - j0;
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
		if (i0 + sps > nf)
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
				} else if (fabsf(sym) < 0.20f * fabsf(y_mid) &&
					   fabsf(prev_sym) < 0.20f * fabsf(y_mid)) {
					pos += 0.25f * fsps;
				}
			}
		}
		prev_sym = sym;
		have_prev = 1;
		pos += fsps;
	}
	return nbits;
}

struct scale_cb_ctx {
	rc_gfsk_found_fn cb;
	void *ctx;
	int lo_in;
	int start_dec;
	int dec;
	int sps;
	double cfo_hz;
};

static void on_scaled_hit(void *vctx, const struct rc_gfsk_hit *in)
{
	struct scale_cb_ctx *s = vctx;
	struct rc_gfsk_hit out = *in;

	out.sample_offset = s->lo_in + (s->start_dec + in->sample_offset * s->sps) * s->dec;
	out.cfo_hz = s->cfo_hz;
	if (s->cb)
		s->cb(s->ctx, &out);
}

int rc_gfsk_scan_iq(const rc_cf *iq, int nsamp, int act_first, int act_last,
		    double mean_w, float p_thr, struct rc_gfsk_scratch *sc,
		    rc_gfsk_found_fn cb, void *ctx)
{
	(void)p_thr;
	if (!iq || !sc || nsamp < AFHDS2A_MIN_ACT_SAMP)
		return 0;
	if (act_first < 0)
		act_first = 0;
	if (act_last <= act_first || act_last > nsamp)
		act_last = nsamp;

	int act_len = act_last - act_first;

	if (act_len < AFHDS2A_MIN_ACT_SAMP)
		return 0;

	/* Reject segments > +-850 kHz off-center (keeps +-500 kHz half-channel + +-350 kHz XTAL margin). */
	double base_cfo_hz = mean_w * (RC_FS_IN_HZ / RC_TWO_PI);

	if (fabs(base_cfo_hz) > 850000.0)
		return 0;

	int total = 0;
	int pad = 128;
	int lo = act_first > pad ? act_first - pad : 0;
	int hi = act_last + pad < nsamp ? act_last + pad : nsamp;

	/* 1. FlySky AFHDS 2A (500 kbps, +-186 kHz dev): 2x decimation -> 4.0 Msps (sps = 8). */
	{
		int n_dec = mix_and_decimate(iq, lo, hi, mean_w, 2, sc->iq_dec, RC_GFSK_DEC_MAX);
		double res_w = 0.0;
		int start_dec = 0;
		int nbits = demod_decimated(sc, n_dec, 8, 0.12f, 0.72f, &res_w, &start_dec);

		if (nbits >= 8 + 32 + 39 * 8) {
			struct scale_cb_ctx sctx = {
				.cb = cb,
				.ctx = ctx,
				.lo_in = lo,
				.start_dec = start_dec,
				.dec = 2,
				.sps = 8,
				.cfo_hz = base_cfo_hz + res_w * ((RC_FS_IN_HZ / 2.0) / RC_TWO_PI),
			};

			total += rc_gfsk_scan_afhds2a_bits(sc->bits, nbits, on_scaled_hit, &sctx);
		}
	}

	/* 2. FrSky ACCST D8 & D16 (100 kbps, +-50 kHz dev): 8x decimation -> 1.0 Msps (sps = 10).
	 *    Skip if AFHDS 2A already decoded this burst or burst is shorter than 1.25 ms. */
	if (total == 0 && act_len >= FRSKY_MIN_ACT_SAMP) {
		int n_dec = mix_and_decimate(iq, lo, hi, mean_w, 8, sc->iq_dec, RC_GFSK_DEC_MAX);
		double res_w = 0.0;
		int start_dec = 0;
		int nbits = demod_decimated(sc, n_dec, 10, 0.06f, 0.80f, &res_w, &start_dec);

		if (nbits >= 8 + 16 + 15 * 8) {
			struct scale_cb_ctx sctx = {
				.cb = cb,
				.ctx = ctx,
				.lo_in = lo,
				.start_dec = start_dec,
				.dec = 8,
				.sps = 10,
				.cfo_hz = base_cfo_hz + res_w * ((RC_FS_IN_HZ / 8.0) / RC_TWO_PI),
			};

			total += rc_gfsk_scan_frsky_bits(sc->bits, nbits, on_scaled_hit, &sctx);
		}
	}

	return total;
}

int rc_gfsk_scan_iq_auto(const rc_cf *iq, int nsamp, struct rc_gfsk_scratch *sc,
			 rc_gfsk_found_fn cb, void *ctx)
{
	if (!iq || !sc || nsamp < AFHDS2A_MIN_ACT_SAMP)
		return 0;

	/* Fast active window + rough CFO estimation directly on 8 Msps IQ (zero extra allocation). */
	float peak_p = 0.0f;

	for (int i = 0; i < nsamp; i += 4) {
		float r = crealf(iq[i]), im = cimagf(iq[i]);
		float p = r * r + im * im;

		if (p > peak_p)
			peak_p = p;
	}
	if (peak_p <= 1e-12f)
		return 0;

	float p_thr = 0.20f * peak_p;
	int af = 0, al = nsamp;

	while (af < nsamp && (crealf(iq[af]) * crealf(iq[af]) + cimagf(iq[af]) * cimagf(iq[af])) < p_thr)
		af++;
	while (al > af && (crealf(iq[al - 1]) * crealf(iq[al - 1]) + cimagf(iq[al - 1]) * cimagf(iq[al - 1])) < p_thr)
		al--;
	if (al - af < AFHDS2A_MIN_ACT_SAMP)
		return 0;

	int step = (al - af) > 1024 ? (((al - af) / 1024) | 1) : 1;
	double fsum = 0.0;
	int fn = 0;

	for (int i = af; i + 1 < al; i += step) {
		float ar = crealf(iq[i + 1]), ai = cimagf(iq[i + 1]);
		float pr = crealf(iq[i]), pi = cimagf(iq[i]);
		float p = ar * ar + ai * ai;

		if (p >= p_thr) {
			float f = fast_atan2f(ai * pr - ar * pi, ar * pr + ai * pi);

			if (fabsf(f) <= 1.2f) {
				fsum += (double)f;
				fn++;
			}
		}
	}
	double mean_w = fn > 0 ? (fsum / (double)fn) : 0.0;

	return rc_gfsk_scan_iq(iq, nsamp, af, al, mean_w, p_thr, sc, cb, ctx);
}
