// SPDX-License-Identifier: MIT
/*
 * Multi-Protocol 2.4 GHz RC Dissector & Normalized JSON Formatter (T2-05 + T2-06).
 *
 * Authentic passive protocol dissectors for ESB / XN297 micro-drones:
 *   1. Bayang (15 B, 0xA5 sticks / 0xA2 Silverware VBat telemetry, 8-bit sum checksum)
 *   2. SymaX  (10 B, XOR + 0x55 checksum, signed-magnitude AETR sticks)
 *   3. Hubsan H107 (16 B, 0x20 header, 8-bit two's-complement checksum)
 *   4. CX-10 Green/Blue (15 B, 0x55 header, four 16-bit LE sticks 1000..2000)
 *   5. H8 Mini / H8-3D (20 B, 0x13 header, 8-bit sum checksum over bytes 9..18)
 *
 * Also normalizes, merges, and formats frames decoded by rc_gfsk.c:
 *   6. FlySky AFHDS 2A (FLYSKY_AFHDS2A)
 *   7. FrSky ACCST D8  (FRSKY_D8)
 *   8. FrSky ACCST D16 (FRSKY_D16)
 */
#include "esb_rc.h"
#include "esb.h"

#include <string.h>

static float clampf(float v, float lo, float hi)
{
	if (v < lo)
		return lo;
	if (v > hi)
		return hi;
	return v;
}

static float norm_signed_mag8(uint8_t b, float scale)
{
	int mag = (int)(b & 0x7fu);
	int signed_val = (b & 0x80u) ? -mag : mag;

	return clampf((float)signed_val / scale, -1.0f, 1.0f);
}

const char *esb_rc_proto_name(enum esb_rc_proto proto)
{
	switch (proto) {
	case ESB_RC_BAYANG:         return "Bayang";
	case ESB_RC_SYMAX:          return "SymaX";
	case ESB_RC_HUBSAN:         return "Hubsan";
	case ESB_RC_CX10:           return "CX-10";
	case ESB_RC_H8:             return "H8";
	case ESB_RC_FLYSKY_AFHDS2A: return "FLYSKY_AFHDS2A";
	case ESB_RC_FRSKY_D8:       return "FRSKY_D8";
	case ESB_RC_FRSKY_D16:      return "FRSKY_D16";
	case ESB_RC_DSM2:           return "DSM2";
	case ESB_RC_DSMX:           return "DSMX";
	case ESB_RC_HOTT:           return "HOTT";
	case ESB_RC_SFHSS:          return "SFHSS";
	case ESB_RC_TFHSS:          return "TFHSS";
	case ESB_RC_JETI_EX:        return "JETI_EX";
	default:                    return "";
	}
}

const char *esb_rc_proto_slug(enum esb_rc_proto proto)
{
	switch (proto) {
	case ESB_RC_BAYANG:         return "bayang";
	case ESB_RC_SYMAX:          return "symax";
	case ESB_RC_HUBSAN:         return "hubsan";
	case ESB_RC_CX10:           return "cx10";
	case ESB_RC_H8:             return "h8";
	case ESB_RC_FLYSKY_AFHDS2A: return "flysky_afhds2a";
	case ESB_RC_FRSKY_D8:       return "frsky_d8";
	case ESB_RC_FRSKY_D16:      return "frsky_d16";
	case ESB_RC_DSM2:           return "dsm2";
	case ESB_RC_DSMX:           return "dsmx";
	case ESB_RC_HOTT:           return "hott";
	case ESB_RC_SFHSS:          return "sfhss";
	case ESB_RC_TFHSS:          return "tfhss";
	case ESB_RC_JETI_EX:        return "jeti_ex";
	default:                    return "";
	}
}

/* 1. Bayang (15-byte payload, 8-bit additive sum of bytes 0..13 == byte 14).
 *    - 0xA5: 10-bit big-endian AETR sticks (0..1023), flags (flip/RTH/headless/expert/video/pic/inv)
 *    - 0xA2: Silverware telemetry (VBat in 10 mV units at bytes 3..4 / 5..6, RX LQI at byte 7) */
static int decode_bayang(const uint8_t *b, int len, struct esb_rc_frame *out)
{
	if (len != 15)
		return 0;
	if (b[0] != 0xA5u && b[0] != 0xA2u)
		return 0;

	uint8_t sum = 0;

	for (int i = 0; i < 14; i++)
		sum = (uint8_t)(sum + b[i]);
	if (sum != b[14])
		return 0;

	if (b[0] == 0xA2u) {
		uint16_t raw_v = (uint16_t)(((uint16_t)b[3] << 8) | b[4]);
		uint16_t comp_v = (uint16_t)(((uint16_t)b[5] << 8) | b[6]);
		uint16_t pick = raw_v ? raw_v : comp_v;
		uint16_t vbat_mv = 0;

		if (pick >= 200u && pick <= 1800u)
			vbat_mv = (uint16_t)(pick * 10u);
		else if (pick >= 2500u && pick <= 18000u)
			vbat_mv = pick;
		else
			return 0;

		/* Silverware telemetry leaves upper reserved bytes 9..13 zero */
		if (b[9] != 0 || b[10] != 0 || b[11] != 0 || b[12] != 0 || b[13] != 0)
			return 0;

		memset(out, 0, sizeof(*out));
		out->proto = ESB_RC_BAYANG;
		out->is_telemetry = 1;
		out->has_sticks = 0;
		out->has_vbat = 1;
		out->vbat_mv = vbat_mv;
		out->has_lqi = 1;
		out->rx_lqi = b[7];
		return 1;
	}

	/* 0xA5 control frame: reject unused flag bits (b[1] bits 2,4 and b[2] upper nibble) */
	if ((b[1] & 0x14u) != 0 || (b[2] & 0xF0u) != 0)
		return 0;

	uint16_t roll = (uint16_t)(((uint16_t)(b[4] & 0x03u) << 8) | b[5]);
	uint16_t pitch = (uint16_t)(((uint16_t)(b[6] & 0x03u) << 8) | b[7]);
	uint16_t thr = (uint16_t)(((uint16_t)(b[8] & 0x03u) << 8) | b[9]);
	uint16_t yaw = (uint16_t)(((uint16_t)(b[10] & 0x03u) << 8) | b[11]);

	memset(out, 0, sizeof(*out));
	out->proto = ESB_RC_BAYANG;
	out->is_telemetry = 0;
	out->has_sticks = 1;
	out->throttle = clampf((float)thr / 1023.0f, 0.0f, 1.0f);
	out->roll = clampf(((float)roll - 511.5f) / 511.5f, -1.0f, 1.0f);
	out->pitch = clampf(((float)pitch - 511.5f) / 511.5f, -1.0f, 1.0f);
	out->yaw = clampf(((float)yaw - 511.5f) / 511.5f, -1.0f, 1.0f);

	uint32_t fl = 0;

	if (b[1] & 0x08u)
		fl |= ESB_RC_FLAG_FLIP;
	if (b[1] & 0x80u)
		fl |= ESB_RC_FLAG_RTH;
	if (b[1] & 0x02u)
		fl |= ESB_RC_FLAG_HEADLESS;
	if (b[1] & 0x40u)
		fl |= ESB_RC_FLAG_VIDEO;
	if (b[1] & 0x20u)
		fl |= ESB_RC_FLAG_PICTURE;
	if (b[1] & 0x01u)
		fl |= ESB_RC_FLAG_INVERTED;
	if ((b[2] & 0x03u) != 0 || b[3] == 0xFAu)
		fl |= ESB_RC_FLAG_EXPERT;
	out->flags = fl;
	return 1;
}

/* 2. SymaX (10-byte payload, XOR(b[0..8]) + 0x55 == b[9], signed-magnitude AETR sticks). */
static int decode_symax(const uint8_t *b, int len, struct esb_rc_frame *out)
{
	if (len != 10)
		return 0;
	/* Ignore SymaX bind packets (0xAA 0xAA 0xAA in bytes 5..7) */
	if (b[5] == 0xAAu && b[6] == 0xAAu && b[7] == 0xAAu)
		return 0;
	/* Standard SymaX data frames keep b[8]==0 and lower 6 bits of b[7]==0 */
	if (b[8] != 0x00u || (b[7] & 0x3Fu) != 0)
		return 0;

	uint8_t x = b[0];

	for (int i = 1; i < 9; i++)
		x ^= b[i];
	if ((uint8_t)(x + 0x55u) != b[9])
		return 0;

	memset(out, 0, sizeof(*out));
	out->proto = ESB_RC_SYMAX;
	out->has_sticks = 1;
	out->throttle = clampf((float)b[0] / 255.0f, 0.0f, 1.0f);
	out->pitch = norm_signed_mag8(b[1], 127.0f);
	out->yaw = norm_signed_mag8(b[2], 127.0f);
	out->roll = norm_signed_mag8(b[3], 127.0f);

	uint32_t fl = 0;

	if (b[4] & 0x80u)
		fl |= ESB_RC_FLAG_VIDEO;
	if (b[4] & 0x40u)
		fl |= ESB_RC_FLAG_PICTURE;
	if ((b[6] & 0x40u) || (b[7] & 0x40u))
		fl |= ESB_RC_FLAG_FLIP;
	if (b[7] & 0x80u)
		fl |= ESB_RC_FLAG_HEADLESS;
	if ((b[5] & 0xC0u) == 0xC0u || (b[6] & 0x80u))
		fl |= ESB_RC_FLAG_EXPERT;
	out->flags = fl;
	return 1;
}

/* 3. Hubsan H107 (16-byte payload, 0x20 header, zeroed odd bytes 1/3/5/7, 2's-comp sum == 0). */
static int decode_hubsan(const uint8_t *b, int len, struct esb_rc_frame *out)
{
	if (len != 16)
		return 0;
	if (b[0] != 0x20u || b[1] != 0x00u || b[3] != 0x00u || b[5] != 0x00u || b[7] != 0x00u)
		return 0;

	uint8_t sum = 0;

	for (int i = 0; i < 16; i++)
		sum = (uint8_t)(sum + b[i]);
	if (sum != 0)
		return 0;

	memset(out, 0, sizeof(*out));
	out->proto = ESB_RC_HUBSAN;
	out->has_sticks = 1;
	out->throttle = clampf((float)b[2] / 255.0f, 0.0f, 1.0f);
	out->yaw = clampf((128.0f - (float)b[4]) / 127.0f, -1.0f, 1.0f);
	out->pitch = clampf((128.0f - (float)b[6]) / 127.0f, -1.0f, 1.0f);
	out->roll = clampf((128.0f - (float)b[8]) / 127.0f, -1.0f, 1.0f);

	uint32_t fl = 0;

	if (b[9] & 0x04u)
		fl |= ESB_RC_FLAG_LED;
	if (b[9] & 0x08u)
		fl |= ESB_RC_FLAG_FLIP;
	if (b[9] & 0x01u)
		fl |= ESB_RC_FLAG_VIDEO;
	out->flags = fl;
	return 1;
}

/* 4. CX-10 Green/Blue (15-byte payload, 0x55 header, four 16-bit LE sticks in [1000..2000]). */
static int decode_cx10(const uint8_t *b, int len, struct esb_rc_frame *out)
{
	if (len != 15 || b[0] != 0x55u)
		return 0;
	if ((b[12] & 0xE0u) != 0 || (b[13] & 0xC0u) != 0 || (b[13] & 0x03u) > 2u || (b[14] & 0xF8u) != 0)
		return 0;

	uint16_t ail = (uint16_t)((uint16_t)b[5] | ((uint16_t)b[6] << 8));
	uint16_t ele = (uint16_t)((uint16_t)b[7] | ((uint16_t)b[8] << 8));
	uint16_t thr = (uint16_t)((uint16_t)b[9] | ((uint16_t)b[10] << 8));
	uint16_t rud = (uint16_t)((uint16_t)b[11] | ((uint16_t)(b[12] & 0x0Fu) << 8));

	if (ail < 1000u || ail > 2000u || ele < 1000u || ele > 2000u ||
	    thr < 1000u || thr > 2000u || rud < 1000u || rud > 2000u)
		return 0;

	memset(out, 0, sizeof(*out));
	out->proto = ESB_RC_CX10;
	out->has_sticks = 1;
	out->throttle = clampf(((float)thr - 1000.0f) / 1000.0f, 0.0f, 1.0f);
	out->roll = clampf(((float)ail - 1500.0f) / 500.0f, -1.0f, 1.0f);
	out->pitch = clampf(((float)ele - 1500.0f) / 500.0f, -1.0f, 1.0f);
	out->yaw = clampf(((float)rud - 1500.0f) / 500.0f, -1.0f, 1.0f);

	uint32_t fl = 0;

	if ((b[12] & 0x10u) || (b[13] & 0x04u))
		fl |= ESB_RC_FLAG_FLIP;
	if ((b[13] & 0x03u) == 2u)
		fl |= ESB_RC_FLAG_EXPERT;
	if ((b[13] & 0x08u) || (b[14] & 0x01u))
		fl |= ESB_RC_FLAG_HEADLESS;
	if ((b[13] & 0x10u) || (b[14] & 0x02u))
		fl |= ESB_RC_FLAG_VIDEO;
	if (b[13] & 0x20u)
		fl |= ESB_RC_FLAG_PICTURE;
	out->flags = fl;
	return 1;
}

/* 5. H8 Mini / H8-3D (20-byte payload, 0x13 header, sum(b[9..18]) == b[19]). */
static int decode_h8(const uint8_t *b, int len, struct esb_rc_frame *out)
{
	if (len != 20 || b[0] != 0x13u)
		return 0;
	if (b[6] != 0x00u || b[7] != 0x00u || b[16] != 0x00u)
		return 0;
	if (b[13] > 0x3Fu || b[14] > 0x3Fu || b[15] > 0x3Fu)
		return 0;

	uint8_t sum = 0;

	for (int i = 9; i <= 18; i++)
		sum = (uint8_t)(sum + b[i]);
	if (sum != b[19])
		return 0;

	memset(out, 0, sizeof(*out));
	out->proto = ESB_RC_H8;
	out->has_sticks = 1;
	out->throttle = clampf((float)b[9] / 255.0f, 0.0f, 1.0f);
	out->yaw = norm_signed_mag8(b[10], 60.0f);
	out->pitch = clampf(((float)b[11] - 128.0f) / 127.0f, -1.0f, 1.0f);
	out->roll = clampf(((float)b[12] - 128.0f) / 127.0f, -1.0f, 1.0f);

	out->has_trims = 1;
	out->trim_pitch = (int8_t)((int)b[13] - 0x20);
	out->trim_roll = (int8_t)((int)b[14] - 0x20);
	out->trim_yaw = (int8_t)((int)b[15] - 0x20);

	uint32_t fl = 0;

	if (b[17] & 0x01u)
		fl |= ESB_RC_FLAG_FLIP;
	if (b[17] & 0x02u)
		fl |= ESB_RC_FLAG_EXPERT;
	if (b[17] & 0x04u)
		fl |= ESB_RC_FLAG_LED;
	if ((b[17] & 0x10u) || (b[18] & 0x08u))
		fl |= ESB_RC_FLAG_HEADLESS;
	if ((b[17] & 0x20u) || (b[18] & 0x04u))
		fl |= ESB_RC_FLAG_RTH;
	if (b[18] & 0x10u)
		fl |= ESB_RC_FLAG_VIDEO;
	if (b[18] & 0x20u)
		fl |= ESB_RC_FLAG_PICTURE;
	out->flags = fl;
	return 1;
}

int esb_rc_decode(const uint8_t *payload, int payload_len, struct esb_rc_frame *out)
{
	if (!payload || !out || payload_len < 10 || payload_len > ESB_PAYLOAD_MAX)
		return 0;
	if (payload_len == 15) {
		if (decode_bayang(payload, payload_len, out))
			return 1;
		return decode_cx10(payload, payload_len, out);
	}
	if (payload_len == 10)
		return decode_symax(payload, payload_len, out);
	if (payload_len == 16)
		return decode_hubsan(payload, payload_len, out);
	if (payload_len == 20)
		return decode_h8(payload, payload_len, out);
	return 0;
}

static inline uint16_t rc_rd_le16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t rc_rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ---- Telemetry sub-stream decoders (FrSky D8 Hub 0x5E & FrSky D16 S.Port 0x7E) ----------------- */

static double hub_ddmm_to_deg(uint16_t bp, uint16_t ap, int neg)
{
	int deg = (int)(bp / 100u);
	double min = (double)(bp % 100u) + (double)ap * 1e-4;
	double v = (double)deg + min / 60.0;

	return neg ? -v : v;
}

static int hub_apply_kv(struct esb_rc_frame *dst, uint8_t id, uint16_t raw)
{
	int16_t sraw = (int16_t)raw;
	struct esb_rc_stream *st = &dst->stream;

	switch (id) {
	case 0x39u: /* VFAS battery voltage in 0.1 V (or 0.21 V legacy -> standard OpenTX 0.1 V) */
		if (raw < 10u || raw > 600u)
			return 0;
		dst->has_vbat = 1;
		dst->vbat_mv = (uint16_t)(raw * 100u);
		return 1;
	case 0x28u: /* Current in 0.1 A */
		if (raw > 3000u)
			return 0;
		dst->has_curr = 1;
		dst->curr_a = (float)raw * 0.1f;
		return 1;
	case 0x10u: /* Baro Alt integer meters */
		if (sraw < -500 || sraw > 15000)
			return 0;
		st->hub_baro_bp = sraw;
		st->hub_have_baro_bp = 1;
		dst->has_alt = 1;
		dst->alt_m = (float)sraw;
		return 1;
	case 0x21u: /* Baro Alt fractional 0.01 m */
		if (raw > 99u)
			return 0;
		if (st->hub_have_baro_bp) {
			float frac = (float)raw * 0.01f;

			dst->has_alt = 1;
			dst->alt_m = (float)st->hub_baro_bp + (st->hub_baro_bp < 0 ? -frac : frac);
		}
		return 1;
	case 0x01u: /* GPS Alt integer meters */
		if (sraw < -500 || sraw > 15000)
			return 0;
		st->hub_gps_alt_bp = sraw;
		st->hub_have_gps_alt_bp = 1;
		dst->has_gps_alt = 1;
		dst->gps_alt_m = (float)sraw;
		return 1;
	case 0x09u: /* GPS Alt decimal */
		if (raw > 99u)
			return 0;
		if (st->hub_have_gps_alt_bp) {
			float frac = (float)raw * 0.01f;

			dst->has_gps_alt = 1;
			dst->gps_alt_m = (float)st->hub_gps_alt_bp + (st->hub_gps_alt_bp < 0 ? -frac : frac);
		}
		return 1;
	case 0x13u: /* GPS Lat ddmm */
		if (raw > 9000u)
			return 0;
		st->hub_lat_bp = raw;
		st->hub_have_lat_bp = 1;
		return 1;
	case 0x1Bu: /* GPS Lat .mmmm */
		if (raw > 9999u)
			return 0;
		st->hub_lat_ap = raw;
		st->hub_have_lat_ap = 1;
		return 1;
	case 0x23u: /* GPS Lat N/S */
		if (raw != (uint16_t)'N' && raw != (uint16_t)'S')
			return 0;
		if (st->hub_have_lat_bp) {
			double lat = hub_ddmm_to_deg(st->hub_lat_bp, st->hub_have_lat_ap ? st->hub_lat_ap : 0u,
						     raw == (uint16_t)'S');

			if (lat >= -90.0 && lat <= 90.0) {
				dst->has_gps_lat = 1;
				dst->gps_lat = lat;
				if (dst->has_gps_lon)
					dst->has_gps = 1;
			}
		}
		return 1;
	case 0x12u: /* GPS Lon dddmm */
		if (raw > 18000u)
			return 0;
		st->hub_lon_bp = raw;
		st->hub_have_lon_bp = 1;
		return 1;
	case 0x1Au: /* GPS Lon .mmmm */
		if (raw > 9999u)
			return 0;
		st->hub_lon_ap = raw;
		st->hub_have_lon_ap = 1;
		return 1;
	case 0x22u: /* GPS Lon E/W */
		if (raw != (uint16_t)'E' && raw != (uint16_t)'W')
			return 0;
		if (st->hub_have_lon_bp) {
			double lon = hub_ddmm_to_deg(st->hub_lon_bp, st->hub_have_lon_ap ? st->hub_lon_ap : 0u,
						     raw == (uint16_t)'W');

			if (lon >= -180.0 && lon <= 180.0) {
				dst->has_gps_lon = 1;
				dst->gps_lon = lon;
				if (dst->has_gps_lat)
					dst->has_gps = 1;
			}
		}
		return 1;
	case 0x11u: /* GPS Speed knots integer */
		if (raw > 500u)
			return 0;
		st->hub_spd_bp = raw;
		dst->has_gps_speed = 1;
		dst->gps_speed_mps = (float)raw * 0.514444f;
		return 1;
	case 0x02u: /* Temp1 in deg C */
		if (sraw < -40 || sraw > 150)
			return 0;
		dst->has_temp = 1;
		dst->temp_c = (float)sraw;
		return 1;
	case 0x03u: /* RPM (x60) */
		dst->has_rpm = 1;
		dst->rpm = (uint32_t)raw * 60u;
		return 1;
	default:
		return 0;
	}
}

int esb_rc_hub_feed(struct esb_rc_frame *dst, const uint8_t *bytes, int len)
{
	if (!dst || !bytes || len <= 0)
		return 0;
	struct esb_rc_stream *st = &dst->stream;
	int decoded = 0;

	for (int i = 0; i < len; i++) {
		uint8_t b = bytes[i];

		if (b == 0x5Eu) {
			if (st->hub_in_frame && st->hub_len == 3) {
				uint16_t val = (uint16_t)((uint16_t)st->hub_buf[1] | ((uint16_t)st->hub_buf[2] << 8));

				if (hub_apply_kv(dst, st->hub_buf[0], val))
					decoded++;
			}
			st->hub_in_frame = 1;
			st->hub_len = 0;
			st->hub_esc = 0;
			continue;
		}
		if (!st->hub_in_frame)
			continue;
		if (b == 0x5Du) {
			st->hub_esc = 1;
			continue;
		}
		if (st->hub_esc) {
			b ^= 0x60u;
			st->hub_esc = 0;
		}
		if (st->hub_len < sizeof(st->hub_buf)) {
			st->hub_buf[st->hub_len++] = b;
		} else {
			st->hub_in_frame = 0;
			st->hub_len = 0;
		}
	}
	return decoded;
}

static int sport_crc_ok(const uint8_t p[8])
{
	uint16_t sum = 0;

	for (int i = 0; i < 8; i++) {
		sum = (uint16_t)(sum + p[i]);
		sum = (uint16_t)((sum & 0xFFu) + (sum >> 8));
	}
	return (sum & 0xFFu) == 0xFFu;
}

static int sport_apply_frame(struct esb_rc_frame *dst, const uint8_t p[8])
{
	if (p[0] != 0x10u || !sport_crc_ok(p))
		return 0;
	uint16_t data_id = rc_rd_le16(p + 1);
	uint32_t uval = rc_rd_le32(p + 3);
	int32_t sval = (int32_t)uval;

	if ((data_id & 0xFFF0u) == 0x0210u) {
		/* VFAS: 0.01 V (10 mV) */
		if (uval < 100u || uval > 6000u)
			return 0;
		dst->has_vbat = 1;
		dst->vbat_mv = (uint16_t)(uval * 10u);
		return 1;
	}
	if ((data_id & 0xFFF0u) == 0x0200u) {
		/* CURR: 0.1 A */
		if (uval > 3000u)
			return 0;
		dst->has_curr = 1;
		dst->curr_a = (float)uval * 0.1f;
		return 1;
	}
	if ((data_id & 0xFFF0u) == 0x0100u) {
		/* ALT: 0.01 m (cm) */
		if (sval < -50000 || sval > 1500000)
			return 0;
		dst->has_alt = 1;
		dst->alt_m = (float)sval * 0.01f;
		return 1;
	}
	if ((data_id & 0xFFF0u) == 0x0110u) {
		/* VSPD (Vario): 0.01 m/s */
		if (sval < -10000 || sval > 10000)
			return 0;
		dst->has_vario = 1;
		dst->vario_mps = (float)sval * 0.01f;
		return 1;
	}
	if ((data_id & 0xFFF0u) == 0x0800u) {
		/* GPS_LONG_LATI: bit31 = lon(1)/lat(0), bit30 = S/W(1), bits0..29 = min * 10000 */
		int is_lon = (uval & 0x80000000u) != 0;
		int is_neg = (uval & 0x40000000u) != 0;
		double deg = (double)(uval & 0x3FFFFFFFu) / 600000.0;

		if (is_neg)
			deg = -deg;
		if (is_lon) {
			if (deg < -180.0 || deg > 180.0)
				return 0;
			dst->has_gps_lon = 1;
			dst->gps_lon = deg;
		} else {
			if (deg < -90.0 || deg > 90.0)
				return 0;
			dst->has_gps_lat = 1;
			dst->gps_lat = deg;
		}
		if (dst->has_gps_lat && dst->has_gps_lon)
			dst->has_gps = 1;
		return 1;
	}
	if ((data_id & 0xFFF0u) == 0x0820u) {
		/* GPS_ALT: 0.01 m */
		if (sval < -50000 || sval > 1500000)
			return 0;
		dst->has_gps_alt = 1;
		dst->gps_alt_m = (float)sval * 0.01f;
		return 1;
	}
	if ((data_id & 0xFFF0u) == 0x0830u) {
		/* GPS_SPEED: 0.001 knots */
		if (uval > 500000u)
			return 0;
		dst->has_gps_speed = 1;
		dst->gps_speed_mps = (float)uval * 0.000514444f;
		return 1;
	}
	if ((data_id & 0xFFF0u) == 0x0400u) {
		/* T1 temperature deg C */
		if (sval < -40 || sval > 150)
			return 0;
		dst->has_temp = 1;
		dst->temp_c = (float)sval;
		return 1;
	}
	if ((data_id & 0xFFF0u) == 0x0500u) {
		/* RPM */
		if (uval > 200000u)
			return 0;
		dst->has_rpm = 1;
		dst->rpm = uval;
		return 1;
	}
	if (data_id == 0xF101u) {
		/* S.Port RSSI */
		uint32_t r = uval & 0xFFu;

		if (r > 120u)
			return 0;
		dst->has_tlm_rssi = 1;
		dst->tlm_rssi = (int16_t)r;
		dst->has_lqi = 1;
		dst->rx_lqi = (uint8_t)(r <= 100u ? r : 100u);
		return 1;
	}
	if (data_id == 0xF104u) {
		/* S.Port RX_BATT: 0.01 V or 3.3*4/255 scaling (accept 100..6000 as 10mV) */
		uint16_t mv = (uval >= 100u && uval <= 6000u) ? (uint16_t)(uval * 10u) : (uint16_t)((uval * 13200u) / 255u);

		if (mv < 1000u || mv > 60000u)
			return 0;
		dst->has_int_vbat = 1;
		dst->int_vbat_mv = mv;
		if (!dst->has_vbat) {
			dst->has_vbat = 1;
			dst->vbat_mv = mv;
		}
		return 1;
	}
	return 0;
}

static int sport_try_flush(struct esb_rc_frame *dst, struct esb_rc_stream *st)
{
	int ok = 0;

	if (st->sport_len == 9 && st->sport_buf[1] == 0x10u)
		ok = sport_apply_frame(dst, st->sport_buf + 1);
	else if (st->sport_len == 8 && st->sport_buf[0] == 0x10u)
		ok = sport_apply_frame(dst, st->sport_buf);
	st->sport_len = 0;
	st->sport_esc = 0;
	return ok;
}

int esb_rc_sport_feed(struct esb_rc_frame *dst, const uint8_t *bytes, int len)
{
	if (!dst || !bytes || len <= 0)
		return 0;
	struct esb_rc_stream *st = &dst->stream;
	int decoded = 0;

	for (int i = 0; i < len; i++) {
		uint8_t b = bytes[i];

		if (b == 0x7Eu) {
			if (st->sport_in_frame && st->sport_len >= 8)
				decoded += sport_try_flush(dst, st);
			st->sport_in_frame = 1;
			st->sport_len = 0;
			st->sport_esc = 0;
			continue;
		}
		if (!st->sport_in_frame) {
			/* Also accept delimiter-less S.Port frames starting directly with 0x10. */
			if (b == 0x10u) {
				st->sport_in_frame = 1;
				st->sport_len = 0;
				st->sport_esc = 0;
			} else {
				continue;
			}
		}
		if (b == 0x7Du) {
			st->sport_esc = 1;
			continue;
		}
		if (st->sport_esc) {
			b ^= 0x20u;
			st->sport_esc = 0;
		}
		if (st->sport_len < sizeof(st->sport_buf)) {
			st->sport_buf[st->sport_len++] = b;
			if ((st->sport_len == 8 && st->sport_buf[0] == 0x10u) ||
			    (st->sport_len == 9 && st->sport_buf[1] == 0x10u)) {
				if (sport_try_flush(dst, st)) {
					decoded++;
					st->sport_in_frame = 0;
				}
			}
		} else {
			st->sport_in_frame = 0;
			st->sport_len = 0;
		}
	}
	return decoded;
}

static void rc_stream_reset_parsers(struct esb_rc_stream *st)
{
	st->sport_len = 0;
	st->sport_esc = 0;
	st->sport_in_frame = 0;
	st->hub_len = 0;
	st->hub_esc = 0;
	st->hub_in_frame = 0;
	st->hub_have_baro_bp = 0;
	st->hub_have_gps_alt_bp = 0;
	st->hub_have_lat_bp = 0;
	st->hub_have_lat_ap = 0;
	st->hub_have_lon_bp = 0;
	st->hub_have_lon_ap = 0;
}

static void rc_stream_push_and_replay(struct esb_rc_frame *dst, uint64_t t_ns,
				      const uint8_t *raw, uint8_t len, uint8_t is_sport)
{
	if (!dst || !raw || len == 0u || len > 10u)
		return;
	struct esb_rc_stream *st = &dst->stream;
	uint64_t key = t_ns ? t_ns : (++st->seq_gen);

	/* Ignore duplicate timestamped chunk */
	for (int i = 0; i < (int)st->win_n; i++) {
		if (st->win[i].t_ns == key && st->win[i].is_sport == is_sport &&
		    st->win[i].len == len && memcmp(st->win[i].data, raw, len) == 0)
			return;
	}
	struct esb_rc_chunk ch;

	memset(&ch, 0, sizeof(ch));
	ch.t_ns = key;
	memcpy(ch.data, raw, len);
	ch.len = len;
	ch.is_sport = is_sport;

	if (st->win_n < ESB_RC_STREAM_WIN) {
		st->win[st->win_n++] = ch;
	} else if (key > st->win[0].t_ns) {
		memmove(&st->win[0], &st->win[1], (ESB_RC_STREAM_WIN - 1) * sizeof(st->win[0]));
		st->win[ESB_RC_STREAM_WIN - 1] = ch;
	} else {
		return;
	}
	/* Insertion-sort the 4-element window by t_ns */
	for (int i = 1; i < (int)st->win_n; i++) {
		struct esb_rc_chunk cur = st->win[i];
		int j = i - 1;

		while (j >= 0 && st->win[j].t_ns > cur.t_ns) {
			st->win[j + 1] = st->win[j];
			j--;
		}
		st->win[j + 1] = cur;
	}
	/* Replay the sorted window through clean parser state so out-of-order workers reassemble identically */
	rc_stream_reset_parsers(st);
	for (int i = 0; i < (int)st->win_n; i++) {
		if (st->win[i].is_sport)
			esb_rc_sport_feed(dst, st->win[i].data, (int)st->win[i].len);
		else
			esb_rc_hub_feed(dst, st->win[i].data, (int)st->win[i].len);
	}
}

void esb_rc_merge(struct esb_rc_frame *dst, const struct esb_rc_frame *in)
{
	if (!dst || !in || in->proto == ESB_RC_NONE)
		return;
	if (dst->proto != in->proto) {
		*dst = *in;
		return;
	}
	if (in->has_tx_id) {
		dst->has_tx_id = 1;
		dst->tx_id = in->tx_id;
		dst->tx_id_bytes = in->tx_id_bytes;
	}
	if (in->has_rx_id) {
		dst->has_rx_id = 1;
		dst->rx_id = in->rx_id;
	}
	if (in->has_sticks) {
		dst->has_sticks = 1;
		dst->is_telemetry = 0;
		dst->throttle = in->throttle;
		dst->yaw = in->yaw;
		dst->pitch = in->pitch;
		dst->roll = in->roll;
		dst->flags = in->flags;
		if (in->has_trims) {
			dst->has_trims = 1;
			dst->trim_roll = in->trim_roll;
			dst->trim_pitch = in->trim_pitch;
			dst->trim_yaw = in->trim_yaw;
		}
	}
	if (in->ch_mask) {
		for (int i = 0; i < ESB_RC_MAX_CHANNELS; i++) {
			if (in->ch_mask & (1u << i)) {
				dst->channels_us[i] = in->channels_us[i];
				dst->ch_mask |= (uint16_t)(1u << i);
				if ((uint8_t)(i + 1) > dst->num_channels)
					dst->num_channels = (uint8_t)(i + 1);
			}
		}
	}
	if (in->has_vbat) {
		dst->has_vbat = 1;
		dst->vbat_mv = in->vbat_mv;
	}
	if (in->has_int_vbat) {
		dst->has_int_vbat = 1;
		dst->int_vbat_mv = in->int_vbat_mv;
		if (!dst->has_vbat) {
			dst->has_vbat = 1;
			dst->vbat_mv = in->int_vbat_mv;
		}
	}
	if (in->has_curr) {
		dst->has_curr = 1;
		dst->curr_a = in->curr_a;
	}
	if (in->has_lqi) {
		dst->has_lqi = 1;
		dst->rx_lqi = in->rx_lqi;
	}
	if (in->has_tlm_rssi) {
		dst->has_tlm_rssi = 1;
		dst->tlm_rssi = in->tlm_rssi;
	}
	if (in->has_tlm_noise) {
		dst->has_tlm_noise = 1;
		dst->tlm_noise = in->tlm_noise;
	}
	if (in->has_tlm_snr) {
		dst->has_tlm_snr = 1;
		dst->tlm_snr = in->tlm_snr;
	}
	if (in->has_err_pct) {
		dst->has_err_pct = 1;
		dst->err_pct = in->err_pct;
	}
	if (in->has_fades) {
		dst->has_fades = 1;
		dst->fades = in->fades;
	}
	if (in->has_frame_losses) {
		dst->has_frame_losses = 1;
		dst->frame_losses = in->frame_losses;
	}
	if (in->has_holds) {
		dst->has_holds = 1;
		dst->holds = in->holds;
	}
	if (in->has_temp) {
		dst->has_temp = 1;
		dst->temp_c = in->temp_c;
	}
	if (in->has_rpm) {
		dst->has_rpm = 1;
		dst->rpm = in->rpm;
	}
	if (in->has_alt) {
		dst->has_alt = 1;
		dst->alt_m = in->alt_m;
	}
	if (in->has_vario) {
		dst->has_vario = 1;
		dst->vario_mps = in->vario_mps;
	}
	if (in->has_gps_lat) {
		dst->has_gps_lat = 1;
		dst->gps_lat = in->gps_lat;
	}
	if (in->has_gps_lon) {
		dst->has_gps_lon = 1;
		dst->gps_lon = in->gps_lon;
	}
	if (in->has_gps_alt) {
		dst->has_gps_alt = 1;
		dst->gps_alt_m = in->gps_alt_m;
	}
	if (in->has_gps_speed) {
		dst->has_gps_speed = 1;
		dst->gps_speed_mps = in->gps_speed_mps;
	}
	if (in->hub_raw_len > 0) {
		if (dst->stream.win_n == 0 && dst->hub_raw_len > 0)
			rc_stream_push_and_replay(dst, dst->stream_t_ns, dst->hub_raw, dst->hub_raw_len, 0);
		rc_stream_push_and_replay(dst, in->stream_t_ns, in->hub_raw, in->hub_raw_len, 0);
	}
	if (in->sport_raw_len > 0) {
		if (dst->stream.win_n == 0 && dst->sport_raw_len > 0)
			rc_stream_push_and_replay(dst, dst->stream_t_ns, dst->sport_raw, dst->sport_raw_len, 1);
		rc_stream_push_and_replay(dst, in->stream_t_ns, in->sport_raw, in->sport_raw_len, 1);
	}
	if (dst->has_gps_lat && dst->has_gps_lon)
		dst->has_gps = 1;
}

void esb_rc_backfill(struct esb_rc_frame *dst, const struct esb_rc_frame *in)
{
	if (!dst || !in || dst->proto != in->proto)
		return;
	if (!dst->has_tx_id && in->has_tx_id) {
		dst->has_tx_id = 1;
		dst->tx_id = in->tx_id;
		dst->tx_id_bytes = in->tx_id_bytes;
	}
	if (!dst->has_rx_id && in->has_rx_id) {
		dst->has_rx_id = 1;
		dst->rx_id = in->rx_id;
	}
	if (!dst->has_sticks && in->has_sticks) {
		dst->has_sticks = 1;
		dst->is_telemetry = 0;
		dst->throttle = in->throttle;
		dst->yaw = in->yaw;
		dst->pitch = in->pitch;
		dst->roll = in->roll;
		dst->flags = in->flags;
		if (in->has_trims) {
			dst->has_trims = 1;
			dst->trim_roll = in->trim_roll;
			dst->trim_pitch = in->trim_pitch;
			dst->trim_yaw = in->trim_yaw;
		}
	}
	if (in->ch_mask) {
		for (int i = 0; i < ESB_RC_MAX_CHANNELS; i++) {
			if ((in->ch_mask & (1u << i)) && !(dst->ch_mask & (1u << i))) {
				dst->channels_us[i] = in->channels_us[i];
				dst->ch_mask |= (uint16_t)(1u << i);
				if ((uint8_t)(i + 1) > dst->num_channels)
					dst->num_channels = (uint8_t)(i + 1);
			}
		}
	}
	if (!dst->has_vbat && in->has_vbat) {
		dst->has_vbat = 1;
		dst->vbat_mv = in->vbat_mv;
	}
	if (!dst->has_int_vbat && in->has_int_vbat) {
		dst->has_int_vbat = 1;
		dst->int_vbat_mv = in->int_vbat_mv;
	}
	if (!dst->has_lqi && in->has_lqi) {
		dst->has_lqi = 1;
		dst->rx_lqi = in->rx_lqi;
	}
	if (!dst->has_curr && in->has_curr) {
		dst->has_curr = 1;
		dst->curr_a = in->curr_a;
	}
	if (!dst->has_tlm_rssi && in->has_tlm_rssi) {
		dst->has_tlm_rssi = 1;
		dst->tlm_rssi = in->tlm_rssi;
	}
	if (!dst->has_tlm_noise && in->has_tlm_noise) {
		dst->has_tlm_noise = 1;
		dst->tlm_noise = in->tlm_noise;
	}
	if (!dst->has_tlm_snr && in->has_tlm_snr) {
		dst->has_tlm_snr = 1;
		dst->tlm_snr = in->tlm_snr;
	}
	if (!dst->has_err_pct && in->has_err_pct) {
		dst->has_err_pct = 1;
		dst->err_pct = in->err_pct;
	}
	if (!dst->has_fades && in->has_fades) {
		dst->has_fades = 1;
		dst->fades = in->fades;
	}
	if (!dst->has_frame_losses && in->has_frame_losses) {
		dst->has_frame_losses = 1;
		dst->frame_losses = in->frame_losses;
	}
	if (!dst->has_holds && in->has_holds) {
		dst->has_holds = 1;
		dst->holds = in->holds;
	}
	if (!dst->has_temp && in->has_temp) {
		dst->has_temp = 1;
		dst->temp_c = in->temp_c;
	}
	if (!dst->has_rpm && in->has_rpm) {
		dst->has_rpm = 1;
		dst->rpm = in->rpm;
	}
	if (!dst->has_alt && in->has_alt) {
		dst->has_alt = 1;
		dst->alt_m = in->alt_m;
	}
	if (!dst->has_vario && in->has_vario) {
		dst->has_vario = 1;
		dst->vario_mps = in->vario_mps;
	}
	if (!dst->has_gps_lat && in->has_gps_lat) {
		dst->has_gps_lat = 1;
		dst->gps_lat = in->gps_lat;
	}
	if (!dst->has_gps_lon && in->has_gps_lon) {
		dst->has_gps_lon = 1;
		dst->gps_lon = in->gps_lon;
	}
	if (!dst->has_gps_alt && in->has_gps_alt) {
		dst->has_gps_alt = 1;
		dst->gps_alt_m = in->gps_alt_m;
	}
	if (!dst->has_gps_speed && in->has_gps_speed) {
		dst->has_gps_speed = 1;
		dst->gps_speed_mps = in->gps_speed_mps;
	}
	if (in->hub_raw_len > 0) {
		if (dst->stream.win_n == 0 && dst->hub_raw_len > 0)
			rc_stream_push_and_replay(dst, dst->stream_t_ns, dst->hub_raw, dst->hub_raw_len, 0);
		rc_stream_push_and_replay(dst, in->stream_t_ns, in->hub_raw, in->hub_raw_len, 0);
	}
	if (in->sport_raw_len > 0) {
		if (dst->stream.win_n == 0 && dst->sport_raw_len > 0)
			rc_stream_push_and_replay(dst, dst->stream_t_ns, dst->sport_raw, dst->sport_raw_len, 1);
		rc_stream_push_and_replay(dst, in->stream_t_ns, in->sport_raw, in->sport_raw_len, 1);
	}
	if (dst->has_gps_lat && dst->has_gps_lon)
		dst->has_gps = 1;
}

void esb_rc_format_json(const struct esb_rc_frame *f, float pkt_rate_hz,
			uint64_t rc_packets, struct esb_sb *sb)
{
	static const struct {
		uint32_t bit;
		const char *name;
	} flag_tab[] = {
		{ ESB_RC_FLAG_FLIP,     "flip" },
		{ ESB_RC_FLAG_RTH,      "rth" },
		{ ESB_RC_FLAG_HEADLESS, "headless" },
		{ ESB_RC_FLAG_EXPERT,   "expert" },
		{ ESB_RC_FLAG_VIDEO,    "video" },
		{ ESB_RC_FLAG_PICTURE,  "picture" },
		{ ESB_RC_FLAG_LED,      "led" },
		{ ESB_RC_FLAG_INVERTED, "inverted" },
	};

	if (!f || !sb)
		return;
	esb_sb_puts(sb, "{\"protocol\":");
	esb_sb_put_json_str(sb, esb_rc_proto_name(f->proto));
	esb_sb_puts(sb, ",\"proto\":");
	esb_sb_put_json_str(sb, esb_rc_proto_slug(f->proto));
	if (f->has_tx_id) {
		int w = f->tx_id_bytes >= 2 && f->tx_id_bytes <= 4 ? (int)f->tx_id_bytes * 2 : 8;

		esb_sb_printf(sb, ",\"tx_id\":\"0x%0*x\"", w, (unsigned)f->tx_id);
	}
	if (f->has_rx_id)
		esb_sb_printf(sb, ",\"rx_id\":\"0x%08x\"", (unsigned)f->rx_id);
	esb_sb_printf(sb,
		      ",\"has_sticks\":%s,\"throttle\":%.3f,\"yaw\":%.3f,\"pitch\":%.3f,\"roll\":%.3f,"
		      "\"flags\":[",
		      f->has_sticks ? "true" : "false",
		      (double)f->throttle, (double)f->yaw, (double)f->pitch, (double)f->roll);
	int first = 1;

	for (size_t i = 0; i < sizeof(flag_tab) / sizeof(flag_tab[0]); i++) {
		if (f->flags & flag_tab[i].bit) {
			if (!first)
				esb_sb_puts(sb, ",");
			first = 0;
			esb_sb_put_json_str(sb, flag_tab[i].name);
		}
	}
	esb_sb_puts(sb, "]");
	if (f->has_trims) {
		esb_sb_printf(sb, ",\"trims\":{\"roll\":%d,\"pitch\":%d,\"yaw\":%d}",
			      (int)f->trim_roll, (int)f->trim_pitch, (int)f->trim_yaw);
	}
	if (f->num_channels > 0) {
		int nc = f->num_channels <= ESB_RC_MAX_CHANNELS ? (int)f->num_channels : ESB_RC_MAX_CHANNELS;

		esb_sb_puts(sb, ",\"channels\":[");
		for (int i = 0; i < nc; i++) {
			if (i > 0)
				esb_sb_puts(sb, ",");
			esb_sb_printf(sb, "%u", (unsigned)f->channels_us[i]);
		}
		esb_sb_puts(sb, "]");
	}
	if (f->has_vbat) {
		esb_sb_printf(sb, ",\"vbat_mv\":%u,\"vbat_v\":%.2f,\"rx_lqi\":%u",
			      (unsigned)f->vbat_mv, (double)f->vbat_mv / 1000.0, (unsigned)f->rx_lqi);
	} else if (f->has_lqi) {
		esb_sb_printf(sb, ",\"rx_lqi\":%u", (unsigned)f->rx_lqi);
	}

	int has_ext = f->has_int_vbat || f->has_curr || f->has_tlm_rssi || f->has_tlm_noise ||
		      f->has_tlm_snr || f->has_err_pct || f->has_fades || f->has_frame_losses ||
		      f->has_holds || f->has_temp || f->has_rpm ||
		      f->has_alt || f->has_vario || f->has_gps || f->has_gps_alt || f->has_gps_speed;

	if (has_ext) {
		int tf = 1;

		esb_sb_puts(sb, ",\"telemetry\":{");
		if (f->has_int_vbat) {
			esb_sb_printf(sb, "%s\"int_vbat_mv\":%u,\"int_vbat_v\":%.2f",
				      tf ? "" : ",", (unsigned)f->int_vbat_mv, (double)f->int_vbat_mv / 1000.0);
			tf = 0;
		}
		if (f->has_curr) {
			esb_sb_printf(sb, "%s\"curr_a\":%.2f", tf ? "" : ",", (double)f->curr_a);
			tf = 0;
		}
		if (f->has_tlm_rssi) {
			esb_sb_printf(sb, "%s\"rssi\":%d", tf ? "" : ",", (int)f->tlm_rssi);
			tf = 0;
		}
		if (f->has_tlm_noise) {
			esb_sb_printf(sb, "%s\"noise\":%d", tf ? "" : ",", (int)f->tlm_noise);
			tf = 0;
		}
		if (f->has_tlm_snr) {
			esb_sb_printf(sb, "%s\"snr\":%d", tf ? "" : ",", (int)f->tlm_snr);
			tf = 0;
		}
		if (f->has_err_pct) {
			esb_sb_printf(sb, "%s\"err_pct\":%u", tf ? "" : ",", (unsigned)f->err_pct);
			tf = 0;
		}
		if (f->has_fades) {
			esb_sb_printf(sb, "%s\"fades\":%u", tf ? "" : ",", (unsigned)f->fades);
			tf = 0;
		}
		if (f->has_frame_losses) {
			esb_sb_printf(sb, "%s\"frame_losses\":%u", tf ? "" : ",", (unsigned)f->frame_losses);
			tf = 0;
		}
		if (f->has_holds) {
			esb_sb_printf(sb, "%s\"holds\":%u", tf ? "" : ",", (unsigned)f->holds);
			tf = 0;
		}
		if (f->has_temp) {
			esb_sb_printf(sb, "%s\"temp_c\":%.1f", tf ? "" : ",", (double)f->temp_c);
			tf = 0;
		}
		if (f->has_rpm) {
			esb_sb_printf(sb, "%s\"rpm\":%u", tf ? "" : ",", (unsigned)f->rpm);
			tf = 0;
		}
		if (f->has_alt) {
			esb_sb_printf(sb, "%s\"alt_m\":%.2f", tf ? "" : ",", (double)f->alt_m);
			tf = 0;
		}
		if (f->has_vario) {
			esb_sb_printf(sb, "%s\"vario_mps\":%.2f", tf ? "" : ",", (double)f->vario_mps);
			tf = 0;
		}
		if (f->has_gps || f->has_gps_alt || f->has_gps_speed) {
			int gf = 1;

			esb_sb_printf(sb, "%s\"gps\":{", tf ? "" : ",");
			if (f->has_gps) {
				esb_sb_printf(sb, "\"lat\":%.7f,\"lon\":%.7f", f->gps_lat, f->gps_lon);
				gf = 0;
			}
			if (f->has_gps_alt) {
				esb_sb_printf(sb, "%s\"alt_m\":%.2f", gf ? "" : ",", (double)f->gps_alt_m);
				gf = 0;
			}
			if (f->has_gps_speed) {
				esb_sb_printf(sb, "%s\"speed_mps\":%.2f", gf ? "" : ",", (double)f->gps_speed_mps);
			}
			esb_sb_puts(sb, "}");
		}
		esb_sb_puts(sb, "}");
	}
	if (rc_packets > 0) {
		esb_sb_printf(sb, ",\"pkt_rate_hz\":%.1f,\"rc_packets\":%llu",
			      (double)pkt_rate_hz, (unsigned long long)rc_packets);
	}
	esb_sb_puts(sb, "}");
}
