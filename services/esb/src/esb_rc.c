// SPDX-License-Identifier: MIT
/*
 * Toy / Micro-Drone ESB & XN297 RC Dissector (T2-05).
 *
 * Authentic passive protocol dissectors for:
 *   1. Bayang (15 B, 0xA5 sticks / 0xA2 Silverware VBat telemetry, 8-bit sum checksum)
 *   2. SymaX  (10 B, XOR + 0x55 checksum, signed-magnitude AETR sticks)
 *   3. Hubsan H107 (16 B, 0x20 header, 8-bit two's-complement checksum)
 *   4. CX-10 Green/Blue (15 B, 0x55 header, four 16-bit LE sticks 1000..2000)
 *   5. H8 Mini / H8-3D (20 B, 0x13 header, 8-bit sum checksum over bytes 9..18)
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
	case ESB_RC_BAYANG: return "Bayang";
	case ESB_RC_SYMAX:  return "SymaX";
	case ESB_RC_HUBSAN: return "Hubsan";
	case ESB_RC_CX10:   return "CX-10";
	case ESB_RC_H8:     return "H8";
	default:            return "";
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

void esb_rc_merge(struct esb_rc_frame *dst, const struct esb_rc_frame *in)
{
	if (!dst || !in || in->proto == ESB_RC_NONE)
		return;
	if (dst->proto != in->proto) {
		*dst = *in;
		return;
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
	if (in->has_vbat) {
		dst->has_vbat = 1;
		dst->vbat_mv = in->vbat_mv;
		dst->rx_lqi = in->rx_lqi;
	}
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
	if (f->has_vbat) {
		esb_sb_printf(sb, ",\"vbat_mv\":%u,\"vbat_v\":%.2f,\"rx_lqi\":%u",
			      (unsigned)f->vbat_mv, (double)f->vbat_mv / 1000.0, (unsigned)f->rx_lqi);
	}
	if (rc_packets > 0) {
		esb_sb_printf(sb, ",\"pkt_rate_hz\":%.1f,\"rc_packets\":%llu",
			      (double)pkt_rate_hz, (unsigned long long)rc_packets);
	}
	esb_sb_puts(sb, "}");
}
