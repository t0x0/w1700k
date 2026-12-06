// SPDX-License-Identifier: MIT
/*
 * Toy / Micro-Drone ESB & XN297 RC Dissector (T2-05):
 *   Bayang (15B), SymaX (10B), Hubsan H107 (16B), CX-10 Green/Blue (15B), H8 Mini/3D (20B).
 *
 * Pure passive payload dissector with strict checksum & range verification (<1% CPU, zero alloc).
 */
#ifndef W1700K_ESB_RC_H
#define W1700K_ESB_RC_H

#include <stddef.h>
#include <stdint.h>

struct esb_sb;

enum esb_rc_proto {
	ESB_RC_NONE = 0,
	ESB_RC_BAYANG = 1,
	ESB_RC_SYMAX = 2,
	ESB_RC_HUBSAN = 3,
	ESB_RC_CX10 = 4,
	ESB_RC_H8 = 5
};

#define ESB_RC_FLAG_FLIP     (1u << 0)
#define ESB_RC_FLAG_RTH      (1u << 1)
#define ESB_RC_FLAG_HEADLESS (1u << 2)
#define ESB_RC_FLAG_EXPERT   (1u << 3)
#define ESB_RC_FLAG_VIDEO    (1u << 4)
#define ESB_RC_FLAG_PICTURE  (1u << 5)
#define ESB_RC_FLAG_LED      (1u << 6)
#define ESB_RC_FLAG_INVERTED (1u << 7)

struct esb_rc_frame {
	enum esb_rc_proto proto;
	int is_telemetry;		/* 1 for Bayang 0xA2 telemetry, 0 for control sticks */
	int has_sticks;			/* 1 if throttle/yaw/pitch/roll are populated */
	float throttle;			/* [0.0 .. 1.0] */
	float yaw;			/* [-1.0 .. +1.0] */
	float pitch;			/* [-1.0 .. +1.0] */
	float roll;			/* [-1.0 .. +1.0] */
	uint32_t flags;			/* ESB_RC_FLAG_* bitmask */
	int has_trims;
	int8_t trim_roll;
	int8_t trim_pitch;
	int8_t trim_yaw;
	int has_vbat;
	uint16_t vbat_mv;		/* battery voltage in millivolts */
	uint8_t rx_lqi;			/* optional RX link quality / packets per sec */
};

/* Human-readable protocol name ("Bayang", "SymaX", "Hubsan", "CX-10", "H8", or ""). */
const char *esb_rc_proto_name(enum esb_rc_proto proto);

/* Decode a single ESB/XN297 payload into `out`.
 * Returns 1 if payload matches a supported micro-drone protocol with valid checksum/bounds, 0 otherwise. */
int esb_rc_decode(const uint8_t *payload, int payload_len, struct esb_rc_frame *out);

/* Merge newly decoded frame `in` into persistent per-device state `dst`
 * (preserves sticks when telemetry arrives, preserves VBat when control packets arrive). */
void esb_rc_merge(struct esb_rc_frame *dst, const struct esb_rc_frame *in);

/* Append JSON object for `f` into `sb` (caller writes key prefix e.g. `"rc":`). */
void esb_rc_format_json(const struct esb_rc_frame *f, float pkt_rate_hz,
			uint64_t rc_packets, struct esb_sb *sb);

#endif /* W1700K_ESB_RC_H */
