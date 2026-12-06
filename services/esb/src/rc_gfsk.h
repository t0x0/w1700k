// SPDX-License-Identifier: MIT
/*
 * Wideband Plaintext GFSK RC Demodulator & Protocol Parsers (T2-06):
 *   1. FlySky AFHDS 2A (A7105, 500 kbps GFSK, +-186 kHz dev, sync 0x5475C52A, 37B + CRC-16)
 *      - 0x58: 14-channel PWM us sticks (1000..2000), TX_ID, RX_ID
 *      - 0xAA / 0xAC: i-BUS telemetry (Int/Ext VBat, RSSI, Noise, SNR, Err%, Temp, RPM, Alt, GPS)
 *   2. FrSky ACCST D8 (CC2500, 100 kbps 2-FSK, +-50 kHz dev, sync 0xD391, PN9, CRC-16/0x8005)
 *      - 0x11 uplink: 8-channel 12-bit packed sticks
 *      - 0x11 downlink: A1/A2/RSSI + 0x5E Hub telemetry (VFAS, Curr, Baro Alt, GPS, Temp, RPM)
 *   3. FrSky ACCST D16 v1.x (CC2500, 100 kbps 2-FSK, +-50 kHz dev, sync 0xD391/0x2941, PN9, CRC 0x1189)
 *      - 0x1D uplink: 8/16-channel 12-bit packed sticks (lower/upper bank bit)
 *      - 0x0E downlink: RSSI/RxBt + S.Port telemetry (VFAS, Curr, Alt, Vario, GPS, Temp, RPM, RSSI)
 */
#ifndef W1700K_RC_GFSK_H
#define W1700K_RC_GFSK_H

#include <complex.h>
#include <stddef.h>
#include <stdint.h>

#include "esb_rc.h"

typedef float _Complex rc_cf;

/* Decimated baseband scratch buffers (allocated once per worker thread; zero per-burst malloc). */
#define RC_GFSK_DEC_MAX  32768
#define RC_GFSK_BITS_MAX 8192

struct rc_gfsk_scratch {
	rc_cf iq_dec[RC_GFSK_DEC_MAX];
	float freq[RC_GFSK_DEC_MAX];
	float pwr[RC_GFSK_DEC_MAX];
	uint8_t bits[RC_GFSK_BITS_MAX];
};

struct rc_gfsk_hit {
	enum esb_rc_proto proto;
	int rate_bps;			/* 500000 (AFHDS 2A) or 100000 (FrSky D8/D16) */
	uint8_t addr[5];		/* protocol TX ID bytes */
	int addr_len;			/* 4 (AFHDS 2A), 2 (FrSky D8), or 3 (FrSky D16) */
	uint8_t raw[37];		/* raw dewhitened payload bytes */
	int raw_len;
	uint16_t crc;
	int sample_offset;		/* sample offset within the input 8 Msps IQ buffer */
	double cfo_hz;			/* refined CFO estimate in Hz */
	struct esb_rc_frame rc;
};

typedef void (*rc_gfsk_found_fn)(void *ctx, const struct rc_gfsk_hit *hit);

struct rc_gfsk_scratch *rc_gfsk_scratch_new(void);
void rc_gfsk_scratch_free(struct rc_gfsk_scratch *sc);

/* ---- Wire-level primitives (exposed for deterministic unit testing) --------------------------- */

/* TI CC2500 PN9 data whitening (x^9 + x^5 + 1, init 0x1FF): symmetric XOR in-place. */
void rc_gfsk_pn9_cc2500(uint8_t *buf, int len);

/* CRC-16/0x8005 init 0xFFFF MSB-first (A7105 & CC2500 hardware CRC-16). */
uint16_t rc_gfsk_crc16_8005(const uint8_t *data, int len);

/* CRC-16-CCITT/0x1021 init 0xFFFF MSB-first. */
uint16_t rc_gfsk_crc16_1021(const uint8_t *data, int len);

/* FrSky ACCST D16 (FrSkyX) nibble-table CRC-16 (0x1189 / 0x1081). */
uint16_t rc_gfsk_frskyx_crc(const uint8_t *data, int len);

/* ---- Payload & Telemetry Stream Parsers ------------------------------------------------------- */

/* Parse a CRC-verified 37-byte FlySky AFHDS 2A payload (0x58 sticks, 0xAA/0xAC i-BUS telemetry). */
int rc_gfsk_parse_afhds2a(const uint8_t *payload, int len, struct esb_rc_frame *out);

/* Parse a CRC-verified 18-byte dewhitened FrSky D8 frame (0x11 uplink sticks or downlink Hub). */
int rc_gfsk_parse_frsky_d8(const uint8_t *frame, int len, struct esb_rc_frame *out);

/* Parse a CRC-verified dewhitened FrSky D16 frame (0x1D 30B uplink sticks or 0x0E 15B downlink S.Port). */
int rc_gfsk_parse_frsky_d16(const uint8_t *frame, int len, struct esb_rc_frame *out);

/* Feed incremental FrSky D8 Hub (0x5E) or D16 S.Port (0x7E) telemetry bytes into persistent state. */
static inline int rc_gfsk_hub_feed(struct esb_rc_frame *dst, const uint8_t *bytes, int len)
{
	return esb_rc_hub_feed(dst, bytes, len);
}

static inline int rc_gfsk_sport_feed(struct esb_rc_frame *dst, const uint8_t *bytes, int len)
{
	return esb_rc_sport_feed(dst, bytes, len);
}

/* ---- Bitstream Scanners ----------------------------------------------------------------------- */

int rc_gfsk_scan_afhds2a_bits(const uint8_t *bits, int nbits, rc_gfsk_found_fn cb, void *ctx);
int rc_gfsk_scan_frsky_bits(const uint8_t *bits, int nbits, rc_gfsk_found_fn cb, void *ctx);

/* ---- End-to-End 8 Msps IQ Burst Scanner ------------------------------------------------------- */

/* Scan an 8.0 Msps complex IQ burst segment [act_first, act_last) with rough CFO `mean_w` (rad/sample)
 * for FlySky AFHDS 2A (500 kbps) and FrSky ACCST D8/D16 (100 kbps).
 * Returns total number of validated RC/telemetry frames decoded. */
int rc_gfsk_scan_iq(const rc_cf *iq, int nsamp, int act_first, int act_last,
		    double mean_w, float p_thr, struct rc_gfsk_scratch *sc,
		    rc_gfsk_found_fn cb, void *ctx);

/* Convenience wrapper for standalone callers/tests that do not precompute mean_w / active window. */
int rc_gfsk_scan_iq_auto(const rc_cf *iq, int nsamp, struct rc_gfsk_scratch *sc,
			 rc_gfsk_found_fn cb, void *ctx);

#endif /* W1700K_RC_GFSK_H */
