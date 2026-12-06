// SPDX-License-Identifier: MIT
/*
 * CC2500 & 2.4 GHz GFSK RC Protocol Extensions + Unified rc_proto_ops Dispatch (T2-07):
 *   1. Graupner HoTT    (CC2500 115.2 kbps GFSK, sync 0xD391A55A, 24B + CRC-16/0x8005)
 *      - 0x80/0x81: 8-12 ch 12-bit sticks
 *      - 0x7F/0x8D/0x8E/0x89: RX/GAM/EAM/GPS telemetry (VBat, Curr, Temp, Alt, Vario, RPM, LQ, GPS)
 *   2. Futaba S-FHSS    (CC2500 125 kbps GFSK, sync 0x817E5A3C, 20B + CRC-16/0x8005)
 *      - 0x55/0x56: 8-12 ch 12-bit packed sticks
 *   3. Futaba T-FHSS    (CC2500 250 kbps GFSK, sync 0x2DD4A55A, 24B + CRC-16/0x1021)
 *      - 0x0F: 12-ch 12-bit sticks; 0x1F: T-FHSS telemetry (VBat, Curr, Temp, Alt, Vario, RPM, LQ, GPS)
 *   4. Jeti Duplex EX   (250 kbps GFSK, sync 0x7E9F5A3C, Jeti EX CRC-8/0x07 + CRC-16/0x1021)
 *      - 0x3E: 8-16 ch sticks; 0x7E/0x9F: authentic Jeti EX typed TLV telemetry records
 */
#ifndef W1700K_RC_CC2500_EXT_H
#define W1700K_RC_CC2500_EXT_H

#include <stddef.h>
#include <stdint.h>

#include "rc_gfsk.h"

#define RC_HOTT_SYNC    0xD391A55Au
#define RC_SFHSS_SYNC   0x817E5A3Cu
#define RC_TFHSS_SYNC   0x2DD4A55Au
#define RC_JETI_EX_SYNC 0x7E9F5A3Cu

/* Uniform protocol decoder dispatch descriptor (T2-07 modular rc_proto_ops). */
struct rc_proto_ops {
	const char *name;
	int is_dsss;			/* 1 = gated by rc_dsss, 0 = gated by rc_gfsk */
	int min_act_samp;		/* minimum active burst samples @ 8.0 Msps */
	int max_act_samp;		/* maximum active burst samples @ 8.0 Msps (0 = unlimited) */
	double max_cfo_hz;
	int (*scan_iq)(const rc_cf *iq, int nsamp, int act_first, int act_last,
		       double mean_w, float p_thr, struct rc_gfsk_scratch *sc,
		       rc_gfsk_found_fn cb, void *ctx);
};

/* Authentic Jeti Duplex EX CRC-8 (poly 0x07, init 0x00, MSB-first). */
uint8_t rc_jeti_ex_crc8(const uint8_t *data, int len);

/* Payload parsers (post-CRC verification; exposed for deterministic unit & fuzz tests). */
int rc_parse_hott(const uint8_t *payload, int len, struct esb_rc_frame *out);
int rc_parse_sfhss(const uint8_t *payload, int len, struct esb_rc_frame *out);
int rc_parse_tfhss(const uint8_t *payload, int len, struct esb_rc_frame *out);
int rc_parse_jeti_ex(const uint8_t *payload, int len, struct esb_rc_frame *out);

/* Bitstream scanners (sync word + CRC-16 + optional EX CRC-8 + parser). */
int rc_scan_hott_bits(const uint8_t *bits, int nbits, rc_gfsk_found_fn cb, void *ctx);
int rc_scan_sfhss_bits(const uint8_t *bits, int nbits, rc_gfsk_found_fn cb, void *ctx);
int rc_scan_tfhss_bits(const uint8_t *bits, int nbits, rc_gfsk_found_fn cb, void *ctx);
int rc_scan_jeti_ex_bits(const uint8_t *bits, int nbits, rc_gfsk_found_fn cb, void *ctx);

/* End-to-end 8.0 Msps IQ burst scanner for HoTT (115.2k), S-FHSS (125k), T-FHSS & Jeti EX (250k). */
int rc_cc2500_ext_scan_iq(const rc_cf *iq, int nsamp, int act_first, int act_last,
			  double mean_w, float p_thr, struct rc_gfsk_scratch *sc,
			  rc_gfsk_found_fn cb, void *ctx);

/* Convenience auto-CFO wrapper for standalone unit tests. */
int rc_cc2500_ext_scan_iq_auto(const rc_cf *iq, int nsamp, struct rc_gfsk_scratch *sc,
			       rc_gfsk_found_fn cb, void *ctx);

/* Unified T2-06 + T2-07 rc_proto_ops dispatch across AFHDS2A/FrSky, HoTT/S-FHSS/T-FHSS/Jeti, & DSM2/DSMX. */
int rc_multi_scan_iq(const rc_cf *iq, int nsamp, int act_first, int act_last,
		     double mean_w, float p_thr, int enable_gfsk, int enable_dsss,
		     struct rc_gfsk_scratch *sc, rc_gfsk_found_fn cb, void *ctx);

#endif /* W1700K_RC_CC2500_EXT_H */
