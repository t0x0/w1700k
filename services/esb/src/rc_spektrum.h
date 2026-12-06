// SPDX-License-Identifier: MIT
/*
 * Spektrum DSM2 & DSMX (CYRF6936 1 Mchip/s DSSS) Demodulator & Parser (T2-07).
 *
 * Reuses the 8.0 Msps complex baseband burst from esb_ddc.c and the shared
 * worker scratch buffer (struct rc_gfsk_scratch, zero per-burst malloc):
 *   - 2x decimation -> 4.0 Msps (exact 4 samples/chip at 1 Mchip/s DSSS)
 *   - Blind 64-chip SOP correlation across all 5 CYRF6936 PN rows (both polarities)
 *   - 32-chip/nibble (64-chip/byte) 8DR PN despreading with chip-quality gate
 *   - mfg_id-seeded CRC-16/0x1021 validation (direct seed = DSMX, ~seed = DSM2)
 *   - 10-bit (DSM2) & 11-bit (DSMX) RC stick channel decoding (6-12 channels)
 *   - X-Bus / SRXL2 telemetry decoding (Flight Log fades/losses/holds/RX-V,
 *     pack VBat/Curr/Temp/RPM, baro Alt/Vario, GPS)
 */
#ifndef W1700K_RC_SPEKTRUM_H
#define W1700K_RC_SPEKTRUM_H

#include <stddef.h>
#include <stdint.h>

#include "rc_gfsk.h"

#define RC_SPEKTRUM_PN_ROWS   5
#define RC_SPEKTRUM_PN_COLS   9	/* cols 0..7 = data codes, col 8 = 64-chip SOP */
#define RC_SPEKTRUM_FRAME_LEN 18	/* 16-byte payload + 2-byte seeded CRC-16 */

/* Public CYRF6936 64-chip PN code lookup (row 0..4, col 0..8). */
uint64_t rc_spektrum_pn_code(int row, int col);

/* Seeded CYRF6936 CRC-16-CCITT (poly 0x1021, arbitrary 16-bit seed). */
uint16_t rc_spektrum_crc16(const uint8_t *data, int len, uint16_t seed);

/* Encode a 16-byte Spektrum payload + 2-byte seeded CRC-16 into 1 Mchip/s DSSS chips
 * (preamble + 64-chip SOP + 18 x 64-chip 8DR symbols). Returns number of chips written.
 * Exposed for deterministic C/Python unit & E2E IQ testing. */
int rc_spektrum_encode_chips(int row, int is_dsmx, const uint8_t payload16[16],
			     uint8_t *chips_out, int max_chips);

/* Parse a CRC-validated 16-byte Spektrum payload (control sticks or X-Bus/SRXL2 telemetry).
 * Returns 1 on valid frame, 0 otherwise. */
int rc_spektrum_parse_payload(const uint8_t payload16[16], int is_dsmx,
			      struct esb_rc_frame *out);

/* Scan a hard-sliced 1 Mchip/s chip stream for blind CYRF6936 SOP + 8DR PN frames. */
int rc_spektrum_scan_chips(const uint8_t *chips, int nchips,
			   rc_gfsk_found_fn cb, void *ctx);

/* End-to-end 8.0 Msps IQ burst scanner for Spektrum DSM2 & DSMX (uses shared rc_gfsk_scratch). */
int rc_spektrum_scan_iq(const rc_cf *iq, int nsamp, int act_first, int act_last,
			double mean_w, float p_thr, struct rc_gfsk_scratch *sc,
			rc_gfsk_found_fn cb, void *ctx);

/* Convenience auto-CFO wrapper for standalone unit tests. */
int rc_spektrum_scan_iq_auto(const rc_cf *iq, int nsamp, struct rc_gfsk_scratch *sc,
			     rc_gfsk_found_fn cb, void *ctx);

#endif /* W1700K_RC_SPEKTRUM_H */
