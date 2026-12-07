// SPDX-License-Identifier: MIT
/*
 * 16-Channel IEEE 802.15.4-2011 2450 MHz O-QPSK DSSS Decoder & Security Auditor
 * (Zigbee / Thread / Matter, channels 11..26).
 */
#ifndef ISM_ZIGBEE_H
#define ISM_ZIGBEE_H

#include "ism.h"

struct ism_zb_engine {
	struct ism_zb_pan   pans[ISM_MAX_ZB_PANS];
	struct ism_zb_node  nodes[ISM_MAX_ZB_NODES];
	struct ism_ch_stat  ch_stats[ISM_ZB_NCH];

	uint64_t total_pkts;
	uint64_t crc_ok_pkts;
	uint64_t crc_err_pkts;
	uint64_t beacons;
	uint64_t data_pkts;
	uint64_t ack_pkts;
	uint64_t cmd_pkts;
	uint64_t key_in_clear_cnt;
	uint64_t rogue_pan_cnt;

	ism_zb_pkt_cb pkt_cb;
	void         *pkt_ctx;

	void (*alert_cb)(void *ctx, const char *sev, const char *proto,
			 const char *code, uint8_t ch, const char *summary);
	void *alert_ctx;
};

/* Channel <-> frequency mapping (ch 11..26 -> 2405..2480 MHz, 5 MHz steps) */
uint32_t ism_zb_ch_to_freq_mhz(uint8_t ch);
int      ism_zb_freq_to_ch(uint32_t freq_mhz);

/* IEEE 802.15.4-2011 CRC-16-CCITT (poly 0x1021 reflected 0x8408, init 0x0000) */
uint16_t ism_zb_crc16(const uint8_t *data, size_t len);
int      ism_zb_crc16_check(const uint8_t *psdu, size_t psdu_len);

/* Access to official 16 x 32-chip PN table (values 0 or 1, chip 0 first) */
const uint8_t *ism_zb_pn_table(uint8_t sym);

/* Lifecycle */
void ism_zb_init(struct ism_zb_engine *eng, ism_zb_pkt_cb pkt_cb, void *pkt_ctx);
void ism_zb_reset(struct ism_zb_engine *eng);

/* Demodulate baseband complex float IQ at fs_hz (multiple of 2 MHz, e.g. 4 or 8 Msps).
 * Returns number of CRC-verified IEEE 802.15.4 frames decoded. */
int ism_zb_demod_bb(struct ism_zb_engine *eng,
		    const float *iq_re, const float *iq_im, size_t n_samples,
		    uint32_t fs_hz, uint8_t ch, float rssi_dbm, float noise_dbm,
		    uint64_t now_ms, uint64_t ts_ns);

/* Synthesize IEEE 802.15.4 half-sine O-QPSK baseband IQ at fs_hz (e.g. 8 Msps)
 * for a PSDU (including 2-byte FCS). Returns number of complex samples written. */
size_t ism_zb_synth_iq(float *out_re, float *out_im, size_t max_samples,
		       uint32_t fs_hz, const uint8_t *psdu, size_t psdu_len,
		       float amplitude, float cfo_hz, float phase_rad);

#endif /* ISM_ZIGBEE_H */
