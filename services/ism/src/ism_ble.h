// SPDX-License-Identifier: MIT
/*
 * 40-Channel BLE 1M / 2M GFSK Physical Layer, Connection Tracker & Passive Security Auditor.
 */
#ifndef ISM_BLE_H
#define ISM_BLE_H

#include "ism.h"

struct ism_ble_engine {
	struct ism_ble_conn conns[ISM_MAX_BLE_CONNS];
	struct ism_ble_dev  devs[ISM_MAX_BLE_DEVS];
	struct ism_ch_stat  ch_stats[ISM_BLE_NCH];

	uint64_t total_pkts;
	uint64_t crc_ok_pkts;
	uint64_t crc_err_pkts;
	uint64_t adv_pkts;
	uint64_t data_pkts;
	uint64_t phy2m_pkts;
	uint64_t connect_ind_cnt;

	ism_ble_pkt_cb pkt_cb;
	void          *pkt_ctx;

	void (*alert_cb)(void *ctx, const char *sev, const char *proto,
			 const char *code, uint8_t ch, const char *summary);
	void *alert_ctx;
};

/* Channel / RF index conversions */
uint32_t ism_ble_ch_to_freq_mhz(uint8_t ch);
int      ism_ble_freq_to_ch(uint32_t freq_mhz);
uint8_t  ism_ble_ch_to_rf_index(uint8_t ch);   /* 0..39 where f = 2402 + 2*rf_idx (for DLT 256) */

/* BLE LFSR dewhitening & CRC-24 (Bluetooth Core Spec Vol 6 Part B §3.1/§3.2) */
void     ism_ble_whiten(uint8_t *buf, size_t len, uint8_t ch);
uint32_t ism_ble_crc24(const uint8_t *data, size_t len, uint32_t crc_init);
void     ism_ble_crc24_encode(uint32_t crc, uint8_t out[3]);
int      ism_ble_crc24_check(const uint8_t *pdu, size_t pdu_len,
			     const uint8_t rx_crc[3], uint32_t crc_init);

/* Lifecycle & connection management */
void ism_ble_init(struct ism_ble_engine *eng, ism_ble_pkt_cb pkt_cb, void *pkt_ctx);
void ism_ble_reset(struct ism_ble_engine *eng);
int  ism_ble_add_conn(struct ism_ble_engine *eng, uint32_t aa, uint32_t crc_init,
		      uint8_t phy, int user_supplied, uint64_t now_ms);

/* Demodulate baseband complex float IQ at fs_hz (typically 8 Msps: 8 sps @ 1M, 4 sps @ 2M).
 * Returns number of CRC-verified BLE packets decoded. */
int ism_ble_demod_bb(struct ism_ble_engine *eng,
		     const float *iq_re, const float *iq_im, size_t n_samples,
		     uint32_t fs_hz, uint8_t ch, float rssi_dbm, float noise_dbm,
		     uint64_t now_ms, uint64_t ts_ns);

/* Build whitened on-air BLE packet bytes (preamble + AA + whitened(PDU + CRC-24)).
 * Returns total bytes written, or 0 on error. */
size_t ism_ble_build_air_pkt(uint8_t *out, size_t out_cap,
			     uint32_t aa, uint32_t crc_init, uint8_t ch, uint8_t phy,
			     const uint8_t *pdu, size_t pdu_len);

/* Synthesize baseband GFSK IQ waveform at fs_hz (e.g. 8 Msps) for a BLE packet.
 * Returns number of complex samples written. */
size_t ism_ble_synth_iq(float *out_re, float *out_im, size_t max_samples,
			uint32_t fs_hz, uint32_t aa, uint32_t crc_init,
			uint8_t ch, uint8_t phy, const uint8_t *pdu, size_t pdu_len,
			float amplitude, float cfo_hz);

#endif /* ISM_BLE_H */
