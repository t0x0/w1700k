// SPDX-License-Identifier: MIT
/*
 * BLE 5.x 1M/2M GFSK Physical Layer, Extended Advertising / BIGInfo / BAAS / BASE Parser,
 * AES-128 / AES-CMAC / BLE h8 / RFC 3610 AES-128-CCM Crypto, and Auracast BIS Receiver.
 */
#ifndef W1700K_AURACAST_BLE_H
#define W1700K_AURACAST_BLE_H

#include "auracast.h"
#include "auracast_lc3.h"

#define BLE_MAX_PKT_BYTES         280u
#define AURACAST_BB_WIN_PAIRS     16384u
#define AURACAST_BB_OVERLAP_PAIRS 9216u

struct auracast_ble_stats {
	uint64_t iq_slices;
	uint64_t ble_pkts_ok;
	uint64_t ble_crc_err;
	uint64_t ext_adv_ok;
	uint64_t biginfo_ok;
	uint64_t bis_ok;
	uint64_t bis_lost;
	uint64_t lc3_frames;
	uint64_t plc_frames;
	uint64_t decrypt_ok;
	uint64_t decrypt_err;
};

struct auracast_ble_engine {
	struct auracast_stream  streams[AURACAST_MAX_STREAMS];
	struct auracast_lc3_dec decoders[AURACAST_MAX_STREAMS];
	int                     dec_cfg_sr[AURACAST_MAX_STREAMS];
	int                     dec_cfg_us[AURACAST_MAX_STREAMS];
	int                     dec_cfg_ch[AURACAST_MAX_STREAMS];

	/* Active stream selection (0 = auto-select first active playable stream) */
	uint32_t                selected_broadcast_id;

	/* Opt-in runtime Broadcast_Code (16 bytes, zero-padded; NEVER exposed in API/logs!) */
	uint8_t                 broadcast_code[AURACAST_CODE_LEN];
	int                     has_broadcast_code;

	/* Global stats */
	struct auracast_ble_stats stats;
	float                     last_rssi_dbm;

	/* Streaming 4 Msps baseband accumulator across consecutive wideband radio slices */
	int8_t                   *wb_bb;
	size_t                    wb_bb_len;
	size_t                    wb_scan_from;
	int32_t                   wb_acc_i;
	int32_t                   wb_acc_q;
	uint32_t                  wb_acc_cnt;

	/* PCM delivery callback */
	auracast_pcm_cb         pcm_cb;
	void                   *pcm_ctx;
};

/* Lifecycle */
void auracast_ble_init(struct auracast_ble_engine *eng, auracast_pcm_cb cb, void *ctx);
void auracast_ble_reset(struct auracast_ble_engine *eng);
void auracast_ble_destroy(struct auracast_ble_engine *eng);

/* Broadcast_Code management (opt-in; never logged or returned) */
void auracast_ble_set_code(struct auracast_ble_engine *eng, const uint8_t *code, size_t len);
void auracast_ble_clear_code(struct auracast_ble_engine *eng);
void auracast_ble_select_stream(struct auracast_ble_engine *eng, uint32_t broadcast_id);

/* BLE PHY primitives */
uint32_t ble_channel_freq_mhz(uint8_t ch);
int      ble_freq_to_channel(uint32_t freq_mhz);
void     ble_whiten(uint8_t *buf, size_t len, uint8_t channel);
uint32_t ble_crc24(const uint8_t *data, size_t len, uint32_t crc_init);
void     ble_crc24_encode(uint32_t crc, uint8_t out[3]);
uint32_t ble_derive_bis_aa(uint32_t seed_aa, uint8_t bis_num);

/* Crypto primitives (FIPS-197 AES-128, RFC 4493 AES-CMAC, BLE h8/s1, RFC 3610 AES-128-CCM) */
void auracast_aes128_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
void auracast_aes_cmac(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t mac[16]);
void auracast_derive_gsk(const uint8_t broadcast_code[16], const uint8_t gskd[16], uint8_t gsk_out[16]);
void auracast_make_bis_nonce(uint64_t payload_cnt, uint32_t bis_aa, const uint8_t giv[8],
			     uint8_t nonce[13]);
int  auracast_aes128_ccm_encrypt(const uint8_t key[16], const uint8_t nonce[13],
				 const uint8_t *aad, size_t aad_len,
				 const uint8_t *pt, size_t pt_len,
				 uint8_t *ct, uint8_t mic[4]);
int  auracast_aes128_ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13],
				 const uint8_t *aad, size_t aad_len,
				 const uint8_t *ct, size_t ct_len,
				 const uint8_t mic[4], uint8_t *pt);

/* GFSK modulator & demodulator (interleaved int8_t I/Q at sps samples per symbol, sps >= 2) */
size_t auracast_gfsk_mod(const uint8_t *raw_pkt, size_t pkt_len, int sps,
			 int8_t *iq_out, size_t max_iq_pairs);
int    auracast_gfsk_demod(struct auracast_ble_engine *eng, const int8_t *iq, size_t n_pairs,
			   int sps, uint8_t channel, uint64_t now_ms);

/* MT7996 packed 14-bit sample word unpacker (I in [29:16], Q in [13:0] -> interleaved int8 I/Q) */
void   auracast_unpack_mt7996_iq8(const uint32_t *words, size_t n_words, int8_t *iq_out);

/* Wideband IQ slice processor (supports both 4/8 Msps baseband and 40/80 Msps W1700K radio) */
int    auracast_process_iq_slice(struct auracast_ble_engine *eng, const int8_t *iq, size_t n_pairs,
				 uint32_t sample_rate_hz, uint32_t center_freq_mhz,
				 uint8_t hint_channel, uint64_t now_ms);

/* Direct PDU ingestion (post-CRC-check BLE PDU) */
int    auracast_ble_ingest_ext_adv(struct auracast_ble_engine *eng, const uint8_t *pdu,
				   size_t len, float rssi_dbm, uint64_t now_ms);
int    auracast_ble_ingest_bis(struct auracast_ble_engine *eng, uint32_t access_addr,
			       const uint8_t *pdu, size_t len, float rssi_dbm, uint64_t now_ms);
int    auracast_ble_parse_biginfo(const uint8_t *data, size_t len, struct auracast_biginfo *out);

/* Packet builders for --demo & unit tests */
size_t auracast_build_ext_adv_pdu(uint32_t broadcast_id, const char *name,
				  uint32_t sample_rate, uint16_t frame_us,
				  uint8_t channels, uint16_t octets_per_frame,
				  const struct auracast_biginfo *big,
				  uint8_t *pdu_out, size_t max_len);
size_t auracast_build_bis_pdu(const struct auracast_biginfo *big, uint8_t bis_num,
			      uint64_t payload_cnt, const uint8_t *gsk,
			      const uint8_t *lc3_frame, size_t lc3_len,
			      uint8_t *pdu_out, size_t max_len);
size_t auracast_ble_frame_packet(uint32_t access_addr, uint8_t channel, uint32_t crc_init,
				 const uint8_t *pdu, size_t pdu_len,
				 uint8_t *pkt_out, size_t max_len);

#endif /* W1700K_AURACAST_BLE_H */
