// SPDX-License-Identifier: MIT
/*
 * W1700K Live Bluetooth LE Audio / Auracast BIS + LC3 Receiver (w1700k-auracastd, T2-19).
 *
 * Pure C11 zero-dependency receiver:
 *   - BLE 5.x 1M/2M GFSK demodulator, channel whitening, CRC-24
 *   - Extended Advertising (ADV_EXT_IND / AUX_ADV_IND / AUX_SYNC_IND) + BAAS (0x1852) +
 *     BASE (0x1851) + Broadcast Name (0x30) + BIGInfo (0x2C)
 *   - Optional AES-128-CCM BIS decryption with user-supplied Broadcast_Code (never logged/leaked)
 *   - Compact pure-C11 LC3 MDCT/IMDCT/SNS/TNS/PLC decoder (16/24/32/48 kHz, 7.5/10 ms, mono/stereo)
 *   - Hardened poll() HTTP/1.1 + SSE + live s16le PCM server (:57032) + muted-by-default WebAudio SPA
 */
#ifndef W1700K_AURACAST_H
#define W1700K_AURACAST_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AURACAST_DEFAULT_PORT      57032
#define AURACAST_MAX_STREAMS       16
#define AURACAST_MAX_NAME          48
#define AURACAST_MAX_FRAME_BYTES   400
#define AURACAST_MAX_SAMPLES       480   /* 10 ms @ 48 kHz per channel */
#define AURACAST_MAX_CHANNELS      2
#define AURACAST_CODE_LEN          16
#define AURACAST_SLICE_SAMPLES     2048u
#define AURACAST_SLICE_BYTES       8192u

/* BLE 5.x constants */
#define BLE_ADV_ACCESS_ADDR        0x8E89BED6u
#define BLE_ADV_CRC_INIT           0x555555u
#define BLE_MAX_PDU_LEN            257u

/* Auracast Service UUIDs & AD Types */
#define AURACAST_UUID_BASE         0x1851u /* Basic Audio Announcement Service */
#define AURACAST_UUID_BAAS         0x1852u /* Broadcast Audio Announcement Service */
#define AURACAST_AD_SVC_DATA_16    0x16u
#define AURACAST_AD_BIGINFO        0x2Cu
#define AURACAST_AD_BROADCAST_NAME 0x30u

enum auracast_src_mode {
	AURACAST_SRC_RADIO  = 0,
	AURACAST_SRC_REPLAY = 1,
	AURACAST_SRC_DEMO   = 2
};

struct auracast_biginfo {
	int      valid;
	uint32_t seed_aa;          /* 32-bit Seed Access Address */
	uint32_t bis_aa[4];        /* Derived BIS 1..4 Access Addresses */
	uint32_t sdu_interval_us;  /* Typically 10000 or 7500 us */
	uint16_t iso_interval;     /* Units of 1.25 ms */
	uint16_t max_sdu;
	uint16_t base_crc_init;
	uint8_t  num_bis;
	uint8_t  nse;
	uint8_t  bn;
	uint8_t  phy;              /* 0=1M, 1=2M, 2=Coded */
	uint8_t  framing;
	uint8_t  encrypted;
	uint8_t  chm[5];           /* 37-bit channel map */
	uint64_t bis_payload_cnt;  /* 39-bit counter */
	uint8_t  giv[8];           /* Group IV (if encrypted) */
	uint8_t  gskd[16];         /* Group Session Key Diversifier (if encrypted) */
};

struct auracast_stream {
	int      in_use;
	uint32_t broadcast_id;     /* 24-bit BAAS Broadcast_ID */
	uint8_t  adv_addr[6];      /* Advertiser address (display-masked or internal key) */
	char     name[AURACAST_MAX_NAME];
	uint32_t sample_rate;      /* 16000, 24000, 32000, 48000 */
	uint16_t frame_us;         /* 10000 or 7500 */
	uint16_t octets_per_frame; /* LC3 octets per frame per channel */
	uint8_t  channels;         /* 1=mono, 2=stereo */
	uint8_t  bis_num;          /* Active BIS index (1..num_bis) */
	uint8_t  phy;              /* 1=1M, 2=2M */
	uint8_t  encrypted;        /* 0=plaintext, 1=AES-CCM */
	uint8_t  unlocked;         /* 1 when Broadcast_Code derived valid GSK & decrypted */
	uint8_t  gsk[16];          /* Derived Group Session Key (NEVER exposed!) */
	int      has_gsk;
	struct auracast_biginfo big;

	float    rssi_dbm;
	uint64_t adv_packets;
	uint64_t bis_packets;
	uint64_t bis_lost;
	uint64_t plc_frames;
	uint64_t decrypt_errors;
	uint64_t last_seen_ms;
	uint64_t last_bis_ms;
	int      have_last_cnt;
	uint64_t last_bis_cnt;
};

/* PCM callback invoked whenever decoded s16le audio frame is ready */
typedef void (*auracast_pcm_cb)(void *ctx, uint32_t broadcast_id,
				uint32_t sample_rate, uint8_t channels,
				const int16_t *pcm, size_t frames);

/* Secure zero & constant-time compare */
void auracast_secure_zero(void *p, size_t n);
int  auracast_ct_memeq(const uint8_t *a, const uint8_t *b, size_t n);
uint64_t auracast_now_ms(void);

#endif /* W1700K_AURACAST_H */
