// SPDX-License-Identifier: MIT
/*
 * w1700k-ismd: Wideband 2.4 GHz Multi-Protocol ISM Sniffer (T3-05).
 *   - 40-channel BLE 1M/2M GFSK (Adv 37..39 + Data 0..36)
 *   - 16-channel IEEE 802.15.4 O-QPSK DSSS (Zigbee / Thread / Matter, ch 11..26)
 *   - Dual-LinkType PCAPng live TCP stream (:57035) + /work/captures/ism/ recorder
 *   - Hardened HTTP SPA & Control API (:57034)
 */
#ifndef ISM_H
#define ISM_H

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#define ISM_DEFAULT_HTTP_PORT   57034u
#define ISM_DEFAULT_PCAP_PORT   57035u
#define ISM_DEFAULT_LO_MHZ      2440u
#define ISM_DEFAULT_RATE_HZ     160000000u
#define ISM_DEFAULT_FILTER_MHZ  160u
#define ISM_DEFAULT_CAP_DIR     "/work/captures/ism"
#define ISM_DEFAULT_CAP_MAX_MB  64u
#define ISM_DEFAULT_EVENTS_SOCK "/tmp/w1700k-events.sock"

#define ISM_SLICE_BYTES         8192u
#define ISM_SLICE_SAMPLES_1RX   2048u
#define ISM_SLICE_SAMPLES_2RX   1024u

#define ISM_BLE_NCH             40u
#define ISM_ZB_NCH              16u
#define ISM_ZB_CH_MIN           11u
#define ISM_ZB_CH_MAX           26u

#define ISM_BLE_ADV_AA          0x8E89BED6u
#define ISM_BLE_ADV_CRC_INIT    0x555555u
#define ISM_BLE_MAX_PDU         257u
#define ISM_BLE_MAX_PKT         (4u + ISM_BLE_MAX_PDU + 3u)
#define ISM_ZB_MAX_PSDU         127u

#define ISM_MAX_BLE_CONNS       64u
#define ISM_MAX_BLE_DEVS        128u
#define ISM_MAX_ZB_PANS         32u
#define ISM_MAX_ZB_NODES        128u
#define ISM_MAX_ALERTS          64u

#define ISM_BB_RATE_HZ          8000000u   /* 8 Msps: 8 sps @ BLE 1M, 4 sps @ BLE 2M, 4 spc @ 802.15.4 */
#define ISM_DDC_MAX_OUT         16384u

/* Protocol filter bitmask */
#define ISM_FILTER_BLE          0x01u
#define ISM_FILTER_ZIGBEE       0x02u
#define ISM_FILTER_ALL          (ISM_FILTER_BLE | ISM_FILTER_ZIGBEE)

enum ism_run_mode {
	ISM_MODE_RADIO  = 0,
	ISM_MODE_REPLAY = 1,
	ISM_MODE_DEMO   = 2
};

struct ism_ch_stat {
	uint64_t bursts;
	uint64_t packets;
	uint64_t crc_ok;
	float    last_rssi_dbm;
	float    noise_dbm;
	uint64_t last_seen_ms;
};

struct ism_ble_conn {
	int      in_use;
	uint32_t aa;
	uint32_t crc_init;
	uint8_t  chm[5];
	uint8_t  hop;
	uint8_t  phy;                /* 1 = 1M, 2 = 2M */
	uint8_t  init_addr[6];
	uint8_t  adv_addr[6];
	int      has_addrs;
	int      user_supplied;
	int      encrypted;
	int      cleartext_gatt;
	uint32_t cleartext_gatt_pkts;
	uint8_t  last_att_opcode;
	uint16_t last_att_handle;
	uint64_t pkts;
	uint64_t last_seen_ms;
	float    last_rssi_dbm;
	uint8_t  last_ch;
};

struct ism_ble_dev {
	int      in_use;
	uint8_t  addr[6];
	uint8_t  addr_random;
	uint8_t  last_adv_type;
	uint8_t  last_ch;
	char     name[32];
	char     tracker[24];        /* "", "AirTag/FindMy", "Tile", "SmartTag", "FindMyDev" */
	float    last_rssi_dbm;
	uint64_t pkts;
	uint64_t last_seen_ms;
};

struct ism_zb_pan {
	int      in_use;
	uint16_t pan_id;
	uint8_t  ext_pan_id[8];
	int      has_ext_pan;
	uint8_t  channel;            /* 11..26 */
	uint16_t coord_short;
	uint8_t  coord_ext[8];
	int      has_coord_short;
	int      has_coord_ext;
	char     protocol[20];       /* "802.15.4", "Zigbee", "Thread/6LoWPAN" */
	int      unencrypted_nwk;
	int      key_in_clear;
	int      rogue_pan;
	uint64_t pkts;
	uint64_t beacons;
	float    last_rssi_dbm;
	uint64_t last_seen_ms;
};

struct ism_zb_node {
	int      in_use;
	uint16_t pan_id;
	uint16_t short_addr;
	uint8_t  ext_addr[8];
	int      has_short;
	int      has_ext;
	uint8_t  channel;
	uint8_t  last_frame_type;
	float    last_rssi_dbm;
	uint64_t pkts;
	uint64_t last_seen_ms;
};

struct ism_alert {
	uint64_t ts_ms;
	char     severity[12];       /* "high", "medium", "info" */
	char     protocol[16];       /* "ble", "zigbee" */
	char     code[32];           /* "zigbee_key_in_clear", "zigbee_rogue_pan", "ble_cleartext_gatt" */
	char     summary[160];
	uint8_t  channel;
};

struct ism_ble_pkt {
	uint8_t  channel;            /* BLE logical channel 0..39 */
	uint8_t  phy;                /* 1 = 1M, 2 = 2M */
	uint32_t aa;
	uint32_t crc_init;
	uint8_t  raw[ISM_BLE_MAX_PKT]; /* AA[4] + hdr[2] + payload[len] + crc[3], dewhitened */
	size_t   raw_len;
	int      crc_ok;
	float    rssi_dbm;
	float    noise_dbm;
	uint64_t ts_ns;
};

struct ism_zb_pkt {
	uint8_t  channel;            /* 11..26 */
	uint8_t  psdu[ISM_ZB_MAX_PSDU]; /* includes 2-byte FCS */
	size_t   psdu_len;
	int      crc_ok;
	float    rssi_dbm;
	float    noise_dbm;
	uint64_t ts_ns;
};

/* Packet emission callbacks (wired to PCAPng streamer/recorder + state tables) */
typedef void (*ism_ble_pkt_cb)(void *ctx, const struct ism_ble_pkt *pkt);
typedef void (*ism_zb_pkt_cb)(void *ctx, const struct ism_zb_pkt *pkt);

/* Shared monotonic / wallclock time helpers */
uint64_t ism_now_ms(void);
uint64_t ism_realtime_ns(void);

#endif /* ISM_H */
