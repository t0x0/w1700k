// SPDX-License-Identifier: MIT
#ifndef W1700K_SIGWATCH_AIRSPACE_H
#define W1700K_SIGWATCH_AIRSPACE_H

#include <stddef.h>
#include <stdint.h>

#define SW_AIR_MAX_CHANNELS 128
#define SW_AIR_HIST_BINS 16
#define SW_AIR_RATE_WIN_S 5u
#define SW_AIR_MAX_PROBES 64
#define SW_AIR_PROBE_DEDUP_MS 5000u
#define SW_AIR_MAX_APS 128
#define SW_AIR_MAX_CLIENTS 256
#define SW_AIR_MAX_LINKS 256
#define SW_AIR_DEFAULT_STALE_MS (300u * 1000u)

struct sw_engine;
struct sw_wifi_frame;
struct sw_sb;

/* Per-channel tri-band activity, RSSI, and rolling 1-second frame history */
struct sw_air_chan {
	uint8_t used;
	uint8_t band;			/* enum sw_band: 2G / 5G / 6G */
	uint8_t channel;
	uint16_t freq_mhz;
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	uint64_t mgmt_frames;
	uint64_t data_frames;
	uint64_t ctrl_frames;
	int8_t rssi_peak;
	int8_t rssi_last;
	int64_t rssi_sum;
	uint32_t rssi_count;
	uint8_t hist_init;
	uint8_t hist_head;
	uint64_t hist_sec;
	uint16_t hist_total[SW_AIR_HIST_BINS];
	uint16_t hist_mgmt[SW_AIR_HIST_BINS];
	uint16_t hist_data[SW_AIR_HIST_BINS];
	uint16_t hist_ctrl[SW_AIR_HIST_BINS];
};

/* Bounded scrolling Probe Request / SSID ticker entry */
struct sw_air_probe {
	uint64_t seq;
	uint64_t ts_ms;			/* monotonic ms */
	uint64_t wall_ms;		/* wall-clock ms */
	uint8_t band;			/* enum sw_band */
	uint16_t freq_mhz;
	uint8_t channel;
	int8_t rssi_dbm;
	uint8_t client_mac[6];
	uint8_t wildcard;		/* 1 = broadcast/empty SSID probe */
	uint32_t count;			/* deduplicated count */
	char ssid[36];
};

/* Airspace AP node */
struct sw_air_ap {
	uint8_t used;
	uint8_t bssid[6];
	char ssid[36];
	uint8_t band;
	uint16_t freq_mhz;
	uint8_t channel;
	int8_t rssi_last;
	int8_t rssi_max;
	uint8_t sec_class;		/* enum sw_sec_class */
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	uint64_t frames;
	uint64_t beacons;
	uint64_t data_frames;
};

/* Airspace client (STA) node */
struct sw_air_client {
	uint8_t used;
	uint8_t mac[6];
	uint8_t has_bssid;
	uint8_t last_bssid[6];
	char last_probe_ssid[36];
	uint8_t band;
	uint16_t freq_mhz;
	uint8_t channel;
	int8_t rssi_last;
	int8_t rssi_max;
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	uint64_t frames;
	uint64_t probe_frames;
	uint64_t data_frames;
};

/* Client <-> AP relationship edge (from Data/QoS/Auth/Assoc frames) */
struct sw_air_link {
	uint8_t used;
	uint8_t client_mac[6];
	uint8_t ap_bssid[6];
	uint8_t band;
	uint16_t freq_mhz;
	uint8_t channel;
	int8_t rssi_last;
	int8_t rssi_client;
	int8_t rssi_ap;
	uint8_t assoc_seen;
	uint8_t data_seen;
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	uint64_t tx_frames;		/* Client -> AP */
	uint64_t rx_frames;		/* AP -> Client */
	uint64_t data_frames;
	uint64_t mgmt_frames;
};

/* Compact airspace summary counters */
struct sw_air_summary {
	uint64_t total_frames;
	uint64_t mgmt_frames;
	uint64_t data_frames;
	uint64_t ctrl_frames;
	int channels_2g4;
	int channels_5g;
	int channels_6g;
	int aps;
	int clients;
	int links;
	uint64_t probes_total;
	uint64_t probes_directed;
	int probes_ring;
	uint64_t evicted_aps;
	uint64_t evicted_clients;
	uint64_t evicted_links;
};

/* Bounded in-RAM state embedded in struct sw_engine (protected by e->lock) */
struct sw_airspace {
	uint64_t stale_ms;
	uint64_t total_frames;
	uint64_t mgmt_frames;
	uint64_t data_frames;
	uint64_t ctrl_frames;
	uint64_t probes_total;
	uint64_t probes_directed;
	uint64_t probes_deduped;
	uint64_t evicted_aps;
	uint64_t evicted_clients;
	uint64_t evicted_links;

	struct sw_air_chan channels[SW_AIR_MAX_CHANNELS];

	struct sw_air_probe probes[SW_AIR_MAX_PROBES];
	uint64_t probe_seq;
	int probe_head;
	int probe_count;

	struct sw_air_ap aps[SW_AIR_MAX_APS];
	struct sw_air_client clients[SW_AIR_MAX_CLIENTS];
	struct sw_air_link links[SW_AIR_MAX_LINKS];
};

void sw_airspace_init_locked(struct sw_engine *e);
void sw_airspace_clear_locked(struct sw_engine *e);
void sw_airspace_set_stale_ms(struct sw_engine *e, uint64_t stale_ms);
void sw_airspace_tick_locked(struct sw_engine *e, uint64_t now_ms);
void sw_airspace_on_wifi_locked(struct sw_engine *e, const struct sw_wifi_frame *f);
void sw_airspace_summary_locked(const struct sw_engine *e, struct sw_air_summary *out);

void sw_json_airspace_at(struct sw_engine *e, struct sw_sb *sb, uint64_t now_ms);
void sw_json_airspace(struct sw_engine *e, struct sw_sb *sb);

#endif
