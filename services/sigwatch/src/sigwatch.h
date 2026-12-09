// SPDX-License-Identifier: MIT
#ifndef W1700K_SIGWATCH_H
#define W1700K_SIGWATCH_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SW_MAX_RULES 192
#define SW_MAX_ALLOW 128
#define SW_MAX_SIGHTINGS 2048
#define SW_HASH_SZ 4096
#define SW_AMBIENT_TTL_MS (300u * 1000u)
#define SW_MAX_ALERTS 256
#define SW_MAX_UUID16 12
#define SW_MAX_UUID128 4
#define SW_MAX_PROBE_TRACK 128
#define SW_MAX_SPAM_MACS 64
#define SW_MAX_DFS_EVENTS 128
#define SW_DFS_PRI_WIN 32
#define SW_MAX_AUDIT_APS 256
#define SW_DEFAULT_ESB_STATUS "/run/w1700k-esb/status.json"

enum sw_band {
	SW_BAND_2G = 0,
	SW_BAND_5G = 1,
	SW_BAND_6G = 2,
	SW_BAND_BLE = 3,
	SW_BAND_DFS = 4,
};

enum sw_tier {
	SW_TIER_LOW = 0,
	SW_TIER_MEDIUM = 1,
	SW_TIER_HIGH = 2,
};

enum sw_cat {
	SW_CAT_NONE = 0,
	SW_CAT_ALPR = 1,
	SW_CAT_LE_GEAR = 2,
	SW_CAT_GLASSES_CAM = 3,
	SW_CAT_TRACKER = 4,
	SW_CAT_DRONE_RID = 5,
	SW_CAT_SKIMMER = 6,
	SW_CAT_RF_ATTACK = 7,
	SW_CAT_WATCHLIST = 8,
	SW_CAT_DFS_RADAR = 9,
	SW_CAT_EVIL_TWIN = 10,
	SW_CAT_COUNT = 11,
};

/* Passive 802.11 Wi-Fi security posture classification */
enum sw_sec_class {
	SW_SEC_UNKNOWN = 0,
	SW_SEC_OPEN = 1,
	SW_SEC_WEP = 2,
	SW_SEC_WPA1_TKIP = 3,
	SW_SEC_WPA2_PSK = 4,
	SW_SEC_WPA2_ENT = 5,
	SW_SEC_WPA3_TRANS = 6,
	SW_SEC_WPA3_SAE = 7,
	SW_SEC_OWE = 8,
};

/* 802.11w Protected Management Frames (PMF) capability */
enum sw_pmf_mode {
	SW_PMF_DISABLED = 0,
	SW_PMF_CAPABLE = 1,
	SW_PMF_REQUIRED = 2,
};

/* Cipher & AKM suite bitmasks */
#define SW_CIPH_WEP   (1u << 0)
#define SW_CIPH_TKIP  (1u << 1)
#define SW_CIPH_CCMP  (1u << 2)
#define SW_CIPH_GCMP  (1u << 3)

#define SW_AKM_EAP    (1u << 0)
#define SW_AKM_PSK    (1u << 1)
#define SW_AKM_SAE    (1u << 2)
#define SW_AKM_OWE    (1u << 3)
#define SW_AKM_SUITEB (1u << 4)

/* Security posture flags */
#define SW_AUDIT_FLAG_PRIVACY          (1u << 0)
#define SW_AUDIT_FLAG_RSN              (1u << 1)
#define SW_AUDIT_FLAG_WPA1             (1u << 2)
#define SW_AUDIT_FLAG_WPS              (1u << 3)
#define SW_AUDIT_FLAG_WPS_LOCKED       (1u << 4)
#define SW_AUDIT_FLAG_TKIP             (1u << 5)
#define SW_AUDIT_FLAG_LEGACY_DOWNGRADE (1u << 6)
#define SW_AUDIT_FLAG_WEP              (1u << 7)
#define SW_AUDIT_FLAG_OPEN             (1u << 8)
#define SW_AUDIT_FLAG_NO_PMF           (1u << 9)

/* Evil-Twin / Spoofed-MAC physical-layer anomaly evidence flags */
#define SW_ET_EVID_TSF_RESET    (1u << 0)
#define SW_ET_EVID_TSF_JUMP     (1u << 1)
#define SW_ET_EVID_SEC_MISMATCH (1u << 2)
#define SW_ET_EVID_CHAN_JUMP    (1u << 3)
#define SW_ET_EVID_RSSI_SPLIT   (1u << 4)
#define SW_ET_EVID_BI_MISMATCH  (1u << 5)
#define SW_ET_EVID_SEQ_ANOMALY  (1u << 6)
#define SW_ET_EVID_RF_CSI_DELTA (1u << 7)

enum sw_threat_level {
	SW_THREAT_CLEAR = 0,
	SW_THREAT_CAUTION = 1,
	SW_THREAT_ALERT = 2,
};

/* Match type flags for rules */
enum sw_match_kind {
	SW_MATCH_OUI = 1,		/* 3-byte OUI prefix (Wi-Fi or BLE) */
	SW_MATCH_MAC = 2,		/* exact 6-byte MAC */
	SW_MATCH_SSID_PREFIX = 3,	/* case-insensitive Wi-Fi SSID prefix */
	SW_MATCH_SSID_SUB = 4,		/* case-insensitive Wi-Fi SSID substring */
	SW_MATCH_BLE_NAME_SUB = 5,	/* case-insensitive BLE local name substring */
	SW_MATCH_BLE_UUID16 = 6,	/* 16-bit BLE Service UUID or Service Data UUID */
	SW_MATCH_BLE_UUID128 = 7,	/* 128-bit BLE Service UUID (standard byte order) */
	SW_MATCH_BLE_COMPANY = 8,	/* 16-bit BLE SIG Manufacturer Company ID */
};

struct sw_rule {
	char id[40];
	char name[64];
	enum sw_cat cat;
	enum sw_tier tier;
	int weight;
	enum sw_match_kind kind;
	uint8_t bytes[16];		/* OUI(3), MAC(6), or UUID128(16) */
	uint16_t u16;			/* UUID16 or Company ID */
	char text[48];			/* SSID or BLE name pattern */
	int custom;			/* 1 = user-added/runtime rule */
	int enabled;
};

struct sw_allow_entry {
	int is_mac;			/* 1 = MAC/OUI prefix, 0 = SSID/name substring */
	uint8_t mac[6];
	int mac_len;			/* 3 for OUI, 6 for exact MAC */
	char text[48];
	char note[48];
};

struct sw_gps {
	int valid;
	double lat;
	double lon;
	double alt_m;
};

struct sw_remote_id {
	int valid;
	uint8_t ua_type;
	uint8_t id_type;
	char uas_id[24];
	char operator_id[24];
	int has_loc;
	double lat, lon;
	float alt_m;
	float speed_ms;
	float heading_deg;
	int has_pilot;
	double pilot_lat, pilot_lon;
	char transport[12];		/* "BLE", "Beacon", "NAN" */
};

/* Decoded 802.11 frame (mgmt/ctrl/data) passed from wifi_ingest -> engine */
struct sw_wifi_frame {
	uint64_t ts_ms;
	enum sw_band band;
	uint16_t freq_mhz;
	uint8_t channel;
	int8_t rssi_dbm;
	uint8_t frame_type;		/* 0=mgmt, 1=ctrl, 2=data */
	uint8_t subtype;		/* 802.11 subtype (e.g. mgmt: 0x04 probe req, 0x05 resp, 0x08 beacon, 0x0a disassoc, 0x0c deauth, 0x0d action) */
	uint8_t ds_flags;		/* FC byte 1 bits [1:0]: bit0=ToDS, bit1=FromDS */
	uint8_t has_ta;			/* 1 for control frames carrying Addr2 (TA) */
	uint8_t has_seq;
	uint16_t seq_num;		/* 12-bit 802.11 MAC sequence number */
	uint8_t has_ap_meta;		/* 1 for Beacon (0x08) / ProbeResp (0x05) with fixed params */
	uint64_t tsf_us;		/* 802.11 TSF timestamp in microseconds */
	uint16_t beacon_int;		/* Beacon interval in TU (1024 us) */
	uint16_t cap_info;		/* 802.11 Capability Information bitfield */
	enum sw_sec_class sec_class;
	enum sw_pmf_mode pmf;
	uint16_t cipher_mask;
	uint16_t akm_mask;
	uint16_t sec_flags;
	uint8_t has_rf_fp;		/* Optional physical RF/CSI/CFO fingerprint metadata */
	float cfo_hz;
	float csi_delta;		/* Normalized CSI vector distance in [0, 1] */
	uint8_t da[6];			/* Addr1: RA / DA (or BSSID when Data ToDS=1,FromDS=0) */
	uint8_t sa[6];			/* Addr2: TA / SA (or BSSID when Data ToDS=0,FromDS=1) */
	uint8_t bssid[6];		/* Addr3: BSSID in mgmt, DA/SA in data */
	char ssid[36];
	int ssid_len;			/* -1 if no SSID IE present, 0 if wildcard/empty */
	struct sw_gps gps;
	struct sw_remote_id rid;
};

#include "ble_sensors.h"

/* Decoded passive BLE advertisement report passed from ble_ingest -> engine */
struct sw_ble_adv {
	uint64_t ts_ms;
	uint8_t mac[6];
	uint8_t addr_type;		/* 0=public, 1=random */
	uint8_t event_flags;
	int8_t rssi_dbm;
	uint8_t channel;		/* 37, 38, 39 */
	char name[36];
	uint16_t uuid16[SW_MAX_UUID16];
	int n_uuid16;
	uint8_t uuid128[SW_MAX_UUID128][16];
	int n_uuid128;
	int has_company;
	uint16_t company_id;
	uint8_t mfg_data[32];
	int mfg_len;
	int has_svc_data16;
	uint16_t svc_data_uuid16;
	uint8_t svc_data[32];
	int svc_data_len;
	int dult_separated;		/* Apple Find My / DULT unwanted-tracker separated bit */
	int ble_spam_candidate;		/* AppleJuice / FastPair / SwiftPair rapid random-MAC spam pattern */
	struct sw_remote_id rid;
	struct sw_ble_sensor_sample sensor;
};

/* Decoded Band-0 WF4 DFS / RDD pulse descriptor passed from dfs_ingest -> engine */
struct sw_dfs_pulse {
	uint64_t ts_ms;			/* monotonic ms */
	uint64_t wall_ms;		/* wall-clock ms */
	uint32_t seq;			/* hardware/WM sequence */
	uint32_t w0;			/* raw RDD word 0 */
	uint32_t w1;			/* raw RDD word 1 */
	uint32_t ts_ticks;		/* 26-bit 2.5 MHz (0.4 us/tick) hardware timestamp */
	uint16_t freq_mhz;		/* WF4 centre frequency MHz */
	uint8_t channel;		/* derived 5 GHz / 2.4 GHz channel */
	uint8_t width_raw;		/* w1[5:0] width/extension field */
	uint8_t power_raw;		/* w0[31:24] pulse power field */
	int8_t rssi_dbm;		/* B0_C4 CSD RSSI dBm */
	uint8_t is_test_pulse;		/* 1 if 0xccccdddd / 0xaaaabbbb */
	uint8_t is_5g;			/* 1 if >= 4000 MHz */
};

/* Stored DFS / RDD event in engine ring buffer (for GET /api/dfs) */
struct sw_dfs_event {
	uint64_t seq;
	uint64_t ts_ms;			/* wall-clock ms */
	uint16_t freq_mhz;
	uint8_t channel;
	int8_t rssi_dbm;
	uint32_t w0;
	uint32_t w1;
	uint32_t pri_us;		/* detected PRI in us (0 if single pulse) */
	uint8_t width_raw;
	uint8_t power_raw;
	uint8_t pulse_count;		/* matched pulses in radar burst (1 for raw pulse) */
	uint8_t is_radar;		/* 1 = classified radar burst */
	uint8_t is_test;		/* 1 = hardware self-test pulse */
	char kind[32];			/* "PULSE", "HW_TEST_PULSE", "FCC Type 0 (1428 us)", ... */
};

struct sw_dfs_hist_entry {
	uint64_t ts_ms;
	uint32_t ts_ticks;
	uint16_t freq_mhz;
	uint8_t width_raw;
};

struct sw_sighting {
	int used;
	uint8_t mac[6];
	int is_ble;
	uint8_t addr_type;
	enum sw_band band;
	uint16_t freq_mhz;
	uint8_t channel;
	int8_t rssi_dbm;
	int8_t rssi_max;
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	uint64_t last_scored_ms;
	uint32_t hits;
	char label[40];			/* SSID or BLE local name */
	char rule_id[40];
	char rule_name[64];
	enum sw_cat cat;
	enum sw_tier tier;
	int weight;
	int allowlisted;
	int persistent;			/* tracker seen across >= 180s */
	struct sw_gps gps;
	struct sw_remote_id rid;
};

struct sw_alert {
	uint64_t seq;
	uint64_t ts_ms;
	uint8_t mac[6];
	int is_ble;
	enum sw_band band;
	uint16_t freq_mhz;
	int8_t rssi_dbm;
	enum sw_cat cat;
	enum sw_tier tier;
	int weight;
	int score_after;
	char rule_id[40];
	char rule_name[64];
	char detail[128];
	struct sw_gps gps;
};

struct sw_probe_state {
	int used;
	uint8_t mac[6];
	uint64_t window_start_ms;
	uint64_t last_ms;
	uint32_t chan_mask;
	int wildcard_count;
	int ascending_steps;
	int sweep_cycles;
	uint8_t last_ch;
	uint64_t last_alert_ms;
};

/* Per-BSSID passive Wi-Fi security posture & Evil-Twin physical baseline */
struct sw_audit_ap {
	int used;
	uint8_t bssid[6];
	char ssid[36];
	enum sw_band band;
	uint16_t freq_mhz;
	uint8_t channel;
	enum sw_band base_band;
	uint8_t base_channel;
	uint16_t base_beacon_int;
	uint16_t last_beacon_int;
	enum sw_sec_class sec_class;
	enum sw_sec_class base_sec_class;
	enum sw_pmf_mode pmf;
	uint16_t cipher_mask;
	uint16_t akm_mask;
	uint16_t sec_flags;
	int score;			/* 0..100 per-AP posture score */
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	uint32_t frames;
	uint32_t beacons;
	/* Physical-layer Evil-Twin baseline */
	uint8_t has_tsf;
	uint64_t last_tsf_us;
	uint64_t last_tsf_ms;
	uint32_t tsf_resets;
	uint8_t has_seq;
	uint16_t last_seq;
	uint64_t last_seq_ms;
	int8_t rssi_last;
	int8_t rssi_min;
	int8_t rssi_max;
	float rssi_ema;
	uint32_t rssi_samples;
	uint8_t has_cfo;
	float base_cfo_hz;
	float max_cfo_delta_hz;
	float max_csi_delta;
	uint32_t et_evidence;		/* SW_ET_EVID_* bitmask */
	int et_confidence;		/* 0..100 */
	int et_flagged;
	uint64_t et_last_alert_ms;
};

/* Passive ESB HID / MouseJack summary ingested from local ESB status JSON */
struct sw_esb_audit {
	int available;
	uint64_t updated_ms;
	int hid_devices;
	int unencrypted_devices;
	int mousejack_exposed;
};

/* Aggregated environment posture summary */
struct sw_audit_summary {
	int score;			/* 0..100 */
	char grade[4];			/* "A", "B", "C", "D", "F", or "N/A" */
	int audited_aps;
	int open_aps;
	int wep_aps;
	int wpa1_tkip_aps;
	int wpa2_psk_aps;
	int wpa2_ent_aps;
	int wpa3_trans_aps;
	int wpa3_sae_aps;
	int owe_aps;
	int pmf_required_aps;
	int pmf_capable_aps;
	int pmf_disabled_aps;
	int wps_aps;
	int tkip_aps;
	int weak_aps;
	int evil_twin_aps;
	struct sw_esb_audit esb;
};

struct sw_engine_stats {
	uint64_t wifi_frames;
	uint64_t wifi_2g;
	uint64_t wifi_5g;
	uint64_t wifi_6g;
	uint64_t ble_advs;
	uint64_t total_matches;
	uint64_t total_alerts;
	uint64_t spam_suppressed;
	uint64_t deauth_frames;
	uint64_t rid_decoded;
	uint64_t dfs_pulses;
	uint64_t dfs_radar_events;
	uint64_t dfs_test_pulses;
	uint64_t cat_hits[SW_CAT_COUNT];
	int threat_score;
	enum sw_threat_level threat_level;
	int active_sightings;
	int matched_sightings;
	uint64_t total_unique_sightings;
	uint64_t evicted_sightings;
	uint64_t expired_sightings;
};

struct sw_sighting_ord {
	uint64_t last_seen_ms;
	int16_t idx;
	uint8_t matched;
	uint8_t tier;
	int16_t weight;
};

struct sw_sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

#include "airspace.h"

struct sw_engine {
	pthread_mutex_t lock;
	struct sw_rule rules[SW_MAX_RULES];
	int n_rules;
	uint32_t next_custom_id;
	struct sw_allow_entry allow[SW_MAX_ALLOW];
	int n_allow;
	struct sw_sighting sightings[SW_MAX_SIGHTINGS];
	int16_t hash_slot[SW_HASH_SZ];	/* open-addressing index into sightings[], -1=empty */
	struct sw_sighting_ord sightings_ord[SW_MAX_SIGHTINGS];
	int n_sightings_used;
	uint64_t ambient_ttl_ms;

	/* Pre-indexed rule fast paths (rebuilt whenever rules change) */
	uint64_t oui_b0_mask[4];	/* 256-bit bloom for OUI/MAC first byte */
	uint64_t uuid16_mask[16];	/* 1024-bit hash bloom for BLE UUID16 */
	uint64_t cid_mask[16];		/* 1024-bit hash bloom for BLE Company ID */
	uint16_t idx_oui_mac[SW_MAX_RULES];
	int n_oui_mac;
	uint16_t idx_ssid[SW_MAX_RULES];
	int n_ssid;
	uint16_t idx_ble_name[SW_MAX_RULES];
	int n_ble_name;
	uint16_t idx_ble_u16[SW_MAX_RULES];
	int n_ble_u16;
	uint16_t idx_ble_u128[SW_MAX_RULES];
	int n_ble_u128;
	uint16_t idx_ble_cid[SW_MAX_RULES];
	int n_ble_cid;

	struct sw_alert alerts[SW_MAX_ALERTS];
	uint64_t alert_seq;
	int alert_head;
	int alert_count;

	/* Eye Spy decaying threat score */
	int threat_score;
	uint64_t last_decay_ms;

	/* Behavioral windows */
	struct sw_probe_state probes[SW_MAX_PROBE_TRACK];
	uint64_t deauth_win_ms;
	int deauth_win_cnt;
	uint64_t deauth_last_alert_ms;
	uint64_t spam_win_ms;
	int spam_win_cnt;
	uint8_t spam_macs[SW_MAX_SPAM_MACS][6];
	int spam_mac_cnt;
	uint64_t spam_last_alert_ms;

	/* Last known GPS fix from Wi-Fi PPI/Kismet tags */
	struct sw_gps last_gps;
	uint64_t last_gps_ms;

	/* Counters */
	struct sw_engine_stats st;

	/* Persistent custom rules file (optional) */
	char rules_path[256];

	/* Live ingestion connection states (atomics updated by ingest threads) */
	atomic_int wifi_connected;
	atomic_int ble_connected;
	char ble_version[48];

	/* Band-0 WF4 DFS / RDD background radar monitor state */
	atomic_int dfs_connected;
	atomic_int dfs_freq_mhz;
	atomic_int dfs_target_freq_mhz;		/* 0=auto 5G DFS sweep, else fixed MHz */
	atomic_int dfs_rssi_dbm;
	atomic_uint dfs_hops;
	atomic_int dfs_req_freq;		/* >=0 pending tune request, -1 none */
	atomic_int dfs_req_test_pulse;		/* 1 = pending one-shot HW test pulse */
	struct sw_dfs_event dfs_events[SW_MAX_DFS_EVENTS];
	uint64_t dfs_event_seq;
	int dfs_head;
	int dfs_count;
	struct sw_dfs_hist_entry dfs_hist[SW_DFS_PRI_WIN];
	int dfs_hist_head;
	int dfs_hist_count;
	uint64_t dfs_last_radar_ms;
	uint16_t dfs_last_radar_freq;

	/* Passive wireless security posture & Evil-Twin audit state (audit.c) */
	struct sw_audit_ap audit_aps[SW_MAX_AUDIT_APS];
	struct sw_esb_audit esb_audit;
	char esb_status_path[256];

	/* Live tri-band Wi-Fi Airspace Explorer state (airspace.c) */
	struct sw_airspace airspace;

	/* Live passive BLE IoT & environmental sensor wall (ble_sensors.c) */
	struct sw_sensors sensors;
};

/* Helpers */
uint64_t sw_now_ms(void);
uint64_t sw_wall_ms(void);
const char *sw_cat_name(enum sw_cat c);
enum sw_cat sw_cat_parse(const char *s);
const char *sw_tier_name(enum sw_tier t);
enum sw_tier sw_tier_parse(const char *s);
const char *sw_band_name(enum sw_band b);
const char *sw_threat_name(enum sw_threat_level lvl);
void sw_mac_str(const uint8_t mac[6], char out[18]);
int sw_parse_hex_bytes(const char *s, uint8_t *out, int max_bytes);

void sw_sb_init(struct sw_sb *sb, char *buf, size_t cap);
void sw_sb_puts(struct sw_sb *sb, const char *s);
void sw_sb_printf(struct sw_sb *sb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void sw_sb_put_json_str(struct sw_sb *sb, const char *s);
int sw_sb_try_commit(struct sw_sb *sb, size_t mark, size_t tail_reserve, int *any_trunc);
int sw_parse_hex_u16(const char *s, uint16_t *out);
int sw_json_get_str(const char *obj, const char *key, char *out, size_t cap);
int sw_json_get_int(const char *obj, const char *key, int def);

/* Engine (engine.c) */
void sw_engine_init(struct sw_engine *e, const char *rules_path);
void sw_engine_destroy(struct sw_engine *e);
void sw_engine_tick(struct sw_engine *e, uint64_t now_ms);
void sw_engine_set_ambient_ttl_ms(struct sw_engine *e, uint64_t ttl_ms);
void sw_engine_on_wifi(struct sw_engine *e, const struct sw_wifi_frame *f);
void sw_engine_on_ble(struct sw_engine *e, const struct sw_ble_adv *a);
void sw_engine_on_dfs(struct sw_engine *e, const struct sw_dfs_pulse *p);
void sw_engine_clear(struct sw_engine *e);
int sw_engine_load_rules_file(struct sw_engine *e, const char *path);
int sw_engine_save_custom_rules(struct sw_engine *e);
int sw_engine_add_custom_rule(struct sw_engine *e, const struct sw_rule *r);
int sw_engine_del_custom_rule(struct sw_engine *e, const char *id);
int sw_engine_add_allow(struct sw_engine *e, const struct sw_allow_entry *a);
int sw_engine_del_allow(struct sw_engine *e, int idx);

/* JSON serialization (engine.c) */
void sw_json_status(struct sw_engine *e, struct sw_sb *sb, const char *listen_str,
		    const char *wifi_src, const char *ble_dev, const char *dfs_dev, int sse_clients);
void sw_json_sightings(struct sw_engine *e, struct sw_sb *sb, int matches_only);
void sw_json_sightings_limited(struct sw_engine *e, struct sw_sb *sb, int matches_only, int limit);
void sw_json_alerts(struct sw_engine *e, struct sw_sb *sb, uint64_t since_seq);
void sw_json_rules(struct sw_engine *e, struct sw_sb *sb);
void sw_json_dfs(struct sw_engine *e, struct sw_sb *sb, uint64_t since_seq);
void sw_json_audit(struct sw_engine *e, struct sw_sb *sb);
void sw_json_snapshot(struct sw_engine *e, struct sw_sb *sb, const char *listen_str,
		      const char *wifi_src, const char *ble_dev, const char *dfs_dev, int sse_clients);

/* Passive Security Posture & Evil-Twin Auditor (audit.c) */
const char *sw_sec_name(enum sw_sec_class c);
const char *sw_pmf_name(enum sw_pmf_mode p);
const char *sw_risk_name(int score);
void sw_audit_classify_wifi_frame(struct sw_wifi_frame *f);
int sw_audit_score_ap(const struct sw_audit_ap *ap);
void sw_audit_clear_locked(struct sw_engine *e);
void sw_audit_on_wifi_locked(struct sw_engine *e, const struct sw_wifi_frame *f, struct sw_sighting *s);
void sw_audit_compute_summary_locked(const struct sw_engine *e, struct sw_audit_summary *out);
void sw_audit_set_esb_status_path(struct sw_engine *e, const char *path);
int sw_audit_ingest_esb_json(struct sw_engine *e, const char *json, uint64_t now_ms);
void sw_audit_poll_esb_status(struct sw_engine *e, uint64_t now_ms);
void sw_engine_record_audit_alert_locked(struct sw_engine *e, struct sw_sighting *s,
					 const struct sw_wifi_frame *f, enum sw_cat cat,
					 enum sw_tier tier, int weight, const char *rule_id,
					 const char *rule_name, const char *detail);

/* ASTM F3411 / OpenDroneID decoder (rid.c) */
int sw_rid_parse_msg(const uint8_t *msg, size_t len, struct sw_remote_id *out, const char *transport);
int sw_rid_parse_ble_svc(const uint8_t *data, size_t len, struct sw_remote_id *out);
int sw_rid_parse_wifi_ie(const uint8_t *ie_val, size_t len, struct sw_remote_id *out, const char *transport);

/* Wi-Fi PCAPng / PCAP ingest (wifi_ingest.c) */
struct sw_wifi_parser {
	uint8_t *buf;
	size_t len;
	size_t cap;
	int format;			/* 0=unknown, 1=pcapng, 2=pcap */
	uint32_t linktype;		/* 192=PPI, 127=Radiotap, 105=raw 802.11 */
};

void sw_wifi_parser_init(struct sw_wifi_parser *p);
void sw_wifi_parser_free(struct sw_wifi_parser *p);
void sw_wifi_parser_feed(struct sw_wifi_parser *p, struct sw_engine *e, const uint8_t *data, size_t n);
int sw_wifi_parse_packet(const uint8_t *pkt, size_t len, uint32_t linktype,
			 const struct sw_gps *opt_gps, uint64_t ts_ms, struct sw_wifi_frame *out);

struct sw_wifi_thread {
	struct sw_engine *engine;
	char host[64];
	int port;
	atomic_int *stopping;
	pthread_t tid;
	int started;
};

int sw_wifi_start(struct sw_wifi_thread *wt, struct sw_engine *e, const char *host, int port, atomic_int *stopping);
void sw_wifi_stop(struct sw_wifi_thread *wt);

/* Passive BLE EFR32MG21 BGAPI ingest (ble_ingest.c) */
int sw_ble_parse_bgapi_evt(uint8_t cls, uint8_t id, const uint8_t *body, size_t len,
			   uint64_t ts_ms, struct sw_ble_adv *out);

struct sw_ble_thread {
	struct sw_engine *engine;
	char dev[128];
	int baud;
	atomic_int *stopping;
	pthread_t tid;
	int started;
};

int sw_ble_start(struct sw_ble_thread *bt, struct sw_engine *e, const char *dev, int baud, atomic_int *stopping);
void sw_ble_stop(struct sw_ble_thread *bt);

/* Band-0 WF4 DFS / RDD background radar ingest (dfs_ingest.c) */
int sw_dfs_decode_raw(uint32_t w0, uint32_t w1, uint32_t meta, uint32_t seq,
		      uint64_t ts_ms, uint64_t wall_ms, struct sw_dfs_pulse *out);
int sw_dfs_radio_session_state(const char *state_path);

struct sw_dfs_thread {
	struct sw_engine *engine;
	char dev[128];
	int freq_mhz;			/* 0=auto 5G DFS sweep, else fixed MHz */
	int dwell_ms;
	atomic_int *stopping;
	pthread_t tid;
	int started;
};

int sw_dfs_start(struct sw_dfs_thread *dt, struct sw_engine *e, const char *dev,
		 int freq_mhz, int dwell_ms, atomic_int *stopping);
void sw_dfs_stop(struct sw_dfs_thread *dt);

/* HTTP/SSE server (http.c) */
struct sw_http_cfg {
	const char *listen;
	int port;
	const char *status_path;
	const char *wifi_src;
	const char *ble_dev;
	const char *dfs_dev;
};

int sw_http_run(struct sw_engine *e, const struct sw_http_cfg *cfg, atomic_int *stopping);

#endif
