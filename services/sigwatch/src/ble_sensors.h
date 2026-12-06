// SPDX-License-Identifier: MIT
#ifndef W1700K_SIGWATCH_BLE_SENSORS_H
#define W1700K_SIGWATCH_BLE_SENSORS_H

#include <stddef.h>
#include <stdint.h>

#define SW_MAX_SENSORS 128
#define SW_SENSOR_HIST_LEN 16
#define SW_SENSOR_DEFAULT_STALE_MS (600u * 1000u)

struct sw_engine;
struct sw_ble_adv;
struct sw_sb;

enum sw_sensor_proto {
	SW_SENSOR_NONE = 0,
	SW_SENSOR_BTHOME_V2 = 1,
	SW_SENSOR_RUUVI_V2 = 2,
	SW_SENSOR_RUUVI_V1 = 3,
	SW_SENSOR_GOVEE = 4,
	SW_SENSOR_XIAOMI_ATC = 5,
	SW_SENSOR_XIAOMI_PVVX = 6,
	SW_SENSOR_TPMS = 7,
};

/* Bitmask of populated fields in sw_ble_sensor_sample / sw_sensor_entry */
#define SW_SF_TEMP        (1u << 0)
#define SW_SF_HUMIDITY    (1u << 1)
#define SW_SF_PRESSURE    (1u << 2)
#define SW_SF_BATTERY_PCT (1u << 3)
#define SW_SF_BATTERY_MV  (1u << 4)
#define SW_SF_ILLUMINANCE (1u << 5)
#define SW_SF_PM25        (1u << 6)
#define SW_SF_CO2         (1u << 7)
#define SW_SF_MOTION      (1u << 8)
#define SW_SF_WINDOW      (1u << 9)
#define SW_SF_ACCEL       (1u << 10)
#define SW_SF_TX_POWER    (1u << 11)
#define SW_SF_MOVEMENT    (1u << 12)
#define SW_SF_TPMS        (1u << 13)

/* Decoded single passive BLE sensor advertisement sample */
struct sw_ble_sensor_sample {
	uint8_t valid;
	uint8_t encrypted_skipped;	/* 1 if encrypted BTHome v2 frame was rejected */
	uint8_t proto;			/* enum sw_sensor_proto */
	uint32_t fields;		/* SW_SF_* bitmask */
	float temp_c;
	float humidity_pct;
	float pressure_hpa;
	uint8_t battery_pct;
	uint16_t battery_mv;
	float illuminance_lx;
	uint16_t pm25_ugm3;
	uint16_t co2_ppm;
	uint8_t motion;
	uint8_t window_open;
	int16_t accel_x_mg;
	int16_t accel_y_mg;
	int16_t accel_z_mg;
	int8_t tx_power_dbm;
	uint8_t movement_cnt;
	float tire_kpa;
	float tire_psi;
	uint8_t tpms_alarm;
};

/* Bounded per-sensor state with rolling sparkline history */
struct sw_sensor_entry {
	uint8_t used;
	uint8_t mac[6];
	char name[36];
	uint8_t proto;			/* enum sw_sensor_proto */
	uint32_t fields;		/* SW_SF_* bitmask */
	int8_t rssi_last;
	int8_t rssi_max;
	uint8_t channel;
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	uint64_t readings;

	float temp_c;
	float humidity_pct;
	float pressure_hpa;
	uint8_t battery_pct;
	uint16_t battery_mv;
	float illuminance_lx;
	uint16_t pm25_ugm3;
	uint16_t co2_ppm;
	uint8_t motion;
	uint8_t window_open;
	int16_t accel_x_mg;
	int16_t accel_y_mg;
	int16_t accel_z_mg;
	int8_t tx_power_dbm;
	uint8_t movement_cnt;
	float tire_kpa;
	float tire_psi;
	uint8_t tpms_alarm;

	uint32_t hist_field;		/* SW_SF_* metric currently tracked in sparkline */
	uint8_t hist_rank;
	char hist_unit[8];
	float hist_vals[SW_SENSOR_HIST_LEN];
	uint8_t hist_head;
	uint8_t hist_count;
};

struct sw_sensors_summary {
	int active_sensors;
	uint64_t total_readings;
	uint64_t encrypted_skipped;
	uint64_t evicted_sensors;
	int bthome_v2;
	int ruuvi;
	int govee;
	int xiaomi;
	int tpms;
};

/* Bounded in-RAM BLE sensor state embedded in struct sw_engine (protected by e->lock) */
struct sw_sensors {
	uint64_t stale_ms;
	uint64_t total_readings;
	uint64_t encrypted_skipped;
	uint64_t evicted_sensors;
	struct sw_sensor_entry entries[SW_MAX_SENSORS];
};

const char *sw_sensor_proto_name(enum sw_sensor_proto p);
const char *sw_sensor_proto_id(enum sw_sensor_proto p);

/* Pure stateless protocol parsers (bounds-checked, zero dynamic allocation) */
int sw_sensor_parse_bthome_v2(const uint8_t *data, size_t len, struct sw_ble_sensor_sample *out);
int sw_sensor_parse_ruuvi(const uint8_t *data, size_t len, struct sw_ble_sensor_sample *out);
int sw_sensor_parse_govee(uint16_t company_id, const uint8_t *data, size_t len, struct sw_ble_sensor_sample *out);
int sw_sensor_parse_xiaomi_181a(const uint8_t *data, size_t len, struct sw_ble_sensor_sample *out);
int sw_sensor_parse_tpms(uint16_t company_id, int has_fbb0_uuid, const uint8_t *data, size_t len,
			 struct sw_ble_sensor_sample *out);
int sw_sensor_parse_ad(const uint8_t *ad, size_t ad_len, struct sw_ble_sensor_sample *out);
int sw_sensor_parse_adv_fields(const struct sw_ble_adv *a, struct sw_ble_sensor_sample *out);

/* Engine lifecycle & serialization */
void sw_sensors_init_locked(struct sw_engine *e);
void sw_sensors_clear_locked(struct sw_engine *e);
void sw_sensors_set_stale_ms(struct sw_engine *e, uint64_t stale_ms);
void sw_sensors_tick_locked(struct sw_engine *e, uint64_t now_ms);
void sw_sensors_on_ble_locked(struct sw_engine *e, const struct sw_ble_adv *a);
void sw_sensors_summary_locked(const struct sw_engine *e, struct sw_sensors_summary *out);

void sw_json_sensors_at(struct sw_engine *e, struct sw_sb *sb, uint64_t now_ms);
void sw_json_sensors(struct sw_engine *e, struct sw_sb *sb);

#endif
