// SPDX-License-Identifier: MIT
/*
 * Live 2.4 GHz Meshtastic LoRa demodulator, AES-128/256-CTR decryptor,
 * Protobuf decoder (TEXT_MESSAGE, POSITION, NODEINFO, TELEMETRY),
 * and bounded node/message state table (T2-09).
 */
#ifndef W1700K_ELRS_MESHTASTIC_H
#define W1700K_ELRS_MESHTASTIC_H

#include <stddef.h>
#include <stdint.h>

#include "elrs.h"

#define MESH_SYNC_WORD 0x2Bu
#define MESH_HDR_BYTES 16
#define MESH_MAX_PAYLOAD 255
#define MESH_MAX_DATA (MESH_MAX_PAYLOAD - MESH_HDR_BYTES)
#define MESH_MAX_NODES 128
#define MESH_MAX_MSGS 128
#define MESH_MAX_TEXT 240
#define MESH_MAX_NAME 48
#define MESH_MAX_SHORT 12

enum mesh_preset_id {
	MESH_PRESET_LONG_FAST = 0,
	MESH_PRESET_SHORT_FAST = 1,
	MESH_PRESET_SHORT_TURBO = 2,
	MESH_PRESET_LONG_MODERATE = 3,
	MESH_PRESET_MEDIUM_FAST = 4,
	MESH_PRESET_COUNT = 5,		/* concrete PHY presets in mesh_presets[] */
	MESH_PRESET_AUTO = 5,		/* multi-preset automatic demodulation (default) */
};

struct mesh_preset_spec {
	enum mesh_preset_id id;
	const char *name;
	int sf;			/* 7, 9, or 11 */
	double bw_hz;		/* 406250, 812500, or 1625000 */
	int cr;			/* 1..4 -> CR 4/5 .. 4/8 */
	int ldro;		/* 1 if low-data-rate optimize enabled */
	int preamble_syms;	/* default 16 */
	double sample_rate_hz;	/* 2 * bw_hz (OSR = 2) */
	double max_toa_s;	/* max burst duration cap */
};

extern const struct mesh_preset_spec mesh_presets[MESH_PRESET_COUNT];

/* Meshtastic PortNum subset decoded natively. */
enum mesh_portnum {
	MESH_PORT_UNKNOWN = 0,
	MESH_PORT_TEXT_MESSAGE = 1,
	MESH_PORT_POSITION = 3,
	MESH_PORT_NODEINFO = 4,
	MESH_PORT_TELEMETRY = 67,
};

/* Raw 16-byte Meshtastic OTA PacketHeader. */
struct mesh_ota_hdr {
	uint32_t to;
	uint32_t from;
	uint32_t id;
	uint8_t hop_limit;
	uint8_t want_ack;
	uint8_t via_mqtt;
	uint8_t hop_start;
	uint8_t channel_hash;
	uint8_t next_hop;
	uint8_t relay_node;
};

/* Decoded PHY LoRa frame. */
struct mesh_phy_pkt {
	enum mesh_preset_id preset;
	int sf;
	int cr;			/* 1..4 (CR 4/5..4/8) */
	int crc_present;
	int len;		/* payload bytes (excluding 2-byte LoRa CRC) */
	uint8_t bytes[MESH_MAX_PAYLOAD];
	int sample_offset;
	int end_offset;
	float cfo_hz;
	float power;
	float snr_db;
};

/* Decoded Meshtastic application payload. */
struct mesh_decoded_pkt {
	struct mesh_ota_hdr hdr;
	uint32_t portnum;
	int want_response;
	uint32_t dest;
	uint32_t source;
	uint32_t request_id;
	uint32_t reply_id;
	int decrypted_with_custom;

	/* TEXT_MESSAGE_APP (1) */
	int has_text;
	char text[MESH_MAX_TEXT];

	/* POSITION_APP (3) */
	int has_pos;
	double lat;
	double lon;
	int32_t alt_m;
	uint32_t pos_time;
	uint32_t precision_bits;
	uint32_t ground_speed;
	uint32_t sats_in_view;

	/* NODEINFO_APP (4) */
	int has_nodeinfo;
	char user_id[16];
	char long_name[MESH_MAX_NAME];
	char short_name[MESH_MAX_SHORT];
	uint32_t hw_model;

	/* TELEMETRY_APP (67) */
	int has_dev_metrics;
	uint32_t tlm_time;
	int has_battery;
	uint32_t battery_level;
	int has_voltage;
	float voltage;
	int has_ch_util;
	float channel_utilization;
	int has_air_util;
	float air_util_tx;
	int has_uptime;
	uint32_t uptime_seconds;

	int has_env_metrics;
	int has_temp;
	float temperature;
	int has_humidity;
	float relative_humidity;
	int has_pressure;
	float barometric_pressure;
};

struct mesh_stats {
	uint64_t bursts_scanned;
	uint64_t phy_pkts;
	uint64_t crc_fail;
	uint64_t decrypt_fail;
	uint64_t packets;
	uint64_t text_msgs;
	uint64_t positions;
	uint64_t nodeinfos;
	uint64_t telemetries;
};

struct mesh_rx;
struct mesh_state;

/* Preset helpers */
int mesh_preset_from_name(const char *name, enum mesh_preset_id *out);
const char *mesh_preset_name(enum mesh_preset_id id);
const struct mesh_preset_spec *mesh_preset_get(enum mesh_preset_id id);

/* Pure-C11 cryptographic & framing primitives (also directly unit-testable) */
void mesh_aes_ctr(const uint8_t *key, int key_len, const uint8_t nonce[16],
		  const uint8_t *in, uint8_t *out, size_t len);
void mesh_build_nonce(uint32_t packet_id, uint32_t from_node, uint8_t nonce[16]);
int mesh_expand_psk(const uint8_t *raw_psk, size_t raw_len, uint8_t key_out[32], int *key_len_out);
int mesh_base64_decode(const char *b64, uint8_t *out, size_t out_cap, size_t *out_len);
uint16_t mesh_lora_crc16(const uint8_t *data, size_t len);
uint8_t mesh_channel_hash(const char *name, const uint8_t *key, size_t key_len);

/* Packet parser + decryptor (stateless) */
int mesh_parse_ota_hdr(const uint8_t *frame, size_t len, struct mesh_ota_hdr *hdr);
int mesh_decode_protobuf(const uint8_t *buf, size_t len, struct mesh_decoded_pkt *out);
int mesh_decrypt_and_decode(const uint8_t *frame, size_t len,
			    const uint8_t *custom_key, int custom_key_len, int has_custom,
			    struct mesh_decoded_pkt *out);

/* Per-worker LoRa PHY demodulator (heap-allocated FFT/chirp tables, low stack usage) */
struct mesh_rx *mesh_rx_new(void);
void mesh_rx_free(struct mesh_rx *rx);
int mesh_rx_demod(struct mesh_rx *rx, enum mesh_preset_id preset,
		  const cf *samples, int n_samples,
		  struct mesh_phy_pkt *out, int max_out);

/* Thread-safe pipeline state (bounded nodes & messages rings + PSK management) */
struct mesh_state *mesh_state_new(enum mesh_preset_id preset, elrs_event_fn emit, void *emit_ctx);
void mesh_state_free(struct mesh_state *st);
void mesh_state_clear(struct mesh_state *st);
void mesh_state_set_preset(struct mesh_state *st, enum mesh_preset_id preset);
enum mesh_preset_id mesh_state_get_preset(const struct mesh_state *st);
int mesh_state_set_psk_b64(struct mesh_state *st, const char *b64, int *key_bits_out);
void mesh_state_clear_psk(struct mesh_state *st);
int mesh_state_has_custom_psk(const struct mesh_state *st);
void mesh_state_note_scan(struct mesh_state *st);
void mesh_state_note_crc_fail(struct mesh_state *st);

/* Feed a CRC-validated PHY packet into decryption, state tables, and SSE emission. */
int mesh_state_feed(struct mesh_state *st, const struct mesh_phy_pkt *phy,
		    double freq_hz, float rssi_dbm, uint64_t t_ns);

void mesh_state_stats(const struct mesh_state *st, struct mesh_stats *out,
		      int *active_nodes, int *active_msgs);
size_t mesh_state_json(const struct mesh_state *st, const char *mode_str,
		       char *buf, size_t cap);

#endif
