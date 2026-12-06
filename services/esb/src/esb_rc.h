// SPDX-License-Identifier: MIT
/*
 * Multi-Protocol 2.4 GHz RC Dissector & Normalized Telemetry State:
 *   - ESB / XN297 Micro-Drones (T2-05):
 *       Bayang (15B), SymaX (10B), Hubsan H107 (16B), CX-10 Green/Blue (15B), H8 Mini/3D (20B)
 *   - Wideband Plaintext GFSK RC & Telemetry (T2-06):
 *       FlySky AFHDS 2A (A7105 500 kbps: 0x58 14-ch PWM + 0xAA/0xAC i-BUS telemetry)
 *       FrSky ACCST D8  (CC2500 100 kbps: 8-ch sticks + A1/A2/RSSI + Hub telemetry)
 *       FrSky ACCST D16 (CC2500 100 kbps: 8/16-ch 12-bit sticks + S.Port telemetry)
 *
 * Pure passive parser with strict checksum & range verification (zero dynamic allocation).
 */
#ifndef W1700K_ESB_RC_H
#define W1700K_ESB_RC_H

#include <stddef.h>
#include <stdint.h>

struct esb_sb;

enum esb_rc_proto {
	ESB_RC_NONE = 0,
	ESB_RC_BAYANG = 1,
	ESB_RC_SYMAX = 2,
	ESB_RC_HUBSAN = 3,
	ESB_RC_CX10 = 4,
	ESB_RC_H8 = 5,
	ESB_RC_FLYSKY_AFHDS2A = 6,
	ESB_RC_FRSKY_D8 = 7,
	ESB_RC_FRSKY_D16 = 8,
	ESB_RC_DSM2 = 9,
	ESB_RC_DSMX = 10,
	ESB_RC_HOTT = 11,
	ESB_RC_SFHSS = 12,
	ESB_RC_TFHSS = 13,
	ESB_RC_JETI_EX = 14
};

#define ESB_RC_MAX_CHANNELS 16

#define ESB_RC_FLAG_FLIP     (1u << 0)
#define ESB_RC_FLAG_RTH      (1u << 1)
#define ESB_RC_FLAG_HEADLESS (1u << 2)
#define ESB_RC_FLAG_EXPERT   (1u << 3)
#define ESB_RC_FLAG_VIDEO    (1u << 4)
#define ESB_RC_FLAG_PICTURE  (1u << 5)
#define ESB_RC_FLAG_LED      (1u << 6)
#define ESB_RC_FLAG_INVERTED (1u << 7)

#define ESB_RC_STREAM_WIN 4

struct esb_rc_chunk {
	uint64_t t_ns;
	uint8_t data[10];
	uint8_t len;
	uint8_t is_sport;		/* 1 = D16 S.Port, 0 = D8 Hub */
};

/* Per-device incremental byte-stream reassembly state for FrSky D16 S.Port & D8 Hub. */
struct esb_rc_stream {
	/* S.Port (0x7E framed, 0x7D byte-stuffed, 8-byte payload) */
	uint8_t sport_buf[12];
	uint8_t sport_len;
	uint8_t sport_esc;
	uint8_t sport_in_frame;
	/* FrSky Hub (0x5E framed, 0x5D byte-stuffed, 3-byte id+lo+hi) */
	uint8_t hub_buf[6];
	uint8_t hub_len;
	uint8_t hub_esc;
	uint8_t hub_in_frame;
	/* Partial Hub coordinate/alt accumulators (BP + AP + N/S/E/W) */
	int16_t hub_baro_bp;
	int16_t hub_gps_alt_bp;
	uint16_t hub_lat_bp, hub_lat_ap;
	uint16_t hub_lon_bp, hub_lon_ap;
	uint16_t hub_spd_bp;
	uint8_t hub_have_baro_bp;
	uint8_t hub_have_gps_alt_bp;
	uint8_t hub_have_lat_bp, hub_have_lat_ap;
	uint8_t hub_have_lon_bp, hub_have_lon_ap;
	/* Timestamp-ordered sliding window (handles out-of-order parallel worker completion). */
	struct esb_rc_chunk win[ESB_RC_STREAM_WIN];
	uint8_t win_n;
	uint64_t seq_gen;
};

struct esb_rc_frame {
	enum esb_rc_proto proto;
	int is_telemetry;		/* 1 for telemetry-only frame, 0 for control sticks */
	int has_sticks;			/* 1 if throttle/yaw/pitch/roll are populated */
	float throttle;			/* [0.0 .. 1.0] */
	float yaw;			/* [-1.0 .. +1.0] */
	float pitch;			/* [-1.0 .. +1.0] */
	float roll;			/* [-1.0 .. +1.0] */
	uint32_t flags;			/* ESB_RC_FLAG_* bitmask */
	int has_trims;
	int8_t trim_roll;
	int8_t trim_pitch;
	int8_t trim_yaw;

	/* Protocol TX / RX identifiers (FlySky AFHDS 2A, FrSky D8/D16) */
	int has_tx_id;
	uint32_t tx_id;
	uint8_t tx_id_bytes;		/* 2 (D8), 3 (D16), or 4 (AFHDS 2A) */
	int has_rx_id;
	uint32_t rx_id;

	/* Multi-channel PWM microseconds (channels 1..16, e.g. 1000..2000 us) */
	uint8_t num_channels;
	uint16_t ch_mask;		/* bit i set => channels_us[i] valid in this frame */
	uint16_t channels_us[ESB_RC_MAX_CHANNELS];

	/* Battery & link telemetry */
	int has_vbat;
	uint16_t vbat_mv;		/* primary / external battery voltage in mV */
	int has_int_vbat;
	uint16_t int_vbat_mv;		/* internal RX voltage in mV (AFHDS 2A INTV / FrSky A1/RxBt) */
	int has_curr;
	float curr_a;			/* current draw in Amps */
	int has_lqi;
	uint8_t rx_lqi;			/* RX link quality (0..100%) or Bayang LQI */
	int has_tlm_rssi;
	int16_t tlm_rssi;		/* telemetry-reported RSSI (dBm or 0..100) */
	int has_tlm_noise;
	int16_t tlm_noise;		/* AFHDS 2A receiver noise */
	int has_tlm_snr;
	int16_t tlm_snr;		/* AFHDS 2A receiver SNR (dB) */
	int has_err_pct;
	uint8_t err_pct;		/* AFHDS 2A link error rate (0..100%) */
	int has_fades;
	uint16_t fades;			/* Spektrum X-Bus Flight Log antenna fades */
	int has_frame_losses;
	uint16_t frame_losses;		/* Spektrum X-Bus Flight Log frame losses */
	int has_holds;
	uint16_t holds;			/* Spektrum X-Bus Flight Log holds */

	/* Environmental / flight telemetry */
	int has_temp;
	float temp_c;			/* temperature in degrees C */
	int has_rpm;
	uint32_t rpm;			/* motor / prop RPM */
	int has_alt;
	float alt_m;			/* barometric altitude in meters */
	int has_vario;
	float vario_mps;		/* vertical speed in m/s */

	/* Telemetry GPS (synthetic / decoded aircraft GPS) */
	int has_gps;
	uint8_t has_gps_lat;
	uint8_t has_gps_lon;
	uint8_t has_gps_alt;
	uint8_t has_gps_speed;
	double gps_lat;
	double gps_lon;
	float gps_alt_m;
	float gps_speed_mps;

	/* Raw carried sub-stream bytes from a single FrSky D16 S.Port or D8 Hub burst */
	uint64_t stream_t_ns;
	uint8_t sport_raw[6];
	uint8_t sport_raw_len;
	uint8_t hub_raw[10];
	uint8_t hub_raw_len;

	/* Persistent per-device stream reassembler (managed by esb_rc_merge / tracker) */
	struct esb_rc_stream stream;
};

/* Human-readable protocol name ("Bayang", ..., "FLYSKY_AFHDS2A", "FRSKY_D8", "FRSKY_D16",
 * "DSM2", "DSMX", "HOTT", "SFHSS", "TFHSS", "JETI_EX", or ""). */
const char *esb_rc_proto_name(enum esb_rc_proto proto);

/* Lowercase normalized protocol slug ("dsm2", "dsmx", "hott", "sfhss", "tfhss", "jeti_ex",
 * "frsky_d8", "frsky_d16", "flysky_afhds2a", "bayang", ...). */
const char *esb_rc_proto_slug(enum esb_rc_proto proto);

/* Decode a single ESB/XN297 payload into `out`.
 * Returns 1 if payload matches a supported micro-drone protocol with valid checksum/bounds, 0 otherwise. */
int esb_rc_decode(const uint8_t *payload, int payload_len, struct esb_rc_frame *out);

/* Feed incremental FrSky D8 Hub (0x5E) or D16 S.Port (0x7E) telemetry bytes into persistent state. */
int esb_rc_hub_feed(struct esb_rc_frame *dst, const uint8_t *bytes, int len);
int esb_rc_sport_feed(struct esb_rc_frame *dst, const uint8_t *bytes, int len);

/* Merge newly decoded frame `in` into persistent per-device state `dst`
 * (preserves sticks when telemetry arrives, merges D16 channel banks & telemetry fields). */
void esb_rc_merge(struct esb_rc_frame *dst, const struct esb_rc_frame *in);

/* Backfill only missing fields from a delayed older frame `in` into `dst`. */
void esb_rc_backfill(struct esb_rc_frame *dst, const struct esb_rc_frame *in);

/* Append JSON object for `f` into `sb` (caller writes key prefix e.g. `"rc":`). */
void esb_rc_format_json(const struct esb_rc_frame *f, float pkt_rate_hz,
			uint64_t rc_packets, struct esb_sb *sb);

#endif /* W1700K_ESB_RC_H */
