/* SPDX-License-Identifier: MIT
 * Pure-C11 closed-loop on-die loopback RF metrology & packet verification engine (T3-06).
 *
 * Enforces the hard 'LPBK' on-die loopback safety interlock (ePA/FEM strictly OFF, 0 mW
 * external RF) against firmware/stream/guard.h and computes Hann-windowed FFT SNR, IMRR,
 * LO/DC leakage, passband flatness, and closed-loop ESB GFSK / LoRa SF7 packet BER.
 */
#ifndef W1700K_TX_SELFTEST_H
#define W1700K_TX_SELFTEST_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SELFTEST_TX_MODE_LOOPBACK 0
#define SELFTEST_TX_MODE_DIGITAL  1
#define SELFTEST_TX_MODE_ANTENNA  2

/* 'LPBK' — must match MT7996_PROBE_OWN_WM_LOOPBACK_MAGIC in probe_page.h */
#define SELFTEST_LPBK_MAGIC 0x4b42504cu

#define SELFTEST_MAX_BANDS 3
#define SELFTEST_ESB_ADDR_LEN 5
#define SELFTEST_ESB_PAYLOAD_LEN 16
#define SELFTEST_ESB_TOTAL_BITS (8 + 40 + 9 + (SELFTEST_ESB_PAYLOAD_LEN * 8) + 16) /* 201 bits */
#define SELFTEST_LORA_SF 7
#define SELFTEST_LORA_N_PRE 12
#define SELFTEST_LORA_SYNC_WORD 0x12u
#define SELFTEST_LORA_OTA_BYTES 8
#define SELFTEST_LORA_N_SYMS 21
#define SELFTEST_LORA_BW_HZ 812500.0
#define SELFTEST_FLATNESS_TONES 7

/* Default synthetic test vectors (non-private, deterministic) */
static const uint8_t SELFTEST_ESB_ADDR[SELFTEST_ESB_ADDR_LEN] = {
	0xe7u, 0xd3u, 0xa5u, 0x5au, 0xc3u
};
static const uint8_t SELFTEST_ESB_PAYLOAD[SELFTEST_ESB_PAYLOAD_LEN] = {
	'W', '1', '7', '0', '0', 'K', '-', 'L',
	'P', 'B', 'K', '-', 'T', 'E', 'S', 'T'
};
static const uint8_t SELFTEST_ELRS_UID[6] = {
	0x00u, 0x00u, 0x11u, 0x22u, 0x33u, 0x44u
};

enum selftest_impairment {
	SELFTEST_IMPAIR_NONE = 0,
	SELFTEST_IMPAIR_IQ = 1,           /* Strong I/Q imbalance degrading IMRR */
	SELFTEST_IMPAIR_DC = 2,           /* Strong DC/LO offset degrading LO leakage */
	SELFTEST_IMPAIR_NOISE = 3,        /* Heavy AWGN degrading CW SNR */
	SELFTEST_IMPAIR_FLATNESS = 4,     /* Passband tilt degrading flatness */
	SELFTEST_IMPAIR_ESB_CORRUPT = 5,  /* Bit corruption in ESB burst */
	SELFTEST_IMPAIR_LORA_CORRUPT = 6, /* Symbol corruption in LoRa burst */
};

struct selftest_guard_state {
	int tx_mode;             /* Must be SELFTEST_TX_MODE_LOOPBACK */
	int allow_antenna;       /* Must be 0 */
	int epa_enabled;         /* Must be 0 */
	uint32_t wm_unlock_word; /* Must be SELFTEST_LPBK_MAGIC ('LPBK') */
};

struct selftest_limits {
	double min_cw_snr_db;
	double min_imrr_db;
	double max_lo_leakage_db; /* dBc (e.g. -15.0: more negative is better) */
	double max_flatness_db;   /* peak-to-peak dB across swept passband tones */
	double max_esb_ber;
	double max_lora_ber;
	int require_esb_decode;
	int require_lora_decode;
};

struct selftest_cw_metrics {
	double tone_mag_db;
	double cw_snr_db;
	double imrr_db;
	double lo_leakage_db;
};

struct selftest_esb_result {
	int decode_ok;
	int crc_ok;
	int bit_errors;
	int total_bits;
	double ber;
	uint8_t addr[SELFTEST_ESB_ADDR_LEN];
	uint8_t payload[SELFTEST_ESB_PAYLOAD_LEN];
};

struct selftest_lora_result {
	int decode_ok;
	int crc_ok;
	int sync_ok;
	int symbol_errors;
	int bit_errors;
	int total_bits;
	double ber;
	uint8_t ota[SELFTEST_LORA_OTA_BYTES];
};

struct selftest_band_result {
	uint32_t band;
	double freq_mhz;
	double cw_snr_db;
	double imrr_db;
	double lo_leakage_db;
	double flatness_db;
	int esb_decode_ok;
	int esb_crc_ok;
	int esb_bit_errors;
	int esb_total_bits;
	double esb_ber;
	int lora_decode_ok;
	int lora_crc_ok;
	int lora_symbol_errors;
	int lora_bit_errors;
	int lora_total_bits;
	double lora_ber;
	int lpbk_guard_verified;
	int epa_off;
	int pass;
	char fail_reason[128];
};

struct selftest_report {
	int ok;
	int pass;
	int synthetic;
	int lpbk_guard_verified;
	int epa_off;
	char tx_mode[16];
	char err[160];
	struct selftest_limits limits;
	int n_bands;
	struct selftest_band_result bands[SELFTEST_MAX_BANDS];
};

/* Fail-closed 'LPBK' safety interlock verification against firmware/stream/guard.h.
 * Returns 0 ONLY when TX_MODE == loopback, allow_antenna == 0, epa_enabled == 0,
 * wm_unlock_word == 'LPBK', and guard.h policy invariants all hold. */
int selftest_guard_verify(const struct selftest_guard_state *st, char *err, size_t err_len);

/* Default RF pass/fail limits aligned with MT7996 tri-band loopback silicon specs. */
struct selftest_limits selftest_default_limits(void);

/* Parse impairment string ("none"|"iq"|"dc"|"noise"|"flatness"|"esb_corrupt"|"lora_corrupt"). */
int selftest_parse_impairment(const char *s, enum selftest_impairment *out);

/* MT7996 raw14 conversion helpers (I in [29:16], Q in [13:0] — exact ICAP0/esb/elrs layout). */
void selftest_unpack_raw14(const uint32_t *words, size_t n, float *iq_out);
void selftest_pack_raw14(const float *iq_in, size_t n, uint32_t *words_out);

/* Hann-windowed radix-2 FFT CW tone metrology: SNR, IMRR (-f_tone), DC/LO leakage (bin 0).
 * n must be a power of 2 >= 256. Returns 0 on success, -1 on invalid arguments / OOM. */
int selftest_analyze_cw_f32(const float *iq, size_t n, double fs_hz, double f_tone_hz,
			    struct selftest_cw_metrics *out);

/* Multi-tone passband flatness via Hann-windowed FFT across freqs_hz[0..n_freqs-1]. */
int selftest_analyze_multitone_f32(const float *iq, size_t n, double fs_hz,
				   const double *freqs_hz, size_t n_freqs,
				   double *out_mags_db, double *out_flatness_db);

/* Compute peak-to-peak passband flatness (max - min) in dB from per-tone magnitudes. */
double selftest_flatness_from_mags(const double *mags_db, size_t n);

/* Enhanced ShockBurst (nRF24L01+ PS §7.3) CRC-16/0x1021, frame builder, GFSK mod & demod. */
uint16_t selftest_esb_crc16(const uint8_t *bits, size_t n_bits);
size_t selftest_esb_build_bits(const uint8_t addr[SELFTEST_ESB_ADDR_LEN],
			       const uint8_t *payload, size_t payload_len,
			       uint8_t pid, uint8_t no_ack,
			       uint8_t *out_bits, size_t max_bits);
size_t selftest_esb_modulate_f32(const uint8_t *bits, size_t n_bits,
				 double fs_hz, double bitrate_hz, double dev_hz,
				 double if_hz, float amp,
				 float *iq_out, size_t max_samples);
int selftest_esb_demod_f32(const float *iq, size_t n_samples,
			   double fs_hz, double bitrate_hz, double if_hz,
			   const uint8_t expected_addr[SELFTEST_ESB_ADDR_LEN],
			   const uint8_t *expected_payload, size_t expected_len,
			   uint8_t expected_pid, uint8_t expected_no_ack,
			   struct selftest_esb_result *out);

/* ExpressLRS L150 / SX1280 LoRa SF7 BW812.5kHz CR4/8 CRC-14, symbol codec, CSS mod & demod. */
uint16_t selftest_elrs_crc14(const uint8_t *data, size_t len, uint16_t init);
void selftest_lora_build_elrs_sync(const uint8_t uid[6], uint8_t out_ota[SELFTEST_LORA_OTA_BYTES]);
void selftest_lora_encode_symbols(const uint8_t ota[SELFTEST_LORA_OTA_BYTES],
				  uint16_t out_syms[SELFTEST_LORA_N_SYMS]);
void selftest_lora_decode_symbols(const uint16_t syms[SELFTEST_LORA_N_SYMS],
				  uint8_t out_ota[SELFTEST_LORA_OTA_BYTES]);
size_t selftest_lora_modulate_f32(const uint16_t *syms, size_t n_syms,
				  int sf, int n_pre, uint8_t sync_word,
				  double fs_hz, double bw_hz, double if_hz, float amp,
				  float *iq_out, size_t max_samples);
int selftest_lora_demod_f32(const float *iq, size_t n_samples,
			    double fs_hz, double bw_hz, double if_hz,
			    int sf, int n_pre, uint8_t sync_word,
			    const uint16_t *expected_syms, size_t n_syms,
			    const uint8_t expected_ota[SELFTEST_LORA_OTA_BYTES],
			    const uint8_t uid[6],
			    struct selftest_lora_result *out);

/* Evaluate measured band metrics against limits; sets pass and fail_reason. */
void selftest_evaluate_band(struct selftest_band_result *res, const struct selftest_limits *lim);

/* Deterministic offline synthetic closed-loop RF self-test for one band (0, 1, or 2).
 * If dump_dir != NULL, writes raw14 IQ captures (bandN_cw.iq, bandN_esb.iq, bandN_lora.iq)
 * compatible with w1700k-esbd --replay and w1700k-elrsd --replay. */
int selftest_run_synthetic_band(uint32_t band, const struct selftest_guard_state *guard,
				const struct selftest_limits *lim,
				enum selftest_impairment impair,
				const char *dump_dir,
				struct selftest_band_result *out,
				char *err, size_t err_len);

/* Serialize a selftest_report to JSON. Returns written length or -1 on truncation/error. */
int selftest_format_json(const struct selftest_report *rep, char *buf, size_t cap);

/* Print concise human-readable report to stdout/file. */
void selftest_print_summary(const struct selftest_report *rep);

#ifdef __cplusplus
}
#endif

#endif /* W1700K_TX_SELFTEST_H */
