/* SPDX-License-Identifier: MIT */
/*
 * Lightweight narrowband waterfall audio demodulator & RF sonifier (T2-03).
 *
 * Pipeline:
 *   MT7996 14-bit IQ (or normalized cf32) @ 20/40/80/160/320 Msps
 *     -> phase-continuous complex NCO (-f_off)
 *     -> 3rd-order unsigned-wrap CIC decimator (R_cic)
 *     -> 47-tap symmetric Half-Band FIR (/2 -> 200 kHz IF)
 *     -> mode-specific IF/baseband filter & fractional resampler -> 48,000 Hz
 *     -> AM / NBFM / WBFM / USB / LSB / CW / RF Sonifier
 *     -> De-emphasis (0/50/75 us) -> AGC -> Smooth Squelch -> int16_t PCM.
 */
#ifndef W1700K_AUDIO_DEMOD_H
#define W1700K_AUDIO_DEMOD_H

#include <stddef.h>
#include <stdint.h>

#define AUDIO_SAMPLE_RATE       48000u
#define AUDIO_FRAME_SAMPLES     960u    /* 20 ms @ 48 kHz mono int16_t */
#define AUDIO_CW_BFO_HZ         700.0
#define AUDIO_MIN_FS_HZ         48000.0
#define AUDIO_MAX_BW_HZ         250000.0
#define AUDIO_MIN_BW_HZ         100.0
#define AUDIO_MIN_SQUELCH_DB    (-140.0f)
#define AUDIO_MAX_SQUELCH_DB    10.0f
#define AUDIO_MIN_GAIN          0.0f
#define AUDIO_MAX_GAIN          10.0f

enum audio_mode {
	AUDIO_MODE_AM = 0,
	AUDIO_MODE_NBFM,
	AUDIO_MODE_WBFM,
	AUDIO_MODE_USB,
	AUDIO_MODE_LSB,
	AUDIO_MODE_CW,
	AUDIO_MODE_SONIFY,
	AUDIO_MODE_COUNT
};

struct audio_params {
	enum audio_mode mode;
	double bw_hz;
	float squelch_db;
	int agc;          /* 0 = manual gain, 1 = fast-attack slow-decay AGC */
	int deemph_us;    /* 0, 50, or 75 */
	float gain;       /* linear output gain multiplier [0.0 .. 10.0] */
};

struct audio_telemetry {
	float rssi_db;
	int squelch_open;
	double offset_hz;
	double fs_in;
	uint64_t samples_out;
};

struct audio_demod;

const char *audio_mode_name(enum audio_mode mode);
int audio_mode_parse(const char *name, enum audio_mode *out);
double audio_mode_default_bw(enum audio_mode mode);
double audio_bw_clamp(enum audio_mode mode, double bw_hz);

/* Returns spectrum band index (0=2.4G, 1=5G, 2=6G) if freq_mhz is within
 * a supported spectrum sweep band, or -1 if out of range / non-finite. */
int audio_freq_band(double freq_mhz);

/* Returns 1 if offset_hz is finite and safely inside the Nyquist span of fs_hz. */
int audio_offset_valid(double offset_hz, double fs_hz);

struct audio_demod *audio_demod_new(void);
void audio_demod_free(struct audio_demod *d);
void audio_demod_reset(struct audio_demod *d);

/* Configure input sample rate, tuning offset (freq_hz - center_hz), and demod parameters.
 * Returns 0 on success, -1 on invalid/OOB arguments (leaving previous valid config intact). */
int audio_demod_configure(struct audio_demod *d, double fs_hz, double offset_hz,
			  const struct audio_params *params);

/* Continuous IQ demodulation (normalized interleaved float32 I,Q in [-1, +1]).
 * Returns number of 48 kHz mono int16_t PCM samples written to out_pcm (<= out_cap). */
size_t audio_demod_process_cf32(struct audio_demod *d, const float *iq_interleaved,
				size_t n_samples, int16_t *out_pcm, size_t out_cap);

/* Continuous IQ demodulation from packed MT7996 14-bit IQ words (I in [29:16], Q in [13:0]).
 * Returns number of 48 kHz mono int16_t PCM samples written to out_pcm (<= out_cap). */
size_t audio_demod_process_words(struct audio_demod *d, const uint32_t *words,
				 size_t n_words, int16_t *out_pcm, size_t out_cap);

/* Snapshot-capture ingestion for one-shot ICAP0 SYSRAM windows (512..8192 samples/step):
 * mixes the tuned channel offset, updates narrowband RSSI/squelch/pulse telemetry,
 * and queues any directly decimated PCM samples. */
void audio_demod_ingest_snapshot(struct audio_demod *d, const uint32_t *words,
				 uint32_t n_words, double fs_hz, double offset_hz);

/* Render a steady 48 kHz PCM frame (typically AUDIO_FRAME_SAMPLES = 960 = 20 ms):
 * drains queued direct-decimated PCM first, then smoothly bridges ICAP0 snapshot state
 * (RF sonifier chirps, CW BFO, or envelope/FM-modulated narrowband audio). */
size_t audio_demod_render_frame(struct audio_demod *d, int16_t *out_pcm, size_t n_samples);

void audio_demod_telemetry(const struct audio_demod *d, struct audio_telemetry *out);

#endif
