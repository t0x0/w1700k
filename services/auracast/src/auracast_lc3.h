// SPDX-License-Identifier: MIT
/*
 * Pure C11 Compact LC3 Audio Codec Engine (auracast_lc3.h).
 * Zero external liblc3 dependency: MDCT/IMDCT synthesis filterbank with overlap-add,
 * 16-band Spectral Noise Shaping (SNS), 4-tap Temporal Noise Shaping (TNS),
 * noise fill, and Packet Loss Concealment (PLC).
 */
#ifndef W1700K_AURACAST_LC3_H
#define W1700K_AURACAST_LC3_H

#include "auracast.h"

#define LC3_SNS_BANDS   16u
#define LC3_TNS_ORDER   4u
#define LC3_FRAME_MAGIC 0x4Cu /* Compact framed header marker for internal/demo frames */

struct lc3_chan_state {
	float ola[AURACAST_MAX_SAMPLES / 2];   /* Half-frame overlap-add tail */
	float prev_spec[AURACAST_MAX_SAMPLES]; /* Previous MDCT spectrum for PLC */
	float plc_atten;
	uint32_t plc_run;
	uint32_t prng;
};

struct auracast_lc3_dec {
	uint32_t sample_rate;
	uint16_t frame_us;
	uint16_t frame_samples;
	uint8_t  channels;
	int      initialized;
	struct lc3_chan_state ch[AURACAST_MAX_CHANNELS];
};

int  auracast_lc3_init(struct auracast_lc3_dec *dec, uint32_t sample_rate,
		       uint16_t frame_us, uint8_t channels);
void auracast_lc3_reset(struct auracast_lc3_dec *dec);

/* Encode 1-channel or 2-channel s16le PCM into compact LC3 bitstream (used by --demo & tests) */
int  auracast_lc3_encode(uint32_t sample_rate, uint16_t frame_us, uint8_t channels,
			 const int16_t *pcm, size_t n_frames,
			 uint8_t *out_bytes, size_t target_bytes);

/* Decode LC3 frame (or run PLC if frame == NULL || frame_len == 0) -> interleaved s16le PCM.
 * Returns number of decoded samples per channel, or < 0 on error. */
int  auracast_lc3_decode(struct auracast_lc3_dec *dec,
			 const uint8_t *frame, size_t frame_len,
			 int16_t *pcm_out, size_t max_frames);

#endif /* W1700K_AURACAST_LC3_H */
