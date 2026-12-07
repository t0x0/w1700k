// SPDX-License-Identifier: MIT
/*
 * Single-thread poll() HTTP/1.1 + SSE + Live s16le PCM Server for w1700k-auracastd (:57032).
 */
#ifndef W1700K_AURACAST_HTTP_H
#define W1700K_AURACAST_HTTP_H

#include "auracast.h"
#include "auracast_ble.h"

#define AURACAST_HTTP_MAX_CLIENTS 24
#define AURACAST_PCM_RING_BYTES   (48000u * 2u * 2u) /* 1.0 s stereo 48 kHz s16le */

struct auracast_app {
	pthread_mutex_t           mu;
	struct auracast_ble_engine ble;

	enum auracast_src_mode    mode;
	int                       demo_enabled;
	char                      radio_state[32];
	uint32_t                  center_freq_mhz;
	uint32_t                  radio_sample_rate_hz;
	uint64_t                  start_ms;
	atomic_int                stop_flag;

	/* Shared live s16le PCM broadcast ring (written by DSP thread, read by HTTP poll thread) */
	uint8_t                  *pcm_ring;
	uint64_t                  pcm_write_pos;
	uint32_t                  pcm_sample_rate;
	uint8_t                   pcm_channels;
	uint32_t                  pcm_broadcast_id;
	float                     audio_rms;

	/* Notify pipe to wake HTTP poll() immediately when PCM arrives */
	int                       wake_pipe[2];
};

int  auracast_app_init(struct auracast_app *app);
void auracast_app_destroy(struct auracast_app *app);
void auracast_app_push_pcm(void *ctx, uint32_t broadcast_id,
			   uint32_t sample_rate, uint8_t channels,
			   const int16_t *pcm, size_t frames);

int  auracast_http_listen(const char *bind_addr, uint16_t port);
int  auracast_http_run(struct auracast_app *app, int listen_fd,
		       const char *html_ptr, size_t html_len);

#endif /* W1700K_AURACAST_HTTP_H */
