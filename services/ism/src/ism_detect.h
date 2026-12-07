// SPDX-License-Identifier: MIT
/*
 * Wideband 256-pt FFT Burst Energy Detector, Sliding-Overlap Ring & Worker Dispatcher
 * for 40-ch BLE (2402..2480 MHz) + 16-ch IEEE 802.15.4 (2405..2480 MHz).
 */
#ifndef ISM_DETECT_H
#define ISM_DETECT_H

#include "ism.h"
#include "ism_ble.h"
#include "ism_ddc.h"
#include "ism_zigbee.h"

#define ISM_FFT_MAX         256u
#define ISM_WB_RING_SAMPLES 262144u   /* 2^18 samples = 1.64 ms @ 160 Msps (1 MiB/path) */
#define ISM_WB_RING_MASK    (ISM_WB_RING_SAMPLES - 1u)
#define ISM_BURST_BB_INIT   4096u     /* initial 0.512 ms @ 8 Msps (32 KiB) -> grows dynamically */
#define ISM_BURST_BB_MAX    40960u    /* 5.12 ms @ 8 Msps (covers full 127B 802.15.4 & 255B BLE) */
#define ISM_MAX_OPEN_BLE    8u        /* per-protocol open-burst caps bound reader-thread DDC CPU */
#define ISM_MAX_OPEN_ZB     4u
#define ISM_JOB_QUEUE_LEN   16u
#define ISM_NUM_WORKERS     2u

enum ism_burst_proto {
	ISM_PROTO_BLE    = 1,
	ISM_PROTO_ZIGBEE = 2
};

struct ism_burst_job {
	enum ism_burst_proto proto;
	uint8_t              channel;
	float                rssi_dbm;
	float                noise_dbm;
	uint64_t             now_ms;
	uint64_t             ts_ns;
	size_t               n_bb;
	float               *bb_re;
	float               *bb_im;
};

struct ism_ch_open {
	int                  open;
	int                  quiet_cnt;
	uint64_t             start_abs;
	uint64_t             flushed_abs;
	float                peak_pwr;
	float                noise_pwr;
	struct ism_ddc_state ddc0;
	struct ism_ddc_state ddc1;
	size_t               bb_len;
	size_t               bb_cap;
	float               *bb_re;
	float               *bb_im;
};

struct ism_detector {
	uint32_t fs_hz;
	uint32_t lo_mhz;
	int      dual_rx;
	uint32_t n_fft;
	uint32_t log2_n;

	/* Precomputed FFT tables */
	uint16_t bitrev[ISM_FFT_MAX];
	float    win[ISM_FFT_MAX];
	float    tw_re[ISM_FFT_MAX / 2u];
	float    tw_im[ISM_FFT_MAX / 2u];

	/* Per-bin rolling lower-quartile noise floor */
	float    bin_floor[ISM_FFT_MAX];
	int      prime_looks;

	/* Channel -> FFT center bin */
	int      ble_bin[ISM_BLE_NCH];
	int      zb_bin[ISM_ZB_NCH];

	/* Per-channel open burst trackers */
	struct ism_ch_open ble_open[ISM_BLE_NCH];
	struct ism_ch_open zb_open[ISM_ZB_NCH];
	size_t             open_ble_cnt;
	size_t             open_zb_cnt;

	/* Bounded sliding-overlap wideband IQ ring (int16 interleaved I,Q) */
	int16_t *ring0;
	int16_t *ring1;
	uint64_t total_samples;

	/* Scratch buffers for FFT & DDC */
	float    fft_re[ISM_FFT_MAX];
	float    fft_im[ISM_FFT_MAX];
	float    fft_pwr[ISM_FFT_MAX];
	int16_t *ddc_tmp0;
	int16_t *ddc_tmp1;
	float   *mrc_re1;
	float   *mrc_im1;

	/* Protocol filter mask (atomic for live HTTP updates) */
	_Atomic uint32_t filter_mask;

	/* Target protocol engines (protected by engine_mu) */
	pthread_mutex_t       *engine_mu;
	struct ism_ble_engine *ble;
	struct ism_zb_engine  *zb;

	/* Bounded worker pool */
	int              threaded;
	int              workers_started;
	int              stop_workers;
	pthread_t        workers[ISM_NUM_WORKERS];
	pthread_mutex_t  q_mu;
	pthread_cond_t   q_not_empty;
	struct ism_burst_job queue[ISM_JOB_QUEUE_LEN];
	size_t           q_head;
	size_t           q_tail;
	size_t           q_count;

	/* Counters */
	_Atomic uint64_t bursts_detected;
	_Atomic uint64_t bursts_dropped;
	_Atomic uint64_t slices_processed;
};

int  ism_detector_init(struct ism_detector *det,
		       uint32_t fs_hz, uint32_t lo_mhz, int dual_rx, int threaded,
		       pthread_mutex_t *engine_mu,
		       struct ism_ble_engine *ble, struct ism_zb_engine *zb);
void ism_detector_destroy(struct ism_detector *det);

/* Feed interleaved int16 wideband IQ samples (n_samples complex pairs).
 * If dual_rx == 0, iq1 may be NULL. */
void ism_detector_feed_i16(struct ism_detector *det,
			   const int16_t *iq0, const int16_t *iq1,
			   size_t n_samples, uint64_t now_ms, uint64_t ts_ns);

/* Flush all currently open bursts (useful at end of replay / unit test). */
void ism_detector_flush(struct ism_detector *det, uint64_t now_ms, uint64_t ts_ns);

/* Discard all open bursts cleanly on DMA ring overrun (prevents corrupt cross-gap decodes). */
void ism_detector_reset_open(struct ism_detector *det);

#endif /* ISM_DETECT_H */
