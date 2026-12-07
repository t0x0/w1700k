// SPDX-License-Identifier: MIT
/*
 * T3-04: 4-Channel Simultaneous Analog FPV Raceband Mosaic (160 Msps)
 *
 * Single 160 Msps Band-1 (or Band-0) capture fans out across 4 independent
 * NCO + 19-tap symmetric /4 DDC channels -> existing 40->20->10 Msps FM/CVBS
 * demodulators, running across a 3-worker pthread pool + caller thread, and
 * composites a crisp 640x480 2x2 YUV420 mosaic frame.
 */
#ifndef W1700K_FPV_MOSAIC_H
#define W1700K_FPV_MOSAIC_H

#include "fpv.h"

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#define FPV_MOSAIC_FS_HZ          160000000.0
#define FPV_MOSAIC_W              (FPV_FRAME_W * 2)  /* 640 */
#define FPV_MOSAIC_H              (FPV_FRAME_H * 2)  /* 480 */
#define FPV_MOSAIC_Y_BYTES        (FPV_MOSAIC_W * FPV_MOSAIC_H)
#define FPV_MOSAIC_UV_BYTES       ((FPV_MOSAIC_W / 2) * (FPV_MOSAIC_H / 2))
#define FPV_MOSAIC_FIR_TAPS       19
#define FPV_MOSAIC_FIR_RING       32
#define FPV_MOSAIC_FIR_MASK       (FPV_MOSAIC_FIR_RING - 1u)

struct fpv_mosaic_slot {
	int      slot_idx;
	char     channel[16];
	int      freq_mhz;
	double   offset_mhz;

	/* Fast incremental complex NCO (no sin/cos in inner loop) */
	float    nco_re;
	float    nco_im;
	float    step_re;
	float    step_im;
	int      nco_renorm_cnt;

	/* 19-tap symmetric /4 decimation FIR power-of-2 ring (160 -> 40 Msps) */
	float    fir_i[FPV_MOSAIC_FIR_RING];
	float    fir_q[FPV_MOSAIC_FIR_RING];
	unsigned fir_head;
	int      fir_phase;
	float    pwr_ema;

	/* Per-slot 40->20->10 Msps FM+CVBS demodulator & latest 320x240 frame */
	struct fpv_demod demod;
	struct fpv_frame frame;
	int              has_frame;
	uint64_t         fps_t0_ms;
	uint64_t         fps_cnt;
	float            fps;
	float            rssi_dbm;
	float            snr_db;
	float            hsync_score;
};

struct fpv_mosaic;

struct fpv_mosaic_worker {
	struct fpv_mosaic *parent;
	int                slot_idx;
	pthread_t          tid;
	int                started;
};

struct fpv_mosaic {
	struct fpv_mosaic_plan  plan;
	struct fpv_mosaic_slot  slots[FPV_MOSAIC_SLOTS];

	/* 2x2 composited 640x480 YUV420 output buffers (heap allocated) */
	uint8_t *comp_y;
	uint8_t *comp_u;
	uint8_t *comp_v;

	/* Persistent 3-worker pool for slots 1..3 (caller runs slot 0) */
	int                      use_workers;
	pthread_mutex_t          pool_mu;
	pthread_cond_t           pool_cv_start;
	pthread_cond_t           pool_cv_done;
	uint64_t                 pool_epoch;
	int                      pool_remaining;
	int                      pool_stop;
	const int16_t           *pool_iq;
	int                      pool_n_pairs;
	struct fpv_mosaic_worker workers[FPV_MOSAIC_SLOTS - 1];
};

/*
 * Build & validate a 4-channel mosaic plan from preset ("R1-R4", "R5-R8", "custom")
 * and optional 4 channel IDs. Rejects span > 128 MHz, mixed bands, or unknown IDs.
 */
int fpv_mosaic_make_plan(const char *preset, const char *const ch_ids[FPV_MOSAIC_SLOTS],
			 struct fpv_mosaic_plan *out, char *err, size_t err_cap);

/* Initialize / destroy mosaic engine (use_workers=1 spawns 3 worker pthreads). */
int fpv_mosaic_init(struct fpv_mosaic *m, const struct fpv_mosaic_plan *plan,
		    int req_std, int color_mode, int use_workers);
void fpv_mosaic_destroy(struct fpv_mosaic *m);

/* Reconfigure frequencies/NCOs & reset demodulators for a new validated plan. */
void fpv_mosaic_reconfigure(struct fpv_mosaic *m, const struct fpv_mosaic_plan *plan,
			    int req_std, int color_mode);

/* Feed one 160 Msps complex int16 IQ block into all 4 DDC + FM demod slots in parallel. */
void fpv_mosaic_feed_iq160(struct fpv_mosaic *m, const int16_t *iq160, int n_pairs,
			   int req_std, int color_mode);

/* Harvest any newly decoded slot frames & update per-slot telemetry. Returns bitmask of updated slots. */
unsigned fpv_mosaic_collect_frames(struct fpv_mosaic *m, uint64_t now_ms);

/* Composite the 4 320x240 slot frames into m->comp_{y,u,v} (640x480) highlighting audio_slot. */
void fpv_mosaic_compose(struct fpv_mosaic *m, int audio_slot);

/* Copy per-slot telemetry into stats[4]. */
void fpv_mosaic_get_stats(const struct fpv_mosaic *m, struct fpv_mosaic_slot_stat stats[FPV_MOSAIC_SLOTS]);

/*
 * Synthesize a real 4-carrier composite 160 Msps int16 IQ block from 4 independent
 * fpv_synth_state modulators placed at plan->offset_mhz[0..3] (for CI & hardware-free tests).
 */
void fpv_mosaic_synth_iq160(struct fpv_synth_state synths[FPV_MOSAIC_SLOTS],
			    const struct fpv_mosaic_plan *plan,
			    double carrier_phase[FPV_MOSAIC_SLOTS],
			    int16_t *iq160_out, int n_pairs);

#endif /* W1700K_FPV_MOSAIC_H */
