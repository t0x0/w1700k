// SPDX-License-Identifier: MIT
/*
 * Stock-HW Ambient Common-Beacon IQ Cross-Correlation TDOA (GCC-PHAT) &
 * 2D Hyperbolic Solver (T3-03).
 *
 * Requires zero 1PPS and zero Ethernet PTP hardware modifications:
 * calibrates inter-node free-running RF ADC clock offsets directly in IQ
 * using a shared stationary reference beacon, subtracts the calibrated clock
 * offset from the target burst arrival lag, and solves 2D hyperbolic TDOA
 * across >= 3 nodes via multi-start damped Gauss-Newton.
 */
#ifndef W1700K_MESH_TDOA_H
#define W1700K_MESH_TDOA_H

#include "mesh.h"

#include <stddef.h>
#include <stdint.h>

#define MESH_TDOA_MAX_NODES   12
#define MESH_TDOA_MAX_SAMPLES 4096
#define MESH_TDOA_MIN_SAMPLES 16
#define MESH_TDOA_C_M_PER_NS  0.299792458

enum mesh_tdoa_iq_fmt {
	MESH_TDOA_IQ_NONE = 0,
	MESH_TDOA_IQ_CS16 = 1,	/* interleaved little-endian int16 I, Q */
	MESH_TDOA_IQ_CF32 = 2	/* interleaved little-endian float32 I, Q */
};

struct mesh_tdoa_node_in {
	char node_id[MESH_NODE_ID_MAX];
	double lat;
	double lon;
	int has_lags;
	double ref_lag_ns;	/* measured ref arrival lag relative to node 0 (ns) */
	double target_lag_ns;	/* measured target arrival lag relative to node 0 (ns) */
	int n_ref_samples;
	const float *ref_iq;	/* interleaved float I, Q (2 * n_ref_samples floats) */
	int n_tgt_samples;
	const float *tgt_iq;	/* interleaved float I, Q (2 * n_tgt_samples floats) */
};

struct mesh_tdoa_req {
	double fs_hz;		/* sample rate in Hz (e.g. 160e6), required for IQ mode */
	int has_ref_emitter;
	double ref_lat;		/* known stationary reference beacon WGS84 lat */
	double ref_lon;		/* known stationary reference beacon WGS84 lon */
	int node_count;
	struct mesh_tdoa_node_in nodes[MESH_TDOA_MAX_NODES];
};

struct mesh_tdoa_fix {
	int valid;
	double lat;
	double lon;
	double err_m;
	int nodes_used;
	int iq_calibrated;
	double clk_offset_ns[MESH_TDOA_MAX_NODES];	/* calibrated ADC clock offset per node (ns) */
	double tdoa_ns[MESH_TDOA_MAX_NODES];		/* clock-free geometric TDOA per node (ns) */
};

/* Pure-C11 radix-2 GCC-PHAT cross-correlation with parabolic sub-sample interpolation.
 * Measures lag (ns) of x relative to reference y: positive lag means x arrived AFTER y.
 * Returns 0 on success (*lag_ns_out and optional *peak_snr_out populated), -1 on error. */
int mesh_tdoa_gcc_phat(const float *x_iq, const float *y_iq, int n_samples,
		       double fs_hz, double *lag_ns_out, double *peak_snr_out);

/* Full ambient common-beacon TDOA pipeline (supports IQ GCC-PHAT or pre-computed lags).
 * Returns 0 on valid fix (out->valid == 1), -1 on invalid/degenerate input. */
int mesh_tdoa_solve(const struct mesh_tdoa_req *req, struct mesh_tdoa_fix *out);

/* Strict RFC 4648 base64 decoder bounded to out_cap bytes. Returns decoded length >= 0 or -1. */
int mesh_tdoa_b64_decode(const char *b64, uint8_t *out, size_t out_cap);

/* Convert raw CS16 or CF32 bytes into interleaved float I, Q (2 * max_samples floats).
 * Returns sample count >= 0 or -1 on invalid length / non-finite CF32 sample. */
int mesh_tdoa_unpack_iq(enum mesh_tdoa_iq_fmt fmt, const uint8_t *raw, size_t raw_len,
			float *iq_out, int max_samples);

#endif /* W1700K_MESH_TDOA_H */
