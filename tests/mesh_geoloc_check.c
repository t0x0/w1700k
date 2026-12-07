// SPDX-License-Identifier: MIT
/*
 * Pure C11 unit & adversarial harness for T3-03 Precision Geolocation:
 *   1. 2-node & 3-node coherent 2-ch AoA cross-bearing triangulation WITH 180-deg
 *      front/back mirror ambiguity resolution (< 1 m accuracy, rejects parallel/degenerate rays)
 *   2. 3-node & 4-node stock-HW Ambient Common-Beacon GCC-PHAT IQ Cross-Correlation TDOA
 *      with fractional-delay wideband IQ bursts, unknown LO carrier phase, and arbitrary
 *      unknown per-node ADC clock offsets (+137.4 ns, -412.8 ns, +261.2 ns) -> verifies
 *      < 1.5 ns clock calibration and < 2 m hyperbolic position recovery
 *   3. Base64 & CS16/CF32 IQ unpacker + input hardening (NaN/Inf/bounds)
 *   4. Multi-node RTK Base->Rover baseline calculation & follower-first Rolling OTA order
 */
#include "mesh.h"
#include "trilat.h"
#include "federate.h"
#include "tdoa.h"
#include "geoloc.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PI_D 3.14159265358979323846
#define DEG2RAD_D (PI_D / 180.0)
#define RAD2DEG_D (180.0 / PI_D)

/* Synthesize a broadband multi-tone IQ burst delayed by fractional delay_samp samples
 * with an arbitrary unknown LO carrier phase phi_rad (simulating stock free-running MT7996). */
static void synth_delayed_burst(float *iq_out, int n, double delay_samp, double phi_rad, unsigned seed)
{
	/* Sum of 24 wideband tones spanning +/- 35% of sample rate (realistic 40-100 MHz OFDM burst) */
	double freqs[24];
	double phases[24];
	unsigned st = seed;

	for (int k = 0; k < 24; k++) {
		st = st * 1664525u + 1013904223u;
		freqs[k] = -0.35 + (0.70 * (double)k) / 23.0;
		phases[k] = ((double)(st & 0xffffu) / 65536.0) * 2.0 * PI_D;
	}

	double center = 0.5 * (double)n;
	double width = 0.14 * (double)n;

	for (int i = 0; i < n; i++) {
		double t = (double)i - delay_samp;
		double dt = (t - center) / width;
		double env = exp(-0.5 * dt * dt);
		double re = 0.0, im = 0.0;

		for (int k = 0; k < 24; k++) {
			double ang = 2.0 * PI_D * freqs[k] * t + phases[k] + phi_rad;

			re += cos(ang);
			im += sin(ang);
		}
		iq_out[2 * i] = (float)(env * re / 24.0);
		iq_out[2 * i + 1] = (float)(env * im / 24.0);
	}
}

static double true_azimuth_deg(double dx_e, double dy_n)
{
	double a = atan2(dx_e, dy_n) * RAD2DEG_D;

	while (a < 0.0)
		a += 360.0;
	while (a >= 360.0)
		a -= 360.0;
	return a;
}

/* Simulate a 2-antenna ULA boresight sensor: measures front-hemisphere angle in [-90, +90]
 * even if the true signal is behind boresight (causing 180-deg mirror ambiguity!). */
static double ula_measured_bearing_deg(double true_az, double heading_deg)
{
	double rel = true_az - heading_deg;

	while (rel > 180.0)
		rel -= 360.0;
	while (rel < -180.0)
		rel += 360.0;
	/* Fold back hemisphere into [-90, +90] front-hemisphere sine-ambiguous reading */
	if (rel > 90.0)
		rel = 180.0 - rel;
	else if (rel < -90.0)
		rel = -180.0 - rel;
	return rel;
}

static void test_aoa_cross_bearing_and_mirror_resolution(void)
{
	double base_lat = 10.0, base_lon = 20.0;
	double m_lat = 111194.9266;
	double m_lon = m_lat * cos(base_lat * DEG2RAD_D);

	/* True target at (+55 m East, +95 m North) */
	double tx = 55.0, ty = 95.0;
	double true_lat = base_lat + ty / m_lat;
	double true_lon = base_lon + tx / m_lon;

	/* 2-node AoA with distinct headings (0 deg & 290 deg) + 180-deg mirror ambiguity */
	struct mesh_aoa_obs obs2[2];

	memset(obs2, 0, sizeof(obs2));
	double n2x[2] = { 0.0, 140.0 };
	double n2y[2] = { 0.0, 10.0 };
	double h2[2] = { 0.0, 290.0 };

	for (int i = 0; i < 2; i++) {
		snprintf(obs2[i].node_id, sizeof(obs2[i].node_id), "n%d", i + 1);
		obs2[i].lat = base_lat + n2y[i] / m_lat;
		obs2[i].lon = base_lon + n2x[i] / m_lon;
		obs2[i].heading_deg = h2[i];
		obs2[i].bearing_deg = ula_measured_bearing_deg(true_azimuth_deg(tx - n2x[i], ty - n2y[i]), h2[i]);
		obs2[i].coherence = 0.92f;
		obs2[i].mirror_ambiguous = 1;
	}

	struct mesh_geoloc_fix fix2;

	assert(mesh_geoloc_solve_aoa(obs2, 2, &fix2) == 0 && fix2.valid);
	assert(strcmp(fix2.method, "aoa") == 0);
	assert(fix2.nodes_used == 2);
	double err2 = mesh_trilat_dist_m(fix2.lat, fix2.lon, true_lat, true_lon);

	assert(err2 < 0.5);

	/* 3-node AoA where node 3 has target BEHIND its boresight (heading=0, node at y=160 -> target south!)
	 * Verifies 2^3 mirror solver automatically flips node 3 and recovers true target < 1 m! */
	struct mesh_aoa_obs obs3[3];

	memset(obs3, 0, sizeof(obs3));
	double n3x[3] = { 0.0, 150.0, 75.0 };
	double n3y[3] = { 0.0, 0.0, 160.0 };
	double h3[3] = { 0.0, 0.0, 0.0 };

	for (int i = 0; i < 3; i++) {
		snprintf(obs3[i].node_id, sizeof(obs3[i].node_id), "m%d", i + 1);
		obs3[i].lat = base_lat + n3y[i] / m_lat;
		obs3[i].lon = base_lon + n3x[i] / m_lon;
		obs3[i].heading_deg = h3[i];
		obs3[i].bearing_deg = ula_measured_bearing_deg(true_azimuth_deg(tx - n3x[i], ty - n3y[i]), h3[i]);
		obs3[i].coherence = 0.90f;
		obs3[i].mirror_ambiguous = 1;
	}

	struct mesh_geoloc_fix fix3;

	assert(mesh_geoloc_solve_aoa(obs3, 3, &fix3) == 0 && fix3.valid);
	assert(fix3.nodes_used == 3);
	assert((fix3.mirror_mask & (1u << 2)) != 0); /* node 3 flipped to back hemisphere! */
	double err3 = mesh_trilat_dist_m(fix3.lat, fix3.lon, true_lat, true_lon);

	assert(err3 < 0.5);

	/* Near-parallel rays (< 8 deg) rejected cleanly */
	struct mesh_aoa_obs par[2] = { obs2[0], obs2[1] };

	par[0].heading_deg = 0.0; par[0].bearing_deg = 10.0; par[0].mirror_ambiguous = 0;
	par[1].heading_deg = 0.0; par[1].bearing_deg = 12.0; par[1].mirror_ambiguous = 0;
	struct mesh_geoloc_fix bad_fx;

	assert(mesh_geoloc_solve_aoa(par, 2, &bad_fx) != 0 && !bad_fx.valid);

	/* Non-finite bearing/coherence rejected cleanly */
	par[0].bearing_deg = NAN;
	assert(mesh_geoloc_solve_aoa(par, 2, &bad_fx) != 0);
}

static void test_ambient_common_beacon_gcc_phat_tdoa(void)
{
	double base_lat = 10.0, base_lon = 20.0;
	double m_lat = 111194.9266;
	double m_lon = m_lat * cos(base_lat * DEG2RAD_D);
	double fs_hz = 160e6; /* 6.25 ns / sample */

	/* 4 nodes on a 300 m x 300 m field array */
	double nx[4] = { 0.0, 300.0, 0.0, 300.0 };
	double ny[4] = { 0.0, 0.0, 300.0, 300.0 };
	/* Known stationary Wi-Fi AP reference beacon at (+120 m, -80 m) */
	double ref_x = 120.0, ref_y = -80.0;
	/* Unknown target burst at (+185 m, +140 m) */
	double tgt_x = 185.0, tgt_y = 140.0;
	double true_lat = base_lat + tgt_y / m_lat;
	double true_lon = base_lon + tgt_x / m_lon;

	/* Arbitrary unknown free-running per-node ADC clock offsets (ns) + random LO phases */
	double true_clk_ns[4] = { 0.0, +137.4, -412.8, +261.2 };
	double lo_phase[4] = { 0.0, 1.23, -2.41, 0.77 };

	int nsamp = 512;
	float *ref_iq[4], *tgt_iq[4];

	for (int i = 0; i < 4; i++) {
		ref_iq[i] = calloc((size_t)nsamp * 2u, sizeof(float));
		tgt_iq[i] = calloc((size_t)nsamp * 2u, sizeof(float));
		assert(ref_iq[i] && tgt_iq[i]);
	}

	double ref_t0 = hypot(nx[0] - ref_x, ny[0] - ref_y) / MESH_TDOA_C_M_PER_NS;
	double tgt_t0 = hypot(nx[0] - tgt_x, ny[0] - tgt_y) / MESH_TDOA_C_M_PER_NS;

	for (int i = 0; i < 4; i++) {
		double ref_ti = hypot(nx[i] - ref_x, ny[i] - ref_y) / MESH_TDOA_C_M_PER_NS;
		double tgt_ti = hypot(nx[i] - tgt_x, ny[i] - tgt_y) / MESH_TDOA_C_M_PER_NS;
		double ref_delay_ns = (ref_ti - ref_t0) + true_clk_ns[i];
		double tgt_delay_ns = (tgt_ti - tgt_t0) + true_clk_ns[i];

		synth_delayed_burst(ref_iq[i], nsamp, (ref_delay_ns * 1e-9) * fs_hz, lo_phase[i], 0x1111u);
		synth_delayed_burst(tgt_iq[i], nsamp, (tgt_delay_ns * 1e-9) * fs_hz, lo_phase[i] + 0.5, 0x2222u);
	}

	/* 3-node IQ GCC-PHAT TDOA test */
	struct mesh_tdoa_req *req = calloc(1, sizeof(*req));

	assert(req != NULL);
	req->fs_hz = fs_hz;
	req->has_ref_emitter = 1;
	req->ref_lat = base_lat + ref_y / m_lat;
	req->ref_lon = base_lon + ref_x / m_lon;
	req->node_count = 3;
	for (int i = 0; i < 3; i++) {
		snprintf(req->nodes[i].node_id, sizeof(req->nodes[i].node_id), "t%d", i + 1);
		req->nodes[i].lat = base_lat + ny[i] / m_lat;
		req->nodes[i].lon = base_lon + nx[i] / m_lon;
		req->nodes[i].n_ref_samples = nsamp;
		req->nodes[i].ref_iq = ref_iq[i];
		req->nodes[i].n_tgt_samples = nsamp;
		req->nodes[i].tgt_iq = tgt_iq[i];
	}

	struct mesh_tdoa_fix fix3;

	assert(mesh_tdoa_solve(req, &fix3) == 0 && fix3.valid && fix3.iq_calibrated);
	assert(fabs(fix3.clk_offset_ns[1] - true_clk_ns[1]) < 1.5);
	assert(fabs(fix3.clk_offset_ns[2] - true_clk_ns[2]) < 1.5);
	double err3 = mesh_trilat_dist_m(fix3.lat, fix3.lon, true_lat, true_lon);

	assert(err3 < 2.0);

	/* 4-node IQ GCC-PHAT TDOA test */
	req->node_count = 4;
	snprintf(req->nodes[3].node_id, sizeof(req->nodes[3].node_id), "t4");
	req->nodes[3].lat = base_lat + ny[3] / m_lat;
	req->nodes[3].lon = base_lon + nx[3] / m_lon;
	req->nodes[3].n_ref_samples = nsamp;
	req->nodes[3].ref_iq = ref_iq[3];
	req->nodes[3].n_tgt_samples = nsamp;
	req->nodes[3].tgt_iq = tgt_iq[3];

	struct mesh_tdoa_fix fix4;

	assert(mesh_tdoa_solve(req, &fix4) == 0 && fix4.valid);
	assert(fix4.iq_calibrated == 1);
	assert(fabs(fix4.clk_offset_ns[3] - true_clk_ns[3]) < 1.5);
	double err4 = mesh_trilat_dist_m(fix4.lat, fix4.lon, true_lat, true_lon);

	assert(err4 < 2.0);

	/* Mixed IQ + lag-only nodes MUST be rejected */
	struct mesh_tdoa_req *mix = calloc(1, sizeof(*mix));

	assert(mix != NULL);
	*mix = *req;
	mix->node_count = 3;
	mix->nodes[2].tgt_iq = NULL;
	mix->nodes[2].n_tgt_samples = 0;
	mix->nodes[2].has_lags = 1;
	mix->nodes[2].target_lag_ns = 10.0;
	struct mesh_tdoa_fix mix_fix;

	assert(mesh_tdoa_solve(mix, &mix_fix) != 0 && !mix_fix.valid);

	/* Pure uncorrelated noise bursts MUST fail GCC-PHAT peak_snr gate */
	float *noise_a = calloc((size_t)nsamp * 2u, sizeof(float));
	float *noise_b = calloc((size_t)nsamp * 2u, sizeof(float));
	float *noise_c = calloc((size_t)nsamp * 2u, sizeof(float));

	assert(noise_a && noise_b && noise_c);
	uint32_t s1 = 0x12345678u, s2 = 0x9abcdef0u, s3 = 0x55aa33ccu;

	for (int n = 0; n < nsamp * 2; n++) {
		s1 = s1 * 1664525u + 1013904223u;
		s2 = s2 * 1664525u + 1013904223u;
		s3 = s3 * 1664525u + 1013904223u;
		noise_a[n] = ((float)(int32_t)s1) / 2147483648.0f;
		noise_b[n] = ((float)(int32_t)s2) / 2147483648.0f;
		noise_c[n] = ((float)(int32_t)s3) / 2147483648.0f;
	}
	*mix = *req;
	mix->node_count = 3;
	mix->has_ref_emitter = 0;
	mix->nodes[0].tgt_iq = noise_a; mix->nodes[0].n_tgt_samples = nsamp;
	mix->nodes[1].tgt_iq = noise_b; mix->nodes[1].n_tgt_samples = nsamp;
	mix->nodes[2].tgt_iq = noise_c; mix->nodes[2].n_tgt_samples = nsamp;
	struct mesh_tdoa_fix noise_fix;

	assert(mesh_tdoa_solve(mix, &noise_fix) != 0 && !noise_fix.valid);
	free(noise_a);
	free(noise_b);
	free(noise_c);

	/* Pre-computed lag-only TDOA with ref_emitter MUST report iq_calibrated == 0 */
	memset(mix, 0, sizeof(*mix));
	mix->fs_hz = fs_hz;
	mix->node_count = 4;
	mix->has_ref_emitter = 1;
	mix->ref_lat = req->ref_lat;
	mix->ref_lon = req->ref_lon;
	for (int i = 0; i < 4; i++) {
		snprintf(mix->nodes[i].node_id, sizeof(mix->nodes[i].node_id), "n0%d", i + 1);
		mix->nodes[i].lat = base_lat + ny[i] / m_lat;
		mix->nodes[i].lon = base_lon + nx[i] / m_lon;
		mix->nodes[i].has_lags = 1;
		double d_ref_i = hypot(nx[i] - ref_x, ny[i] - ref_y) / MESH_TDOA_C_M_PER_NS;
		double d_ref_0 = hypot(nx[0] - ref_x, ny[0] - ref_y) / MESH_TDOA_C_M_PER_NS;
		double d_tgt_i = hypot(nx[i] - tgt_x, ny[i] - tgt_y) / MESH_TDOA_C_M_PER_NS;
		double d_tgt_0 = hypot(nx[0] - tgt_x, ny[0] - tgt_y) / MESH_TDOA_C_M_PER_NS;

		mix->nodes[i].ref_lag_ns = (d_ref_i - d_ref_0) + true_clk_ns[i];
		mix->nodes[i].target_lag_ns = (d_tgt_i - d_tgt_0) + true_clk_ns[i];
	}
	struct mesh_tdoa_fix lag_fix;

	assert(mesh_tdoa_solve(mix, &lag_fix) == 0 && lag_fix.valid);
	assert(lag_fix.iq_calibrated == 0);
	assert(mesh_trilat_dist_m(lag_fix.lat, lag_fix.lon, true_lat, true_lon) < 1.0);

	/* Inconsistent 4-node hyperbolas MUST fail RMS residual check */
	mix->has_ref_emitter = 0;
	mix->nodes[1].target_lag_ns = 900.0;
	mix->nodes[2].target_lag_ns = -900.0;
	mix->nodes[3].target_lag_ns = 950.0;
	struct mesh_tdoa_fix bad_rms;

	assert(mesh_tdoa_solve(mix, &bad_rms) != 0 && !bad_rms.valid);
	free(mix);

	/* mesh_geoloc_store_tdoa must reject non-finite err_m */
	struct mesh_geoloc_mgr *gm_chk = calloc(1, sizeof(*gm_chk));

	assert(gm_chk != NULL);
	mesh_geoloc_init(gm_chk);
	struct mesh_tdoa_fix bad_tfix = lag_fix;

	bad_tfix.err_m = NAN;
	assert(mesh_geoloc_store_tdoa(gm_chk, "droneid", "K", "L", &bad_tfix, 1000) < 0);
	free(gm_chk);

	/* Collinear anchors must be rejected cleanly */
	req->node_count = 3;
	req->nodes[0].lat = base_lat; req->nodes[0].lon = base_lon;
	req->nodes[1].lat = base_lat; req->nodes[1].lon = base_lon + 100.0 / m_lon;
	req->nodes[2].lat = base_lat; req->nodes[2].lon = base_lon + 200.0 / m_lon;
	struct mesh_tdoa_fix bad;

	assert(mesh_tdoa_solve(req, &bad) != 0 && !bad.valid);

	/* Base64 & CS16/CF32 validation */
	uint8_t dec[64];

	assert(mesh_tdoa_b64_decode("AAAA", dec, sizeof(dec)) == 3);
	assert(mesh_tdoa_b64_decode("!!!invalid!!!", dec, sizeof(dec)) < 0);
	assert(mesh_tdoa_b64_decode("AAA", dec, sizeof(dec)) < 0);

	float nan_cf32[32];

	memset(nan_cf32, 0, sizeof(nan_cf32));
	nan_cf32[4] = NAN;
	float unpacked[32];

	assert(mesh_tdoa_unpack_iq(MESH_TDOA_IQ_CF32, (const uint8_t *)nan_cf32,
				   sizeof(nan_cf32), unpacked, 16) < 0);

	free(req);
	for (int i = 0; i < 4; i++) {
		free(ref_iq[i]);
		free(tgt_iq[i]);
	}
}

static void test_rtk_and_rolling_ota_order(void)
{
	uint8_t mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
	struct mesh_cluster cl;
	struct mesh_geoloc_mgr *gm = calloc(1, sizeof(*gm));

	assert(gm != NULL);
	mesh_cluster_init(&cl, "ldr01", mac, "w1700k");
	cl.own_ip = 0x0a4d0001u;
	cl.has_gps = 1;
	cl.lat = 10.0;
	cl.lon = 20.0;

	cl.peers[0].in_use = 1; cl.peers[0].paired = 1; cl.peers[0].online = 1;
	snprintf(cl.peers[0].node_id, sizeof(cl.peers[0].node_id), "fol02");
	cl.peers[0].ip = 0x0a4d0002u; cl.peers[0].http_port = 80;
	cl.peers[0].has_gps = 1; cl.peers[0].lat = 10.0009; cl.peers[0].lon = 20.0;

	cl.peers[1].in_use = 1; cl.peers[1].paired = 1; cl.peers[1].online = 1;
	snprintf(cl.peers[1].node_id, sizeof(cl.peers[1].node_id), "fol01");
	cl.peers[1].ip = 0x0a4d0003u; cl.peers[1].http_port = 80;
	cl.peers[1].has_gps = 1; cl.peers[1].lat = 10.0; cl.peers[1].lon = 20.0009;

	mesh_geoloc_init(gm);
	assert(mesh_geoloc_set_rtk(gm, &cl, "ldr01", 1) == 0);
	assert(mesh_geoloc_set_rtk(gm, &cl, "nonexistent", 1) < 0);

	char buf[4096];

	assert(mesh_geoloc_format_rtk_json(gm, &cl, buf, sizeof(buf)) > 0);
	assert(strstr(buf, "\"rtcm3_endpoint\":\"10.77.0.1:57020\"") != NULL);
	assert(strstr(buf, "\"rtk_role\":\"rtk_base\"") != NULL);
	assert(strstr(buf, "\"rtk_role\":\"rtk_msm7\"") != NULL);

	/* Rolling OTA: followers fol01, fol02 first; leader ldr01 strictly last! */
	assert(mesh_geoloc_format_ota_json(&cl, buf, sizeof(buf)) > 0);
	const char *p_f1 = strstr(buf, "\"node_id\":\"fol01\"");
	const char *p_f2 = strstr(buf, "\"node_id\":\"fol02\"");
	const char *p_l = strstr(buf, "\"node_id\":\"ldr01\"");

	assert(p_f1 && p_f2 && p_l && p_f1 < p_f2 && p_f2 < p_l);
	free(gm);
}

int main(void)
{
	test_aoa_cross_bearing_and_mirror_resolution();
	test_ambient_common_beacon_gcc_phat_tdoa();
	test_rtk_and_rolling_ota_order();
	printf("ALL mesh_geoloc_check C tests passed!\n");
	return 0;
}
