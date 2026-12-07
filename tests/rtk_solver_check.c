/* SPDX-License-Identifier: MIT
 * ASan + UBSan unit & fuzz harness for services/gps/src/rtk_solver.{h,c}.
 * Synthesizes spec-accurate RTCM3 1005/1006, 1019, 1074 (MSM4), and 1077 (MSM7)
 * streams for a realistic 8-satellite GPS constellation and verifies:
 *   1. Geodetic LLA <-> ECEF <-> ENU accuracy
 *   2. WLS Code Double-Difference (DGPS) convergence (< 0.5 m)
 *   3. Sequential EKF + LAMBDA Fixed-RTK convergence (< 0.05 m, ratio >= 3.0)
 *   4. Cycle-slip detection & re-convergence
 *   5. Arrival-order independence (Rover before Base) & stale base expiry (> 10 s)
 *   6. Malformed/fuzz RTCM3 bitstream safety & post-garbage resync
 */
#include "rtk_solver.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PI        3.14159265358979323846
#define D2R       (PI / 180.0)
#define CLIGHT    299792458.0
#define FREQ_L1   1575.42e6
#define LAMBDA_L1 (CLIGHT / FREQ_L1)
#define RANGE_MS  (CLIGHT * 0.001)
#define MU_GPS    3.986005e14
#define OMGE      7.2921151467e-5

/* ---- RTCM3 Bit Writer ---- */

struct bitw {
	uint8_t buf[1024];
	size_t bit_pos;
};

static void bw_init(struct bitw *w)
{
	memset(w, 0, sizeof(*w));
}

static void bw_putu(struct bitw *w, uint64_t val, int n)
{
	for (int i = n - 1; i >= 0; i--) {
		size_t p = w->bit_pos++;
		uint8_t bit = (uint8_t)((val >> i) & 1u);

		if (bit)
			w->buf[p >> 3] |= (uint8_t)(1u << (7u - (p & 7u)));
	}
}

static void bw_puts(struct bitw *w, int64_t val, int n)
{
	uint64_t mask = (n == 64) ? ~0ull : ((1ull << n) - 1ull);

	bw_putu(w, (uint64_t)val & mask, n);
}

static size_t bw_wrap_rtcm(const struct bitw *w, uint8_t *out, size_t cap)
{
	size_t plen = (w->bit_pos + 7u) / 8u;
	size_t total = 3u + plen + 3u;

	assert(total <= cap && plen <= 1023u);
	out[0] = 0xd3u;
	out[1] = (uint8_t)((plen >> 8) & 0x03u);
	out[2] = (uint8_t)(plen & 0xffu);
	memcpy(out + 3, w->buf, plen);
	uint32_t crc = rtk_crc24q(out, 3u + plen);

	out[3 + plen] = (uint8_t)((crc >> 16) & 0xffu);
	out[3 + plen + 1] = (uint8_t)((crc >> 8) & 0xffu);
	out[3 + plen + 2] = (uint8_t)(crc & 0xffu);
	return total;
}

static size_t encode_1005(uint16_t stn_id, const double ecef[3], uint8_t *out, size_t cap)
{
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, 1005u, 12);
	bw_putu(&w, stn_id, 12);
	bw_putu(&w, 0u, 6);
	bw_putu(&w, 1u, 1); /* GPS */
	bw_putu(&w, 0u, 1);
	bw_putu(&w, 0u, 1);
	bw_putu(&w, 0u, 1);
	bw_puts(&w, (int64_t)llround(ecef[0] * 10000.0), 38);
	bw_putu(&w, 1u, 1);
	bw_putu(&w, 0u, 1);
	bw_puts(&w, (int64_t)llround(ecef[1] * 10000.0), 38);
	bw_putu(&w, 0u, 2);
	bw_puts(&w, (int64_t)llround(ecef[2] * 10000.0), 38);
	assert(w.bit_pos == 152u);
	return bw_wrap_rtcm(&w, out, cap);
}

static size_t encode_1006(uint16_t stn_id, const double ecef[3], double ant_h_m,
			  uint8_t *out, size_t cap)
{
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, 1006u, 12);
	bw_putu(&w, stn_id, 12);
	bw_putu(&w, 0u, 6);
	bw_putu(&w, 1u, 1); /* GPS */
	bw_putu(&w, 0u, 1);
	bw_putu(&w, 0u, 1);
	bw_putu(&w, 0u, 1);
	bw_puts(&w, (int64_t)llround(ecef[0] * 10000.0), 38);
	bw_putu(&w, 1u, 1);
	bw_putu(&w, 0u, 1);
	bw_puts(&w, (int64_t)llround(ecef[1] * 10000.0), 38);
	bw_putu(&w, 0u, 2);
	bw_puts(&w, (int64_t)llround(ecef[2] * 10000.0), 38);
	bw_putu(&w, (uint32_t)llround(ant_h_m * 10000.0), 16);
	assert(w.bit_pos == 168u);
	return bw_wrap_rtcm(&w, out, cap);
}

struct synth_eph {
	int prn;
	double toe;
	double sqrt_a;
	double e;
	double i0;
	double omg0;
	double omg;
	double m0;
	double omgd;
	double af0;
	double af1;
};

static size_t encode_1019(const struct synth_eph *e, uint8_t *out, size_t cap)
{
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, 1019u, 12);
	bw_putu(&w, (uint32_t)e->prn, 6);
	bw_putu(&w, 300u, 10);   /* week */
	bw_putu(&w, 0u, 4);      /* URA */
	bw_putu(&w, 1u, 2);      /* L2 code */
	bw_puts(&w, 0, 14);      /* IDOT */
	bw_putu(&w, 42u, 8);     /* IODE */
	bw_putu(&w, (uint32_t)llround(e->toe / 16.0), 16); /* toc */
	bw_puts(&w, 0, 8);       /* af2 */
	bw_puts(&w, (int64_t)llround(e->af1 / ldexp(1.0, -43)), 16); /* af1 */
	bw_puts(&w, (int64_t)llround(e->af0 / ldexp(1.0, -31)), 22); /* af0 */
	bw_putu(&w, 42u, 10);    /* IODC */
	bw_puts(&w, 0, 16);      /* Crs */
	bw_puts(&w, 0, 16);      /* deln */
	bw_puts(&w, (int64_t)llround(e->m0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 16);      /* Cuc */
	bw_putu(&w, (uint64_t)llround(e->e / ldexp(1.0, -33)), 32);
	bw_puts(&w, 0, 16);      /* Cus */
	bw_putu(&w, (uint64_t)llround(e->sqrt_a / ldexp(1.0, -19)), 32);
	bw_putu(&w, (uint32_t)llround(e->toe / 16.0), 16); /* toe */
	bw_puts(&w, 0, 16);      /* Cic */
	bw_puts(&w, (int64_t)llround(e->omg0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 16);      /* Cis */
	bw_puts(&w, (int64_t)llround(e->i0 / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, 0, 16);      /* Crc */
	bw_puts(&w, (int64_t)llround(e->omg / (ldexp(1.0, -31) * PI)), 32);
	bw_puts(&w, (int64_t)llround(e->omgd / (ldexp(1.0, -43) * PI)), 24);
	bw_puts(&w, 0, 8);       /* tgd */
	bw_putu(&w, 0u, 6);      /* svh = healthy */
	bw_putu(&w, 0u, 1);
	bw_putu(&w, 0u, 1);
	assert(w.bit_pos == 488u);
	return bw_wrap_rtcm(&w, out, cap);
}

static void synth_sat_ecef(const struct synth_eph *e, double t_tx, double sat[3], double *dts_out)
{
	double dt_clk = t_tx - e->toe;
	double dts = e->af0 + e->af1 * dt_clk;
	double tk = (t_tx - dts) - e->toe;
	double A = e->sqrt_a * e->sqrt_a;
	double n = sqrt(MU_GPS / (A * A * A));
	double M = e->m0 + n * tk;
	double E = M;

	for (int it = 0; it < 12; it++)
		E -= (E - e->e * sin(E) - M) / (1.0 - e->e * cos(E));
	double nu = atan2(sqrt(1.0 - e->e * e->e) * sin(E), cos(E) - e->e);
	double u = nu + e->omg;
	double r = A * (1.0 - e->e * cos(E));
	double omk = e->omg0 + (e->omgd - OMGE) * tk - OMGE * e->toe;
	double xp = r * cos(u), yp = r * sin(u);

	sat[0] = xp * cos(omk) - yp * cos(e->i0) * sin(omk);
	sat[1] = xp * sin(omk) + yp * cos(e->i0) * cos(omk);
	sat[2] = yp * sin(e->i0);
	if (dts_out) {
		double rel = -2.0 * sqrt(MU_GPS * A) * e->e * sin(E) / (CLIGHT * CLIGHT);

		*dts_out = dts + rel;
	}
}

static double synth_geodist(const double sat[3], const double rcv[3])
{
	double dx = sat[0] - rcv[0], dy = sat[1] - rcv[1], dz = sat[2] - rcv[2];
	double r = sqrt(dx * dx + dy * dy + dz * dz);

	return r + OMGE * (sat[0] * rcv[1] - sat[1] * rcv[0]) / CLIGHT;
}

static size_t encode_msm_ex(int mtype, uint16_t stn_id, double tow_s, int mmb,
			    const int *prns, const double *pr_m, const double *cp_cyc,
			    const uint16_t *locks, int nsat, uint8_t *out, size_t cap)
{
	int is_msm7 = (mtype == 1077);
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, (uint32_t)mtype, 12);
	bw_putu(&w, stn_id, 12);
	bw_putu(&w, (uint32_t)llround(tow_s * 1000.0), 30);
	bw_putu(&w, mmb ? 1u : 0u, 1); /* DF393 sync / multiple message bit */
	bw_putu(&w, 0u, 3);
	bw_putu(&w, 0u, 7);
	bw_putu(&w, 0u, 2);
	bw_putu(&w, 0u, 2);
	bw_putu(&w, 0u, 1);
	bw_putu(&w, 0u, 3);

	uint64_t sat_mask = 0;

	for (int i = 0; i < nsat; i++)
		sat_mask |= 1ull << (64 - prns[i]);
	uint32_t sig_mask = 1u << (32 - 2); /* GPS L1 C/A = sig ID 2 */

	bw_putu(&w, sat_mask, 64);
	bw_putu(&w, sig_mask, 32);
	for (int i = 0; i < nsat; i++)
		bw_putu(&w, 1u, 1); /* cell mask: 1 signal per sat */

	/* Satellite data (ordered by ascending PRN in sat_mask) */
	double rough_m[32];
	uint8_t r_int[32];
	uint16_t r_mod[32];

	for (int i = 0; i < nsat; i++) {
		double r_ms = pr_m[i] / RANGE_MS;
		int ri = (int)floor(r_ms);
		int rm = (int)floor((r_ms - (double)ri) * 1024.0 + 0.5);

		if (rm >= 1024) {
			rm = 0;
			ri++;
		}
		r_int[i] = (uint8_t)ri;
		r_mod[i] = (uint16_t)rm;
		rough_m[i] = ((double)ri + (double)rm * ldexp(1.0, -10)) * RANGE_MS;
	}
	for (int i = 0; i < nsat; i++)
		bw_putu(&w, r_int[i], 8);
	if (is_msm7) {
		for (int i = 0; i < nsat; i++)
			bw_putu(&w, 0u, 4);
	}
	for (int i = 0; i < nsat; i++)
		bw_putu(&w, r_mod[i], 10);
	if (is_msm7) {
		for (int i = 0; i < nsat; i++)
			bw_puts(&w, 0, 14);
	}

	const double pr_scale = RANGE_MS * (is_msm7 ? ldexp(1.0, -29) : ldexp(1.0, -24));
	const double cp_scale = RANGE_MS * (is_msm7 ? ldexp(1.0, -31) : ldexp(1.0, -29));

	for (int i = 0; i < nsat; i++) {
		int64_t fp = (int64_t)llround((pr_m[i] - rough_m[i]) / pr_scale);

		bw_puts(&w, fp, is_msm7 ? 20 : 15);
	}
	for (int i = 0; i < nsat; i++) {
		int64_t fc = (int64_t)llround((cp_cyc[i] * LAMBDA_L1 - rough_m[i]) / cp_scale);

		bw_puts(&w, fc, is_msm7 ? 24 : 22);
	}
	for (int i = 0; i < nsat; i++)
		bw_putu(&w, locks[i], is_msm7 ? 10 : 4);
	for (int i = 0; i < nsat; i++)
		bw_putu(&w, 0u, 1); /* half-cycle resolved */
	for (int i = 0; i < nsat; i++)
		bw_putu(&w, is_msm7 ? (42u * 16u) : 42u, is_msm7 ? 10 : 6);
	if (is_msm7) {
		for (int i = 0; i < nsat; i++)
			bw_puts(&w, 0, 15);
	}
	return bw_wrap_rtcm(&w, out, cap);
}

static size_t encode_non_gps_msm_stub(int mtype, uint16_t stn_id, uint32_t epoch_ms,
				      int mmb, uint8_t *out, size_t cap)
{
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, (uint32_t)mtype, 12);
	bw_putu(&w, stn_id, 12);
	bw_putu(&w, epoch_ms, 30);
	bw_putu(&w, mmb ? 1u : 0u, 1);
	bw_putu(&w, 0u, 9); /* pad to 8 bytes (64 bits) */
	return bw_wrap_rtcm(&w, out, cap);
}

static size_t encode_msm(int mtype, uint16_t stn_id, double tow_s,
			 const int *prns, const double *pr_m, const double *cp_cyc,
			 const uint16_t *locks, int nsat, uint8_t *out, size_t cap)
{
	return encode_msm_ex(mtype, stn_id, tow_s, 0, prns, pr_m, cp_cyc, locks, nsat, out, cap);
}

/* Deterministic pseudo-Gaussian noise (Box-Muller over LCG) */
static uint64_t g_rng = 0x123456789abcdef0ull;

static double rand_u01(void)
{
	g_rng = g_rng * 6364136223846793005ull + 1442695040888963407ull;
	return ((double)((g_rng >> 11) & ((1ull << 53) - 1ull)) + 0.5) / (double)(1ull << 53);
}

static double rand_gauss(double sigma)
{
	double u1 = rand_u01();
	double u2 = rand_u01();

	return sigma * sqrt(-2.0 * log(u1)) * cos(2.0 * PI * u2);
}

static void enu_to_ecef_delta(double lat_deg, double lon_deg, const double enu[3], double d_ecef[3])
{
	double lat = lat_deg * D2R, lon = lon_deg * D2R;
	double slat = sin(lat), clat = cos(lat);
	double slon = sin(lon), clon = cos(lon);

	d_ecef[0] = -slon * enu[0] - slat * clon * enu[1] + clat * clon * enu[2];
	d_ecef[1] =  clon * enu[0] - slat * slon * enu[1] + clat * slon * enu[2];
	d_ecef[2] =                  clat * enu[1]         + slat * enu[2];
}

/* Construct 8 well-distributed GPS L1 orbits visible above a synthetic base at (10.0, 20.0, 100.0) */
static int build_constellation(const double base_ecef[3], double tow0, struct synth_eph ephs[8])
{
	/* Scan (RAAN, mean anomaly) grid to pick 8 realistic open-sky GPS SVs:
	 * 1 high-elevation zenith pivot + 7 SVs distributed across low/mid elevations & all azimuths. */
	static const double target_el_deg[8] = { 76.0, 22.0, 48.0, 24.0, 52.0, 23.0, 44.0, 28.0 };
	int count = 0;

	for (int i = 0; i < 8; i++) {
		double best_err = 1e9;
		struct synth_eph best;
		double target_az = ((double)i / 8.0) * 2.0 * PI;
		double target_el = target_el_deg[i] * D2R;

		memset(&best, 0, sizeof(best));
		for (int ir = 0; ir < 36; ir++) {
			for (int im = 0; im < 36; im++) {
				struct synth_eph cand;

				memset(&cand, 0, sizeof(cand));
				cand.prn = i + 1;
				cand.toe = tow0;
				cand.sqrt_a = 5153.65;
				cand.e = 0.004;
				cand.i0 = 55.0 * D2R;
				cand.omg0 = ((double)ir * 10.0 - 180.0) * D2R;
				cand.omg = 20.0 * D2R;
				cand.m0 = ((double)im * 10.0 - 180.0) * D2R;
				cand.omgd = -8.0e-9;
				cand.af0 = ((double)(i - 3) * 1.5e-5);
				cand.af1 = ((double)(i - 3) * 2.0e-11);
				double sat[3], az = 0.0, el = 0.0;

				synth_sat_ecef(&cand, tow0 - 0.07, sat, NULL);
				rtk_sat_azel(base_ecef, sat, &az, &el);
				if (el < 15.0 * D2R || el > 85.0 * D2R)
					continue;
				double daz = fabs(atan2(sin(az - target_az), cos(az - target_az)));
				double del = fabs(el - target_el);
				double err = del + 0.6 * daz;

				if (err < best_err) {
					best_err = err;
					best = cand;
				}
			}
		}
		assert(best_err < 1.0);
		ephs[count++] = best;
	}
	return count;
}

static void test_geodetics(void)
{
	double ecef[3], lat = 0.0, lon = 0.0, alt = 0.0;

	rtk_lla_to_ecef(10.0, 20.0, 100.0, ecef);
	rtk_ecef_to_lla(ecef, &lat, &lon, &alt);
	assert(fabs(lat - 10.0) < 1e-9);
	assert(fabs(lon - 20.0) < 1e-9);
	assert(fabs(alt - 100.0) < 1e-5);

	double enu_in[3] = { 12.345, -6.789, 1.234 };
	double d_ecef[3], enu_out[3];

	enu_to_ecef_delta(10.0, 20.0, enu_in, d_ecef);
	rtk_ecef_to_enu(ecef, d_ecef, enu_out);
	assert(fabs(enu_out[0] - enu_in[0]) < 1e-6);
	assert(fabs(enu_out[1] - enu_in[1]) < 1e-6);
	assert(fabs(enu_out[2] - enu_in[2]) < 1e-6);
	printf("  [PASS] Geodetic LLA <-> ECEF <-> ENU round-trip\n");
}

static void test_dgps_fixed_rtk_and_cycle_slip(void)
{
	const double base_lat = 10.0, base_lon = 20.0, base_alt = 100.0;
	const double true_enu[3] = { 12.345, -6.789, 1.234 };
	double base_ecef[3], d_ecef[3], rover_ecef[3];

	rtk_lla_to_ecef(base_lat, base_lon, base_alt, base_ecef);
	enu_to_ecef_delta(base_lat, base_lon, true_enu, d_ecef);
	for (int k = 0; k < 3; k++)
		rover_ecef[k] = base_ecef[k] + d_ecef[k];

	double tow0 = 200000.0;
	struct synth_eph ephs[8];
	int nsat = build_constellation(base_ecef, tow0, ephs);

	assert(nsat == 8);

	/* Arbitrary integer carrier-phase ambiguities per satellite (in cycles) */
	const int true_amb[8] = { 114, -237, 48, 309, -91, 17, -412, 85 };

	struct rtk_solver s;

	rtk_solver_init(&s);

	uint8_t frame[1024];
	uint64_t t_ms = 10000;

	/* Feed Base 1005 ARP + 1019 ephemerides (using feed_base_bytes mixed with NMEA!) */
	const char *nmea = "$GNGGA,120000.00,1000.0000,N,02000.0000,E,1,08,0.9,100.0,M,0.0,M,,*5B\r\n";

	assert(rtk_solver_feed_base_bytes(&s, (const uint8_t *)nmea, strlen(nmea), t_ms) == 0);
	size_t flen = encode_1005(42, base_ecef, frame, sizeof(frame));

	assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
	assert(s.have_arp == 1);
	assert(fabs(s.base_lat - base_lat) < 1e-6);

	for (int i = 0; i < nsat; i++) {
		flen = encode_1019(&ephs[i], frame, sizeof(frame));
		assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
	}
	assert(rtk_solver_eph_count(&s) == 8);

	/* 1) Test MSM4 single-epoch DGPS accuracy (< 0.5 m) */
	{
		int prns[8];
		double pr_b[8], cp_b[8], pr_r[8], cp_r[8];
		uint16_t locks[8];

		for (int i = 0; i < nsat; i++) {
			double sat[3], dts = 0.0;

			prns[i] = ephs[i].prn;
			synth_sat_ecef(&ephs[i], tow0 - 0.072, sat, &dts);
			double rb = synth_geodist(sat, base_ecef);
			/* Refine tx time using exact range */
			synth_sat_ecef(&ephs[i], tow0 - rb / CLIGHT, sat, &dts);
			rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

			/* Common atmospheric bias (+6.5 m) + distinct receiver clock biases (+1400 m, -900 m) */
			double atm = 6.5;

			pr_b[i] = rb + atm + 1400.0 + rand_gauss(0.15);
			pr_r[i] = rr + atm - 900.0 + rand_gauss(0.15);
			cp_b[i] = (rb + atm + 1400.0) / LAMBDA_L1;
			cp_r[i] = (rr + atm - 900.0) / LAMBDA_L1 + (double)true_amb[i];
			locks[i] = 5;
		}
		size_t bl = encode_msm(1074, 42, tow0, prns, pr_b, cp_b, locks, nsat, frame, sizeof(frame));

		assert(rtk_solver_feed_base_bytes(&s, frame, bl, t_ms) == 1);
		size_t rl = encode_msm(1074, 0, tow0, prns, pr_r, cp_r, locks, nsat, frame, sizeof(frame));

		assert(rtk_solver_feed_rover_frame(&s, frame, rl, t_ms) == 1);
		assert(s.sol.valid == 1);
		double err3d = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
				    (s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
				    (s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

		assert(err3d < 0.50);
		printf("  [PASS] MSM4 epoch-1 solution (%s, 3D err = %.4f m)\n",
		       rtk_status_name(s.sol.status), err3d);
	}

	/* 2) Run 12 epochs of MSM7 at 1 Hz -> verify FIXED (< 0.02 m) and ratio >= 3.0 */
	rtk_solver_reset_filter(&s);
	int fixed_seen = 0;

	for (int ep = 1; ep <= 12; ep++) {
		double tow = tow0 + (double)ep;

		t_ms += 1000;
		int prns[8];
		double pr_b[8], cp_b[8], pr_r[8], cp_r[8];
		uint16_t locks_b[8], locks_r[8];

		for (int i = 0; i < nsat; i++) {
			double sat[3], dts = 0.0;

			prns[i] = ephs[i].prn;
			synth_sat_ecef(&ephs[i], tow - 0.072, sat, &dts);
			double rb = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&ephs[i], tow - rb / CLIGHT, sat, &dts);
			rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;
			double atm = 6.5 + 0.002 * (double)ep;
			double clk_b = 1400.0 + 0.3 * (double)ep;
			double clk_r = -900.0 - 0.2 * (double)ep;

			pr_b[i] = rb + atm + clk_b + rand_gauss(0.12);
			pr_r[i] = rr + atm + clk_r + rand_gauss(0.12);

			int slip_cyc = (ep >= 8 && i == 2) ? 17 : 0;

			cp_b[i] = (rb + atm + clk_b + rand_gauss(0.0015)) / LAMBDA_L1;
			cp_r[i] = (rr + atm + clk_r + rand_gauss(0.0015)) / LAMBDA_L1 +
				  (double)(true_amb[i] + slip_cyc);
			locks_b[i] = (uint16_t)(100 + ep);
			locks_r[i] = (ep >= 8 && i == 2) ? (uint16_t)(ep - 7) : (uint16_t)(100 + ep);
		}
		uint8_t bframe[1024], rframe[1024];
		size_t bl = encode_msm(1077, 42, tow, prns, pr_b, cp_b, locks_b, nsat, bframe, sizeof(bframe));
		size_t rl = encode_msm(1077, 0, tow, prns, pr_r, cp_r, locks_r, nsat, rframe, sizeof(rframe));

		/* Alternate arrival order: on even epochs feed Rover BEFORE Base! */
		if ((ep & 1) == 0) {
			(void)rtk_solver_feed_rover_frame(&s, rframe, rl, t_ms);
			assert(rtk_solver_feed_base_bytes(&s, bframe, bl, t_ms) == 1);
		} else {
			assert(rtk_solver_feed_base_bytes(&s, bframe, bl, t_ms) == 1);
			assert(rtk_solver_feed_rover_frame(&s, rframe, rl, t_ms) == 1);
		}
		if (s.sol.status == RTK_SOL_FIXED)
			fixed_seen++;
	}

	assert(fixed_seen >= 6);
	assert(s.sol.status == RTK_SOL_FIXED);
	assert(s.sol.fix_quality == 4);
	assert(s.sol.ratio >= RTK_RATIO_THRESH);
	assert(s.sol.cycle_slips >= 1);
	double final_err = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
				(s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
				(s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

	assert(final_err < 0.02);
	printf("  [PASS] MSM7 FIXED RTK converged (%d/12 fixed, ratio=%.2f, 3D err=%.4f m, cycle_slips=%llu)\n",
	       fixed_seen, s.sol.ratio, final_err, (unsigned long long)s.sol.cycle_slips);

	/* 3) Async Base/Rover epoch test (dt = 0.5 s & 1.0 s with SV orbital motion + clock drift) */
	rtk_solver_reset_filter(&s);
	for (int step = 0; step < 6; step++) {
		double dt_async = (step < 3) ? 0.5 : 1.0;
		double tow_b = tow0 + 20.0 + (double)step;
		double tow_r = tow_b + dt_async;

		t_ms += 1000;
		int prns[8];
		double pr_b[8], cp_b[8], pr_r[8], cp_r[8];
		uint16_t locks[8];

		for (int i = 0; i < nsat; i++) {
			double sat_b[3], dts_b = 0.0;
			double sat_r[3], dts_r = 0.0;

			prns[i] = ephs[i].prn;
			synth_sat_ecef(&ephs[i], tow_b - 0.072, sat_b, &dts_b);
			double rb0 = synth_geodist(sat_b, base_ecef);

			synth_sat_ecef(&ephs[i], tow_b - rb0 / CLIGHT, sat_b, &dts_b);
			double rb = synth_geodist(sat_b, base_ecef) - CLIGHT * dts_b;

			synth_sat_ecef(&ephs[i], tow_r - 0.072, sat_r, &dts_r);
			double rr0 = synth_geodist(sat_r, rover_ecef);

			synth_sat_ecef(&ephs[i], tow_r - rr0 / CLIGHT, sat_r, &dts_r);
			double rr = synth_geodist(sat_r, rover_ecef) - CLIGHT * dts_r;

			pr_b[i] = rb + 6.5 + 1400.0 + rand_gauss(0.08);
			pr_r[i] = rr + 6.5 - 900.0 + rand_gauss(0.08);
			cp_b[i] = (rb + 6.5 + 1400.0 + rand_gauss(0.001)) / LAMBDA_L1;
			cp_r[i] = (rr + 6.5 - 900.0 + rand_gauss(0.001)) / LAMBDA_L1 + (double)true_amb[i];
			locks[i] = (uint16_t)(200 + step);
		}
		uint8_t bframe[1024], rframe[1024];
		size_t bl = encode_msm(1077, 42, tow_b, prns, pr_b, cp_b, locks, nsat, bframe, sizeof(bframe));
		size_t rl = encode_msm(1077, 0, tow_r, prns, pr_r, cp_r, locks, nsat, rframe, sizeof(rframe));

		assert(rtk_solver_feed_base_bytes(&s, bframe, bl, t_ms) == 1);
		assert(rtk_solver_feed_rover_frame(&s, rframe, rl, t_ms) == 1);
		assert(s.sol.valid == 1);
	}
	double async_err = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
				(s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
				(s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

	assert(s.sol.status == RTK_SOL_FIXED);
	assert(async_err < 0.02);
	printf("  [PASS] Async epoch (dt=0.5s & 1.0s) FIXED RTK converged (3D err = %.4f m)\n", async_err);

	/* 3b) Same-TOW (dt_obs == 0) with +0.45 ms (+134.9 km) unsteered TCXO clock offset -> FIXED < 0.02 m */
	rtk_solver_reset_filter(&s);
	const double big_clk_r = 0.00045 * CLIGHT; /* +0.45 ms (~134,906.6 m) */

	for (int step = 0; step < 6; step++) {
		double tow = tow0 + 40.0 + (double)step;

		t_ms += 1000;
		int prns[8];
		double pr_b[8], cp_b[8], pr_r[8], cp_r[8];
		uint16_t locks[8];

		for (int i = 0; i < nsat; i++) {
			double sat_b[3], dts_b = 0.0, sat_r[3], dts_r = 0.0;

			prns[i] = ephs[i].prn;
			/* Base tx time at clk_b = 0 */
			synth_sat_ecef(&ephs[i], tow - 0.072, sat_b, &dts_b);
			double rb0 = synth_geodist(sat_b, base_ecef);

			synth_sat_ecef(&ephs[i], tow - rb0 / CLIGHT, sat_b, &dts_b);
			double rb = synth_geodist(sat_b, base_ecef) - CLIGHT * dts_b;

			/* Rover samples at true physical time (tow - 0.00045 s) labeled as nominal tow! */
			double t_phys_r = tow - 0.00045;

			synth_sat_ecef(&ephs[i], t_phys_r - 0.072, sat_r, &dts_r);
			double rr0 = synth_geodist(sat_r, rover_ecef);

			synth_sat_ecef(&ephs[i], t_phys_r - rr0 / CLIGHT, sat_r, &dts_r);
			double rr = synth_geodist(sat_r, rover_ecef) - CLIGHT * dts_r;

			pr_b[i] = rb + 6.5 + rand_gauss(0.08);
			pr_r[i] = rr + 6.5 + big_clk_r + rand_gauss(0.08);
			cp_b[i] = (rb + 6.5 + rand_gauss(0.001)) / LAMBDA_L1;
			cp_r[i] = (rr + 6.5 + big_clk_r + rand_gauss(0.001)) / LAMBDA_L1 + (double)true_amb[i];
			locks[i] = (uint16_t)(300 + step);
		}
		uint8_t bframe[1024], rframe[1024];
		size_t bl = encode_msm(1077, 42, tow, prns, pr_b, cp_b, locks, nsat, bframe, sizeof(bframe));
		size_t rl = encode_msm(1077, 0, tow, prns, pr_r, cp_r, locks, nsat, rframe, sizeof(rframe));

		assert(rtk_solver_feed_base_bytes(&s, bframe, bl, t_ms) == 1);
		assert(rtk_solver_feed_rover_frame(&s, rframe, rl, t_ms) == 1);
	}
	double clk_err = sqrt((s.sol.de_m - true_enu[0]) * (s.sol.de_m - true_enu[0]) +
			      (s.sol.dn_m - true_enu[1]) * (s.sol.dn_m - true_enu[1]) +
			      (s.sol.du_m - true_enu[2]) * (s.sol.du_m - true_enu[2]));

	assert(s.sol.status == RTK_SOL_FIXED);
	assert(clk_err < 0.02);
	printf("  [PASS] Same-TOW +0.45ms TCXO clock offset FIXED RTK converged (3D err = %.4f m)\n", clk_err);

	/* 3c) Multi-message split 1077 (3 SVs MMB=1 + 5 SVs MMB=0) AND 1077-before-1019 recovery */
	{
		struct rtk_solver ms;

		rtk_solver_init(&ms);
		double tow = tow0 + 60.0;
		uint64_t tm = 90000;
		int prns[8];
		double pr_b[8], cp_b[8], pr_r[8], cp_r[8];
		uint16_t locks[8];

		for (int i = 0; i < nsat; i++) {
			double sat[3], dts = 0.0;

			prns[i] = ephs[i].prn;
			synth_sat_ecef(&ephs[i], tow - 0.072, sat, &dts);
			double rb0 = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&ephs[i], tow - rb0 / CLIGHT, sat, &dts);
			double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

			pr_b[i] = rb + 6.5;
			pr_r[i] = rr + 6.5;
			cp_b[i] = (rb + 6.5) / LAMBDA_L1;
			cp_r[i] = (rr + 6.5) / LAMBDA_L1 + (double)true_amb[i];
			locks[i] = 400;
		}
		uint8_t f1[1024], f2[1024], rf[1024];
		size_t l1005 = encode_1005(42, base_ecef, f1, sizeof(f1));

		assert(rtk_solver_feed_base_bytes(&ms, f1, l1005, tm) == 1);
		/* Feed Rover 1077 + split Base 1077 BEFORE 1019 ephemerides arrive */
		size_t lrf = encode_msm(1077, 0, tow, prns, pr_r, cp_r, locks, nsat, rf, sizeof(rf));

		(void)rtk_solver_feed_rover_frame(&ms, rf, lrf, tm);
		size_t lb1 = encode_msm_ex(1077, 42, tow, 1, prns, pr_b, cp_b, locks, 3, f1, sizeof(f1));
		size_t lb2 = encode_msm_ex(1077, 42, tow, 0, prns + 3, pr_b + 3, cp_b + 3, locks + 3, 5, f2, sizeof(f2));

		assert(rtk_solver_feed_base_bytes(&ms, f1, lb1, tm) == 1);
		assert(ms.base_obs.count == 3 && ms.base_obs.mmb == 1);
		assert(rtk_solver_feed_base_bytes(&ms, f2, lb2, tm) == 1);
		assert(ms.base_obs.count == 8 && ms.base_obs.mmb == 0);
		assert(ms.sol.epochs_solved == 0); /* no 1019 yet, must NOT lock out! */

		/* Now feed 1019 ephemerides -> waiting epoch must solve ONCE (no covariance double-count) with all 8 SVs! */
		for (int i = 0; i < nsat; i++) {
			size_t le = encode_1019(&ephs[i], f1, sizeof(f1));

			assert(rtk_solver_feed_base_bytes(&ms, f1, le, tm) == 1);
		}
		assert(ms.sol.epochs_solved == 1 && ms.sol.valid == 1);
		assert(ms.sol.common_sats == 8);
		double split_err = sqrt((ms.sol.de_m - true_enu[0]) * (ms.sol.de_m - true_enu[0]) +
					(ms.sol.dn_m - true_enu[1]) * (ms.sol.dn_m - true_enu[1]) +
					(ms.sol.du_m - true_enu[2]) * (ms.sol.du_m - true_enu[2]));

		assert(split_err < 0.05);
		printf("  [PASS] Split MMB=1/0 1077 (3+5=8 SVs) & late-1019 single-epoch recovery (epochs=1, err = %.4f m)\n",
		       split_err);

		/* 3d) Multi-constellation AG3352Q epoch: 1077(MMB=1) -> 1087(MMB=1) -> 1127(MMB=0)
		 * Clears GPS mmb immediately upon 1087(MMB=1) since transmitter moved past GPS! */
		double tow_mc = tow0 + 70.0;
		uint64_t t_mc = 95000;

		for (int i = 0; i < nsat; i++) {
			double sat[3], dts = 0.0;

			synth_sat_ecef(&ephs[i], tow_mc - 0.072, sat, &dts);
			double rb0 = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&ephs[i], tow_mc - rb0 / CLIGHT, sat, &dts);
			double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

			pr_b[i] = rb + 6.5;
			pr_r[i] = rr + 6.5;
			cp_b[i] = (rb + 6.5) / LAMBDA_L1;
			cp_r[i] = (rr + 6.5) / LAMBDA_L1 + (double)true_amb[i];
			locks[i] = 410;
		}
		uint64_t prev_ep = ms.sol.epochs_solved;
		size_t lb_gps = encode_msm_ex(1077, 42, tow_mc, 1, prns, pr_b, cp_b, locks, nsat, f1, sizeof(f1));
		size_t lb_glo = encode_non_gps_msm_stub(1087, 42, (uint32_t)llround(tow_mc * 1000.0), 1, f2, sizeof(f2));
		size_t lb_bds = encode_non_gps_msm_stub(1127, 42, (uint32_t)llround(tow_mc * 1000.0), 0, rf, sizeof(rf));

		assert(rtk_solver_feed_base_bytes(&ms, f1, lb_gps, t_mc) == 1);
		assert(ms.base_obs.mmb == 1);
		assert(rtk_solver_feed_base_bytes(&ms, f2, lb_glo, t_mc) == 1);
		assert(ms.base_obs.mmb == 0); /* flushed on first non-GPS MSM! */
		assert(rtk_solver_feed_base_bytes(&ms, rf, lb_bds, t_mc) == 1);

		size_t lr_gps = encode_msm_ex(1077, 0, tow_mc, 1, prns, pr_r, cp_r, locks, nsat, f1, sizeof(f1));
		size_t lr_glo = encode_non_gps_msm_stub(1087, 0, (uint32_t)llround(tow_mc * 1000.0), 1, f2, sizeof(f2));
		size_t lr_bds = encode_non_gps_msm_stub(1127, 0, (uint32_t)llround(tow_mc * 1000.0), 0, rf, sizeof(rf));

		assert(rtk_solver_feed_rover_frame(&ms, f1, lr_gps, t_mc) == 0);
		assert(ms.rover_obs.mmb == 1);
		assert(rtk_solver_feed_rover_frame(&ms, f2, lr_glo, t_mc) == 1);
		assert(ms.rover_obs.mmb == 0);
		assert(rtk_solver_feed_rover_frame(&ms, rf, lr_bds, t_mc) == 0);
		assert(ms.sol.epochs_solved == prev_ep + 1);
		assert(ms.sol.common_sats == 8);
		double mc_err = sqrt((ms.sol.de_m - true_enu[0]) * (ms.sol.de_m - true_enu[0]) +
				     (ms.sol.dn_m - true_enu[1]) * (ms.sol.dn_m - true_enu[1]) +
				     (ms.sol.du_m - true_enu[2]) * (ms.sol.du_m - true_enu[2]));

		assert(mc_err < 0.05);
		printf("  [PASS] Multi-constellation AG3352Q MMB=1->0 (1077->1087->1127) solved (3D err = %.4f m)\n", mc_err);

		/* 3e) Filtered GPS-only NTRIP relay: 1077(MMB=1) with NO trailing non-GPS MSM -> 50 ms tick flush */
		double tow_f = tow0 + 71.0;
		uint64_t t_f = 96000;

		for (int i = 0; i < nsat; i++) {
			double sat[3], dts = 0.0;

			synth_sat_ecef(&ephs[i], tow_f - 0.072, sat, &dts);
			double rb0 = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&ephs[i], tow_f - rb0 / CLIGHT, sat, &dts);
			double rb = synth_geodist(sat, base_ecef) - CLIGHT * dts;
			double rr = synth_geodist(sat, rover_ecef) - CLIGHT * dts;

			pr_b[i] = rb + 6.5;
			pr_r[i] = rr + 6.5;
			cp_b[i] = (rb + 6.5) / LAMBDA_L1;
			cp_r[i] = (rr + 6.5) / LAMBDA_L1 + (double)true_amb[i];
			locks[i] = 411;
		}
		prev_ep = ms.sol.epochs_solved;
		lb_gps = encode_msm_ex(1077, 42, tow_f, 1, prns, pr_b, cp_b, locks, nsat, f1, sizeof(f1));
		lr_gps = encode_msm_ex(1077, 0, tow_f, 1, prns, pr_r, cp_r, locks, nsat, f2, sizeof(f2));
		assert(rtk_solver_feed_base_bytes(&ms, f1, lb_gps, t_f) == 1);
		assert(rtk_solver_feed_rover_frame(&ms, f2, lr_gps, t_f) == 0);
		assert(ms.base_obs.mmb == 1 && ms.rover_obs.mmb == 1);
		rtk_solver_tick(&ms, 1, 1, t_f + 60u);
		assert(ms.base_obs.mmb == 0 && ms.rover_obs.mmb == 0);
		assert(ms.sol.epochs_solved == prev_ep + 1);
		printf("  [PASS] Filtered GPS-only MMB=1 relay flushes cleanly at +50 ms tick\n");
	}

	/* 4) RTCM3 1006 ARP height must NOT shift base_alt_ellip (+2.0 m monument height is informational) */
	flen = encode_1006(77, base_ecef, 2.0, frame, sizeof(frame));
	assert(rtk_solver_feed_base_bytes(&s, frame, flen, t_ms) == 1);
	assert(fabs(s.base_alt_ellip - base_alt) < 1e-4);
	printf("  [PASS] RTCM3 1006 ARP preserved without antenna height double-counting\n");

	/* 5) Stale base expiry (> 10 s) */
	rtk_solver_tick(&s, 1, 1, t_ms + RTK_STALE_OBS_MS + 500u);
	assert(s.sol.valid == 0);
	assert(s.sol.status == RTK_SOL_WAIT_OBS);
	printf("  [PASS] Stale base data (> 10 s) expires cleanly to WAIT_OBS\n");
}

static void test_fuzz_malformed_rtcm3(void)
{
	struct rtk_solver s;

	rtk_solver_init(&s);
	uint8_t fuzz[256];

	for (int trial = 0; trial < 500; trial++) {
		size_t n = 4 + (size_t)(trial % 200);

		for (size_t i = 0; i < n; i++) {
			g_rng = g_rng * 6364136223846793005ull + 1442695040888963407ull;
			fuzz[i] = (uint8_t)(g_rng >> 56);
		}
		/* Occasionally craft a valid-CRC frame with random payload for 1005/1019/1074/1077 */
		if ((trial % 5) == 0 && n >= 10) {
			static const uint16_t types[4] = { 1005, 1019, 1074, 1077 };
			uint16_t mt = types[(trial / 5) % 4];
			size_t plen = n - 6;

			fuzz[0] = 0xd3u;
			fuzz[1] = (uint8_t)((plen >> 8) & 0x03u);
			fuzz[2] = (uint8_t)(plen & 0xffu);
			fuzz[3] = (uint8_t)(mt >> 4);
			fuzz[4] = (uint8_t)(((mt & 0x0fu) << 4) | (fuzz[4] & 0x0fu));
			uint32_t crc = rtk_crc24q(fuzz, 3 + plen);

			fuzz[3 + plen] = (uint8_t)((crc >> 16) & 0xffu);
			fuzz[3 + plen + 1] = (uint8_t)((crc >> 8) & 0xffu);
			fuzz[3 + plen + 2] = (uint8_t)(crc & 0xffu);
			(void)rtk_solver_feed_frame(&s, fuzz, n, trial & 1, 50000);
		}
		(void)rtk_solver_feed_base_bytes(&s, fuzz, n, 50000);
	}

	/* Verify valid 1005 immediately following corrupt 0xD3 prefix still resyncs & decodes! */
	double ecef[3];
	uint8_t combo[128];

	rtk_lla_to_ecef(10.0, 20.0, 100.0, ecef);
	combo[0] = 0xd3u;
	combo[1] = 0x00u;
	combo[2] = 0x04u;
	combo[3] = 0xdeu;
	combo[4] = 0xadu;
	size_t flen = encode_1005(99, ecef, combo + 5, sizeof(combo) - 5);

	rtk_solver_reset_base(&s);
	int dec = rtk_solver_feed_base_bytes(&s, combo, 5 + flen, 60000);

	assert(dec >= 1);
	assert(s.have_arp == 1);
	assert(s.arp_stn_id == 99);

	/* Verify single stray 0xD3 AND multi-level nested fake headers [0xD3,0x00,12, 0xD3,0x00,6, <1005>] resync cleanly! */
	uint8_t stray[128];

	stray[0] = 0xd3u;
	size_t f1006 = encode_1006(77, ecef, 1.5, stray + 1, sizeof(stray) - 1);

	rtk_solver_reset_base(&s);
	dec = rtk_solver_feed_base_bytes(&s, stray, 1 + f1006, 61000);
	assert(dec == 1);
	assert(s.have_arp == 1);
	assert(s.arp_stn_id == 77);

	uint8_t nested[128];

	nested[0] = 0xd3u; nested[1] = 0x00u; nested[2] = 12u;
	nested[3] = 0xd3u; nested[4] = 0x00u; nested[5] = 6u;
	size_t f1005 = encode_1005(88, ecef, nested + 6, sizeof(nested) - 6);

	rtk_solver_reset_base(&s);
	dec = rtk_solver_feed_base_bytes(&s, nested, 6 + f1005, 62000);
	assert(dec == 1);
	assert(s.have_arp == 1);
	assert(s.arp_stn_id == 88);
	printf("  [PASS] 500 fuzz/malformed RTCM3 trials + stray-0xD3 & nested fake-header iterative resync clean\n");
}

int main(void)
{
	printf("Running On-Device L1 RTK/DGPS Solver C unit + fuzz checks...\n");
	test_geodetics();
	test_dgps_fixed_rtk_and_cycle_slip();
	test_fuzz_malformed_rtcm3();
	printf("ALL RTK SOLVER C CHECKS PASSED!\n");
	return 0;
}
