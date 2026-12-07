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
	bw_puts(&w, 0, 16);      /* af1 */
	bw_puts(&w, 0, 22);      /* af0 */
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

static void synth_sat_ecef(const struct synth_eph *e, double t_tx, double sat[3])
{
	double tk = t_tx - e->toe;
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
}

static double synth_geodist(const double sat[3], const double rcv[3])
{
	double dx = sat[0] - rcv[0], dy = sat[1] - rcv[1], dz = sat[2] - rcv[2];
	double r = sqrt(dx * dx + dy * dy + dz * dz);

	return r + OMGE * (sat[0] * rcv[1] - sat[1] * rcv[0]) / CLIGHT;
}

static size_t encode_msm(int mtype, uint16_t stn_id, double tow_s,
			 const int *prns, const double *pr_m, const double *cp_cyc,
			 const uint16_t *locks, int nsat, uint8_t *out, size_t cap)
{
	int is_msm7 = (mtype == 1077);
	struct bitw w;

	bw_init(&w);
	bw_putu(&w, (uint32_t)mtype, 12);
	bw_putu(&w, stn_id, 12);
	bw_putu(&w, (uint32_t)llround(tow_s * 1000.0), 30);
	bw_putu(&w, 0u, 1); /* sync=0 (last msg) */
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
				double sat[3], az = 0.0, el = 0.0;

				synth_sat_ecef(&cand, tow0 - 0.07, sat);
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
			double sat[3];

			prns[i] = ephs[i].prn;
			synth_sat_ecef(&ephs[i], tow0 - 0.072, sat);
			double rb = synth_geodist(sat, base_ecef);
			double rr = synth_geodist(sat, rover_ecef);
			/* Refine tx time using exact range */
			synth_sat_ecef(&ephs[i], tow0 - rb / CLIGHT, sat);
			rb = synth_geodist(sat, base_ecef);
			rr = synth_geodist(sat, rover_ecef);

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
			double sat[3];

			prns[i] = ephs[i].prn;
			synth_sat_ecef(&ephs[i], tow - 0.072, sat);
			double rb = synth_geodist(sat, base_ecef);

			synth_sat_ecef(&ephs[i], tow - rb / CLIGHT, sat);
			rb = synth_geodist(sat, base_ecef);
			double rr = synth_geodist(sat, rover_ecef);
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

	/* 3) Stale base expiry (> 10 s) */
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
	printf("  [PASS] 500 fuzz/malformed RTCM3 trials + post-corrupt resync clean\n");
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
