/* SPDX-License-Identifier: MIT
 * Zero-dependency C11 RTCM3 decoder + L1 Differential / Float-RTK / Fixed-RTK solver.
 */
#include "rtk_solver.h"

#include <float.h>
#include <math.h>
#include <string.h>

#define PI          3.14159265358979323846
#define D2R         (PI / 180.0)
#define R2D         (180.0 / PI)
#define CLIGHT      299792458.0
#define FREQ_L1     1575.42e6
#define LAMBDA_L1   (CLIGHT / FREQ_L1)
#define RANGE_MS    (CLIGHT * 0.001)
#define MU_GPS      3.986005e14
#define OMGE        7.2921151467e-5
#define WGS84_A     6378137.0
#define WGS84_F     (1.0 / 298.257223563)
#define WGS84_E2    (WGS84_F * (2.0 - WGS84_F))

#define EL_MASK_RAD (10.0 * D2R)
#define SIGMA_CODE  0.35    /* Base L1 pseudorange std dev (m) */
#define SIGMA_PHASE 0.004   /* Base L1 carrier phase std dev (m) */
#define MAX_BASE_M  100000.0 /* Sanity cap: 100 km max local mesh baseline */

/* ---- CRC-24Q (RTCM3 standard polynomial 0x1864CFB) ---- */

uint32_t rtk_crc24q(const uint8_t *buf, size_t len)
{
	uint32_t crc = 0;

	for (size_t i = 0; i < len; i++) {
		crc ^= (uint32_t)buf[i] << 16;
		for (int b = 0; b < 8; b++) {
			crc <<= 1;
			if (crc & 0x1000000u)
				crc ^= 0x1864cfbu;
		}
	}
	return crc & 0xffffffu;
}

/* ---- Bounds-checked RTCM3 Bit Reader ---- */

struct rtcm_bits {
	const uint8_t *buf;
	size_t bit_len;
	size_t pos;
	int err;
};

static void bits_init(struct rtcm_bits *b, const uint8_t *buf, size_t byte_len)
{
	b->buf = buf;
	b->bit_len = byte_len * 8u;
	b->pos = 0;
	b->err = 0;
}

static uint32_t getbitu(struct rtcm_bits *b, int n)
{
	if (n <= 0 || n > 32 || b->err || b->pos + (size_t)n > b->bit_len) {
		b->err = 1;
		return 0;
	}
	uint32_t v = 0;

	for (int i = 0; i < n; i++) {
		size_t p = b->pos++;
		uint8_t bit = (b->buf[p >> 3] >> (7u - (p & 7u))) & 1u;

		v = (v << 1) | bit;
	}
	return v;
}

static int32_t getbits(struct rtcm_bits *b, int n)
{
	if (n <= 0 || n > 32) {
		b->err = 1;
		return 0;
	}
	uint32_t u = getbitu(b, n);

	if (b->err)
		return 0;
	if (n < 32 && (u & (1u << (n - 1))))
		u |= (~0u << n);
	return (int32_t)u;
}

static uint64_t getbitu64(struct rtcm_bits *b, int n)
{
	if (n <= 0 || n > 64 || b->err || b->pos + (size_t)n > b->bit_len) {
		b->err = 1;
		return 0;
	}
	uint64_t v = 0;

	for (int i = 0; i < n; i++) {
		size_t p = b->pos++;
		uint8_t bit = (b->buf[p >> 3] >> (7u - (p & 7u))) & 1u;

		v = (v << 1) | bit;
	}
	return v;
}

static int64_t getbits38(struct rtcm_bits *b)
{
	int32_t hi = getbits(b, 32);
	uint32_t lo = getbitu(b, 6);

	if (b->err)
		return 0;
	return ((int64_t)hi * 64ll) + (int64_t)lo;
}

/* ---- Geodetic Helpers ---- */

void rtk_lla_to_ecef(double lat_deg, double lon_deg, double alt_ellip, double ecef[3])
{
	double lat = lat_deg * D2R;
	double lon = lon_deg * D2R;
	double slat = sin(lat), clat = cos(lat);
	double slon = sin(lon), clon = cos(lon);
	double N = WGS84_A / sqrt(1.0 - WGS84_E2 * slat * slat);

	ecef[0] = (N + alt_ellip) * clat * clon;
	ecef[1] = (N + alt_ellip) * clat * slon;
	ecef[2] = (N * (1.0 - WGS84_E2) + alt_ellip) * slat;
}

void rtk_ecef_to_lla(const double ecef[3], double *lat_deg, double *lon_deg, double *alt_ellip)
{
	double x = ecef[0], y = ecef[1], z = ecef[2];
	double p = sqrt(x * x + y * y);
	double lon = atan2(y, x);
	double lat = atan2(z, p * (1.0 - WGS84_E2));
	double N = WGS84_A;

	for (int it = 0; it < 8; it++) {
		double slat = sin(lat);

		N = WGS84_A / sqrt(1.0 - WGS84_E2 * slat * slat);
		double lat_next = atan2(z + WGS84_E2 * N * slat, p);

		if (fabs(lat_next - lat) < 1e-12) {
			lat = lat_next;
			break;
		}
		lat = lat_next;
	}
	double slat = sin(lat), clat = cos(lat);

	N = WGS84_A / sqrt(1.0 - WGS84_E2 * slat * slat);
	double alt = (fabs(clat) > 1e-6) ? (p / clat - N) : (fabs(z) / fmax(fabs(slat), 1e-6) - N * (1.0 - WGS84_E2));

	if (lat_deg)
		*lat_deg = lat * R2D;
	if (lon_deg)
		*lon_deg = lon * R2D;
	if (alt_ellip)
		*alt_ellip = alt;
}

void rtk_ecef_to_enu(const double ref_ecef[3], const double d_ecef[3], double enu[3])
{
	double lat_deg = 0.0, lon_deg = 0.0, alt = 0.0;

	rtk_ecef_to_lla(ref_ecef, &lat_deg, &lon_deg, &alt);
	double lat = lat_deg * D2R, lon = lon_deg * D2R;
	double slat = sin(lat), clat = cos(lat);
	double slon = sin(lon), clon = cos(lon);
	double dx = d_ecef[0], dy = d_ecef[1], dz = d_ecef[2];

	enu[0] = -slon * dx + clon * dy;
	enu[1] = -slat * clon * dx - slat * slon * dy + clat * dz;
	enu[2] =  clat * clon * dx + clat * slon * dy + slat * dz;
}

double rtk_sat_azel(const double rcv_ecef[3], const double sat_ecef[3],
		    double *az_rad, double *el_rad)
{
	double d[3] = {
		sat_ecef[0] - rcv_ecef[0],
		sat_ecef[1] - rcv_ecef[1],
		sat_ecef[2] - rcv_ecef[2]
	};
	double r = sqrt(d[0] * d[0] + d[1] * d[1] + d[2] * d[2]);

	if (r < 1.0) {
		if (az_rad)
			*az_rad = 0.0;
		if (el_rad)
			*el_rad = 0.0;
		return 0.0;
	}
	double enu[3];

	rtk_ecef_to_enu(rcv_ecef, d, enu);
	double h = sqrt(enu[0] * enu[0] + enu[1] * enu[1]);
	double el = atan2(enu[2], h);
	double az = atan2(enu[0], enu[1]);

	if (az < 0.0)
		az += 2.0 * PI;
	if (az_rad)
		*az_rad = az;
	if (el_rad)
		*el_rad = el;
	return el;
}

static double wrap_gps_dt(double dt)
{
	if (dt > 302400.0)
		dt -= 604800.0;
	else if (dt < -302400.0)
		dt += 604800.0;
	return dt;
}

static double geodist(const double sat_ecef[3], const double rcv_ecef[3], double los[3])
{
	double dx = sat_ecef[0] - rcv_ecef[0];
	double dy = sat_ecef[1] - rcv_ecef[1];
	double dz = sat_ecef[2] - rcv_ecef[2];
	double r = sqrt(dx * dx + dy * dy + dz * dz);

	if (r < 1e5 || !isfinite(r))
		return -1.0;
	if (los) {
		los[0] = dx / r;
		los[1] = dy / r;
		los[2] = dz / r;
	}
	/* Sagnac Earth-rotation range correction */
	return r + OMGE * (sat_ecef[0] * rcv_ecef[1] - sat_ecef[1] * rcv_ecef[0]) / CLIGHT;
}

/* ---- IS-GPS-200 Broadcast Ephemeris -> SV ECEF & Clock ---- */

static int gps_eph_pos(const struct rtk_gps_eph *e, double tow_rx, double pr_m,
		       double sat_ecef[3], double *dts_out)
{
	if (!e || !e->valid || e->svh != 0)
		return -1;
	if (e->sqrt_a < 4000.0 || e->sqrt_a > 6500.0 || e->e < 0.0 || e->e >= 0.05)
		return -1;
	if (!isfinite(pr_m) || pr_m < 1.5e7 || pr_m > 3.5e7)
		return -1;

	double t_tx = tow_rx - pr_m / CLIGHT;
	double dt_clk = wrap_gps_dt(t_tx - e->toc);

	if (fabs(dt_clk) > 14400.0)
		return -1;
	double dts = e->af0 + e->af1 * dt_clk + e->af2 * dt_clk * dt_clk;
	double t = t_tx - dts;
	double tk = wrap_gps_dt(t - e->toe);

	if (fabs(tk) > 14400.0)
		return -1;

	double A = e->sqrt_a * e->sqrt_a;
	double n0 = sqrt(MU_GPS / (A * A * A));
	double n = n0 + e->deln;
	double M = e->m0 + n * tk;
	double E = M;

	for (int it = 0; it < 15; it++) {
		double f = E - e->e * sin(E) - M;
		double fp = 1.0 - e->e * cos(E);

		if (fabs(fp) < 1e-12)
			return -1;
		double dE = f / fp;

		E -= dE;
		if (fabs(dE) < 1e-13)
			break;
	}
	double sinE = sin(E), cosE = cos(E);
	double nu = atan2(sqrt(1.0 - e->e * e->e) * sinE, cosE - e->e);
	double phi = nu + e->omg;
	double sin2p = sin(2.0 * phi), cos2p = cos(2.0 * phi);

	double du = e->cus * sin2p + e->cuc * cos2p;
	double dr = e->crs * sin2p + e->crc * cos2p;
	double di = e->cis * sin2p + e->cic * cos2p;

	double u = phi + du;
	double r = A * (1.0 - e->e * cosE) + dr;
	double inc = e->i0 + di + e->idot * tk;

	double xp = r * cos(u);
	double yp = r * sin(u);
	double omk = e->omg0 + (e->omgd - OMGE) * tk - OMGE * e->toe;
	double cosO = cos(omk), sinO = sin(omk);
	double cosI = cos(inc), sinI = sin(inc);

	sat_ecef[0] = xp * cosO - yp * cosI * sinO;
	sat_ecef[1] = xp * sinO + yp * cosI * cosO;
	sat_ecef[2] = yp * sinI;

	double rel = -2.0 * sqrt(MU_GPS * A) * e->e * sinE / (CLIGHT * CLIGHT);

	if (dts_out)
		*dts_out = dts + rel;

	if (!isfinite(sat_ecef[0]) || !isfinite(sat_ecef[1]) || !isfinite(sat_ecef[2]))
		return -1;
	return 0;
}

/* ---- RTCM3 Message Decoders (1005/1006, 1019, 1074/1077) ---- */

static int decode_rtcm_1005_1006(struct rtk_solver *s, struct rtcm_bits *b,
				 int mtype, int is_base, uint64_t now_ms)
{
	/* Only apply ARP from the Base stream (rover shouldn't overwrite base ARP) */
	if (!is_base)
		return mtype;

	uint32_t stn_id = getbitu(b, 12);
	(void)getbitu(b, 6); /* ITRF year */
	(void)getbitu(b, 4); /* GPS/GLO/GAL/Ref indicators */
	int64_t ix = getbits38(b);
	(void)getbitu(b, 2); /* osc + reserved */
	int64_t iy = getbits38(b);
	(void)getbitu(b, 2); /* quarter cycle */
	int64_t iz = getbits38(b);
	if (mtype == 1006)
		(void)getbitu(b, 16); /* DF028 antenna height above monument; DF025..DF027 are already ARP */
	if (b->err)
		return -1;

	double ecef[3] = { (double)ix * 0.0001, (double)iy * 0.0001, (double)iz * 0.0001 };
	double r = sqrt(ecef[0] * ecef[0] + ecef[1] * ecef[1] + ecef[2] * ecef[2]);

	if (!isfinite(r) || r < 6.25e6 || r > 6.50e6)
		return -1;

	/* If base ARP moved significantly (> 1 m), reset ambiguity filter */
	if (s->have_arp) {
		double dx = ecef[0] - s->base_ecef[0];
		double dy = ecef[1] - s->base_ecef[1];
		double dz = ecef[2] - s->base_ecef[2];

		if (dx * dx + dy * dy + dz * dz > 1.0)
			rtk_solver_reset_filter(s);
	}

	s->have_arp = 1;
	s->arp_stn_id = (uint16_t)stn_id;
	memcpy(s->base_ecef, ecef, sizeof(ecef));
	rtk_ecef_to_lla(ecef, &s->base_lat, &s->base_lon, &s->base_alt_ellip);
	s->arp_rx_ms = now_ms;

	s->sol.have_base_arp = 1;
	memcpy(s->sol.base_ecef, ecef, sizeof(ecef));
	s->sol.base_lat = s->base_lat;
	s->sol.base_lon = s->base_lon;
	s->sol.base_alt_ellip = s->base_alt_ellip;
	return mtype;
}

static int decode_rtcm_1019(struct rtk_solver *s, struct rtcm_bits *b, uint64_t now_ms)
{
	uint32_t prn = getbitu(b, 6);
	uint32_t week = getbitu(b, 10);
	(void)getbitu(b, 4); /* URA */
	(void)getbitu(b, 2); /* L2 code */
	int32_t idot = getbits(b, 14);
	uint32_t iode = getbitu(b, 8);
	uint32_t toc = getbitu(b, 16);
	int32_t af2 = getbits(b, 8);
	int32_t af1 = getbits(b, 16);
	int32_t af0 = getbits(b, 22);
	uint32_t iodc = getbitu(b, 10);
	int32_t crs = getbits(b, 16);
	int32_t deln = getbits(b, 16);
	int32_t m0 = getbits(b, 32);
	int32_t cuc = getbits(b, 16);
	uint32_t ecc = getbitu(b, 32);
	int32_t cus = getbits(b, 16);
	uint32_t sqrta = getbitu(b, 32);
	uint32_t toe = getbitu(b, 16);
	int32_t cic = getbits(b, 16);
	int32_t omg0 = getbits(b, 32);
	int32_t cis = getbits(b, 16);
	int32_t i0 = getbits(b, 32);
	int32_t crc = getbits(b, 16);
	int32_t omg = getbits(b, 32);
	int32_t omgd = getbits(b, 24);
	int32_t tgd = getbits(b, 8);
	uint32_t svh = getbitu(b, 6);
	(void)getbitu(b, 2); /* L2 P + fit interval */

	if (b->err || prn < 1 || prn > RTK_MAX_PRN)
		return -1;

	struct rtk_gps_eph *e = &s->eph[prn - 1];

	e->prn = (uint8_t)prn;
	e->week = (uint16_t)week;
	e->svh = (uint8_t)svh;
	e->iode = (uint8_t)iode;
	e->iodc = (uint16_t)iodc;
	e->toc = (double)toc * 16.0;
	e->toe = (double)toe * 16.0;
	e->af2 = (double)af2 * ldexp(1.0, -55);
	e->af1 = (double)af1 * ldexp(1.0, -43);
	e->af0 = (double)af0 * ldexp(1.0, -31);
	e->crs = (double)crs * ldexp(1.0, -5);
	e->deln = (double)deln * ldexp(1.0, -43) * PI;
	e->m0 = (double)m0 * ldexp(1.0, -31) * PI;
	e->cuc = (double)cuc * ldexp(1.0, -29);
	e->e = (double)ecc * ldexp(1.0, -33);
	e->cus = (double)cus * ldexp(1.0, -29);
	e->sqrt_a = (double)sqrta * ldexp(1.0, -19);
	e->cic = (double)cic * ldexp(1.0, -29);
	e->omg0 = (double)omg0 * ldexp(1.0, -31) * PI;
	e->cis = (double)cis * ldexp(1.0, -29);
	e->i0 = (double)i0 * ldexp(1.0, -31) * PI;
	e->crc = (double)crc * ldexp(1.0, -5);
	e->omg = (double)omg * ldexp(1.0, -31) * PI;
	e->omgd = (double)omgd * ldexp(1.0, -43) * PI;
	e->idot = (double)idot * ldexp(1.0, -43) * PI;
	e->tgd = (double)tgd * ldexp(1.0, -31);
	e->rx_ms = now_ms;
	e->valid = (e->svh == 0 && e->sqrt_a >= 4000.0 && e->e < 0.05) ? 1 : 0;
	s->eph_count++;
	return 1019;
}

static int decode_rtcm_gps_msm(struct rtk_solver *s, struct rtcm_bits *b,
			       int mtype, int is_base, uint64_t now_ms)
{
	int is_msm7 = (mtype == 1077);
	uint32_t stn_id = getbitu(b, 12);
	uint32_t tow_ms = getbitu(b, 30);
	int mmb = (int)getbitu(b, 1);  /* DF393 multiple message bit (1 = more MSM frames follow) */
	(void)getbitu(b, 3);  /* IODS */
	(void)getbitu(b, 7);  /* reserved */
	(void)getbitu(b, 2);  /* clock steering */
	(void)getbitu(b, 2);  /* external clock */
	(void)getbitu(b, 1);  /* smoothing indicator */
	(void)getbitu(b, 3);  /* smoothing interval */
	uint64_t sat_mask = getbitu64(b, 64);
	uint32_t sig_mask = getbitu(b, 32);

	if (b->err || tow_ms >= 604800000u)
		return -1;

	uint8_t sats[64];
	uint8_t sigs[32];
	int nsat = 0, nsig = 0;

	for (int i = 0; i < 64; i++) {
		if (sat_mask & (1ull << (63 - i)))
			sats[nsat++] = (uint8_t)(i + 1);
	}
	for (int j = 0; j < 32; j++) {
		if (sig_mask & (1u << (31 - j)))
			sigs[nsig++] = (uint8_t)(j + 1);
	}
	if (nsat <= 0 || nsig <= 0 || nsat * nsig > 64)
		return -1;

	uint8_t cell_mask[64];
	int ncell = 0;

	for (int i = 0; i < nsat * nsig; i++) {
		uint32_t cm = getbitu(b, 1);

		cell_mask[i] = (uint8_t)cm;
		if (cm)
			ncell++;
	}
	if (b->err || ncell <= 0 || ncell > 64)
		return -1;

	/* Satellite data */
	uint8_t r_int[64];
	uint16_t r_mod[64];

	for (int i = 0; i < nsat; i++)
		r_int[i] = (uint8_t)getbitu(b, 8);
	if (is_msm7) {
		for (int i = 0; i < nsat; i++)
			(void)getbitu(b, 4); /* extended sat info */
	}
	for (int i = 0; i < nsat; i++)
		r_mod[i] = (uint16_t)getbitu(b, 10);
	if (is_msm7) {
		for (int i = 0; i < nsat; i++)
			(void)getbits(b, 14); /* rough phase range rate */
	}
	if (b->err)
		return -1;

	/* Signal data */
	int32_t fine_pr[64];
	int32_t fine_cp[64];
	uint16_t lock_ind[64];
	uint8_t half_cyc[64];
	float cnr[64];

	if (is_msm7) {
		for (int c = 0; c < ncell; c++)
			fine_pr[c] = getbits(b, 20);
		for (int c = 0; c < ncell; c++)
			fine_cp[c] = getbits(b, 24);
		for (int c = 0; c < ncell; c++)
			lock_ind[c] = (uint16_t)getbitu(b, 10);
		for (int c = 0; c < ncell; c++)
			half_cyc[c] = (uint8_t)getbitu(b, 1);
		for (int c = 0; c < ncell; c++)
			cnr[c] = (float)getbitu(b, 10) * 0.0625f;
		for (int c = 0; c < ncell; c++)
			(void)getbits(b, 15); /* fine phase range rate */
	} else {
		for (int c = 0; c < ncell; c++)
			fine_pr[c] = getbits(b, 15);
		for (int c = 0; c < ncell; c++)
			fine_cp[c] = getbits(b, 22);
		for (int c = 0; c < ncell; c++)
			lock_ind[c] = (uint16_t)getbitu(b, 4);
		for (int c = 0; c < ncell; c++)
			half_cyc[c] = (uint8_t)getbitu(b, 1);
		for (int c = 0; c < ncell; c++)
			cnr[c] = (float)getbitu(b, 6);
	}
	if (b->err)
		return -1;

	struct rtk_epoch_obs *dst = is_base ? &s->base_obs : &s->rover_obs;
	double tow_s = (double)tow_ms * 1e-3;
	int same_epoch = (dst->valid && dst->stn_id == (uint16_t)stn_id &&
			  fabs(dst->tow_s - tow_s) < 1e-4);

	if (!same_epoch) {
		memset(dst, 0, sizeof(*dst));
		dst->valid = 1;
		dst->stn_id = (uint16_t)stn_id;
		dst->tow_s = tow_s;
	}
	dst->mmb = mmb;
	dst->rx_ms = now_ms;

	int cidx = 0;
	const int32_t pr_inval = is_msm7 ? -524288 : -16384;
	const int32_t cp_inval = is_msm7 ? -8388608 : -2097152;
	const double pr_scale = RANGE_MS * (is_msm7 ? ldexp(1.0, -29) : ldexp(1.0, -24));
	const double cp_scale = RANGE_MS * (is_msm7 ? ldexp(1.0, -31) : ldexp(1.0, -29));

	for (int i = 0; i < nsat; i++) {
		double rough_m = (r_int[i] == 255u)
				 ? 0.0
				 : ((double)r_int[i] + (double)r_mod[i] * ldexp(1.0, -10)) * RANGE_MS;

		for (int j = 0; j < nsig; j++) {
			if (!cell_mask[i * nsig + j])
				continue;
			int c = cidx++;
			uint8_t prn = sats[i];
			uint8_t sig_id = sigs[j];

			/* Accept GPS L1 signals (sig_id 2 = L1 C/A, 3 = L1 P, 4 = L1 Z-track) */
			if (prn < 1 || prn > RTK_MAX_PRN || sig_id < 2 || sig_id > 4)
				continue;
			if (r_int[i] == 255u)
				continue;

			/* Prefer L1 C/A (sig_id == 2) if PRN already recorded in this epoch */
			int slot = -1;

			for (int k = 0; k < dst->count; k++) {
				if (dst->obs[k].prn == prn) {
					slot = k;
					break;
				}
			}
			if (slot >= 0 && dst->obs[slot].sig_id == 2 && sig_id != 2)
				continue;
			if (slot < 0) {
				if (dst->count >= RTK_MAX_EPOCH_OBS)
					continue;
				slot = dst->count++;
			}

			struct rtk_sv_obs *o = &dst->obs[slot];

			memset(o, 0, sizeof(*o));
			o->prn = prn;
			o->sig_id = sig_id;
			o->lock_ind = lock_ind[c];
			o->half_cyc = half_cyc[c];
			o->cnr_dbhz = cnr[c];
			if (fine_pr[c] != pr_inval) {
				double pr = rough_m + (double)fine_pr[c] * pr_scale;

				if (isfinite(pr) && pr > 1.5e7 && pr < 3.5e7) {
					o->has_pr = 1;
					o->pr_m = pr;
				}
			}
			if (fine_cp[c] != cp_inval) {
				double cp_m = rough_m + (double)fine_cp[c] * cp_scale;

				if (isfinite(cp_m) && cp_m > 1.5e7 && cp_m < 3.5e7) {
					o->has_cp = 1;
					o->cp_cyc = cp_m / LAMBDA_L1;
				}
			}
		}
	}

	if (dst->count == 0)
		return mtype;

	if (!same_epoch) {
		if (is_base)
			s->base_msm_epochs++;
		else
			s->rover_msm_epochs++;
	}
	return mtype;
}

/* ---- Linear Algebra Primitives (Small Dense SPD Cholesky & Linear Solvers) ---- */

static int cholesky_decomp(double *L, const double *A, int n)
{
	memset(L, 0, (size_t)(n * n) * sizeof(double));
	for (int i = 0; i < n; i++) {
		for (int j = 0; j <= i; j++) {
			double sum = A[i * n + j];

			for (int k = 0; k < j; k++)
				sum -= L[i * n + k] * L[j * n + k];
			if (i == j) {
				if (!isfinite(sum) || sum <= 1e-12)
					return -1;
				L[i * n + j] = sqrt(sum);
			} else {
				L[i * n + j] = sum / L[j * n + j];
				if (!isfinite(L[i * n + j]))
					return -1;
			}
		}
	}
	return 0;
}

static void cholesky_solve_vec(const double *L, int n, const double *b, double *x)
{
	for (int i = 0; i < n; i++) {
		double sum = b[i];

		for (int k = 0; k < i; k++)
			sum -= L[i * n + k] * x[k];
		x[i] = sum / L[i * n + i];
	}
	for (int i = n - 1; i >= 0; i--) {
		double sum = x[i];

		for (int k = i + 1; k < n; k++)
			sum -= L[k * n + i] * x[k];
		x[i] = sum / L[i * n + i];
	}
}

/* Solve A * X = B where A is n x n SPD and B is n x m (row-major). Returns 0 on success. */
static int spd_solve_mat(const double *A, int n, const double *B, double *X, int m)
{
	double L[32 * 32];

	if (n <= 0 || n > 32 || m <= 0)
		return -1;
	if (cholesky_decomp(L, A, n) != 0)
		return -1;

	double col_b[32], col_x[32];

	for (int j = 0; j < m; j++) {
		for (int i = 0; i < n; i++)
			col_b[i] = B[i * m + j];
		cholesky_solve_vec(L, n, col_b, col_x);
		for (int i = 0; i < n; i++) {
			if (!isfinite(col_x[i]))
				return -1;
			X[i * m + j] = col_x[i];
		}
	}
	return 0;
}

/* ---- Exact LAMBDA Integer Ambiguity Resolution (LTDL + Z-Reduction + Bounded SE Search) ---- */

static int ltdl_decomp(const double *Q, int n, double *L, double *D)
{
	double A[RTK_MAX_FILTER_SV * RTK_MAX_FILTER_SV];

	if (n <= 0 || n > RTK_MAX_FILTER_SV)
		return -1;
	memcpy(A, Q, (size_t)(n * n) * sizeof(double));
	memset(L, 0, (size_t)(n * n) * sizeof(double));
	for (int i = 0; i < n; i++)
		L[i * n + i] = 1.0;

	for (int i = n - 1; i >= 0; i--) {
		D[i] = A[i * n + i];
		if (!isfinite(D[i]) || D[i] <= 1e-12)
			return -1;
		double inv_d = 1.0 / D[i];

		for (int j = 0; j < i; j++)
			L[i * n + j] = A[i * n + j] * inv_d;
		for (int j = 0; j < i; j++) {
			double lj = L[i * n + j] * D[i];

			for (int k = 0; k <= j; k++) {
				A[j * n + k] -= lj * L[i * n + k];
				A[k * n + j] = A[j * n + k];
			}
		}
	}
	return 0;
}

static void lambda_gauss(int n, double *L, double *Z, double *Zinv, int i, int j)
{
	double mu = floor(L[i * n + j] + 0.5);

	if (mu == 0.0 || !isfinite(mu))
		return;
	for (int r = i; r < n; r++)
		L[r * n + j] -= mu * L[r * n + i];
	for (int r = 0; r < n; r++)
		Z[r * n + j] -= mu * Z[r * n + i];
	for (int c = 0; c < n; c++)
		Zinv[i * n + c] += mu * Zinv[j * n + c];
}

static void lambda_perm(int n, double *L, double *D, double *Z, double *Zinv, int k, double delta)
{
	double l = L[(k + 1) * n + k];
	double eta = D[k] / delta;
	double lam = D[k + 1] * l / delta;

	D[k] = eta * D[k + 1];
	D[k + 1] = delta;
	L[(k + 1) * n + k] = lam;

	for (int j = 0; j < k; j++) {
		double a0 = L[k * n + j];
		double a1 = L[(k + 1) * n + j];

		L[k * n + j] = a1 - l * a0;
		L[(k + 1) * n + j] = lam * a1 + eta * a0;
	}
	for (int r = k + 2; r < n; r++) {
		double tmp = L[r * n + k];

		L[r * n + k] = L[r * n + (k + 1)];
		L[r * n + (k + 1)] = tmp;
	}
	for (int r = 0; r < n; r++) {
		double tmp = Z[r * n + k];

		Z[r * n + k] = Z[r * n + (k + 1)];
		Z[r * n + (k + 1)] = tmp;
	}
	for (int c = 0; c < n; c++) {
		double tmp = Zinv[k * n + c];

		Zinv[k * n + c] = Zinv[(k + 1) * n + c];
		Zinv[(k + 1) * n + c] = tmp;
	}
}

static void lambda_reduction(int n, double *L, double *D, double *Z, double *Zinv)
{
	int k = n - 2;
	int k1 = n - 2;
	int guard = 0;

	while (k >= 0 && guard++ < 512) {
		if (k <= k1) {
			for (int i = k + 1; i < n; i++)
				lambda_gauss(n, L, Z, Zinv, i, k);
		}
		double l = L[(k + 1) * n + k];
		double delta = D[k] + l * l * D[k + 1];

		if (delta < 0.99 * D[k + 1]) {
			lambda_perm(n, L, D, Z, Zinv, k, delta);
			k1 = k;
			k = n - 2;
		} else {
			k--;
		}
	}
}

static int lambda_search(int n, const double *L, const double *D, const double *zs,
			 double *zn_best, double s_out[2])
{
	double dist[RTK_MAX_FILTER_SV];
	double zb[RTK_MAX_FILTER_SV];
	double z[RTK_MAX_FILTER_SV];
	double step[RTK_MAX_FILTER_SV];
	double cands[2][RTK_MAX_FILTER_SV];

	memset(dist, 0, sizeof(dist));
	memset(zb, 0, sizeof(zb));
	memset(z, 0, sizeof(z));
	memset(step, 0, sizeof(step));
	s_out[0] = DBL_MAX;
	s_out[1] = DBL_MAX;

	int k = n - 1;
	int nc = 0;
	int completed = 0;
	double maxdist = DBL_MAX;

	zb[k] = zs[k];
	z[k] = floor(zb[k] + 0.5);
	double y = z[k] - zb[k];

	step[k] = (y <= 0.0) ? 1.0 : -1.0;

	for (int iter = 0; iter < 10000; iter++) {
		double newdist = dist[k] + y * y / D[k];

		if (newdist < maxdist) {
			if (k != 0) {
				k--;
				dist[k] = newdist;
				double acc = zs[k];

				for (int j = k + 1; j < n; j++)
					acc += L[j * n + k] * (z[j] - zb[j]);
				zb[k] = acc;
				z[k] = floor(zb[k] + 0.5);
				y = z[k] - zb[k];
				step[k] = (y <= 0.0) ? 1.0 : -1.0;
			} else {
				if (nc < 2) {
					if (nc == 0 || newdist >= s_out[0]) {
						memcpy(cands[nc], z, (size_t)n * sizeof(double));
						s_out[nc] = newdist;
					} else {
						memcpy(cands[1], cands[0], (size_t)n * sizeof(double));
						s_out[1] = s_out[0];
						memcpy(cands[0], z, (size_t)n * sizeof(double));
						s_out[0] = newdist;
					}
					nc++;
					if (nc == 2)
						maxdist = s_out[1];
				} else {
					if (newdist < s_out[0]) {
						memcpy(cands[1], cands[0], (size_t)n * sizeof(double));
						s_out[1] = s_out[0];
						memcpy(cands[0], z, (size_t)n * sizeof(double));
						s_out[0] = newdist;
					} else if (newdist < s_out[1]) {
						memcpy(cands[1], z, (size_t)n * sizeof(double));
						s_out[1] = newdist;
					}
					maxdist = s_out[1];
				}
				z[0] += step[0];
				y = z[0] - zb[0];
				step[0] = -step[0] - (step[0] > 0.0 ? 1.0 : -1.0);
			}
		} else {
			if (k == n - 1) {
				completed = 1;
				break;
			}
			k++;
			z[k] += step[k];
			y = z[k] - zb[k];
			step[k] = -step[k] - (step[k] > 0.0 ? 1.0 : -1.0);
		}
	}

	if (!completed || nc < 2)
		return -1;
	memcpy(zn_best, cands[0], (size_t)n * sizeof(double));
	return 0;
}

/* Solve integer least squares min_a (a - a_hat)^T Q^{-1} (a - a_hat) via LAMBDA.
 * Returns 0 on success with a_fix[0..n-1] and ratio = s2 / max(s1, 1e-12). */
static int rtk_lambda_resolve(int n, const double *a_hat, const double *Q,
			      double *a_fix, double *ratio_out)
{
	if (n < 2 || n > RTK_MAX_FILTER_SV)
		return -1;

	double L[RTK_MAX_FILTER_SV * RTK_MAX_FILTER_SV];
	double D[RTK_MAX_FILTER_SV];
	double Z[RTK_MAX_FILTER_SV * RTK_MAX_FILTER_SV];
	double Zinv[RTK_MAX_FILTER_SV * RTK_MAX_FILTER_SV];

	if (ltdl_decomp(Q, n, L, D) != 0)
		return -1;

	memset(Z, 0, sizeof(Z));
	memset(Zinv, 0, sizeof(Zinv));
	for (int i = 0; i < n; i++) {
		Z[i * n + i] = 1.0;
		Zinv[i * n + i] = 1.0;
	}
	lambda_reduction(n, L, D, Z, Zinv);

	/* z_hat = Z^T * a_hat */
	double z_hat[RTK_MAX_FILTER_SV];

	for (int i = 0; i < n; i++) {
		double sum = 0.0;

		for (int j = 0; j < n; j++)
			sum += Z[j * n + i] * a_hat[j];
		if (!isfinite(sum))
			return -1;
		z_hat[i] = sum;
	}

	double z_best[RTK_MAX_FILTER_SV];
	double s[2];

	if (lambda_search(n, L, D, z_hat, z_best, s) != 0)
		return -1;

	/* a_fix = Z^{-T} * z_best = Zinv^T * z_best */
	for (int i = 0; i < n; i++) {
		double sum = 0.0;

		for (int j = 0; j < n; j++)
			sum += Zinv[j * n + i] * z_best[j];
		a_fix[i] = floor(sum + 0.5);
	}

	double denom = (s[0] > 1e-12) ? s[0] : 1e-12;
	double ratio = s[1] / denom;

	if (!isfinite(ratio))
		ratio = 0.0;
	if (ratio > 999.9)
		ratio = 999.9;
	*ratio_out = ratio;
	return 0;
}

/* ---- Matched Satellite Pair Structure ---- */

struct rtk_match {
	uint8_t prn;
	int has_cp;
	double pr_b, pr_r;
	double cp_b, cp_r;
	uint16_t lock_b, lock_r;
	double sat_ecef_r[3];
	double dts_r;
	double sat_ecef_b[3];
	double dts_b;
	double el_rad;
	double az_rad;
	double sig_code;
	double sig_phase;
};

/* ---- Weighted Least-Squares Code DD (DGPS) ---- */

static int solve_dgps_wls(const double base_ecef[3], const struct rtk_match *m, int nm,
			  int pivot, double b_out[3], double *rms_out)
{
	int n_dd = nm - 1;

	if (n_dd < 3)
		return -1;

	double b[3] = { 0.0, 0.0, 0.0 };
	double r_b[RTK_MAX_FILTER_SV];
	int idx_map[RTK_MAX_FILTER_SV];
	int k = 0;

	for (int i = 0; i < nm; i++) {
		double rb = geodist(m[i].sat_ecef_b, base_ecef, NULL);

		if (rb < 0.0)
			return -1;
		r_b[i] = rb - CLIGHT * m[i].dts_b;
		if (i != pivot)
			idx_map[k++] = i;
	}

	/* Exact DD code covariance inverse via Sherman-Morrison:
	 * R = diag(d_i) + c * 1 * 1^T, where d_i = 2*sig_i^2, c = 2*sig_p^2. */
	double inv_d[RTK_MAX_FILTER_SV];
	double sum_inv_d = 0.0;
	double c = 2.0 * m[pivot].sig_code * m[pivot].sig_code;

	for (int i = 0; i < n_dd; i++) {
		double s = m[idx_map[i]].sig_code;

		inv_d[i] = 1.0 / (2.0 * s * s);
		sum_inv_d += inv_d[i];
	}
	double sm_alpha = c / (1.0 + c * sum_inv_d);

	double rms = 0.0;

	for (int it = 0; it < 6; it++) {
		double rcv[3] = { base_ecef[0] + b[0], base_ecef[1] + b[1], base_ecef[2] + b[2] };
		double los_p[3];
		double gd_rp = geodist(m[pivot].sat_ecef_r, rcv, los_p);

		if (gd_rp < 0.0)
			return -1;
		double r_rp = gd_rp - CLIGHT * m[pivot].dts_r;

		double H[RTK_MAX_FILTER_SV][3];
		double v[RTK_MAX_FILTER_SV];
		double sum_v2 = 0.0;

		for (int i = 0; i < n_dd; i++) {
			int si = idx_map[i];
			double los_i[3];
			double gd_ri = geodist(m[si].sat_ecef_r, rcv, los_i);

			if (gd_ri < 0.0)
				return -1;
			double r_ri = gd_ri - CLIGHT * m[si].dts_r;
			double dd_obs = (m[si].pr_r - m[si].pr_b) - (m[pivot].pr_r - m[pivot].pr_b);
			double dd_pred = (r_ri - r_b[si]) - (r_rp - r_b[pivot]);

			v[i] = dd_obs - dd_pred;
			sum_v2 += v[i] * v[i];
			H[i][0] = -(los_i[0] - los_p[0]);
			H[i][1] = -(los_i[1] - los_p[1]);
			H[i][2] = -(los_i[2] - los_p[2]);
		}
		rms = sqrt(sum_v2 / (double)n_dd);

		/* Apply R^{-1} to H and v in O(n_dd) */
		double sum_inv_v = 0.0;
		double sum_inv_h[3] = { 0.0, 0.0, 0.0 };

		for (int i = 0; i < n_dd; i++) {
			sum_inv_v += inv_d[i] * v[i];
			sum_inv_h[0] += inv_d[i] * H[i][0];
			sum_inv_h[1] += inv_d[i] * H[i][1];
			sum_inv_h[2] += inv_d[i] * H[i][2];
		}

		double N[9] = { 0 };
		double g[3] = { 0 };

		for (int i = 0; i < n_dd; i++) {
			double wv = inv_d[i] * (v[i] - sm_alpha * sum_inv_v);
			double wh[3] = {
				inv_d[i] * (H[i][0] - sm_alpha * sum_inv_h[0]),
				inv_d[i] * (H[i][1] - sm_alpha * sum_inv_h[1]),
				inv_d[i] * (H[i][2] - sm_alpha * sum_inv_h[2]),
			};
			for (int r = 0; r < 3; r++) {
				g[r] += H[i][r] * wv;
				for (int col = 0; col < 3; col++)
					N[r * 3 + col] += H[i][r] * wh[col];
			}
		}
		/* Tiny Tikhonov regularization for numerical safety */
		N[0] += 1e-8;
		N[4] += 1e-8;
		N[8] += 1e-8;

		double L3[9], dx[3];

		if (cholesky_decomp(L3, N, 3) != 0)
			return -1;
		cholesky_solve_vec(L3, 3, g, dx);
		if (!isfinite(dx[0]) || !isfinite(dx[1]) || !isfinite(dx[2]))
			return -1;
		b[0] += dx[0];
		b[1] += dx[1];
		b[2] += dx[2];
		if (dx[0] * dx[0] + dx[1] * dx[1] + dx[2] * dx[2] < 1e-8)
			break;
	}

	double bnorm = sqrt(b[0] * b[0] + b[1] * b[1] + b[2] * b[2]);

	if (!isfinite(bnorm) || bnorm > MAX_BASE_M || !isfinite(rms) || rms > 25.0)
		return -1;

	memcpy(b_out, b, sizeof(b));
	if (rms_out)
		*rms_out = rms;
	return 0;
}

/* ---- EKF Float-RTK + LAMBDA Fixed-RTK Epoch Update ---- */

static int kf_find_prn(const struct rtk_solver *s, uint8_t prn)
{
	for (int i = 0; i < s->kf_n_sv; i++) {
		if (s->kf_prns[i] == prn)
			return i;
	}
	return -1;
}

static void kf_save_snap(const struct rtk_solver *s, struct rtk_kf_snap *sn)
{
	sn->valid = 1;
	sn->kf_init = s->kf_init;
	sn->kf_n_sv = s->kf_n_sv;
	memcpy(sn->kf_prns, s->kf_prns, sizeof(sn->kf_prns));
	memcpy(sn->kf_x, s->kf_x, sizeof(sn->kf_x));
	memcpy(sn->kf_P, s->kf_P, sizeof(sn->kf_P));
	sn->kf_last_ms = s->kf_last_ms;
	sn->kf_last_tow = s->kf_last_tow;
	memcpy(sn->prev_valid, s->prev_valid, sizeof(sn->prev_valid));
	memcpy(sn->prev_lock_b, s->prev_lock_b, sizeof(sn->prev_lock_b));
	memcpy(sn->prev_lock_r, s->prev_lock_r, sizeof(sn->prev_lock_r));
	memcpy(sn->prev_tow, s->prev_tow, sizeof(sn->prev_tow));
	memcpy(sn->prev_l_minus_p, s->prev_l_minus_p, sizeof(sn->prev_l_minus_p));
}

static void kf_restore_snap(struct rtk_solver *s, const struct rtk_kf_snap *sn)
{
	s->kf_init = sn->kf_init;
	s->kf_n_sv = sn->kf_n_sv;
	memcpy(s->kf_prns, sn->kf_prns, sizeof(s->kf_prns));
	memcpy(s->kf_x, sn->kf_x, sizeof(s->kf_x));
	memcpy(s->kf_P, sn->kf_P, sizeof(s->kf_P));
	s->kf_last_ms = sn->kf_last_ms;
	s->kf_last_tow = sn->kf_last_tow;
	memcpy(s->prev_valid, sn->prev_valid, sizeof(s->prev_valid));
	memcpy(s->prev_lock_b, sn->prev_lock_b, sizeof(s->prev_lock_b));
	memcpy(s->prev_lock_r, sn->prev_lock_r, sizeof(s->prev_lock_r));
	memcpy(s->prev_tow, sn->prev_tow, sizeof(s->prev_tow));
	memcpy(s->prev_l_minus_p, sn->prev_l_minus_p, sizeof(s->prev_l_minus_p));
}

static void solve_epoch(struct rtk_solver *s, uint64_t now_ms)
{
	if (!s->have_arp || !s->base_obs.valid || !s->rover_obs.valid)
		return;
	if (s->base_obs.mmb || s->rover_obs.mmb)
		return;
	if (now_ms > s->base_obs.rx_ms + RTK_STALE_OBS_MS)
		return;
	if (now_ms > s->arp_rx_ms + RTK_STALE_ARP_MS)
		return;

	double dt_obs = fabs(wrap_gps_dt(s->rover_obs.tow_s - s->base_obs.tow_s));

	if (dt_obs > RTK_EPOCH_TOL_S)
		return;
	int cur_eph_cnt = rtk_solver_eph_count(s);
	int same_pair = (s->have_solved_pair &&
			 fabs(s->rover_obs.tow_s - s->last_solved_rover_tow) < 1e-4 &&
			 fabs(s->base_obs.tow_s - s->last_solved_base_tow) < 1e-4);

	if (same_pair &&
	    s->rover_obs.count == s->last_solved_rover_cnt &&
	    s->base_obs.count == s->last_solved_base_cnt &&
	    cur_eph_cnt == s->last_solved_eph_cnt)
		return;

	/* Match common GPS L1 satellites with valid ephemeris & elevation >= 10 deg */
	struct rtk_match m[RTK_MAX_FILTER_SV];
	int nm = 0;
	int n_phase = 0;

	for (int ir = 0; ir < s->rover_obs.count && nm < RTK_MAX_FILTER_SV; ir++) {
		const struct rtk_sv_obs *ro = &s->rover_obs.obs[ir];

		if (!ro->has_pr || ro->prn < 1 || ro->prn > RTK_MAX_PRN)
			continue;
		const struct rtk_sv_obs *bo = NULL;

		for (int ib = 0; ib < s->base_obs.count; ib++) {
			if (s->base_obs.obs[ib].prn == ro->prn && s->base_obs.obs[ib].has_pr) {
				bo = &s->base_obs.obs[ib];
				break;
			}
		}
		if (!bo)
			continue;
		const struct rtk_gps_eph *ep = &s->eph[ro->prn - 1];
		double sat_ecef_r[3], dts_r = 0.0;
		double sat_ecef_b[3], dts_b = 0.0;

		/* Always evaluate Base & Rover SV positions separately: even at dt_obs == 0,
		 * unsteered TCXO clock offsets (+/-0.5 ms -> +/-150 km) shift transmission time t_tx. */
		if (gps_eph_pos(ep, s->rover_obs.tow_s, ro->pr_m, sat_ecef_r, &dts_r) != 0)
			continue;
		if (gps_eph_pos(ep, s->base_obs.tow_s, bo->pr_m, sat_ecef_b, &dts_b) != 0)
			continue;
		double az = 0.0, el = 0.0;

		rtk_sat_azel(s->base_ecef, sat_ecef_r, &az, &el);
		if (el < EL_MASK_RAD)
			continue;

		struct rtk_match *dst = &m[nm++];

		dst->prn = ro->prn;
		dst->pr_b = bo->pr_m;
		dst->pr_r = ro->pr_m;
		dst->cp_b = bo->cp_cyc;
		dst->cp_r = ro->cp_cyc;
		dst->lock_b = bo->lock_ind;
		dst->lock_r = ro->lock_ind;
		dst->has_cp = (ro->has_cp && bo->has_cp && !ro->half_cyc && !bo->half_cyc) ? 1 : 0;
		memcpy(dst->sat_ecef_r, sat_ecef_r, sizeof(sat_ecef_r));
		dst->dts_r = dts_r;
		memcpy(dst->sat_ecef_b, sat_ecef_b, sizeof(sat_ecef_b));
		dst->dts_b = dts_b;
		dst->el_rad = el;
		dst->az_rad = az;
		double sin_el = fmax(sin(el), 0.17);
		double elev_fac = sqrt(1.0 + 1.0 / (sin_el * sin_el));

		dst->sig_code = SIGMA_CODE * elev_fac;
		dst->sig_phase = SIGMA_PHASE * elev_fac;
		if (dst->has_cp)
			n_phase++;
	}

	s->sol.common_sats = nm;
	s->sol.phase_sats = n_phase;
	s->sol.tow_s = s->rover_obs.tow_s;
	s->sol.age_s = dt_obs;

	if (nm < 4)
		return;

	/* Select highest-elevation pivot satellite (preferring one with carrier phase if n_phase >= 4) */
	int pivot = -1;
	double best_el = -1.0;

	for (int i = 0; i < nm; i++) {
		if (n_phase >= 4 && !m[i].has_cp)
			continue;
		if (m[i].el_rad > best_el) {
			best_el = m[i].el_rad;
			pivot = i;
		}
	}
	if (pivot < 0)
		return;

	/* Step 1: Weighted Least-Squares Code DD (DGPS) */
	double b_dgps[3], rms_code = 0.0;

	if (solve_dgps_wls(s->base_ecef, m, nm, pivot, b_dgps, &rms_code) != 0)
		return;

	/* Latch solved epoch pair only after WLS succeeds (so split MSM or late 1019 never locks out).
	 * On a new epoch pair, snapshot pre-epoch EKF state; on same-pair re-evaluation (e.g., late 1019),
	 * roll back to that pre-epoch prior so duplicate measurements never collapse kf_P covariance! */
	int is_re_eval = (same_pair && s->pre_snap.valid);

	if (is_re_eval)
		kf_restore_snap(s, &s->pre_snap);
	else
		kf_save_snap(s, &s->pre_snap);

	s->have_solved_pair = 1;
	s->last_solved_rover_tow = s->rover_obs.tow_s;
	s->last_solved_base_tow = s->base_obs.tow_s;
	s->last_solved_rover_cnt = s->rover_obs.count;
	s->last_solved_base_cnt = s->base_obs.count;
	s->last_solved_eph_cnt = cur_eph_cnt;

	double b_best[3];

	memcpy(b_best, b_dgps, sizeof(b_best));
	enum rtk_sol_status sol_st = RTK_SOL_DGPS;
	int fix_q = 2;
	double ratio = 0.0;
	double rms_phase = 0.0;
	double pos_std = rms_code;

	/* Step 2: Sequential EKF Float-RTK + LAMBDA Fixed-RTK when >= 4 carrier-phase SVs exist */
	if (n_phase >= 4) {
		/* Gather phase-capable matched satellites with pivot at index 0 */
		struct rtk_match pm[RTK_MAX_FILTER_SV];
		int np = 0;

		pm[np++] = m[pivot];
		for (int i = 0; i < nm; i++) {
			if (i != pivot && m[i].has_cp)
				pm[np++] = m[i];
		}

		/* Detect cycle slips & rebuild compact filter state retaining surviving SV ambiguities */
		double dt_kf = 1.0;
		int time_reset = 0;

		if (!s->kf_init || now_ms > s->kf_last_ms + RTK_STALE_OBS_MS) {
			time_reset = 1;
		} else {
			dt_kf = fabs(wrap_gps_dt(s->rover_obs.tow_s - s->kf_last_tow));
			if (dt_kf < 0.05)
				dt_kf = 0.05;
			if (dt_kf > 10.0)
				time_reset = 1;
		}

		int new_nx = 3 + np;
		double new_x[RTK_MAX_NX];
		double new_P[RTK_MAX_NX * RTK_MAX_NX];

		memset(new_x, 0, sizeof(new_x));
		memset(new_P, 0, sizeof(new_P));

		if (time_reset) {
			memcpy(new_x, b_dgps, 3 * sizeof(double));
			new_P[0 * new_nx + 0] = 9.0;
			new_P[1 * new_nx + 1] = 9.0;
			new_P[2 * new_nx + 2] = 9.0;
		} else {
			/* Copy prior baseline & covariance; inflate position variance if rover moved > 0.8 m */
			double jump2 = (b_dgps[0] - s->kf_x[0]) * (b_dgps[0] - s->kf_x[0]) +
				       (b_dgps[1] - s->kf_x[1]) * (b_dgps[1] - s->kf_x[1]) +
				       (b_dgps[2] - s->kf_x[2]) * (b_dgps[2] - s->kf_x[2]);
			int old_nx = 3 + s->kf_n_sv;

			if (jump2 > 0.64) {
				memcpy(new_x, b_dgps, 3 * sizeof(double));
				new_P[0 * new_nx + 0] = 16.0;
				new_P[1 * new_nx + 1] = 16.0;
				new_P[2 * new_nx + 2] = 16.0;
			} else {
				memcpy(new_x, s->kf_x, 3 * sizeof(double));
				double q_pos = (0.04 * 0.04) * dt_kf;

				for (int r = 0; r < 3; r++) {
					for (int c = 0; c < 3; c++)
						new_P[r * new_nx + c] = s->kf_P[r * old_nx + c];
					new_P[r * new_nx + r] += q_pos;
				}
			}
		}

		int old_idx[RTK_MAX_FILTER_SV];
		int old_nx = 3 + s->kf_n_sv;

		for (int i = 0; i < np; i++) {
			uint8_t prn = pm[i].prn;
			int oi = time_reset ? -1 : kf_find_prn(s, prn);
			double l_minus_p = (pm[i].cp_r - pm[i].cp_b) - (pm[i].pr_r - pm[i].pr_b) / LAMBDA_L1;
			int slip = 0;

			if (oi >= 0 && s->prev_valid[prn - 1]) {
				double dt_sv = fabs(wrap_gps_dt(s->rover_obs.tow_s - s->prev_tow[prn - 1]));

				if (dt_sv > 5.0 ||
				    pm[i].lock_b < s->prev_lock_b[prn - 1] ||
				    pm[i].lock_r < s->prev_lock_r[prn - 1] ||
				    fabs(l_minus_p - s->prev_l_minus_p[prn - 1]) > 8.0) {
					slip = 1;
					s->sol.cycle_slips++;
				}
			}
			if (oi < 0 || slip) {
				old_idx[i] = -1;
				new_x[3 + i] = l_minus_p;
				new_P[(3 + i) * new_nx + (3 + i)] = 60.0 * 60.0;
			} else {
				old_idx[i] = oi;
				new_x[3 + i] = s->kf_x[3 + oi];
				/* Copy pos-amb cross covariance (only when position was retained) */
				if (new_P[0 * new_nx + 0] < 15.0) {
					for (int r = 0; r < 3; r++) {
						double v = s->kf_P[r * old_nx + (3 + oi)];

						new_P[r * new_nx + (3 + i)] = v;
						new_P[(3 + i) * new_nx + r] = v;
					}
				}
			}
		}
		/* Copy surviving amb-amb covariances + tiny process noise */
		for (int i = 0; i < np; i++) {
			if (old_idx[i] < 0)
				continue;
			for (int j = 0; j < np; j++) {
				if (old_idx[j] < 0)
					continue;
				new_P[(3 + i) * new_nx + (3 + j)] =
					s->kf_P[(3 + old_idx[i]) * old_nx + (3 + old_idx[j])];
			}
			new_P[(3 + i) * new_nx + (3 + i)] += 1e-8 * dt_kf;
		}

		/* Build 2*(np-1) measurement update: carrier-phase DD + code DD */
		int n_dd = np - 1;
		int nm_kf = 2 * n_dd; /* <= 30 */
		double H[32 * RTK_MAX_NX];
		double R[32 * 32];
		double v[32];
		double r_b[RTK_MAX_FILTER_SV];
		double rcv[3] = {
			s->base_ecef[0] + new_x[0],
			s->base_ecef[1] + new_x[1],
			s->base_ecef[2] + new_x[2],
		};
		double los_p[3];
		double gd_rp = geodist(pm[0].sat_ecef_r, rcv, los_p);
		double r_rp = gd_rp - CLIGHT * pm[0].dts_r;
		int geom_ok = (gd_rp > 0.0);

		for (int i = 0; i < np && geom_ok; i++) {
			double gd_b = geodist(pm[i].sat_ecef_b, s->base_ecef, NULL);

			if (gd_b < 0.0)
				geom_ok = 0;
			else
				r_b[i] = gd_b - CLIGHT * pm[i].dts_b;
		}

		if (geom_ok && nm_kf <= 32) {
			memset(H, 0, sizeof(H));
			memset(R, 0, sizeof(R));
			double sig_lp2 = 2.0 * pm[0].sig_phase * pm[0].sig_phase;
			double sig_cp2 = 2.0 * pm[0].sig_code * pm[0].sig_code;

			for (int i = 0; i < n_dd; i++) {
				int si = i + 1;
				double los_i[3];
				double gd_ri = geodist(pm[si].sat_ecef_r, rcv, los_i);

				if (gd_ri < 0.0) {
					geom_ok = 0;
					break;
				}
				double r_ri = gd_ri - CLIGHT * pm[si].dts_r;
				double dd_rho = (r_ri - r_b[si]) - (r_rp - r_b[0]);
				double dd_cp_m = ((pm[si].cp_r - pm[si].cp_b) - (pm[0].cp_r - pm[0].cp_b)) * LAMBDA_L1;
				double dd_pr_m = (pm[si].pr_r - pm[si].pr_b) - (pm[0].pr_r - pm[0].pr_b);
				double dd_n_m = (new_x[3 + si] - new_x[3 + 0]) * LAMBDA_L1;

				/* Row i: Carrier-phase DD */
				v[i] = dd_cp_m - (dd_rho + dd_n_m);
				H[i * new_nx + 0] = -(los_i[0] - los_p[0]);
				H[i * new_nx + 1] = -(los_i[1] - los_p[1]);
				H[i * new_nx + 2] = -(los_i[2] - los_p[2]);
				H[i * new_nx + (3 + 0)] = -LAMBDA_L1;
				H[i * new_nx + (3 + si)] = LAMBDA_L1;

				/* Row n_dd + i: Code DD */
				int ci = n_dd + i;

				v[ci] = dd_pr_m - dd_rho;
				H[ci * new_nx + 0] = -(los_i[0] - los_p[0]);
				H[ci * new_nx + 1] = -(los_i[1] - los_p[1]);
				H[ci * new_nx + 2] = -(los_i[2] - los_p[2]);

				/* Exact DD measurement covariance R */
				for (int j = 0; j < n_dd; j++) {
					double rp_ij = sig_lp2 + (i == j ? 2.0 * pm[si].sig_phase * pm[si].sig_phase : 0.0);
					double rc_ij = sig_cp2 + (i == j ? 2.0 * pm[si].sig_code * pm[si].sig_code : 0.0);

					R[i * nm_kf + j] = rp_ij;
					R[ci * nm_kf + (n_dd + j)] = rc_ij;
				}
			}

			/* Reject gross outliers before KF update */
			for (int i = 0; i < nm_kf && geom_ok; i++) {
				if (!isfinite(v[i]) || fabs(v[i]) > 1000.0)
					geom_ok = 0;
			}

			if (geom_ok) {
				/* PHt = P * H^T (new_nx x nm_kf) */
				double PHt[RTK_MAX_NX * 32];
				double S[32 * 32];

				for (int i = 0; i < new_nx; i++) {
					for (int j = 0; j < nm_kf; j++) {
						double sum = 0.0;

						for (int k = 0; k < new_nx; k++)
							sum += new_P[i * new_nx + k] * H[j * new_nx + k];
						PHt[i * nm_kf + j] = sum;
					}
				}
				/* S = H * PHt + R (nm_kf x nm_kf) */
				for (int i = 0; i < nm_kf; i++) {
					for (int j = 0; j < nm_kf; j++) {
						double sum = R[i * nm_kf + j];

						for (int k = 0; k < new_nx; k++)
							sum += H[i * new_nx + k] * PHt[k * nm_kf + j];
						S[i * nm_kf + j] = sum;
					}
				}
				/* Symmetrize S */
				for (int i = 0; i < nm_kf; i++) {
					for (int j = i + 1; j < nm_kf; j++) {
						double avg = 0.5 * (S[i * nm_kf + j] + S[j * nm_kf + i]);

						S[i * nm_kf + j] = avg;
						S[j * nm_kf + i] = avg;
					}
				}

				/* Solve S * K^T = PHt^T -> K (new_nx x nm_kf) */
				double PHt_T[32 * RTK_MAX_NX];
				double KT[32 * RTK_MAX_NX];

				for (int i = 0; i < nm_kf; i++) {
					for (int j = 0; j < new_nx; j++)
						PHt_T[i * new_nx + j] = PHt[j * nm_kf + i];
				}
				if (spd_solve_mat(S, nm_kf, PHt_T, KT, new_nx) == 0) {
					/* State update: x += K * v */
					double upd_x[RTK_MAX_NX];

					for (int i = 0; i < new_nx; i++) {
						double dx = 0.0;

						for (int j = 0; j < nm_kf; j++)
							dx += KT[j * new_nx + i] * v[j];
						upd_x[i] = new_x[i] + dx;
					}
					/* Joseph-form covariance update: P = (I - K*H)*P*(I - K*H)^T + K*R*K^T */
					double IKH[RTK_MAX_NX * RTK_MAX_NX];
					double tmpP[RTK_MAX_NX * RTK_MAX_NX];
					double upd_P[RTK_MAX_NX * RTK_MAX_NX];

					for (int i = 0; i < new_nx; i++) {
						for (int j = 0; j < new_nx; j++) {
							double kh = 0.0;

							for (int k = 0; k < nm_kf; k++)
								kh += KT[k * new_nx + i] * H[k * new_nx + j];
							IKH[i * new_nx + j] = (i == j ? 1.0 : 0.0) - kh;
						}
					}
					for (int i = 0; i < new_nx; i++) {
						for (int j = 0; j < new_nx; j++) {
							double sum = 0.0;

							for (int k = 0; k < new_nx; k++)
								sum += IKH[i * new_nx + k] * new_P[k * new_nx + j];
							tmpP[i * new_nx + j] = sum;
						}
					}
					for (int i = 0; i < new_nx; i++) {
						for (int j = 0; j < new_nx; j++) {
							double sum = 0.0;

							for (int k = 0; k < new_nx; k++)
								sum += tmpP[i * new_nx + k] * IKH[j * new_nx + k];
							upd_P[i * new_nx + j] = sum;
						}
					}
					/* Add K * R * K^T */
					double KR[RTK_MAX_NX * 32];

					for (int i = 0; i < new_nx; i++) {
						for (int j = 0; j < nm_kf; j++) {
							double sum = 0.0;

							for (int k = 0; k < nm_kf; k++)
								sum += KT[k * new_nx + i] * R[k * nm_kf + j];
							KR[i * nm_kf + j] = sum;
						}
					}
					for (int i = 0; i < new_nx; i++) {
						for (int j = 0; j < new_nx; j++) {
							double sum = 0.0;

							for (int k = 0; k < nm_kf; k++)
								sum += KR[i * nm_kf + k] * KT[k * new_nx + j];
							upd_P[i * new_nx + j] += sum;
						}
					}
					/* Symmetrize upd_P */
					int p_ok = 1;

					for (int i = 0; i < new_nx && p_ok; i++) {
						if (!isfinite(upd_x[i]) || !isfinite(upd_P[i * new_nx + i]) ||
						    upd_P[i * new_nx + i] <= 0.0)
							p_ok = 0;
						for (int j = i + 1; j < new_nx; j++) {
							double avg = 0.5 * (upd_P[i * new_nx + j] + upd_P[j * new_nx + i]);

							upd_P[i * new_nx + j] = avg;
							upd_P[j * new_nx + i] = avg;
						}
					}

					if (p_ok) {
						/* Commit EKF state */
						s->kf_init = 1;
						s->kf_n_sv = np;
						for (int i = 0; i < np; i++) {
							s->kf_prns[i] = pm[i].prn;
							int pi = pm[i].prn - 1;

							s->prev_valid[pi] = 1;
							s->prev_lock_b[pi] = pm[i].lock_b;
							s->prev_lock_r[pi] = pm[i].lock_r;
							s->prev_tow[pi] = s->rover_obs.tow_s;
							s->prev_l_minus_p[pi] = (pm[i].cp_r - pm[i].cp_b) -
										(pm[i].pr_r - pm[i].pr_b) / LAMBDA_L1;
						}
						memcpy(s->kf_x, upd_x, (size_t)new_nx * sizeof(double));
						memcpy(s->kf_P, upd_P, (size_t)(new_nx * new_nx) * sizeof(double));
						s->kf_last_ms = now_ms;
						s->kf_last_tow = s->rover_obs.tow_s;

						/* Compute post-fit float phase residual */
						double b_flt_norm = sqrt(upd_x[0] * upd_x[0] +
									 upd_x[1] * upd_x[1] +
									 upd_x[2] * upd_x[2]);
						double rcv_f[3] = {
							s->base_ecef[0] + upd_x[0],
							s->base_ecef[1] + upd_x[1],
							s->base_ecef[2] + upd_x[2],
						};
						double gd_fp = geodist(pm[0].sat_ecef_r, rcv_f, NULL);
						int flt_geom_ok = (gd_fp > 0.0 && isfinite(b_flt_norm) &&
								   b_flt_norm <= MAX_BASE_M);
						double r_fp = gd_fp - CLIGHT * pm[0].dts_r;
						double ph_sum2 = 0.0;

						for (int i = 0; i < n_dd && flt_geom_ok; i++) {
							int si = i + 1;
							double gd_fi = geodist(pm[si].sat_ecef_r, rcv_f, NULL);

							if (gd_fi < 0.0) {
								flt_geom_ok = 0;
								break;
							}
							double r_fi = gd_fi - CLIGHT * pm[si].dts_r;
							double dd_rho = (r_fi - r_b[si]) - (r_fp - r_b[0]);
							double dd_cp_m = ((pm[si].cp_r - pm[si].cp_b) -
									  (pm[0].cp_r - pm[0].cp_b)) * LAMBDA_L1;
							double dd_n_m = (upd_x[3 + si] - upd_x[3 + 0]) * LAMBDA_L1;
							double res = dd_cp_m - (dd_rho + dd_n_m);

							ph_sum2 += res * res;
						}
						rms_phase = flt_geom_ok ? sqrt(ph_sum2 / (double)n_dd) : 999.0;
						double tr_p = upd_P[0 * new_nx + 0] +
							      upd_P[1 * new_nx + 1] +
							      upd_P[2 * new_nx + 2];

						if (flt_geom_ok && isfinite(rms_phase) && rms_phase < 0.25 && tr_p < 4.0) {
							memcpy(b_best, upd_x, 3 * sizeof(double));
							sol_st = RTK_SOL_FLOAT;
							fix_q = 5;
							pos_std = sqrt(tr_p);
						}

						/* Step 3: Form DD float ambiguities & try LAMBDA integer fix */
						if (n_dd >= 4 && tr_p < 2.25) {
							double a_hat[RTK_MAX_FILTER_SV];
							double Q_aa[RTK_MAX_FILTER_SV * RTK_MAX_FILTER_SV];
							double Q_ba[3 * RTK_MAX_FILTER_SV];

							for (int i = 0; i < n_dd; i++) {
								int si = i + 1;

								a_hat[i] = upd_x[3 + si] - upd_x[3 + 0];
								for (int r = 0; r < 3; r++)
									Q_ba[r * n_dd + i] =
										upd_P[r * new_nx + (3 + si)] -
										upd_P[r * new_nx + (3 + 0)];
								for (int j = 0; j < n_dd; j++) {
									int sj = j + 1;

									Q_aa[i * n_dd + j] =
										upd_P[(3 + si) * new_nx + (3 + sj)] -
										upd_P[(3 + si) * new_nx + (3 + 0)] -
										upd_P[(3 + 0) * new_nx + (3 + sj)] +
										upd_P[(3 + 0) * new_nx + (3 + 0)];
								}
							}
							/* Symmetrize Q_aa */
							for (int i = 0; i < n_dd; i++) {
								for (int j = i + 1; j < n_dd; j++) {
									double avg = 0.5 * (Q_aa[i * n_dd + j] +
											    Q_aa[j * n_dd + i]);
									Q_aa[i * n_dd + j] = avg;
									Q_aa[j * n_dd + i] = avg;
								}
							}

							double a_fix[RTK_MAX_FILTER_SV];
							double cand_ratio = 0.0;

							if (rtk_lambda_resolve(n_dd, a_hat, Q_aa, a_fix, &cand_ratio) == 0) {
								ratio = cand_ratio;
								if (cand_ratio >= RTK_RATIO_THRESH) {
									/* b_fix = b_float - Q_ba * Q_aa^{-1} * (a_hat - a_fix) */
									double da[RTK_MAX_FILTER_SV];
									double qinv_da[RTK_MAX_FILTER_SV];

									for (int i = 0; i < n_dd; i++)
										da[i] = a_hat[i] - a_fix[i];
									if (spd_solve_mat(Q_aa, n_dd, da, qinv_da, 1) == 0) {
										double b_fix[3];

										for (int r = 0; r < 3; r++) {
											double corr = 0.0;

											for (int i = 0; i < n_dd; i++)
												corr += Q_ba[r * n_dd + i] * qinv_da[i];
											b_fix[r] = upd_x[r] - corr;
										}
										/* Verify fixed baseline bounds & phase residual */
										double b_fix_norm = sqrt(b_fix[0] * b_fix[0] +
													 b_fix[1] * b_fix[1] +
													 b_fix[2] * b_fix[2]);
										double rcv_x[3] = {
											s->base_ecef[0] + b_fix[0],
											s->base_ecef[1] + b_fix[1],
											s->base_ecef[2] + b_fix[2],
										};
										double gd_xp = geodist(pm[0].sat_ecef_r, rcv_x, NULL);
										int fx_geom_ok = (gd_xp > 0.0 && isfinite(b_fix_norm) &&
												  b_fix_norm <= MAX_BASE_M);
										double r_xp = gd_xp - CLIGHT * pm[0].dts_r;
										double fx_sum2 = 0.0;

										for (int i = 0; i < n_dd && fx_geom_ok; i++) {
											int si = i + 1;
											double gd_xi = geodist(pm[si].sat_ecef_r, rcv_x, NULL);

											if (gd_xi < 0.0) {
												fx_geom_ok = 0;
												break;
											}
											double r_xi = gd_xi - CLIGHT * pm[si].dts_r;
											double dd_rho = (r_xi - r_b[si]) - (r_xp - r_b[0]);
											double dd_cp_m = ((pm[si].cp_r - pm[si].cp_b) -
													  (pm[0].cp_r - pm[0].cp_b)) * LAMBDA_L1;
											double res = dd_cp_m - (dd_rho + a_fix[i] * LAMBDA_L1);

											fx_sum2 += res * res;
										}
										double fx_rms = fx_geom_ok ? sqrt(fx_sum2 / (double)n_dd) : 999.0;

										if (fx_geom_ok && isfinite(fx_rms) && fx_rms < 0.05) {
											memcpy(b_best, b_fix, sizeof(b_fix));
											rms_phase = fx_rms;
											sol_st = RTK_SOL_FIXED;
											fix_q = 4;
											pos_std = fmax(fx_rms, 0.005);
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}

	/* Populate final solution (strictly finite-checked) */
	double rover_ecef[3] = {
		s->base_ecef[0] + b_best[0],
		s->base_ecef[1] + b_best[1],
		s->base_ecef[2] + b_best[2],
	};
	double enu[3];

	rtk_ecef_to_enu(s->base_ecef, b_best, enu);
	double lat = 0.0, lon = 0.0, alt_e = 0.0;

	rtk_ecef_to_lla(rover_ecef, &lat, &lon, &alt_e);
	double blen = sqrt(enu[0] * enu[0] + enu[1] * enu[1] + enu[2] * enu[2]);

	if (!isfinite(lat) || !isfinite(lon) || !isfinite(alt_e) ||
	    !isfinite(enu[0]) || !isfinite(enu[1]) || !isfinite(enu[2]) ||
	    !isfinite(blen) || blen > MAX_BASE_M)
		return;

	s->sol.status = sol_st;
	s->sol.valid = 1;
	s->sol.fix_quality = fix_q;
	s->sol.pivot_prn = m[pivot].prn;
	memcpy(s->sol.rover_ecef, rover_ecef, sizeof(rover_ecef));
	s->sol.lat = lat;
	s->sol.lon = lon;
	s->sol.alt_ellip = alt_e;
	s->sol.alt_msl = s->have_geoid_sep ? (alt_e - s->geoid_sep_m) : alt_e;
	s->sol.de_m = enu[0];
	s->sol.dn_m = enu[1];
	s->sol.du_m = enu[2];
	s->sol.baseline_m = blen;
	s->sol.ratio = isfinite(ratio) ? ratio : 0.0;
	s->sol.rms_code_m = isfinite(rms_code) ? rms_code : 0.0;
	s->sol.rms_phase_m = isfinite(rms_phase) ? rms_phase : 0.0;
	s->sol.pos_std_m = isfinite(pos_std) ? pos_std : 0.0;
	s->sol.solved_ms = now_ms;
	if (is_re_eval) {
		if (s->pre_snap.last_status == RTK_SOL_FIXED && s->sol.epochs_fixed > 0)
			s->sol.epochs_fixed--;
		else if (s->pre_snap.last_status == RTK_SOL_FLOAT && s->sol.epochs_float > 0)
			s->sol.epochs_float--;
		else if (s->pre_snap.last_status == RTK_SOL_DGPS && s->sol.epochs_dgps > 0)
			s->sol.epochs_dgps--;
	} else {
		s->sol.epochs_solved++;
	}
	s->pre_snap.last_status = sol_st;
	if (sol_st == RTK_SOL_FIXED)
		s->sol.epochs_fixed++;
	else if (sol_st == RTK_SOL_FLOAT)
		s->sol.epochs_float++;
	else
		s->sol.epochs_dgps++;
}

/* ---- Public API ---- */

void rtk_solver_init(struct rtk_solver *s)
{
	if (!s)
		return;
	memset(s, 0, sizeof(*s));
	s->sol.status = RTK_SOL_IDLE;
}

void rtk_solver_reset_filter(struct rtk_solver *s)
{
	if (!s)
		return;
	s->kf_init = 0;
	s->kf_n_sv = 0;
	memset(s->kf_prns, 0, sizeof(s->kf_prns));
	memset(s->kf_x, 0, sizeof(s->kf_x));
	memset(s->kf_P, 0, sizeof(s->kf_P));
	memset(s->prev_valid, 0, sizeof(s->prev_valid));
	memset(&s->pre_snap, 0, sizeof(s->pre_snap));
	s->kf_last_ms = 0;
	s->kf_last_tow = 0.0;
}

void rtk_solver_reset_base(struct rtk_solver *s)
{
	if (!s)
		return;
	s->have_arp = 0;
	s->arp_stn_id = 0;
	s->arp_rx_ms = 0;
	memset(s->base_ecef, 0, sizeof(s->base_ecef));
	s->base_lat = s->base_lon = s->base_alt_ellip = 0.0;
	memset(&s->base_obs, 0, sizeof(s->base_obs));
	memset(&s->base_framer, 0, sizeof(s->base_framer));
	s->have_solved_pair = 0;
	rtk_solver_reset_filter(s);
	s->sol.valid = 0;
	s->sol.fix_quality = 0;
	s->sol.have_base_arp = 0;
	s->sol.common_sats = 0;
	s->sol.phase_sats = 0;
	s->sol.ratio = 0.0;
}

int rtk_solver_feed_frame(struct rtk_solver *s, const uint8_t *frame, size_t len,
			  int is_base, uint64_t now_ms)
{
	if (!s || !frame || len < 8 || frame[0] != 0xd3u)
		return -1;
	if ((frame[1] & 0xfcu) != 0)
		return -1;
	size_t plen = ((size_t)(frame[1] & 0x03u) << 8) | frame[2];

	if (len != 3 + plen + 3 || plen < 2)
		return -1;
	uint32_t calc = rtk_crc24q(frame, len - 3);
	uint32_t rx = ((uint32_t)frame[len - 3] << 16) |
		      ((uint32_t)frame[len - 2] << 8) |
		      (uint32_t)frame[len - 1];

	if (calc != rx)
		return -1;

	struct rtcm_bits b;

	bits_init(&b, frame + 3, plen);
	int mtype = (int)getbitu(&b, 12);

	if (b.err)
		return -1;
	if (is_base)
		s->base_frames++;

	switch (mtype) {
	case 1005:
	case 1006:
		return decode_rtcm_1005_1006(s, &b, mtype, is_base, now_ms);
	case 1019:
		return decode_rtcm_1019(s, &b, now_ms);
	case 1074:
	case 1077:
		return decode_rtcm_gps_msm(s, &b, mtype, is_base, now_ms);
	default:
		/* RTCM 10403.3 §3.5.12: DF393 (MMB) spans ALL constellations in an epoch
		 * (e.g. AG3352Q emits GPS 1077 MMB=1 -> GLO 1087 -> GAL 1097 -> BDS 1127 MMB=0).
		 * Any non-GPS MSM1..7 (1081..1137) with matching stn_id proves GPS 107x is complete
		 * for this epoch (whether its own MMB is 0 or 1), so flush dst->mmb immediately. */
		if (mtype >= 1081 && mtype <= 1137 && (mtype % 10) >= 1 && (mtype % 10) <= 7) {
			uint32_t stn_id = getbitu(&b, 12);
			(void)getbitu(&b, 30); /* constellation epoch time */
			(void)getbitu(&b, 1);  /* DF393 MMB */

			if (!b.err) {
				struct rtk_epoch_obs *dst = is_base ? &s->base_obs : &s->rover_obs;

				if (dst->valid && dst->mmb && dst->stn_id == (uint16_t)stn_id) {
					dst->mmb = 0;
					return mtype;
				}
			}
		}
		return 0;
	}
}

static void framer_resync_inplace(struct rtk_rtcm_framer *f, size_t start_idx)
{
	/* Shift buffered bytes left to the next 0xD3 preamble starting at start_idx, zero stack cost. */
	for (size_t k = start_idx; k < f->len; k++) {
		if (f->buf[k] == 0xd3u) {
			size_t rem = f->len - k;

			memmove(f->buf, f->buf + k, rem);
			f->len = rem;
			f->want = 0;
			f->active = 1;
			return;
		}
	}
	f->active = 0;
	f->len = 0;
	f->want = 0;
}

int rtk_solver_feed_base_bytes(struct rtk_solver *s, const uint8_t *data, size_t len,
			       uint64_t now_ms)
{
	if (!s || !data || len == 0)
		return 0;
	struct rtk_rtcm_framer *f = &s->base_framer;
	int decoded = 0;

	for (size_t i = 0; i < len; i++) {
		uint8_t byte = data[i];

		if (!f->active) {
			if (byte == 0xd3u) {
				f->active = 1;
				f->buf[0] = byte;
				f->len = 1;
				f->want = 0;
			}
			continue;
		}

		if (f->len >= sizeof(f->buf)) {
			framer_resync_inplace(f, 1);
			if (!f->active) {
				if (byte == 0xd3u) {
					f->active = 1;
					f->buf[0] = byte;
					f->len = 1;
					f->want = 0;
				}
				continue;
			}
		}
		f->buf[f->len++] = byte;

		/* Iteratively validate headers & CRCs, resyncing in-place on any bad header or bad CRC.
		 * Every continue strictly shrinks f->len, guaranteeing bounded O(len) completion. */
		while (f->active && f->len >= 3) {
			if (f->want == 0) {
				size_t plen = ((size_t)(f->buf[1] & 0x03u) << 8) | f->buf[2];
				size_t want = 3 + plen + 3;

				if ((f->buf[1] & 0xfcu) != 0 || plen < 2 || want > sizeof(f->buf)) {
					framer_resync_inplace(f, 1);
					continue;
				}
				f->want = want;
			}
			if (f->len < f->want)
				break;

			uint32_t calc = rtk_crc24q(f->buf, f->want - 3);
			uint32_t rx = ((uint32_t)f->buf[f->want - 3] << 16) |
				      ((uint32_t)f->buf[f->want - 2] << 8) |
				      (uint32_t)f->buf[f->want - 1];

			if (calc == rx) {
				f->frames++;
				f->bytes += f->want;
				int mt = rtk_solver_feed_frame(s, f->buf, f->want, 1, now_ms);

				if (mt >= 0)
					decoded++;
				if (mt > 0)
					solve_epoch(s, now_ms);
				framer_resync_inplace(f, f->want);
			} else {
				f->bad_crc++;
				framer_resync_inplace(f, 1);
			}
		}
	}
	return decoded;
}

int rtk_solver_feed_rover_frame(struct rtk_solver *s, const uint8_t *frame, size_t len,
				uint64_t now_ms)
{
	if (!s || !frame || len < 8)
		return 0;
	int mt = rtk_solver_feed_frame(s, frame, len, 0, now_ms);

	if (mt > 0) {
		uint64_t prev_solved = s->sol.epochs_solved;

		solve_epoch(s, now_ms);
		return (s->sol.epochs_solved > prev_solved) ? 1 : 0;
	}
	return 0;
}

void rtk_solver_tick(struct rtk_solver *s, int link_connected, int solver_enabled,
		     uint64_t now_ms)
{
	if (!s)
		return;
	if (!solver_enabled) {
		s->sol.status = RTK_SOL_IDLE;
		s->sol.valid = 0;
		s->sol.fix_quality = 0;
		return;
	}
	if (!link_connected) {
		s->sol.status = RTK_SOL_CONNECTING;
		s->sol.valid = 0;
		s->sol.fix_quality = 0;
		return;
	}
	/* Filtered GPS-only NTRIP / str2str relays can strip 1087..1127 without rewriting
	 * GPS 1077's MMB=1 bit; flush any pending MMB=1 epoch after 50 ms so solving never stalls. */
	int flushed = 0;

	if (s->base_obs.valid && s->base_obs.mmb && now_ms >= s->base_obs.rx_ms + 50u) {
		s->base_obs.mmb = 0;
		flushed = 1;
	}
	if (s->rover_obs.valid && s->rover_obs.mmb && now_ms >= s->rover_obs.rx_ms + 50u) {
		s->rover_obs.mmb = 0;
		flushed = 1;
	}
	if (flushed)
		solve_epoch(s, now_ms);

	/* Expire stale solution if base obs or solved epoch is older than RTK_STALE_OBS_MS */
	if (s->sol.valid &&
	    ((s->sol.solved_ms > 0 && now_ms > s->sol.solved_ms + RTK_STALE_OBS_MS) ||
	     (s->base_obs.valid && now_ms > s->base_obs.rx_ms + RTK_STALE_OBS_MS))) {
		s->sol.valid = 0;
		s->sol.fix_quality = 0;
		s->sol.status = RTK_SOL_WAIT_OBS;
		s->sol.common_sats = 0;
		s->sol.phase_sats = 0;
		rtk_solver_reset_filter(s);
	}
	if (!s->sol.valid)
		s->sol.status = RTK_SOL_WAIT_OBS;
}

const char *rtk_status_name(enum rtk_sol_status st)
{
	switch (st) {
	case RTK_SOL_CONNECTING: return "CONNECTING";
	case RTK_SOL_WAIT_OBS:   return "WAIT_OBS";
	case RTK_SOL_DGPS:       return "DGPS";
	case RTK_SOL_FLOAT:      return "FLOAT";
	case RTK_SOL_FIXED:      return "FIXED";
	case RTK_SOL_IDLE:
	default:                 return "IDLE";
	}
}

int rtk_solver_eph_count(const struct rtk_solver *s)
{
	if (!s)
		return 0;
	int n = 0;

	for (int i = 0; i < RTK_MAX_PRN; i++) {
		if (s->eph[i].valid)
			n++;
	}
	return n;
}
