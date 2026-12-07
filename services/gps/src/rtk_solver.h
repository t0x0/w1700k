/* SPDX-License-Identifier: MIT
 * Zero-dependency C11 RTCM3 decoder + L1 Differential / Float-RTK / Fixed-RTK solver
 * for W1700K on-device mesh RTK (services/gps/).
 *
 * Supports:
 *   - RTCM3 1005/1006 (Base Station ARP ECEF XYZ)
 *   - RTCM3 1019 (GPS L1 Broadcast Ephemeris -> Keplerian SV ECEF + clock + Sagnac)
 *   - RTCM3 1074/1077 (GPS L1 MSM4/MSM7 pseudorange, carrier phase, lock time, CNR)
 *   - Weighted Least-Squares Code Double-Difference (DGPS)
 *   - Joseph-form Sequential EKF Float-RTK with cycle-slip & lock-time tracking
 *   - Exact LAMBDA Z-decorrelation + bounded Schnorr-Euchner Integer Ambiguity Resolution
 *     with ratio test -> FIXED (cm-level) / FLOAT / DGPS ENU baseline & WGS-84 position.
 */
#ifndef W1700K_RTK_SOLVER_H
#define W1700K_RTK_SOLVER_H

#include <stddef.h>
#include <stdint.h>

#define RTK_MAX_PRN         32      /* GPS PRN 1..32 */
#define RTK_MAX_EPOCH_OBS   32      /* Max GPS L1 obs per epoch */
#define RTK_MAX_FILTER_SV   16      /* Max active SVs in EKF ambiguity state */
#define RTK_MAX_NX          (3 + RTK_MAX_FILTER_SV)
#define RTK_STALE_OBS_MS    10000u  /* Base obs stale threshold (10 s) */
#define RTK_STALE_ARP_MS    180000u /* Base ARP stale threshold (3 min) */
#define RTK_EPOCH_TOL_S     2.0     /* Max |tow_rover - tow_base| for DD match */
#define RTK_RATIO_THRESH    3.0     /* LAMBDA ratio test threshold for FIXED */

enum rtk_sol_status {
	RTK_SOL_IDLE = 0,       /* Disabled / not solving */
	RTK_SOL_CONNECTING = 1, /* Connecting or waiting for base RTCM3 stream */
	RTK_SOL_WAIT_OBS = 2,   /* Connected, waiting for ARP + ephemeris + common SVs */
	RTK_SOL_DGPS = 3,       /* Code double-difference DGPS (sub-meter, NMEA quality 2) */
	RTK_SOL_FLOAT = 4,      /* Carrier-phase float RTK (decimeter, NMEA quality 5) */
	RTK_SOL_FIXED = 5,      /* Carrier-phase integer-fixed RTK (cm-level, NMEA quality 4) */
};

struct rtk_gps_eph {
	int valid;
	uint8_t prn;            /* 1..32 */
	uint16_t week;
	uint8_t svh;            /* 0 = healthy */
	uint8_t iode;
	uint16_t iodc;
	double toc;             /* clock reference TOW (s) */
	double toe;             /* ephemeris reference TOW (s) */
	double af0, af1, af2;   /* clock polynomial */
	double crs, crc;        /* radius harmonics (m) */
	double cus, cuc;        /* arg-of-lat harmonics (rad) */
	double cis, cic;        /* inclination harmonics (rad) */
	double deln;            /* mean motion difference (rad/s) */
	double m0;              /* mean anomaly (rad) */
	double e;               /* eccentricity */
	double sqrt_a;          /* sqrt(semi-major axis) (m^0.5) */
	double omg0;            /* longitude of ascending node (rad) */
	double i0;              /* inclination (rad) */
	double omg;             /* argument of perigee (rad) */
	double omgd;            /* rate of RAAN (rad/s) */
	double idot;            /* rate of inclination (rad/s) */
	double tgd;             /* group delay (s) */
	uint64_t rx_ms;
};

struct rtk_sv_obs {
	uint8_t prn;            /* 1..32 */
	uint8_t sig_id;         /* RTCM3 GPS signal ID (2 = L1 C/A) */
	uint8_t half_cyc;       /* 1 if half-cycle ambiguity unresolved */
	uint8_t has_pr;
	uint8_t has_cp;
	uint16_t lock_ind;      /* MSM4 (0..15) or MSM7 (0..1023) lock time indicator */
	float cnr_dbhz;         /* C/N0 in dB-Hz */
	double pr_m;            /* L1 pseudorange (m) */
	double cp_cyc;          /* L1 carrier phase (cycles) */
};

struct rtk_epoch_obs {
	int valid;
	int mmb;                /* DF393 Multiple Message Bit (1 = more MSM frames follow) */
	uint16_t stn_id;
	double tow_s;           /* GPS time of week (s) */
	uint64_t rx_ms;
	int count;
	struct rtk_sv_obs obs[RTK_MAX_EPOCH_OBS];
};

struct rtk_rtcm_framer {
	int active;
	uint8_t buf[1040];
	size_t len;
	size_t want;
	uint64_t frames;
	uint64_t bytes;
	uint64_t bad_crc;
};

struct rtk_solution {
	enum rtk_sol_status status;
	int valid;              /* 1 if DGPS, FLOAT, or FIXED */
	int fix_quality;        /* NMEA quality: 0=none, 2=DGPS, 4=RTK fix, 5=RTK float */
	int common_sats;        /* Common base/rover GPS L1 SVs matched */
	int phase_sats;         /* Common SVs with valid carrier phase */
	int pivot_prn;          /* Highest-elevation pivot PRN */
	double tow_s;           /* Matched rover epoch TOW (s) */
	double age_s;           /* |tow_rover - tow_base| (s) */

	/* Solved rover position (WGS-84) */
	double lat;
	double lon;
	double alt_ellip;
	double alt_msl;         /* alt_ellip - geoid_sep when geoid_sep provided */
	double rover_ecef[3];

	/* Base ARP position */
	int have_base_arp;
	double base_ecef[3];
	double base_lat;
	double base_lon;
	double base_alt_ellip;

	/* ENU baseline vector: Rover - Base (meters) */
	double de_m;
	double dn_m;
	double du_m;
	double baseline_m;

	/* Quality metrics */
	double ratio;           /* LAMBDA s2/s1 ambiguity ratio (0 if not evaluated) */
	double rms_code_m;      /* Post-fit DD code RMS residual (m) */
	double rms_phase_m;     /* Post-fit DD phase RMS residual (m) */
	double pos_std_m;       /* 3D position std dev from covariance (m) */
	uint64_t solved_ms;
	uint64_t epochs_solved;
	uint64_t epochs_fixed;
	uint64_t epochs_float;
	uint64_t epochs_dgps;
	uint64_t cycle_slips;
};

struct rtk_kf_snap {
	int valid;
	int kf_init;
	int kf_n_sv;
	uint8_t kf_prns[RTK_MAX_FILTER_SV];
	double kf_x[RTK_MAX_NX];
	double kf_P[RTK_MAX_NX * RTK_MAX_NX];
	uint64_t kf_last_ms;
	double kf_last_tow;
	uint8_t prev_valid[RTK_MAX_PRN];
	uint16_t prev_lock_b[RTK_MAX_PRN];
	uint16_t prev_lock_r[RTK_MAX_PRN];
	double prev_tow[RTK_MAX_PRN];
	double prev_l_minus_p[RTK_MAX_PRN];
	enum rtk_sol_status last_status;
};

struct rtk_solver {
	/* Base station ARP (from RTCM3 1005/1006) */
	int have_arp;
	uint16_t arp_stn_id;
	double base_ecef[3];
	double base_lat;
	double base_lon;
	double base_alt_ellip;
	uint64_t arp_rx_ms;

	/* Broadcast GPS ephemerides (PRN 1..32 -> index prn-1) */
	struct rtk_gps_eph eph[RTK_MAX_PRN];

	/* Latest decoded Base & Rover GPS L1 epochs */
	struct rtk_epoch_obs base_obs;
	struct rtk_epoch_obs rover_obs;
	int have_solved_pair;
	double last_solved_rover_tow;
	double last_solved_base_tow;
	int last_solved_rover_cnt;
	int last_solved_base_cnt;
	int last_solved_eph_cnt;
	uint64_t base_frames;
	uint64_t base_msm_epochs;
	uint64_t rover_msm_epochs;
	uint64_t eph_count;

	/* Stream framer for Base TCP stream (may carry mixed NMEA + RTCM3) */
	struct rtk_rtcm_framer base_framer;

	/* EKF state: x[0..2] = baseline ECEF (Rover - Base, m);
	 *            x[3..3+n_sv-1] = single-difference L1 ambiguities (cycles). */
	int kf_init;
	int kf_n_sv;
	uint8_t kf_prns[RTK_MAX_FILTER_SV];
	double kf_x[RTK_MAX_NX];
	double kf_P[RTK_MAX_NX * RTK_MAX_NX];
	uint64_t kf_last_ms;
	double kf_last_tow;

	/* Per-PRN lock time & code-phase tracking for cycle-slip detection */
	uint8_t prev_valid[RTK_MAX_PRN];
	uint16_t prev_lock_b[RTK_MAX_PRN];
	uint16_t prev_lock_r[RTK_MAX_PRN];
	double prev_tow[RTK_MAX_PRN];
	double prev_l_minus_p[RTK_MAX_PRN];

	/* Pre-epoch EKF snapshot so same-epoch re-evaluation (late 1019) never double-counts covariance */
	struct rtk_kf_snap pre_snap;

	/* Optional geoid separation (m) from rover NMEA GGA for alt_msl */
	double geoid_sep_m;
	int have_geoid_sep;

	/* Latest solution */
	struct rtk_solution sol;
};

/* Lifecycle */
void rtk_solver_init(struct rtk_solver *s);
void rtk_solver_reset_filter(struct rtk_solver *s);
void rtk_solver_reset_base(struct rtk_solver *s);

/* Geodetic helpers (also unit-tested directly) */
void rtk_lla_to_ecef(double lat_deg, double lon_deg, double alt_ellip, double ecef[3]);
void rtk_ecef_to_lla(const double ecef[3], double *lat_deg, double *lon_deg, double *alt_ellip);
void rtk_ecef_to_enu(const double ref_ecef[3], const double d_ecef[3], double enu[3]);
double rtk_sat_azel(const double rcv_ecef[3], const double sat_ecef[3],
		    double *az_rad, double *el_rad);

/* RTCM3 CRC-24Q helper */
uint32_t rtk_crc24q(const uint8_t *buf, size_t len);

/* Decode a single CRC-validated RTCM3 frame (starting with 0xD3, including 3-byte CRC).
 * is_base = 1 for Base stream, 0 for Rover stream.
 * Returns message type (>0) if decoded, 0 if ignored/unsupported, -1 on error. */
int rtk_solver_feed_frame(struct rtk_solver *s, const uint8_t *frame, size_t len,
			  int is_base, uint64_t now_ms);

/* Feed raw bytes from the Base TCP stream (handles mixed NMEA + RTCM3 framing & CRC-24Q).
 * Returns count of valid RTCM3 frames decoded. */
int rtk_solver_feed_base_bytes(struct rtk_solver *s, const uint8_t *data, size_t len,
			       uint64_t now_ms);

/* Feed a CRC-validated Rover RTCM3 frame (from local parser.c on_rtcm callback) and
 * attempt to solve a new DGPS / Float-RTK / Fixed-RTK epoch if base data is fresh.
 * Returns 1 if a new valid solution was produced, 0 otherwise. */
int rtk_solver_feed_rover_frame(struct rtk_solver *s, const uint8_t *frame, size_t len,
				uint64_t now_ms);

/* Check staleness (e.g., called periodically from poll loop) */
void rtk_solver_tick(struct rtk_solver *s, int link_connected, int solver_enabled,
		     uint64_t now_ms);

/* Human-readable status string: "IDLE", "CONNECTING", "WAIT_OBS", "DGPS", "FLOAT", "FIXED" */
const char *rtk_status_name(enum rtk_sol_status st);

/* Count valid cached GPS ephemerides */
int rtk_solver_eph_count(const struct rtk_solver *s);

#endif /* W1700K_RTK_SOLVER_H */
