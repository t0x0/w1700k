// SPDX-License-Identifier: MIT
/* Passive Digital & Analog FPV RF Airspace Link Classifier (fpv_links.h, T2-16).
 *
 * Passively classifies wideband FPV links on Band 1 (5.15-5.95 GHz) and Band 0
 * (2.40-2.484 GHz) from spectral shape, channel grid, frame cadence / duty cycle,
 * time-domain PAPR, and 1.4 MHz FHSS C2 uplink pairing — honestly marking encrypted
 * digital video links as encrypted:true while tracking RF airspace telemetry and
 * optional dual-RX AoA (via services/common/src/aoa.c).
 */
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fpv_links.h"

#define FPV_SPEC_N_MAX      256
#define FPV_C2_WINDOW_US    2000000.0	/* 2.0 s sliding window for 1.4 MHz FHSS C2 hops */
#define FPV_DID_WINDOW_US   5000000.0	/* 5.0 s correlation window after decoded DroneID */
#define FPV_MERGE_TOL_HZ    6500000.0	/* ±6.5 MHz center match for same link */
#define FPV_TIMELINE_STEP_US 150000.0	/* 150 ms min interval between rolling timeline samples once >= 8 */
#define FPV_FULL_SCALE_PWR  (8192.0 * 8192.0)

/* Standard 5.8 GHz FPV channels (Raceband R1-R8, FatShark F1-F8, Boscam A/B/E, Lowband L1-L8). */
static const double raceband_mhz[] = {
	5658.0, 5695.0, 5732.0, 5769.0, 5806.0, 5843.0, 5880.0, 5917.0
};
static const double fatshark_mhz[] = {
	5740.0, 5760.0, 5780.0, 5800.0, 5820.0, 5840.0, 5860.0, 5880.0
};
static const double lowband_mhz[] = {
	5362.0, 5399.0, 5436.0, 5473.0, 5510.0, 5547.0, 5584.0, 5621.0
};
static const double boscam_mhz[] = {
	5645.0, 5665.0, 5685.0, 5705.0, 5725.0, 5733.0, 5745.0, 5752.0,
	5765.0, 5771.0, 5785.0, 5790.0, 5805.0, 5809.0, 5825.0, 5828.0,
	5845.0, 5847.0, 5865.0, 5866.0, 5885.0, 5905.0, 5925.0, 5945.0
};
static const double fpv_2g4_mhz[] = {
	2370.0, 2390.0, 2410.0, 2414.0, 2430.0, 2432.0, 2450.0, 2468.0, 2470.0, 2490.0
};

/* ---- local bounded string builder (never uses `+= snprintf`) ---------------------------------- */

struct fpv_sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

static void sb_init(struct fpv_sb *sb, char *buf, size_t cap)
{
	sb->buf = buf;
	sb->cap = cap;
	sb->len = 0;
	sb->truncated = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void sb_puts(struct fpv_sb *sb, const char *s)
{
	if (!s || sb->cap == 0)
		return;
	while (*s) {
		if (sb->len + 1 >= sb->cap) {
			sb->truncated = 1;
			break;
		}
		sb->buf[sb->len++] = *s++;
	}
	sb->buf[sb->len] = '\0';
}

static void sb_printf(struct fpv_sb *sb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void sb_printf(struct fpv_sb *sb, const char *fmt, ...)
{
	va_list ap;

	if (sb->cap == 0 || sb->len + 1 >= sb->cap) {
		sb->truncated = 1;
		return;
	}
	va_start(ap, fmt);
	int r = vsnprintf(sb->buf + sb->len, sb->cap - sb->len, fmt, ap);
	va_end(ap);
	if (r < 0) {
		sb->truncated = 1;
		return;
	}
	if ((size_t)r >= sb->cap - sb->len) {
		sb->len = sb->cap - 1;
		sb->buf[sb->len] = '\0';
		sb->truncated = 1;
	} else {
		sb->len += (size_t)r;
	}
}

static double finite_d(double v)
{
	return isfinite(v) ? v : 0.0;
}

/* ---- internal structures ---------------------------------------------------------------------- */

struct fpv_c2_hop {
	double t_us;
	double freq_mhz;
	float rssi_db;
};

struct fpv_c2_band {
	struct fpv_c2_hop hops[FPV_C2_HIST_MAX];
	int head;
	int count;
	double last_t_us;
	double last_freq_mhz;
	uint64_t total_hops;
	/* Sliding 1.0 s narrowband burst-rate estimator (suppresses Band-0 BLE/BT saturation). */
	double rate_win_start_us;
	uint32_t rate_win_cnt;
	double rate_hz;
	double last_nb_t_us;
	double last_nb_freq_mhz;
};

struct fpv_link_slot {
	int used;
	int confirmed;
	uint32_t id;
	int band;			/* 0 = 2.4 GHz, 1 = 5.8 GHz */
	enum fpv_family family;
	enum fpv_direction dir;
	double freq_hz;
	double bw_10db_ema_hz;
	double bw_3db_ema_hz;
	double bw_jitter_ema_hz;
	int bw_mhz;			/* Quantized 10 | 20 | 27 | 40 */
	int bw_prev_mhz;
	int bw_cand_mhz;
	int bw_cand_streak;
	int bw_changes;
	float flat_ema;
	float p2m_ema_db;
	float papr_ema_db;
	int papr_count;
	float rssi_ema_db;
	float snr_ema_db;
	double first_t_us;
	double last_t_us;
	uint64_t first_ns;
	uint64_t last_ns;
	double active_dur_us;
	double duty_pct;
	uint32_t obs_count;
	uint32_t cont_obs;
	int c2_paired;
	double c2_freq_mhz;
	uint32_t c2_hops;
	int confidence;
	/* Bounded rolling RSSI timeline (<= 32 points). */
	float rssi_hist[FPV_TIMELINE_MAX];
	int rssi_hist_len;
	double last_hist_t_us;
	/* Dual-RX AoA smoother (services/common/src/aoa.c). */
	struct aoa_smoother aoa_sm;
	struct aoa_estimate aoa_est;
};

struct fpv_links {
	pthread_mutex_t lock;
	double expire_us;
	uint32_t next_id;
	struct fpv_link_slot slots[FPV_LINKS_MAX];
	struct fpv_c2_band c2[2];
	double last_droneid_t_us[2];
	struct aoa_cal aoa_cal;
	uint64_t spectra;
	uint64_t obs_total;
	uint64_t c2_hops_total;
	uint64_t rejected_clutter;
};

/* ---- helpers ---------------------------------------------------------------------------------- */

const char *fpv_family_name(enum fpv_family f)
{
	switch (f) {
	case FPV_FAMILY_DJI_O3_O4:      return "dji_o3_o4";
	case FPV_FAMILY_WALKSNAIL:      return "walksnail";
	case FPV_FAMILY_HDZERO:         return "hdzero";
	case FPV_FAMILY_ANALOG:         return "analog_fpv";
	case FPV_FAMILY_UNKNOWN_DIGITAL:return "unknown_digital";
	default:                        return "unknown";
	}
}

const char *fpv_family_label(enum fpv_family f)
{
	switch (f) {
	case FPV_FAMILY_DJI_O3_O4:      return "DJI OcuSync O3/O4";
	case FPV_FAMILY_WALKSNAIL:      return "Walksnail Avatar";
	case FPV_FAMILY_HDZERO:         return "HDZero";
	case FPV_FAMILY_ANALOG:         return "Analog FPV";
	case FPV_FAMILY_UNKNOWN_DIGITAL:return "Digital FPV";
	default:                        return "Unknown";
	}
}

const char *fpv_dir_name(enum fpv_direction d)
{
	switch (d) {
	case FPV_DIR_UPLINK:  return "uplink";
	case FPV_DIR_DUPLEX:  return "duplex";
	default:              return "downlink";
	}
}

static int family_is_encrypted(enum fpv_family f)
{
	return f == FPV_FAMILY_DJI_O3_O4 ||
	       f == FPV_FAMILY_WALKSNAIL ||
	       f == FPV_FAMILY_UNKNOWN_DIGITAL;
}

static int band_from_hz(double freq_hz)
{
	if (freq_hz >= 2365e6 && freq_hz <= 2515e6)
		return 0;
	if (freq_hz >= 5145e6 && freq_hz <= 5955e6)
		return 1;
	return -1;
}

static int near_table_mhz(double mhz, const double *tab, size_t n, double tol_mhz)
{
	for (size_t i = 0; i < n; i++) {
		if (fabs(mhz - tab[i]) <= tol_mhz)
			return 1;
	}
	return 0;
}

static int is_raceband_or_fatshark(double mhz, double tol_mhz)
{
	return near_table_mhz(mhz, raceband_mhz, sizeof(raceband_mhz) / sizeof(raceband_mhz[0]), tol_mhz) ||
	       near_table_mhz(mhz, fatshark_mhz, sizeof(fatshark_mhz) / sizeof(fatshark_mhz[0]), tol_mhz);
}

static int is_hdzero_channel(double mhz, double tol_mhz)
{
	return is_raceband_or_fatshark(mhz, tol_mhz) ||
	       near_table_mhz(mhz, lowband_mhz, sizeof(lowband_mhz) / sizeof(lowband_mhz[0]), tol_mhz);
}

static int is_analog_channel(int band, double mhz, double tol_mhz)
{
	if (band == 0)
		return near_table_mhz(mhz, fpv_2g4_mhz, sizeof(fpv_2g4_mhz) / sizeof(fpv_2g4_mhz[0]), tol_mhz);
	return is_hdzero_channel(mhz, tol_mhz) ||
	       near_table_mhz(mhz, boscam_mhz, sizeof(boscam_mhz) / sizeof(boscam_mhz[0]), tol_mhz);
}

static int is_wifi_2g4_channel(double mhz)
{
	for (int ch = 1; ch <= 13; ch++) {
		double c = 2407.0 + 5.0 * (double)ch;

		if (fabs(mhz - c) <= 2.5)
			return 1;
	}
	return 0;
}

static int is_ble_adv_2g4(double mhz)
{
	return fabs(mhz - 2402.0) <= 1.5 ||
	       fabs(mhz - 2426.0) <= 1.5 ||
	       fabs(mhz - 2480.0) <= 1.5;
}

static int is_wifi_5g_channel(double mhz)
{
	/* Standard 20 MHz 5 GHz Wi-Fi centers (36..64, 100..144, 149..165). */
	static const double wifi5[] = {
		5180.0, 5200.0, 5220.0, 5240.0, 5260.0, 5280.0, 5300.0, 5320.0,
		5500.0, 5520.0, 5540.0, 5560.0, 5580.0, 5600.0, 5620.0, 5640.0,
		5660.0, 5680.0, 5700.0, 5720.0, 5745.0, 5765.0, 5785.0, 5805.0, 5825.0
	};

	return near_table_mhz(mhz, wifi5, sizeof(wifi5) / sizeof(wifi5[0]), 2.0);
}

static int quantize_bw_mhz(double bw_hz, int is_hdzero)
{
	double mhz = bw_hz * 1e-6;

	if (is_hdzero)
		return mhz >= 23.5 ? 27 : 20;
	if (mhz >= 31.0)
		return 40;
	if (mhz >= 14.5)
		return 20;
	return 10;
}

/* Track deduplicated narrowband hop rate per band to detect ambient 2.4 GHz BLE/BT saturation. */
static void c2_note_nb_rate(struct fpv_c2_band *cb, double t_us, double freq_mhz)
{
	/* Deduplicate consecutive spectra of the same narrowband burst (same +/-1.2 MHz within 2 ms). */
	if (cb->last_nb_t_us > 0.0 && t_us >= cb->last_nb_t_us &&
	    t_us - cb->last_nb_t_us <= 2000.0 && fabs(freq_mhz - cb->last_nb_freq_mhz) <= 1.2) {
		return;
	}
	cb->last_nb_t_us = t_us;
	cb->last_nb_freq_mhz = freq_mhz;

	if (cb->rate_win_start_us <= 0.0 || t_us < cb->rate_win_start_us ||
	    (t_us - cb->rate_win_start_us) > 3000000.0) {
		cb->rate_win_start_us = t_us;
		cb->rate_win_cnt = 1;
		cb->rate_hz = 0.0;
		return;
	}
	cb->rate_win_cnt++;
	double dt = t_us - cb->rate_win_start_us;

	if (dt >= 1000000.0) {
		double inst = (double)cb->rate_win_cnt / (dt * 1e-6);

		cb->rate_hz = cb->rate_hz > 0.0 ? (cb->rate_hz * 0.5 + inst * 0.5) : inst;
		cb->rate_win_start_us = t_us;
		cb->rate_win_cnt = 0;
	} else if (dt >= 250000.0) {
		double inst = (double)cb->rate_win_cnt / (dt * 1e-6);

		if (inst > cb->rate_hz)
			cb->rate_hz = inst;
	}
}

/* Count recent C2 hops & distinct 1-MHz bins in band within FPV_C2_WINDOW_US. */
static int c2_band_active(const struct fpv_c2_band *cb, int band, double now_us,
			  uint32_t *out_hops, double *out_freq_mhz)
{
	/* On Band 0 (2.4 GHz), >220 narrowband hops/s indicates ambient BLE/BT saturation,
	 * not a dedicated 50-100 Hz DJI OcuSync 1.4 MHz FHSS C2 uplink. */
	if (band == 0 && cb->rate_hz > 220.0 &&
	    now_us >= cb->last_nb_t_us && (now_us - cb->last_nb_t_us) <= FPV_C2_WINDOW_US) {
		if (out_hops)
			*out_hops = 0;
		if (out_freq_mhz)
			*out_freq_mhz = 0.0;
		return 0;
	}

	int bins[FPV_C2_HIST_MAX];
	int n_bins = 0;
	uint32_t recent = 0;
	double last_f = 0.0;
	double first_t = 1e30;
	double last_t = -1.0;
	double rssi_sum = 0.0;

	for (int i = 0; i < cb->count; i++) {
		const struct fpv_c2_hop *h = &cb->hops[i];

		if (now_us >= h->t_us && now_us - h->t_us > FPV_C2_WINDOW_US)
			continue;
		recent++;
		rssi_sum += (double)h->rssi_db;
		if (h->t_us < first_t)
			first_t = h->t_us;
		if (h->t_us >= last_t) {
			last_t = h->t_us;
			last_f = h->freq_mhz;
		}
		int b = (int)llround(h->freq_mhz);
		int seen = 0;

		for (int j = 0; j < n_bins; j++) {
			if (abs(bins[j] - b) <= 1) {
				seen = 1;
				break;
			}
		}
		if (!seen && n_bins < FPV_C2_HIST_MAX)
			bins[n_bins++] = b;
	}
	if (out_hops)
		*out_hops = recent;
	if (out_freq_mhz)
		*out_freq_mhz = last_f;

	if (band == 0) {
		if (recent < 6 || n_bins < 4)
			return 0;
		/* Immediate instantaneous-rate saturation guard (zero startup race before 250 ms). */
		double span_s = last_t > first_t ? (last_t - first_t) * 1e-6 : 0.0;

		if (span_s < 0.005 || ((double)(recent - 1) / span_s) > 220.0)
			return 0;
		/* Single RC controller FHSS hops exhibit consistent RSSI (<= 8 dB MAD). */
		double mean_rssi = rssi_sum / (double)recent;
		double mad_sum = 0.0;

		for (int i = 0; i < cb->count; i++) {
			const struct fpv_c2_hop *h = &cb->hops[i];

			if (now_us >= h->t_us && now_us - h->t_us > FPV_C2_WINDOW_US)
				continue;
			mad_sum += fabs((double)h->rssi_db - mean_rssi);
		}
		if (mad_sum / (double)recent > 8.0)
			return 0;
		return 1;
	}

	/* Band 1 (5.8 GHz): require >= 4 hops across >= 3 distinct frequencies. */
	return recent >= 4 && n_bins >= 3;
}

static void c2_band_record(struct fpv_c2_band *cb, double t_us, double freq_mhz, float rssi_db)
{
	cb->hops[cb->head] = (struct fpv_c2_hop){
		.t_us = t_us,
		.freq_mhz = freq_mhz,
		.rssi_db = rssi_db,
	};
	cb->head = (cb->head + 1) % FPV_C2_HIST_MAX;
	if (cb->count < FPV_C2_HIST_MAX)
		cb->count++;
	cb->last_t_us = t_us;
	cb->last_freq_mhz = freq_mhz;
	cb->total_hops++;
}

static void record_rssi_timeline(struct fpv_link_slot *s, double t_us, float rssi_db)
{
	if (s->rssi_hist_len >= 8 && t_us >= s->last_hist_t_us &&
	    t_us - s->last_hist_t_us < FPV_TIMELINE_STEP_US) {
		/* Refresh latest point in place until step elapses. */
		s->rssi_hist[s->rssi_hist_len - 1] = rssi_db;
		return;
	}
	if (s->rssi_hist_len < FPV_TIMELINE_MAX) {
		s->rssi_hist[s->rssi_hist_len++] = rssi_db;
	} else {
		memmove(&s->rssi_hist[0], &s->rssi_hist[1],
			(FPV_TIMELINE_MAX - 1) * sizeof(s->rssi_hist[0]));
		s->rssi_hist[FPV_TIMELINE_MAX - 1] = rssi_db;
	}
	s->last_hist_t_us = t_us;
}

/* Classify a candidate slot and evaluate strict confirmation gate. */
static int classify_slot_locked(struct fpv_links *fl, struct fpv_link_slot *s, double now_us)
{
	int was_confirmed = s->confirmed;
	enum fpv_family prev_fam = s->family;
	int prev_bw = s->bw_mhz;
	enum fpv_direction prev_dir = s->dir;

	double mhz = s->freq_hz * 1e-6;
	double bw10_mhz = s->bw_10db_ema_hz * 1e-6;
	double bw3_mhz = s->bw_3db_ema_hz * 1e-6;
	double span_us = s->last_t_us - s->first_t_us;

	if (span_us < s->active_dur_us)
		span_us = s->active_dur_us;
	double duty = span_us > 1.0 ? (100.0 * s->active_dur_us / span_us) : 0.0;

	if (duty > 100.0)
		duty = 100.0;
	if (duty < 0.0)
		duty = 0.0;
	s->duty_pct = duty;

	/* Require multi-observation sustained evidence (zero FPs on single DroneID beacons / random noise). */
	if (s->obs_count < 5 || span_us < 3000.0 || s->snr_ema_db < 5.0f) {
		s->confirmed = 0;
		return 0;
	}
	/* Reject erratic bandwidth noise unless an intentional 10/20/40 adaptation happened. */
	if (s->bw_jitter_ema_hz > 0.42 * s->bw_10db_ema_hz && s->bw_changes == 0) {
		s->confirmed = 0;
		fl->rejected_clutter++;
		return 0;
	}

	uint32_t c2_hops = 0;
	double c2_freq = 0.0;
	int has_c2 = c2_band_active(&fl->c2[s->band], s->band, now_us, &c2_hops, &c2_freq);
	int has_did = fl->last_droneid_t_us[s->band] > 0.0 &&
		      now_us >= fl->last_droneid_t_us[s->band] &&
		      (now_us - fl->last_droneid_t_us[s->band]) <= FPV_DID_WINDOW_US;
	double cont_frac = s->obs_count > 0 ? (double)s->cont_obs / (double)s->obs_count : 0.0;
	int is_continuous = (duty >= 72.0) || (cont_frac >= 0.65 && duty >= 55.0);
	int low_papr = (s->papr_count >= 2 && s->papr_ema_db <= 6.2f);
	int high_papr = (s->papr_count >= 2 && s->papr_ema_db >= 6.8f);
	int flat_top = (s->flat_ema >= 0.56f && s->p2m_ema_db <= 5.5f);
	int narrow_fm_core = (bw3_mhz <= 6.2 && bw10_mhz <= 18.0) ||
			     (s->p2m_ema_db >= 5.5f && s->flat_ema < 0.54f);

	enum fpv_family fam = FPV_FAMILY_NONE;
	enum fpv_direction dir = FPV_DIR_DOWNLINK;
	int conf = 0;

	/* 1. Analog FPV: continuous FM carrier with narrow peaked core (low flatness / high crest). */
	if (narrow_fm_core && duty >= 55.0 && bw10_mhz >= 3.8 && bw10_mhz <= 18.0 &&
	    (!high_papr) &&
	    (is_analog_channel(s->band, mhz, 5.5) || (s->p2m_ema_db >= 6.5f && duty >= 75.0))) {
		fam = FPV_FAMILY_ANALOG;
		dir = FPV_DIR_DOWNLINK;
		conf = 68;
		if (is_analog_channel(s->band, mhz, 3.5))
			conf += 14;
		if (s->p2m_ema_db >= 6.0f)
			conf += 8;
		if (low_papr)
			conf += 6;
		if (s->obs_count >= 12)
			conf += 4;
	}
	/* 2. HDZero: Band 1 continuous wideband unencrypted low-PAPR carrier (~18-20 or ~27 MHz). */
	else if (s->band == 1 && is_continuous && !narrow_fm_core &&
		 bw10_mhz >= 15.5 && bw10_mhz <= 31.0 && bw3_mhz >= 9.0 && s->flat_ema >= 0.45f &&
		 is_hdzero_channel(mhz, 5.0) && !has_c2 &&
		 (low_papr || bw10_mhz >= 23.5)) {
		fam = FPV_FAMILY_HDZERO;
		dir = FPV_DIR_DOWNLINK;
		conf = 70;
		if (low_papr)
			conf += 14;
		if (bw10_mhz >= 23.5 && bw10_mhz <= 30.5)
			conf += 10;
		if (is_hdzero_channel(mhz, 2.5))
			conf += 6;
		if (s->obs_count >= 12)
			conf += 4;
	}
	/* 3. DJI OcuSync O3 / O4: 10/20/40 MHz flat-top OFDM (+ 1.4 MHz C2 pairing or 40 MHz or DroneID). */
	else if (flat_top && bw10_mhz >= 7.5 && bw10_mhz <= 46.0 &&
		 ((s->band == 0 &&
		   ((has_did && duty >= 12.0) ||
		    (!is_wifi_2g4_channel(mhz) && duty >= 45.0 &&
		     (bw10_mhz >= 31.0 || has_c2 || duty >= 55.0)) ||
		    (is_wifi_2g4_channel(mhz) && has_c2 && duty >= 50.0 &&
		     span_us >= 1500000.0 && s->obs_count >= 40))) ||
		  (s->band == 1 &&
		   ((has_did && duty >= 12.0) ||
		    (has_c2 && duty >= 18.0) ||
		    (bw10_mhz >= 31.0 && duty >= (is_wifi_5g_channel(mhz) ? 45.0 : 25.0)))))) {
		fam = FPV_FAMILY_DJI_O3_O4;
		dir = has_c2 ? FPV_DIR_DUPLEX : FPV_DIR_DOWNLINK;
		conf = 70;
		if (has_c2)
			conf += 18;
		if (bw10_mhz >= 31.0)
			conf += 10;
		if (has_did)
			conf += 10;
		if (high_papr)
			conf += 5;
		if (s->obs_count >= 12)
			conf += 4;
	}
	/* 4. Walksnail Avatar: Band 1 10/20 MHz flat-top OFDM on standard 5.8G Raceband/FatShark channels. */
	else if (s->band == 1 && flat_top && bw10_mhz >= 7.5 && bw10_mhz <= 23.5 &&
		 duty >= 20.0 && !has_c2 && is_raceband_or_fatshark(mhz, 3.5) &&
		 (!low_papr || duty < 75.0)) {
		/* Avoid classifying sparse 5 GHz Wi-Fi beacons on 5805/5765 as Walksnail. */
		if (is_wifi_5g_channel(mhz) && duty < 35.0) {
			fam = FPV_FAMILY_NONE;
		} else {
			fam = FPV_FAMILY_WALKSNAIL;
			dir = FPV_DIR_DOWNLINK;
			conf = 68;
			if (is_raceband_or_fatshark(mhz, 2.0))
				conf += 12;
			if (high_papr)
				conf += 8;
			if (duty >= 30.0 && duty <= 88.0)
				conf += 6;
			if (s->obs_count >= 12)
				conf += 4;
		}
	}
	/* 5. Unknown Digital FPV: sustained high-duty wideband flat-top OFDM in 5.8 GHz non-Wi-Fi airspace. */
	else if (s->band == 1 && flat_top && bw10_mhz >= 8.0 && bw10_mhz <= 23.5 &&
		 duty >= 38.0 && !is_wifi_5g_channel(mhz)) {
		fam = FPV_FAMILY_UNKNOWN_DIGITAL;
		dir = FPV_DIR_DOWNLINK;
		conf = 58;
		if (s->obs_count >= 12)
			conf += 8;
		if (high_papr)
			conf += 6;
	}

	if (fam == FPV_FAMILY_NONE) {
		s->confirmed = 0;
		return 0;
	}

	if (conf > 99)
		conf = 99;
	if (conf < 50)
		conf = 50;

	int qbw = quantize_bw_mhz(s->bw_10db_ema_hz, fam == FPV_FAMILY_HDZERO);

	if (s->bw_mhz == 0 || !was_confirmed) {
		s->bw_mhz = qbw;
		s->bw_prev_mhz = qbw;
		s->bw_cand_mhz = qbw;
		s->bw_cand_streak = 0;
	} else if (qbw != s->bw_mhz) {
		if (qbw == s->bw_cand_mhz) {
			s->bw_cand_streak++;
		} else {
			s->bw_cand_mhz = qbw;
			s->bw_cand_streak = 1;
		}
		if (s->bw_cand_streak >= 5) {
			s->bw_prev_mhz = s->bw_mhz;
			s->bw_mhz = qbw;
			s->bw_changes++;
			s->bw_cand_streak = 0;
		}
	} else {
		s->bw_cand_mhz = qbw;
		s->bw_cand_streak = 0;
	}

	s->family = fam;
	s->dir = dir;
	s->confidence = conf;
	s->c2_paired = (fam == FPV_FAMILY_DJI_O3_O4 && has_c2) ? 1 : 0;
	if (s->c2_paired) {
		s->c2_freq_mhz = c2_freq;
		s->c2_hops = c2_hops;
	}
	s->confirmed = 1;

	return (!was_confirmed || prev_fam != s->family || prev_bw != s->bw_mhz || prev_dir != s->dir);
}

/* ---- public API ------------------------------------------------------------------------------- */

struct fpv_links *fpv_links_new(double expire_ms)
{
	struct fpv_links *fl = calloc(1, sizeof(*fl));

	if (!fl)
		return NULL;
	pthread_mutex_init(&fl->lock, NULL);
	fl->expire_us = (expire_ms > 0.0 ? expire_ms : 15000.0) * 1000.0;
	fl->next_id = 1;
	/* Read-only calibration load from tmpfs/etc (zero NAND writes). */
	aoa_cal_load(&fl->aoa_cal, AOA_RUN_CAL_PATH, AOA_ETC_CAL_PATH);
	return fl;
}

void fpv_links_free(struct fpv_links *fl)
{
	if (!fl)
		return;
	pthread_mutex_destroy(&fl->lock);
	free(fl);
}

void fpv_links_clear(struct fpv_links *fl)
{
	if (!fl)
		return;
	pthread_mutex_lock(&fl->lock);
	memset(fl->slots, 0, sizeof(fl->slots));
	memset(fl->c2, 0, sizeof(fl->c2));
	fl->last_droneid_t_us[0] = 0.0;
	fl->last_droneid_t_us[1] = 0.0;
	fl->next_id = 1;
	pthread_mutex_unlock(&fl->lock);
}

void fpv_links_set_aoa_cal(struct fpv_links *fl, const struct aoa_cal *cal)
{
	if (!fl || !cal)
		return;
	pthread_mutex_lock(&fl->lock);
	fl->aoa_cal = *cal;
	for (int i = 0; i < FPV_LINKS_MAX; i++) {
		struct fpv_link_slot *s = &fl->slots[i];

		if (s->used && s->aoa_sm.initialized) {
			int band = aoa_band_from_freq_hz(s->freq_hz);

			if (band >= 0)
				aoa_smoother_estimate(&s->aoa_sm, &fl->aoa_cal, band, s->freq_hz, &s->aoa_est);
		}
	}
	pthread_mutex_unlock(&fl->lock);
}

void fpv_links_note_droneid(struct fpv_links *fl, double freq_hz, double t_us)
{
	if (!fl)
		return;
	int band = band_from_hz(freq_hz);

	if (band < 0)
		return;
	pthread_mutex_lock(&fl->lock);
	if (t_us > fl->last_droneid_t_us[band])
		fl->last_droneid_t_us[band] = t_us;
	pthread_mutex_unlock(&fl->lock);
}

static int feed_obs_locked(struct fpv_links *fl, const struct fpv_obs *obs)
{
	int band = band_from_hz(obs->center_hz);

	if (band < 0 || !isfinite(obs->center_hz) || !isfinite(obs->bw_10db_hz) ||
	    !isfinite(obs->snr_db) || !isfinite(obs->rssi_db) || obs->dur_us <= 0.0)
		return 0;

	fl->obs_total++;

	/* Narrowband 1.4 MHz FHSS C2 uplink observation (0.8..3.6 MHz -10 dB BW w/ Blackman-Harris). */
	if (obs->bw_10db_hz >= 0.8e6 && obs->bw_10db_hz <= 3.6e6) {
		if (obs->snr_db >= 6.0f && obs->dur_us >= 150.0 && obs->dur_us <= 3500.0) {
			double mhz = obs->center_hz * 1e-6;
			struct fpv_c2_band *cb = &fl->c2[band];

			c2_note_nb_rate(cb, obs->t_us, mhz);
			/* On Band 0 (2.4 GHz), ignore BLE advertising channels (2402/2426/2480 MHz),
			 * non-1.4 MHz widths outside [1.0, 2.8] MHz, and BLE-saturated clutter (>220/s). */
			if (band == 0 && (is_ble_adv_2g4(mhz) || obs->bw_10db_hz < 1.0e6 ||
					  obs->bw_10db_hz > 2.8e6 || cb->rate_hz > 220.0)) {
				fl->rejected_clutter++;
				return 0;
			}
			/* Deduplicate consecutive spectra of the same narrowband burst. */
			if (cb->last_t_us > 0.0 && obs->t_us >= cb->last_t_us &&
			    obs->t_us - cb->last_t_us <= 2000.0 &&
			    fabs(mhz - cb->last_freq_mhz) <= 1.2) {
				return 0;
			}
			c2_band_record(cb, obs->t_us, mhz, obs->rssi_db);
			fl->c2_hops_total++;
			/* Re-evaluate wideband slots in this band so newly active C2 pairs immediately. */
			int changed = 0;

			for (int i = 0; i < FPV_LINKS_MAX; i++) {
				if (fl->slots[i].used && fl->slots[i].band == band)
					changed |= classify_slot_locked(fl, &fl->slots[i], obs->t_us);
			}
			return changed;
		}
		fl->rejected_clutter++;
		return 0;
	}

	/* Wideband / Analog FPV carrier gate (3.8..48.0 MHz, SNR >= 5 dB). */
	if (obs->bw_10db_hz < 3.8e6 || obs->bw_10db_hz > 48.0e6 || obs->snr_db < 5.0f) {
		fl->rejected_clutter++;
		return 0;
	}

	/* Find matching slot in same band within ±FPV_MERGE_TOL_HZ, or allocate/recycle oldest unconfirmed. */
	struct fpv_link_slot *best = NULL;
	double best_dist = FPV_MERGE_TOL_HZ;
	int free_idx = -1;
	int stale_idx = -1;
	double oldest_t = 1e30;

	for (int i = 0; i < FPV_LINKS_MAX; i++) {
		struct fpv_link_slot *s = &fl->slots[i];

		if (!s->used) {
			if (free_idx < 0)
				free_idx = i;
			continue;
		}
		if (s->band == band) {
			double dist = fabs(obs->center_hz - s->freq_hz);

			if (dist < best_dist) {
				best_dist = dist;
				best = s;
			}
		}
		if (!s->confirmed && s->last_t_us < oldest_t) {
			oldest_t = s->last_t_us;
			stale_idx = i;
		}
	}

	if (!best) {
		int idx = free_idx >= 0 ? free_idx : stale_idx;

		if (idx < 0) {
			/* All slots confirmed: recycle oldest confirmed slot. */
			for (int i = 0; i < FPV_LINKS_MAX; i++) {
				if (fl->slots[i].last_t_us < oldest_t) {
					oldest_t = fl->slots[i].last_t_us;
					idx = i;
				}
			}
		}
		if (idx < 0)
			return 0;
		best = &fl->slots[idx];
		memset(best, 0, sizeof(*best));
		best->used = 1;
		best->id = fl->next_id++;
		best->band = band;
		best->freq_hz = obs->center_hz;
		best->bw_10db_ema_hz = obs->bw_10db_hz;
		best->bw_3db_ema_hz = obs->bw_3db_hz > 0.0 ? obs->bw_3db_hz : obs->bw_10db_hz * 0.7;
		best->flat_ema = obs->flat_frac;
		best->p2m_ema_db = obs->peak_to_mean_db;
		best->rssi_ema_db = obs->rssi_db;
		best->snr_ema_db = obs->snr_db;
		best->first_t_us = obs->t_us;
		best->last_t_us = obs->t_us;
		best->first_ns = obs->time_ns;
		best->last_ns = obs->time_ns;
		best->active_dur_us = obs->dur_us;
		best->obs_count = 1;
		best->cont_obs = obs->continuous ? 1u : 0u;
		if (obs->papr_db > 0.0f && isfinite(obs->papr_db)) {
			best->papr_ema_db = obs->papr_db;
			best->papr_count = 1;
		}
		aoa_smoother_init(&best->aoa_sm, 0.25f);
		record_rssi_timeline(best, obs->t_us, obs->rssi_db);
		return 0;
	}

	/* Update existing slot EMAs. */
	const double a = best->obs_count < 8 ? 0.30 : 0.18;
	double dt_us = obs->t_us >= best->last_t_us ? (obs->t_us - best->last_t_us) : 0.0;
	double bw3 = obs->bw_3db_hz > 0.0 ? obs->bw_3db_hz : obs->bw_10db_hz * 0.7;
	double bw_diff = fabs(obs->bw_10db_hz - best->bw_10db_ema_hz);

	/* Track smooth center & BW adaptation (faster BW response when jumping 10<->20<->40 MHz). */
	double bw_alpha = (bw_diff > 6.0e6) ? 0.45 : a;

	best->freq_hz += (obs->center_hz - best->freq_hz) * 0.15;
	best->bw_jitter_ema_hz += (bw_diff - best->bw_jitter_ema_hz) * 0.20;
	best->bw_10db_ema_hz += (obs->bw_10db_hz - best->bw_10db_ema_hz) * bw_alpha;
	best->bw_3db_ema_hz += (bw3 - best->bw_3db_ema_hz) * bw_alpha;
	best->flat_ema += (obs->flat_frac - best->flat_ema) * (float)a;
	best->p2m_ema_db += (obs->peak_to_mean_db - best->p2m_ema_db) * (float)a;
	best->rssi_ema_db += (obs->rssi_db - best->rssi_ema_db) * 0.25f;
	best->snr_ema_db += (obs->snr_db - best->snr_ema_db) * 0.25f;
	if (obs->papr_db > 0.0f && isfinite(obs->papr_db)) {
		if (best->papr_count == 0)
			best->papr_ema_db = obs->papr_db;
		else
			best->papr_ema_db += (obs->papr_db - best->papr_ema_db) * 0.25f;
		best->papr_count++;
	}

	double add_dur = obs->dur_us;

	if (dt_us > 0.0 && add_dur > dt_us)
		add_dur = dt_us;
	best->active_dur_us += add_dur;
	if (obs->t_us > best->last_t_us)
		best->last_t_us = obs->t_us;
	if (obs->time_ns > best->last_ns)
		best->last_ns = obs->time_ns;
	best->obs_count++;
	if (obs->continuous || (dt_us > 0.0 && dt_us <= obs->dur_us * 1.55))
		best->cont_obs++;

	record_rssi_timeline(best, obs->t_us, best->rssi_ema_db);
	return classify_slot_locked(fl, best, obs->t_us);
}

int fpv_links_feed_obs(struct fpv_links *fl, const struct fpv_obs *obs)
{
	if (!fl || !obs)
		return 0;
	pthread_mutex_lock(&fl->lock);
	int changed = feed_obs_locked(fl, obs);
	pthread_mutex_unlock(&fl->lock);
	return changed;
}

/* Simple insertion sort for <= 256 floats (tiny stack, O(n) on small strided sample). */
static float percentile_floor(const float *p, int n)
{
	float s[64];
	int lo = n / 16;
	int hi = n - lo;
	int span = hi - lo;
	int step = span > 64 ? (span / 64) : 1;
	int cnt = 0;

	if (step < 1)
		step = 1;
	for (int b = lo; b < hi && cnt < 64; b += step) {
		float v = p[b];
		int j = cnt++;

		for (; j > 0 && s[j - 1] > v; j--)
			s[j] = s[j - 1];
		s[j] = v;
	}
	if (cnt == 0)
		return 1e-6f;
	/* 20th percentile of passband bins: unaffected even when a 40 MHz carrier takes 25% of 160 MHz. */
	float q20 = s[cnt / 5];

	return q20 > 1e-6f ? q20 : 1e-6f;
}

int fpv_links_feed_spectrum(struct fpv_links *fl, const float *p, int n,
			    double lo_hz, double fs_hz, double t_us, uint64_t time_ns,
			    double step_us, float scale, float papr_db,
			    int have_cal, float cal_db, int have_noise, float noise_dbm,
			    float less_db, float top_floor)
{
	if (!fl || !p || n < 32 || n > FPV_SPEC_N_MAX || fs_hz <= 0.0 || step_us <= 0.0)
		return 0;

	float sm[FPV_SPEC_N_MAX];

	sm[0] = p[0];
	sm[n - 1] = p[n - 1];
	for (int b = 1; b < n - 1; b++)
		sm[b] = (p[b - 1] + p[b] + p[b + 1]) * (1.0f / 3.0f);

	float q20 = percentile_floor(sm, n);
	/* 20th percentile of 3-bin smoothed spectrum: ~0.51*mean (1-look) to ~0.82*mean (8-look);
	 * scaling by 1.65 gives a robust noise floor estimate across both regimes. */
	float fl_bin = q20 * 1.65f;
	float thr = fl_bin * 4.0f;	/* +6.0 dB above noise floor */
	double bin_hz = fs_hz / (double)n;
	int half = n >> 1;
	uint8_t act[FPV_SPEC_N_MAX];

	memset(act, 0, (size_t)n);
	double total_excess = 0.0;
	float band_peak = 0.0f;

	for (int b = 1; b < n - 1; b++) {
		if (sm[b] > band_peak)
			band_peak = sm[b];
		if (sm[b] > thr) {
			act[b] = 1;
			total_excess += (double)(sm[b] - fl_bin > 0.0f ? sm[b] - fl_bin : 0.0f);
		}
	}
	/* Reject TX adjacent-channel PA/IMD sidelobes > 22 dB below the strongest in-band peak. */
	float spur_floor = band_peak * 0.0063f;
	/* Bridge up to 2-bin dips (OFDM DC null or frequency-selective notch). */
	for (int b = 2; b < n - 3; b++) {
		if (!act[b] && act[b - 1] && (act[b + 1] || act[b + 2]))
			act[b] = 1;
	}

	struct fpv_obs obs_list[12];
	int n_obs = 0;

	for (int b = 1; b < n - 1 && n_obs < 12; ) {
		if (!act[b]) {
			b++;
			continue;
		}
		int start = b;

		while (b < n - 1 && act[b])
			b++;
		int end = b - 1;

		/* Skip DC LO spike (1-bin spur right at n/2). */
		if (end - start == 0 && abs(start - half) <= 1)
			continue;

		float peak_p = 0.0f;
		double psum = 0.0, wbin = 0.0, excess = 0.0;

		/* For narrow clusters (<= 7 bins, e.g. 1.4 MHz DJI C2 uplink), measure -10 dB width on
		 * unblurred p[] so 3-bin smoothing does not inflate a 1.4 MHz burst past 2.4 MHz. */
		int is_narrow = (end - start + 1 <= 7);
		const float *mp = is_narrow ? p : sm;

		for (int k = start; k <= end; k++) {
			float pk = mp[k];

			if (pk > peak_p)
				peak_p = pk;
			psum += (double)pk;
			wbin += (double)pk * (double)(k - half);
			if (pk > fl_bin)
				excess += (double)(pk - fl_bin);
		}
		if (peak_p <= fl_bin * 3.16f || peak_p < spur_floor)	/* require >= +5 dB SNR and above -22 dBc sidelobe floor */
			continue;

		/* Trim -10 dB outer skirts (relative to peak_p). */
		int lo10 = start, hi10 = end;
		float thr10 = peak_p * 0.10f;

		while (lo10 < hi10 && mp[lo10] < thr10)
			lo10++;
		while (hi10 > lo10 && mp[hi10] < thr10)
			hi10--;

		/* Measure -3 dB core width (peak_p * 0.50) and -6 dB flatness fraction (peak_p * 0.25). */
		float thr3 = peak_p * 0.50f;
		float thr6 = peak_p * 0.25f;
		int bins10 = hi10 - lo10 + 1;
		int bins6 = 0, bins3 = 0;
		double core_sum = 0.0;

		for (int k = lo10; k <= hi10; k++) {
			core_sum += (double)mp[k];
			if (mp[k] >= thr6)
				bins6++;
			if (mp[k] >= thr3)
				bins3++;
		}
		double mean_core = core_sum / (double)(bins10 > 0 ? bins10 : 1);
		float p2m_db = (mean_core > 1e-12) ? (float)(10.0 * log10((double)peak_p / mean_core)) : 0.0f;
		float flat_frac = bins10 > 0 ? (float)bins6 / (float)bins10 : 0.0f;

		double bw10_hz = (double)bins10 * bin_hz;
		double bw3_hz = (double)bins3 * bin_hz;
		double center_bin = 0.5 * (double)(lo10 + hi10) - (double)half;

		if (psum > 0.0 && bins10 <= 5)
			center_bin = wbin / psum;
		double center_hz = lo_hz + center_bin * bin_hz;

		/* Compute cluster SNR and RSSI (dBm if calibrated/noise-ref, else dBFS). */
		double floor_sum = (double)fl_bin * (double)bins10;
		float snr_db = (floor_sum > 1e-12) ? (float)(10.0 * log10(core_sum / floor_sum)) : 0.0f;
		double scaled_pwr = core_sum * (double)scale;
		double scaled_fl = floor_sum * (double)scale;
		float rssi_dbfs = scaled_pwr > 1e-12
				      ? (float)(10.0 * log10(scaled_pwr / FPV_FULL_SCALE_PWR))
				      : -120.0f;
		float rssi_db = rssi_dbfs;

		if (have_cal && less_db >= 0.0f) {
			rssi_db = rssi_dbfs + cal_db + less_db;
		} else if (have_noise && scaled_fl > 0.0) {
			double own = scaled_fl;

			if (less_db > 0.0f && top_floor > 0.0f) {
				double ref = (double)top_floor * (double)bins10 * pow(10.0, -(double)less_db / 10.0);

				if (ref < own)
					own = ref;
			}
			rssi_db = noise_dbm + (float)(10.0 * log10(scaled_pwr / (own + 1e-20) + 1e-20));
		}

		/* Only attribute whole-band time-domain PAPR to this cluster if it dominates excess power (>= 65%). */
		float cluster_papr = (papr_db > 0.0f && total_excess > 0.0 && excess >= 0.65 * total_excess)
					 ? papr_db
					 : -1.0f;

		obs_list[n_obs++] = (struct fpv_obs){
			.center_hz = center_hz,
			.bw_10db_hz = bw10_hz,
			.bw_3db_hz = bw3_hz,
			.rssi_db = rssi_db,
			.snr_db = snr_db,
			.flat_frac = flat_frac,
			.peak_to_mean_db = p2m_db,
			.papr_db = cluster_papr,
			.dur_us = step_us,
			.t_us = t_us,
			.time_ns = time_ns,
			.continuous = 0,
		};
	}

	int changed = 0;

	pthread_mutex_lock(&fl->lock);
	fl->spectra++;
	for (int i = 0; i < n_obs; i++)
		changed |= feed_obs_locked(fl, &obs_list[i]);
	pthread_mutex_unlock(&fl->lock);
	return changed;
}

int fpv_links_feed_aoa_phase(struct fpv_links *fl, double freq_mhz,
			     float raw_phase_rad, float coherence)
{
	if (!fl || !isfinite(freq_mhz) || !isfinite(raw_phase_rad) || !isfinite(coherence))
		return -1;
	double freq_hz = freq_mhz * 1e6;
	int band = aoa_band_from_freq_hz(freq_hz);

	if (band < 0)
		return -1;

	pthread_mutex_lock(&fl->lock);
	struct fpv_link_slot *best = NULL;
	double best_dist = FPV_MERGE_TOL_HZ;

	for (int i = 0; i < FPV_LINKS_MAX; i++) {
		struct fpv_link_slot *s = &fl->slots[i];

		if (!s->used)
			continue;
		double d = fabs(s->freq_hz - freq_hz);

		if (d < best_dist) {
			best_dist = d;
			best = s;
		}
	}
	int rc = -1;

	if (best) {
		aoa_smoother_update(&best->aoa_sm, raw_phase_rad, coherence);
		rc = aoa_smoother_estimate(&best->aoa_sm, &fl->aoa_cal, band, best->freq_hz, &best->aoa_est);
	}
	pthread_mutex_unlock(&fl->lock);
	return rc;
}

int fpv_links_feed_aoa_iq(struct fpv_links *fl, double freq_mhz,
			  const float _Complex *x0, const float _Complex *x1, size_t n)
{
	if (!fl || !x0 || !x1 || n == 0)
		return -1;
	double freq_hz = freq_mhz * 1e6;
	int band = aoa_band_from_freq_hz(freq_hz);
	struct aoa_cal cal;
	struct aoa_estimate est;

	if (band < 0)
		return -1;
	pthread_mutex_lock(&fl->lock);
	cal = fl->aoa_cal;
	pthread_mutex_unlock(&fl->lock);
	if (aoa_estimate_iq(x0, x1, n, &cal, band, freq_hz, &est) != 0 || !est.valid)
		return -1;
	return fpv_links_feed_aoa_phase(fl, freq_mhz, est.raw_phase_rad, est.coherence);
}

void fpv_links_expire(struct fpv_links *fl, double now_us)
{
	if (!fl)
		return;
	pthread_mutex_lock(&fl->lock);
	for (int i = 0; i < FPV_LINKS_MAX; i++) {
		struct fpv_link_slot *s = &fl->slots[i];

		if (s->used && now_us >= s->last_t_us && (now_us - s->last_t_us) > fl->expire_us)
			s->used = 0;
	}
	pthread_mutex_unlock(&fl->lock);
}

static void collect_stats_locked(const struct fpv_links *fl, struct fpv_links_stats *out)
{
	memset(out, 0, sizeof(*out));
	out->spectra = fl->spectra;
	out->obs_total = fl->obs_total;
	out->c2_hops_total = fl->c2_hops_total;
	out->rejected_clutter = fl->rejected_clutter;
	for (int i = 0; i < FPV_LINKS_MAX; i++) {
		const struct fpv_link_slot *s = &fl->slots[i];

		if (!s->used || !s->confirmed)
			continue;
		out->active_links++;
		if (s->family == FPV_FAMILY_ANALOG)
			out->analog_links++;
		else
			out->digital_links++;
		if (s->c2_paired)
			out->c2_paired++;
	}
}

int fpv_links_active_count(struct fpv_links *fl)
{
	struct fpv_links_stats st;

	if (!fl)
		return 0;
	pthread_mutex_lock(&fl->lock);
	collect_stats_locked(fl, &st);
	pthread_mutex_unlock(&fl->lock);
	return st.active_links;
}

void fpv_links_get_stats(struct fpv_links *fl, struct fpv_links_stats *out)
{
	if (!out)
		return;
	if (!fl) {
		memset(out, 0, sizeof(*out));
		return;
	}
	pthread_mutex_lock(&fl->lock);
	collect_stats_locked(fl, out);
	pthread_mutex_unlock(&fl->lock);
}

static size_t format_links_json(struct fpv_links *fl, char *dst, size_t cap, int sse_wrap)
{
	if (!dst || cap == 0)
		return 0;
	if (!fl) {
		struct fpv_sb sb;

		sb_init(&sb, dst, cap);
		sb_puts(&sb, sse_wrap
			     ? "{\"event\":\"rf_links\",\"links\":[],\"stats\":{},\"truncated\":false}"
			     : "{\"links\":[],\"stats\":{},\"truncated\":false}\n");
		return sb.len;
	}

	struct fpv_links_stats st;
	struct fpv_sb sb;
	char tail[320];
	struct fpv_sb tsb;

	pthread_mutex_lock(&fl->lock);
	collect_stats_locked(fl, &st);

	sb_init(&tsb, tail, sizeof(tail));
	sb_printf(&tsb,
		  "],\"stats\":{\"spectra\":%llu,\"obs_total\":%llu,\"c2_hops_total\":%llu,"
		  "\"active_links\":%d,\"digital_links\":%d,\"analog_links\":%d,"
		  "\"c2_paired\":%d,\"rejected_clutter\":%llu},\"truncated\":",
		  (unsigned long long)st.spectra, (unsigned long long)st.obs_total,
		  (unsigned long long)st.c2_hops_total, st.active_links, st.digital_links,
		  st.analog_links, st.c2_paired, (unsigned long long)st.rejected_clutter);

	/* Worst-case suffix length: tail + "false}\n" + NUL. */
	size_t tail_reserve = tsb.len + 10;
	const char *prefix = sse_wrap ? "{\"event\":\"rf_links\",\"links\":[" : "{\"links\":[";

	if (cap <= strlen(prefix) + tail_reserve + 1) {
		/* Ultra-tiny buffer fallback: emit valid closed minimal JSON. */
		pthread_mutex_unlock(&fl->lock);
		sb_init(&sb, dst, cap);
		if (cap >= 44)
			sb_puts(&sb, "{\"links\":[],\"stats\":{},\"truncated\":true}\n");
		else if (cap >= 3)
			sb_puts(&sb, "{}");
		return sb.len;
	}

	sb_init(&sb, dst, cap);
	sb_puts(&sb, prefix);

	int first = 1;
	int truncated = 0;

	for (int i = 0; i < FPV_LINKS_MAX; i++) {
		const struct fpv_link_slot *s = &fl->slots[i];

		if (!s->used || !s->confirmed)
			continue;

		size_t mark = sb.len;

		sb_printf(&sb,
			  "%s{\"id\":%u,\"family\":\"%s\",\"label\":\"%s\",\"encrypted\":%s,"
			  "\"band\":%d,\"freq_mhz\":%.2f,\"bw_mhz\":%d,\"bw_measured_mhz\":%.2f,"
			  "\"bw_prev_mhz\":%d,\"bw_adapted\":%s,\"direction\":\"%s\","
			  "\"rssi_db\":%.1f,\"snr_db\":%.1f,\"duty_pct\":%.1f,"
			  "\"confidence\":%d,\"obs\":%u",
			  first ? "" : ",", s->id, fpv_family_name(s->family),
			  fpv_family_label(s->family),
			  family_is_encrypted(s->family) ? "true" : "false",
			  s->band, finite_d(s->freq_hz * 1e-6), s->bw_mhz,
			  finite_d(s->bw_10db_ema_hz * 1e-6), s->bw_prev_mhz,
			  s->bw_changes > 0 ? "true" : "false", fpv_dir_name(s->dir),
			  finite_d((double)s->rssi_ema_db), finite_d((double)s->snr_ema_db),
			  finite_d(s->duty_pct), s->confidence, s->obs_count);

		if (s->c2_paired) {
			sb_printf(&sb, ",\"c2_freq_mhz\":%.2f,\"c2_hops\":%u",
				  finite_d(s->c2_freq_mhz), s->c2_hops);
		}
		if (s->aoa_est.valid) {
			sb_printf(&sb,
				  ",\"aoa_valid\":true,\"aoa_deg\":%.1f,\"aoa_mirror_deg\":%.1f,"
				  "\"aoa_coherence\":%.3f,\"aoa_calibrated\":%s",
				  finite_d((double)s->aoa_est.bearing_deg),
				  finite_d((double)s->aoa_est.mirror_deg),
				  finite_d((double)s->aoa_est.coherence),
				  s->aoa_est.calibrated ? "true" : "false");
		} else {
			sb_puts(&sb, ",\"aoa_valid\":false,\"aoa_deg\":null,\"aoa_coherence\":0.0");
		}

		sb_puts(&sb, ",\"rssi_timeline\":[");
		for (int k = 0; k < s->rssi_hist_len; k++) {
			sb_printf(&sb, "%s%.1f", k ? "," : "", finite_d((double)s->rssi_hist[k]));
		}
		sb_printf(&sb, "],\"first_seen_ms\":%llu,\"last_seen_ms\":%llu}",
			  (unsigned long long)(s->first_ns ? s->first_ns / 1000000ull
							   : (uint64_t)(s->first_t_us / 1000.0)),
			  (unsigned long long)(s->last_ns ? s->last_ns / 1000000ull
							  : (uint64_t)(s->last_t_us / 1000.0)));

		if (sb.truncated || sb.len + tail_reserve >= sb.cap) {
			sb.len = mark;
			sb.buf[sb.len] = '\0';
			sb.truncated = 0;
			truncated = 1;
			break;
		}
		first = 0;
	}
	pthread_mutex_unlock(&fl->lock);

	sb_puts(&sb, tail);
	sb_puts(&sb, truncated ? (sse_wrap ? "true}" : "true}\n")
			       : (sse_wrap ? "false}" : "false}\n"));
	return sb.len;
}

size_t fpv_links_json(struct fpv_links *fl, char *dst, size_t cap)
{
	return format_links_json(fl, dst, cap, 0);
}

size_t fpv_links_sse_json(struct fpv_links *fl, char *dst, size_t cap)
{
	return format_links_json(fl, dst, cap, 1);
}
