// SPDX-License-Identifier: MIT
/* 100% Passive Wireless Security Posture & Evil-Twin RF-CSI Auditor (T1-15).
 *
 * Strictly receive-only passive analysis:
 *   - Classifies 802.11 Beacon / Probe-Response security posture (OPEN, WEP, WPA1/TKIP,
 *     WPA2-PSK, WPA2-Enterprise, WPA3-Transition, WPA3-SAE, OWE) + 802.11w PMF & WPS/TKIP flags.
 *   - Tracks per-BSSID physical-layer baselines (TSF, beacon interval, channel/band, RSSI,
 *     MAC sequence numbers, security IEs, and optional RF/CSI/CFO fingerprints) to flag
 *     probable spoofed-MAC Evil-Twin APs with multi-factor evidence & honest confidence scoring.
 *   - Passively ingests local ESB HID / MouseJack exposure summaries when w1700k-esbd is active.
 */
#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "sigwatch.h"

#define ET_ALERT_COOLDOWN_MS 120000u
#define ET_ALERT_THRESHOLD 50
#define ESB_POLL_INTERVAL_MS 2000u
#define ESB_MAX_FILE_BYTES (256u * 1024u)

const char *sw_sec_name(enum sw_sec_class c)
{
	switch (c) {
	case SW_SEC_OPEN: return "OPEN";
	case SW_SEC_WEP: return "WEP";
	case SW_SEC_WPA1_TKIP: return "WPA1/TKIP";
	case SW_SEC_WPA2_PSK: return "WPA2-PSK";
	case SW_SEC_WPA2_ENT: return "WPA2-Enterprise";
	case SW_SEC_WPA3_TRANS: return "WPA3-Transition";
	case SW_SEC_WPA3_SAE: return "WPA3-SAE";
	case SW_SEC_OWE: return "OWE";
	default: return "UNKNOWN";
	}
}

const char *sw_pmf_name(enum sw_pmf_mode p)
{
	switch (p) {
	case SW_PMF_REQUIRED: return "required";
	case SW_PMF_CAPABLE: return "capable";
	default: return "disabled";
	}
}

const char *sw_risk_name(int score)
{
	if (score >= 80)
		return "LOW";
	if (score >= 60)
		return "MEDIUM";
	if (score >= 35)
		return "HIGH";
	return "CRITICAL";
}

void sw_audit_classify_wifi_frame(struct sw_wifi_frame *f)
{
	if (!f || !f->has_ap_meta)
		return;

	int has_rsn = (f->sec_flags & SW_AUDIT_FLAG_RSN) != 0;
	int has_wpa1 = (f->sec_flags & SW_AUDIT_FLAG_WPA1) != 0;
	int has_priv = (f->sec_flags & SW_AUDIT_FLAG_PRIVACY) != 0;
	int has_tkip = (f->cipher_mask & SW_CIPH_TKIP) != 0;

	if (has_tkip)
		f->sec_flags |= SW_AUDIT_FLAG_TKIP;

	if (has_rsn) {
		if (f->akm_mask & SW_AKM_SAE) {
			if ((f->akm_mask & SW_AKM_PSK) || has_wpa1 || has_tkip) {
				f->sec_class = SW_SEC_WPA3_TRANS;
				if (has_wpa1 || has_tkip)
					f->sec_flags |= SW_AUDIT_FLAG_LEGACY_DOWNGRADE;
			} else {
				f->sec_class = SW_SEC_WPA3_SAE;
			}
		} else if (f->akm_mask & SW_AKM_OWE) {
			f->sec_class = SW_SEC_OWE;
		} else if (f->akm_mask & (SW_AKM_EAP | SW_AKM_SUITEB)) {
			f->sec_class = SW_SEC_WPA2_ENT;
			if (has_wpa1 || has_tkip)
				f->sec_flags |= SW_AUDIT_FLAG_LEGACY_DOWNGRADE;
		} else if (f->akm_mask & SW_AKM_PSK) {
			f->sec_class = SW_SEC_WPA2_PSK;
			if (has_wpa1 || has_tkip)
				f->sec_flags |= SW_AUDIT_FLAG_LEGACY_DOWNGRADE;
		} else if (has_tkip && !(f->cipher_mask & (SW_CIPH_CCMP | SW_CIPH_GCMP))) {
			f->sec_class = SW_SEC_WPA1_TKIP;
		} else {
			f->sec_class = SW_SEC_WPA2_PSK;
		}
	} else if (has_wpa1) {
		f->sec_class = SW_SEC_WPA1_TKIP;
		f->sec_flags |= SW_AUDIT_FLAG_LEGACY_DOWNGRADE;
	} else if (has_priv) {
		f->sec_class = SW_SEC_WEP;
		f->sec_flags |= SW_AUDIT_FLAG_WEP;
	} else {
		f->sec_class = SW_SEC_OPEN;
		f->sec_flags |= SW_AUDIT_FLAG_OPEN;
	}

	if (f->sec_class >= SW_SEC_WPA2_PSK && f->pmf == SW_PMF_DISABLED)
		f->sec_flags |= SW_AUDIT_FLAG_NO_PMF;
}

int sw_audit_score_ap(const struct sw_audit_ap *ap)
{
	if (!ap)
		return 0;
	int s = 50;

	switch (ap->sec_class) {
	case SW_SEC_WPA3_SAE:
		s = 95 + (ap->pmf == SW_PMF_REQUIRED ? 5 : 0);
		break;
	case SW_SEC_OWE:
		s = 88 + (ap->pmf == SW_PMF_REQUIRED ? 7 : 0);
		break;
	case SW_SEC_WPA2_ENT:
		s = 82 + (ap->pmf == SW_PMF_REQUIRED ? 8 : (ap->pmf == SW_PMF_CAPABLE ? 4 : 0));
		break;
	case SW_SEC_WPA3_TRANS:
		s = 78 + (ap->pmf == SW_PMF_REQUIRED ? 6 : (ap->pmf == SW_PMF_CAPABLE ? 3 : 0));
		break;
	case SW_SEC_WPA2_PSK:
		s = 72 + (ap->pmf == SW_PMF_REQUIRED ? 8 : (ap->pmf == SW_PMF_CAPABLE ? 4 : 0));
		break;
	case SW_SEC_WPA1_TKIP:
		s = 28;
		break;
	case SW_SEC_OPEN:
		s = 15;
		break;
	case SW_SEC_WEP:
		s = 10;
		break;
	default:
		s = 50;
		break;
	}

	if (ap->sec_class >= SW_SEC_WPA2_PSK) {
		if (ap->sec_flags & SW_AUDIT_FLAG_TKIP)
			s -= 12;
		if (ap->sec_flags & SW_AUDIT_FLAG_LEGACY_DOWNGRADE)
			s -= 10;
		if (ap->pmf == SW_PMF_DISABLED)
			s -= 8;
	}
	if ((ap->sec_flags & SW_AUDIT_FLAG_WPS) && !(ap->sec_flags & SW_AUDIT_FLAG_WPS_LOCKED))
		s -= 10;
	if (ap->et_flagged || ap->et_confidence >= ET_ALERT_THRESHOLD)
		s -= 35;

	if (s < 0)
		s = 0;
	if (s > 100)
		s = 100;
	return s;
}

static int bssid_is_valid(const uint8_t bssid[6])
{
	int all_zero = 1, all_ff = 1;

	for (int i = 0; i < 6; i++) {
		if (bssid[i] != 0x00)
			all_zero = 0;
		if (bssid[i] != 0xff)
			all_ff = 0;
	}
	return !all_zero && !all_ff;
}

static struct sw_audit_ap *find_or_alloc_ap_locked(struct sw_engine *e, const uint8_t bssid[6], uint64_t now_ms)
{
	int free_i = -1;
	int oldest_clean = -1, oldest_any = 0;
	uint64_t oldest_clean_ts = ~0ull, oldest_any_ts = ~0ull;

	for (int i = 0; i < SW_MAX_AUDIT_APS; i++) {
		struct sw_audit_ap *ap = &e->audit_aps[i];

		if (!ap->used) {
			if (free_i < 0)
				free_i = i;
			continue;
		}
		if (memcmp(ap->bssid, bssid, 6) == 0)
			return ap;
		if (!ap->et_flagged && ap->last_seen_ms < oldest_clean_ts) {
			oldest_clean_ts = ap->last_seen_ms;
			oldest_clean = i;
		}
		if (ap->last_seen_ms < oldest_any_ts) {
			oldest_any_ts = ap->last_seen_ms;
			oldest_any = i;
		}
	}

	int idx = free_i >= 0 ? free_i : (oldest_clean >= 0 ? oldest_clean : oldest_any);
	struct sw_audit_ap *ap = &e->audit_aps[idx];

	memset(ap, 0, sizeof(*ap));
	ap->used = 1;
	memcpy(ap->bssid, bssid, 6);
	ap->first_seen_ms = now_ms;
	ap->last_seen_ms = now_ms;
	ap->rssi_last = -128;
	ap->rssi_min = 127;
	ap->rssi_max = -128;
	return ap;
}

static void format_evidence_str(uint32_t evid, int conf, char *out, size_t cap)
{
	struct sw_sb sb;
	int first = 1;

	sw_sb_init(&sb, out, cap);
	static const struct {
		uint32_t bit;
		const char *name;
	} map[] = {
		{ SW_ET_EVID_TSF_RESET, "TSF_RESET" },
		{ SW_ET_EVID_TSF_JUMP, "TSF_JUMP" },
		{ SW_ET_EVID_SEC_MISMATCH, "SEC_MISMATCH" },
		{ SW_ET_EVID_CHAN_JUMP, "CHAN_JUMP" },
		{ SW_ET_EVID_RSSI_SPLIT, "RSSI_SPLIT" },
		{ SW_ET_EVID_BI_MISMATCH, "BI_MISMATCH" },
		{ SW_ET_EVID_SEQ_ANOMALY, "SEQ_ANOMALY" },
		{ SW_ET_EVID_RF_CSI_DELTA, "RF_CSI_DELTA" },
	};

	for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
		if (evid & map[i].bit) {
			if (!first)
				sw_sb_puts(&sb, "+");
			sw_sb_puts(&sb, map[i].name);
			first = 0;
		}
	}
	if (first)
		sw_sb_puts(&sb, "NONE");
	sw_sb_printf(&sb, " (conf=%d%%)", conf);
}

static int compute_et_confidence(uint32_t evid, int cross_downgrade)
{
	int c = 0;

	if (evid & SW_ET_EVID_TSF_RESET) c += 40;
	if (evid & SW_ET_EVID_TSF_JUMP) c += 30;
	if (evid & SW_ET_EVID_SEC_MISMATCH) c += cross_downgrade ? 55 : 45;
	if (evid & SW_ET_EVID_CHAN_JUMP) c += 30;
	if (evid & SW_ET_EVID_RSSI_SPLIT) c += 25;
	if (evid & SW_ET_EVID_BI_MISMATCH) c += 25;
	if (evid & SW_ET_EVID_SEQ_ANOMALY) c += 20;
	if (evid & SW_ET_EVID_RF_CSI_DELTA) c += 40;
	if (c > 100)
		c = 100;
	return c;
}

void sw_audit_clear_locked(struct sw_engine *e)
{
	if (!e)
		return;
	memset(e->audit_aps, 0, sizeof(e->audit_aps));
	memset(&e->esb_audit, 0, sizeof(e->esb_audit));
}

void sw_audit_on_wifi_locked(struct sw_engine *e, const struct sw_wifi_frame *f, struct sw_sighting *s)
{
	if (!e || !f || !f->has_ap_meta || !bssid_is_valid(f->bssid))
		return;

	struct sw_audit_ap *ap = find_or_alloc_ap_locked(e, f->bssid, f->ts_ms);
	int is_beacon = (f->subtype == 0x08);
	int cross_downgrade = 0;

	if (ap->frames == 0) {
		ap->base_band = f->band;
		ap->base_channel = f->channel;
		ap->base_sec_class = f->sec_class;
		if (is_beacon && f->beacon_int > 0)
			ap->base_beacon_int = f->beacon_int;
	} else {
		uint64_t dt_ms = f->ts_ms >= ap->last_seen_ms ? (f->ts_ms - ap->last_seen_ms) : 0;

		/* 1. TSF backward reset or large forward leap on Beacons */
		if (is_beacon && ap->has_tsf && f->tsf_us > 0) {
			if (ap->last_tsf_us > 5000000ull && f->tsf_us + 2000000ull < ap->last_tsf_us) {
				ap->tsf_resets++;
				ap->et_evidence |= SW_ET_EVID_TSF_RESET;
			} else if (f->tsf_us > ap->last_tsf_us && f->ts_ms >= ap->last_tsf_ms) {
				uint64_t tsf_dt_ms = f->ts_ms - ap->last_tsf_ms;
				uint64_t d_tsf = f->tsf_us - ap->last_tsf_us;

				if (tsf_dt_ms < 60000u && d_tsf > (tsf_dt_ms + 10000ull) * 1000ull)
					ap->et_evidence |= SW_ET_EVID_TSF_JUMP;
			}
		}

		/* 2. Security posture / IE flip on same BSSID */
		if (f->sec_class != SW_SEC_UNKNOWN && ap->base_sec_class != SW_SEC_UNKNOWN &&
		    f->sec_class != ap->base_sec_class) {
			ap->et_evidence |= SW_ET_EVID_SEC_MISMATCH;
		}

		/* 3. Beacon interval mismatch on Beacons */
		if (is_beacon && f->beacon_int > 0) {
			if (ap->base_beacon_int == 0)
				ap->base_beacon_int = f->beacon_int;
			else if (f->beacon_int != ap->base_beacon_int)
				ap->et_evidence |= SW_ET_EVID_BI_MISMATCH;
		}

		/* 4. Rapid channel / band jump on same BSSID */
		if (dt_ms <= 10000u && f->channel > 0 && ap->base_channel > 0 &&
		    (f->channel != ap->base_channel || f->band != ap->base_band)) {
			ap->et_evidence |= SW_ET_EVID_CHAN_JUMP;
		}

		/* 5. RSSI bimodal split / abrupt jump (>= 22 dB from EMA) */
		if (f->rssi_dbm != -128 && ap->rssi_samples >= 3 && dt_ms <= 5000u) {
			float delta = fabsf((float)f->rssi_dbm - ap->rssi_ema);

			if (delta >= 22.0f)
				ap->et_evidence |= SW_ET_EVID_RSSI_SPLIT;
		}

		/* 6. MAC sequence-number interleaving consistent with dual TX on same BSSID */
		if (f->has_seq && ap->has_seq && f->ts_ms >= ap->last_seq_ms &&
		    (f->ts_ms - ap->last_seq_ms) <= 500u) {
			uint16_t dseq = (uint16_t)((f->seq_num - ap->last_seq) & 0x0fffu);

			if (dseq > 512u && dseq < 3584u)
				ap->et_evidence |= SW_ET_EVID_SEQ_ANOMALY;
		}
	}

	/* 7. Cross-BSSID SSID security downgrade (clone of WPA2/WPA3 SSID advertising OPEN/WEP) */
	if (f->ssid_len > 0 && f->ssid[0] &&
	    (f->sec_class == SW_SEC_OPEN || f->sec_class == SW_SEC_WEP)) {
		for (int i = 0; i < SW_MAX_AUDIT_APS; i++) {
			const struct sw_audit_ap *other = &e->audit_aps[i];

			if (!other->used || other == ap)
				continue;
			if (other->ssid[0] && strcmp(other->ssid, f->ssid) == 0 &&
			    other->sec_class >= SW_SEC_WPA2_PSK) {
				ap->et_evidence |= SW_ET_EVID_SEC_MISMATCH;
				cross_downgrade = 1;
				break;
			}
		}
	}

	/* 8. Optional physical RF / CSI / CFO fingerprint delta */
	if (f->has_rf_fp) {
		if (!ap->has_cfo) {
			ap->has_cfo = 1;
			ap->base_cfo_hz = f->cfo_hz;
		} else {
			float dcfo = fabsf(f->cfo_hz - ap->base_cfo_hz);

			if (dcfo > ap->max_cfo_delta_hz)
				ap->max_cfo_delta_hz = dcfo;
			if (dcfo >= 8000.0f)
				ap->et_evidence |= SW_ET_EVID_RF_CSI_DELTA;
		}
		if (f->csi_delta > ap->max_csi_delta)
			ap->max_csi_delta = f->csi_delta;
		if (f->csi_delta >= 0.35f)
			ap->et_evidence |= SW_ET_EVID_RF_CSI_DELTA;
	}

	/* Update current state */
	ap->frames++;
	if (is_beacon)
		ap->beacons++;
	ap->last_seen_ms = f->ts_ms;
	ap->band = f->band;
	ap->freq_mhz = f->freq_mhz;
	if (f->channel > 0)
		ap->channel = f->channel;
	if (f->ssid_len > 0 && f->ssid[0])
		snprintf(ap->ssid, sizeof(ap->ssid), "%s", f->ssid);
	if (is_beacon && f->beacon_int > 0)
		ap->last_beacon_int = f->beacon_int;
	if (is_beacon && f->tsf_us > 0) {
		ap->has_tsf = 1;
		ap->last_tsf_us = f->tsf_us;
		ap->last_tsf_ms = f->ts_ms;
	}
	if (f->has_seq) {
		ap->has_seq = 1;
		ap->last_seq = f->seq_num;
		ap->last_seq_ms = f->ts_ms;
	}
	if (f->rssi_dbm != -128) {
		ap->rssi_last = f->rssi_dbm;
		if (ap->rssi_samples == 0) {
			ap->rssi_min = f->rssi_dbm;
			ap->rssi_max = f->rssi_dbm;
			ap->rssi_ema = (float)f->rssi_dbm;
		} else {
			if (f->rssi_dbm < ap->rssi_min)
				ap->rssi_min = f->rssi_dbm;
			if (f->rssi_dbm > ap->rssi_max)
				ap->rssi_max = f->rssi_dbm;
			ap->rssi_ema = 0.85f * ap->rssi_ema + 0.15f * (float)f->rssi_dbm;
		}
		ap->rssi_samples++;
	}

	if (f->sec_class != SW_SEC_UNKNOWN) {
		ap->sec_class = f->sec_class;
		ap->pmf = f->pmf;
		ap->cipher_mask = f->cipher_mask;
		ap->akm_mask = f->akm_mask;
		ap->sec_flags = f->sec_flags;
	}

	int conf = compute_et_confidence(ap->et_evidence, cross_downgrade);

	if (conf > ap->et_confidence)
		ap->et_confidence = conf;
	if (ap->et_confidence >= ET_ALERT_THRESHOLD)
		ap->et_flagged = 1;

	ap->score = sw_audit_score_ap(ap);

	/* Trigger SW_CAT_EVIL_TWIN alert with per-BSSID cooldown */
	if (ap->et_flagged &&
	    (ap->et_last_alert_ms == 0 ||
	     (f->ts_ms >= ap->et_last_alert_ms && f->ts_ms - ap->et_last_alert_ms >= ET_ALERT_COOLDOWN_MS))) {
		ap->et_last_alert_ms = f->ts_ms;
		char det[128];
		char ev_s[80];

		format_evidence_str(ap->et_evidence, ap->et_confidence, ev_s, sizeof(ev_s));
		snprintf(det, sizeof(det), "SSID=%s %s",
			 ap->ssid[0] ? ap->ssid : "<hidden>", ev_s);
		sw_engine_record_audit_alert_locked(e, s, f, SW_CAT_EVIL_TWIN, SW_TIER_HIGH, 5,
						    "audit-evil-twin",
						    "Evil-Twin / Spoofed-MAC Anomaly", det);
	}
}

void sw_audit_compute_summary_locked(const struct sw_engine *e, struct sw_audit_summary *out)
{
	memset(out, 0, sizeof(*out));
	out->esb = e->esb_audit;

	long score_sum = 0;

	for (int i = 0; i < SW_MAX_AUDIT_APS; i++) {
		const struct sw_audit_ap *ap = &e->audit_aps[i];

		if (!ap->used)
			continue;
		out->audited_aps++;
		score_sum += ap->score;
		switch (ap->sec_class) {
		case SW_SEC_OPEN: out->open_aps++; break;
		case SW_SEC_WEP: out->wep_aps++; break;
		case SW_SEC_WPA1_TKIP: out->wpa1_tkip_aps++; break;
		case SW_SEC_WPA2_PSK: out->wpa2_psk_aps++; break;
		case SW_SEC_WPA2_ENT: out->wpa2_ent_aps++; break;
		case SW_SEC_WPA3_TRANS: out->wpa3_trans_aps++; break;
		case SW_SEC_WPA3_SAE: out->wpa3_sae_aps++; break;
		case SW_SEC_OWE: out->owe_aps++; break;
		default: break;
		}
		if (ap->pmf == SW_PMF_REQUIRED)
			out->pmf_required_aps++;
		else if (ap->pmf == SW_PMF_CAPABLE)
			out->pmf_capable_aps++;
		else
			out->pmf_disabled_aps++;
		if (ap->sec_flags & SW_AUDIT_FLAG_WPS)
			out->wps_aps++;
		if (ap->sec_flags & SW_AUDIT_FLAG_TKIP)
			out->tkip_aps++;
		if (ap->score < 60)
			out->weak_aps++;
		if (ap->et_flagged)
			out->evil_twin_aps++;
	}

	if (out->audited_aps == 0 && out->esb.mousejack_exposed == 0) {
		out->score = 0;
		snprintf(out->grade, sizeof(out->grade), "N/A");
		return;
	}

	int base = out->audited_aps > 0 ? (int)((score_sum + out->audited_aps / 2) / out->audited_aps) : 100;
	int et_pen = out->evil_twin_aps * 5;
	int esb_pen = out->esb.mousejack_exposed * 8;

	if (et_pen > 25)
		et_pen = 25;
	if (esb_pen > 24)
		esb_pen = 24;
	int total = base - et_pen - esb_pen;

	if (total < 0)
		total = 0;
	if (total > 100)
		total = 100;
	out->score = total;

	const char *g = "F";

	if (total >= 90) g = "A";
	else if (total >= 80) g = "B";
	else if (total >= 70) g = "C";
	else if (total >= 55) g = "D";
	snprintf(out->grade, sizeof(out->grade), "%s", g);
}

/* ---- Passive ESB HID / MouseJack Status Ingestion --------------------------------------------- */

static int json_extract_int_in(const char *start, const char *end, const char *key, int *out)
{
	char pat[48];
	int plen = snprintf(pat, sizeof(pat), "\"%s\"", key);

	if (plen <= 0 || (size_t)plen >= sizeof(pat))
		return 0;
	const char *p = start;

	while (p < end) {
		const char *m = strstr(p, pat);

		if (!m || m >= end)
			return 0;
		const char *q = m + plen;

		while (q < end && (*q == ' ' || *q == '\t'))
			q++;
		if (q < end && *q == ':') {
			q++;
			while (q < end && (*q == ' ' || *q == '\t'))
				q++;
			if (q < end && (*q == '-' || isdigit((unsigned char)*q))) {
				*out = atoi(q);
				return 1;
			}
		}
		p = m + plen;
	}
	return 0;
}

void sw_audit_set_esb_status_path(struct sw_engine *e, const char *path)
{
	if (!e)
		return;
	pthread_mutex_lock(&e->lock);
	snprintf(e->esb_status_path, sizeof(e->esb_status_path), "%s", path ? path : "");
	pthread_mutex_unlock(&e->lock);
}

int sw_audit_ingest_esb_json(struct sw_engine *e, const char *json, uint64_t now_ms)
{
	if (!e || !json || !*json)
		return -1;
	const char *ha = strstr(json, "\"hid_audit\"");

	if (!ha)
		return -1;
	const char *ob = strchr(ha, '{');

	if (!ob)
		return -1;
	const char *cb = strchr(ob, '}');

	if (!cb)
		return -1;

	int hid = 0, unenc = 0, mj = 0;
	int ok1 = json_extract_int_in(ob, cb, "hid_devices", &hid);
	int ok2 = json_extract_int_in(ob, cb, "unencrypted_devices", &unenc);
	int ok3 = json_extract_int_in(ob, cb, "mousejack_exposed", &mj);

	if (!ok1 && !ok2 && !ok3)
		return -1;
	if (hid < 0) hid = 0;
	if (unenc < 0) unenc = 0;
	if (mj < 0) mj = 0;

	pthread_mutex_lock(&e->lock);
	e->esb_audit.available = 1;
	e->esb_audit.updated_ms = now_ms;
	e->esb_audit.hid_devices = hid;
	e->esb_audit.unencrypted_devices = unenc;
	e->esb_audit.mousejack_exposed = mj;
	pthread_mutex_unlock(&e->lock);
	return 0;
}

void sw_audit_poll_esb_status(struct sw_engine *e, uint64_t now_ms)
{
	char path[256];

	if (!e)
		return;
	pthread_mutex_lock(&e->lock);
	if (!e->esb_status_path[0] ||
	    (e->esb_audit.updated_ms > 0 && now_ms >= e->esb_audit.updated_ms &&
	     now_ms - e->esb_audit.updated_ms < ESB_POLL_INTERVAL_MS)) {
		pthread_mutex_unlock(&e->lock);
		return;
	}
	snprintf(path, sizeof(path), "%s", e->esb_status_path);
	pthread_mutex_unlock(&e->lock);

	struct stat st;

	if (stat(path, &st) != 0 || st.st_size <= 0 || (size_t)st.st_size > ESB_MAX_FILE_BYTES) {
		pthread_mutex_lock(&e->lock);
		e->esb_audit.available = 0;
		e->esb_audit.hid_devices = 0;
		e->esb_audit.unencrypted_devices = 0;
		e->esb_audit.mousejack_exposed = 0;
		e->esb_audit.updated_ms = now_ms;
		pthread_mutex_unlock(&e->lock);
		return;
	}

	FILE *f = fopen(path, "rb");

	if (!f) {
		pthread_mutex_lock(&e->lock);
		e->esb_audit.available = 0;
		e->esb_audit.hid_devices = 0;
		e->esb_audit.unencrypted_devices = 0;
		e->esb_audit.mousejack_exposed = 0;
		e->esb_audit.updated_ms = now_ms;
		pthread_mutex_unlock(&e->lock);
		return;
	}
	size_t sz = (size_t)st.st_size;
	char *buf = malloc(sz + 1u);

	if (!buf) {
		fclose(f);
		return;
	}
	size_t n = fread(buf, 1, sz, f);

	fclose(f);
	buf[n] = '\0';
	if (sw_audit_ingest_esb_json(e, buf, now_ms) != 0) {
		pthread_mutex_lock(&e->lock);
		e->esb_audit.updated_ms = now_ms;
		pthread_mutex_unlock(&e->lock);
	}
	free(buf);
}

/* ---- Audit JSON Serializers ------------------------------------------------------------------- */

static void put_flags_array(struct sw_sb *sb, uint16_t flags)
{
	static const struct {
		uint16_t bit;
		const char *name;
	} fmap[] = {
		{ SW_AUDIT_FLAG_OPEN, "OPEN" },
		{ SW_AUDIT_FLAG_WEP, "WEP" },
		{ SW_AUDIT_FLAG_WPA1, "WPA1" },
		{ SW_AUDIT_FLAG_TKIP, "TKIP" },
		{ SW_AUDIT_FLAG_LEGACY_DOWNGRADE, "LEGACY_DOWNGRADE" },
		{ SW_AUDIT_FLAG_WPS, "WPS" },
		{ SW_AUDIT_FLAG_WPS_LOCKED, "WPS_LOCKED" },
		{ SW_AUDIT_FLAG_NO_PMF, "NO_PMF" },
	};
	int first = 1;

	sw_sb_puts(sb, "[");
	for (size_t i = 0; i < sizeof(fmap) / sizeof(fmap[0]); i++) {
		if (flags & fmap[i].bit) {
			if (!first)
				sw_sb_puts(sb, ",");
			sw_sb_printf(sb, "\"%s\"", fmap[i].name);
			first = 0;
		}
	}
	sw_sb_puts(sb, "]");
}

static void put_evidence_array(struct sw_sb *sb, uint32_t evid)
{
	static const struct {
		uint32_t bit;
		const char *name;
	} emap[] = {
		{ SW_ET_EVID_TSF_RESET, "TSF_RESET" },
		{ SW_ET_EVID_TSF_JUMP, "TSF_JUMP" },
		{ SW_ET_EVID_SEC_MISMATCH, "SEC_MISMATCH" },
		{ SW_ET_EVID_CHAN_JUMP, "CHAN_JUMP" },
		{ SW_ET_EVID_RSSI_SPLIT, "RSSI_SPLIT" },
		{ SW_ET_EVID_BI_MISMATCH, "BI_MISMATCH" },
		{ SW_ET_EVID_SEQ_ANOMALY, "SEQ_ANOMALY" },
		{ SW_ET_EVID_RF_CSI_DELTA, "RF_CSI_DELTA" },
	};
	int first = 1;

	sw_sb_puts(sb, "[");
	for (size_t i = 0; i < sizeof(emap) / sizeof(emap[0]); i++) {
		if (evid & emap[i].bit) {
			if (!first)
				sw_sb_puts(sb, ",");
			sw_sb_printf(sb, "\"%s\"", emap[i].name);
			first = 0;
		}
	}
	sw_sb_puts(sb, "]");
}

void sw_json_audit(struct sw_engine *e, struct sw_sb *sb)
{
	uint64_t now = sw_now_ms();

	sw_audit_poll_esb_status(e, now);

	pthread_mutex_lock(&e->lock);
	struct sw_audit_summary sum;

	sw_audit_compute_summary_locked(e, &sum);

	sw_sb_printf(sb,
		     "{\"passive_only\":true,\"score\":%d,\"grade\":\"%s\","
		     "\"summary\":{"
		     "\"audited_aps\":%d,\"weak_aps\":%d,\"evil_twin_aps\":%d,"
		     "\"open\":%d,\"wep\":%d,\"wpa1_tkip\":%d,\"wpa2_psk\":%d,"
		     "\"wpa2_enterprise\":%d,\"wpa3_transition\":%d,\"wpa3_sae\":%d,\"owe\":%d,"
		     "\"pmf_required\":%d,\"pmf_capable\":%d,\"pmf_disabled\":%d,"
		     "\"wps\":%d,\"tkip\":%d},"
		     "\"esb_hid\":{\"available\":%s,\"hid_devices\":%d,"
		     "\"unencrypted_devices\":%d,\"mousejack_exposed\":%d},"
		     "\"evil_twins\":[",
		     sum.score, sum.grade,
		     sum.audited_aps, sum.weak_aps, sum.evil_twin_aps,
		     sum.open_aps, sum.wep_aps, sum.wpa1_tkip_aps, sum.wpa2_psk_aps,
		     sum.wpa2_ent_aps, sum.wpa3_trans_aps, sum.wpa3_sae_aps, sum.owe_aps,
		     sum.pmf_required_aps, sum.pmf_capable_aps, sum.pmf_disabled_aps,
		     sum.wps_aps, sum.tkip_aps,
		     sum.esb.available ? "true" : "false", sum.esb.hid_devices,
		     sum.esb.unencrypted_devices, sum.esb.mousejack_exposed);

	int first_et = 1;
	int any_trunc = 0;

	for (int i = 0; i < SW_MAX_AUDIT_APS; i++) {
		const struct sw_audit_ap *ap = &e->audit_aps[i];

		if (!ap->used || !ap->et_flagged)
			continue;
		size_t mark = sb->len;
		char mac[18];

		sw_mac_str(ap->bssid, mac);
		if (!first_et)
			sw_sb_puts(sb, ",");
		sw_sb_printf(sb, "{\"bssid\":\"%s\",\"ssid\":", mac);
		sw_sb_put_json_str(sb, ap->ssid);
		sw_sb_printf(sb,
			     ",\"band\":\"%s\",\"channel\":%u,\"security\":\"%s\","
			     "\"confidence\":%d,\"tsf_resets\":%u,\"rssi_min\":%d,\"rssi_max\":%d,\"evidence\":",
			     sw_band_name(ap->band), ap->channel, sw_sec_name(ap->sec_class),
			     ap->et_confidence, ap->tsf_resets,
			     ap->rssi_samples ? ap->rssi_min : -128,
			     ap->rssi_samples ? ap->rssi_max : -128);
		put_evidence_array(sb, ap->et_evidence);
		sw_sb_puts(sb, "}");
		if (!sw_sb_try_commit(sb, mark, 64u, &any_trunc))
			break;
		first_et = 0;
	}

	sw_sb_puts(sb, "],\"aps\":[");
	int first_ap = 1;

	for (int i = 0; i < SW_MAX_AUDIT_APS; i++) {
		const struct sw_audit_ap *ap = &e->audit_aps[i];

		if (!ap->used)
			continue;
		size_t mark = sb->len;
		char mac[18];

		sw_mac_str(ap->bssid, mac);
		if (!first_ap)
			sw_sb_puts(sb, ",");
		double age_s = now >= ap->last_seen_ms ? (double)(now - ap->last_seen_ms) / 1000.0 : 0.0;

		sw_sb_printf(sb, "{\"bssid\":\"%s\",\"ssid\":", mac);
		sw_sb_put_json_str(sb, ap->ssid);
		sw_sb_printf(sb,
			     ",\"band\":\"%s\",\"freq_mhz\":%u,\"channel\":%u,"
			     "\"rssi\":%d,\"rssi_min\":%d,\"rssi_max\":%d,"
			     "\"beacon_int\":%u,\"frames\":%u,\"age_s\":%.1f,"
			     "\"security\":\"%s\",\"pmf\":\"%s\",\"score\":%d,\"risk\":\"%s\","
			     "\"evil_twin\":%s,\"evil_twin_confidence\":%d,\"flags\":",
			     sw_band_name(ap->band), ap->freq_mhz, ap->channel,
			     ap->rssi_last,
			     ap->rssi_samples ? ap->rssi_min : -128,
			     ap->rssi_samples ? ap->rssi_max : -128,
			     ap->last_beacon_int ? ap->last_beacon_int : ap->base_beacon_int,
			     ap->frames, age_s,
			     sw_sec_name(ap->sec_class), sw_pmf_name(ap->pmf),
			     ap->score, sw_risk_name(ap->score),
			     ap->et_flagged ? "true" : "false", ap->et_confidence);
		put_flags_array(sb, ap->sec_flags);
		sw_sb_puts(sb, ",\"evidence\":");
		put_evidence_array(sb, ap->et_evidence);
		sw_sb_puts(sb, "}");
		if (!sw_sb_try_commit(sb, mark, 32u, &any_trunc))
			break;
		first_ap = 0;
	}
	sw_sb_puts(sb, "]}");
	if (any_trunc)
		sb->truncated = 1;
	pthread_mutex_unlock(&e->lock);
}

void sw_json_snapshot(struct sw_engine *e, struct sw_sb *sb, const char *listen_str,
		      const char *wifi_src, const char *ble_dev, const char *dfs_dev, int sse_clients)
{
	sw_sb_puts(sb, "{\"status\":");
	sw_json_status(e, sb, listen_str, wifi_src, ble_dev, dfs_dev, sse_clients);
	sw_sb_puts(sb, ",\"audit\":");
	sw_json_audit(e, sb);
	sw_sb_puts(sb, "}");
}
