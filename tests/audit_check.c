// SPDX-License-Identifier: MIT
/* ASAN + UBSAN unit tests for T1-15 Passive Wireless Security Posture & Evil-Twin Auditor
 * and Passive ESB HID / MouseJack Classifier.
 *
 * Uses ONLY synthetic locally-administered MACs (02:00:00:...) and synthetic TestAP-* SSIDs.
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sigwatch.h"
#include "esb.h"

static void wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr_le64(uint8_t *p, uint64_t v)
{
	for (int i = 0; i < 8; i++)
		p[i] = (uint8_t)((v >> (8 * i)) & 0xffu);
}

/* Build a synthetic raw 802.11 Beacon/ProbeResp (linktype 105, includes 4-byte FCS). */
static size_t build_beacon(uint8_t *buf, size_t cap, uint8_t subtype, const uint8_t bssid[6],
			   uint16_t seq, uint64_t tsf_us, uint16_t beacon_int, uint16_t cap_info,
			   const char *ssid, const uint8_t *ies, size_t ies_len)
{
	size_t slen = ssid ? strlen(ssid) : 0;
	size_t need = 24 + 12 + (ssid ? (2 + slen) : 0) + ies_len + 4;

	assert(need <= cap);
	memset(buf, 0, need);
	buf[0] = (uint8_t)(subtype << 4);
	memset(buf + 4, 0xff, 6);
	memcpy(buf + 10, bssid, 6);
	memcpy(buf + 16, bssid, 6);
	wr_le16(buf + 22, (uint16_t)(seq << 4));
	wr_le64(buf + 24, tsf_us);
	wr_le16(buf + 32, beacon_int);
	wr_le16(buf + 34, cap_info);

	size_t pos = 36;

	if (ssid) {
		buf[pos++] = 0;
		buf[pos++] = (uint8_t)slen;
		memcpy(buf + pos, ssid, slen);
		pos += slen;
	}
	if (ies && ies_len > 0) {
		memcpy(buf + pos, ies, ies_len);
		pos += ies_len;
	}
	/* 4-byte trailing FCS placeholder */
	pos += 4;
	return pos;
}

static size_t build_rsn_ie(uint8_t *out, uint8_t group_ciph, const uint8_t *pw_types, int n_pw,
			   const uint8_t *akm_types, int n_akm, uint16_t rsn_caps)
{
	size_t body_len = 2 + 4 + 2 + (size_t)n_pw * 4 + 2 + (size_t)n_akm * 4 + 2;

	out[0] = 48;
	out[1] = (uint8_t)body_len;
	size_t p = 2;

	wr_le16(out + p, 1);
	p += 2;
	out[p++] = 0x00; out[p++] = 0x0f; out[p++] = 0xac; out[p++] = group_ciph;
	wr_le16(out + p, (uint16_t)n_pw);
	p += 2;
	for (int i = 0; i < n_pw; i++) {
		out[p++] = 0x00; out[p++] = 0x0f; out[p++] = 0xac; out[p++] = pw_types[i];
	}
	wr_le16(out + p, (uint16_t)n_akm);
	p += 2;
	for (int i = 0; i < n_akm; i++) {
		out[p++] = 0x00; out[p++] = 0x0f; out[p++] = 0xac; out[p++] = akm_types[i];
	}
	wr_le16(out + p, rsn_caps);
	p += 2;
	return p;
}

static size_t build_wpa1_ie(uint8_t *out, uint8_t mc_ciph, uint8_t uc_ciph, uint8_t akm)
{
	size_t body_len = 4 + 2 + 4 + 2 + 4 + 2 + 4;

	out[0] = 221;
	out[1] = (uint8_t)body_len;
	size_t p = 2;

	out[p++] = 0x00; out[p++] = 0x50; out[p++] = 0xf2; out[p++] = 0x01;
	wr_le16(out + p, 1);
	p += 2;
	out[p++] = 0x00; out[p++] = 0x50; out[p++] = 0xf2; out[p++] = mc_ciph;
	wr_le16(out + p, 1);
	p += 2;
	out[p++] = 0x00; out[p++] = 0x50; out[p++] = 0xf2; out[p++] = uc_ciph;
	wr_le16(out + p, 1);
	p += 2;
	out[p++] = 0x00; out[p++] = 0x50; out[p++] = 0xf2; out[p++] = akm;
	return p;
}

static size_t build_wps_ie(uint8_t *out, int locked)
{
	out[0] = 221;
	out[1] = 4 + 5 + 5;
	size_t p = 2;

	out[p++] = 0x00; out[p++] = 0x50; out[p++] = 0xf2; out[p++] = 0x04;
	/* WPS State (0x1044) = Configured (2) */
	out[p++] = 0x10; out[p++] = 0x44; out[p++] = 0x00; out[p++] = 0x01; out[p++] = 0x02;
	/* AP Setup Locked (0x1057) */
	out[p++] = 0x10; out[p++] = 0x57; out[p++] = 0x00; out[p++] = 0x01; out[p++] = locked ? 1 : 0;
	return p;
}

static void test_security_classification(void)
{
	uint8_t pkt[512];
	uint8_t ies[256];
	struct sw_wifi_frame wf;
	const uint8_t bssid[6] = { 0x02, 0x00, 0x00, 0x00, 0x01, 0x01 };

	/* 1. OPEN */
	size_t n = build_beacon(pkt, sizeof(pkt), 0x08, bssid, 10, 10000000ull, 100, 0x0401, "TestAP-Open", NULL, 0);

	assert(sw_wifi_parse_packet(pkt, n, 105, NULL, 1000, &wf) == 1);
	assert(wf.has_ap_meta == 1);
	assert(wf.sec_class == SW_SEC_OPEN);
	assert(wf.pmf == SW_PMF_DISABLED);
	assert((wf.sec_flags & SW_AUDIT_FLAG_OPEN) != 0);
	assert(wf.seq_num == 10);
	assert(wf.beacon_int == 100);
	assert(wf.tsf_us == 10000000ull);

	/* 2. WEP (Privacy=1, no RSN/WPA1) */
	n = build_beacon(pkt, sizeof(pkt), 0x08, bssid, 11, 10100000ull, 100, 0x0411, "TestAP-WEP", NULL, 0);
	assert(sw_wifi_parse_packet(pkt, n, 105, NULL, 1100, &wf) == 1);
	assert(wf.sec_class == SW_SEC_WEP);
	assert((wf.sec_flags & SW_AUDIT_FLAG_WEP) != 0);

	/* 3. WPA1 / TKIP */
	size_t ilen = build_wpa1_ie(ies, 2, 2, 2);

	n = build_beacon(pkt, sizeof(pkt), 0x08, bssid, 12, 10200000ull, 100, 0x0411, "TestAP-WPA1", ies, ilen);
	assert(sw_wifi_parse_packet(pkt, n, 105, NULL, 1200, &wf) == 1);
	assert(wf.sec_class == SW_SEC_WPA1_TKIP);
	assert((wf.sec_flags & SW_AUDIT_FLAG_WPA1) != 0);
	assert((wf.sec_flags & SW_AUDIT_FLAG_TKIP) != 0);

	/* 4. WPA2-PSK (PMF disabled + WPS unlocked) */
	const uint8_t pw_ccmp[1] = { 4 };
	const uint8_t akm_psk[1] = { 2 };

	ilen = build_rsn_ie(ies, 4, pw_ccmp, 1, akm_psk, 1, 0x0000);
	ilen += build_wps_ie(ies + ilen, 0);
	n = build_beacon(pkt, sizeof(pkt), 0x08, bssid, 13, 10300000ull, 100, 0x0411, "TestAP-WPA2-PSK", ies, ilen);
	assert(sw_wifi_parse_packet(pkt, n, 105, NULL, 1300, &wf) == 1);
	assert(wf.sec_class == SW_SEC_WPA2_PSK);
	assert(wf.pmf == SW_PMF_DISABLED);
	assert((wf.sec_flags & SW_AUDIT_FLAG_WPS) != 0);
	assert((wf.sec_flags & SW_AUDIT_FLAG_WPS_LOCKED) == 0);
	assert((wf.sec_flags & SW_AUDIT_FLAG_NO_PMF) != 0);

	/* 5. WPA2-Enterprise (PMF required + WPS locked) */
	const uint8_t akm_eap[1] = { 1 };

	ilen = build_rsn_ie(ies, 4, pw_ccmp, 1, akm_eap, 1, 0x00c0); /* MFPR + MFPC */
	ilen += build_wps_ie(ies + ilen, 1);
	n = build_beacon(pkt, sizeof(pkt), 0x05, bssid, 14, 10400000ull, 100, 0x0411, "TestAP-WPA2-Ent", ies, ilen);
	assert(sw_wifi_parse_packet(pkt, n, 105, NULL, 1400, &wf) == 1);
	assert(wf.sec_class == SW_SEC_WPA2_ENT);
	assert(wf.pmf == SW_PMF_REQUIRED);
	assert((wf.sec_flags & SW_AUDIT_FLAG_WPS_LOCKED) != 0);
	assert((wf.sec_flags & SW_AUDIT_FLAG_NO_PMF) == 0);

	/* 6. WPA3-Transition (PSK + SAE, PMF capable) */
	const uint8_t akm_trans[2] = { 2, 8 };

	ilen = build_rsn_ie(ies, 4, pw_ccmp, 1, akm_trans, 2, 0x0080); /* MFPC only */
	n = build_beacon(pkt, sizeof(pkt), 0x08, bssid, 15, 10500000ull, 100, 0x0411, "TestAP-WPA3-Trans", ies, ilen);
	assert(sw_wifi_parse_packet(pkt, n, 105, NULL, 1500, &wf) == 1);
	assert(wf.sec_class == SW_SEC_WPA3_TRANS);
	assert(wf.pmf == SW_PMF_CAPABLE);

	/* 7. WPA3-SAE (SAE only, PMF required) */
	const uint8_t akm_sae[1] = { 8 };

	ilen = build_rsn_ie(ies, 4, pw_ccmp, 1, akm_sae, 1, 0x00c0);
	n = build_beacon(pkt, sizeof(pkt), 0x08, bssid, 16, 10600000ull, 100, 0x0411, "TestAP-WPA3-SAE", ies, ilen);
	assert(sw_wifi_parse_packet(pkt, n, 105, NULL, 1600, &wf) == 1);
	assert(wf.sec_class == SW_SEC_WPA3_SAE);
	assert(wf.pmf == SW_PMF_REQUIRED);

	/* 8. OWE (Opportunistic Wireless Encryption, PMF required) */
	const uint8_t akm_owe[1] = { 18 };

	ilen = build_rsn_ie(ies, 4, pw_ccmp, 1, akm_owe, 1, 0x00c0);
	n = build_beacon(pkt, sizeof(pkt), 0x08, bssid, 17, 10700000ull, 100, 0x0411, "TestAP-OWE", ies, ilen);
	assert(sw_wifi_parse_packet(pkt, n, 105, NULL, 1700, &wf) == 1);
	assert(wf.sec_class == SW_SEC_OWE);
	assert(wf.pmf == SW_PMF_REQUIRED);

	/* 9. Malformed / truncated RSN IE (huge pw_cnt=65535) must not crash or read OOB under ASAN */
	uint8_t bad_rsn[] = { 48, 8, 1, 0, 0x00, 0x0f, 0xac, 4, 0xff, 0xff };

	n = build_beacon(pkt, sizeof(pkt), 0x08, bssid, 18, 10800000ull, 100, 0x0411, "TestAP-Fuzz", bad_rsn, sizeof(bad_rsn));
	assert(sw_wifi_parse_packet(pkt, n, 105, NULL, 1800, &wf) == 1);
	assert(wf.has_ap_meta == 1);
}

static void test_evil_twin_detection(void)
{
	struct sw_engine *e = calloc(1, sizeof(*e));

	assert(e != NULL);
	sw_engine_init(e, NULL);

	/* Empty engine summary must be honest N/A */
	struct sw_audit_summary sum0;

	sw_audit_compute_summary_locked(e, &sum0);
	assert(sum0.audited_aps == 0);
	assert(strcmp(sum0.grade, "N/A") == 0);

	/* 1. Steady legitimate WPA3-SAE AP -> zero false positives */
	struct sw_wifi_frame f;
	const uint8_t bssid_legit[6] = { 0x02, 0x00, 0x00, 0x00, 0x02, 0x01 };

	for (int i = 0; i < 6; i++) {
		memset(&f, 0, sizeof(f));
		f.ts_ms = 10000u + (uint64_t)i * 100u;
		f.band = SW_BAND_5G;
		f.freq_mhz = 5180;
		f.channel = 36;
		f.rssi_dbm = (int8_t)(-58 + (i % 2));
		f.subtype = 0x08;
		f.has_seq = 1;
		f.seq_num = (uint16_t)(100 + i);
		f.has_ap_meta = 1;
		f.tsf_us = 20000000ull + (uint64_t)i * 102400ull;
		f.beacon_int = 100;
		f.sec_class = SW_SEC_WPA3_SAE;
		f.pmf = SW_PMF_REQUIRED;
		f.sec_flags = SW_AUDIT_FLAG_PRIVACY | SW_AUDIT_FLAG_RSN;
		f.has_rf_fp = 1;
		f.cfo_hz = 250.0f;
		f.csi_delta = 0.05f;
		memcpy(f.sa, bssid_legit, 6);
		memcpy(f.bssid, bssid_legit, 6);
		snprintf(f.ssid, sizeof(f.ssid), "TestAP-Corp");
		f.ssid_len = (int)strlen(f.ssid);
		sw_engine_on_wifi(e, &f);
	}
	assert(e->st.cat_hits[SW_CAT_EVIL_TWIN] == 0);
	assert(e->audit_aps[0].et_flagged == 0);
	assert(e->audit_aps[0].score == 100);

	/* 2. Single AP reboot (TSF reset alone on separate AP) must NOT false-trigger (< 50 conf) */
	const uint8_t bssid_reboot[6] = { 0x02, 0x00, 0x00, 0x00, 0x02, 0x02 };

	memset(&f, 0, sizeof(f));
	f.ts_ms = 20000u;
	f.band = SW_BAND_2G;
	f.freq_mhz = 2437;
	f.channel = 6;
	f.rssi_dbm = -62;
	f.subtype = 0x08;
	f.has_seq = 1;
	f.seq_num = 50;
	f.has_ap_meta = 1;
	f.tsf_us = 90000000ull;
	f.beacon_int = 100;
	f.sec_class = SW_SEC_WPA2_PSK;
	f.pmf = SW_PMF_CAPABLE;
	f.sec_flags = SW_AUDIT_FLAG_PRIVACY | SW_AUDIT_FLAG_RSN;
	memcpy(f.sa, bssid_reboot, 6);
	memcpy(f.bssid, bssid_reboot, 6);
	snprintf(f.ssid, sizeof(f.ssid), "TestAP-Reboot");
	f.ssid_len = (int)strlen(f.ssid);
	sw_engine_on_wifi(e, &f);

	f.ts_ms = 25000u;
	f.seq_num = 51;
	f.tsf_us = 100000ull; /* TSF reset after reboot, same channel/RSSI/BI/security */
	sw_engine_on_wifi(e, &f);
	assert(e->st.cat_hits[SW_CAT_EVIL_TWIN] == 0);

	/* 3. Spoofed-MAC Evil-Twin: TSF reset + RSSI jump + channel jump + seq anomaly */
	const uint8_t bssid_spoof[6] = { 0x02, 0x00, 0x00, 0x00, 0x02, 0x03 };

	for (int i = 0; i < 4; i++) {
		memset(&f, 0, sizeof(f));
		f.ts_ms = 30000u + (uint64_t)i * 100u;
		f.band = SW_BAND_2G;
		f.freq_mhz = 2412;
		f.channel = 1;
		f.rssi_dbm = -72;
		f.subtype = 0x08;
		f.has_seq = 1;
		f.seq_num = (uint16_t)(200 + i);
		f.has_ap_meta = 1;
		f.tsf_us = 50000000ull + (uint64_t)i * 102400ull;
		f.beacon_int = 100;
		f.sec_class = SW_SEC_WPA2_PSK;
		f.pmf = SW_PMF_CAPABLE;
		f.sec_flags = SW_AUDIT_FLAG_PRIVACY | SW_AUDIT_FLAG_RSN;
		memcpy(f.sa, bssid_spoof, 6);
		memcpy(f.bssid, bssid_spoof, 6);
		snprintf(f.ssid, sizeof(f.ssid), "TestAP-Office");
		f.ssid_len = (int)strlen(f.ssid);
		sw_engine_on_wifi(e, &f);
	}
	/* Inject spoofed beacon from attacker AP with same BSSID */
	f.ts_ms = 30450u;
	f.freq_mhz = 2462;
	f.channel = 11;
	f.rssi_dbm = -40; /* +32 dB RSSI split */
	f.seq_num = 1800; /* interleaved sequence space */
	f.tsf_us = 200000ull; /* TSF reset */
	f.beacon_int = 50; /* BI mismatch */
	sw_engine_on_wifi(e, &f);

	assert(e->st.cat_hits[SW_CAT_EVIL_TWIN] == 1);
	/* Out-of-order earlier timestamp must NOT bypass 120 s cooldown via unsigned underflow */
	f.ts_ms = 30100u;
	sw_engine_on_wifi(e, &f);
	assert(e->st.cat_hits[SW_CAT_EVIL_TWIN] == 1);
	int found_spoof = 0;

	for (int i = 0; i < SW_MAX_AUDIT_APS; i++) {
		if (e->audit_aps[i].used && memcmp(e->audit_aps[i].bssid, bssid_spoof, 6) == 0) {
			found_spoof = 1;
			assert(e->audit_aps[i].et_flagged == 1);
			assert(e->audit_aps[i].et_confidence >= 80);
			assert((e->audit_aps[i].et_evidence & SW_ET_EVID_TSF_RESET) != 0);
			assert((e->audit_aps[i].et_evidence & SW_ET_EVID_CHAN_JUMP) != 0);
			assert((e->audit_aps[i].et_evidence & SW_ET_EVID_RSSI_SPLIT) != 0);
			assert((e->audit_aps[i].et_evidence & SW_ET_EVID_BI_MISMATCH) != 0);
			assert((e->audit_aps[i].et_evidence & SW_ET_EVID_SEQ_ANOMALY) != 0);
		}
	}
	assert(found_spoof == 1);

	/* 4. RF/CSI/CFO fingerprint delta + BI mismatch on previously steady legit AP */
	memset(&f, 0, sizeof(f));
	f.ts_ms = 40000u;
	f.band = SW_BAND_5G;
	f.freq_mhz = 5180;
	f.channel = 36;
	f.rssi_dbm = -57;
	f.subtype = 0x08;
	f.has_ap_meta = 1;
	f.tsf_us = 50000000ull;
	f.beacon_int = 120;
	f.sec_class = SW_SEC_WPA3_SAE;
	f.pmf = SW_PMF_REQUIRED;
	f.sec_flags = SW_AUDIT_FLAG_PRIVACY | SW_AUDIT_FLAG_RSN;
	f.has_rf_fp = 1;
	f.cfo_hz = 12500.0f;
	f.csi_delta = 0.62f;
	memcpy(f.sa, bssid_legit, 6);
	memcpy(f.bssid, bssid_legit, 6);
	snprintf(f.ssid, sizeof(f.ssid), "TestAP-Corp");
	f.ssid_len = (int)strlen(f.ssid);
	sw_engine_on_wifi(e, &f);
	assert(e->audit_aps[0].et_flagged == 1);
	assert((e->audit_aps[0].et_evidence & SW_ET_EVID_RF_CSI_DELTA) != 0);

	/* 5. Cross-BSSID SSID security downgrade (different BSSID advertising OPEN for TestAP-Corp) */
	const uint8_t bssid_rogue[6] = { 0x02, 0x00, 0x00, 0x00, 0x02, 0x99 };

	memset(&f, 0, sizeof(f));
	f.ts_ms = 41000u;
	f.band = SW_BAND_2G;
	f.freq_mhz = 2437;
	f.channel = 6;
	f.rssi_dbm = -48;
	f.subtype = 0x08;
	f.has_ap_meta = 1;
	f.tsf_us = 500000ull;
	f.beacon_int = 100;
	f.sec_class = SW_SEC_OPEN;
	f.pmf = SW_PMF_DISABLED;
	f.sec_flags = SW_AUDIT_FLAG_OPEN;
	memcpy(f.sa, bssid_rogue, 6);
	memcpy(f.bssid, bssid_rogue, 6);
	snprintf(f.ssid, sizeof(f.ssid), "TestAP-Corp");
	f.ssid_len = (int)strlen(f.ssid);
	sw_engine_on_wifi(e, &f);

	int found_rogue = 0;

	for (int i = 0; i < SW_MAX_AUDIT_APS; i++) {
		if (e->audit_aps[i].used && memcmp(e->audit_aps[i].bssid, bssid_rogue, 6) == 0) {
			found_rogue = 1;
			assert(e->audit_aps[i].et_flagged == 1);
			assert(e->audit_aps[i].et_confidence >= 55);
			assert((e->audit_aps[i].et_evidence & SW_ET_EVID_SEC_MISMATCH) != 0);
		}
	}
	assert(found_rogue == 1);

	/* 6. Passive ESB status JSON ingestion & audit JSON serialization */
	const char *esb_json =
		"{\"state\":\"running\",\"hid_audit\":{\"hid_devices\":2,"
		"\"unencrypted_devices\":1,\"mousejack_exposed\":1}}";
	assert(sw_audit_ingest_esb_json(e, esb_json, 42000u) == 0);

	char *jbuf = malloc(32768);

	assert(jbuf != NULL);
	struct sw_sb sb;

	sw_sb_init(&sb, jbuf, 32768);
	sw_json_audit(e, &sb);
	assert(!sb.truncated);
	assert(strstr(sb.buf, "\"passive_only\":true") != NULL);
	assert(strstr(sb.buf, "\"mousejack_exposed\":1") != NULL);
	assert(strstr(sb.buf, "\"TSF_RESET\"") != NULL);
	assert(strstr(sb.buf, "\"RF_CSI_DELTA\"") != NULL);

	sw_sb_init(&sb, jbuf, 32768);
	sw_json_snapshot(e, &sb, "127.0.0.1:57018", "test", "none", "none", 0);
	assert(!sb.truncated);
	assert(strstr(sb.buf, "\"status\":{") != NULL);
	assert(strstr(sb.buf, "\"audit\":{") != NULL);
	free(jbuf);

	/* 7. Polling configured ESB status file clears stale state once file is removed */
	char tmp_path[] = "/tmp/w1700k-audit-esb-XXXXXX";
	int fd = mkstemp(tmp_path);

	assert(fd >= 0);
	FILE *tf = fdopen(fd, "w");

	assert(tf != NULL);
	fputs(esb_json, tf);
	fclose(tf);

	sw_audit_set_esb_status_path(e, tmp_path);
	sw_audit_poll_esb_status(e, 50000u);
	assert(e->esb_audit.available == 1);
	assert(e->esb_audit.mousejack_exposed == 1);
	/* Same-ms poll must be throttled even after unlink */
	assert(unlink(tmp_path) == 0);
	sw_audit_poll_esb_status(e, 50000u);
	assert(e->esb_audit.available == 1);
	/* After poll interval (>= 2000 ms), missing ESB status file resets available & counts to 0 */
	sw_audit_poll_esb_status(e, 53000u);
	assert(e->esb_audit.available == 0);
	assert(e->esb_audit.hid_devices == 0);
	assert(e->esb_audit.unencrypted_devices == 0);
	assert(e->esb_audit.mousejack_exposed == 0);
	assert(e->esb_audit.updated_ms == 53000u);

	sw_engine_destroy(e);
	free(e);
}

static void fill_logitech_cksum(uint8_t *p, int len)
{
	uint8_t s = 0;

	for (int i = 0; i < len - 1; i++)
		s = (uint8_t)(s + p[i]);
	p[len - 1] = (uint8_t)(-s);
}

static void test_esb_passive_hid_classifier(void)
{
	struct esb_packet pkt;
	struct esb_hid_info hi;

	/* 1. Logitech Unifying unencrypted keyboard (0xC1, 10B, valid checksum) */
	memset(&pkt, 0, sizeof(pkt));
	pkt.kind = ESB_ENHANCED;
	pkt.addr_len = 5;
	pkt.addr[0] = 0x12; pkt.addr[1] = 0x34; pkt.addr[2] = 0x56; pkt.addr[3] = 0x78; pkt.addr[4] = 0x01;
	pkt.crc_len = 2;
	pkt.payload_len = 10;
	pkt.payload[0] = 0x00;
	pkt.payload[1] = 0xC1;
	pkt.payload[2] = 0x00;
	pkt.payload[3] = 0x04; /* HID key 'a' */
	fill_logitech_cksum(pkt.payload, 10);

	esb_classify_hid(&pkt, 2000000, &hi);
	assert(hi.detected == 1);
	assert(hi.unencrypted == 1);
	assert(hi.mousejack_exposure == 1);
	assert(strcmp(hi.vendor, "Logitech-Unifying") == 0);

	/* 2. Bad checksum must NOT trigger */
	pkt.payload[9] ^= 0x01;
	esb_classify_hid(&pkt, 2000000, &hi);
	assert(hi.detected == 0);
	assert(hi.unencrypted == 0);
	assert(hi.mousejack_exposure == 0);

	/* 3. Logitech Unifying AES-128 encrypted keyboard (0xD3, 22B) -> detected, NOT unencrypted */
	memset(&pkt, 0, sizeof(pkt));
	pkt.kind = ESB_ENHANCED;
	pkt.addr_len = 5;
	pkt.addr[0] = 0x12; pkt.addr[1] = 0x34; pkt.addr[2] = 0x56; pkt.addr[3] = 0x78; pkt.addr[4] = 0x02;
	pkt.crc_len = 2;
	pkt.payload_len = 22;
	pkt.payload[0] = 0x00;
	pkt.payload[1] = 0xD3;
	for (int i = 2; i < 21; i++)
		pkt.payload[i] = (uint8_t)(i * 7);
	fill_logitech_cksum(pkt.payload, 22);

	esb_classify_hid(&pkt, 2000000, &hi);
	assert(hi.detected == 1);
	assert(hi.unencrypted == 0);
	assert(hi.mousejack_exposure == 0);
	assert(strcmp(hi.vendor, "Logitech-Unifying") == 0);

	/* 4. Microsoft 2.4 GHz unencrypted HID (0x0A, 0x78, 19B, XOR == 0xFF) */
	memset(&pkt, 0, sizeof(pkt));
	pkt.kind = ESB_ENHANCED;
	pkt.addr_len = 5;
	pkt.addr[0] = 0xaa; pkt.addr[1] = 0xbb; pkt.addr[2] = 0xcc; pkt.addr[3] = 0xdd; pkt.addr[4] = 0x01;
	pkt.crc_len = 2;
	pkt.payload_len = 19;
	pkt.payload[0] = 0x0A;
	pkt.payload[1] = 0x78;
	uint8_t x = 0;

	for (int i = 0; i < 18; i++)
		x ^= pkt.payload[i];
	pkt.payload[18] = (uint8_t)(x ^ 0xFFu);

	esb_classify_hid(&pkt, 2000000, &hi);
	assert(hi.detected == 1);
	assert(hi.unencrypted == 1);
	assert(hi.mousejack_exposure == 1);
	assert(strcmp(hi.vendor, "Microsoft-HID") == 0);

	/* 5. Generic non-HID ESB telemetry -> zero false positives */
	memset(&pkt, 0, sizeof(pkt));
	pkt.kind = ESB_ENHANCED;
	pkt.addr_len = 5;
	pkt.crc_len = 2;
	pkt.payload_len = 8;
	memcpy(pkt.payload, "TELM1234", 8);
	esb_classify_hid(&pkt, 2000000, &hi);
	assert(hi.detected == 0);
	assert(hi.mousejack_exposure == 0);

	/* 6. Tracker counts + JSON serialization */
	struct esb_tracker *trk = esb_track_new(NULL);

	assert(trk != NULL);
	struct esb_rx_meta meta;

	memset(&meta, 0, sizeof(meta));
	meta.rate_bps = 2000000;
	meta.channel = 5;
	meta.t_ns = 1000000000ull;

	/* Feed 2 packets of unencrypted Unifying mouse (0xC2) to confirm */
	memset(&pkt, 0, sizeof(pkt));
	pkt.kind = ESB_ENHANCED;
	pkt.addr_len = 5;
	pkt.addr[0] = 0x02; pkt.addr[1] = 0x11; pkt.addr[2] = 0x22; pkt.addr[3] = 0x33; pkt.addr[4] = 0x44;
	pkt.crc_len = 2;
	pkt.payload_len = 10;
	pkt.payload[0] = 0x00;
	pkt.payload[1] = 0xC2;
	pkt.payload[2] = 0x01;
	fill_logitech_cksum(pkt.payload, 10);
	esb_track_add(trk, &pkt, &meta);
	meta.t_ns += 10000000ull;
	esb_track_add(trk, &pkt, &meta);

	/* Feed 2 packets of AES-encrypted Unifying keyboard (0xD3) to confirm */
	memset(&pkt, 0, sizeof(pkt));
	pkt.kind = ESB_ENHANCED;
	pkt.addr_len = 5;
	pkt.addr[0] = 0x02; pkt.addr[1] = 0x11; pkt.addr[2] = 0x22; pkt.addr[3] = 0x33; pkt.addr[4] = 0x55;
	pkt.crc_len = 2;
	pkt.payload_len = 22;
	pkt.payload[0] = 0x00;
	pkt.payload[1] = 0xD3;
	fill_logitech_cksum(pkt.payload, 22);
	esb_track_add(trk, &pkt, &meta);
	meta.t_ns += 10000000ull;
	esb_track_add(trk, &pkt, &meta);

	int h_cnt = 0, u_cnt = 0, m_cnt = 0;

	esb_track_hid_counts(trk, &h_cnt, &u_cnt, &m_cnt);
	assert(h_cnt == 2);
	assert(u_cnt == 1);
	assert(m_cnt == 1);

	char *tbuf = malloc(16384);

	assert(tbuf != NULL);
	esb_track_json(trk, tbuf, 16384, 0);
	assert(strstr(tbuf, "\"hid_unencrypted\":true") != NULL);
	assert(strstr(tbuf, "\"mousejack_exposure\":true") != NULL);
	assert(strstr(tbuf, "\"hid_unencrypted\":false") != NULL);
	assert(strstr(tbuf, "\"hid_vendor\":\"Logitech-Unifying\"") != NULL);
	free(tbuf);
	esb_track_free(trk);
}

int main(void)
{
	test_security_classification();
	test_evil_twin_detection();
	test_esb_passive_hid_classifier();
	printf("audit_check: all passive security posture, Evil-Twin, and ESB HID tests PASSED\n");
	return 0;
}
