// SPDX-License-Identifier: MIT
/*
 * 16-Channel IEEE 802.15.4-2011 2450 MHz O-QPSK DSSS Decoder & Security Auditor
 * (Zigbee / Thread / Matter, channels 11..26).
 *
 * Implements:
 *   - Official IEEE 802.15.4-2011 §10.2.4.1 Table 82 16x32-chip PN sequences
 *   - Phase-invariant coherent 32-chip complex O-QPSK symbol correlator
 *   - Preamble (0x00000000) + SFD (0xA7) sync + PHR (5..127 B) + exact CRC-16-CCITT (0x8408)
 *   - MAC Frame Control / Addressing, Zigbee NWK/APS (unencrypted NWK, Transport-Key-in-the-clear,
 *     Rogue PAN coordinator), and Thread / 6LoWPAN frame classification
 */
#include "ism_zigbee.h"

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* Official IEEE 802.15.4-2011 Table 82: Symbol 0 chip sequence c0..c31 */
static const uint8_t ZB_SYM0[32] = {
	1, 1, 0, 1, 1, 0, 0, 1,
	1, 1, 0, 0, 0, 0, 1, 1,
	0, 1, 0, 1, 0, 0, 1, 0,
	0, 0, 1, 0, 1, 1, 1, 0
};

static uint8_t        g_pn_bits[16][32];
static float          g_pn_sign[16][32];
static pthread_once_t g_pn_once = PTHREAD_ONCE_INIT;

static void init_pn_tables(void)
{
	for (int s = 0; s < 16; s++) {
		int shift = (s & 7) * 4;
		int inv_odd = (s >= 8) ? 1 : 0;

		for (int i = 0; i < 32; i++) {
			uint8_t b = ZB_SYM0[(i - shift + 32) & 31];

			if (inv_odd && (i & 1))
				b ^= 1u;
			g_pn_bits[s][i] = b;
			g_pn_sign[s][i] = b ? 1.0f : -1.0f;
		}
	}
}

static void ensure_pn_tables(void)
{
	pthread_once(&g_pn_once, init_pn_tables);
}

const uint8_t *ism_zb_pn_table(uint8_t sym)
{
	ensure_pn_tables();
	return g_pn_bits[sym & 0x0fu];
}

static uint16_t rd_le16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/* ---- Channel Mapping & CRC-16-CCITT --------------------------------------------------------- */

uint32_t ism_zb_ch_to_freq_mhz(uint8_t ch)
{
	if (ch < ISM_ZB_CH_MIN || ch > ISM_ZB_CH_MAX)
		return 2405u;
	return 2405u + 5u * (uint32_t)(ch - ISM_ZB_CH_MIN);
}

int ism_zb_freq_to_ch(uint32_t freq_mhz)
{
	if (freq_mhz < 2405u || freq_mhz > 2480u)
		return -1;
	uint32_t d = freq_mhz - 2405u;

	if ((d % 5u) != 0u)
		return -1;
	return (int)(ISM_ZB_CH_MIN + d / 5u);
}

uint16_t ism_zb_crc16(const uint8_t *data, size_t len)
{
	/* IEEE 802.15.4-2011 §7.2.1.9: x^16 + x^12 + x^5 + 1, LSB-first reflected 0x8408, init 0 */
	uint16_t crc = 0x0000u;

	for (size_t i = 0; i < len; i++) {
		crc ^= (uint16_t)data[i];
		for (int b = 0; b < 8; b++) {
			if (crc & 1u)
				crc = (uint16_t)((crc >> 1) ^ 0x8408u);
			else
				crc >>= 1;
		}
	}
	return crc;
}

int ism_zb_crc16_check(const uint8_t *psdu, size_t psdu_len)
{
	if (!psdu || psdu_len < 5u || psdu_len > ISM_ZB_MAX_PSDU)
		return 0;
	uint16_t calc = ism_zb_crc16(psdu, psdu_len - 2u);
	uint16_t rx = rd_le16(psdu + psdu_len - 2u);

	return (calc == rx) ? 1 : 0;
}

/* ---- PAN / Node Tables & Dissector ---------------------------------------------------------- */

void ism_zb_init(struct ism_zb_engine *eng, ism_zb_pkt_cb pkt_cb, void *pkt_ctx)
{
	ensure_pn_tables();
	if (!eng)
		return;
	memset(eng, 0, sizeof(*eng));
	eng->pkt_cb = pkt_cb;
	eng->pkt_ctx = pkt_ctx;
	for (size_t i = 0; i < ISM_ZB_NCH; i++) {
		eng->ch_stats[i].last_rssi_dbm = -100.0f;
		eng->ch_stats[i].noise_dbm = -95.0f;
	}
}

void ism_zb_reset(struct ism_zb_engine *eng)
{
	if (!eng)
		return;
	ism_zb_pkt_cb pcb = eng->pkt_cb;
	void *pctx = eng->pkt_ctx;
	void (*acb)(void *, const char *, const char *, const char *, uint8_t, const char *) = eng->alert_cb;
	void *actx = eng->alert_ctx;

	ism_zb_init(eng, pcb, pctx);
	eng->alert_cb = acb;
	eng->alert_ctx = actx;
}

static struct ism_zb_pan *get_or_alloc_pan(struct ism_zb_engine *eng, uint16_t pan_id,
					   uint8_t ch, uint64_t now_ms)
{
	size_t victim = 0;
	uint64_t oldest = UINT64_MAX;

	for (size_t i = 0; i < ISM_MAX_ZB_PANS; i++) {
		if (eng->pans[i].in_use && eng->pans[i].pan_id == pan_id)
			return &eng->pans[i];
		if (!eng->pans[i].in_use) {
			if (oldest != 0) {
				victim = i;
				oldest = 0;
			}
		} else if (oldest > 0 && eng->pans[i].last_seen_ms < oldest) {
			oldest = eng->pans[i].last_seen_ms;
			victim = i;
		}
	}
	struct ism_zb_pan *p = &eng->pans[victim];

	memset(p, 0, sizeof(*p));
	p->in_use = 1;
	p->pan_id = pan_id;
	p->channel = ch;
	snprintf(p->protocol, sizeof(p->protocol), "802.15.4");
	p->last_seen_ms = now_ms;
	p->last_rssi_dbm = -90.0f;
	return p;
}

static struct ism_zb_node *get_or_alloc_node(struct ism_zb_engine *eng, uint16_t pan_id,
					     int has_short, uint16_t short_addr,
					     int has_ext, const uint8_t ext_addr[8],
					     uint64_t now_ms)
{
	size_t victim = 0;
	uint64_t oldest = UINT64_MAX;

	for (size_t i = 0; i < ISM_MAX_ZB_NODES; i++) {
		struct ism_zb_node *n = &eng->nodes[i];

		if (n->in_use && n->pan_id == pan_id) {
			if (has_ext && n->has_ext && memcmp(n->ext_addr, ext_addr, 8) == 0)
				return n;
			if (has_short && n->has_short && n->short_addr == short_addr)
				return n;
		}
		if (!n->in_use) {
			if (oldest != 0) {
				victim = i;
				oldest = 0;
			}
		} else if (oldest > 0 && n->last_seen_ms < oldest) {
			oldest = n->last_seen_ms;
			victim = i;
		}
	}
	struct ism_zb_node *n = &eng->nodes[victim];

	memset(n, 0, sizeof(*n));
	n->in_use = 1;
	n->pan_id = pan_id;
	n->has_short = has_short;
	n->short_addr = short_addr;
	n->has_ext = has_ext;
	if (has_ext && ext_addr)
		memcpy(n->ext_addr, ext_addr, 8);
	n->last_seen_ms = now_ms;
	return n;
}

static void inspect_zigbee_payload(struct ism_zb_engine *eng, struct ism_zb_pan *pan,
				   const uint8_t *pay, size_t pay_len, uint8_t ch)
{
	if (!pay || pay_len < 2u)
		return;

	/* Check for Thread / 6LoWPAN dispatch bytes when not a Zigbee NWK header:
	 * 0x41 = uncompressed IPv6, 0x60..0x7F = LOWPAN_IPHC, 0x80..0xBF = Mesh, 0xC0..0xFF = Frag */
	uint8_t d0 = pay[0];
	uint16_t nwk_fc = rd_le16(pay);
	uint8_t nwk_type = (uint8_t)(nwk_fc & 0x03u);
	uint8_t nwk_ver = (uint8_t)((nwk_fc >> 2) & 0x0fu);
	int nwk_sec = (int)((nwk_fc >> 9) & 1u);

	if (nwk_ver == 2u && (nwk_type == 0u || nwk_type == 1u) && pay_len >= 8u) {
		/* Zigbee NWK header */
		snprintf(pan->protocol, sizeof(pan->protocol), "Zigbee");
		if (!nwk_sec)
			pan->unencrypted_nwk = 1;

		/* Compute NWK header length (Zigbee Pro §3.3.1.1):
		 * 8B base + optional DstIEEE(bit 11, 8B) + SrcIEEE(bit 12, 8B)
		 * + Multicast Control(bit 8, 1B) + Source Route Subframe(bit 10, 2 + 2*relay_cnt B).
		 * Note: bit 13 is End Device Initiator (flag only, 0 extra header bytes). */
		size_t off = 8u;

		if ((nwk_fc >> 11) & 1u) /* dst IEEE */
			off += 8u;
		if ((nwk_fc >> 12) & 1u) /* src IEEE */
			off += 8u;
		if ((nwk_fc >> 8) & 1u)  /* multicast control */
			off += 1u;
		if ((nwk_fc >> 10) & 1u) { /* source route subframe */
			if (off + 2u > pay_len)
				return;
			uint8_t relay_cnt = pay[off];

			off += 2u + (size_t)relay_cnt * 2u;
		}
		if (off >= pay_len || nwk_type != 0u || nwk_sec)
			return;

		/* Unencrypted Zigbee NWK Data -> inspect APS header */
		const uint8_t *aps = pay + off;
		size_t aps_len = pay_len - off;

		if (aps_len < 3u)
			return;
		uint8_t aps_fc = aps[0];
		uint8_t aps_type = aps_fc & 0x03u;
		uint8_t aps_deliv = (aps_fc >> 2) & 0x03u;
		int aps_sec = (aps_fc >> 5) & 1u;

		if (aps_type == 1u && !aps_sec) {
			/* APS Command frame in the clear!
			 * Layout: [APS FC (1)] + [optional Group(2) if deliv==3] + [APS Counter (1)] + [Cmd ID (1)] */
			size_t cmd_off = 2u + (aps_deliv == 3u ? 2u : 0u);

			if (cmd_off < aps_len) {
				uint8_t cmd_id = aps[cmd_off];

				/* 0x05 = APS Transport-Key command */
				if (cmd_id == 0x05u) {
					int first = !pan->key_in_clear;

					pan->key_in_clear = 1;
					eng->key_in_clear_cnt++;
					if (first && eng->alert_cb) {
						char msg[144];

						snprintf(msg, sizeof(msg),
							 "Unencrypted Zigbee APS Transport-Key on PAN 0x%04X (ch %u)",
							 (unsigned)pan->pan_id, (unsigned)ch);
						eng->alert_cb(eng->alert_ctx, "high", "zigbee",
							      "zigbee_key_in_clear", ch, msg);
					}
				}
			}
		}
		return;
	}

	if (d0 == 0x41u || (d0 >= 0x60u && d0 <= 0x7fu) || (d0 >= 0x80u && d0 <= 0xbfu)) {
		snprintf(pan->protocol, sizeof(pan->protocol), "Thread/6LoWPAN");
	}
}

static void inspect_mac_frame(struct ism_zb_engine *eng, const struct ism_zb_pkt *pkt,
			      uint64_t now_ms)
{
	if (pkt->psdu_len < 5u)
		return;
	const uint8_t *f = pkt->psdu;
	size_t body_len = pkt->psdu_len - 2u; /* strip 2-byte FCS */
	uint16_t fc = rd_le16(f);
	uint8_t ftype = (uint8_t)(fc & 0x07u);
	int sec_en = (int)((fc >> 3) & 1u);
	int pan_comp = (int)((fc >> 6) & 1u);
	uint8_t dst_mode = (uint8_t)((fc >> 10) & 0x03u);
	uint8_t src_mode = (uint8_t)((fc >> 14) & 0x03u);

	if (ftype == 0u)
		eng->beacons++;
	else if (ftype == 1u)
		eng->data_pkts++;
	else if (ftype == 2u)
		eng->ack_pkts++;
	else if (ftype == 3u)
		eng->cmd_pkts++;

	size_t off = 3u; /* FCF(2) + Seq(1) */
	int have_dst_pan = 0, have_src_pan = 0;
	uint16_t dst_pan = 0, src_pan = 0;
	int have_src_short = 0, have_src_ext = 0;
	uint16_t src_short = 0;
	uint8_t src_ext[8] = { 0 };

	if (dst_mode == 2u) {
		if (off + 4u > body_len)
			return;
		dst_pan = rd_le16(f + off);
		have_dst_pan = 1;
		off += 4u;
	} else if (dst_mode == 3u) {
		if (off + 10u > body_len)
			return;
		dst_pan = rd_le16(f + off);
		have_dst_pan = 1;
		off += 10u;
	}

	if (src_mode == 2u) {
		if (!pan_comp || !have_dst_pan) {
			if (off + 2u > body_len)
				return;
			src_pan = rd_le16(f + off);
			have_src_pan = 1;
			off += 2u;
		} else {
			src_pan = dst_pan;
			have_src_pan = 1;
		}
		if (off + 2u > body_len)
			return;
		src_short = rd_le16(f + off);
		have_src_short = 1;
		off += 2u;
	} else if (src_mode == 3u) {
		if (!pan_comp || !have_dst_pan) {
			if (off + 2u > body_len)
				return;
			src_pan = rd_le16(f + off);
			have_src_pan = 1;
			off += 2u;
		} else {
			src_pan = dst_pan;
			have_src_pan = 1;
		}
		if (off + 8u > body_len)
			return;
		memcpy(src_ext, f + off, 8u);
		have_src_ext = 1;
		off += 8u;
	}

	uint16_t pan_id = have_src_pan ? src_pan : (have_dst_pan ? dst_pan : 0xffffu);

	if (pan_id == 0xffffu)
		return;

	struct ism_zb_pan *pan = get_or_alloc_pan(eng, pan_id, pkt->channel, now_ms);

	pan->pkts++;
	pan->last_seen_ms = now_ms;
	pan->last_rssi_dbm = pkt->rssi_dbm;

	if (have_src_short || have_src_ext) {
		struct ism_zb_node *node = get_or_alloc_node(
			eng, pan_id, have_src_short, src_short, have_src_ext, src_ext, now_ms);

		node->channel = pkt->channel;
		node->last_frame_type = ftype;
		node->last_rssi_dbm = pkt->rssi_dbm;
		node->pkts++;
		node->last_seen_ms = now_ms;
	}

	/* MAC Beacon (ftype == 0): track coordinator & detect Rogue PAN conflicts */
	if (ftype == 0u) {
		pan->beacons++;
		int conflict = 0;

		/* IEEE 802.15.4 §5.2.2.1 Beacon Fields:
		 * Superframe(2) + GTS Spec(1) + [GTS Dir(1) + GTS List(3*cnt) if cnt>0] +
		 * Pending Addr Spec(1) + Pending Short(2*s) + Pending Ext(8*e) + Beacon Payload */
		if (!sec_en && off + 4u <= body_len) {
			uint8_t gts_cnt = f[off + 2u] & 0x07u;
			size_t pend_off = off + 3u + (gts_cnt ? (1u + (size_t)gts_cnt * 3u) : 0u);

			if (pend_off < body_len) {
				uint8_t pend_spec = f[pend_off];
				uint8_t pend_s = pend_spec & 0x07u;
				uint8_t pend_e = (pend_spec >> 4) & 0x07u;
				size_t bpay_off = pend_off + 1u + (size_t)pend_s * 2u + (size_t)pend_e * 8u;

				if (bpay_off + 11u <= body_len && f[bpay_off] == 0x00u) {
					/* Zigbee Beacon payload: [proto=0x00][stack:4|ver:4][flags][ext_pan:8] */
					const uint8_t *epid = f + bpay_off + 3u;

					snprintf(pan->protocol, sizeof(pan->protocol), "Zigbee");
					if (pan->has_ext_pan && memcmp(pan->ext_pan_id, epid, 8u) != 0)
						conflict = 1;
					if (!pan->has_ext_pan) {
						memcpy(pan->ext_pan_id, epid, 8u);
						pan->has_ext_pan = 1;
					}
				}
			}
		}

		/* Channel conflict for same PAN ID is always a Rogue PAN indicator */
		if (pan->channel != pkt->channel)
			conflict = 1;

		/* Track PAN coordinator (short 0x0000 or first beacon sender); avoid false positives
		 * on normal multi-router Zigbee meshes that share the same Extended PAN ID & channel. */
		if (have_src_short && !pan->has_coord_short) {
			pan->coord_short = src_short;
			pan->has_coord_short = 1;
		}
		if (have_src_ext) {
			if (pan->has_coord_ext && (!have_src_short || src_short == 0x0000u) &&
			    memcmp(pan->coord_ext, src_ext, 8u) != 0)
				conflict = 1;
			if (!pan->has_coord_ext) {
				memcpy(pan->coord_ext, src_ext, 8u);
				pan->has_coord_ext = 1;
			}
		}
		if (conflict) {
			int first = !pan->rogue_pan;

			pan->rogue_pan = 1;
			eng->rogue_pan_cnt++;
			if (first && eng->alert_cb) {
				char msg[144];

				snprintf(msg, sizeof(msg),
					 "Rogue IEEE 802.15.4 PAN coordinator conflict on PAN 0x%04X (ch %u)",
					 (unsigned)pan->pan_id, (unsigned)pkt->channel);
				eng->alert_cb(eng->alert_ctx, "high", "zigbee",
					      "zigbee_rogue_pan", pkt->channel, msg);
			}
		}
	} else if (ftype == 1u && !sec_en && off < body_len) {
		inspect_zigbee_payload(eng, pan, f + off, body_len - off, pkt->channel);
	}
}

/* ---- Phase-Invariant Coherent 32-Chip O-QPSK Correlator ------------------------------------- */

static uint8_t correlate_symbol(const float *re, const float *im, size_t start,
				size_t spc, float *norm_score_out)
{
	float energy = 0.0f;
	float best_c2 = -1.0f;
	uint8_t best_sym = 0u;

	float xr[32], xi[32];

	for (int k = 0; k < 32; k++) {
		size_t idx = start + (size_t)k * spc;

		xr[k] = re[idx];
		xi[k] = im[idx];
		energy += xr[k] * xr[k] + xi[k] * xi[k];
	}
	if (energy <= 1e-12f) {
		*norm_score_out = 0.0f;
		return 0u;
	}

	/* For each of the 16 PN symbols:
	 * Even chip k=2j: R[k] = a[k] (real)
	 * Odd chip  k=2j+1: R[k] = j * a[k] (imag)
	 * corr = sum conj(R[k]) * x[k]
	 *   corr_re = sum_even(a[k]*xr[k]) + sum_odd(a[k]*xi[k])
	 *   corr_im = sum_even(a[k]*xi[k]) - sum_odd(a[k]*xr[k])
	 */
	for (int s = 0; s < 16; s++) {
		const float *a = g_pn_sign[s];
		float cr = 0.0f, ci = 0.0f;

		for (int k = 0; k < 32; k += 2) {
			float ae = a[k];
			float ao = a[k + 1];

			cr += ae * xr[k] + ao * xi[k + 1];
			ci += ae * xi[k] - ao * xr[k + 1];
		}
		float c2 = cr * cr + ci * ci;

		if (c2 > best_c2) {
			best_c2 = c2;
			best_sym = (uint8_t)s;
		}
	}
	*norm_score_out = best_c2 / (32.0f * energy);
	return best_sym;
}

int ism_zb_demod_bb(struct ism_zb_engine *eng,
		    const float *iq_re, const float *iq_im, size_t n_samples,
		    uint32_t fs_hz, uint8_t ch, float rssi_dbm, float noise_dbm,
		    uint64_t now_ms, uint64_t ts_ns)
{
	ensure_pn_tables();
	if (!eng || !iq_re || !iq_im || ch < ISM_ZB_CH_MIN || ch > ISM_ZB_CH_MAX)
		return 0;
	if (fs_hz < 2000000u || (fs_hz % 2000000u) != 0u)
		return 0;

	size_t spc = (size_t)(fs_hz / 2000000u);  /* samples per chip (4 @ 8 Msps) */
	size_t spsym = spc * 32u;                 /* samples per 32-chip symbol (128 @ 8 Msps) */

	if (n_samples < spsym * 18u)              /* min: 4 preamble + 2 SFD + 2 PHR + 10 PSDU */
		return 0;

	int decoded = 0;
	size_t decoded_ends[16];
	size_t n_ends = 0;
	/* Search all chip-peak phases over 2*Tc (= 2*spc) so both fractional chip and even/odd I/Q align */
	size_t n_phases = spc * 2u;

	for (size_t ph = 0; ph < n_phases; ph++) {
		/* Step across the buffer in 1-chip increments? No: symbol alignment can start on any
		 * even chip boundary (0, 2, 4, ..., 30) relative to ph, i.e., 16 half-symbol offsets!
		 * Scan 2-chip steps (2*spc) for SFD lock, then decode locked symbols at spsym stride! */
		size_t stride = spc * 2u;
		size_t max_pos = n_samples - spsym * 12u;

		for (size_t pos = ph; pos + spsym * 12u <= n_samples; pos += stride) {
			if (pos > max_pos)
				break;
			float sc0 = 0.0f;
			uint8_t s0 = correlate_symbol(iq_re, iq_im, pos, spc, &sc0);

			/* Quick reject: look for SFD low nibble (0x7) preceded by preamble 0x0 */
			if (s0 != 0x07u || sc0 < 0.42f)
				continue;

			/* Check SFD high nibble (0xA) right after */
			float sc1 = 0.0f;
			uint8_t s1 = correlate_symbol(iq_re, iq_im, pos + spsym, spc, &sc1);

			if (s1 != 0x0au || sc1 < 0.42f)
				continue;

			/* Verify at least 2 preamble 0x0 symbols immediately preceding SFD */
			if (pos < spsym * 2u)
				continue;
			float scp1 = 0.0f, scp2 = 0.0f;
			uint8_t sp1 = correlate_symbol(iq_re, iq_im, pos - spsym, spc, &scp1);
			uint8_t sp2 = correlate_symbol(iq_re, iq_im, pos - spsym * 2u, spc, &scp2);

			if (sp1 != 0u || sp2 != 0u || scp1 < 0.35f || scp2 < 0.35f)
				continue;

			/* Decode PHR (1 byte = 2 symbols, LSB nibble first) */
			size_t phr_pos = pos + spsym * 2u;

			if (phr_pos + spsym * 2u > n_samples)
				continue;
			float sc_lo = 0.0f, sc_hi = 0.0f;
			uint8_t n_lo = correlate_symbol(iq_re, iq_im, phr_pos, spc, &sc_lo);
			uint8_t n_hi = correlate_symbol(iq_re, iq_im, phr_pos + spsym, spc, &sc_hi);
			uint8_t phr = (uint8_t)(n_lo | (n_hi << 4));

			if ((phr & 0x80u) != 0u)
				continue;
			size_t psdu_len = (size_t)(phr & 0x7fu);

			if (psdu_len < 5u || psdu_len > ISM_ZB_MAX_PSDU)
				continue;

			size_t psdu_pos = phr_pos + spsym * 2u;
			size_t end_pos = psdu_pos + psdu_len * 2u * spsym;

			if (end_pos > n_samples)
				continue;

			uint8_t psdu[ISM_ZB_MAX_PSDU];

			for (size_t bi = 0; bi < psdu_len; bi++) {
				float sl = 0.0f, sh = 0.0f;
				size_t bp = psdu_pos + bi * 2u * spsym;
				uint8_t lo = correlate_symbol(iq_re, iq_im, bp, spc, &sl);
				uint8_t hi = correlate_symbol(iq_re, iq_im, bp + spsym, spc, &sh);

				psdu[bi] = (uint8_t)(lo | (hi << 4));
			}

			if (!ism_zb_crc16_check(psdu, psdu_len)) {
				eng->crc_err_pkts++;
				continue;
			}

			/* Deduplicate identical frame across adjacent phases */
			int dup = 0;

			for (size_t di = 0; di < n_ends; di++) {
				size_t diff = (end_pos > decoded_ends[di])
						      ? (end_pos - decoded_ends[di])
						      : (decoded_ends[di] - end_pos);
				if (diff <= spsym * 2u) {
					dup = 1;
					break;
				}
			}
			if (dup) {
				pos = end_pos;
				continue;
			}
			if (n_ends < 16u)
				decoded_ends[n_ends++] = end_pos;

			struct ism_zb_pkt pkt;

			memset(&pkt, 0, sizeof(pkt));
			pkt.channel = ch;
			memcpy(pkt.psdu, psdu, psdu_len);
			pkt.psdu_len = psdu_len;
			pkt.crc_ok = 1;
			pkt.rssi_dbm = rssi_dbm;
			pkt.noise_dbm = noise_dbm;
			pkt.ts_ns = ts_ns;

			eng->total_pkts++;
			eng->crc_ok_pkts++;
			size_t cidx = (size_t)(ch - ISM_ZB_CH_MIN);

			if (cidx < ISM_ZB_NCH) {
				eng->ch_stats[cidx].packets++;
				eng->ch_stats[cidx].crc_ok++;
				eng->ch_stats[cidx].last_rssi_dbm = rssi_dbm;
				eng->ch_stats[cidx].noise_dbm = noise_dbm;
				eng->ch_stats[cidx].last_seen_ms = now_ms;
			}

			inspect_mac_frame(eng, &pkt, now_ms);
			if (eng->pkt_cb)
				eng->pkt_cb(eng->pkt_ctx, &pkt);

			decoded++;
			pos = end_pos;
		}
	}
	return decoded;
}

/* ---- IEEE 802.15.4 Half-Sine O-QPSK IQ Synthesizer ------------------------------------------ */

size_t ism_zb_synth_iq(float *out_re, float *out_im, size_t max_samples,
		       uint32_t fs_hz, const uint8_t *psdu, size_t psdu_len,
		       float amplitude, float cfo_hz, float phase_rad)
{
	ensure_pn_tables();
	if (!out_re || !out_im || !psdu || psdu_len < 5u || psdu_len > ISM_ZB_MAX_PSDU)
		return 0;
	if (fs_hz < 2000000u || (fs_hz % 2000000u) != 0u)
		return 0;

	size_t spc = (size_t)(fs_hz / 2000000u);
	/* PHY frame: 4B preamble (0x00) + 1B SFD (0xA7) + 1B PHR + PSDU */
	uint8_t frame[6u + ISM_ZB_MAX_PSDU];

	frame[0] = 0x00u;
	frame[1] = 0x00u;
	frame[2] = 0x00u;
	frame[3] = 0x00u;
	frame[4] = 0xa7u;
	frame[5] = (uint8_t)(psdu_len & 0x7fu);
	memcpy(frame + 6u, psdu, psdu_len);

	size_t n_bytes = 6u + psdu_len;
	size_t n_syms = n_bytes * 2u;
	size_t n_chips = n_syms * 32u;
	size_t guard = spc * 16u;
	/* Last odd chip extends 2*spc beyond chip start -> total = guard + (n_chips + 2)*spc + guard */
	size_t total = guard + (n_chips + 2u) * spc + guard;

	if (total > max_samples)
		return 0;

	memset(out_re, 0, total * sizeof(float));
	memset(out_im, 0, total * sizeof(float));

	/* Precompute half-sine pulse shape p[u] = sin(pi * u / (2*spc)), u = 0..2*spc-1 */
	float pulse[64];
	size_t plen = spc * 2u;

	if (plen > 64u)
		return 0;
	for (size_t u = 0; u < plen; u++)
		pulse[u] = sinf((float)(M_PI * (double)u / (double)plen));

	/* Generate half-sine O-QPSK chips:
	 * Even chip k=2m placed on I at guard + 2m*spc .. guard + (2m+2)*spc
	 * Odd chip k=2m+1 placed on Q at guard + (2m+1)*spc .. guard + (2m+3)*spc */
	size_t chip_idx = 0;

	for (size_t bi = 0; bi < n_bytes; bi++) {
		uint8_t nibs[2] = { (uint8_t)(frame[bi] & 0x0fu), (uint8_t)((frame[bi] >> 4) & 0x0fu) };

		for (int ni = 0; ni < 2; ni++) {
			const float *a = g_pn_sign[nibs[ni]];

			for (int k = 0; k < 32; k++) {
				size_t base = guard + chip_idx * spc;
				float sgn = a[k] * amplitude;

				if ((chip_idx & 1u) == 0u) {
					for (size_t u = 0; u < plen; u++)
						out_re[base + u] += sgn * pulse[u];
				} else {
					for (size_t u = 0; u < plen; u++)
						out_im[base + u] += sgn * pulse[u];
				}
				chip_idx++;
			}
		}
	}

	/* Apply optional carrier phase and CFO rotation */
	if (cfo_hz != 0.0f || phase_rad != 0.0f) {
		double ph = (double)phase_rad;
		double dph = 2.0 * M_PI * (double)cfo_hz / (double)fs_hz;

		for (size_t i = 0; i < total; i++) {
			float c = (float)cos(ph);
			float s = (float)sin(ph);
			float r = out_re[i];
			float q = out_im[i];

			out_re[i] = r * c - q * s;
			out_im[i] = r * s + q * c;
			ph += dph;
		}
	}
	return total;
}
