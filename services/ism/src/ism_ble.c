// SPDX-License-Identifier: MIT
/*
 * 40-Channel BLE 1M / 2M GFSK Physical Layer, Connection Tracker & Passive Security Auditor.
 *
 * Strictly 100% passive RX:
 *   - Supports Advertising channels 37/38/39 (AA = 0x8E89BED6, CRCInit = 0x555555)
 *   - Supports Data channels 0..36 for connections learned from CONNECT_IND AND
 *     operator-supplied AA / CRCInit entries (both BLE 1M and BLE 2M PHYs)
 *   - Exact Bluetooth Core Spec Vol 6 Part B LFSR whitening & 24-bit CRC verification
 *   - Audits cleartext ATT/GATT on unencrypted links and tracker beacons (AirTag/Tile/SmartTag)
 */
#include "ism_ble.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

uint64_t ism_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

uint64_t ism_realtime_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint16_t rd_le16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le24(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

static uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint8_t bitrev8(uint8_t b)
{
	b = (uint8_t)(((b & 0xf0u) >> 4) | ((b & 0x0fu) << 4));
	b = (uint8_t)(((b & 0xccu) >> 2) | ((b & 0x33u) << 2));
	b = (uint8_t)(((b & 0xaau) >> 1) | ((b & 0x55u) << 1));
	return b;
}

/* ---- Channel & RF Index Mapping ------------------------------------------------------------- */

uint32_t ism_ble_ch_to_freq_mhz(uint8_t ch)
{
	if (ch == 37u)
		return 2402u;
	if (ch == 38u)
		return 2426u;
	if (ch == 39u)
		return 2480u;
	if (ch <= 10u)
		return 2404u + 2u * (uint32_t)ch;
	if (ch <= 36u)
		return 2428u + 2u * (uint32_t)(ch - 11u);
	return 2402u;
}

int ism_ble_freq_to_ch(uint32_t freq_mhz)
{
	if (freq_mhz < 2402u || freq_mhz > 2480u || (freq_mhz & 1u) != 0u)
		return -1;
	if (freq_mhz == 2402u)
		return 37;
	if (freq_mhz == 2426u)
		return 38;
	if (freq_mhz == 2480u)
		return 39;
	if (freq_mhz <= 2424u)
		return (int)((freq_mhz - 2404u) / 2u);
	return (int)(11u + (freq_mhz - 2428u) / 2u);
}

uint8_t ism_ble_ch_to_rf_index(uint8_t ch)
{
	uint32_t f = ism_ble_ch_to_freq_mhz(ch);

	if (f < 2402u || f > 2480u)
		return 0u;
	return (uint8_t)((f - 2402u) / 2u);
}

/* ---- BLE LFSR Whitening & CRC-24 ------------------------------------------------------------ */

void ism_ble_whiten(uint8_t *buf, size_t len, uint8_t ch)
{
	/* Bluetooth Core Spec Vol 6 Part B §3.2: x^7 + x^4 + 1, init = 0x40 | ch */
	uint8_t lfsr = (uint8_t)((ch & 0x3fu) | 0x40u);

	for (size_t i = 0; i < len; i++) {
		uint8_t mask = 0u;

		for (int b = 0; b < 8; b++) {
			uint8_t fb = (uint8_t)(lfsr & 1u);

			if (fb)
				mask |= (uint8_t)(1u << b);
			lfsr >>= 1;
			if (fb)
				lfsr ^= 0x44u;
		}
		buf[i] ^= mask;
	}
}

uint32_t ism_ble_crc24(const uint8_t *data, size_t len, uint32_t crc_init)
{
	uint32_t crc = crc_init & 0x00ffffffu;

	for (size_t i = 0; i < len; i++) {
		uint8_t d = data[i];

		for (int b = 0; b < 8; b++) {
			uint32_t in_bit = (uint32_t)((d >> b) & 1u);
			uint32_t fb = ((crc >> 23) & 1u) ^ in_bit;

			crc = (crc << 1) & 0x00ffffffu;
			if (fb)
				crc ^= 0x00065bu;
		}
	}
	return crc;
}

void ism_ble_crc24_encode(uint32_t crc, uint8_t out[3])
{
	/* Pos 23 transmitted first (LSB-first per byte) */
	out[0] = bitrev8((uint8_t)((crc >> 16) & 0xffu));
	out[1] = bitrev8((uint8_t)((crc >> 8) & 0xffu));
	out[2] = bitrev8((uint8_t)(crc & 0xffu));
}

int ism_ble_crc24_check(const uint8_t *pdu, size_t pdu_len,
			const uint8_t rx_crc[3], uint32_t crc_init)
{
	uint8_t exp[3];
	uint32_t c = ism_ble_crc24(pdu, pdu_len, crc_init);

	ism_ble_crc24_encode(c, exp);
	return (exp[0] == rx_crc[0] && exp[1] == rx_crc[1] && exp[2] == rx_crc[2]) ? 1 : 0;
}

/* ---- Connection & Device Tables ------------------------------------------------------------- */

void ism_ble_init(struct ism_ble_engine *eng, ism_ble_pkt_cb pkt_cb, void *pkt_ctx)
{
	if (!eng)
		return;
	memset(eng, 0, sizeof(*eng));
	eng->pkt_cb = pkt_cb;
	eng->pkt_ctx = pkt_ctx;
	for (size_t i = 0; i < ISM_BLE_NCH; i++) {
		eng->ch_stats[i].last_rssi_dbm = -100.0f;
		eng->ch_stats[i].noise_dbm = -95.0f;
	}
}

void ism_ble_reset(struct ism_ble_engine *eng)
{
	if (!eng)
		return;
	ism_ble_pkt_cb pcb = eng->pkt_cb;
	void *pctx = eng->pkt_ctx;
	void (*acb)(void *, const char *, const char *, const char *, uint8_t, const char *) = eng->alert_cb;
	void *actx = eng->alert_ctx;

	ism_ble_init(eng, pcb, pctx);
	eng->alert_cb = acb;
	eng->alert_ctx = actx;
}

static struct ism_ble_conn *find_conn(struct ism_ble_engine *eng, uint32_t aa)
{
	for (size_t i = 0; i < ISM_MAX_BLE_CONNS; i++) {
		if (eng->conns[i].in_use && eng->conns[i].aa == aa)
			return &eng->conns[i];
	}
	return NULL;
}

static struct ism_ble_conn *alloc_conn(struct ism_ble_engine *eng, uint32_t aa, uint64_t now_ms)
{
	struct ism_ble_conn *c = find_conn(eng, aa);

	if (c)
		return c;
	size_t victim = 0;
	uint64_t oldest = UINT64_MAX;

	for (size_t i = 0; i < ISM_MAX_BLE_CONNS; i++) {
		if (!eng->conns[i].in_use) {
			victim = i;
			break;
		}
		if (!eng->conns[i].user_supplied && eng->conns[i].last_seen_ms < oldest) {
			oldest = eng->conns[i].last_seen_ms;
			victim = i;
		}
	}
	c = &eng->conns[victim];
	memset(c, 0, sizeof(*c));
	c->in_use = 1;
	c->aa = aa;
	c->phy = 1u;
	c->last_seen_ms = now_ms;
	c->last_rssi_dbm = -90.0f;
	return c;
}

int ism_ble_add_conn(struct ism_ble_engine *eng, uint32_t aa, uint32_t crc_init,
		     uint8_t phy, int user_supplied, uint64_t now_ms)
{
	if (!eng || aa == 0u || aa == 0xffffffffu || aa == ISM_BLE_ADV_AA)
		return -1;
	struct ism_ble_conn *c = alloc_conn(eng, aa, now_ms);

	c->crc_init = crc_init & 0x00ffffffu;
	c->phy = (phy == 2u) ? 2u : 1u;
	c->user_supplied = user_supplied ? 1 : c->user_supplied;
	c->last_seen_ms = now_ms;
	if (!c->has_addrs) {
		memset(c->chm, 0xff, 5);
		c->chm[4] = 0x1fu;
	}
	return 0;
}

static struct ism_ble_dev *get_or_alloc_dev(struct ism_ble_engine *eng,
					    const uint8_t addr[6], uint64_t now_ms)
{
	size_t victim = 0;
	uint64_t oldest = UINT64_MAX;

	for (size_t i = 0; i < ISM_MAX_BLE_DEVS; i++) {
		if (eng->devs[i].in_use && memcmp(eng->devs[i].addr, addr, 6) == 0)
			return &eng->devs[i];
		if (!eng->devs[i].in_use) {
			if (oldest != 0) {
				victim = i;
				oldest = 0;
			}
		} else if (oldest > 0 && eng->devs[i].last_seen_ms < oldest) {
			oldest = eng->devs[i].last_seen_ms;
			victim = i;
		}
	}
	struct ism_ble_dev *d = &eng->devs[victim];

	memset(d, 0, sizeof(*d));
	d->in_use = 1;
	memcpy(d->addr, addr, 6);
	d->last_seen_ms = now_ms;
	return d;
}

static void parse_adv_ad_structures(struct ism_ble_dev *dev, const uint8_t *ad, size_t ad_len)
{
	size_t pos = 0;

	while (pos + 2u <= ad_len) {
		uint8_t len = ad[pos];

		if (len == 0u || pos + 1u + (size_t)len > ad_len)
			break;
		uint8_t ad_type = ad[pos + 1u];
		const uint8_t *val = ad + pos + 2u;
		size_t vlen = (size_t)len - 1u;

		if ((ad_type == 0x08u || ad_type == 0x09u) && vlen > 0u) {
			size_t copy = vlen < sizeof(dev->name) - 1u ? vlen : sizeof(dev->name) - 1u;
			size_t out = 0;

			for (size_t i = 0; i < copy; i++) {
				uint8_t c = val[i];

				if (c >= 0x20u && c <= 0x7eu)
					dev->name[out++] = (char)c;
			}
			dev->name[out] = '\0';
		} else if (ad_type == 0xffu && vlen >= 3u) {
			uint16_t company = rd_le16(val);

			/* Apple FindMy / AirTag offline finding (company 0x004C, type 0x12) */
			if (company == 0x004cu && val[2] == 0x12u)
				snprintf(dev->tracker, sizeof(dev->tracker), "AirTag/FindMy");
		} else if ((ad_type == 0x02u || ad_type == 0x03u || ad_type == 0x16u) && vlen >= 2u) {
			for (size_t i = 0; i + 2u <= vlen; i += 2u) {
				uint16_t uuid = rd_le16(val + i);

				if (uuid == 0xfeedu)
					snprintf(dev->tracker, sizeof(dev->tracker), "Tile");
				else if (uuid == 0xfd5au)
					snprintf(dev->tracker, sizeof(dev->tracker), "SmartTag");
				else if (uuid == 0xfe2cu)
					snprintf(dev->tracker, sizeof(dev->tracker), "FindMyDev");
				if (ad_type == 0x16u)
					break; /* Service Data only carries 1 leading 16-bit UUID */
			}
		}
		pos += 1u + (size_t)len;
	}
}

static void inspect_ble_pdu(struct ism_ble_engine *eng, const struct ism_ble_pkt *pkt,
			    uint64_t now_ms)
{
	if (pkt->raw_len < 9u) /* 4 AA + 2 hdr + 3 CRC */
		return;
	const uint8_t *pdu = pkt->raw + 4u;
	size_t pdu_len = pkt->raw_len - 7u; /* strip AA(4) + CRC(3) */
	uint8_t hdr0 = pdu[0];
	uint8_t pay_len = pdu[1];

	if ((size_t)pay_len + 2u > pdu_len)
		return;
	const uint8_t *pay = pdu + 2u;

	if (pkt->aa == ISM_BLE_ADV_AA) {
		uint8_t pdu_type = hdr0 & 0x0fu;
		uint8_t tx_add = (hdr0 >> 6) & 1u;

		eng->adv_pkts++;
		/* CONNECT_IND (PDU type 5): 6B InitA + 6B AdvA + 22B LLData = 34 bytes */
		if (pdu_type == 5u && pay_len == 34u) {
			uint32_t conn_aa = rd_le32(pay + 12u);
			uint32_t crc_init = rd_le24(pay + 16u);
			uint8_t hop = pay[33u] & 0x1fu;

			if (conn_aa != 0u && conn_aa != 0xffffffffu && conn_aa != ISM_BLE_ADV_AA) {
				struct ism_ble_conn *c = alloc_conn(eng, conn_aa, now_ms);

				c->crc_init = crc_init;
				c->hop = hop;
				memcpy(c->chm, pay + 28u, 5u);
				memcpy(c->init_addr, pay + 0u, 6u);
				memcpy(c->adv_addr, pay + 6u, 6u);
				c->has_addrs = 1;
				c->phy = 1u;
				c->last_seen_ms = now_ms;
				c->last_rssi_dbm = pkt->rssi_dbm;
				c->last_ch = pkt->channel;
				eng->connect_ind_cnt++;
			}
		}
		/* ADV_IND(0), ADV_DIRECT_IND(1), ADV_NONCONN_IND(2), SCAN_RSP(4), ADV_SCAN_IND(6) */
		if ((pdu_type == 0u || pdu_type == 1u || pdu_type == 2u ||
		     pdu_type == 4u || pdu_type == 6u) && pay_len >= 6u) {
			struct ism_ble_dev *d = get_or_alloc_dev(eng, pay, now_ms);

			d->addr_random = tx_add;
			d->last_adv_type = pdu_type;
			d->last_ch = pkt->channel;
			d->last_rssi_dbm = pkt->rssi_dbm;
			d->pkts++;
			d->last_seen_ms = now_ms;
			if (pdu_type != 1u && pay_len > 6u)
				parse_adv_ad_structures(d, pay + 6u, (size_t)pay_len - 6u);
		}
		return;
	}

	/* Data channel PDU (ch 0..36) */
	eng->data_pkts++;
	struct ism_ble_conn *c = find_conn(eng, pkt->aa);

	if (!c)
		return;
	c->pkts++;
	c->last_seen_ms = now_ms;
	c->last_rssi_dbm = pkt->rssi_dbm;
	c->last_ch = pkt->channel;
	if (pkt->phy == 2u)
		c->phy = 2u;

	uint8_t llid = hdr0 & 0x03u;

	if (llid == 3u && pay_len >= 1u) {
		/* LL Control PDU */
		uint8_t opcode = pay[0];

		if (opcode == 0x03u || opcode == 0x04u || opcode == 0x05u || opcode == 0x06u) {
			/* LL_ENC_REQ / LL_ENC_RSP / LL_START_ENC_REQ / LL_START_ENC_RSP */
			c->encrypted = 1;
		} else if (opcode == 0x18u && pay_len >= 3u) {
			/* LL_PHY_UPDATE_IND: TX PHY bit 1 = 2M */
			if ((pay[1] & 0x02u) || (pay[2] & 0x02u))
				c->phy = 2u;
			else if ((pay[1] & 0x01u) || (pay[2] & 0x01u))
				c->phy = 1u;
		}
	} else if (llid == 2u && !c->encrypted && pay_len >= 5u) {
		/* Start of L2CAP message on unencrypted connection: [len:2][cid:2][payload...] */
		uint16_t l2_len = rd_le16(pay);
		uint16_t cid = rd_le16(pay + 2u);

		if (cid == 0x0004u && l2_len >= 1u && (size_t)pay_len >= 5u) {
			/* ATT / GATT PDU in cleartext */
			uint8_t att_op = pay[4u];
			int is_gatt_op = (att_op == 0x08u || att_op == 0x0au || att_op == 0x0bu ||
					  att_op == 0x12u || att_op == 0x1bu || att_op == 0x1du ||
					  att_op == 0x52u);

			if (is_gatt_op) {
				int first_leak = !c->cleartext_gatt;

				c->cleartext_gatt = 1;
				c->cleartext_gatt_pkts++;
				c->last_att_opcode = att_op;
				if (pay_len >= 7u)
					c->last_att_handle = rd_le16(pay + 5u);
				if (first_leak && eng->alert_cb) {
					char msg[144];

					snprintf(msg, sizeof(msg),
						 "Unencrypted BLE ATT/GATT traffic on AA=0x%08X (op=0x%02X handle=0x%04X ch=%u)",
						 (unsigned)c->aa, (unsigned)att_op,
						 (unsigned)c->last_att_handle, (unsigned)pkt->channel);
					eng->alert_cb(eng->alert_ctx, "medium", "ble",
						      "ble_cleartext_gatt", pkt->channel, msg);
				}
			}
		}
	}
}

/* ---- GFSK 1M & 2M Demodulator --------------------------------------------------------------- */

static int lookup_expected_aa(const struct ism_ble_engine *eng, uint32_t aa,
			      uint8_t ch, uint32_t *crc_init_out)
{
	if (aa == ISM_BLE_ADV_AA) {
		*crc_init_out = ISM_BLE_ADV_CRC_INIT;
		return 1;
	}
	if (ch >= 37u)
		return 0;
	for (size_t i = 0; i < ISM_MAX_BLE_CONNS; i++) {
		if (eng->conns[i].in_use && eng->conns[i].aa == aa) {
			*crc_init_out = eng->conns[i].crc_init;
			return 1;
		}
	}
	return 0;
}

/* 19-tap symmetric Blackman-windowed low-pass FIR @ 8 Msps:
 *   BLE 1M (fc=0.90 MHz): -0.25 dB @ +-250 kHz, -1.26 dB @ +-500 kHz, -74.8 dB @ +-2 MHz
 *   BLE 2M (fc=1.50 MHz): -0.01 dB @ +-500 kHz, -0.80 dB @ +-1.0 MHz, -60.1 dB @ +-2.5 MHz */
static const float BLE_LPF_1M_8M[19] = {
	 0.000026f, -0.000948f, -0.004517f, -0.009563f, -0.008346f,
	 0.012632f,  0.062823f,  0.134513f,  0.200022f,  0.226716f,
	 0.200022f,  0.134513f,  0.062823f,  0.012632f, -0.008346f,
	-0.009563f, -0.004517f, -0.000948f,  0.000026f
};

static const float BLE_LPF_2M_8M[19] = {
	-0.000300f,  0.000000f,  0.004258f,  0.007530f, -0.008281f,
	-0.040558f, -0.027976f,  0.095549f,  0.282323f,  0.374911f,
	 0.282323f,  0.095549f, -0.027976f, -0.040558f, -0.008281f,
	 0.007530f,  0.004258f,  0.000000f, -0.000300f
};

static void compute_disc_filtered(const float *iq_re, const float *iq_im, size_t n_samples,
				  const float *taps19, float *disc_out,
				  float *filt_re, float *filt_im)
{
	const float *src_re = iq_re;
	const float *src_im = iq_im;

	if (taps19 && filt_re && filt_im && n_samples >= 19u) {
		const size_t half = 9u;

		for (size_t i = 0; i < n_samples; i++) {
			float yr = 0.0f, yi = 0.0f;

			if (i >= half && i + half < n_samples) {
				/* Exploits even symmetry: 10 multiplies instead of 19 */
				yr = taps19[half] * iq_re[i];
				yi = taps19[half] * iq_im[i];
				for (size_t k = 1u; k <= half; k++) {
					float h = taps19[half - k];

					yr += h * (iq_re[i - k] + iq_re[i + k]);
					yi += h * (iq_im[i - k] + iq_im[i + k]);
				}
			} else {
				yr = iq_re[i];
				yi = iq_im[i];
			}
			filt_re[i] = yr;
			filt_im[i] = yi;
		}
		src_re = filt_re;
		src_im = filt_im;
	}

	size_t n_disc = n_samples - 1u;

	for (size_t i = 0; i < n_disc; i++) {
		float re = src_re[i] * src_re[i + 1u] + src_im[i] * src_im[i + 1u];
		float im = src_re[i] * src_im[i + 1u] - src_im[i] * src_re[i + 1u];

		disc_out[i] = atan2f(im, re);
	}
}

static inline float sym_eye_sum(const float *disc, size_t n_disc, size_t idx, int sps)
{
	/* Integrate over inner 50% of symbol eye to reject GFSK BT=0.5 transition edges */
	int k0 = (sps >= 4) ? (sps / 4) : 0;
	int k1 = (sps >= 4) ? (sps - k0) : sps;
	float acc = 0.0f;

	for (int k = k0; k < k1 && idx + (size_t)k < n_disc; k++)
		acc += disc[idx + (size_t)k];
	return acc;
}

static int demod_ble_phy(struct ism_ble_engine *eng,
			 const float *disc, size_t n_disc,
			 int sps, uint8_t phy, uint8_t ch,
			 float rssi_dbm, float noise_dbm,
			 uint64_t now_ms, uint64_t ts_ns)
{
	if (sps < 2 || n_disc < (size_t)sps * 72u)
		return 0;

	int decoded = 0;
	/* Track end sample of last decoded packet to avoid duplicate hits across adjacent phases */
	size_t decoded_ends[32];
	size_t n_ends = 0;

	for (int phase = 0; phase < sps; phase++) {
		size_t n_syms = (n_disc - (size_t)phase) / (size_t)sps;

		if (n_syms < 72u)
			continue;

		uint32_t shift = 0;

		for (size_t sym = 0; sym < n_syms; sym++) {
			size_t idx = (size_t)phase + sym * (size_t)sps;
			float acc = sym_eye_sum(disc, n_disc, idx, sps);
			uint32_t bit = (acc >= 0.0f) ? 1u : 0u;

			shift = (shift >> 1) | (bit << 31);
			if (sym < 31u)
				continue;

			uint32_t aa = shift;
			uint32_t crc_init = 0;

			if (!lookup_expected_aa(eng, aa, ch, &crc_init))
				continue;

			/* Need at least 2 header bytes + 3 CRC bytes = 40 more symbols */
			if (sym + 1u + 40u > n_syms)
				continue;

			/* Estimate unbiased per-packet CFO threshold directly from the 32-bit matched
			 * Access Address (immune to PA ramp-up on preamble & adjacent-channel tones). */
			size_t aa_sym0 = sym - 31u;
			float sum1 = 0.0f, sum0 = 0.0f;
			int cnt1 = 0, cnt0 = 0;

			for (uint32_t ab = 0; ab < 32u; ab++) {
				size_t a_idx = (size_t)phase + (aa_sym0 + (size_t)ab) * (size_t)sps;
				float aval = sym_eye_sum(disc, n_disc, a_idx, sps);

				if ((aa >> ab) & 1u) {
					sum1 += aval;
					cnt1++;
				} else {
					sum0 += aval;
					cnt0++;
				}
			}
			float cfo_thr = 0.0f;

			if (cnt1 > 0 && cnt0 > 0) {
				float m1 = sum1 / (float)cnt1;
				float m0 = sum0 / (float)cnt0;

				if (m1 <= m0)
					continue;
				cfo_thr = 0.5f * (m1 + m0);
			}

			/* Read whitened 2-byte PDU header */
			uint8_t hdr_w[2] = { 0, 0 };

			for (size_t bi = 0; bi < 2u; bi++) {
				uint8_t bv = 0;

				for (int b = 0; b < 8; b++) {
					size_t s2 = sym + 1u + bi * 8u + (size_t)b;
					size_t p2 = (size_t)phase + s2 * (size_t)sps;

					if (sym_eye_sum(disc, n_disc, p2, sps) >= cfo_thr)
						bv |= (uint8_t)(1u << b);
				}
				hdr_w[bi] = bv;
			}

			uint8_t hdr[2] = { hdr_w[0], hdr_w[1] };

			ism_ble_whiten(hdr, 2u, ch);
			uint8_t pay_len = hdr[1];

			size_t total_pdu_crc = 2u + (size_t)pay_len + 3u;

			if (sym + 1u + total_pdu_crc * 8u > n_syms)
				continue;

			uint8_t buf[ISM_BLE_MAX_PDU + 3u];

			buf[0] = hdr_w[0];
			buf[1] = hdr_w[1];
			for (size_t bi = 2u; bi < total_pdu_crc; bi++) {
				uint8_t bv = 0;

				for (int b = 0; b < 8; b++) {
					size_t s2 = sym + 1u + bi * 8u + (size_t)b;
					size_t p2 = (size_t)phase + s2 * (size_t)sps;

					if (sym_eye_sum(disc, n_disc, p2, sps) >= cfo_thr)
						bv |= (uint8_t)(1u << b);
				}
				buf[bi] = bv;
			}

			ism_ble_whiten(buf, total_pdu_crc, ch);
			size_t pdu_len = 2u + (size_t)pay_len;

			if (!ism_ble_crc24_check(buf, pdu_len, buf + pdu_len, crc_init)) {
				eng->crc_err_pkts++;
				continue;
			}

			/* Deduplicate identical packet decoded across adjacent timing phases */
			size_t end_sample = (size_t)phase + (sym + 1u + total_pdu_crc * 8u) * (size_t)sps;
			int dup = 0;

			for (size_t di = 0; di < n_ends; di++) {
				size_t diff = (end_sample > decoded_ends[di])
						      ? (end_sample - decoded_ends[di])
						      : (decoded_ends[di] - end_sample);
				if (diff <= (size_t)sps * 4u) {
					dup = 1;
					break;
				}
			}
			if (dup) {
				sym += total_pdu_crc * 8u;
				shift = 0;
				continue;
			}
			if (n_ends < 32u)
				decoded_ends[n_ends++] = end_sample;

			struct ism_ble_pkt pkt;

			memset(&pkt, 0, sizeof(pkt));
			pkt.channel = ch;
			pkt.phy = phy;
			pkt.aa = aa;
			pkt.crc_init = crc_init;
			wr_le32(pkt.raw, aa);
			memcpy(pkt.raw + 4u, buf, total_pdu_crc);
			pkt.raw_len = 4u + total_pdu_crc;
			pkt.crc_ok = 1;
			pkt.rssi_dbm = rssi_dbm;
			pkt.noise_dbm = noise_dbm;
			pkt.ts_ns = ts_ns;

			eng->total_pkts++;
			eng->crc_ok_pkts++;
			if (phy == 2u)
				eng->phy2m_pkts++;
			if (ch < ISM_BLE_NCH) {
				eng->ch_stats[ch].packets++;
				eng->ch_stats[ch].crc_ok++;
				eng->ch_stats[ch].last_rssi_dbm = rssi_dbm;
				eng->ch_stats[ch].noise_dbm = noise_dbm;
				eng->ch_stats[ch].last_seen_ms = now_ms;
			}

			inspect_ble_pdu(eng, &pkt, now_ms);
			if (eng->pkt_cb)
				eng->pkt_cb(eng->pkt_ctx, &pkt);

			decoded++;
			sym += total_pdu_crc * 8u;
			shift = 0;
		}
	}
	return decoded;
}

int ism_ble_demod_bb(struct ism_ble_engine *eng,
		     const float *iq_re, const float *iq_im, size_t n_samples,
		     uint32_t fs_hz, uint8_t ch, float rssi_dbm, float noise_dbm,
		     uint64_t now_ms, uint64_t ts_ns)
{
	if (!eng || !iq_re || !iq_im || n_samples < 128u || ch >= ISM_BLE_NCH)
		return 0;
	if (fs_hz < 2000000u || (fs_hz % 1000000u) != 0u)
		return 0;

	size_t n_disc = n_samples - 1u;
	float *disc = malloc(n_disc * sizeof(float));
	float *filt_re = (fs_hz == 8000000u) ? malloc(n_samples * sizeof(float)) : NULL;
	float *filt_im = (fs_hz == 8000000u) ? malloc(n_samples * sizeof(float)) : NULL;

	if (!disc) {
		free(filt_re);
		free(filt_im);
		return 0;
	}

	int total = 0;
	int sps_1m = (int)(fs_hz / 1000000u);

	if (sps_1m >= 2) {
		compute_disc_filtered(iq_re, iq_im, n_samples,
				      (fs_hz == 8000000u) ? BLE_LPF_1M_8M : NULL,
				      disc, filt_re, filt_im);
		total += demod_ble_phy(eng, disc, n_disc, sps_1m, 1u, ch,
				       rssi_dbm, noise_dbm, now_ms, ts_ns);
	}

	/* Also attempt BLE 2M PHY on data channels 0..36 when fs_hz >= 4 Msps */
	if (ch < 37u && fs_hz >= 4000000u && (fs_hz % 2000000u) == 0u) {
		int sps_2m = (int)(fs_hz / 2000000u);

		if (sps_2m >= 2) {
			if (fs_hz == 8000000u) {
				compute_disc_filtered(iq_re, iq_im, n_samples, BLE_LPF_2M_8M,
						      disc, filt_re, filt_im);
			}
			total += demod_ble_phy(eng, disc, n_disc, sps_2m, 2u, ch,
					       rssi_dbm, noise_dbm, now_ms, ts_ns);
		}
	}

	free(filt_re);
	free(filt_im);
	free(disc);
	return total;
}

/* ---- BLE Packet Builder & GFSK IQ Synthesizer ----------------------------------------------- */

size_t ism_ble_build_air_pkt(uint8_t *out, size_t out_cap,
			     uint32_t aa, uint32_t crc_init, uint8_t ch, uint8_t phy,
			     const uint8_t *pdu, size_t pdu_len)
{
	size_t pre_len = (phy == 2u) ? 2u : 1u;
	size_t total = pre_len + 4u + pdu_len + 3u;

	if (!out || !pdu || pdu_len < 2u || pdu_len > ISM_BLE_MAX_PDU || total > out_cap)
		return 0;

	uint8_t pre_byte = (aa & 1u) ? 0x55u : 0xaau;

	for (size_t i = 0; i < pre_len; i++)
		out[i] = pre_byte;
	wr_le32(out + pre_len, aa);
	memcpy(out + pre_len + 4u, pdu, pdu_len);

	uint32_t crc = ism_ble_crc24(pdu, pdu_len, crc_init);

	ism_ble_crc24_encode(crc, out + pre_len + 4u + pdu_len);
	ism_ble_whiten(out + pre_len + 4u, pdu_len + 3u, ch);
	return total;
}

size_t ism_ble_synth_iq(float *out_re, float *out_im, size_t max_samples,
			uint32_t fs_hz, uint32_t aa, uint32_t crc_init,
			uint8_t ch, uint8_t phy, const uint8_t *pdu, size_t pdu_len,
			float amplitude, float cfo_hz)
{
	uint8_t air[ISM_BLE_MAX_PKT + 4u];
	size_t air_len = ism_ble_build_air_pkt(air, sizeof(air), aa, crc_init, ch, phy, pdu, pdu_len);

	if (air_len == 0)
		return 0;
	uint32_t sym_rate = (phy == 2u) ? 2000000u : 1000000u;

	if (fs_hz < sym_rate * 2u || (fs_hz % sym_rate) != 0u)
		return 0;
	uint32_t sps = fs_hz / sym_rate;
	size_t guard = (size_t)sps * 8u;
	size_t n_bits = air_len * 8u;
	size_t total = guard + n_bits * (size_t)sps + guard;

	if (total > max_samples)
		return 0;

	/* Modulation index h = 0.5 -> frequency deviation = ±sym_rate / 4 */
	double dev_hz = (double)sym_rate * 0.25;
	double phase = 0.0;
	double cfo_step = 2.0 * M_PI * (double)cfo_hz / (double)fs_hz;

	for (size_t i = 0; i < guard; i++) {
		out_re[i] = 0.0f;
		out_im[i] = 0.0f;
	}
	size_t pos = guard;
	double prev_sym = 0.0;

	for (size_t bi = 0; bi < n_bits; bi++) {
		uint8_t bit = (uint8_t)((air[bi >> 3] >> (bi & 7u)) & 1u);
		double cur_sym = bit ? 1.0 : -1.0;

		for (uint32_t s = 0; s < sps; s++) {
			/* Smooth raised-cosine / Gaussian-like transition over first 25% of symbol */
			double shaped = cur_sym;

			if (s == 0u && bi > 0u)
				shaped = 0.25 * prev_sym + 0.75 * cur_sym;
			double dphi = 2.0 * M_PI * (dev_hz * shaped) / (double)fs_hz + cfo_step;

			phase += dphi;
			out_re[pos] = (float)(amplitude * cos(phase));
			out_im[pos] = (float)(amplitude * sin(phase));
			pos++;
		}
		prev_sym = cur_sym;
	}
	for (size_t i = 0; i < guard; i++) {
		out_re[pos] = 0.0f;
		out_im[pos] = 0.0f;
		pos++;
	}
	return pos;
}
