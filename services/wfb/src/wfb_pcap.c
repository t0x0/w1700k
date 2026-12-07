// SPDX-License-Identifier: MIT
/*
 * PCAPng / classic PCAP stream parser + Radiotap (DLT 127) / PPI (DLT 192) /
 * raw 802.11 (DLT 105) + WFB-ng MAC channel_id extractor.
 * Consumes w1700k-sniffd's :57012 TCP PCAPng stream or offline --replay files.
 */
#include "wfb.h"

#include <stdlib.h>
#include <string.h>

#define PCAP_BUF_INIT 65536u

static uint16_t rd_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

/* Parse Radiotap header (DLT 127): extracts freq_mhz, rssi_dbm, noise_dbm, rate, fcs/bad_fcs flags */
static size_t parse_radiotap(const uint8_t *pkt, size_t len, struct wfb_rx_frame *out,
			     int *has_fcs, int *bad_fcs)
{
	if (len < 8u || pkt[0] != 0)
		return 0;
	uint16_t hdr_len = rd_le16(pkt + 2);

	if (hdr_len < 8u || hdr_len > len)
		return 0;

	uint32_t present = rd_le32(pkt + 4);
	size_t off = 8u;
	uint32_t ext = present;

	while (ext & (1u << 31)) {
		if (off + 4u > hdr_len)
			return 0;
		ext = rd_le32(pkt + off);
		off += 4u;
	}

	/* Bit 0: TSFT (align 8, len 8) */
	if (present & (1u << 0)) {
		off = (off + 7u) & ~(size_t)7u;
		if (off + 8u > hdr_len)
			return hdr_len;
		off += 8u;
	}
	/* Bit 1: Flags (align 1, len 1) */
	if (present & (1u << 1)) {
		if (off + 1u > hdr_len)
			return hdr_len;
		if (pkt[off] & 0x40u) { /* RADIOTAP_F_BADFCS */
			*bad_fcs = 1;
			return 0;
		}
		if (pkt[off] & 0x10u) /* RADIOTAP_F_FCS */
			*has_fcs = 1;
		off += 1u;
	}
	/* Bit 2: Rate (align 1, len 1, units of 500 kbps) */
	if (present & (1u << 2)) {
		if (off + 1u > hdr_len)
			return hdr_len;
		out->rate_500kbps = pkt[off];
		off += 1u;
	}
	/* Bit 3: Channel (align 2, len 4: freq u16 + flags u16) */
	if (present & (1u << 3)) {
		off = (off + 1u) & ~(size_t)1u;
		if (off + 4u > hdr_len)
			return hdr_len;
		out->freq_mhz = rd_le16(pkt + off);
		off += 4u;
	}
	/* Bit 4: FHSS (align 2, len 2) */
	if (present & (1u << 4)) {
		off = (off + 1u) & ~(size_t)1u;
		if (off + 2u > hdr_len)
			return hdr_len;
		off += 2u;
	}
	/* Bit 5: dBm Antenna Signal (align 1, len 1) */
	if (present & (1u << 5)) {
		if (off + 1u > hdr_len)
			return hdr_len;
		out->rssi_dbm = (int8_t)pkt[off];
		out->has_rssi = 1;
		off += 1u;
	}
	/* Bit 6: dBm Antenna Noise (align 1, len 1) */
	if (present & (1u << 6)) {
		if (off + 1u > hdr_len)
			return hdr_len;
		out->noise_dbm = (int8_t)pkt[off];
		out->has_noise = 1;
		off += 1u;
	}
	return hdr_len;
}

/* Parse PPI header (DLT 192): extracts freq_mhz, rssi_dbm, noise_dbm, rate, fcs/bad_fcs flags */
static size_t parse_ppi(const uint8_t *pkt, size_t len, struct wfb_rx_frame *out,
			int *has_fcs, int *bad_fcs)
{
	if (len < 8u)
		return 0;
	uint16_t hdr_len = rd_le16(pkt + 2);

	if (hdr_len < 8u || hdr_len > len)
		return 0;

	size_t pos = 8u;

	while (pos + 4u <= hdr_len) {
		uint16_t ftype = rd_le16(pkt + pos);
		uint16_t flen  = rd_le16(pkt + pos + 2);

		pos += 4u;
		if (pos + flen > hdr_len)
			break;
		if (ftype == 2u && flen >= 20u) {
			/* PPI 802.11-Common: [8..9]=flags, [10..11]=rate, [12..13]=freq, [18]=sig, [19]=noise */
			uint16_t flags = rd_le16(pkt + pos + 8);

			if (flags & 0x0004u) { /* PPI_COMMON_BAD_FCS */
				*bad_fcs = 1;
				return 0;
			}
			if (flags & 0x0001u)
				*has_fcs = 1;
			out->rate_500kbps = rd_le16(pkt + pos + 10);
			out->freq_mhz = rd_le16(pkt + pos + 12);
			int8_t sig = (int8_t)pkt[pos + 18];
			int8_t noi = (int8_t)pkt[pos + 19];

			if (sig != -128) {
				out->rssi_dbm = sig;
				out->has_rssi = 1;
			}
			if (noi != -128) {
				out->noise_dbm = noi;
				out->has_noise = 1;
			}
		}
		pos += flen;
	}
	return hdr_len;
}

int wfb_parse_80211_packet(const uint8_t *pkt, size_t len, uint32_t linktype,
			   uint64_t now_ms, struct wfb_rx_frame *out)
{
	if (!pkt || !out || len < 24u)
		return 0;
	memset(out, 0, sizeof(*out));
	out->ts_ms = now_ms;

	int has_fcs = 0;
	int bad_fcs = 0;
	size_t off = 0;

	if (linktype == 127u) {
		off = parse_radiotap(pkt, len, out, &has_fcs, &bad_fcs);
		if (off == 0 || bad_fcs)
			return 0;
	} else if (linktype == 192u) {
		off = parse_ppi(pkt, len, out, &has_fcs, &bad_fcs);
		if (off == 0 || bad_fcs)
			return 0;
	} else if (linktype == 105u) {
		off = 0;
	} else {
		return 0;
	}

	if (off >= len)
		return 0;
	const uint8_t *f = pkt + off;
	size_t flen = len - off;

	if (has_fcs) {
		if (flen < 28u)
			return 0;
		flen -= 4u;
	}
	if (flen < 24u)
		return 0;

	/* Must be 802.11 Data frame (type == 2) */
	uint8_t fc0 = f[0];
	uint8_t fc1 = f[1];
	uint8_t ftype = (uint8_t)((fc0 >> 2) & 0x03u);
	uint8_t subtype = (uint8_t)((fc0 >> 4) & 0x0fu);

	if (ftype != 2u)
		return 0;

	size_t mac_hdr = 24u;

	if ((fc1 & 0x03u) == 0x03u) /* 4-address WDS */
		mac_hdr += 6u;
	if (subtype & 0x08u) {      /* QoS Data */
		mac_hdr += 2u;
		if (fc1 & 0x80u)    /* +HTC/Order (only on QoS Data frames) */
			mac_hdr += 4u;
	}
	if (mac_hdr >= flen)
		return 0;

	/* Standard WFB-ng MAC address encoding:
	 *   src_mac (addr2, bytes 10..15) or bssid (addr3, bytes 16..21) starts with
	 *   0x57, 0x42 ("WB"), followed by big-endian 32-bit channel_id = (link_id << 8) | port.
	 */
	const uint8_t *addr2 = f + 10;
	const uint8_t *addr3 = f + 16;

	if (addr2[0] == 0x57u && addr2[1] == 0x42u) {
		out->channel_id = rd_be32(addr2 + 2);
	} else if (addr3[0] == 0x57u && addr3[1] == 0x42u) {
		out->channel_id = rd_be32(addr3 + 2);
	} else {
		return 0;
	}

	out->payload = f + mac_hdr;
	out->payload_len = flen - mac_hdr;
	if (out->payload_len < 1u)
		return 0;
	return 1;
}

int wfb_pcap_init(struct wfb_pcap_parser *p)
{
	if (!p)
		return -1;
	memset(p, 0, sizeof(*p));
	p->buf = malloc(PCAP_BUF_INIT);
	if (!p->buf)
		return -1;
	p->cap = PCAP_BUF_INIT;
	return 0;
}

void wfb_pcap_free(struct wfb_pcap_parser *p)
{
	if (!p)
		return;
	free(p->buf);
	memset(p, 0, sizeof(*p));
}

void wfb_pcap_reset(struct wfb_pcap_parser *p)
{
	if (!p)
		return;
	p->len = 0;
	p->format = 0;
	p->linktype = 0;
}

void wfb_pcap_feed(struct wfb_pcap_parser *p, const uint8_t *data, size_t len,
		   uint64_t now_ms, wfb_frame_cb cb, void *cb_ctx)
{
	if (!p || !p->buf || !data || len == 0)
		return;
	if (len > WFB_PCAP_BUF_MAX || p->len > WFB_PCAP_BUF_MAX - len) {
		p->malformed_packets++;
		wfb_pcap_reset(p);
		return;
	}
	if (p->len + len > p->cap) {
		size_t ncap = p->cap ? p->cap : PCAP_BUF_INIT;

		while (ncap < p->len + len && ncap < WFB_PCAP_BUF_MAX)
			ncap = (ncap <= WFB_PCAP_BUF_MAX / 2u) ? (ncap * 2u) : WFB_PCAP_BUF_MAX;
		if (ncap < p->len + len) {
			p->malformed_packets++;
			wfb_pcap_reset(p);
			return;
		}
		uint8_t *nb = realloc(p->buf, ncap);

		if (!nb) {
			wfb_pcap_reset(p);
			return;
		}
		p->buf = nb;
		p->cap = ncap;
	}
	memcpy(p->buf + p->len, data, len);
	p->len += len;

	size_t off = 0;

	if (p->format == 0) {
		if (p->len < 4u)
			return;
		uint32_t magic = rd_le32(p->buf);

		if (magic == 0x0a0d0d0au) {
			p->format = 1; /* pcapng */
		} else if (magic == 0xa1b2c3d4u || magic == 0xa1b23c4du) {
			if (p->len < 24u)
				return;
			p->format = 2; /* classic pcap */
			p->linktype = rd_le32(p->buf + 20);
			off = 24u;
		} else {
			p->malformed_packets++;
			p->len = 0;
			return;
		}
	}

	if (p->format == 1) {
		while (off + 12u <= p->len) {
			uint32_t btype = rd_le32(p->buf + off);
			uint32_t blen  = rd_le32(p->buf + off + 4);

			if (blen < 12u || blen > WFB_PCAP_BUF_MAX || (blen & 3u) != 0) {
				p->malformed_packets++;
				off = p->len;
				p->format = 0;
				break;
			}
			if (off + blen > p->len)
				break;
			if (btype == 0x00000001u && blen >= 20u) {
				/* Interface Description Block (IDB) */
				p->linktype = rd_le16(p->buf + off + 8);
			} else if (btype == 0x00000006u && blen >= 32u) {
				/* Enhanced Packet Block (EPB) */
				uint32_t caplen = rd_le32(p->buf + off + 20);
				size_t pad_cap = ((size_t)caplen + 3u) & ~(size_t)3u;

				if (caplen <= blen - 32u && 28u + pad_cap + 4u <= blen) {
					p->pcap_packets++;
					struct wfb_rx_frame rf;

					if (wfb_parse_80211_packet(p->buf + off + 28, caplen,
								   p->linktype, now_ms, &rf)) {
						p->wfb_frames++;
						if (cb)
							cb(cb_ctx, &rf);
					}
				} else {
					p->malformed_packets++;
				}
			}
			off += blen;
		}
	} else if (p->format == 2) {
		while (off + 16u <= p->len) {
			uint32_t caplen = rd_le32(p->buf + off + 8);

			if (caplen > 65536u) {
				p->malformed_packets++;
				off = p->len;
				p->format = 0;
				break;
			}
			if (off + 16u + caplen > p->len)
				break;
			p->pcap_packets++;
			struct wfb_rx_frame rf;

			if (wfb_parse_80211_packet(p->buf + off + 16, caplen,
						   p->linktype, now_ms, &rf)) {
				p->wfb_frames++;
				if (cb)
					cb(cb_ctx, &rf);
			}
			off += 16u + caplen;
		}
	}

	if (off > 0) {
		if (off < p->len)
			memmove(p->buf, p->buf + off, p->len - off);
		p->len -= off;
	}
}
