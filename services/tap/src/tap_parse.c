// SPDX-License-Identifier: MIT
/*
 * Pure-C11 zero-malloc passive L2/L3/L4/TLS protocol dissector & JA4 engine.
 *
 * Parses:
 *   - Ethernet II, 802.3 LLC/SNAP, stacked 802.1Q / 802.1ad VLAN tags
 *   - LLDP (802.1AB, EtherType 0x88cc) & CDP (SNAP 00:00:0c:20:00)
 *   - ARP (IPv4<->MAC table + gratuitous & MAC-change spoof anomaly tracking)
 *   - DHCP (UDP 67/68: hostnames, vendor class, servers, subnets, PRL)
 *   - DNS & mDNS (UDP 53/5353: safe pointer-capped RFC 1035 QNAME & A answers)
 *   - TLS ClientHello -> FoxIO JA4 fingerprint (compact FIPS 180-4 SHA-256)
 */
#include "tap_parse.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>

static inline uint16_t rd_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) |
	       ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  |
	       (uint32_t)p[3];
}

static inline int is_mac_zero(const uint8_t m[6])
{
	return (m[0] | m[1] | m[2] | m[3] | m[4] | m[5]) == 0u;
}

static inline int is_mac_bcast(const uint8_t m[6])
{
	return (m[0] & m[1] & m[2] & m[3] & m[4] & m[5]) == 0xffu;
}

static void copy_iface(char dst[TAP_IFNAME_MAX], const char *src)
{
	if (!src || !src[0]) {
		snprintf(dst, TAP_IFNAME_MAX, "tap0");
		return;
	}
	size_t n = 0;

	while (src[n] && n + 1u < TAP_IFNAME_MAX) {
		unsigned char c = (unsigned char)src[n];

		dst[n] = (c >= 0x20u && c <= 0x7eu) ? (char)c : '_';
		n++;
	}
	dst[n] = '\0';
}

/* Copy raw bytes as sanitized printable ASCII, trimming trailing whitespace/NUL. */
static void copy_printable(char *dst, size_t cap, const uint8_t *src, size_t len)
{
	if (cap == 0u)
		return;
	size_t out = 0;

	for (size_t i = 0; i < len && out + 1u < cap; i++) {
		uint8_t c = src[i];

		if (c == 0u)
			break;
		if (c >= 0x20u && c <= 0x7eu)
			dst[out++] = (char)c;
		else if (c == '\t' || c == '\r' || c == '\n')
			dst[out++] = ' ';
	}
	while (out > 0u && dst[out - 1u] == ' ')
		out--;
	dst[out] = '\0';
}

static void format_hex_bytes(char *dst, size_t cap, const uint8_t *src, size_t len, char sep)
{
	static const char hex[] = "0123456789abcdef";

	if (cap == 0u)
		return;
	size_t out = 0;

	for (size_t i = 0; i < len; i++) {
		if (sep && i > 0u) {
			if (out + 1u >= cap)
				break;
			dst[out++] = sep;
		}
		if (out + 2u >= cap)
			break;
		dst[out++] = hex[src[i] >> 4];
		dst[out++] = hex[src[i] & 0x0fu];
	}
	dst[out] = '\0';
}

void tap_fmt_mac(const uint8_t mac[6], char *out, size_t cap)
{
	if (!out || cap < 18u) {
		if (out && cap > 0u)
			out[0] = '\0';
		return;
	}
	snprintf(out, cap, "%02x:%02x:%02x:%02x:%02x:%02x",
		 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void tap_fmt_ipv4(uint32_t ip_be, char *out, size_t cap)
{
	if (!out || cap < 16u) {
		if (out && cap > 0u)
			out[0] = '\0';
		return;
	}
	snprintf(out, cap, "%u.%u.%u.%u",
		 (unsigned)((ip_be >> 24) & 0xffu),
		 (unsigned)((ip_be >> 16) & 0xffu),
		 (unsigned)((ip_be >> 8) & 0xffu),
		 (unsigned)(ip_be & 0xffu));
}

void tap_inventory_init(struct tap_inventory *inv)
{
	if (!inv)
		return;
	memset(inv, 0, sizeof(*inv));
}

/* --------------------------------------------------------------------------
 * Compact FIPS 180-4 SHA-256 (zero external deps)
 * -------------------------------------------------------------------------- */

static const uint32_t sha256_k[64] = {
	0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
	0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
	0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
	0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
	0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
	0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
	0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
	0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
	0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
	0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
	0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
	0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
	0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
	0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
	0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
	0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned n)
{
	return (x >> n) | (x << (32u - n));
}

static void sha256_transform(uint32_t st[8], const uint8_t blk[64])
{
	uint32_t w[64];

	for (size_t i = 0; i < 16u; i++)
		w[i] = rd_be32(blk + i * 4u);
	for (size_t i = 16u; i < 64u; i++) {
		uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
		uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);

		w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
	}

	uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
	uint32_t e = st[4], f = st[5], g = st[6], h = st[7];

	for (size_t i = 0; i < 64u; i++) {
		uint32_t s1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + s1 + ch + sha256_k[i] + w[i];
		uint32_t s0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = s0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}

	st[0] += a;
	st[1] += b;
	st[2] += c;
	st[3] += d;
	st[4] += e;
	st[5] += f;
	st[6] += g;
	st[7] += h;
}

void tap_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
	uint32_t st[8] = {
		0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
		0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
	};
	size_t off = 0;

	while (len - off >= 64u) {
		sha256_transform(st, data + off);
		off += 64u;
	}

	uint8_t tail[128];
	size_t rem = len - off;

	memset(tail, 0, sizeof(tail));
	if (rem > 0u)
		memcpy(tail, data + off, rem);
	tail[rem] = 0x80u;

	size_t total_blks = (rem + 1u + 8u <= 64u) ? 1u : 2u;
	uint64_t bit_len = (uint64_t)len * 8u;
	size_t len_off = total_blks * 64u - 8u;

	for (size_t i = 0; i < 8u; i++)
		tail[len_off + i] = (uint8_t)((bit_len >> (56u - i * 8u)) & 0xffu);

	sha256_transform(st, tail);
	if (total_blks == 2u)
		sha256_transform(st, tail + 64u);

	for (size_t i = 0; i < 8u; i++) {
		out[i * 4u + 0u] = (uint8_t)((st[i] >> 24) & 0xffu);
		out[i * 4u + 1u] = (uint8_t)((st[i] >> 16) & 0xffu);
		out[i * 4u + 2u] = (uint8_t)((st[i] >> 8) & 0xffu);
		out[i * 4u + 3u] = (uint8_t)(st[i] & 0xffu);
	}
}

/* --------------------------------------------------------------------------
 * Table Upsert Helpers (LRU Eviction, Zero Allocation)
 * -------------------------------------------------------------------------- */

static struct tap_vlan_entry *vlan_upsert(struct tap_inventory *inv,
					  uint16_t vid, uint16_t outer_vid,
					  uint16_t tpid, const char *iface,
					  size_t frame_len, uint64_t now_ms)
{
	size_t free_idx = TAP_MAX_VLANS;
	size_t lru_idx = 0;
	uint64_t lru_ts = UINT64_MAX;

	for (size_t i = 0; i < TAP_MAX_VLANS; i++) {
		struct tap_vlan_entry *v = &inv->vlans[i];

		if (v->in_use) {
			if (v->vid == vid && v->outer_vid == outer_vid) {
				v->packets++;
				v->bytes += frame_len;
				v->last_seen_ms = now_ms;
				copy_iface(v->iface, iface);
				return v;
			}
			if (v->last_seen_ms < lru_ts) {
				lru_ts = v->last_seen_ms;
				lru_idx = i;
			}
		} else if (free_idx == TAP_MAX_VLANS) {
			free_idx = i;
		}
	}

	size_t idx = (free_idx < TAP_MAX_VLANS) ? free_idx : lru_idx;
	struct tap_vlan_entry *v = &inv->vlans[idx];

	memset(v, 0, sizeof(*v));
	v->in_use = 1u;
	v->vid = vid;
	v->outer_vid = outer_vid;
	v->tpid = tpid;
	v->packets = 1u;
	v->bytes = frame_len;
	v->first_seen_ms = now_ms;
	v->last_seen_ms = now_ms;
	copy_iface(v->iface, iface);
	return v;
}

static struct tap_switch_entry *switch_upsert(struct tap_inventory *inv,
					      enum tap_switch_proto proto,
					      const uint8_t src_mac[6],
					      const char *chassis_id,
					      const char *port_id,
					      uint64_t now_ms)
{
	size_t free_idx = TAP_MAX_SWITCHES;
	size_t lru_idx = 0;
	uint64_t lru_ts = UINT64_MAX;

	for (size_t i = 0; i < TAP_MAX_SWITCHES; i++) {
		struct tap_switch_entry *s = &inv->switches[i];

		if (s->in_use) {
			int same = (s->proto == (uint8_t)proto) &&
				   (memcmp(s->src_mac, src_mac, 6u) == 0 ||
				    (chassis_id[0] && strcmp(s->chassis_id, chassis_id) == 0 &&
				     strcmp(s->port_id, port_id) == 0));

			if (same) {
				s->seen_count++;
				s->last_seen_ms = now_ms;
				return s;
			}
			if (s->last_seen_ms < lru_ts) {
				lru_ts = s->last_seen_ms;
				lru_idx = i;
			}
		} else if (free_idx == TAP_MAX_SWITCHES) {
			free_idx = i;
		}
	}

	size_t idx = (free_idx < TAP_MAX_SWITCHES) ? free_idx : lru_idx;
	struct tap_switch_entry *s = &inv->switches[idx];

	memset(s, 0, sizeof(*s));
	s->in_use = 1u;
	s->proto = (uint8_t)proto;
	memcpy(s->src_mac, src_mac, 6u);
	s->seen_count = 1u;
	s->first_seen_ms = now_ms;
	s->last_seen_ms = now_ms;
	return s;
}

static struct tap_host_entry *host_find_or_alloc(struct tap_inventory *inv,
						 uint32_t ip_be,
						 const uint8_t mac[6],
						 uint64_t now_ms)
{
	size_t free_idx = TAP_MAX_HOSTS;
	size_t lru_idx = 0;
	uint64_t lru_ts = UINT64_MAX;
	size_t mac_match = TAP_MAX_HOSTS;

	for (size_t i = 0; i < TAP_MAX_HOSTS; i++) {
		struct tap_host_entry *h = &inv->hosts[i];

		if (h->in_use) {
			if (ip_be != 0u && h->ip_be == ip_be) {
				h->last_seen_ms = now_ms;
				return h;
			}
			if (ip_be == 0u && mac && !is_mac_zero(mac) &&
			    memcmp(h->mac, mac, 6u) == 0) {
				h->last_seen_ms = now_ms;
				return h;
			}
			if (ip_be != 0u && h->ip_be == 0u && mac && !is_mac_zero(mac) &&
			    memcmp(h->mac, mac, 6u) == 0 && mac_match == TAP_MAX_HOSTS) {
				mac_match = i;
			}
			if (h->last_seen_ms < lru_ts) {
				lru_ts = h->last_seen_ms;
				lru_idx = i;
			}
		} else if (free_idx == TAP_MAX_HOSTS) {
			free_idx = i;
		}
	}

	if (mac_match < TAP_MAX_HOSTS) {
		struct tap_host_entry *h = &inv->hosts[mac_match];

		h->ip_be = ip_be;
		h->last_seen_ms = now_ms;
		return h;
	}

	size_t idx = (free_idx < TAP_MAX_HOSTS) ? free_idx : lru_idx;
	struct tap_host_entry *h = &inv->hosts[idx];

	memset(h, 0, sizeof(*h));
	h->in_use = 1u;
	h->ip_be = ip_be;
	if (mac)
		memcpy(h->mac, mac, 6u);
	h->first_seen_ms = now_ms;
	h->last_seen_ms = now_ms;
	return h;
}

static struct tap_dhcp_server_entry *dhcp_srv_upsert(struct tap_inventory *inv,
						     uint32_t srv_ip_be,
						     const uint8_t mac[6],
						     uint64_t now_ms)
{
	size_t free_idx = TAP_MAX_DHCP_SERVERS;
	size_t lru_idx = 0;
	uint64_t lru_ts = UINT64_MAX;

	for (size_t i = 0; i < TAP_MAX_DHCP_SERVERS; i++) {
		struct tap_dhcp_server_entry *d = &inv->dhcp_servers[i];

		if (d->in_use) {
			if (d->server_ip_be == srv_ip_be) {
				d->offer_ack_count++;
				d->last_seen_ms = now_ms;
				if (mac && !is_mac_zero(mac))
					memcpy(d->mac, mac, 6u);
				return d;
			}
			if (d->last_seen_ms < lru_ts) {
				lru_ts = d->last_seen_ms;
				lru_idx = i;
			}
		} else if (free_idx == TAP_MAX_DHCP_SERVERS) {
			free_idx = i;
		}
	}

	size_t idx = (free_idx < TAP_MAX_DHCP_SERVERS) ? free_idx : lru_idx;
	struct tap_dhcp_server_entry *d = &inv->dhcp_servers[idx];

	memset(d, 0, sizeof(*d));
	d->in_use = 1u;
	d->server_ip_be = srv_ip_be;
	if (mac)
		memcpy(d->mac, mac, 6u);
	d->offer_ack_count = 1u;
	d->first_seen_ms = now_ms;
	d->last_seen_ms = now_ms;
	return d;
}

static void dns_upsert(struct tap_inventory *inv, const char *iface,
		       uint8_t is_mdns, uint8_t is_response,
		       uint16_t qtype, const char *qname,
		       uint32_t src_ip_be, uint32_t answer_ip_be,
		       uint64_t now_ms)
{
	size_t free_idx = TAP_MAX_DNS;
	size_t lru_idx = 0;
	uint64_t lru_ts = UINT64_MAX;

	for (size_t i = 0; i < TAP_MAX_DNS; i++) {
		struct tap_dns_entry *e = &inv->dns[i];

		if (e->in_use) {
			if (e->is_mdns == is_mdns && e->qtype == qtype &&
			    strcmp(e->qname, qname) == 0) {
				e->count++;
				e->last_seen_ms = now_ms;
				if (is_response)
					e->is_response = 1u;
				if (answer_ip_be != 0u)
					e->answer_ip_be = answer_ip_be;
				if (src_ip_be != 0u)
					e->src_ip_be = src_ip_be;
				copy_iface(e->iface, iface);
				return;
			}
			if (e->last_seen_ms < lru_ts) {
				lru_ts = e->last_seen_ms;
				lru_idx = i;
			}
		} else if (free_idx == TAP_MAX_DNS) {
			free_idx = i;
		}
	}

	size_t idx = (free_idx < TAP_MAX_DNS) ? free_idx : lru_idx;
	struct tap_dns_entry *e = &inv->dns[idx];

	memset(e, 0, sizeof(*e));
	e->in_use = 1u;
	e->is_mdns = is_mdns;
	e->is_response = is_response;
	e->qtype = qtype;
	e->src_ip_be = src_ip_be;
	e->answer_ip_be = answer_ip_be;
	e->count = 1u;
	e->first_seen_ms = now_ms;
	e->last_seen_ms = now_ms;
	snprintf(e->qname, sizeof(e->qname), "%s", qname);
	copy_iface(e->iface, iface);
}

static void ja4_upsert(struct tap_inventory *inv, const char *iface,
		       uint32_t src_ip_be, uint32_t dst_ip_be,
		       uint16_t src_port, uint16_t dst_port,
		       const char ja4[40], const char tls_ver[4],
		       const char sni[128], const char alpn[16],
		       uint8_t cipher_cnt, uint8_t ext_cnt,
		       uint64_t now_ms)
{
	size_t free_idx = TAP_MAX_JA4;
	size_t lru_idx = 0;
	uint64_t lru_ts = UINT64_MAX;

	for (size_t i = 0; i < TAP_MAX_JA4; i++) {
		struct tap_ja4_entry *e = &inv->ja4[i];

		if (e->in_use) {
			if (strcmp(e->ja4, ja4) == 0 && strcmp(e->sni, sni) == 0 &&
			    e->src_ip_be == src_ip_be) {
				e->hits++;
				e->dst_ip_be = dst_ip_be;
				e->src_port = src_port;
				e->dst_port = dst_port;
				e->last_seen_ms = now_ms;
				copy_iface(e->iface, iface);
				return;
			}
			if (e->last_seen_ms < lru_ts) {
				lru_ts = e->last_seen_ms;
				lru_idx = i;
			}
		} else if (free_idx == TAP_MAX_JA4) {
			free_idx = i;
		}
	}

	size_t idx = (free_idx < TAP_MAX_JA4) ? free_idx : lru_idx;
	struct tap_ja4_entry *e = &inv->ja4[idx];

	memset(e, 0, sizeof(*e));
	e->in_use = 1u;
	e->src_ip_be = src_ip_be;
	e->dst_ip_be = dst_ip_be;
	e->src_port = src_port;
	e->dst_port = dst_port;
	e->cipher_count = cipher_cnt;
	e->ext_count = ext_cnt;
	e->hits = 1u;
	e->first_seen_ms = now_ms;
	e->last_seen_ms = now_ms;
	snprintf(e->ja4, sizeof(e->ja4), "%s", ja4);
	snprintf(e->tls_ver, sizeof(e->tls_ver), "%s", tls_ver);
	snprintf(e->alpn, sizeof(e->alpn), "%s", alpn);
	snprintf(e->sni, sizeof(e->sni), "%s", sni);
	copy_iface(e->iface, iface);
}

/* --------------------------------------------------------------------------
 * LLDP (IEEE 802.1AB, EtherType 0x88cc)
 * -------------------------------------------------------------------------- */

static void parse_lldp(struct tap_inventory *inv, const char *iface,
		       const uint8_t src_mac[6], const uint8_t *p, size_t len,
		       uint64_t now_ms)
{
	char chassis_id[64] = "";
	char port_id[64] = "";
	char sys_name[64] = "";
	char sys_desc[96] = "";
	char mgmt_ip[46] = "";
	uint16_t ttl = 0;
	uint16_t pvid = 0;
	size_t off = 0;
	int got_tlv = 0;

	while (off + 2u <= len) {
		uint16_t hdr = rd_be16(p + off);
		uint8_t tlv_type = (uint8_t)(hdr >> 9);
		size_t tlv_len = (size_t)(hdr & 0x01ffu);

		off += 2u;
		if (tlv_type == 0u)
			break;
		if (off + tlv_len > len) {
			inv->totals.parse_errors++;
			break;
		}
		const uint8_t *val = p + off;

		got_tlv = 1;
		switch (tlv_type) {
		case 1u: /* Chassis ID */
			if (tlv_len >= 2u) {
				uint8_t sub = val[0];

				if (sub == 4u && tlv_len == 7u)
					tap_fmt_mac(val + 1u, chassis_id, sizeof(chassis_id));
				else if (sub == 5u && tlv_len == 6u && val[1] == 1u)
					tap_fmt_ipv4(rd_be32(val + 2u), chassis_id, sizeof(chassis_id));
				else
					copy_printable(chassis_id, sizeof(chassis_id), val + 1u, tlv_len - 1u);
				if (!chassis_id[0])
					format_hex_bytes(chassis_id, sizeof(chassis_id), val + 1u, tlv_len - 1u, ':');
			}
			break;
		case 2u: /* Port ID */
			if (tlv_len >= 2u) {
				uint8_t sub = val[0];

				if (sub == 3u && tlv_len == 7u)
					tap_fmt_mac(val + 1u, port_id, sizeof(port_id));
				else
					copy_printable(port_id, sizeof(port_id), val + 1u, tlv_len - 1u);
				if (!port_id[0])
					format_hex_bytes(port_id, sizeof(port_id), val + 1u, tlv_len - 1u, ':');
			}
			break;
		case 3u: /* TTL */
			if (tlv_len >= 2u)
				ttl = rd_be16(val);
			break;
		case 4u: /* Port Description (fallback if Port ID empty) */
			if (!port_id[0])
				copy_printable(port_id, sizeof(port_id), val, tlv_len);
			break;
		case 5u: /* System Name */
			copy_printable(sys_name, sizeof(sys_name), val, tlv_len);
			break;
		case 6u: /* System Description */
			copy_printable(sys_desc, sizeof(sys_desc), val, tlv_len);
			break;
		case 8u: /* Management Address */
			if (tlv_len >= 6u) {
				uint8_t alen = val[0];

				if (alen >= 2u && (size_t)alen + 1u <= tlv_len) {
					uint8_t af = val[1];

					if (af == 1u && alen == 5u)
						tap_fmt_ipv4(rd_be32(val + 2u), mgmt_ip, sizeof(mgmt_ip));
				}
			}
			break;
		case 127u: /* Organizationally Specific: IEEE 802.1 PVID */
			if (tlv_len >= 6u && val[0] == 0x00u && val[1] == 0x80u &&
			    val[2] == 0xc2u && val[3] == 0x01u) {
				pvid = rd_be16(val + 4u) & 0x0fffu;
			}
			break;
		default:
			break;
		}
		off += tlv_len;
	}

	if (!got_tlv)
		return;
	inv->totals.lldp++;
	struct tap_switch_entry *sw = switch_upsert(inv, TAP_SW_LLDP, src_mac,
						    chassis_id, port_id, now_ms);

	copy_iface(sw->iface, iface);
	if (chassis_id[0])
		snprintf(sw->chassis_id, sizeof(sw->chassis_id), "%s", chassis_id);
	if (port_id[0])
		snprintf(sw->port_id, sizeof(sw->port_id), "%s", port_id);
	if (sys_name[0])
		snprintf(sw->sys_name, sizeof(sw->sys_name), "%s", sys_name);
	if (sys_desc[0])
		snprintf(sw->sys_desc, sizeof(sw->sys_desc), "%s", sys_desc);
	if (mgmt_ip[0])
		snprintf(sw->mgmt_ip, sizeof(sw->mgmt_ip), "%s", mgmt_ip);
	sw->ttl = ttl;
	if (pvid > 0u)
		sw->native_vlan = pvid;
}

/* --------------------------------------------------------------------------
 * CDP (Cisco Discovery Protocol, SNAP 00:00:0c:20:00)
 * -------------------------------------------------------------------------- */

static void parse_cdp(struct tap_inventory *inv, const char *iface,
		      const uint8_t src_mac[6], const uint8_t *p, size_t len,
		      uint64_t now_ms)
{
	if (len < 4u) {
		inv->totals.parse_errors++;
		return;
	}
	uint8_t ttl = p[1];
	char device_id[64] = "";
	char port_id[64] = "";
	char platform[64] = "";
	char version[96] = "";
	char mgmt_ip[46] = "";
	uint32_t caps = 0;
	uint16_t native_vlan = 0;
	size_t off = 4u;
	int got_tlv = 0;

	while (off + 4u <= len) {
		uint16_t t = rd_be16(p + off);
		uint16_t tlen = rd_be16(p + off + 2u);

		if (tlen < 4u || off + (size_t)tlen > len) {
			inv->totals.parse_errors++;
			break;
		}
		const uint8_t *val = p + off + 4u;
		size_t vlen = (size_t)tlen - 4u;

		got_tlv = 1;
		switch (t) {
		case 0x0001u: /* Device ID */
			copy_printable(device_id, sizeof(device_id), val, vlen);
			break;
		case 0x0002u: /* Addresses */
			if (vlen >= 4u) {
				uint32_t naddr = rd_be32(val);
				size_t aoff = 4u;

				for (uint32_t i = 0; i < naddr && i < 8u && aoff + 2u <= vlen; i++) {
					uint8_t ptype = val[aoff];
					uint8_t plen = val[aoff + 1u];

					aoff += 2u;
					if (aoff + (size_t)plen + 2u > vlen)
						break;
					const uint8_t *proto = val + aoff;

					aoff += plen;
					uint16_t alen = rd_be16(val + aoff);

					aoff += 2u;
					if (aoff + (size_t)alen > vlen)
						break;
					if (ptype == 1u && plen == 1u && proto[0] == 0xccu &&
					    alen == 4u && !mgmt_ip[0]) {
						tap_fmt_ipv4(rd_be32(val + aoff), mgmt_ip, sizeof(mgmt_ip));
					}
					aoff += alen;
				}
			}
			break;
		case 0x0003u: /* Port ID */
			copy_printable(port_id, sizeof(port_id), val, vlen);
			break;
		case 0x0004u: /* Capabilities */
			if (vlen >= 4u)
				caps = rd_be32(val);
			break;
		case 0x0005u: /* Software Version */
			copy_printable(version, sizeof(version), val, vlen);
			break;
		case 0x0006u: /* Platform */
			copy_printable(platform, sizeof(platform), val, vlen);
			break;
		case 0x000au: /* Native VLAN */
			if (vlen >= 2u)
				native_vlan = rd_be16(val) & 0x0fffu;
			break;
		default:
			break;
		}
		off += tlen;
	}

	if (!got_tlv)
		return;
	inv->totals.cdp++;
	struct tap_switch_entry *sw = switch_upsert(inv, TAP_SW_CDP, src_mac,
						    device_id, port_id, now_ms);

	copy_iface(sw->iface, iface);
	if (device_id[0]) {
		snprintf(sw->chassis_id, sizeof(sw->chassis_id), "%s", device_id);
		snprintf(sw->sys_name, sizeof(sw->sys_name), "%s", device_id);
	}
	if (port_id[0])
		snprintf(sw->port_id, sizeof(sw->port_id), "%s", port_id);
	if (platform[0])
		snprintf(sw->platform, sizeof(sw->platform), "%s", platform);
	if (version[0])
		snprintf(sw->sys_desc, sizeof(sw->sys_desc), "%s", version);
	if (mgmt_ip[0])
		snprintf(sw->mgmt_ip, sizeof(sw->mgmt_ip), "%s", mgmt_ip);
	sw->ttl = ttl;
	sw->capabilities = caps;
	if (native_vlan > 0u)
		sw->native_vlan = native_vlan;
}

/* --------------------------------------------------------------------------
 * ARP (IPv4<->MAC + Gratuitous & Spoof Anomaly Detection)
 * -------------------------------------------------------------------------- */

static void parse_arp(struct tap_inventory *inv, const char *iface,
		      uint16_t vlan_id, const uint8_t *p, size_t len,
		      uint64_t now_ms)
{
	if (len < 28u) {
		inv->totals.parse_errors++;
		return;
	}
	uint16_t htype = rd_be16(p + 0u);
	uint16_t ptype = rd_be16(p + 2u);
	uint8_t hlen = p[4];
	uint8_t plen = p[5];
	uint16_t oper = rd_be16(p + 6u);

	if (htype != 1u || ptype != 0x0800u || hlen != 6u || plen != 4u)
		return;
	if (oper != 1u && oper != 2u)
		return;

	const uint8_t *sha = p + 8u;
	uint32_t spa = rd_be32(p + 14u);
	const uint8_t *tha = p + 18u;
	uint32_t tpa = rd_be32(p + 24u);

	inv->totals.arp++;
	if (spa == 0u || is_mac_zero(sha) || is_mac_bcast(sha))
		return;

	int is_grat = (spa == tpa) || (oper == 2u && (is_mac_zero(tha) || is_mac_bcast(tha)));

	if (is_grat)
		inv->totals.arp_gratuitous++;

	struct tap_host_entry *h = host_find_or_alloc(inv, spa, sha, now_ms);

	if (!is_mac_zero(h->mac) && memcmp(h->mac, sha, 6u) != 0) {
		memcpy(h->prev_mac, h->mac, 6u);
		h->has_prev_mac = 1u;
		h->spoof_count++;
		inv->totals.arp_spoof_anomalies++;
	}
	memcpy(h->mac, sha, 6u);
	if (vlan_id > 0u)
		h->vlan_id = vlan_id;
	h->arp_count++;
	if (is_grat)
		h->gratuitous_count++;
	copy_iface(h->iface, iface);
}

/* --------------------------------------------------------------------------
 * DHCP (UDP 67/68)
 * -------------------------------------------------------------------------- */

static void parse_dhcp(struct tap_inventory *inv, const char *iface,
		       uint16_t vlan_id, const uint8_t eth_src[6],
		       const uint8_t *p, size_t len, uint64_t now_ms)
{
	/* BOOTP fixed header (236) + 4-byte DHCP magic cookie */
	if (len < 240u)
		return;
	if (p[236] != 0x63u || p[237] != 0x82u || p[238] != 0x53u || p[239] != 0x63u)
		return;

	uint8_t op = p[0];
	uint8_t hlen = p[2];
	uint32_t ciaddr = rd_be32(p + 12u);
	uint32_t yiaddr = rd_be32(p + 16u);
	uint32_t siaddr = rd_be32(p + 20u);
	const uint8_t *chaddr = (hlen == 6u) ? (p + 28u) : NULL;

	uint8_t msg_type = 0;
	uint32_t req_ip = 0;
	uint32_t srv_id = 0;
	uint32_t subnet = 0;
	uint32_t router = 0;
	uint32_t dns_ip = 0;
	char hostname[64] = "";
	char vendor[64] = "";
	char prl[64] = "";

	size_t off = 240u;

	while (off < len) {
		uint8_t code = p[off++];

		if (code == 0u) /* pad */
			continue;
		if (code == 255u) /* end */
			break;
		if (off >= len)
			break;
		uint8_t olen = p[off++];

		if (off + (size_t)olen > len)
			break;
		const uint8_t *oval = p + off;

		switch (code) {
		case 1u: /* Subnet Mask */
			if (olen == 4u)
				subnet = rd_be32(oval);
			break;
		case 3u: /* Router */
			if (olen >= 4u)
				router = rd_be32(oval);
			break;
		case 6u: /* DNS Server */
			if (olen >= 4u)
				dns_ip = rd_be32(oval);
			break;
		case 12u: /* Hostname */
			copy_printable(hostname, sizeof(hostname), oval, olen);
			break;
		case 50u: /* Requested IP */
			if (olen == 4u)
				req_ip = rd_be32(oval);
			break;
		case 53u: /* DHCP Message Type */
			if (olen == 1u)
				msg_type = oval[0];
			break;
		case 54u: /* Server Identifier */
			if (olen == 4u)
				srv_id = rd_be32(oval);
			break;
		case 55u: /* Parameter Request List */
		{
			size_t pos = 0;

			for (size_t i = 0; i < olen && pos + 5u < sizeof(prl); i++) {
				int w = snprintf(prl + pos, sizeof(prl) - pos,
						 "%s%u", i ? "," : "", (unsigned)oval[i]);

				if (w <= 0)
					break;
				pos += (size_t)w;
			}
			break;
		}
		case 60u: /* Vendor Class Identifier */
			copy_printable(vendor, sizeof(vendor), oval, olen);
			break;
		default:
			break;
		}
		off += olen;
	}

	inv->totals.dhcp++;

	/* Server Offer(2) / ACK(5) */
	if (op == 2u && (msg_type == 2u || msg_type == 5u)) {
		uint32_t sid = srv_id ? srv_id : siaddr;

		if (sid != 0u) {
			struct tap_dhcp_server_entry *ds = dhcp_srv_upsert(inv, sid, eth_src, now_ms);

			if (subnet)
				ds->subnet_be = subnet;
			if (router)
				ds->router_be = router;
			if (dns_ip)
				ds->dns_be = dns_ip;
			copy_iface(ds->iface, iface);
		}
	}

	/* Update client host record */
	uint32_t client_ip = yiaddr ? yiaddr : (ciaddr ? ciaddr : req_ip);

	if (chaddr && !is_mac_zero(chaddr) && !is_mac_bcast(chaddr)) {
		struct tap_host_entry *h = host_find_or_alloc(inv, client_ip, chaddr, now_ms);

		if (is_mac_zero(h->mac))
			memcpy(h->mac, chaddr, 6u);
		if (vlan_id > 0u)
			h->vlan_id = vlan_id;
		h->dhcp_count++;
		if (hostname[0])
			snprintf(h->hostname, sizeof(h->hostname), "%s", hostname);
		if (vendor[0])
			snprintf(h->dhcp_vendor, sizeof(h->dhcp_vendor), "%s", vendor);
		if (srv_id)
			tap_fmt_ipv4(srv_id, h->dhcp_server, sizeof(h->dhcp_server));
		if (subnet)
			tap_fmt_ipv4(subnet, h->dhcp_subnet, sizeof(h->dhcp_subnet));
		if (prl[0])
			snprintf(h->dhcp_fpr, sizeof(h->dhcp_fpr), "%s", prl);
		copy_iface(h->iface, iface);
	}
}

/* --------------------------------------------------------------------------
 * DNS / mDNS (UDP 53 / 5353, RFC 1035 with bounded pointer-jump protection)
 * -------------------------------------------------------------------------- */

static int dns_decode_name(const uint8_t *msg, size_t msg_len, size_t start,
			   char *out, size_t out_cap, size_t *next_off)
{
	size_t off = start;
	size_t o = 0;
	int jumped = 0;
	int hops = 0;

	if (out_cap == 0u || start >= msg_len)
		return -1;
	out[0] = '\0';

	while (off < msg_len) {
		uint8_t lab = msg[off];

		if (lab == 0u) {
			if (!jumped && next_off)
				*next_off = off + 1u;
			out[o] = '\0';
			return (o > 0u) ? 0 : -1;
		}
		if ((lab & 0xc0u) == 0xc0u) {
			if (off + 1u >= msg_len || ++hops > 8)
				return -1;
			uint16_t ptr = (uint16_t)(((uint16_t)(lab & 0x3fu) << 8) | msg[off + 1u]);

			if ((size_t)ptr >= msg_len)
				return -1;
			if (!jumped && next_off)
				*next_off = off + 2u;
			jumped = 1;
			off = ptr;
			continue;
		}
		if ((lab & 0xc0u) != 0u)
			return -1;
		off++;
		if (off + (size_t)lab > msg_len)
			return -1;
		if (o > 0u && o + 1u < out_cap)
			out[o++] = '.';
		for (size_t i = 0; i < lab && o + 1u < out_cap; i++) {
			uint8_t c = msg[off + i];

			if (c >= 0x21u && c <= 0x7eu && c != '"' && c != '\\')
				out[o++] = (char)tolower(c);
			else
				out[o++] = '_';
		}
		off += lab;
	}
	return -1;
}

static void parse_dns(struct tap_inventory *inv, const char *iface,
		      uint8_t is_mdns, uint32_t src_ip_be,
		      const uint8_t *p, size_t len, uint64_t now_ms)
{
	if (len < 12u)
		return;
	uint16_t flags = rd_be16(p + 2u);
	uint16_t qdcount = rd_be16(p + 4u);
	uint16_t ancount = rd_be16(p + 6u);
	uint8_t is_resp = (flags & 0x8000u) ? 1u : 0u;

	if (qdcount == 0u && ancount == 0u)
		return;

	size_t off = 12u;
	char first_qname[128] = "";
	uint16_t first_qtype = 0;

	/* Advance past ALL questions (capped at 64) so answer offset stays synchronized. */
	const uint16_t max_q_skip = 64u;
	uint16_t q_lim = (qdcount < max_q_skip) ? qdcount : max_q_skip;

	for (uint16_t i = 0; i < q_lim; i++) {
		char qname[128];
		size_t next = 0;

		if (dns_decode_name(p, len, off, qname, sizeof(qname), &next) != 0)
			return;
		if (next + 4u > len)
			return;
		uint16_t qtype = rd_be16(p + next);

		off = next + 4u;
		if (i == 0u) {
			snprintf(first_qname, sizeof(first_qname), "%s", qname);
			first_qtype = qtype;
		}
		if (!is_resp && i < 4u) {
			dns_upsert(inv, iface, is_mdns, 0u, qtype, qname, src_ip_be, 0u, now_ms);
		}
	}

	/* Parse answer section only when every question was skipped cleanly */
	int recorded_ans = 0;

	if (is_resp && ancount > 0u && qdcount <= max_q_skip) {
		for (uint16_t i = 0; i < ancount && i < 8u && off < len; i++) {
			char rname[128];
			size_t next = 0;

			if (dns_decode_name(p, len, off, rname, sizeof(rname), &next) != 0)
				break;
			if (next + 10u > len)
				break;
			uint16_t rtype = rd_be16(p + next);
			uint16_t rdlen = rd_be16(p + next + 8u);

			off = next + 10u;
			if (off + (size_t)rdlen > len)
				break;
			uint32_t ans_ip = 0;

			if (rtype == 1u && rdlen == 4u)
				ans_ip = rd_be32(p + off);
			dns_upsert(inv, iface, is_mdns, 1u, rtype, rname, src_ip_be, ans_ip, now_ms);
			recorded_ans = 1;
			off += rdlen;
		}
	}
	if (is_resp && !recorded_ans && first_qname[0]) {
		dns_upsert(inv, iface, is_mdns, 1u, first_qtype, first_qname, src_ip_be, 0u, now_ms);
	}

	if (is_mdns)
		inv->totals.mdns++;
	else
		inv->totals.dns++;
}

/* --------------------------------------------------------------------------
 * TLS ClientHello -> FoxIO JA4 Fingerprint
 * -------------------------------------------------------------------------- */

static inline int is_grease(uint16_t v)
{
	return ((v & 0x0f0fu) == 0x0a0au) && ((v >> 8) == (v & 0xffu));
}

static void sort_u16(uint16_t *arr, size_t n)
{
	/* Insertion sort: zero extra stack, fast for <= 128 items */
	for (size_t i = 1u; i < n; i++) {
		uint16_t key = arr[i];
		size_t j = i;

		while (j > 0u && arr[j - 1u] > key) {
			arr[j] = arr[j - 1u];
			j--;
		}
		arr[j] = key;
	}
}

static void tls_version_str(uint16_t ver, char out[4])
{
	switch (ver) {
	case 0x0304u: snprintf(out, 4u, "13"); break;
	case 0x0303u: snprintf(out, 4u, "12"); break;
	case 0x0302u: snprintf(out, 4u, "11"); break;
	case 0x0301u: snprintf(out, 4u, "10"); break;
	case 0x0300u: snprintf(out, 4u, "s3"); break;
	case 0x0002u: snprintf(out, 4u, "s2"); break;
	default:      snprintf(out, 4u, "00"); break;
	}
}

static int sni_looks_like_ip(const char *s)
{
	if (!s || !s[0])
		return 0;
	struct in_addr a4;
	struct in6_addr a6;

	if (inet_pton(AF_INET, s, &a4) == 1)
		return 1;
	if (inet_pton(AF_INET6, s, &a6) == 1)
		return 1;
	return 0;
}

static void sha256_prefix12(const char *str, size_t len, char out[13])
{
	static const char hex[] = "0123456789abcdef";

	if (len == 0u) {
		memcpy(out, "000000000000", 13u);
		return;
	}
	uint8_t dig[32];

	tap_sha256((const uint8_t *)str, len, dig);
	for (size_t i = 0; i < 6u; i++) {
		out[i * 2u]     = hex[dig[i] >> 4];
		out[i * 2u + 1u] = hex[dig[i] & 0x0fu];
	}
	out[12] = '\0';
}

int tap_compute_ja4(const uint8_t *p, size_t len,
		    char ja4_out[40], char tls_ver_out[4],
		    char sni_out[128], char alpn_out[16],
		    uint8_t *cipher_cnt_out, uint8_t *ext_cnt_out)
{
	/* Minimum TLS record header (5) + Handshake header (4) + ClientHello fixed fields (34) */
	if (!p || len < 43u)
		return -1;
	if (p[0] != 0x16u) /* Handshake record */
		return -1;
	uint16_t rec_ver = rd_be16(p + 1u);

	if (rec_ver < 0x0300u || rec_ver > 0x0304u)
		return -1;
	uint16_t rec_len = rd_be16(p + 3u);

	if (rec_len < 38u || (size_t)rec_len + 5u > len) {
		/* Allow truncated TCP segment only if we still have complete ClientHello?
		 * Safer: require complete handshake message inside the single segment. */
		if (len < 9u)
			return -1;
	}
	size_t rec_end = (5u + (size_t)rec_len <= len) ? (5u + (size_t)rec_len) : len;

	/* Handshake header */
	if (p[5] != 0x01u) /* ClientHello */
		return -1;
	uint32_t hs_len = ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 8) | (uint32_t)p[8];
	size_t hs_end = 9u + (size_t)hs_len;

	if (hs_len < 34u || hs_end > rec_end)
		return -1;

	size_t off = 9u;
	uint16_t client_ver = rd_be16(p + off);

	off += 2u + 32u; /* version + random */
	if (off + 1u > hs_end)
		return -1;
	uint8_t sid_len = p[off++];

	if (off + (size_t)sid_len + 2u > hs_end)
		return -1;
	off += sid_len;

	/* Cipher suites */
	uint16_t cs_bytes = rd_be16(p + off);

	off += 2u;
	if ((cs_bytes & 1u) != 0u || off + (size_t)cs_bytes > hs_end)
		return -1;

	uint16_t ciphers[128];
	size_t n_ciphers = 0;
	size_t total_ciphers = 0;

	for (size_t i = 0; i < cs_bytes; i += 2u) {
		uint16_t cs = rd_be16(p + off + i);

		if (is_grease(cs))
			continue;
		total_ciphers++;
		if (n_ciphers < 128u)
			ciphers[n_ciphers++] = cs;
	}
	off += cs_bytes;

	/* Compression methods */
	if (off + 1u > hs_end)
		return -1;
	uint8_t comp_len = p[off++];

	if (off + (size_t)comp_len > hs_end)
		return -1;
	off += comp_len;

	/* Extensions (optional in TLS 1.0/1.1) */
	uint16_t exts[128];
	size_t n_exts = 0;        /* excluding SNI & ALPN for JA4_c */
	size_t total_exts = 0;    /* including SNI & ALPN for JA4_a */
	uint16_t sigalgs[64];
	size_t n_sigalgs = 0;
	uint16_t best_ver = client_ver;
	char sni[128] = "";
	char alpn_raw[32] = "";
	size_t alpn_raw_len = 0;
	uint8_t alpn_wire_first = 0;
	uint8_t alpn_wire_last = 0;
	int has_alpn = 0;

	if (off + 2u <= hs_end) {
		uint16_t ext_total = rd_be16(p + off);

		off += 2u;
		if (off + (size_t)ext_total > hs_end)
			return -1;
		size_t ext_end = off + (size_t)ext_total;

		while (off + 4u <= ext_end) {
			uint16_t etype = rd_be16(p + off);
			uint16_t elen = rd_be16(p + off + 2u);

			off += 4u;
			if (off + (size_t)elen > ext_end)
				return -1;
			const uint8_t *eval = p + off;

			if (!is_grease(etype)) {
				total_exts++;
				if (etype != 0x0000u && etype != 0x0010u && n_exts < 128u)
					exts[n_exts++] = etype;

				if (etype == 0x0000u && elen >= 5u) {
					/* SNI list */
					uint16_t lbytes = rd_be16(eval);

					if ((size_t)lbytes + 2u <= elen && lbytes >= 3u) {
						uint8_t ntype = eval[2];
						uint16_t nlen = rd_be16(eval + 3u);

						if (ntype == 0u && (size_t)nlen + 5u <= elen)
							copy_printable(sni, sizeof(sni), eval + 5u, nlen);
					}
				} else if (etype == 0x0010u && elen >= 4u) {
					/* ALPN: first protocol */
					uint16_t lbytes = rd_be16(eval);

					if ((size_t)lbytes + 2u <= elen && lbytes >= 2u) {
						uint8_t plen = eval[2];

						if (plen > 0u && (size_t)plen + 3u <= elen) {
							alpn_wire_first = eval[3];
							alpn_wire_last = eval[3u + (size_t)plen - 1u];
							has_alpn = 1;
							alpn_raw_len = plen < sizeof(alpn_raw) - 1u ? plen : sizeof(alpn_raw) - 1u;
							memcpy(alpn_raw, eval + 3u, alpn_raw_len);
							alpn_raw[alpn_raw_len] = '\0';
						}
					}
				} else if (etype == 0x002bu && elen >= 3u) {
					/* supported_versions */
					uint8_t vbytes = eval[0];

					if ((vbytes & 1u) == 0u && (size_t)vbytes + 1u <= elen) {
						uint16_t hi = 0;

						for (size_t j = 0; j < vbytes; j += 2u) {
							uint16_t v = rd_be16(eval + 1u + j);

							if (!is_grease(v) && v > hi)
								hi = v;
						}
						if (hi != 0u)
							best_ver = hi;
					}
				} else if (etype == 0x000du && elen >= 4u) {
					/* signature_algorithms (preserved in wire order) */
					uint16_t sbytes = rd_be16(eval);

					if ((sbytes & 1u) == 0u && (size_t)sbytes + 2u <= elen) {
						for (size_t j = 0; j < sbytes && n_sigalgs < 64u; j += 2u) {
							uint16_t sa = rd_be16(eval + 2u + j);

							if (!is_grease(sa))
								sigalgs[n_sigalgs++] = sa;
						}
					}
				}
			}
			off += elen;
		}
	}

	/* JA4_a */
	char ver_s[4];

	tls_version_str(best_ver, ver_s);
	char sni_flag = (sni[0] && !sni_looks_like_ip(sni)) ? 'd' : 'i';
	unsigned cc = (unsigned)(total_ciphers > 99u ? 99u : total_ciphers);
	unsigned ec = (unsigned)(total_exts > 99u ? 99u : total_exts);
	char alpn_pair[3] = "00";

	if (has_alpn) {
		static const char hex[] = "0123456789abcdef";
		unsigned char first = alpn_wire_first;
		unsigned char last = alpn_wire_last;

		if (isalnum(first) && isalnum(last)) {
			alpn_pair[0] = (char)first;
			alpn_pair[1] = (char)last;
		} else {
			alpn_pair[0] = hex[first >> 4];
			alpn_pair[1] = hex[last & 0x0fu];
		}
	}

	/* JA4_b: sorted non-GREASE cipher suites */
	sort_u16(ciphers, n_ciphers);
	char list_buf[1024];
	size_t pos = 0;

	for (size_t i = 0; i < n_ciphers && pos + 6u < sizeof(list_buf); i++) {
		int w = snprintf(list_buf + pos, sizeof(list_buf) - pos,
				 "%s%04x", i ? "," : "", ciphers[i]);

		if (w <= 0)
			break;
		pos += (size_t)w;
	}
	char ja4_b[13];

	sha256_prefix12(list_buf, pos, ja4_b);

	/* JA4_c: sorted extensions (no SNI/ALPN) + "_" + unsorted signature_algorithms */
	sort_u16(exts, n_exts);
	pos = 0;
	for (size_t i = 0; i < n_exts && pos + 6u < sizeof(list_buf); i++) {
		int w = snprintf(list_buf + pos, sizeof(list_buf) - pos,
				 "%s%04x", i ? "," : "", exts[i]);

		if (w <= 0)
			break;
		pos += (size_t)w;
	}
	if (n_sigalgs > 0u && pos + 2u < sizeof(list_buf)) {
		list_buf[pos++] = '_';
		for (size_t i = 0; i < n_sigalgs && pos + 6u < sizeof(list_buf); i++) {
			int w = snprintf(list_buf + pos, sizeof(list_buf) - pos,
					 "%s%04x", i ? "," : "", sigalgs[i]);

			if (w <= 0)
				break;
			pos += (size_t)w;
		}
	}
	char ja4_c[13];

	sha256_prefix12(list_buf, pos, ja4_c);

	snprintf(ja4_out, 40u, "t%s%c%02u%02u%s_%s_%s",
		 ver_s, sni_flag, cc, ec, alpn_pair, ja4_b, ja4_c);
	if (tls_ver_out)
		snprintf(tls_ver_out, 4u, "%s", ver_s);
	if (sni_out)
		snprintf(sni_out, 128u, "%s", sni);
	if (alpn_out)
		copy_printable(alpn_out, 16u, (const uint8_t *)alpn_raw, alpn_raw_len);
	if (cipher_cnt_out)
		*cipher_cnt_out = (uint8_t)cc;
	if (ext_cnt_out)
		*ext_cnt_out = (uint8_t)ec;
	return 0;
}

/* --------------------------------------------------------------------------
 * IPv4 / IPv6 Transport Demux & Top-Level Ethernet Dissector
 * -------------------------------------------------------------------------- */

static void parse_udp(struct tap_inventory *inv, const char *iface,
		      uint16_t vlan_id, const uint8_t eth_src[6],
		      uint32_t src_ip_be, const uint8_t *p, size_t len,
		      uint64_t now_ms)
{
	if (len < 8u)
		return;
	uint16_t sport = rd_be16(p + 0u);
	uint16_t dport = rd_be16(p + 2u);
	uint16_t ulen = rd_be16(p + 4u);

	if (ulen < 8u)
		return;
	size_t pay_len = ((size_t)ulen <= len) ? ((size_t)ulen - 8u) : (len - 8u);
	const uint8_t *pay = p + 8u;

	if ((sport == 67u && dport == 68u) || (sport == 68u && dport == 67u)) {
		parse_dhcp(inv, iface, vlan_id, eth_src, pay, pay_len, now_ms);
	} else if (sport == 53u || dport == 53u) {
		parse_dns(inv, iface, 0u, src_ip_be, pay, pay_len, now_ms);
	} else if (sport == 5353u || dport == 5353u) {
		parse_dns(inv, iface, 1u, src_ip_be, pay, pay_len, now_ms);
	}
}

static void parse_tcp(struct tap_inventory *inv, const char *iface,
		      uint32_t src_ip_be, uint32_t dst_ip_be,
		      const uint8_t *p, size_t len, uint64_t now_ms)
{
	if (len < 20u)
		return;
	uint16_t sport = rd_be16(p + 0u);
	uint16_t dport = rd_be16(p + 2u);
	size_t data_off = (size_t)((p[12] >> 4) & 0x0fu) * 4u;

	if (data_off < 20u || data_off >= len)
		return;
	const uint8_t *pay = p + data_off;
	size_t pay_len = len - data_off;

	/* Fast pre-filter: TLS Handshake record (0x16) + ClientHello (0x01) */
	if (pay_len < 43u || pay[0] != 0x16u || pay[5] != 0x01u)
		return;

	char ja4[40];
	char tls_ver[4];
	char sni[128];
	char alpn[16];
	uint8_t cc = 0, ec = 0;

	if (tap_compute_ja4(pay, pay_len, ja4, tls_ver, sni, alpn, &cc, &ec) == 0) {
		inv->totals.tls_client_hello++;
		ja4_upsert(inv, iface, src_ip_be, dst_ip_be, sport, dport,
			   ja4, tls_ver, sni, alpn, cc, ec, now_ms);
	}
}

static void parse_ipv4(struct tap_inventory *inv, const char *iface,
		       uint16_t vlan_id, const uint8_t eth_src[6],
		       const uint8_t *p, size_t len, uint64_t now_ms)
{
	if (len < 20u)
		return;
	uint8_t ver = (uint8_t)(p[0] >> 4);
	size_t ihl = (size_t)(p[0] & 0x0fu) * 4u;

	if (ver != 4u || ihl < 20u || ihl > len)
		return;
	uint16_t tot_len = rd_be16(p + 2u);

	if (tot_len < ihl)
		return;
	size_t ip_len = ((size_t)tot_len <= len) ? (size_t)tot_len : len;
	uint16_t frag = rd_be16(p + 6u);

	if ((frag & 0x1fffu) != 0u) /* non-initial fragment */
		return;
	uint8_t proto = p[9];
	uint32_t src_ip = rd_be32(p + 12u);
	uint32_t dst_ip = rd_be32(p + 16u);

	if (proto == 17u)
		parse_udp(inv, iface, vlan_id, eth_src, src_ip, p + ihl, ip_len - ihl, now_ms);
	else if (proto == 6u)
		parse_tcp(inv, iface, src_ip, dst_ip, p + ihl, ip_len - ihl, now_ms);
}

static void parse_ipv6(struct tap_inventory *inv, const char *iface,
		       uint16_t vlan_id, const uint8_t eth_src[6],
		       const uint8_t *p, size_t len, uint64_t now_ms)
{
	if (len < 40u || (p[0] >> 4) != 6u)
		return;
	uint16_t plen = rd_be16(p + 4u);
	uint8_t nxt = p[6];
	size_t pay_len = ((size_t)plen + 40u <= len) ? (size_t)plen : (len - 40u);

	if (nxt == 17u)
		parse_udp(inv, iface, vlan_id, eth_src, 0u, p + 40u, pay_len, now_ms);
	else if (nxt == 6u)
		parse_tcp(inv, iface, 0u, 0u, p + 40u, pay_len, now_ms);
}

void tap_parse_frame(struct tap_inventory *inv, const char *iface,
		     const uint8_t *frame, size_t len, uint64_t now_ms)
{
	if (!inv || !frame || len < 14u)
		return;

	inv->totals.frames++;
	inv->totals.bytes += len;

	const uint8_t *src_mac = frame + 6u;
	size_t off = 12u;
	uint16_t etype = rd_be16(frame + off);

	off += 2u;

	/* Peel up to 4 stacked 802.1Q / 802.1ad VLAN tags */
	uint16_t outer_vid = 0;
	uint16_t inner_vid = 0;
	uint16_t last_tpid = 0;
	int tag_depth = 0;

	while ((etype == 0x8100u || etype == 0x88a8u || etype == 0x9100u) && tag_depth < 4) {
		if (off + 4u > len) {
			inv->totals.parse_errors++;
			return;
		}
		uint16_t tci = rd_be16(frame + off);
		uint16_t vid = tci & 0x0fffu;

		if (tag_depth == 0) {
			inner_vid = vid;
			last_tpid = etype;
		} else {
			if (tag_depth == 1)
				outer_vid = inner_vid;
			inner_vid = vid;
			last_tpid = etype;
		}
		etype = rd_be16(frame + off + 2u);
		off += 4u;
		tag_depth++;
	}

	if (tag_depth > 0 && inner_vid > 0u) {
		inv->totals.vlan_tagged++;
		vlan_upsert(inv, inner_vid, outer_vid, last_tpid, iface, len, now_ms);
	}

	const uint8_t *pay = frame + off;
	size_t pay_len = len - off;

	/* IEEE 802.3 length field (<= 1500): inspect LLC/SNAP for CDP */
	if (etype <= 1500u) {
		size_t llc_len = ((size_t)etype <= pay_len) ? (size_t)etype : pay_len;

		if (llc_len >= 8u &&
		    pay[0] == 0xaau && pay[1] == 0xaau && pay[2] == 0x03u &&
		    pay[3] == 0x00u && pay[4] == 0x00u && pay[5] == 0x0cu &&
		    rd_be16(pay + 6u) == 0x2000u) {
			parse_cdp(inv, iface, src_mac, pay + 8u, llc_len - 8u, now_ms);
		}
		return;
	}

	switch (etype) {
	case 0x88ccu: /* LLDP */
		parse_lldp(inv, iface, src_mac, pay, pay_len, now_ms);
		break;
	case 0x0806u: /* ARP */
		parse_arp(inv, iface, inner_vid, pay, pay_len, now_ms);
		break;
	case 0x0800u: /* IPv4 */
		parse_ipv4(inv, iface, inner_vid, src_mac, pay, pay_len, now_ms);
		break;
	case 0x86ddu: /* IPv6 */
		parse_ipv6(inv, iface, inner_vid, src_mac, pay, pay_len, now_ms);
		break;
	default:
		break;
	}
}
