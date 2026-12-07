// SPDX-License-Identifier: MIT
/*
 * Pure RFC 2131 DHCPv4 + RFC 5227 ARP wire encoder/decoder.
 * Zero dynamic allocation; bounds-checked against truncated/malformed frames.
 */
#include "netd.h"

#include <ctype.h>
#include <string.h>

#define ETH_HDR_LEN 14u
#define IP_HDR_LEN  20u
#define UDP_HDR_LEN 8u
#define BOOTP_MIN_LEN 240u /* 236 fixed + 4 magic cookie */
#define ARP_FRAME_LEN 42u

static const uint8_t DHCP_MAGIC[4] = { 99, 130, 83, 99 };

static void put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xffu);
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)((v >> 16) & 0xffu);
	p[2] = (uint8_t)((v >> 8) & 0xffu);
	p[3] = (uint8_t)(v & 0xffu);
}

static uint16_t get_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t inet_checksum(const uint8_t *data, size_t len)
{
	uint32_t sum = 0;

	while (len >= 2) {
		sum += get_be16(data);
		data += 2;
		len -= 2;
	}
	if (len == 1)
		sum += (uint32_t)data[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffffu) + (sum >> 16);
	return (uint16_t)(~sum & 0xffffu);
}

static uint16_t udp_checksum(uint32_t src_ip, uint32_t dst_ip,
			     const uint8_t *udp, size_t udp_len)
{
	uint32_t sum = 0;

	sum += (src_ip >> 16) & 0xffffu;
	sum += src_ip & 0xffffu;
	sum += (dst_ip >> 16) & 0xffffu;
	sum += dst_ip & 0xffffu;
	sum += 17u; /* IPPROTO_UDP */
	sum += (uint32_t)udp_len;

	size_t rem = udp_len;
	const uint8_t *p = udp;

	while (rem >= 2) {
		sum += get_be16(p);
		p += 2;
		rem -= 2;
	}
	if (rem == 1)
		sum += (uint32_t)p[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffffu) + (sum >> 16);
	uint16_t res = (uint16_t)(~sum & 0xffffu);

	return res == 0 ? 0xffffu : res;
}

static int hex_nibble(uint8_t c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

int netd_parse_fallback_vendor(const uint8_t *opt, size_t len,
			       uint8_t peer_mac[6], int *has_mac)
{
	size_t plen = strlen(NETD_FALLBACK_VENDOR_PREFIX);

	if (has_mac)
		*has_mac = 0;
	if (!opt || len < plen)
		return 0;
	if (memcmp(opt, NETD_FALLBACK_VENDOR_PREFIX, plen) != 0)
		return 0;
	if (len >= plen + 1 + 17 && opt[plen] == ':' && peer_mac) {
		const uint8_t *p = opt + plen + 1;
		int ok = 1;

		for (int i = 0; i < 6; i++) {
			int hi = hex_nibble(p[i * 3]);
			int lo = hex_nibble(p[i * 3 + 1]);

			if (hi < 0 || lo < 0 || (i < 5 && p[i * 3 + 2] != ':')) {
				ok = 0;
				break;
			}
			peer_mac[i] = (uint8_t)((hi << 4) | lo);
		}
		if (ok && has_mac)
			*has_mac = 1;
	}
	return 1;
}

size_t netd_dhcp_build_packet(uint8_t *out, size_t cap,
			      uint8_t msg_type, uint32_t xid,
			      const uint8_t mac[6],
			      uint32_t ciaddr, uint32_t requested_ip,
			      uint32_t server_id, const char *hostname,
			      int wrap_eth_ip_udp)
{
	size_t hdr_off = wrap_eth_ip_udp ? (ETH_HDR_LEN + IP_HDR_LEN + UDP_HDR_LEN) : 0u;

	if (!out || !mac || cap < hdr_off + 300u)
		return 0;

	memset(out, 0, cap < hdr_off + 360u ? cap : hdr_off + 360u);
	uint8_t *b = out + hdr_off;

	/* BOOTP fixed header (236 bytes) */
	b[0] = 1;		/* BOOTREQUEST */
	b[1] = 1;		/* Ethernet */
	b[2] = 6;		/* MAC len */
	b[3] = 0;		/* hops */
	put_be32(b + 4, xid);
	put_be16(b + 8, 0);	/* secs */
	/* Broadcast flag when client does not yet hold an IP */
	put_be16(b + 10, ciaddr == 0 ? 0x8000u : 0x0000u);
	put_be32(b + 12, ciaddr);
	memcpy(b + 28, mac, 6);
	memcpy(b + 236, DHCP_MAGIC, 4);

	size_t pos = 240;

	/* Option 53: DHCP Message Type */
	b[pos++] = 53;
	b[pos++] = 1;
	b[pos++] = msg_type;

	/* Option 61: Client Identifier (type=1 Ethernet + MAC) */
	b[pos++] = 61;
	b[pos++] = 7;
	b[pos++] = 1;
	memcpy(b + pos, mac, 6);
	pos += 6;

	/* Option 50: Requested IP (in SELECTING REQUEST) */
	if (msg_type == DHCP_MSG_REQUEST && requested_ip != 0 && ciaddr == 0) {
		b[pos++] = 50;
		b[pos++] = 4;
		put_be32(b + pos, requested_ip);
		pos += 4;
	}

	/* Option 54: Server Identifier (in SELECTING REQUEST or RELEASE) */
	if ((msg_type == DHCP_MSG_REQUEST && server_id != 0 && ciaddr == 0) ||
	    (msg_type == DHCP_MSG_RELEASE && server_id != 0)) {
		b[pos++] = 54;
		b[pos++] = 4;
		put_be32(b + pos, server_id);
		pos += 4;
	}

	/* Option 12: Hostname */
	if (hostname && hostname[0] && msg_type != DHCP_MSG_RELEASE) {
		size_t hlen = strlen(hostname);

		if (hlen > 32)
			hlen = 32;
		if (hdr_off + pos + 2 + hlen + 20 < cap) {
			b[pos++] = 12;
			b[pos++] = (uint8_t)hlen;
			memcpy(b + pos, hostname, hlen);
			pos += hlen;
		}
	}

	/* Option 55: Parameter Request List (Subnet, Router, DNS, Hostname, MTU, Lease, T1, T2, Vendor) */
	if (msg_type == DHCP_MSG_DISCOVER || msg_type == DHCP_MSG_REQUEST) {
		static const uint8_t prl[] = { 1, 3, 6, 12, 26, 51, 58, 59, 60 };

		b[pos++] = 55;
		b[pos++] = sizeof(prl);
		memcpy(b + pos, prl, sizeof(prl));
		pos += sizeof(prl);
	}

	/* Option 255: End */
	b[pos++] = 255;

	/* Pad BOOTP to standard 300-byte minimum for older relays/servers */
	while (pos < 300u && hdr_off + pos < cap)
		b[pos++] = 0;

	if (!wrap_eth_ip_udp)
		return pos;

	/* Wrap in Ethernet + IPv4 + UDP (68 -> 67, broadcast) */
	uint32_t src_ip = ciaddr;
	uint32_t dst_ip = 0xffffffffu;
	size_t udp_len = UDP_HDR_LEN + pos;
	size_t ip_len = IP_HDR_LEN + udp_len;

	/* Ethernet header */
	memset(out, 0xff, 6);		/* Broadcast dst MAC */
	memcpy(out + 6, mac, 6);	/* Src MAC */
	put_be16(out + 12, 0x0800u);	/* IPv4 */

	/* IPv4 header */
	uint8_t *ip = out + ETH_HDR_LEN;

	ip[0] = 0x45;
	ip[1] = 0x00;
	put_be16(ip + 2, (uint16_t)ip_len);
	put_be16(ip + 4, (uint16_t)(xid & 0xffffu));
	put_be16(ip + 6, 0);
	ip[8] = 64;			/* TTL */
	ip[9] = 17;			/* UDP */
	put_be16(ip + 10, 0);
	put_be32(ip + 12, src_ip);
	put_be32(ip + 16, dst_ip);
	put_be16(ip + 10, inet_checksum(ip, IP_HDR_LEN));

	/* UDP header */
	uint8_t *udp = ip + IP_HDR_LEN;

	put_be16(udp + 0, 68);
	put_be16(udp + 2, 67);
	put_be16(udp + 4, (uint16_t)udp_len);
	put_be16(udp + 6, 0);
	put_be16(udp + 6, udp_checksum(src_ip, dst_ip, udp, udp_len));

	return ETH_HDR_LEN + ip_len;
}

int netd_dhcp_parse_bootp(const uint8_t *pkt, size_t len,
			  const uint8_t src_mac[6], struct netd_dhcp_msg *out)
{
	if (!pkt || !out || len < BOOTP_MIN_LEN)
		return -1;
	if (pkt[0] != 2)	/* BOOTREPLY only */
		return -1;
	if (pkt[1] != 1 || pkt[2] != 6)	/* Ethernet htype=1, hlen=6 */
		return -1;
	if (memcmp(pkt + 236, DHCP_MAGIC, 4) != 0)
		return -1;

	memset(out, 0, sizeof(*out));
	out->xid = get_be32(pkt + 4);
	out->yiaddr = get_be32(pkt + 16);
	out->siaddr = get_be32(pkt + 20);
	memcpy(out->chaddr, pkt + 28, 6);
	out->has_chaddr = 1;
	if (src_mac)
		memcpy(out->src_mac, src_mac, 6);

	size_t pos = 240;

	while (pos < len) {
		uint8_t code = pkt[pos++];

		if (code == 0)		/* PAD */
			continue;
		if (code == 255)	/* END */
			break;
		if (pos >= len)
			return -1;	/* Truncated option length */
		uint8_t olen = pkt[pos++];

		if (pos + olen > len)
			return -1;	/* Truncated option value */
		const uint8_t *v = pkt + pos;

		switch (code) {
		case 1: /* Subnet Mask */
			if (olen == 4)
				out->subnet_mask = get_be32(v);
			break;
		case 3: /* Router */
			if (olen >= 4)
				out->router = get_be32(v);
			break;
		case 6: /* DNS */
			for (size_t off = 0; off + 4 <= olen && out->dns_count < NETD_MAX_DNS; off += 4)
				out->dns[out->dns_count++] = get_be32(v + off);
			break;
		case 26: /* Interface MTU */
			if (olen == 2)
				out->mtu = get_be16(v);
			break;
		case 51: /* Lease Time */
			if (olen == 4)
				out->lease_s = get_be32(v);
			break;
		case 53: /* Message Type */
			if (olen == 1)
				out->msg_type = v[0];
			break;
		case 54: /* Server Identifier */
			if (olen == 4)
				out->server_id = get_be32(v);
			break;
		case 58: /* Renewal (T1) */
			if (olen == 4)
				out->t1_s = get_be32(v);
			break;
		case 59: /* Rebinding (T2) */
			if (olen == 4)
				out->t2_s = get_be32(v);
			break;
		case 60: /* Vendor Class Identifier */
			if (netd_parse_fallback_vendor(v, olen, out->peer_mac, &out->has_peer_mac))
				out->is_w1700k_fallback = 1;
			break;
		default:
			break;
		}
		pos += olen;
	}

	if (out->msg_type == 0)
		return -1;
	return 0;
}

int netd_dhcp_parse_eth_frame(const uint8_t *frame, size_t len,
			      struct netd_dhcp_msg *out)
{
	if (!frame || !out || len < ETH_HDR_LEN + IP_HDR_LEN + UDP_HDR_LEN + BOOTP_MIN_LEN)
		return -1;
	if (get_be16(frame + 12) != 0x0800u)
		return -1;

	const uint8_t *ip = frame + ETH_HDR_LEN;
	uint8_t ver = ip[0] >> 4;
	size_t ihl = (size_t)(ip[0] & 0x0fu) * 4u;

	if (ver != 4 || ihl < IP_HDR_LEN)
		return -1;
	if (ip[9] != 17) /* UDP */
		return -1;
	if ((get_be16(ip + 6) & 0x3fffu) != 0) /* Reject IPv4 fragments (MF or non-zero offset) */
		return -1;
	uint16_t ip_tot = get_be16(ip + 2);

	if (ip_tot < ihl + UDP_HDR_LEN || ETH_HDR_LEN + ip_tot > len)
		return -1;

	const uint8_t *udp = ip + ihl;
	uint16_t sport = get_be16(udp + 0);
	uint16_t dport = get_be16(udp + 2);
	uint16_t ulen = get_be16(udp + 4);

	if (sport != 67 || (dport != 68 && dport != 67))
		return -1;
	if (ulen < UDP_HDR_LEN + BOOTP_MIN_LEN || ihl + ulen > ip_tot)
		return -1;

	return netd_dhcp_parse_bootp(udp + UDP_HDR_LEN, (size_t)ulen - UDP_HDR_LEN,
				     frame + 6, out);
}

int netd_ipv4_is_valid_host(uint32_t ip, uint8_t prefix)
{
	uint32_t first = (ip >> 24) & 0xffu;

	if (ip == 0 || first == 0u || first == 127u || first >= 224u)
		return 0;
	if (prefix > 0 && prefix < 31) {
		uint32_t mask = netd_prefix_to_mask(prefix);
		uint32_t host = ip & ~mask;

		if (host == 0u || host == ~mask)
			return 0;
	}
	return 1;
}

static size_t build_arp_frame(uint8_t *out, size_t cap,
			      const uint8_t src_mac[6],
			      uint32_t sender_ip, uint32_t target_ip)
{
	if (!out || !src_mac || cap < ARP_FRAME_LEN)
		return 0;

	memset(out, 0, ARP_FRAME_LEN);
	/* Ethernet broadcast */
	memset(out, 0xff, 6);
	memcpy(out + 6, src_mac, 6);
	put_be16(out + 12, 0x0806u); /* ETH_P_ARP */

	uint8_t *a = out + ETH_HDR_LEN;

	put_be16(a + 0, 1);		/* HTYPE Ethernet */
	put_be16(a + 2, 0x0800u);	/* PTYPE IPv4 */
	a[4] = 6;			/* HLEN */
	a[5] = 4;			/* PLEN */
	put_be16(a + 6, 1);		/* OPER Request */
	memcpy(a + 8, src_mac, 6);	/* SHA */
	put_be32(a + 14, sender_ip);	/* SPA (0.0.0.0 for RFC 5227 probe) */
	memset(a + 18, 0, 6);		/* THA */
	put_be32(a + 24, target_ip);	/* TPA */
	return ARP_FRAME_LEN;
}

size_t netd_arp_build_probe(uint8_t *out, size_t cap,
			    const uint8_t src_mac[6], uint32_t target_ip)
{
	return build_arp_frame(out, cap, src_mac, 0u, target_ip);
}

size_t netd_arp_build_garp(uint8_t *out, size_t cap,
			   const uint8_t src_mac[6], uint32_t ip)
{
	return build_arp_frame(out, cap, src_mac, ip, ip);
}

/*
 * RFC 5227 §2.1.1 conflict check:
 * Conflict if another host (SHA != own_mac) sends an ARP packet where:
 *  (a) SPA == target_ip (reply or announcement from existing owner), OR
 *  (b) SPA == 0 && TPA == target_ip && OPER == 1 (simultaneous probe from another host).
 */
int netd_arp_is_conflict(const uint8_t *frame, size_t len,
			 const uint8_t own_mac[6], uint32_t target_ip)
{
	if (!frame || !own_mac || len < ARP_FRAME_LEN || target_ip == 0)
		return 0;
	if (get_be16(frame + 12) != 0x0806u)
		return 0;

	const uint8_t *a = frame + ETH_HDR_LEN;

	if (get_be16(a + 0) != 1 || get_be16(a + 2) != 0x0800u || a[4] != 6 || a[5] != 4)
		return 0;

	const uint8_t *sha = a + 8;

	if (memcmp(sha, own_mac, 6) == 0)
		return 0; /* Ignore our own frames echoed back */

	uint16_t oper = get_be16(a + 6);
	uint32_t spa = get_be32(a + 14);
	uint32_t tpa = get_be32(a + 24);

	if (spa == target_ip)
		return 1;
	if (oper == 1 && spa == 0 && tpa == target_ip)
		return 1;
	return 0;
}
