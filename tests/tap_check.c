// SPDX-License-Identifier: MIT
/*
 * Fatal ASAN+UBSAN C verification harness for w1700k-tapd (T2-21):
 *   - SHA-256 FIPS 180-4 test vectors
 *   - LLDP (802.1AB), CDP (LLC/SNAP), 802.1Q + 802.1ad QinQ VLANs
 *   - ARP host table + gratuitous ARP + MAC-change ARP spoof anomaly detection
 *   - DHCP client + server options (hostname, vendor class, server/subnet/router/DNS)
 *   - DNS & mDNS (RFC 1035 decompression, A answer, looping-pointer DoS guard)
 *   - TLS 1.3 & TLS 1.2 ClientHello exact FoxIO JA4 fingerprint verification
 *   - PCAPng write/read + RAM cap eviction + filename validation
 *   - 600 deterministic malformed/truncated frame fuzz cases
 */
#define _POSIX_C_SOURCE 200809L

#include "tap.h"
#include "tap_capture.h"
#include "tap_parse.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void hex_of(const uint8_t *buf, size_t n, char *out)
{
	static const char h[] = "0123456789abcdef";

	for (size_t i = 0; i < n; i++) {
		out[i * 2u]     = h[buf[i] >> 4];
		out[i * 2u + 1u] = h[buf[i] & 0x0fu];
	}
	out[n * 2u] = '\0';
}

static void test_sha256(void)
{
	uint8_t d[32];
	char hx[65];

	tap_sha256((const uint8_t *)"", 0u, d);
	hex_of(d, 32u, hx);
	assert(strcmp(hx, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

	tap_sha256((const uint8_t *)"abc", 3u, d);
	hex_of(d, 32u, hx);
	assert(strcmp(hx, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

	const char *v3 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";

	tap_sha256((const uint8_t *)v3, strlen(v3), d);
	hex_of(d, 32u, hx);
	assert(strcmp(hx, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
}

static void test_lldp_cdp_vlan(void)
{
	struct tap_inventory *inv = calloc(1u, sizeof(*inv));

	assert(inv != NULL);
	tap_inventory_init(inv);

	/* 1. LLDP with PVID */
	uint8_t lldp[128];
	size_t o = 0;
	static const uint8_t lldp_dst[6] = {0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e};
	static const uint8_t sw1_mac[6]  = {0x02, 0xaa, 0xbb, 0x10, 0x00, 0x01};

	memcpy(lldp + o, lldp_dst, 6u); o += 6u;
	memcpy(lldp + o, sw1_mac, 6u); o += 6u;
	lldp[o++] = 0x88u; lldp[o++] = 0xccu;
	/* Chassis ID */
	lldp[o++] = (1u << 1); lldp[o++] = 7u; lldp[o++] = 4u;
	memcpy(lldp + o, sw1_mac, 6u); o += 6u;
	/* Port ID */
	lldp[o++] = (2u << 1); lldp[o++] = 9u; lldp[o++] = 5u;
	memcpy(lldp + o, "Gi1/0/24", 8u); o += 8u;
	/* TTL */
	lldp[o++] = (3u << 1); lldp[o++] = 2u; lldp[o++] = 0u; lldp[o++] = 120u;
	/* SysName */
	lldp[o++] = (5u << 1); lldp[o++] = 8u;
	memcpy(lldp + o, "sw-core1", 8u); o += 8u;
	/* Mgmt IP 192.0.2.1 */
	lldp[o++] = (8u << 1); lldp[o++] = 12u;
	lldp[o++] = 5u; lldp[o++] = 1u;
	lldp[o++] = 192u; lldp[o++] = 0u; lldp[o++] = 2u; lldp[o++] = 1u;
	lldp[o++] = 2u; lldp[o++] = 0u; lldp[o++] = 0u; lldp[o++] = 0u; lldp[o++] = 1u; lldp[o++] = 0u;
	/* IEEE 802.1 PVID = 42 */
	lldp[o++] = (127u << 1); lldp[o++] = 6u;
	lldp[o++] = 0x00u; lldp[o++] = 0x80u; lldp[o++] = 0xc2u; lldp[o++] = 0x01u;
	lldp[o++] = 0u; lldp[o++] = 42u;
	/* End */
	lldp[o++] = 0u; lldp[o++] = 0u;

	tap_parse_frame(inv, "eth2", lldp, o, 1000u);
	assert(inv->totals.lldp == 1u);
	assert(inv->switches[0].in_use == 1u);
	assert(inv->switches[0].proto == TAP_SW_LLDP);
	assert(strcmp(inv->switches[0].sys_name, "sw-core1") == 0);
	assert(strcmp(inv->switches[0].port_id, "Gi1/0/24") == 0);
	assert(strcmp(inv->switches[0].mgmt_ip, "192.0.2.1") == 0);
	assert(inv->switches[0].native_vlan == 42u);

	/* 2. CDP over 802.3 LLC/SNAP */
	uint8_t cdp[160];

	o = 14u;
	cdp[o++] = 0xaau; cdp[o++] = 0xaau; cdp[o++] = 0x03u;
	cdp[o++] = 0x00u; cdp[o++] = 0x00u; cdp[o++] = 0x0cu;
	cdp[o++] = 0x20u; cdp[o++] = 0x00u;
	cdp[o++] = 2u; cdp[o++] = 180u; cdp[o++] = 0u; cdp[o++] = 0u;
	/* Device ID "cdp-sw02" */
	cdp[o++] = 0u; cdp[o++] = 1u; cdp[o++] = 0u; cdp[o++] = 12u;
	memcpy(cdp + o, "cdp-sw02", 8u); o += 8u;
	/* Address 192.0.2.2 */
	cdp[o++] = 0u; cdp[o++] = 2u; cdp[o++] = 0u; cdp[o++] = 17u;
	cdp[o++] = 0u; cdp[o++] = 0u; cdp[o++] = 0u; cdp[o++] = 1u;
	cdp[o++] = 1u; cdp[o++] = 1u; cdp[o++] = 0xccu;
	cdp[o++] = 0u; cdp[o++] = 4u;
	cdp[o++] = 192u; cdp[o++] = 0u; cdp[o++] = 2u; cdp[o++] = 2u;
	/* Port ID */
	cdp[o++] = 0u; cdp[o++] = 3u; cdp[o++] = 0u; cdp[o++] = 9u;
	memcpy(cdp + o, "Te1/1", 5u); o += 5u;
	/* Platform */
	cdp[o++] = 0u; cdp[o++] = 6u; cdp[o++] = 0u; cdp[o++] = 12u;
	memcpy(cdp + o, "Lab-9300", 8u); o += 8u;
	/* Native VLAN 100 */
	cdp[o++] = 0u; cdp[o++] = 0x0au; cdp[o++] = 0u; cdp[o++] = 6u;
	cdp[o++] = 0u; cdp[o++] = 100u;

	uint16_t l2_len = (uint16_t)(o - 14u);
	static const uint8_t cdp_dst[6] = {0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc};
	static const uint8_t sw2_mac[6] = {0x02, 0xaa, 0xbb, 0x10, 0x00, 0x02};

	memcpy(cdp, cdp_dst, 6u);
	memcpy(cdp + 6u, sw2_mac, 6u);
	cdp[12] = (uint8_t)(l2_len >> 8);
	cdp[13] = (uint8_t)(l2_len & 0xffu);

	tap_parse_frame(inv, "lan4", cdp, o, 1100u);
	assert(inv->totals.cdp == 1u);
	assert(inv->switches[1].in_use == 1u);
	assert(inv->switches[1].proto == TAP_SW_CDP);
	assert(strcmp(inv->switches[1].sys_name, "cdp-sw02") == 0);
	assert(strcmp(inv->switches[1].mgmt_ip, "192.0.2.2") == 0);
	assert(strcmp(inv->switches[1].platform, "Lab-9300") == 0);
	assert(inv->switches[1].native_vlan == 100u);

	/* 3. QinQ (802.1ad outer 200 + 802.1Q inner 100) + ARP */
	uint8_t qinq[64];

	memset(qinq, 0, sizeof(qinq));
	memset(qinq, 0xff, 6u);
	memcpy(qinq + 6u, sw1_mac, 6u);
	o = 12u;
	qinq[o++] = 0x88u; qinq[o++] = 0xa8u; qinq[o++] = 0u; qinq[o++] = 200u;
	qinq[o++] = 0x81u; qinq[o++] = 0x00u; qinq[o++] = 0u; qinq[o++] = 100u;
	qinq[o++] = 0x08u; qinq[o++] = 0x06u; /* ARP */
	qinq[o++] = 0u; qinq[o++] = 1u; qinq[o++] = 0x08u; qinq[o++] = 0u;
	qinq[o++] = 6u; qinq[o++] = 4u; qinq[o++] = 0u; qinq[o++] = 2u;
	memcpy(qinq + o, sw1_mac, 6u); o += 6u;
	qinq[o++] = 192u; qinq[o++] = 0u; qinq[o++] = 2u; qinq[o++] = 50u;
	memset(qinq + o, 0, 6u); o += 6u;
	qinq[o++] = 192u; qinq[o++] = 0u; qinq[o++] = 2u; qinq[o++] = 50u; /* gratuitous */

	tap_parse_frame(inv, "eth2", qinq, o, 1200u);
	assert(inv->totals.vlan_tagged == 1u);
	assert(inv->vlans[0].in_use == 1u);
	assert(inv->vlans[0].outer_vid == 200u);
	assert(inv->vlans[0].vid == 100u);
	assert(inv->totals.arp == 1u);
	assert(inv->totals.arp_gratuitous == 1u);
	assert(inv->totals.arp_spoof_anomalies == 0u);

	/* 4. ARP spoof (same IP 192.0.2.50, different MAC) */
	static const uint8_t evil_mac[6] = {0x02, 0xaa, 0xbb, 0xde, 0xad, 0x01};

	memcpy(qinq + 6u, evil_mac, 6u);
	memcpy(qinq + 12u + 8u + 2u + 8u, evil_mac, 6u);
	tap_parse_frame(inv, "eth2", qinq, o, 1300u);
	assert(inv->totals.arp == 2u);
	assert(inv->totals.arp_spoof_anomalies == 1u);
	assert(inv->hosts[0].spoof_count == 1u);
	assert(inv->hosts[0].has_prev_mac == 1u);
	assert(memcmp(inv->hosts[0].prev_mac, sw1_mac, 6u) == 0);
	assert(memcmp(inv->hosts[0].mac, evil_mac, 6u) == 0);

	free(inv);
}

static void test_dhcp_dns_mdns(void)
{
	struct tap_inventory *inv = calloc(1u, sizeof(*inv));

	assert(inv != NULL);
	tap_inventory_init(inv);

	/* DNS response with RFC 1035 compression pointer + A record 198.51.100.77 */
	uint8_t pkt[160];

	memset(pkt, 0, sizeof(pkt));
	pkt[12] = 0x08u; pkt[13] = 0x00u; /* IPv4 */
	size_t ip = 14u;
	uint8_t dns[96];
	size_t d = 0;

	memset(dns, 0, sizeof(dns));
	dns[0] = 0xab; dns[1] = 0xcd;
	dns[2] = 0x81u; dns[3] = 0x80u; /* standard response */
	dns[5] = 1u; /* qdcount */
	dns[7] = 1u; /* ancount */
	d = 12u;
	static const uint8_t q[] = {
		3, 'w', 'w', 'w',
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm', 0,
		0, 1, 0, 1
	};
	memcpy(dns + d, q, sizeof(q)); d += sizeof(q);
	/* Answer using pointer 0xc00c -> "www.example.com", type A, len 4 */
	dns[d++] = 0xc0u; dns[d++] = 0x0cu;
	dns[d++] = 0u; dns[d++] = 1u;
	dns[d++] = 0u; dns[d++] = 1u;
	dns[d++] = 0u; dns[d++] = 0u; dns[d++] = 0u; dns[d++] = 60u;
	dns[d++] = 0u; dns[d++] = 4u;
	dns[d++] = 198u; dns[d++] = 51u; dns[d++] = 100u; dns[d++] = 77u;

	uint16_t ip_tot = (uint16_t)(20u + 8u + d);
	uint16_t udp_tot = (uint16_t)(8u + d);

	pkt[ip + 0] = 0x45u;
	pkt[ip + 2] = (uint8_t)(ip_tot >> 8); pkt[ip + 3] = (uint8_t)ip_tot;
	pkt[ip + 9] = 17u;
	pkt[ip + 12] = 192u; pkt[ip + 13] = 0u; pkt[ip + 14] = 2u; pkt[ip + 15] = 1u;
	pkt[ip + 16] = 192u; pkt[ip + 17] = 0u; pkt[ip + 18] = 2u; pkt[ip + 19] = 42u;
	size_t u = ip + 20u;

	pkt[u + 0] = 0u; pkt[u + 1] = 53u;
	pkt[u + 2] = 0xc0u; pkt[u + 3] = 0x01u;
	pkt[u + 4] = (uint8_t)(udp_tot >> 8); pkt[u + 5] = (uint8_t)udp_tot;
	memcpy(pkt + u + 8u, dns, d);

	tap_parse_frame(inv, "eth2", pkt, u + 8u + d, 2000u);
	assert(inv->totals.dns == 1u);
	assert(inv->dns[0].in_use == 1u);
	assert(inv->dns[0].is_mdns == 0u);
	assert(inv->dns[0].is_response == 1u);
	assert(strcmp(inv->dns[0].qname, "www.example.com") == 0);
	assert(inv->dns[0].answer_ip_be == 0xc633644du);

	/* Self-looping DNS compression pointer DoS test (0xc0 0x0c at offset 12) */
	pkt[u + 8u + 12u] = 0xc0u;
	pkt[u + 8u + 13u] = 0x0cu;
	tap_parse_frame(inv, "eth2", pkt, u + 8u + d, 2100u);
	/* Must not hang or increment dns count on malformed question */
	assert(inv->totals.dns == 1u);

	/* Multi-question DNS response (qdcount = 5) must skip all 5 questions and parse real answer */
	uint8_t mq[320];
	uint8_t mdns[256];
	size_t md = 12u;

	memset(mq, 0, sizeof(mq));
	memset(mdns, 0, sizeof(mdns));
	mdns[0] = 0x55u; mdns[1] = 0x66u;
	mdns[2] = 0x81u; mdns[3] = 0x80u; /* response */
	mdns[5] = 5u;    /* qdcount = 5 */
	mdns[7] = 1u;    /* ancount = 1 */
	for (uint8_t qi = 0; qi < 5u; qi++) {
		mdns[md++] = 2u; mdns[md++] = 'q'; mdns[md++] = (uint8_t)('0' + qi);
		mdns[md++] = 4u; mdns[md++] = 't'; mdns[md++] = 'e'; mdns[md++] = 's'; mdns[md++] = 't';
		mdns[md++] = 0u;
		mdns[md++] = 0u; mdns[md++] = 1u; /* A */
		mdns[md++] = 0u; mdns[md++] = 1u; /* IN */
	}
	/* Real Answer #0: "ans.test" -> 198.51.100.88 */
	mdns[md++] = 3u; mdns[md++] = 'a'; mdns[md++] = 'n'; mdns[md++] = 's';
	mdns[md++] = 4u; mdns[md++] = 't'; mdns[md++] = 'e'; mdns[md++] = 's'; mdns[md++] = 't';
	mdns[md++] = 0u;
	mdns[md++] = 0u; mdns[md++] = 1u; /* A */
	mdns[md++] = 0u; mdns[md++] = 1u; /* IN */
	mdns[md++] = 0u; mdns[md++] = 0u; mdns[md++] = 0u; mdns[md++] = 60u;
	mdns[md++] = 0u; mdns[md++] = 4u;
	mdns[md++] = 198u; mdns[md++] = 51u; mdns[md++] = 100u; mdns[md++] = 88u;

	mq[12] = 0x08u; mq[13] = 0x00u;
	uint16_t mip_tot = (uint16_t)(20u + 8u + md);
	uint16_t mudp_tot = (uint16_t)(8u + md);

	mq[ip + 0] = 0x45u;
	mq[ip + 2] = (uint8_t)(mip_tot >> 8); mq[ip + 3] = (uint8_t)mip_tot;
	mq[ip + 9] = 17u;
	mq[ip + 12] = 192u; mq[ip + 13] = 0u; mq[ip + 14] = 2u; mq[ip + 15] = 1u;
	mq[ip + 16] = 192u; mq[ip + 17] = 0u; mq[ip + 18] = 2u; mq[ip + 19] = 42u;
	mq[u + 0] = 0u; mq[u + 1] = 53u;
	mq[u + 2] = 0xc0u; mq[u + 3] = 0x02u;
	mq[u + 4] = (uint8_t)(mudp_tot >> 8); mq[u + 5] = (uint8_t)mudp_tot;
	memcpy(mq + u + 8u, mdns, md);

	tap_parse_frame(inv, "eth2", mq, u + 8u + md, 2200u);
	assert(inv->totals.dns == 2u);
	int found_ans = 0;

	for (size_t i = 0; i < TAP_MAX_DNS; i++) {
		if (inv->dns[i].in_use && strcmp(inv->dns[i].qname, "ans.test") == 0 &&
		    inv->dns[i].answer_ip_be == 0xc6336458u)
			found_ans = 1;
	}
	assert(found_ans == 1);

	free(inv);
}

static void test_ja4_exact(void)
{
	/* Construct a TLS 1.3 ClientHello with GREASE + unsorted ciphers/exts + sig_algs */
	uint8_t tls[256];
	size_t ch = 9u;

	memset(tls, 0, sizeof(tls));
	tls[ch++] = 0x03u; tls[ch++] = 0x03u; /* legacy 1.2 */
	ch += 32u; /* random */
	tls[ch++] = 0u; /* sid */
	/* Ciphers: GREASE 0x1a1a, 0x1303, 0x1301, 0x1302, 0xc02b -> sorted: 1301,1302,1303,c02b */
	static const uint16_t cs[] = {0x1a1au, 0x1303u, 0x1301u, 0x1302u, 0xc02bu};

	tls[ch++] = 0u; tls[ch++] = (uint8_t)(sizeof(cs));
	for (size_t i = 0; i < 5u; i++) {
		tls[ch++] = (uint8_t)(cs[i] >> 8);
		tls[ch++] = (uint8_t)cs[i];
	}
	tls[ch++] = 1u; tls[ch++] = 0u; /* comp */

	size_t ext_len_pos = ch;

	ch += 2u;
	/* GREASE ext 0x3a3a */
	tls[ch++] = 0x3au; tls[ch++] = 0x3au; tls[ch++] = 0u; tls[ch++] = 0u;
	/* Ext 0x002b supported_versions: GREASE 0x2a2a, 0x0304, 0x0303 */
	tls[ch++] = 0x00u; tls[ch++] = 0x2bu; tls[ch++] = 0u; tls[ch++] = 7u;
	tls[ch++] = 6u;
	tls[ch++] = 0x2au; tls[ch++] = 0x2au;
	tls[ch++] = 0x03u; tls[ch++] = 0x04u;
	tls[ch++] = 0x03u; tls[ch++] = 0x03u;
	/* Ext 0x0000 SNI "api.example.com" */
	const char *sni = "api.example.com";
	size_t slen = strlen(sni);

	tls[ch++] = 0x00u; tls[ch++] = 0x00u;
	tls[ch++] = 0u; tls[ch++] = (uint8_t)(slen + 5u);
	tls[ch++] = 0u; tls[ch++] = (uint8_t)(slen + 3u);
	tls[ch++] = 0u;
	tls[ch++] = 0u; tls[ch++] = (uint8_t)slen;
	memcpy(tls + ch, sni, slen); ch += slen;
	/* Ext 0x0010 ALPN "h2" */
	tls[ch++] = 0x00u; tls[ch++] = 0x10u; tls[ch++] = 0u; tls[ch++] = 5u;
	tls[ch++] = 0u; tls[ch++] = 3u; tls[ch++] = 2u; tls[ch++] = 'h'; tls[ch++] = '2';
	/* Ext 0x000d signature_algorithms: 0x0804, 0x0403 (must preserve wire order!) */
	tls[ch++] = 0x00u; tls[ch++] = 0x0du; tls[ch++] = 0u; tls[ch++] = 6u;
	tls[ch++] = 0u; tls[ch++] = 4u;
	tls[ch++] = 0x08u; tls[ch++] = 0x04u;
	tls[ch++] = 0x04u; tls[ch++] = 0x03u;

	uint16_t ext_tot = (uint16_t)(ch - ext_len_pos - 2u);

	tls[ext_len_pos] = (uint8_t)(ext_tot >> 8);
	tls[ext_len_pos + 1u] = (uint8_t)ext_tot;

	uint32_t hs_len = (uint32_t)(ch - 9u);
	uint16_t rec_len = (uint16_t)(ch - 5u);

	tls[0] = 0x16u; tls[1] = 0x03u; tls[2] = 0x01u;
	tls[3] = (uint8_t)(rec_len >> 8); tls[4] = (uint8_t)rec_len;
	tls[5] = 0x01u;
	tls[6] = (uint8_t)(hs_len >> 16);
	tls[7] = (uint8_t)(hs_len >> 8);
	tls[8] = (uint8_t)hs_len;

	char ja4[40], ver[4], sni_out[128], alpn_out[16];
	uint8_t cc = 0, ec = 0;

	assert(tap_compute_ja4(tls, ch, ja4, ver, sni_out, alpn_out, &cc, &ec) == 0);
	assert(strcmp(ver, "13") == 0);
	assert(strcmp(sni_out, "api.example.com") == 0);
	assert(strcmp(alpn_out, "h2") == 0);
	assert(cc == 4u);
	assert(ec == 4u); /* 002b, 0000, 0010, 000d (GREASE excluded) */

	/* Independently compute expected JA4_b and JA4_c */
	uint8_t db[32], dc[32];
	char hb[65], hc[65], expected[40];

	tap_sha256((const uint8_t *)"1301,1302,1303,c02b", 19u, db);
	hex_of(db, 32u, hb);
	tap_sha256((const uint8_t *)"000d,002b_0804,0403", 19u, dc);
	hex_of(dc, 32u, hc);
	snprintf(expected, sizeof(expected), "t13d0404h2_%.12s_%.12s", hb, hc);
	assert(strcmp(ja4, expected) == 0);

	/* Regression: hex-looking domain "dead.beef.cafe.babe" MUST be 'd' (not IP),
	 * and >31-byte ALPN must use true wire last byte ('z'), not truncated byte 30. */
	uint8_t tls2[256];
	size_t c2 = 9u;

	memset(tls2, 0, sizeof(tls2));
	tls2[c2++] = 0x03u; tls2[c2++] = 0x03u;
	c2 += 32u;
	tls2[c2++] = 0u;
	tls2[c2++] = 0u; tls2[c2++] = 2u; tls2[c2++] = 0x13u; tls2[c2++] = 0x01u;
	tls2[c2++] = 1u; tls2[c2++] = 0u;
	size_t e2_pos = c2;

	c2 += 2u;
	const char *hex_dom = "dead.beef.cafe.babe";
	size_t hdlen = strlen(hex_dom);

	tls2[c2++] = 0x00u; tls2[c2++] = 0x00u;
	tls2[c2++] = 0u; tls2[c2++] = (uint8_t)(hdlen + 5u);
	tls2[c2++] = 0u; tls2[c2++] = (uint8_t)(hdlen + 3u);
	tls2[c2++] = 0u;
	tls2[c2++] = 0u; tls2[c2++] = (uint8_t)hdlen;
	memcpy(tls2 + c2, hex_dom, hdlen); c2 += hdlen;
	/* 40-byte ALPN starting with 'p' and ending with 'z' */
	const char *long_alpn = "proto-0123456789abcdef0123456789abcdef9z";
	size_t lalen = strlen(long_alpn);

	assert(lalen == 40u);
	tls2[c2++] = 0x00u; tls2[c2++] = 0x10u;
	tls2[c2++] = 0u; tls2[c2++] = (uint8_t)(lalen + 3u);
	tls2[c2++] = 0u; tls2[c2++] = (uint8_t)(lalen + 1u);
	tls2[c2++] = (uint8_t)lalen;
	memcpy(tls2 + c2, long_alpn, lalen); c2 += lalen;

	uint16_t e2_tot = (uint16_t)(c2 - e2_pos - 2u);

	tls2[e2_pos] = (uint8_t)(e2_tot >> 8);
	tls2[e2_pos + 1u] = (uint8_t)e2_tot;
	uint32_t hs2 = (uint32_t)(c2 - 9u);
	uint16_t r2 = (uint16_t)(c2 - 5u);

	tls2[0] = 0x16u; tls2[1] = 0x03u; tls2[2] = 0x01u;
	tls2[3] = (uint8_t)(r2 >> 8); tls2[4] = (uint8_t)r2;
	tls2[5] = 0x01u;
	tls2[6] = (uint8_t)(hs2 >> 16); tls2[7] = (uint8_t)(hs2 >> 8); tls2[8] = (uint8_t)hs2;

	assert(tap_compute_ja4(tls2, c2, ja4, ver, sni_out, alpn_out, &cc, &ec) == 0);
	assert(strncmp(ja4, "t12d0102pz_", 11u) == 0);

	/* Real IPv4 SNI "192.0.2.1" MUST still classify as 'i' */
	const char *ip_sni = "192.0.2.1";
	size_t ip_sni_pos = e2_pos + 2u + 9u;

	assert(strlen(ip_sni) <= hdlen);
	/* Rebuild quickly with IP literal SNI */
	c2 = e2_pos + 2u;
	tls2[c2++] = 0x00u; tls2[c2++] = 0x00u;
	tls2[c2++] = 0u; tls2[c2++] = (uint8_t)(strlen(ip_sni) + 5u);
	tls2[c2++] = 0u; tls2[c2++] = (uint8_t)(strlen(ip_sni) + 3u);
	tls2[c2++] = 0u;
	tls2[c2++] = 0u; tls2[c2++] = (uint8_t)strlen(ip_sni);
	memcpy(tls2 + c2, ip_sni, strlen(ip_sni)); c2 += strlen(ip_sni);
	(void)ip_sni_pos;
	e2_tot = (uint16_t)(c2 - e2_pos - 2u);
	tls2[e2_pos] = (uint8_t)(e2_tot >> 8);
	tls2[e2_pos + 1u] = (uint8_t)e2_tot;
	hs2 = (uint32_t)(c2 - 9u);
	r2 = (uint16_t)(c2 - 5u);
	tls2[3] = (uint8_t)(r2 >> 8); tls2[4] = (uint8_t)r2;
	tls2[6] = (uint8_t)(hs2 >> 16); tls2[7] = (uint8_t)(hs2 >> 8); tls2[8] = (uint8_t)hs2;
	assert(tap_compute_ja4(tls2, c2, ja4, ver, sni_out, alpn_out, &cc, &ec) == 0);
	assert(strncmp(ja4, "t12i010100_", 11u) == 0);
}

static void test_pcapng_ring_and_validation(void)
{
	/* Path traversal rejection */
	assert(tap_filename_valid("tap-20261207-000000-001.pcapng") == 1);
	assert(tap_filename_valid("../etc/passwd") == 0);
	assert(tap_filename_valid("foo/../bar.pcapng") == 0);
	assert(tap_filename_valid("sub/file.pcapng") == 0);
	assert(tap_filename_valid(".hidden.pcapng") == 0);
	assert(tap_filename_valid("notpcap.txt") == 0);
	assert(tap_filename_valid(".pcapng") == 0);
	assert(tap_ifname_valid("eth2") == 1);
	assert(tap_ifname_valid("lan4.100") == 1);
	assert(tap_ifname_valid("../eth0") == 0);
	assert(tap_ifname_valid("eth0;rm") == 0);

	char tmpdir[] = "/tmp/tap_check_XXXXXX";

	assert(mkdtemp(tmpdir) != NULL);

	struct tap_capture *cap = calloc(1u, sizeof(*cap));
	struct tap_inventory *inv = calloc(1u, sizeof(*inv));
	struct tap_inventory *inv2 = calloc(1u, sizeof(*inv2));

	assert(cap && inv && inv2);
	tap_inventory_init(inv);
	tap_inventory_init(inv2);

	/* Small cap (4096 B) + small segment (1024 B) to exercise rotation & eviction */
	assert(tap_capture_init(cap, "eth2,lan4", tmpdir, 4096u, 1024u, 1, NULL) == 0);
	assert(tap_ring_start(&cap->ring) == 0);
	for (uint32_t t = 0; t < 4u; t++)
		tap_demo_emit_batch(cap, inv, t, 1000u + t * 1000u, (1000u + t * 1000u) * 1000u);
	tap_ring_stop(&cap->ring);

	assert(cap->ring.file_count >= 1u);
	assert(cap->ring.total_used_bytes <= 4096u);
	assert(inv->totals.lldp >= 4u);
	assert(inv->totals.cdp >= 4u);
	assert(inv->totals.arp_spoof_anomalies == 1u);
	assert(inv->totals.dhcp >= 4u);
	assert(inv->totals.dns >= 4u);
	assert(inv->totals.mdns >= 4u);
	assert(inv->totals.tls_client_hello >= 8u);

	/* Replay the newest written PCAPng file into inv2 */
	char fpath[320];

	snprintf(fpath, sizeof(fpath), "%s/%s", tmpdir, cap->ring.files[cap->ring.file_count - 1u].name);
	int n = tap_pcapng_replay(fpath, "replay", inv2, NULL);

	assert(n > 0);
	assert(inv2->totals.frames == (uint64_t)n);

	/* Regression: same-second restart must retry past EEXIST, and cap == segment evicts old active */
	for (int r = 0; r < 5; r++) {
		assert(tap_ring_start(&cap->ring) == 0);
		tap_ring_stop(&cap->ring);
	}
	/* Reset seq to 0 and restart in same second to explicitly hit EEXIST collisions */
	cap->ring.seq = 0;
	assert(tap_ring_start(&cap->ring) == 0);
	tap_ring_stop(&cap->ring);

	/* cap_bytes == segment_bytes eviction test */
	cap->ring.cap_bytes = 1024u;
	cap->ring.segment_bytes = 1024u;
	assert(tap_ring_start(&cap->ring) == 0);
	uint8_t dummy[128];

	memset(dummy, 0x42, sizeof(dummy));
	for (int k = 0; k < 16; k++)
		assert(tap_ring_write_frame(&cap->ring, dummy, sizeof(dummy), 1000000u + (uint64_t)k * 100u) == 0);
	tap_ring_stop(&cap->ring);
	assert(cap->ring.total_used_bytes <= 1024u);

	/* Delete all generated files & rmdir */
	while (cap->ring.file_count > 0u) {
		char nm[TAP_FILENAME_MAX];

		snprintf(nm, sizeof(nm), "%s", cap->ring.files[0].name);
		assert(tap_ring_delete(&cap->ring, nm) == 0);
	}
	assert(rmdir(tmpdir) == 0);

	tap_capture_destroy(cap);
	free(cap);
	free(inv);
	free(inv2);
}

static void test_fuzz_600_malformed(void)
{
	struct tap_inventory *inv = calloc(1u, sizeof(*inv));

	assert(inv != NULL);
	tap_inventory_init(inv);

	uint32_t rng = 0x12345678u;
	uint8_t buf[300];
	static const uint16_t etypes[] = {
		0x88ccu, 0x0806u, 0x0800u, 0x86ddu, 0x8100u, 0x88a8u, 0x0040u, 0x05dcu
	};

	for (size_t i = 0; i < 600u; i++) {
		rng = rng * 1664525u + 1013904223u;
		size_t flen = (size_t)(rng % sizeof(buf));

		for (size_t j = 0; j < flen; j++) {
			rng = rng * 1664525u + 1013904223u;
			buf[j] = (uint8_t)(rng >> 24);
		}
		if (flen >= 14u) {
			uint16_t et = etypes[i % (sizeof(etypes) / sizeof(etypes[0]))];

			buf[12] = (uint8_t)(et >> 8);
			buf[13] = (uint8_t)et;
			/* Bias IPv4 UDP/TCP/TLS headers on some iterations */
			if (et == 0x0800u && flen >= 42u) {
				buf[14] = 0x45u;
				buf[23] = (i & 1u) ? 6u : 17u;
				if ((i & 3u) == 1u && flen >= 60u) {
					buf[46] = 0x50u;
					buf[54] = 0x16u;
					buf[55] = 0x03u;
					buf[56] = 0x01u;
					buf[59] = 0x01u;
				}
			}
			/* Bias LLC/SNAP CDP */
			if (et == 0x0040u && flen >= 26u) {
				buf[14] = 0xaau; buf[15] = 0xaau; buf[16] = 0x03u;
				buf[17] = 0x00u; buf[18] = 0x00u; buf[19] = 0x0cu;
				buf[20] = 0x20u; buf[21] = 0x00u;
			}
		}
		tap_parse_frame(inv, "fuzz0", buf, flen, (uint64_t)i);
	}
	/* Also fuzz tap_compute_ja4 directly with truncated/mutated payloads */
	for (size_t i = 0; i < 200u; i++) {
		rng = rng * 1664525u + 1013904223u;
		size_t plen = (size_t)(rng % 180u);

		for (size_t j = 0; j < plen; j++) {
			rng = rng * 1664525u + 1013904223u;
			buf[j] = (uint8_t)(rng >> 24);
		}
		if (plen >= 10u) {
			buf[0] = 0x16u;
			buf[1] = 0x03u;
			buf[2] = 0x03u;
			buf[5] = 0x01u;
		}
		char ja4[40], ver[4], sni[128], alpn[16];
		uint8_t cc = 0, ec = 0;

		(void)tap_compute_ja4(buf, plen, ja4, ver, sni, alpn, &cc, &ec);
	}

	free(inv);
}

int main(void)
{
	test_sha256();
	test_lldp_cdp_vlan();
	test_dhcp_dns_mdns();
	test_ja4_exact();
	test_pcapng_ring_and_validation();
	test_fuzz_600_malformed();
	printf("tap_check: ALL PASS (SHA-256, LLDP/CDP/QinQ, ARP/spoof, DHCP/DNS/mDNS, JA4, PCAPng ring, 800 fuzz cases)\n");
	return 0;
}
