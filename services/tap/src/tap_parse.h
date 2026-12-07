// SPDX-License-Identifier: MIT
/*
 * Pure-C11 zero-malloc passive L2/L3/L4/TLS protocol dissector & JA4 engine
 * for w1700k-tapd.
 */
#ifndef W1700K_TAP_PARSE_H
#define W1700K_TAP_PARSE_H

#include "tap.h"

#include <stddef.h>
#include <stdint.h>

enum tap_switch_proto {
	TAP_SW_LLDP = 1,
	TAP_SW_CDP  = 2
};

struct tap_switch_entry {
	uint8_t  in_use;
	uint8_t  proto; /* enum tap_switch_proto */
	uint8_t  src_mac[6];
	uint16_t ttl;
	uint16_t native_vlan;
	uint32_t capabilities;
	uint32_t seen_count;
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	char     iface[TAP_IFNAME_MAX];
	char     chassis_id[64];
	char     port_id[64];
	char     sys_name[64];
	char     sys_desc[96];
	char     platform[64];
	char     mgmt_ip[46];
};

struct tap_vlan_entry {
	uint8_t  in_use;
	uint16_t vid;
	uint16_t outer_vid; /* non-zero for 802.1ad QinQ */
	uint16_t tpid;
	uint64_t packets;
	uint64_t bytes;
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	char     iface[TAP_IFNAME_MAX];
};

struct tap_host_entry {
	uint8_t  in_use;
	uint32_t ip_be;
	uint8_t  mac[6];
	uint8_t  prev_mac[6];
	uint8_t  has_prev_mac;
	uint16_t vlan_id;
	uint32_t arp_count;
	uint32_t gratuitous_count;
	uint32_t spoof_count;
	uint32_t dhcp_count;
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	char     iface[TAP_IFNAME_MAX];
	char     hostname[64];
	char     dhcp_vendor[64];
	char     dhcp_server[16];
	char     dhcp_subnet[16];
	char     dhcp_fpr[64]; /* parameter request list */
};

struct tap_dhcp_server_entry {
	uint8_t  in_use;
	uint32_t server_ip_be;
	uint8_t  mac[6];
	uint32_t subnet_be;
	uint32_t router_be;
	uint32_t dns_be;
	uint32_t offer_ack_count;
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	char     iface[TAP_IFNAME_MAX];
};

struct tap_dns_entry {
	uint8_t  in_use;
	uint8_t  is_mdns;
	uint8_t  is_response;
	uint16_t qtype;
	uint32_t src_ip_be;
	uint32_t answer_ip_be;
	uint32_t count;
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	char     qname[128];
	char     iface[TAP_IFNAME_MAX];
};

struct tap_ja4_entry {
	uint8_t  in_use;
	uint32_t src_ip_be;
	uint32_t dst_ip_be;
	uint16_t src_port;
	uint16_t dst_port;
	uint8_t  cipher_count;
	uint8_t  ext_count;
	uint32_t hits;
	uint64_t first_seen_ms;
	uint64_t last_seen_ms;
	char     ja4[40];     /* 10 + 1 + 12 + 1 + 12 + NUL = 37 */
	char     tls_ver[4];  /* "13", "12", "11", "10", "s3" */
	char     alpn[16];
	char     sni[128];
	char     iface[TAP_IFNAME_MAX];
};

struct tap_totals {
	uint64_t frames;
	uint64_t bytes;
	uint64_t lldp;
	uint64_t cdp;
	uint64_t vlan_tagged;
	uint64_t arp;
	uint64_t arp_gratuitous;
	uint64_t arp_spoof_anomalies;
	uint64_t dhcp;
	uint64_t dns;
	uint64_t mdns;
	uint64_t tls_client_hello;
	uint64_t parse_errors;
};

struct tap_inventory {
	struct tap_totals            totals;
	struct tap_switch_entry      switches[TAP_MAX_SWITCHES];
	struct tap_vlan_entry        vlans[TAP_MAX_VLANS];
	struct tap_host_entry        hosts[TAP_MAX_HOSTS];
	struct tap_dhcp_server_entry dhcp_servers[TAP_MAX_DHCP_SERVERS];
	struct tap_dns_entry         dns[TAP_MAX_DNS];
	struct tap_ja4_entry         ja4[TAP_MAX_JA4];
};

/* Initialize / clear all inventory tables and counters. */
void tap_inventory_init(struct tap_inventory *inv);

/* Parse a raw Ethernet frame (zero allocations, bounds-checked). */
void tap_parse_frame(struct tap_inventory *inv, const char *iface,
		     const uint8_t *frame, size_t len, uint64_t now_ms);

/* Standalone SHA-256 (FIPS 180-4) exposed for unit verification. */
void tap_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* Parse a TLS ClientHello TCP payload directly into JA4 + metadata (returns 0 on success). */
int tap_compute_ja4(const uint8_t *tcp_payload, size_t payload_len,
		    char ja4_out[40], char tls_ver_out[4],
		    char sni_out[128], char alpn_out[16],
		    uint8_t *cipher_cnt_out, uint8_t *ext_cnt_out);

#endif /* W1700K_TAP_PARSE_H */
