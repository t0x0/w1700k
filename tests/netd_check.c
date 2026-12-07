// SPDX-License-Identifier: MIT
/*
 * Comprehensive host-side C unit test suite for w1700k-netd core modules:
 * conf.c, fsm.c, dhcp_wire.c, and mdns.c.
 */
#define _GNU_SOURCE
#include "netd.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		exit(1); \
	} \
} while (0)

static uint32_t ip4(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
	return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | d;
}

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
	       ((uint32_t)p[2] << 8) | p[3];
}

static size_t build_dns_query(uint8_t *buf, uint16_t id, const char *name, uint16_t qtype)
{
	memset(buf, 0, 12);
	put_be16(buf + 0, id);
	put_be16(buf + 2, 0x0000);
	put_be16(buf + 4, 1); /* QDCOUNT=1 */
	size_t pos = 12;
	const char *p = name;

	while (*p) {
		const char *dot = strchr(p, '.');
		size_t n = dot ? (size_t)(dot - p) : strlen(p);

		buf[pos++] = (uint8_t)n;
		memcpy(buf + pos, p, n);
		pos += n;
		if (!dot)
			break;
		p = dot + 1;
	}
	buf[pos++] = 0;
	put_be16(buf + pos, qtype);
	put_be16(buf + pos + 2, 1); /* IN */
	return pos + 4;
}

static void test_config_parsing(void)
{
	struct netd_config cfg;

	/* 1. Legacy network.conf without NET_MODE -> safe auto defaults + exact legacy IPs */
	const char *legacy =
		"# Legacy provisioned network.conf\n"
		"MGMT_IF=lan3\n"
		"MGMT_ADDRESS=192.168.1.1/24\n"
		"MGMT_DHCP=1\n"
		"MGMT_DHCP_START=100\n"
		"MGMT_DHCP_END=199\n"
		"MGMT_DHCP_LEASE=3600\n"
		"EXPORT_IF=eth1\n"
		"EXPORT_ADDRESS=10.77.0.1/24\n"
		"EXPORT_MTU=9216\n"
		"EXPORT_DHCP=1\n"
		"EXPORT_DHCP_START=100\n"
		"EXPORT_DHCP_END=199\n"
		"EXPORT_DHCP_LEASE=3600\n";
	CHECK(netd_config_load_str(&cfg, legacy) == 0);
	CHECK(cfg.global_mode == NET_MODE_AUTO);
	CHECK(cfg.mdns_enable == 1 && cfg.llmnr_enable == 1 && cfg.netbios_enable == 0);
	CHECK(strcmp(cfg.ifaces[0].name, "eth1") == 0);
	CHECK(cfg.ifaces[0].static_ip == ip4(10, 77, 0, 1));
	CHECK(cfg.ifaces[0].static_prefix == 24);
	CHECK(cfg.ifaces[0].fallback_mtu == 9216);
	CHECK(cfg.ifaces[0].pool_start == ip4(10, 77, 0, 100));
	CHECK(cfg.ifaces[0].pool_end == ip4(10, 77, 0, 199));
	CHECK(cfg.ifaces[0].mode == NET_MODE_AUTO);
	CHECK(strcmp(cfg.ifaces[2].name, "lan3") == 0);
	CHECK(cfg.ifaces[2].static_ip == ip4(192, 168, 1, 1));
	CHECK(cfg.ifaces[2].fallback_mtu == 1500);
	CHECK(cfg.ifaces[1].static_ip == ip4(10, 77, 1, 1));
	CHECK(cfg.ifaces[3].static_ip == ip4(192, 168, 77, 1));

	/* 2. NET_MODE=static + per-interface overrides + non-/24 prefix + eth0 rejection */
	const char *custom =
		"NET_MODE=static # bench mode\n"
		"EXPORT_IF=eth0\n" /* MUST be rejected (DSA master) */
		"EXPORT_ADDRESS=\"172.16.0.1/20\"\n"
		"EXPORT_DHCP_START=172.16.1.10\n"
		"EXPORT_DHCP_END=172.16.1.200\n"
		"EXPORT_DHCP_LEASE=600\n"
		"MGMT_MODE=dhcp\n"
		"AUX_MODE=tap\n"
		"EXPORT2_MODE=off\n"
		"EXPORT_MTU_FORCE=1\n"
		"NETBIOS_ENABLE=1\n"
		"MDNS_HOSTNAME=lab-sdr\n";
	CHECK(netd_config_load_str(&cfg, custom) == 0);
	CHECK(cfg.global_mode == NET_MODE_STATIC);
	CHECK(strcmp(cfg.ifaces[0].name, "eth1") == 0); /* eth0 rejected */
	CHECK(cfg.ifaces[0].mode == NET_MODE_STATIC);
	CHECK(cfg.ifaces[0].static_ip == ip4(172, 16, 0, 1));
	CHECK(cfg.ifaces[0].static_prefix == 20);
	CHECK(cfg.ifaces[0].pool_start == ip4(172, 16, 1, 10));
	CHECK(cfg.ifaces[0].pool_end == ip4(172, 16, 1, 200));
	CHECK(cfg.ifaces[0].static_lease_s == 600);
	CHECK(cfg.ifaces[1].mode == NET_MODE_OFF);
	CHECK(cfg.ifaces[2].mode == NET_MODE_DHCP);
	CHECK(cfg.ifaces[3].mode == NET_MODE_TAP_PASSIVE);
	CHECK(cfg.export_mtu_force == 1);
	CHECK(cfg.netbios_enable == 1);
	CHECK(strcmp(cfg.hostname, "lab-sdr") == 0);

	/* 3. udhcpd.conf generation: no router/DNS, includes Option 60 w1700k-fallback:<mac> */
	struct netd_iface ic;
	uint8_t mac[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };

	netd_config_defaults(&cfg);
	netd_iface_init(&ic, &cfg.ifaces[0], mac, 1);
	ic.state = NET_FALLBACK_SERVER;
	char uconf[1024];

	CHECK(netd_format_udhcpd_conf(&ic, "/run/w1700k-net", &cfg, uconf, sizeof(uconf)) > 0);
	CHECK(strstr(uconf, "interface eth1\n") != NULL);
	CHECK(strstr(uconf, "start 10.77.0.100\n") != NULL);
	CHECK(strstr(uconf, "end 10.77.0.199\n") != NULL);
	CHECK(strstr(uconf, "option subnet 255.255.255.0\n") != NULL);
	CHECK(strstr(uconf, "option lease 300\n") != NULL);
	CHECK(strstr(uconf, "option 0x3c ") != NULL);
	CHECK(strstr(uconf, "option router") == NULL);
	CHECK(strstr(uconf, "option dns") == NULL);

	/* Static mode uses static_lease_s (3600) */
	ic.state = NET_STATIC_ONLY;
	CHECK(netd_format_udhcpd_conf(&ic, "/run/w1700k-net", &cfg, uconf, sizeof(uconf)) > 0);
	CHECK(strstr(uconf, "option lease 3600\n") != NULL);

	printf("  [PASS] config parsing & udhcpd.conf\n");
}

static void test_fsm_dhcp_and_mtu(void)
{
	struct netd_config cfg;
	struct netd_iface ic;
	uint8_t mac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };

	netd_config_defaults(&cfg);
	netd_iface_init(&ic, &cfg.ifaces[0], mac, 1);
	CHECK(ic.mac_jitter_ms <= NETD_DHCP_JITTER_MAX_MS);

	/* Carrier flap < 500ms must stay DOWN without probing */
	uint32_t a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_CARRIER_UP, .now_ms = 100 });

	CHECK(ic.state == NET_DEBOUNCE && (a & ACT_STATE_CHANGED));
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_CARRIER_DOWN, .now_ms = 400 });
	CHECK(ic.state == NET_DOWN_NO_CARRIER);

	/* Stable carrier -> PROBING_DHCP */
	netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_CARRIER_UP, .now_ms = 1000 });
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = 1500 });
	CHECK(ic.state == NET_PROBING_DHCP && (a & ACT_SEND_DISCOVER));
	CHECK(ic.mtu == 1500);

	/* Real router OFFER + ACK (no Option 26) -> MTU stays safe 1500 (NOT 9216!) */
	struct netd_dhcp_msg offer = {
		.msg_type = DHCP_MSG_OFFER,
		.xid = ic.xid,
		.yiaddr = ip4(192, 168, 50, 42),
		.server_id = ip4(192, 168, 50, 1),
		.subnet_mask = 0xffffff00u,
		.router = ip4(192, 168, 50, 1),
		.dns = { ip4(1, 1, 1, 1), ip4(8, 8, 8, 8) },
		.dns_count = 2,
		.lease_s = 1200,
	};
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_DHCP_OFFER, .now_ms = 1700, .dhcp = &offer });
	CHECK((a & ACT_SEND_REQUEST) != 0);
	offer.msg_type = DHCP_MSG_ACK;
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_DHCP_ACK, .now_ms = 1800, .dhcp = &offer });
	CHECK(ic.state == NET_DHCP_LEASED);
	CHECK(ic.ip == ip4(192, 168, 50, 42));
	CHECK(ic.prefix == 24);
	CHECK(ic.gateway == ip4(192, 168, 50, 1));
	CHECK(ic.mtu == 1500); /* Zero 9216 LAN blackhole! */
	CHECK((a & ACT_STOP_UDHCPD) && (a & ACT_APPLY_IP) && (a & ACT_UPDATE_ROUTES) && (a & ACT_UPDATE_DNS));
	CHECK((a & ACT_START_UDHCPD) == 0);

	/* T1 renewal -> sends REQUEST; ACK refreshes timers */
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = 1800 + 600000 });
	CHECK((a & ACT_SEND_REQUEST) && ic.renewing);
	offer.xid = ic.xid;
	offer.mtu = 9000; /* Option 26 jumbo from jumbo-capable DHCP switch */
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_DHCP_ACK, .now_ms = 1800 + 600100, .dhcp = &offer });
	CHECK(ic.state == NET_DHCP_LEASED && !ic.renewing && ic.mtu == 9000 && (a & ACT_SET_MTU));

	/* Lease expiry -> flushes IP/routes/DNS and returns to PROBING_DHCP */
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = ic.expire_ms + 1 });
	CHECK(ic.state == NET_PROBING_DHCP && ic.ip == 0 && (a & ACT_FLUSH_IP) && (a & ACT_SEND_DISCOVER));
	CHECK(ic.mtu == 1500);

	printf("  [PASS] FSM DHCP lease, MTU safety & renewal/expiry\n");
}

static void test_fsm_fallback_sentinel_and_tiebreaker(void)
{
	struct netd_config cfg;
	struct netd_iface ic;
	uint8_t own_mac[6]   = { 0x02, 0x20, 0x00, 0x00, 0x00, 0x10 };
	uint8_t lower_mac[6] = { 0x02, 0x10, 0x00, 0x00, 0x00, 0x01 };
	uint8_t higher_mac[6]= { 0x02, 0x30, 0x00, 0x00, 0x00, 0x99 };

	netd_config_defaults(&cfg);
	netd_iface_init(&ic, &cfg.ifaces[0], own_mac, 1);

	/* Carrier UP -> debounce -> PROBING_DHCP -> timeout -> ARP_GUARD -> FALLBACK_SERVER */
	netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_CARRIER_UP, .now_ms = 0 });
	netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = 500 });
	CHECK(ic.state == NET_PROBING_DHCP);

	/* Verify retries happen before deadline */
	uint32_t a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = 2100 });

	CHECK((a & ACT_SEND_DISCOVER) && ic.discover_sent == 2);

	/* Timeout -> ARP_GUARD (probe 1) */
	uint64_t t_arp = ic.probe_deadline_ms + 1;

	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = t_arp });
	CHECK(ic.state == NET_ARP_GUARD && (a & ACT_SEND_ARP_PROBE) && ic.arp_probes_sent == 1);
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = t_arp + 150 });
	CHECK(ic.state == NET_ARP_GUARD && (a & ACT_SEND_ARP_PROBE) && ic.arp_probes_sent == 2);
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = t_arp + 300 });
	CHECK(ic.state == NET_ARP_GUARD && (a & ACT_SEND_ARP_PROBE) && ic.arp_probes_sent == 3);
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = t_arp + 450 });
	CHECK(ic.state == NET_FALLBACK_SERVER);
	CHECK(ic.ip == ip4(10, 77, 0, 1));
	CHECK(ic.mtu == 9216); /* Direct fallback raises eth1 MTU to EXPORT_MTU! */
	CHECK((a & ACT_START_UDHCPD) && (a & ACT_APPLY_IP) && (a & ACT_SEND_GARP));

	/* Active sentinel exponential backoff: 15s -> 30s -> 60s -> 120s (capped) */
	CHECK(ic.sentinel_backoff_ms == 15000);
	uint64_t t_s = ic.next_sentinel_ms;

	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = t_s });
	CHECK((a & ACT_SEND_SENTINEL) && ic.sentinel_backoff_ms == 30000);
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = ic.next_sentinel_ms });
	CHECK((a & ACT_SEND_SENTINEL) && ic.sentinel_backoff_ms == 60000);
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = ic.next_sentinel_ms });
	CHECK((a & ACT_SEND_SENTINEL) && ic.sentinel_backoff_ms == 120000);
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = ic.next_sentinel_ms });
	CHECK((a & ACT_SEND_SENTINEL) && ic.sentinel_backoff_ms == 120000);

	/* Higher-MAC peer W1700K fallback detected -> we are lower MAC, so we STAY server */
	struct netd_event pev = { .type = EV_SENTINEL_PEER_FALLBACK, .now_ms = ic.next_sentinel_ms + 100 };

	memcpy(pev.peer_mac, higher_mac, 6);
	a = netd_fsm_step(&ic, &cfg, &pev);
	CHECK(ic.state == NET_FALLBACK_SERVER && a == ACT_NONE);

	/* Lower-MAC peer W1700K fallback detected -> we YIELD immediately! */
	memcpy(pev.peer_mac, lower_mac, 6);
	a = netd_fsm_step(&ic, &cfg, &pev);
	CHECK(ic.state == NET_PROBING_DHCP && (a & ACT_STOP_UDHCPD) && (a & ACT_FLUSH_IP) && ic.mtu == 1500);

	/* During PROBING_DHCP, a W1700K fallback offer waits grace window; a real router beats it! */
	struct netd_dhcp_msg fb_offer = {
		.msg_type = DHCP_MSG_OFFER,
		.xid = ic.xid,
		.yiaddr = ip4(10, 77, 0, 100),
		.server_id = ip4(10, 77, 0, 1),
		.is_w1700k_fallback = 1,
		.has_peer_mac = 1,
	};
	memcpy(fb_offer.peer_mac, lower_mac, 6);
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_DHCP_OFFER, .now_ms = pev.now_ms + 50, .dhcp = &fb_offer });
	CHECK(a == ACT_NONE && ic.have_offer && !ic.requesting);

	struct netd_dhcp_msg real_offer = {
		.msg_type = DHCP_MSG_OFFER,
		.xid = ic.xid,
		.yiaddr = ip4(10, 0, 0, 55),
		.server_id = ip4(10, 0, 0, 1),
		.is_w1700k_fallback = 0,
	};
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_DHCP_OFFER, .now_ms = pev.now_ms + 120, .dhcp = &real_offer });
	CHECK((a & ACT_SEND_REQUEST) && ic.best_offer.yiaddr == ip4(10, 0, 0, 55));

	/* External router detected while in FALLBACK_SERVER -> kills udhcpd immediately */
	netd_iface_init(&ic, &cfg.ifaces[0], own_mac, 1);
	ic.state = NET_FALLBACK_SERVER;
	ic.carrier = 1;
	ic.ip = ip4(10, 77, 0, 1);
	ic.mtu = 9216;
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_SENTINEL_EXTERNAL_DHCP, .now_ms = 50000 });
	CHECK(ic.state == NET_PROBING_DHCP && (a & ACT_STOP_UDHCPD) && (a & ACT_FLUSH_IP) && ic.mtu == 1500);

	/* Cable unplug from FALLBACK_SERVER kills udhcpd and flushes IP */
	ic.state = NET_FALLBACK_SERVER;
	ic.ip = ip4(10, 77, 0, 1);
	a = netd_fsm_step(&ic, &cfg, &(struct netd_event){ .type = EV_CARRIER_DOWN, .now_ms = 60000 });
	CHECK(ic.state == NET_DOWN_NO_CARRIER && (a & ACT_STOP_UDHCPD) && (a & ACT_FLUSH_IP) && ic.ip == 0);

	printf("  [PASS] FSM fallback, Rogue-DHCP Sentinel & Option 60 tie-breaker\n");
}

static void test_fsm_arp_conflict_static_and_overlap(void)
{
	struct netd_config cfg;
	struct netd_iface ifaces[4];
	uint8_t mac[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x05 };

	netd_config_defaults(&cfg);
	for (int i = 0; i < 4; i++)
		netd_iface_init(&ifaces[i], &cfg.ifaces[i], mac, 1);

	/* 1. ARP conflict on lan3 (192.168.1.1 claimed by home router with DHCP off) -> CONFLICT_STATIC (.253, udhcpd OFF) */
	struct netd_iface *lan3 = &ifaces[2];

	netd_fsm_step(lan3, &cfg, &(struct netd_event){ .type = EV_CARRIER_UP, .now_ms = 0 });
	netd_fsm_step(lan3, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = 500 });
	netd_fsm_step(lan3, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = lan3->probe_deadline_ms + 1 });
	CHECK(lan3->state == NET_ARP_GUARD);
	uint32_t a = netd_fsm_step(lan3, &cfg, &(struct netd_event){ .type = EV_ARP_CONFLICT, .now_ms = lan3->probe_deadline_ms + 50 });

	CHECK(lan3->state == NET_CONFLICT_STATIC);
	CHECK(lan3->ip == ip4(192, 168, 1, 253));
	CHECK((a & ACT_STOP_UDHCPD) && !(a & ACT_START_UDHCPD));

	/* 2. Dynamic multi-interface subnet-overlap guard:
	 * eth1 gets DHCP 192.168.1.45/24 while lan3 is in FALLBACK_SERVER 192.168.1.1/24 -> lan3 shifts to 192.168.78.1/24 */
	ifaces[0].state = NET_DHCP_LEASED;
	ifaces[0].ip = ip4(192, 168, 1, 45);
	ifaces[0].prefix = 24;
	ifaces[0].dns[0] = ip4(1, 1, 1, 1);
	ifaces[0].dns[1] = ip4(9, 9, 9, 9);
	ifaces[0].dns_count = 2;

	lan3->state = NET_FALLBACK_SERVER;
	lan3->eff_fallback_ip = ip4(192, 168, 1, 1);
	lan3->eff_fallback_prefix = 24;
	lan3->ip = ip4(192, 168, 1, 1);
	lan3->prefix = 24;

	uint32_t shifted = netd_resolve_subnet_overlaps(ifaces, 4);

	CHECK((shifted & (1u << 2)) != 0);
	CHECK(lan3->eff_fallback_ip == ip4(192, 168, 78, 1));
	CHECK(lan3->eff_pool_start == ip4(192, 168, 78, 100));
	a = netd_fsm_step(lan3, &cfg, &(struct netd_event){ .type = EV_SUBNET_OVERLAP, .now_ms = 10000 });
	CHECK(lan3->ip == ip4(192, 168, 78, 1) && (a & ACT_STOP_UDHCPD) && (a & ACT_START_UDHCPD));

	/* 2b. Regression (Blocker #4a): carrier down resets shifted eff_fallback_ip back to configured 192.168.1.1 */
	netd_fsm_step(lan3, &cfg, &(struct netd_event){ .type = EV_CARRIER_DOWN, .now_ms = 11000 });
	CHECK(lan3->state == NET_DOWN_NO_CARRIER);
	CHECK(lan3->eff_fallback_ip == ip4(192, 168, 1, 1) && lan3->subnet_shifted == 0);

	/* 2c. Regression (Blocker #4b): entering ARP_GUARD while eth1 holds overlapping DHCP 192.168.1.45/24 ->
	 * netd_resolve_subnet_overlaps() shifts lan3 BEFORE Probe #1 is sent */
	netd_fsm_step(lan3, &cfg, &(struct netd_event){ .type = EV_CARRIER_UP, .now_ms = 12000 });
	netd_fsm_step(lan3, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = 12500 });
	a = netd_fsm_step(lan3, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = lan3->probe_deadline_ms + 1 });
	CHECK(lan3->state == NET_ARP_GUARD && (a & ACT_SEND_ARP_PROBE));
	shifted = netd_resolve_subnet_overlaps(ifaces, 4);
	CHECK((shifted & (1u << 2)) != 0);
	CHECK(lan3->eff_fallback_ip == ip4(192, 168, 78, 1));

	/* 3. Metric-ordered DNS synthesis (eth1 metric 100 before eth2 metric 110, dedup, cap 3) */
	ifaces[1].state = NET_DHCP_LEASED;
	ifaces[1].ip = ip4(10, 1, 1, 2);
	ifaces[1].prefix = 24;
	ifaces[1].dns[0] = ip4(9, 9, 9, 9); /* duplicate */
	ifaces[1].dns[1] = ip4(8, 8, 8, 8);
	ifaces[1].dns[2] = ip4(8, 8, 4, 4); /* exceeds cap 3 */
	ifaces[1].dns_count = 3;

	char resolv[256];
	int ndns = netd_build_resolv_conf(ifaces, 4, resolv, sizeof(resolv));

	CHECK(ndns == 3);
	CHECK(strstr(resolv, "nameserver 1.1.1.1\nnameserver 9.9.9.9\nnameserver 8.8.8.8\n") != NULL);
	CHECK(strstr(resolv, "8.8.4.4") == NULL);

	/* 4. Legacy NET_MODE=static -> STATIC_ONLY with MTU 9216 & udhcpd */
	cfg.ifaces[0].mode = NET_MODE_STATIC;
	netd_iface_init(&ifaces[0], &cfg.ifaces[0], mac, 1);
	netd_fsm_step(&ifaces[0], &cfg, &(struct netd_event){ .type = EV_CARRIER_UP, .now_ms = 0 });
	a = netd_fsm_step(&ifaces[0], &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = 500 });
	CHECK(ifaces[0].state == NET_STATIC_ONLY && ifaces[0].ip == ip4(10, 77, 0, 1) && ifaces[0].mtu == 9216);
	CHECK((a & ACT_START_UDHCPD) && (a & ACT_APPLY_IP));

	/* 5. NET_MODE=dhcp never enters FALLBACK_SERVER */
	cfg.ifaces[0].mode = NET_MODE_DHCP;
	netd_iface_init(&ifaces[0], &cfg.ifaces[0], mac, 1);
	netd_fsm_step(&ifaces[0], &cfg, &(struct netd_event){ .type = EV_CARRIER_UP, .now_ms = 0 });
	netd_fsm_step(&ifaces[0], &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = 500 });
	a = netd_fsm_step(&ifaces[0], &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = ifaces[0].probe_deadline_ms + 1 });
	CHECK(ifaces[0].state == NET_PROBING_DHCP && !(a & ACT_START_UDHCPD));

	printf("  [PASS] FSM ARP conflict, subnet overlap, DNS & static/dhcp modes\n");
}

static void test_dhcp_and_arp_wire(void)
{
	uint8_t frame[600];
	uint8_t mac[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
	size_t n = netd_dhcp_build_packet(frame, sizeof(frame), DHCP_MSG_DISCOVER, 0x12345678u,
					  mac, 0, 0, 0, "w1700k-ddee", 1);

	CHECK(n >= 14 + 20 + 8 + 300);
	CHECK(get_be16(frame + 12) == 0x0800u);
	CHECK(frame[14 + 9] == 17); /* UDP */
	CHECK(get_be16(frame + 14 + 20) == 68 && get_be16(frame + 14 + 22) == 67);

	/* Construct a synthetic DHCPOFFER Ethernet frame with Option 60 + Option 26 + DNS */
	uint8_t offer[600];

	memset(offer, 0, sizeof(offer));
	memset(offer, 0xff, 6);
	uint8_t srv_mac[6] = { 0x02, 0x01, 0x02, 0x03, 0x04, 0x05 };

	memcpy(offer + 6, srv_mac, 6);
	put_be16(offer + 12, 0x0800u);
	uint8_t *ip = offer + 14;
	uint8_t *udp = ip + 20;
	uint8_t *b = udp + 8;

	b[0] = 2; b[1] = 1; b[2] = 6;
	put_be32(b + 4, 0x12345678u);
	put_be32(b + 16, ip4(10, 77, 0, 101));
	put_be32(b + 20, ip4(10, 77, 0, 1));
	memcpy(b + 236, "\x63\x82\x53\x63", 4);
	size_t p = 240;

	b[p++] = 53; b[p++] = 1; b[p++] = DHCP_MSG_OFFER;
	b[p++] = 1;  b[p++] = 4; put_be32(b + p, 0xffffff00u); p += 4;
	b[p++] = 3;  b[p++] = 4; put_be32(b + p, ip4(10, 77, 0, 1)); p += 4;
	b[p++] = 6;  b[p++] = 4; put_be32(b + p, ip4(1, 1, 1, 1)); p += 4;
	b[p++] = 26; b[p++] = 2; put_be16(b + p, 1500); p += 2;
	b[p++] = 51; b[p++] = 4; put_be32(b + p, 300); p += 4;
	b[p++] = 54; b[p++] = 4; put_be32(b + p, ip4(10, 77, 0, 1)); p += 4;
	const char *vcls = "w1700k-fallback:02:01:02:03:04:05";
	size_t vlen = strlen(vcls);

	b[p++] = 60; b[p++] = (uint8_t)vlen; memcpy(b + p, vcls, vlen); p += vlen;
	b[p++] = 255;

	size_t udp_len = 8 + p;
	size_t ip_len = 20 + udp_len;

	ip[0] = 0x45; put_be16(ip + 2, (uint16_t)ip_len); ip[8] = 64; ip[9] = 17;
	put_be16(udp + 0, 67); put_be16(udp + 2, 68); put_be16(udp + 4, (uint16_t)udp_len);

	struct netd_dhcp_msg parsed;

	CHECK(netd_dhcp_parse_eth_frame(offer, 14 + ip_len, &parsed) == 0);
	CHECK(parsed.msg_type == DHCP_MSG_OFFER);
	CHECK(parsed.xid == 0x12345678u);
	CHECK(parsed.yiaddr == ip4(10, 77, 0, 101));
	CHECK(parsed.subnet_mask == 0xffffff00u);
	CHECK(parsed.mtu == 1500);
	CHECK(parsed.lease_s == 300);
	CHECK(parsed.is_w1700k_fallback == 1 && parsed.has_peer_mac == 1);
	CHECK(memcmp(parsed.peer_mac, srv_mac, 6) == 0);

	/* Truncated / corrupted frames must fail cleanly */
	CHECK(netd_dhcp_parse_eth_frame(offer, 100, &parsed) != 0);
	b[p - 2] = 99; /* corrupt last option length past buffer */
	CHECK(netd_dhcp_parse_eth_frame(offer, 14 + ip_len - 1, &parsed) != 0);

	/* RFC 5227 ARP Probe & Conflict detection */
	uint8_t arp[64];
	size_t alen = netd_arp_build_probe(arp, sizeof(arp), mac, ip4(192, 168, 1, 1));

	CHECK(alen == 42);
	CHECK(get_be32(arp + 14 + 14) == 0u);                  /* SPA = 0.0.0.0 */
	CHECK(get_be32(arp + 14 + 24) == ip4(192, 168, 1, 1)); /* TPA = target */
	CHECK(netd_arp_is_conflict(arp, alen, mac, ip4(192, 168, 1, 1)) == 0); /* own echo ignored */

	/* Another host probing same target -> conflict */
	CHECK(netd_arp_is_conflict(arp, alen, srv_mac, ip4(192, 168, 1, 1)) == 1);
	/* Another host holding target (GARP / ARP reply) -> conflict */
	alen = netd_arp_build_garp(arp, sizeof(arp), srv_mac, ip4(192, 168, 1, 1));
	CHECK(netd_arp_is_conflict(arp, alen, mac, ip4(192, 168, 1, 1)) == 1);
	CHECK(netd_arp_is_conflict(arp, alen, mac, ip4(192, 168, 1, 2)) == 0);

	printf("  [PASS] DHCPv4 & RFC 5227 ARP wire codecs\n");
}

static void test_mdns_llmnr_netbios(void)
{
	struct netd_mdns_ctx ctx;
	uint8_t mac[6] = { 0x02, 0x11, 0x22, 0x33, 0xab, 0xcd };
	uint8_t q[256], r[1500];

	netd_mdns_init(&ctx, "w1700k", mac, 1);
	CHECK(strcmp(ctx.perm_host, "w1700k-abcd") == 0);
	CHECK(ctx.leader.is_leader == 1 && ctx.leader.mesh_active == 0);

	/* 1. mDNS A query for w1700k.local (case-insensitive) -> per-interface IPv4 + TTL 20 + Cache-Flush */
	size_t qlen = build_dns_query(q, 0, "W1700K.LOCAL", 1);
	size_t rlen = netd_mdns_handle_query(&ctx, q, qlen, ip4(10, 77, 0, 1), 0, r, sizeof(r));

	CHECK(rlen > 12);
	CHECK(get_be16(r + 2) == 0x8400u && get_be16(r + 6) == 1);
	CHECK(get_be32(r + rlen - 4) == ip4(10, 77, 0, 1));
	CHECK(get_be32(r + rlen - 10) == NETD_MDNS_TTL_FLOATING);
	CHECK(get_be16(r + rlen - 12) == 0x8001u); /* Cache-Flush IN */

	/* Same query on second interface IP -> returns that exact interface's IP */
	rlen = netd_mdns_handle_query(&ctx, q, qlen, ip4(192, 168, 50, 42), 0, r, sizeof(r));
	CHECK(rlen > 12 && get_be32(r + rlen - 4) == ip4(192, 168, 50, 42));

	/* 2. DNS-SD _http._tcp.local and _ssh._tcp.local */
	qlen = build_dns_query(q, 0, "_http._tcp.local", 12);
	rlen = netd_mdns_handle_query(&ctx, q, qlen, ip4(10, 77, 0, 1), 0, r, sizeof(r));
	CHECK(rlen > 40 && get_be16(r + 6) == 1 && get_be16(r + 10) == 3); /* PTR + SRV/TXT/A */

	qlen = build_dns_query(q, 0, "_services._dns-sd._udp.local", 12);
	rlen = netd_mdns_handle_query(&ctx, q, qlen, ip4(10, 77, 0, 1), 0, r, sizeof(r));
	CHECK(rlen > 40 && get_be16(r + 6) == 2); /* _http._tcp + _ssh._tcp */

	/* 3. Floating leader state (§9.6 / T3-01 interface) */
	struct netd_leader_state ls;

	CHECK(netd_mdns_parse_leader_str("role=follower\nepoch=7\nlease_valid=1\n", "w1700k", &ls) == 0);
	CHECK(ls.mesh_active == 1 && ls.is_leader == 0 && ls.epoch == 7);
	int tr = netd_mdns_apply_leader(&ctx, &ls, 1000);

	CHECK(tr == -1 && ctx.goodbye_remaining == 2); /* Step-down triggers 2x Goodbye TTL=0 */

	/* Follower MUST NOT answer w1700k.local or LLMNR w1700k, MUST still answer w1700k-abcd.local */
	qlen = build_dns_query(q, 0, "w1700k.local", 1);
	CHECK(netd_mdns_handle_query(&ctx, q, qlen, ip4(10, 77, 0, 1), 0, r, sizeof(r)) == 0);
	qlen = build_dns_query(q, 0x4242, "w1700k", 1);
	CHECK(netd_mdns_handle_query(&ctx, q, qlen, ip4(10, 77, 0, 1), 1, r, sizeof(r)) == 0);
	qlen = build_dns_query(q, 0, "w1700k-abcd.local", 1);
	rlen = netd_mdns_handle_query(&ctx, q, qlen, ip4(10, 77, 0, 1), 0, r, sizeof(r));
	CHECK(rlen > 12 && get_be32(r + rlen - 10) == NETD_MDNS_TTL_PERMANENT);

	/* Regression (Blocker #2): follower shutdown (floating_only=0, goodbye=1) MUST send Goodbye ONLY
	 * for permanent w1700k-abcd.local (ANCOUNT=1) and NEVER purge the live leader's w1700k.local! */
	rlen = netd_mdns_build_announce(&ctx, ip4(10, 77, 0, 2), 0, 1, r, sizeof(r));
	CHECK(rlen > 12 && get_be16(r + 6) == 1 && get_be32(r + rlen - 10) == 0u);
	CHECK(memmem(r, rlen, "w1700k-abcd", 11) != NULL);
	/* Explicit step-down (floating_only=1, goodbye=1) DOES send Goodbye for w1700k.local (ANCOUNT=1, TTL=0) */
	rlen = netd_mdns_build_announce(&ctx, ip4(10, 77, 0, 1), 1, 1, r, sizeof(r));
	CHECK(rlen > 12 && get_be16(r + 6) == 1 && get_be32(r + rlen - 10) == 0u);
	CHECK(memmem(r, rlen, "w1700k-abcd", 11) == NULL);

	/* Expired leader lease (lease_valid=0) MUST NOT answer floating name (split-brain guard) */
	CHECK(netd_mdns_parse_leader_str("role=leader\nepoch=8\nlease_valid=0\n", "w1700k", &ls) == 0);
	CHECK(ls.is_leader == 0);

	/* Valid leader promotion triggers 3x gratuitous Cache-Flush burst */
	CHECK(netd_mdns_parse_leader_str("role=leader\nepoch=9\nlease_valid=1\n", "w1700k", &ls) == 0);
	tr = netd_mdns_apply_leader(&ctx, &ls, 2000);
	CHECK(tr == 1 && ctx.announce_remaining == 3 && ctx.next_announce_ms == 2250);

	/* Build Goodbye packet -> TTL must be 0 */
	rlen = netd_mdns_build_announce(&ctx, ip4(10, 77, 0, 1), 1, 1, r, sizeof(r));
	CHECK(rlen > 12 && get_be32(r + rlen - 10) == 0u);

	/* 4. RFC 4795 LLMNR single-label query */
	qlen = build_dns_query(q, 0x99aa, "w1700k", 1);
	rlen = netd_mdns_handle_query(&ctx, q, qlen, ip4(192, 168, 50, 42), 1, r, sizeof(r));
	CHECK(rlen > qlen);
	CHECK(get_be16(r + 0) == 0x99aau); /* echoes query ID */
	CHECK(get_be16(r + 4) == 1 && get_be16(r + 6) == 1);
	CHECK(get_be16(r + rlen - 12) == 0x0001u); /* IN without Cache-Flush */
	CHECK(get_be32(r + rlen - 4) == ip4(192, 168, 50, 42));

	/* 5. Opt-in RFC 1002 NetBIOS-NS encode/decode + query response */
	uint8_t nb_pkt[64];

	memset(nb_pkt, 0, sizeof(nb_pkt));
	put_be16(nb_pkt + 0, 0x1337);
	put_be16(nb_pkt + 2, 0x0110); /* standard query + broadcast */
	put_be16(nb_pkt + 4, 1);
	CHECK(netd_netbios_encode_name("w1700k", nb_pkt + 12) == 0);
	put_be16(nb_pkt + 46, 0x0020);
	put_be16(nb_pkt + 48, 0x0001);
	char decoded[32];

	CHECK(netd_netbios_decode_name(nb_pkt + 12, 34, decoded, sizeof(decoded)) == 0);
	CHECK(strcmp(decoded, "W1700K") == 0);
	rlen = netd_netbios_handle_query(&ctx, nb_pkt, 50, ip4(10, 77, 0, 1), r, sizeof(r));
	CHECK(rlen == 62 && get_be16(r + 0) == 0x1337 && get_be16(r + 2) == 0x8500u);
	CHECK(get_be32(r + 58) == ip4(10, 77, 0, 1));

	/* 6. Unpaired standalone conflict guard -> auto-renames to w1700k-2.local */
	netd_mdns_init(&ctx, "w1700k", mac, 1);
	uint8_t other_resp[256];
	size_t olen = netd_mdns_build_announce(&ctx, ip4(10, 77, 0, 1), 1, 0, other_resp, sizeof(other_resp));

	CHECK(olen > 12);
	/* Pretend we are 10.77.0.2 hearing 10.77.0.1 claim w1700k.local */
	CHECK(netd_mdns_handle_query(&ctx, other_resp, olen, ip4(10, 77, 0, 2), 0, r, sizeof(r)) == 0);
	CHECK(ctx.leader.conflict_suffix == 2);
	qlen = build_dns_query(q, 0, "w1700k-2.local", 1);
	rlen = netd_mdns_handle_query(&ctx, q, qlen, ip4(10, 77, 0, 2), 0, r, sizeof(r));
	CHECK(rlen > 12 && get_be32(r + rlen - 4) == ip4(10, 77, 0, 2));

	/* 7. DNS compression pointer loop must be rejected safely */
	uint8_t bad_dns[24];

	memset(bad_dns, 0, sizeof(bad_dns));
	put_be16(bad_dns + 4, 1);
	bad_dns[12] = 0xc0;
	bad_dns[13] = 0x0c; /* self-pointer loop */
	CHECK(netd_mdns_handle_query(&ctx, bad_dns, sizeof(bad_dns), ip4(10, 77, 0, 1), 0, r, sizeof(r)) == 0);

	printf("  [PASS] mDNS, DNS-SD, LLMNR, NetBIOS-NS & floating leader\n");
}

static void test_t2_17_port_roles_bridge_and_mdns_silence(void)
{
	struct netd_config cfg;

	/* 1. EXPORT2_ROLE=mgmt forces MTU 1500 even when template has EXPORT2_MTU=9216,
	 *    gives higher management route priority (metric 50 < 100), and leaves eth1 untouched. */
	const char *mgmt_conf =
		"EXPORT_IF=eth1\nEXPORT_ADDRESS=10.77.0.1/24\nEXPORT_MTU=9216\n"
		"EXPORT2_IF=eth2\nEXPORT2_ADDRESS=10.77.1.1/24\nEXPORT2_MTU=9216\n"
		"EXPORT2_ROLE=mgmt\n"
		"LAN4_ROLE=off\n";
	CHECK(netd_config_load_str(&cfg, mgmt_conf) == 0);
	CHECK(strcmp(cfg.ifaces[0].role, "export") == 0);
	CHECK(strcmp(cfg.ifaces[0].config_mode, "auto") == 0);
	CHECK(cfg.ifaces[0].fallback_mtu == 9216 && cfg.ifaces[0].metric == 100);
	CHECK(strcmp(cfg.ifaces[1].role, "mgmt") == 0);
	CHECK(strcmp(cfg.ifaces[1].config_mode, "mgmt") == 0);
	CHECK(cfg.ifaces[1].mode == NET_MODE_AUTO);
	CHECK(cfg.ifaces[1].fallback_mtu == 1500);
	CHECK(cfg.ifaces[1].metric == 50);
	CHECK(cfg.ifaces[1].static_ip == ip4(10, 77, 1, 1));
	CHECK(strcmp(cfg.ifaces[3].role, "off") == 0);
	CHECK(strcmp(cfg.ifaces[3].config_mode, "off") == 0);
	CHECK(cfg.ifaces[3].mode == NET_MODE_OFF && cfg.ifaces[3].dhcp_server_enable == 0);

	/* 2. EXPORT2_ROLE=export + LAN4_ROLE=tap_passive */
	const char *exp_tap =
		"EXPORT2_ROLE=export\n"
		"LAN4_ROLE=tap_passive\n";
	CHECK(netd_config_load_str(&cfg, exp_tap) == 0);
	CHECK(strcmp(cfg.ifaces[1].role, "export") == 0);
	CHECK(strcmp(cfg.ifaces[1].config_mode, "export") == 0);
	CHECK(cfg.ifaces[1].fallback_mtu == 9216 && cfg.ifaces[1].metric == 110);
	CHECK(strcmp(cfg.ifaces[3].role, "tap_passive") == 0);
	CHECK(strcmp(cfg.ifaces[3].config_mode, "tap_passive") == 0);
	CHECK(cfg.ifaces[3].mode == NET_MODE_TAP_PASSIVE && cfg.ifaces[3].dhcp_server_enable == 0);

	/* Verify FSM stays completely silent on off and tap_passive */
	struct netd_iface tap_ic, off_ic;
	uint8_t mac[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01 };

	netd_iface_init(&tap_ic, &cfg.ifaces[3], mac, 1);
	CHECK(tap_ic.state == NET_TAP_PASSIVE);
	CHECK(netd_fsm_step(&tap_ic, &cfg, &(struct netd_event){ .type = EV_CARRIER_UP, .now_ms = 100 }) == ACT_NONE);
	CHECK(netd_fsm_step(&tap_ic, &cfg, &(struct netd_event){ .type = EV_TICK, .now_ms = 20000 }) == ACT_NONE);
	CHECK(tap_ic.ip == 0 && tap_ic.state == NET_TAP_PASSIVE);

	/* 3. Bridge fallback when kernel lacks CONFIG_BRIDGE (bridge_supported=0) */
	const char *br_conf =
		"LAN4_ROLE=bridge\n"
		"EXPORT2_MODE=bridge\n";
	CHECK(netd_config_load_str(&cfg, br_conf) == 0);
	netd_apply_bridge_support(&cfg, 0);
	CHECK(cfg.bridge_supported == 0 && cfg.bridge_warning == 1);
	CHECK(cfg.iface_count == 4);
	/* lan4 degraded cleanly to aux with warning; config_mode stays "bridge" */
	CHECK(strcmp(cfg.ifaces[3].role, "aux") == 0);
	CHECK(strcmp(cfg.ifaces[3].config_mode, "bridge") == 0);
	CHECK(cfg.ifaces[3].bridge_unsupported == 1 && cfg.ifaces[3].mode == NET_MODE_AUTO);
	CHECK(cfg.ifaces[3].fallback_mtu == 1500);
	/* eth2 degraded cleanly to export2 with warning */
	CHECK(strcmp(cfg.ifaces[1].role, "export2") == 0);
	CHECK(strcmp(cfg.ifaces[1].config_mode, "bridge") == 0);
	CHECK(cfg.ifaces[1].bridge_unsupported == 1 && cfg.ifaces[1].mode == NET_MODE_AUTO);
	/* Anti-brick invariant: eth1 & lan3 are 100% untouched */
	CHECK(strcmp(cfg.ifaces[0].role, "export") == 0 && cfg.ifaces[0].static_ip == ip4(10, 77, 0, 1));
	CHECK(cfg.ifaces[0].mode == NET_MODE_AUTO && cfg.ifaces[0].fallback_mtu == 9216);
	CHECK(strcmp(cfg.ifaces[2].role, "mgmt") == 0 && cfg.ifaces[2].static_ip == ip4(192, 168, 1, 1));
	CHECK(cfg.ifaces[2].mode == NET_MODE_AUTO && cfg.ifaces[2].fallback_mtu == 1500);

	/* 4. Bridge enabled when kernel has CONFIG_BRIDGE (bridge_supported=1) */
	CHECK(netd_config_load_str(&cfg, "LAN4_ROLE=bridge\nEXPORT_ROLE=bridge\n") == 0);
	netd_apply_bridge_support(&cfg, 1);
	CHECK(cfg.bridge_supported == 1 && cfg.bridge_warning == 1); /* EXPORT_ROLE=bridge rejected */
	/* Anti-brick: eth1 is NEVER enslaved even if EXPORT_ROLE=bridge was written */
	CHECK(strcmp(cfg.ifaces[0].role, "export") == 0 && cfg.ifaces[0].mode == NET_MODE_AUTO);
	CHECK(cfg.ifaces[0].bridge_unsupported == 1);
	/* lan3 & lan4 enslaved, br-lan synthesized with lan3's 192.168.1.1/24 */
	CHECK(cfg.iface_count == 5);
	CHECK(cfg.ifaces[2].mode == NET_MODE_BRIDGE && cfg.ifaces[2].dhcp_server_enable == 0);
	CHECK(cfg.ifaces[3].mode == NET_MODE_BRIDGE && cfg.ifaces[3].dhcp_server_enable == 0);
	CHECK(strcmp(cfg.ifaces[4].name, "br-lan") == 0);
	CHECK(strcmp(cfg.ifaces[4].role, "bridge") == 0 && cfg.ifaces[4].is_bridge_master == 1);
	CHECK(cfg.ifaces[4].mode == NET_MODE_AUTO && cfg.ifaces[4].static_ip == ip4(192, 168, 1, 1));

	/* 4b. Regression (Blocker #2): MGMT_ROLE=bridge alone (no lan4/eth2 bridge) must NOT
	 * synthesize a non-existent br-lan or strip lan3's L3 IP on either bridge-enabled or disabled kernels. */
	CHECK(netd_config_load_str(&cfg, "MGMT_ROLE=bridge\n") == 0);
	netd_apply_bridge_support(&cfg, 1);
	CHECK(cfg.iface_count == 4);
	CHECK(strcmp(cfg.ifaces[2].role, "mgmt") == 0);
	CHECK(cfg.ifaces[2].mode == NET_MODE_AUTO && cfg.ifaces[2].static_ip == ip4(192, 168, 1, 1));

	CHECK(netd_config_load_str(&cfg, "MGMT_MODE=bridge\n") == 0);
	netd_apply_bridge_support(&cfg, 0);
	CHECK(cfg.iface_count == 4 && cfg.bridge_warning == 1);
	CHECK(strcmp(cfg.ifaces[2].role, "mgmt") == 0 && cfg.ifaces[2].bridge_unsupported == 1);
	CHECK(cfg.ifaces[2].mode == NET_MODE_AUTO && cfg.ifaces[2].static_ip == ip4(192, 168, 1, 1));

	/* 4c. Regression (Blocker #3): shell-style last-wins overrides across off/tap_passive/mgmt/export/auto */
	CHECK(netd_config_load_str(&cfg,
		"EXPORT2_ROLE=off\nEXPORT2_ROLE=mgmt\n"
		"LAN4_ROLE=tap_passive\nLAN4_ROLE=aux\n") == 0);
	CHECK(strcmp(cfg.ifaces[1].role, "mgmt") == 0 && strcmp(cfg.ifaces[1].config_mode, "mgmt") == 0);
	CHECK(cfg.ifaces[1].mode == NET_MODE_AUTO && cfg.ifaces[1].fallback_mtu == 1500 && cfg.ifaces[1].metric == 50);
	CHECK(cfg.ifaces[1].dhcp_server_enable == 1);
	CHECK(strcmp(cfg.ifaces[3].role, "aux") == 0 && strcmp(cfg.ifaces[3].config_mode, "aux") == 0);
	CHECK(cfg.ifaces[3].mode == NET_MODE_AUTO && cfg.ifaces[3].dhcp_server_enable == 1);

	CHECK(netd_config_load_str(&cfg,
		"EXPORT2_ROLE=mgmt\nEXPORT2_ROLE=auto\n"
		"LAN4_ROLE=off\nLAN4_MODE=auto\n") == 0);
	CHECK(strcmp(cfg.ifaces[1].role, "export2") == 0 && strcmp(cfg.ifaces[1].config_mode, "auto") == 0);
	CHECK(cfg.ifaces[1].mode == NET_MODE_AUTO && cfg.ifaces[1].fallback_mtu == 9216 && cfg.ifaces[1].metric == 110);
	CHECK(strcmp(cfg.ifaces[3].role, "aux") == 0 && strcmp(cfg.ifaces[3].config_mode, "auto") == 0);
	CHECK(cfg.ifaces[3].mode == NET_MODE_AUTO && cfg.ifaces[3].dhcp_server_enable == 1);

	/* 5. Strict mDNS / LLMNR / NetBIOS silence on off, tap_passive, and bridge slave in mdns.c */
	struct netd_mdns_ctx mctx;
	uint8_t q[256], r[1500];

	netd_mdns_init(&mctx, "w1700k", mac, 1);
	CHECK(netd_config_load_str(&cfg, "EXPORT2_ROLE=off\nLAN4_ROLE=tap_passive\n") == 0);
	netd_iface_init(&off_ic, &cfg.ifaces[1], mac, 1);
	netd_iface_init(&tap_ic, &cfg.ifaces[3], mac, 1);
	/* Forcefully populate carrier/ifindex/ip to prove mdns.c strictly blocks off & tap_passive */
	off_ic.exists = 1; off_ic.carrier = 1; off_ic.ifindex = 2; off_ic.ip = ip4(10, 77, 1, 1);
	tap_ic.exists = 1; tap_ic.carrier = 1; tap_ic.ifindex = 4; tap_ic.ip = ip4(192, 168, 77, 1);
	CHECK(netd_mdns_iface_allowed(&off_ic) == 0);
	CHECK(netd_mdns_iface_allowed(&tap_ic) == 0);

	size_t mqlen = build_dns_query(q, 0, "w1700k.local", 1);
	size_t lqlen = build_dns_query(q, 0x1234, "w1700k", 1);

	CHECK(netd_mdns_handle_iface_query(&mctx, &off_ic, q, mqlen, 0, r, sizeof(r)) == 0);
	CHECK(netd_mdns_handle_iface_query(&mctx, &tap_ic, q, mqlen, 0, r, sizeof(r)) == 0);
	CHECK(netd_mdns_handle_iface_query(&mctx, &off_ic, q, lqlen, 1, r, sizeof(r)) == 0);
	CHECK(netd_mdns_handle_iface_query(&mctx, &tap_ic, q, lqlen, 1, r, sizeof(r)) == 0);
	CHECK(netd_mdns_build_iface_announce(&mctx, &off_ic, 0, 0, r, sizeof(r)) == 0);
	CHECK(netd_mdns_build_iface_announce(&mctx, &tap_ic, 0, 0, r, sizeof(r)) == 0);
	CHECK(netd_mdns_build_iface_announce(&mctx, &tap_ic, 0, 1, r, sizeof(r)) == 0);

	/* Contrast: EXPORT2_ROLE=mgmt in FALLBACK_SERVER DOES answer mDNS & LLMNR with eth2's IP */
	CHECK(netd_config_load_str(&cfg, "EXPORT2_ROLE=mgmt\n") == 0);
	struct netd_iface mgmt_ic;

	netd_iface_init(&mgmt_ic, &cfg.ifaces[1], mac, 1);
	mgmt_ic.exists = 1; mgmt_ic.carrier = 1; mgmt_ic.ifindex = 2;
	mgmt_ic.state = NET_FALLBACK_SERVER;
	mgmt_ic.ip = ip4(10, 77, 1, 1);
	CHECK(netd_mdns_iface_allowed(&mgmt_ic) == 1);
	mqlen = build_dns_query(q, 0, "w1700k.local", 1);
	size_t rlen = netd_mdns_handle_iface_query(&mctx, &mgmt_ic, q, mqlen, 0, r, sizeof(r));

	CHECK(rlen > 12 && get_be32(r + rlen - 4) == ip4(10, 77, 1, 1));
	lqlen = build_dns_query(q, 0x55aa, "w1700k", 1);
	rlen = netd_mdns_handle_iface_query(&mctx, &mgmt_ic, q, lqlen, 1, r, sizeof(r));
	CHECK(rlen > 12 && get_be32(r + rlen - 4) == ip4(10, 77, 1, 1));

	/* 6. Verify state.json and <iface>.env include role, config_mode, bridge_supported & warnings */
	char run_tmpl[] = "/tmp/w1700k-netd-chk-XXXXXX";
	char *run_dir = mkdtemp(run_tmpl);

	CHECK(run_dir != NULL);
	CHECK(netd_config_load_str(&cfg, "EXPORT2_ROLE=mgmt\nLAN4_ROLE=bridge\n") == 0);
	netd_apply_bridge_support(&cfg, 0);
	struct netd_iface all_if[4];

	for (int i = 0; i < 4; i++) {
		netd_iface_init(&all_if[i], &cfg.ifaces[i], mac, 1);
		all_if[i].exists = 1;
		all_if[i].ifindex = i + 1;
	}
	all_if[0].state = NET_FALLBACK_SERVER; all_if[0].carrier = 1; all_if[0].ip = ip4(10, 77, 0, 1); all_if[0].prefix = 24; all_if[0].mtu = 9216;
	all_if[1].state = NET_DHCP_LEASED;     all_if[1].carrier = 1; all_if[1].ip = ip4(10, 77, 1, 50); all_if[1].prefix = 24; all_if[1].mtu = 1500;
	CHECK(netd_sys_write_iface_env(&all_if[1], run_dir) == 0);
	CHECK(netd_sys_write_iface_env(&all_if[3], run_dir) == 0);
	CHECK(netd_sys_write_state_json(all_if, 4, &mctx, &cfg, run_dir) == 0);

	char fpath[256], fbuf[4096];
	FILE *f;
	size_t nread;

	snprintf(fpath, sizeof(fpath), "%s/eth2.env", run_dir);
	f = fopen(fpath, "rb");
	CHECK(f != NULL);
	nread = fread(fbuf, 1, sizeof(fbuf) - 1, f);
	fclose(f);
	fbuf[nread] = '\0';
	CHECK(strstr(fbuf, "ROLE=mgmt\n") != NULL);
	CHECK(strstr(fbuf, "CONFIG_MODE=mgmt\n") != NULL);
	CHECK(strstr(fbuf, "IP=10.77.1.50\n") != NULL);
	remove(fpath);

	snprintf(fpath, sizeof(fpath), "%s/lan4.env", run_dir);
	f = fopen(fpath, "rb");
	CHECK(f != NULL);
	nread = fread(fbuf, 1, sizeof(fbuf) - 1, f);
	fclose(f);
	fbuf[nread] = '\0';
	CHECK(strstr(fbuf, "ROLE=aux\n") != NULL);
	CHECK(strstr(fbuf, "CONFIG_MODE=bridge\n") != NULL);
	CHECK(strstr(fbuf, "WARNING=bridge_unsupported\n") != NULL);
	remove(fpath);

	snprintf(fpath, sizeof(fpath), "%s/state.json", run_dir);
	f = fopen(fpath, "rb");
	CHECK(f != NULL);
	nread = fread(fbuf, 1, sizeof(fbuf) - 1, f);
	fclose(f);
	fbuf[nread] = '\0';
	CHECK(strstr(fbuf, "\"bridge_supported\":false") != NULL);
	CHECK(strstr(fbuf, "\"warnings\":[\"bridge_unsupported\"]") != NULL);
	CHECK(strstr(fbuf, "\"name\":\"eth2\",\"role\":\"mgmt\",\"mode\":\"auto\",\"config_mode\":\"mgmt\"") != NULL);
	CHECK(strstr(fbuf, "\"name\":\"lan4\",\"role\":\"aux\",\"mode\":\"auto\",\"config_mode\":\"bridge\"") != NULL);
	CHECK(strstr(fbuf, "\"warning\":\"bridge_unsupported\"") != NULL);
	remove(fpath);
	remove(run_dir);

	printf("  [PASS] T2-17 port roles, bridge fallback & strict off/tap_passive mDNS silence\n");
}

static void test_batch5_regressions(void)
{
	struct netd_config cfg;
	struct netd_iface ic;
	uint8_t mac[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x22 };
	uint8_t other_mac[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x99 };

	/* 1. Strict numeric parsing & /28 fallback pool clamping */
	CHECK(netd_config_load_str(&cfg,
		"EXPORT_MTU=1500abc\n"
		"EXPORT_METRIC=-5\n"
		"DHCP_CLIENT_TIMEOUT=5foo\n"
		"EXPORT_ADDRESS=10.77.2.1/28\n") == 0);
	CHECK(cfg.ifaces[0].fallback_mtu == 9216);  /* rejected 1500abc */
	CHECK(cfg.ifaces[0].metric == 100);         /* rejected -5 */
	CHECK(cfg.dhcp_timeout_ms == NETD_DHCP_DISCOVER_BASE_MS); /* rejected 5foo */
	CHECK(cfg.ifaces[0].static_prefix == 28);
	CHECK(cfg.ifaces[0].pool_start == ip4(10, 77, 2, 2));
	CHECK(cfg.ifaces[0].pool_end == ip4(10, 77, 2, 14));

	/* 2. Spoofed DHCPNAK in NET_DHCP_LEASED ignored; non-unicast yiaddr rejected */
	netd_config_defaults(&cfg);
	netd_iface_init(&ic, &cfg.ifaces[0], mac, 1);
	struct netd_event ev = { .type = EV_CARRIER_UP, .now_ms = 100 };

	(void)netd_fsm_step(&ic, &cfg, &ev);
	ev = (struct netd_event){ .type = EV_TICK, .now_ms = 700 };
	(void)netd_fsm_step(&ic, &cfg, &ev);
	CHECK(ic.state == NET_PROBING_DHCP);

	/* Bad yiaddr (loopback 127.0.0.1, multicast 224.0.0.5, broadcast 192.168.1.255) rejected */
	struct netd_dhcp_msg bad = {
		.msg_type = DHCP_MSG_OFFER, .xid = ic.xid,
		.yiaddr = ip4(127, 0, 0, 1), .subnet_mask = 0xffffff00u,
		.has_chaddr = 1,
	};
	memcpy(bad.chaddr, mac, 6);
	ev = (struct netd_event){ .type = EV_DHCP_OFFER, .now_ms = 800, .dhcp = &bad };
	CHECK(netd_fsm_step(&ic, &cfg, &ev) == ACT_NONE);
	CHECK(ic.have_offer == 0);

	bad.yiaddr = ip4(224, 0, 0, 5);
	CHECK(netd_fsm_step(&ic, &cfg, &ev) == ACT_NONE);
	bad.yiaddr = ip4(192, 168, 1, 255);
	CHECK(netd_fsm_step(&ic, &cfg, &ev) == ACT_NONE);

	/* Foreign chaddr offer rejected */
	struct netd_dhcp_msg good = {
		.msg_type = DHCP_MSG_OFFER, .xid = ic.xid,
		.yiaddr = ip4(192, 168, 50, 42), .subnet_mask = 0xffffff00u,
		.server_id = ip4(192, 168, 50, 1), .lease_s = 600,
		.has_chaddr = 1,
	};
	memcpy(good.chaddr, other_mac, 6);
	ev = (struct netd_event){ .type = EV_DHCP_OFFER, .now_ms = 810, .dhcp = &good };
	CHECK(netd_fsm_step(&ic, &cfg, &ev) == ACT_NONE);

	/* Matching offer + ack enters NET_DHCP_LEASED */
	memcpy(good.chaddr, mac, 6);
	CHECK(netd_fsm_step(&ic, &cfg, &ev) & ACT_SEND_REQUEST);
	good.msg_type = DHCP_MSG_ACK;
	ev = (struct netd_event){ .type = EV_DHCP_ACK, .now_ms = 850, .dhcp = &good };
	CHECK(netd_fsm_step(&ic, &cfg, &ev) & ACT_APPLY_IP);
	CHECK(ic.state == NET_DHCP_LEASED);

	/* Spoofed DHCPNAK while NOT renewing/rebinding MUST be ignored */
	struct netd_dhcp_msg nak = { .msg_type = DHCP_MSG_NAK, .xid = ic.xid, .has_chaddr = 1 };

	memcpy(nak.chaddr, mac, 6);
	ev = (struct netd_event){ .type = EV_DHCP_NAK, .now_ms = 900, .dhcp = &nak };
	CHECK(netd_fsm_step(&ic, &cfg, &ev) == ACT_NONE);
	CHECK(ic.state == NET_DHCP_LEASED && ic.ip == ip4(192, 168, 50, 42));

	/* Enter T1 renewal -> wrong xid / wrong chaddr NAK still ignored, valid NAK accepted */
	ev = (struct netd_event){ .type = EV_TICK, .now_ms = ic.t1_ms + 10 };
	CHECK(netd_fsm_step(&ic, &cfg, &ev) & ACT_SEND_REQUEST);
	CHECK(ic.renewing == 1);
	nak.xid = ic.xid ^ 1u;
	ev = (struct netd_event){ .type = EV_DHCP_NAK, .now_ms = ic.t1_ms + 20, .dhcp = &nak };
	CHECK(netd_fsm_step(&ic, &cfg, &ev) == ACT_NONE);
	nak.xid = ic.xid;
	memcpy(nak.chaddr, other_mac, 6);
	CHECK(netd_fsm_step(&ic, &cfg, &ev) == ACT_NONE);
	memcpy(nak.chaddr, mac, 6);
	CHECK(netd_fsm_step(&ic, &cfg, &ev) & ACT_FLUSH_IP);
	CHECK(ic.state == NET_PROBING_DHCP);

	/* 3. IPv4 fragment rejected by netd_dhcp_parse_eth_frame */
	uint8_t frame[400];
	size_t flen = netd_dhcp_build_packet(frame, sizeof(frame), DHCP_MSG_DISCOVER,
					     0x12345678u, mac, 0, 0, 0, "w1700k", 1);

	CHECK(flen > 300);
	frame[14 + 20 + 8 + 0] = 2; /* BOOTREPLY */
	frame[14 + 20 + 0] = 0; frame[14 + 20 + 1] = 67; /* sport=67 */
	frame[14 + 20 + 2] = 0; frame[14 + 20 + 3] = 68; /* dport=68 */
	struct netd_dhcp_msg parsed;

	CHECK(netd_dhcp_parse_eth_frame(frame, flen, &parsed) == 0);
	CHECK(parsed.has_chaddr == 1 && memcmp(parsed.chaddr, mac, 6) == 0);
	frame[14 + 6] = 0x20; /* IPv4 MF flag set */
	CHECK(netd_dhcp_parse_eth_frame(frame, flen, &parsed) == -1);

	/* 4. Multi-homed local IP excluded from mDNS conflict + single bump per packet */
	struct netd_mdns_ctx mctx;
	uint8_t ann[512], resp[512];

	netd_mdns_init(&mctx, "w1700k", mac, 1);
	struct netd_iface eth1_ic, lan3_ic;

	netd_iface_init(&eth1_ic, &cfg.ifaces[0], mac, 1);
	netd_iface_init(&lan3_ic, &cfg.ifaces[2], mac, 1);
	eth1_ic.exists = 1; eth1_ic.carrier = 1; eth1_ic.ifindex = 1;
	eth1_ic.state = NET_FALLBACK_SERVER; eth1_ic.ip = ip4(10, 77, 0, 1);
	lan3_ic.exists = 1; lan3_ic.carrier = 1; lan3_ic.ifindex = 3;
	lan3_ic.state = NET_FALLBACK_SERVER; lan3_ic.ip = ip4(192, 168, 1, 1);

	size_t alen = netd_mdns_build_announce(&mctx, eth1_ic.ip, 1, 0, ann, sizeof(ann));

	CHECK(alen > 12);
	uint32_t locals[2] = { eth1_ic.ip, lan3_ic.ip };
	int changed = 0;

	/* Receiving our own eth1 IP (10.77.0.1 < 192.168.1.1) on lan3 must NOT self-conflict */
	CHECK(netd_mdns_handle_iface_query_ex(&mctx, &lan3_ic, locals, 2, ann, alen, 0,
					      resp, sizeof(resp), &changed) == 0);
	CHECK(mctx.leader.conflict_suffix == 0 && changed == 0);

	/* Real external lower IP DOES conflict and bumps suffix once */
	alen = netd_mdns_build_announce(&mctx, ip4(10, 0, 0, 5), 1, 0, ann, sizeof(ann));
	CHECK(netd_mdns_handle_iface_query_ex(&mctx, &lan3_ic, locals, 2, ann, alen, 0,
					      resp, sizeof(resp), &changed) == 0);
	CHECK(mctx.leader.conflict_suffix == 2 && changed == 1);

	printf("  [PASS] Batch 5 netd regressions (DHCPNAK/yiaddr/chaddr/frag/mDNS/conf)\n");
}

int main(void)
{
	test_config_parsing();
	test_fsm_dhcp_and_mtu();
	test_fsm_fallback_sentinel_and_tiebreaker();
	test_fsm_arp_conflict_static_and_overlap();
	test_dhcp_and_arp_wire();
	test_mdns_llmnr_netbios();
	test_t2_17_port_roles_bridge_and_mdns_silence();
	test_batch5_regressions();
	printf("ALL netd_check C tests passed!\n");
	return 0;
}
