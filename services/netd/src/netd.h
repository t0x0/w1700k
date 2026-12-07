// SPDX-License-Identifier: MIT
/*
 * w1700k-netd — DHCP-client-first + static/DHCP-server fallback network supervisor
 * with RFC 6762 mDNS, RFC 4795 LLMNR, and opt-in RFC 1002 NetBIOS-NS responder.
 */
#ifndef W1700K_NETD_H
#define W1700K_NETD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define NETD_MAX_IFACES 8
#define NETD_MAX_DNS 3
#define NETD_IFNAME_MAX 16
#define NETD_HOST_MAX 64
#define NETD_VENDOR_MAX 64

#define NETD_DEBOUNCE_MS 500u
#define NETD_ARP_PROBE_COUNT 3
#define NETD_ARP_PROBE_INTERVAL_MS 150u
#define NETD_DHCP_DISCOVER_BASE_MS 6000u
#define NETD_DHCP_JITTER_MAX_MS 2500u
#define NETD_SENTINEL_MIN_MS 15000u
#define NETD_SENTINEL_MAX_MS 120000u
#define NETD_CONFLICT_RETRY_MS 60000u
#define NETD_DEFAULT_MTU 1500u
#define NETD_FALLBACK_LEASE_DEFAULT 300u

#define NETD_MDNS_TTL_PERMANENT 120u
#define NETD_MDNS_TTL_FLOATING 20u
#define NETD_MDNS_PORT 5353u
#define NETD_LLMNR_PORT 5355u
#define NETD_NETBIOS_PORT 137u

/* Vendor class prefix for W1700K fallback DHCP servers (Option 60). */
#define NETD_FALLBACK_VENDOR_PREFIX "w1700k-fallback"

enum netd_mode {
	NET_MODE_AUTO = 0,	/* DHCP-client-first with ARP-guarded static + udhcpd fallback */
	NET_MODE_STATIC = 1,	/* Legacy static IP + optional udhcpd */
	NET_MODE_DHCP = 2,	/* DHCP client only (never runs udhcpd) */
	NET_MODE_OFF = 3,	/* Do not manage interface (admin-down, zero IP/DHCP/mDNS) */
	NET_MODE_TAP_PASSIVE = 4, /* Passive L2 tap (T2-21): admin-UP, no IP/DHCP/mDNS/ARP */
	NET_MODE_BRIDGE = 5	/* L2 bridge slave port (e.g. lan3+lan4 -> br-lan) */
};

enum netd_state {
	NET_DOWN_NO_CARRIER = 0,
	NET_DEBOUNCE,
	NET_PROBING_DHCP,
	NET_DHCP_LEASED,
	NET_ARP_GUARD,
	NET_FALLBACK_SERVER,
	NET_CONFLICT_STATIC,
	NET_STATIC_ONLY,
	NET_OFF,
	NET_TAP_PASSIVE,
	NET_BRIDGE_SLAVE
};

enum netd_event_type {
	EV_NONE = 0,
	EV_CARRIER_UP,
	EV_CARRIER_DOWN,
	EV_TICK,
	EV_DHCP_OFFER,
	EV_DHCP_ACK,
	EV_DHCP_NAK,
	EV_DHCP_EXPIRE,
	EV_ARP_CONFLICT,
	EV_SENTINEL_EXTERNAL_DHCP,
	EV_SENTINEL_PEER_FALLBACK,
	EV_SUBNET_OVERLAP
};

/* Bitmask of side-effect actions requested by the pure state machine. */
enum netd_action_flags {
	ACT_NONE            = 0,
	ACT_STOP_UDHCPD     = 1u << 0,
	ACT_START_UDHCPD    = 1u << 1,
	ACT_FLUSH_IP        = 1u << 2,
	ACT_APPLY_IP        = 1u << 3,
	ACT_SET_MTU         = 1u << 4,
	ACT_SEND_DISCOVER   = 1u << 5,
	ACT_SEND_REQUEST    = 1u << 6,
	ACT_SEND_RELEASE    = 1u << 7,
	ACT_SEND_ARP_PROBE  = 1u << 8,
	ACT_SEND_GARP       = 1u << 9,
	ACT_SEND_SENTINEL   = 1u << 10,
	ACT_UPDATE_ROUTES   = 1u << 11,
	ACT_UPDATE_DNS      = 1u << 12,
	ACT_MDNS_ANNOUNCE   = 1u << 13,
	ACT_STATE_CHANGED   = 1u << 14
};

/* All IPv4 addresses are stored in host byte order unless named *_be. */
struct netd_iface_cfg {
	char name[NETD_IFNAME_MAX];
	char role[16];		/* active role: "export", "export2", "mgmt", "aux", "off", "tap_passive", "bridge" */
	char config_mode[16];	/* configured mode/role from network.conf */
	enum netd_mode mode;
	int mode_explicit;	/* 1 if *_MODE was explicitly set in network.conf */
	int role_explicit;	/* 1 if *_ROLE (or role keyword in *_MODE) was explicitly set */
	int mtu_explicit;	/* 1 if *_MTU was explicitly set in network.conf */
	int metric_explicit;	/* 1 if *_METRIC was explicitly set in network.conf */
	int bridge_requested;	/* 1 if bridge role/mode was requested */
	int bridge_unsupported; /* 1 if bridge was requested but kernel lacks CONFIG_BRIDGE */
	int is_bridge_master;	/* 1 for synthesized bridge device (br-lan) */
	uint32_t static_ip;
	uint8_t static_prefix;
	uint32_t fallback_mtu;	/* e.g. 9216 for eth1/eth2, 1500 for lan3/lan4 */
	int dhcp_server_enable;	/* *_DHCP=1|0 */
	uint32_t pool_start;	/* host byte order */
	uint32_t pool_end;	/* host byte order */
	uint32_t static_lease_s;/* *_DHCP_LEASE (used in NET_MODE_STATIC) */
	uint32_t metric;	/* deterministic default route metric */
};

struct netd_config {
	enum netd_mode global_mode;
	int export_mtu_force;		/* EXPORT_MTU_FORCE=1 keeps jumbo even on DHCP */
	int fallback_ll_alias;		/* FALLBACK_LL_ALIAS=1 adds 169.254.77.x/16 */
	uint32_t dhcp_timeout_ms;	/* base discovery timeout (default 6000 ms) */
	uint32_t fallback_lease_s;	/* fallback udhcpd lease (default 300 s) */
	int mdns_enable;		/* MDNS_ENABLE=1 */
	int llmnr_enable;		/* LLMNR_ENABLE=1 */
	int netbios_enable;		/* NETBIOS_ENABLE=0 (opt-in) */
	int bridge_supported;		/* 1 if kernel CONFIG_BRIDGE is available */
	int bridge_warning;		/* 1 if bridge was requested on kernel without CONFIG_BRIDGE */
	char hostname[NETD_HOST_MAX];	/* floating base name, default "w1700k" */
	char leader_file[256];		/* default "/run/w1700k-mesh/leader.state" */
	int iface_count;
	struct netd_iface_cfg ifaces[NETD_MAX_IFACES];
};

struct netd_dhcp_msg {
	uint8_t msg_type;		/* 1=DISCOVER 2=OFFER 3=REQUEST 5=ACK 6=NAK 7=RELEASE */
	uint32_t xid;
	uint32_t yiaddr;		/* offered/leased IP (host order) */
	uint32_t siaddr;
	uint32_t server_id;		/* Option 54 (host order) */
	uint32_t subnet_mask;		/* Option 1 (host order) */
	uint32_t router;		/* Option 3 (host order, 0 if absent) */
	uint32_t dns[NETD_MAX_DNS];	/* Option 6 (host order) */
	int dns_count;
	uint32_t lease_s;		/* Option 51 */
	uint32_t t1_s;			/* Option 58 */
	uint32_t t2_s;			/* Option 59 */
	uint16_t mtu;			/* Option 26 (0 if absent) */
	uint8_t src_mac[6];		/* Ethernet source MAC */
	uint8_t chaddr[6];		/* BOOTP chaddr (client hardware address) */
	int has_chaddr;
	int is_w1700k_fallback;		/* Option 60 starts with "w1700k-fallback" */
	int has_peer_mac;		/* Parsed MAC from Option 60 "w1700k-fallback:<mac>" */
	uint8_t peer_mac[6];
};

struct netd_iface {
	struct netd_iface_cfg cfg;
	int ifindex;
	uint8_t mac[6];
	int have_mac;
	int exists;			/* 1 if kernel netdev currently exists */
	int carrier;			/* 1 if IFF_LOWER_UP */
	int speed_mbps;			/* from sysfs /sys/class/net/<if>/speed (-1 if unknown) */

	enum netd_state state;
	uint64_t state_enter_ms;
	uint32_t mac_jitter_ms;		/* 0..2500 ms deterministic FNV-1a(mac) */

	/* Active IP configuration */
	uint32_t ip;			/* 0 if unconfigured */
	uint8_t prefix;
	uint32_t gateway;		/* 0 if none */
	uint32_t mtu;
	uint32_t dns[NETD_MAX_DNS];
	int dns_count;

	/* Effective fallback subnet (may shift if DHCP on another iface overlaps) */
	uint32_t eff_fallback_ip;
	uint8_t eff_fallback_prefix;
	uint32_t eff_pool_start;
	uint32_t eff_pool_end;
	int subnet_shifted;

	/* DHCP client transaction state */
	uint32_t xid;
	int discover_sent;
	uint64_t next_discover_ms;
	uint64_t probe_deadline_ms;
	int have_offer;
	struct netd_dhcp_msg best_offer;
	uint64_t offer_wait_deadline_ms;
	int requesting;
	uint64_t request_deadline_ms;
	int request_retries;

	/* Active DHCP lease timers */
	uint32_t server_id;
	uint32_t lease_s;
	uint64_t lease_start_ms;
	uint64_t t1_ms;
	uint64_t t2_ms;
	uint64_t expire_ms;
	int renewing;
	int rebinding;
	uint64_t next_renew_ms;

	/* RFC 5227 ARP guard state */
	int arp_probes_sent;
	uint64_t next_arp_ms;

	/* Rogue-DHCP sentinel backoff */
	uint32_t sentinel_backoff_ms;
	uint64_t next_sentinel_ms;
	uint32_t sentinel_xid;

	/* Runtime OS handles (unused in pure unit tests) */
	int raw_dhcp_fd;
	int raw_arp_fd;
	pid_t udhcpd_pid;
	uint64_t udhcpd_last_try_ms;
	int lease_count;
};

struct netd_event {
	enum netd_event_type type;
	uint64_t now_ms;
	const struct netd_dhcp_msg *dhcp;
	uint8_t peer_mac[6];
	int peer_is_fallback;
};

/* Floating cluster-leader state for mDNS/LLMNR (§9.6, T3-01 interface). */
struct netd_leader_state {
	int mesh_active;		/* 1 if leader.state file exists */
	int is_leader;			/* 1 if standalone OR (role==leader && lease_valid) */
	uint64_t epoch;
	char alias[NETD_HOST_MAX];	/* floating hostname base, e.g. "w1700k" */
	int conflict_suffix;		/* 0 -> "w1700k", 2 -> "w1700k-2" */
};

struct netd_mdns_ctx {
	char perm_host[NETD_HOST_MAX];	/* e.g. "w1700k-a1b2" (last 4 hex of eth1 MAC) */
	struct netd_leader_state leader;
	int announce_remaining;		/* 3 -> 0 gratuitous Cache-Flush burst */
	uint64_t next_announce_ms;
	int goodbye_remaining;		/* 2 -> 0 Goodbye TTL=0 burst */
	uint64_t next_goodbye_ms;
	uint16_t http_port;
	uint16_t ssh_port;
};

/* ---- conf.c ---- */
void netd_config_defaults(struct netd_config *cfg);
int netd_parse_ipv4(const char *s, uint32_t *out);
int netd_parse_cidr(const char *s, uint32_t *ip_out, uint8_t *prefix_out);
void netd_format_ipv4(uint32_t ip, char *buf, size_t cap);
uint32_t netd_prefix_to_mask(uint8_t prefix);
uint8_t netd_mask_to_prefix(uint32_t mask);
int netd_config_load(struct netd_config *cfg, const char *path);
int netd_config_load_str(struct netd_config *cfg, const char *text);
void netd_apply_bridge_support(struct netd_config *cfg, int bridge_supported);
const char *netd_mode_name(enum netd_mode m);
const char *netd_state_name(enum netd_state s);
int netd_subnets_overlap(uint32_t ip1, uint8_t p1, uint32_t ip2, uint8_t p2);
int netd_format_udhcpd_conf(const struct netd_iface *iface, const char *run_dir,
			    const struct netd_config *cfg, char *out, size_t cap);

/* ---- fsm.c ---- */
uint32_t netd_mac_jitter_ms(const uint8_t mac[6], uint32_t max_ms);
int netd_mac_cmp(const uint8_t a[6], const uint8_t b[6]);
void netd_iface_init(struct netd_iface *iface, const struct netd_iface_cfg *cfg,
		     const uint8_t mac[6], int have_mac);
uint32_t netd_fsm_step(struct netd_iface *iface, const struct netd_config *cfg,
		       const struct netd_event *ev);
uint32_t netd_resolve_subnet_overlaps(struct netd_iface *ifaces, int count);
int netd_build_resolv_conf(const struct netd_iface *ifaces, int count,
			   char *out, size_t cap);
int netd_next_timeout_ms(const struct netd_iface *ifaces, int count, uint64_t now_ms);

/* ---- dhcp_wire.c ---- */
#define DHCP_MSG_DISCOVER 1
#define DHCP_MSG_OFFER    2
#define DHCP_MSG_REQUEST  3
#define DHCP_MSG_DECLINE  4
#define DHCP_MSG_ACK      5
#define DHCP_MSG_NAK      6
#define DHCP_MSG_RELEASE  7

size_t netd_dhcp_build_packet(uint8_t *out, size_t cap,
			      uint8_t msg_type, uint32_t xid,
			      const uint8_t mac[6],
			      uint32_t ciaddr, uint32_t requested_ip,
			      uint32_t server_id, const char *hostname,
			      int wrap_eth_ip_udp);
int netd_dhcp_parse_bootp(const uint8_t *pkt, size_t len,
			  const uint8_t src_mac[6], struct netd_dhcp_msg *out);
int netd_dhcp_parse_eth_frame(const uint8_t *frame, size_t len,
			      struct netd_dhcp_msg *out);
int netd_ipv4_is_valid_host(uint32_t ip, uint8_t prefix);
size_t netd_arp_build_probe(uint8_t *out, size_t cap,
			    const uint8_t src_mac[6], uint32_t target_ip);
size_t netd_arp_build_garp(uint8_t *out, size_t cap,
			   const uint8_t src_mac[6], uint32_t ip);
int netd_arp_is_conflict(const uint8_t *frame, size_t len,
			 const uint8_t own_mac[6], uint32_t target_ip);
int netd_parse_fallback_vendor(const uint8_t *opt, size_t len,
			       uint8_t peer_mac[6], int *has_mac);

/* ---- mdns.c ---- */
void netd_mdns_init(struct netd_mdns_ctx *ctx, const char *base_host,
		    const uint8_t primary_mac[6], int have_mac);
int netd_mdns_parse_leader_str(const char *text, const char *default_alias,
			       struct netd_leader_state *out);
int netd_mdns_load_leader_file(struct netd_mdns_ctx *ctx, const char *path,
			       uint64_t now_ms);
int netd_mdns_apply_leader(struct netd_mdns_ctx *ctx,
			   const struct netd_leader_state *next, uint64_t now_ms);
int netd_mdns_iface_allowed(const struct netd_iface *ic);
size_t netd_mdns_handle_iface_query(struct netd_mdns_ctx *ctx,
				    const struct netd_iface *ic,
				    const uint8_t *pkt, size_t len,
				    int is_llmnr,
				    uint8_t *resp, size_t resp_cap);
size_t netd_mdns_handle_iface_query_ex(struct netd_mdns_ctx *ctx,
				       const struct netd_iface *ic,
				       const uint32_t *local_ips, size_t n_local_ips,
				       const uint8_t *pkt, size_t len,
				       int is_llmnr,
				       uint8_t *resp, size_t resp_cap,
				       int *conflict_changed);
size_t netd_mdns_build_iface_announce(const struct netd_mdns_ctx *ctx,
				      const struct netd_iface *ic,
				      int floating_only, int goodbye,
				      uint8_t *resp, size_t resp_cap);
size_t netd_netbios_handle_iface_query(struct netd_mdns_ctx *ctx,
				       const struct netd_iface *ic,
				       const uint8_t *pkt, size_t len,
				       uint8_t *resp, size_t resp_cap);
size_t netd_mdns_handle_query(struct netd_mdns_ctx *ctx,
			      const uint8_t *pkt, size_t len,
			      uint32_t iface_ip, int is_llmnr,
			      uint8_t *resp, size_t resp_cap);
size_t netd_mdns_build_announce(const struct netd_mdns_ctx *ctx,
				uint32_t iface_ip, int floating_only,
				int goodbye, uint8_t *resp, size_t resp_cap);
size_t netd_netbios_handle_query(const struct netd_mdns_ctx *ctx,
				 const uint8_t *pkt, size_t len,
				 uint32_t iface_ip,
				 uint8_t *resp, size_t resp_cap);
int netd_netbios_encode_name(const char *label, uint8_t out[34]);
int netd_netbios_decode_name(const uint8_t *wire, size_t len, char *out, size_t cap);

/* ---- netlink.c ---- */
int netd_sys_init_kernel(void);
int netd_sys_link_up(const char *ifname, uint32_t mtu);
int netd_sys_link_down(const char *ifname);
int netd_sys_prepare_tap_passive(const char *ifname, uint32_t mtu);
int netd_sys_bridge_supported(void);
int netd_sys_bridge_setup(const char *brname, const char *const *slaves, int nslaves);
int netd_sys_set_mtu(const char *ifname, uint32_t mtu);
int netd_sys_flush_ip(const char *ifname);
int netd_sys_apply_ip(const char *ifname, uint32_t ip, uint8_t prefix,
		      int add_ll_alias, int iface_idx);
int netd_sys_update_default_route(const char *ifname, uint32_t gw, uint32_t metric);
int netd_sys_read_iface_info(const char *ifname, int *ifindex, uint8_t mac[6],
			     int *have_mac, int *carrier, int *speed_mbps);
int netd_sys_open_netlink(void);
int netd_sys_read_netlink(int nl_fd, struct netd_iface *ifaces, int count,
			  uint32_t *changed_mask);
int netd_sys_open_dhcp_raw(int ifindex);
int netd_sys_open_arp_raw(int ifindex);
int netd_sys_send_raw(int fd, int ifindex, const uint8_t *frame, size_t len);
int netd_sys_start_udhcpd(struct netd_iface *iface, const struct netd_config *cfg,
			  const char *run_dir);
void netd_sys_stop_udhcpd(struct netd_iface *iface);
int netd_sys_count_udhcpd_leases(const char *run_dir, const char *ifname);
int netd_sys_write_file_atomic(const char *path, const char *text);
int netd_sys_write_iface_env(const struct netd_iface *iface, const char *run_dir);
int netd_sys_write_state_json(const struct netd_iface *ifaces, int count,
			      const struct netd_mdns_ctx *mdns,
			      const struct netd_config *cfg,
			      const char *run_dir);
int netd_sys_open_multicast_udp(uint16_t port, uint32_t mcast_ip);
int netd_sys_join_multicast(int fd, uint32_t mcast_ip, int ifindex);
int netd_sys_open_udp_bind(uint16_t port);
int netd_sys_recv_pktinfo(int fd, uint8_t *buf, size_t cap,
			  uint32_t *src_ip, uint16_t *src_port, int *ifindex);
int netd_sys_send_udp_if(int fd, int ifindex, uint32_t dst_ip, uint16_t dst_port,
			 const uint8_t *buf, size_t len);

#endif /* W1700K_NETD_H */
