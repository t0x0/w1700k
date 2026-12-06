/* SPDX-License-Identifier: MIT */
/*
 * All-interfaces sysfs & IPv4 network inventory for w1700k-hubd (HUB-NIC-01).
 *
 * Scans net_dir (default /sys/class/net) for all non-loopback network interfaces
 * without reading MAC addresses (zero private data), orders them deterministically
 * (eth1, eth2, lan3, lan4, other external NICs alphabetically, then internal DSA
 * master eth0), and reads IPv4 addresses via getifaddrs() only on real sysfs.
 */
#ifndef W1700K_HUB_NET_INFO_H
#define W1700K_HUB_NET_INFO_H

#include <stddef.h>

#define NET_INFO_MAX_IFACES 16

struct net_iface_info {
	char name[32];
	char state[32];      /* operstate: up, down, dormant, unknown, ... */
	int carrier;         /* 0, 1, or -1 if unreadable */
	int speed_mbps;      /* >0 if known up, 0 if down, -1 if unknown (JSON null) */
	char duplex[16];     /* "full", "half", or "" (JSON null) */
	int mtu;             /* >0 */
	char ipv4[32];       /* dotted-quad IPv4 or "" (JSON null) */
	char role[16];       /* "export", "export2", "mgmt", "aux", "off", "tap_passive", "bridge", "dsa", or "" */
	char config_mode[16];/* configured mode/role from w1700k-netd state.json or "" (JSON null) */
	int internal;        /* 1 for DSA CPU master eth0, 0 for external ports */
};

struct net_inventory {
	struct net_iface_info ifaces[NET_INFO_MAX_IFACES];
	int count;
	int eth1_mbps;       /* -1 if absent/unknown, 0 if down, >0 if up */
	int eth1_mtu;        /* 0 if absent, >0 if present */
};

/* Populate inventory from net_dir (NULL or "" defaults to "/sys/class/net").
 * Returns number of interfaces collected (0..NET_INFO_MAX_IFACES). */
int net_info_collect(const char *net_dir, struct net_inventory *out);

/* Overlay active role and config_mode from w1700k-netd state.json onto inv.
 * Never overrides internal DSA eth0 role or exposes MAC addresses. */
void net_info_overlay_netd(struct net_inventory *inv, const char *net_state_json);

#endif
