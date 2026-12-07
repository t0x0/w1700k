// SPDX-License-Identifier: MIT
/*
 * w1700k-netd — Single-thread poll() network supervisor for W1700K / W1700K2 / XR1710G.
 *
 * Manages all Ethernet interfaces (eth1, eth2, lan3, lan4; eth0 stays UP with no IP):
 *   - DHCP-client-first (NET_MODE=auto) with ARP-guarded static + udhcpd fallback
 *   - Legacy static mode (NET_MODE=static) preserving exact 10.77.0.1 / 192.168.1.1 behavior
 *   - MTU 1500 safe default on DHCP LANs, jumbo EXPORT_MTU (9216) on direct fallback/static
 *   - Two-layer Rogue-DHCP Sentinel (passive BPF + active backoff probe + Option 60 tie-breaker)
 *   - Dynamic multi-interface subnet-overlap guard & metric-ordered /run/resolv.conf
 *   - Built-in RFC 6762 mDNS + DNS-SD, RFC 4795 LLMNR, and opt-in RFC 1002 NetBIOS-NS
 *     with floating leader hook (/run/w1700k-mesh/leader.state) for T3-01 clusters.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "netd.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MDNS_MCAST_IP  0xe00000fbu /* 224.0.0.251 */
#define LLMNR_MCAST_IP 0xe00000fcu /* 224.0.0.252 */

static volatile sig_atomic_t stopping;

static void on_signal(int sig)
{
	(void)sig;
	stopping = 1;
}

static uint64_t now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000ull + (uint64_t)t.tv_nsec / 1000000ull;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-netd: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

struct netd_daemon {
	struct netd_config cfg;
	struct netd_iface ifaces[NETD_MAX_IFACES];
	int iface_count;
	struct netd_mdns_ctx mdns;
	const char *conf_path;
	const char *run_dir;
	const char *resolv_path;
	int nl_fd;
	int mdns_fd;
	int llmnr_fd;
	int netbios_fd;
	int leader_seen;
	ino_t leader_ino;
	time_t leader_mtime;
	long leader_nsec;
	off_t leader_size;
	uint64_t last_leader_poll_ms;
	uint64_t last_state_write_ms;
	int state_dirty;
};

static void broadcast_mdns(struct netd_daemon *d, int floating_only, int goodbye)
{
	if (!d->cfg.mdns_enable || d->mdns_fd < 0)
		return;
	uint8_t pkt[512];

	for (int i = 0; i < d->iface_count; i++) {
		const struct netd_iface *ic = &d->ifaces[i];
		size_t n = netd_mdns_build_iface_announce(&d->mdns, ic, floating_only,
							  goodbye, pkt, sizeof(pkt));

		if (n > 0)
			netd_sys_send_udp_if(d->mdns_fd, ic->ifindex,
					     MDNS_MCAST_IP, NETD_MDNS_PORT, pkt, n);
	}
}

static void join_multicast_iface(struct netd_daemon *d, const struct netd_iface *ic)
{
	if (!ic || ic->ifindex <= 0 || ic->cfg.mode == NET_MODE_OFF ||
	    ic->cfg.mode == NET_MODE_TAP_PASSIVE || ic->cfg.mode == NET_MODE_BRIDGE)
		return;
	if (d->mdns_fd >= 0)
		netd_sys_join_multicast(d->mdns_fd, MDNS_MCAST_IP, ic->ifindex);
	if (d->llmnr_fd >= 0)
		netd_sys_join_multicast(d->llmnr_fd, LLMNR_MCAST_IP, ic->ifindex);
}

static void send_dhcp_frame(struct netd_daemon *d, struct netd_iface *ic,
			    uint8_t msg_type, uint32_t xid,
			    uint32_t ciaddr, uint32_t req_ip, uint32_t srv_id)
{
	if (ic->raw_dhcp_fd < 0 || ic->ifindex <= 0)
		return;
	uint8_t frame[600];
	size_t n = netd_dhcp_build_packet(frame, sizeof(frame), msg_type, xid,
					  ic->mac, ciaddr, req_ip, srv_id,
					  d->mdns.perm_host, 1);

	if (n > 0)
		netd_sys_send_raw(ic->raw_dhcp_fd, ic->ifindex, frame, n);
}

static void execute_actions(struct netd_daemon *d, int idx, uint32_t acts, uint64_t now)
{
	struct netd_iface *ic = &d->ifaces[idx];

	if (acts == ACT_NONE)
		return;

	if (acts & ACT_STOP_UDHCPD)
		netd_sys_stop_udhcpd(ic);

	if (acts & ACT_FLUSH_IP)
		netd_sys_flush_ip(ic->cfg.name);

	if (acts & ACT_SET_MTU)
		netd_sys_set_mtu(ic->cfg.name, ic->mtu);

	if (acts & ACT_APPLY_IP) {
		int rc = netd_sys_apply_ip(ic->cfg.name, ic->ip, ic->prefix,
					   d->cfg.fallback_ll_alias &&
					   (ic->state == NET_FALLBACK_SERVER || ic->state == NET_DHCP_LEASED),
					   idx);

		if (rc != 0) {
			say("%s: failed to apply IP (state=%s)",
			    ic->cfg.name, netd_state_name(ic->state));
			if (ic->state == NET_DHCP_LEASED) {
				struct netd_event eev = { .type = EV_DHCP_EXPIRE, .now_ms = now };
				uint32_t eacts = netd_fsm_step(ic, &d->cfg, &eev);

				execute_actions(d, idx, eacts, now);
				return;
			}
		} else {
			join_multicast_iface(d, ic);
		}
	}

	if (acts & ACT_START_UDHCPD) {
		ic->udhcpd_last_try_ms = now;
		if (netd_sys_start_udhcpd(ic, &d->cfg, d->run_dir) != 0)
			say("%s: failed to start udhcpd", ic->cfg.name);
	}

	if (acts & ACT_UPDATE_ROUTES)
		netd_sys_update_default_route(ic->cfg.name, ic->gateway, ic->cfg.metric);

	if (acts & ACT_UPDATE_DNS) {
		char resolv[512];

		if (netd_build_resolv_conf(d->ifaces, d->iface_count, resolv, sizeof(resolv)) >= 0)
			netd_sys_write_file_atomic(d->resolv_path, resolv);
	}

	if (acts & ACT_SEND_DISCOVER)
		send_dhcp_frame(d, ic, DHCP_MSG_DISCOVER, ic->xid, 0, 0, 0);

	if (acts & ACT_SEND_REQUEST) {
		if (ic->state == NET_DHCP_LEASED) {
			/* Renew / rebind */
			send_dhcp_frame(d, ic, DHCP_MSG_REQUEST, ic->xid, ic->ip, 0, 0);
		} else {
			/* Selecting */
			uint32_t sid = ic->best_offer.server_id ? ic->best_offer.server_id : ic->best_offer.siaddr;

			send_dhcp_frame(d, ic, DHCP_MSG_REQUEST, ic->xid, 0,
					ic->best_offer.yiaddr, sid);
		}
	}

	if (acts & ACT_SEND_SENTINEL)
		send_dhcp_frame(d, ic, DHCP_MSG_DISCOVER, ic->sentinel_xid, 0, 0, 0);

	if (acts & ACT_SEND_ARP_PROBE) {
		/* Resolve any overlap with active DHCP_LEASED subnets BEFORE probing so
		 * Probe #1..3 all test the final non-overlapping fallback address. */
		if (ic->state == NET_ARP_GUARD)
			netd_resolve_subnet_overlaps(d->ifaces, d->iface_count);
		uint8_t frame[64];
		size_t n = netd_arp_build_probe(frame, sizeof(frame), ic->mac, ic->eff_fallback_ip);

		if (n > 0 && ic->raw_arp_fd >= 0)
			netd_sys_send_raw(ic->raw_arp_fd, ic->ifindex, frame, n);
	}

	if (acts & ACT_SEND_GARP) {
		uint8_t frame[64];
		size_t n = netd_arp_build_garp(frame, sizeof(frame), ic->mac, ic->ip);

		if (n > 0 && ic->raw_arp_fd >= 0)
			netd_sys_send_raw(ic->raw_arp_fd, ic->ifindex, frame, n);
	}

	if (acts & ACT_MDNS_ANNOUNCE) {
		d->mdns.announce_remaining = 3;
		d->mdns.next_announce_ms = now;
	}

	if (acts & (ACT_STATE_CHANGED | ACT_APPLY_IP | ACT_FLUSH_IP | ACT_SET_MTU)) {
		netd_sys_read_iface_info(ic->cfg.name, NULL, NULL, NULL, NULL, &ic->speed_mbps);
		netd_sys_write_iface_env(ic, d->run_dir);
		d->state_dirty = 1;
	}

	/* Check multi-interface subnet overlaps whenever any iface acquires DHCP or enters fallback */
	if (acts & (ACT_APPLY_IP | ACT_STATE_CHANGED)) {
		uint32_t shifted = netd_resolve_subnet_overlaps(d->ifaces, d->iface_count);

		for (int j = 0; j < d->iface_count && j < 32; j++) {
			if (!(shifted & (1u << j)))
				continue;
			if (d->ifaces[j].state == NET_FALLBACK_SERVER) {
				struct netd_event oev = { .type = EV_SUBNET_OVERLAP, .now_ms = now };
				uint32_t oacts = netd_fsm_step(&d->ifaces[j], &d->cfg, &oev);

				execute_actions(d, j, oacts, now);
			}
		}
	}
}

static void handle_raw_dhcp(struct netd_daemon *d, int idx, uint64_t now)
{
	struct netd_iface *ic = &d->ifaces[idx];
	uint8_t buf[1600];

	for (;;) {
		if (ic->raw_dhcp_fd < 0)
			break;
		ssize_t n = recv(ic->raw_dhcp_fd, buf, sizeof(buf), 0);

		if (n < 0) {
			if (errno == ENODEV || errno == ENETDOWN) {
				close(ic->raw_dhcp_fd);
				ic->raw_dhcp_fd = -1;
			}
			break;
		}
		if (n == 0)
			break;
		struct netd_dhcp_msg msg;

		if (netd_dhcp_parse_eth_frame(buf, (size_t)n, &msg) != 0)
			continue;
		/* Ignore our own echoed frames */
		if (ic->have_mac && memcmp(msg.src_mac, ic->mac, 6) == 0)
			continue;

		struct netd_event ev;

		memset(&ev, 0, sizeof(ev));
		ev.now_ms = now;
		ev.dhcp = &msg;

		if (ic->state == NET_FALLBACK_SERVER || ic->state == NET_CONFLICT_STATIC ||
		    ic->state == NET_ARP_GUARD) {
			/* Rogue-DHCP Sentinel: any DHCPOFFER or DHCPACK from another MAC */
			if (msg.msg_type == DHCP_MSG_OFFER || msg.msg_type == DHCP_MSG_ACK) {
				if (msg.is_w1700k_fallback) {
					ev.type = EV_SENTINEL_PEER_FALLBACK;
					ev.peer_is_fallback = 1;
					memcpy(ev.peer_mac,
					       msg.has_peer_mac ? msg.peer_mac : msg.src_mac, 6);
				} else {
					ev.type = EV_SENTINEL_EXTERNAL_DHCP;
				}
				uint32_t acts = netd_fsm_step(ic, &d->cfg, &ev);

				execute_actions(d, idx, acts, now);
			}
			continue;
		}

		if (msg.msg_type == DHCP_MSG_OFFER)
			ev.type = EV_DHCP_OFFER;
		else if (msg.msg_type == DHCP_MSG_ACK)
			ev.type = EV_DHCP_ACK;
		else if (msg.msg_type == DHCP_MSG_NAK)
			ev.type = EV_DHCP_NAK;
		else
			continue;

		uint32_t acts = netd_fsm_step(ic, &d->cfg, &ev);

		execute_actions(d, idx, acts, now);
	}
}

static void handle_raw_arp(struct netd_daemon *d, int idx, uint64_t now)
{
	struct netd_iface *ic = &d->ifaces[idx];
	uint8_t buf[256];

	for (;;) {
		if (ic->raw_arp_fd < 0)
			break;
		ssize_t n = recv(ic->raw_arp_fd, buf, sizeof(buf), 0);

		if (n < 0) {
			if (errno == ENODEV || errno == ENETDOWN) {
				close(ic->raw_arp_fd);
				ic->raw_arp_fd = -1;
			}
			break;
		}
		if (n == 0)
			break;
		if (ic->state == NET_ARP_GUARD &&
		    netd_arp_is_conflict(buf, (size_t)n, ic->mac, ic->eff_fallback_ip)) {
			struct netd_event ev = { .type = EV_ARP_CONFLICT, .now_ms = now };
			uint32_t acts = netd_fsm_step(ic, &d->cfg, &ev);

			execute_actions(d, idx, acts, now);
		}
	}
}

static const struct netd_iface *find_iface_by_index(const struct netd_daemon *d, int ifindex)
{
	if (ifindex <= 0)
		return NULL;
	for (int i = 0; i < d->iface_count; i++) {
		if (d->ifaces[i].ifindex == ifindex)
			return &d->ifaces[i];
	}
	return NULL;
}

static void handle_mdns_socket(struct netd_daemon *d, int fd, int is_llmnr)
{
	uint8_t buf[1500], resp[1500];

	for (;;) {
		uint32_t src_ip = 0;
		uint16_t src_port = 0;
		int ifindex = -1;
		int n = netd_sys_recv_pktinfo(fd, buf, sizeof(buf), &src_ip, &src_port, &ifindex);

		if (n <= 0)
			break;
		const struct netd_iface *ic = find_iface_by_index(d, ifindex);
		uint32_t local_ips[NETD_MAX_IFACES];
		size_t n_local = 0;

		for (int i = 0; i < d->iface_count; i++) {
			if (d->ifaces[i].ip != 0)
				local_ips[n_local++] = d->ifaces[i].ip;
		}
		int conflict_changed = 0;
		size_t rlen = netd_mdns_handle_iface_query_ex(&d->mdns, ic,
							      local_ips, n_local,
							      buf, (size_t)n,
							      is_llmnr, resp, sizeof(resp),
							      &conflict_changed);

		if (conflict_changed)
			d->state_dirty = 1;
		if (rlen == 0)
			continue;
		if (is_llmnr) {
			/* RFC 4795: LLMNR replies unicast to querier */
			netd_sys_send_udp_if(fd, ic->ifindex, src_ip, src_port, resp, rlen);
		} else {
			/* RFC 6762: multicast reply to 224.0.0.251:5353 (or unicast if legacy port != 5353) */
			if (src_port != NETD_MDNS_PORT)
				netd_sys_send_udp_if(fd, ic->ifindex, src_ip, src_port, resp, rlen);
			else
				netd_sys_send_udp_if(fd, ic->ifindex, MDNS_MCAST_IP, NETD_MDNS_PORT, resp, rlen);
		}
	}
}

static void handle_netbios_socket(struct netd_daemon *d)
{
	uint8_t buf[512], resp[128];

	for (;;) {
		uint32_t src_ip = 0;
		uint16_t src_port = 0;
		int ifindex = -1;
		int n = netd_sys_recv_pktinfo(d->netbios_fd, buf, sizeof(buf),
					      &src_ip, &src_port, &ifindex);

		if (n <= 0)
			break;
		const struct netd_iface *ic = find_iface_by_index(d, ifindex);
		size_t rlen = netd_netbios_handle_iface_query(&d->mdns, ic, buf, (size_t)n,
							      resp, sizeof(resp));

		if (rlen > 0)
			netd_sys_send_udp_if(d->netbios_fd, ic->ifindex, src_ip, src_port, resp, rlen);
	}
}

static void poll_leader_state(struct netd_daemon *d, uint64_t now)
{
	if (now < d->last_leader_poll_ms + 250u)
		return;
	d->last_leader_poll_ms = now;

	struct stat st;
	int exists = (stat(d->cfg.leader_file, &st) == 0);

	if (!exists) {
		if (d->leader_seen) {
			d->leader_seen = 0;
			netd_mdns_load_leader_file(&d->mdns, d->cfg.leader_file, now);
			d->state_dirty = 1;
		}
		return;
	}
	if (!d->leader_seen ||
	    st.st_ino != d->leader_ino ||
	    st.st_mtim.tv_sec != d->leader_mtime ||
	    st.st_mtim.tv_nsec != d->leader_nsec ||
	    st.st_size != d->leader_size) {
		d->leader_seen = 1;
		d->leader_ino = st.st_ino;
		d->leader_mtime = st.st_mtim.tv_sec;
		d->leader_nsec = st.st_mtim.tv_nsec;
		d->leader_size = st.st_size;
		netd_mdns_load_leader_file(&d->mdns, d->cfg.leader_file, now);
		d->state_dirty = 1;
	}
}

static void tick_mdns_bursts(struct netd_daemon *d, uint64_t now)
{
	if (d->mdns.goodbye_remaining > 0 && now >= d->mdns.next_goodbye_ms) {
		broadcast_mdns(d, 1, 1);
		d->mdns.goodbye_remaining--;
		d->mdns.next_goodbye_ms = now + 250u;
	}
	if (d->mdns.announce_remaining > 0 && now >= d->mdns.next_announce_ms) {
		broadcast_mdns(d, 0, 0);
		d->mdns.announce_remaining--;
		/* 3x burst spacing: 0 ms, +400 ms, +800 ms (total 1200 ms per §9.6) */
		d->mdns.next_announce_ms = now + (d->mdns.announce_remaining == 2 ? 400u : 800u);
	}
}

static void reap_udhcpd(struct netd_daemon *d, uint64_t now)
{
	int st = 0;
	pid_t pid;

	while ((pid = waitpid(-1, &st, WNOHANG)) > 0) {
		for (int i = 0; i < d->iface_count; i++) {
			if (d->ifaces[i].udhcpd_pid == pid) {
				d->ifaces[i].udhcpd_pid = -1;
				d->state_dirty = 1;
			}
		}
	}
	/* Respawn udhcpd if it died unexpectedly while still serving fallback/static */
	for (int i = 0; i < d->iface_count; i++) {
		struct netd_iface *ic = &d->ifaces[i];

		if (ic->udhcpd_pid <= 0 && ic->cfg.dhcp_server_enable && ic->carrier &&
		    (ic->state == NET_FALLBACK_SERVER || ic->state == NET_STATIC_ONLY) &&
		    now >= ic->state_enter_ms + 5000u &&
		    now >= ic->udhcpd_last_try_ms + 5000u) {
			ic->udhcpd_last_try_ms = now;
			netd_sys_start_udhcpd(ic, &d->cfg, d->run_dir);
			d->state_dirty = 1;
		}
	}
}

static void print_json_escaped(const char *s)
{
	putchar('"');
	if (s) {
		for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
			if (*p == '"' || *p == '\\') {
				putchar('\\');
				putchar((int)*p);
			} else if (*p == '\n') {
				fputs("\\n", stdout);
			} else if (*p == '\r') {
				fputs("\\r", stdout);
			} else if (*p == '\t') {
				fputs("\\t", stdout);
			} else if (*p < 0x20u) {
				printf("\\u%04x", (unsigned)*p);
			} else {
				putchar((int)*p);
			}
		}
	}
	putchar('"');
}

static int dry_run_dump(const struct netd_config *cfg, const char *resolv_path)
{
	printf("{\"mode\":\"%s\",\"dhcp_timeout_ms\":%u,\"fallback_lease_s\":%u,"
	       "\"export_mtu_force\":%s,\"mdns\":%s,\"llmnr\":%s,\"netbios\":%s,"
	       "\"hostname\":",
	       netd_mode_name(cfg->global_mode), cfg->dhcp_timeout_ms, cfg->fallback_lease_s,
	       cfg->export_mtu_force ? "true" : "false",
	       cfg->mdns_enable ? "true" : "false",
	       cfg->llmnr_enable ? "true" : "false",
	       cfg->netbios_enable ? "true" : "false");
	print_json_escaped(cfg->hostname);
	fputs(",\"leader_file\":", stdout);
	print_json_escaped(cfg->leader_file);
	fputs(",\"resolv_path\":", stdout);
	print_json_escaped(resolv_path);
	printf(",\"bridge_supported\":%s,\"warnings\":[%s],\"interfaces\":[",
	       cfg->bridge_supported ? "true" : "false",
	       cfg->bridge_warning ? "\"bridge_unsupported\"" : "");
	for (int i = 0; i < cfg->iface_count; i++) {
		const struct netd_iface_cfg *ic = &cfg->ifaces[i];
		char ip[20], ps[20], pe[20];
		const char *cmode = ic->config_mode[0] ? ic->config_mode : netd_mode_name(ic->mode);

		netd_format_ipv4(ic->static_ip, ip, sizeof(ip));
		netd_format_ipv4(ic->pool_start, ps, sizeof(ps));
		netd_format_ipv4(ic->pool_end, pe, sizeof(pe));
		printf("%s{\"name\":", i > 0 ? "," : "");
		print_json_escaped(ic->name);
		fputs(",\"role\":", stdout);
		print_json_escaped(ic->role);
		printf(",\"mode\":\"%s\",\"config_mode\":", netd_mode_name(ic->mode));
		print_json_escaped(cmode);
		printf(",\"static_cidr\":\"%s/%u\",\"fallback_mtu\":%u,"
		       "\"dhcp_server\":%s,\"pool_start\":\"%s\",\"pool_end\":\"%s\","
		       "\"static_lease_s\":%u,\"metric\":%u%s}",
		       ip, (unsigned)ic->static_prefix, ic->fallback_mtu,
		       ic->dhcp_server_enable ? "true" : "false",
		       ps, pe, ic->static_lease_s, ic->metric,
		       ic->bridge_unsupported ? ",\"warning\":\"bridge_unsupported\"" : "");
	}
	printf("]}\n");
	return 0;
}

static int usage(void)
{
	fprintf(stderr,
		"usage: w1700k-netd [--conf FILE] [--run DIR] [--resolv FILE] "
		"[--leader-file FILE] [--dry-run]\n");
	return 2;
}

int main(int argc, char **argv)
{
	struct netd_daemon d;

	memset(&d, 0, sizeof(d));
	d.conf_path = "/etc/w1700k/network.conf";
	d.run_dir = "/run/w1700k-net";
	d.resolv_path = "/run/resolv.conf";
	d.nl_fd = -1;
	d.mdns_fd = -1;
	d.llmnr_fd = -1;
	d.netbios_fd = -1;
	const char *leader_override = NULL;
	int dry_run = 0;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--conf") && i + 1 < argc) {
			d.conf_path = argv[++i];
		} else if (!strcmp(argv[i], "--run") && i + 1 < argc) {
			d.run_dir = argv[++i];
		} else if (!strcmp(argv[i], "--resolv") && i + 1 < argc) {
			d.resolv_path = argv[++i];
		} else if (!strcmp(argv[i], "--leader-file") && i + 1 < argc) {
			leader_override = argv[++i];
		} else if (!strcmp(argv[i], "--dry-run")) {
			dry_run = 1;
		} else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
			usage();
			return 0;
		} else {
			return usage();
		}
	}

	if (netd_config_load(&d.cfg, d.conf_path) != 0)
		say("using built-in defaults (%s unreadable)", d.conf_path);
	if (leader_override)
		snprintf(d.cfg.leader_file, sizeof(d.cfg.leader_file), "%s", leader_override);

	int br_ok = netd_sys_bridge_supported();

	if (dry_run) {
		netd_apply_bridge_support(&d.cfg, br_ok);
		return dry_run_dump(&d.cfg, d.resolv_path);
	}

	struct sigaction sa = { .sa_handler = on_signal };

	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	netd_sys_init_kernel();

	/* Check and optionally configure L2 bridge (br-lan) cleanly before bring-up.
	 * Anti-brick invariant: never enslave eth1; roll back without touching lan3 on failure. */
	const char *br_slaves[NETD_MAX_IFACES];
	int n_br_slaves = 0;

	for (int i = 1; i < d.cfg.iface_count; i++) {
		if (i == 2)
			continue; /* lan3 added last so it is untouched if br-lan creation fails */
		if (d.cfg.ifaces[i].bridge_requested && n_br_slaves < NETD_MAX_IFACES - 1)
			br_slaves[n_br_slaves++] = d.cfg.ifaces[i].name;
	}
	if (n_br_slaves > 0 && br_ok) {
		if (d.cfg.iface_count > 2 &&
		    d.cfg.ifaces[2].mode != NET_MODE_OFF &&
		    d.cfg.ifaces[2].mode != NET_MODE_TAP_PASSIVE)
			br_slaves[n_br_slaves++] = d.cfg.ifaces[2].name;
		if (netd_sys_bridge_setup("br-lan", br_slaves, n_br_slaves) != 0) {
			say("bridge setup (br-lan) failed; degrading cleanly without affecting eth1/lan3");
			br_ok = 0;
		}
	}
	netd_apply_bridge_support(&d.cfg, br_ok);
	for (int i = 0; i < d.cfg.iface_count; i++) {
		if (d.cfg.ifaces[i].bridge_unsupported)
			say("%s: bridge requested but unavailable (CONFIG_BRIDGE absent); degraded to %s",
			    d.cfg.ifaces[i].name, d.cfg.ifaces[i].role);
	}

	d.nl_fd = netd_sys_open_netlink();
	if (d.cfg.mdns_enable)
		d.mdns_fd = netd_sys_open_multicast_udp(NETD_MDNS_PORT, MDNS_MCAST_IP);
	if (d.cfg.llmnr_enable)
		d.llmnr_fd = netd_sys_open_multicast_udp(NETD_LLMNR_PORT, LLMNR_MCAST_IP);
	if (d.cfg.netbios_enable)
		d.netbios_fd = netd_sys_open_udp_bind(NETD_NETBIOS_PORT);

	uint64_t t0 = now_ms();
	uint8_t primary_mac[6] = { 0 };
	int have_primary_mac = 0;

	d.iface_count = d.cfg.iface_count;
	for (int i = 0; i < d.iface_count; i++) {
		struct netd_iface *ic = &d.ifaces[i];
		uint8_t mac[6] = { 0 };
		int have_mac = 0, ifindex = -1, carrier = 0, speed = -1;

		uint32_t init_mtu = (d.cfg.ifaces[i].mode == NET_MODE_STATIC)
				    ? d.cfg.ifaces[i].fallback_mtu : NETD_DEFAULT_MTU;

		if (d.cfg.ifaces[i].mode == NET_MODE_OFF) {
			/* Strictly admin-down, zero IP, zero DHCP, zero mDNS */
			netd_sys_flush_ip(d.cfg.ifaces[i].name);
			netd_sys_link_down(d.cfg.ifaces[i].name);
		} else if (d.cfg.ifaces[i].mode == NET_MODE_TAP_PASSIVE) {
			/* 100% L2-silent passive tap (T2-21 prep): admin-UP, IFF_NOARP, zero IP/DHCP/mDNS */
			netd_sys_prepare_tap_passive(d.cfg.ifaces[i].name, NETD_DEFAULT_MTU);
		} else if (d.cfg.ifaces[i].mode != NET_MODE_BRIDGE) {
			/* Admin-UP at MTU 1500 so slow PHYs negotiate without eating DHCP timeout */
			netd_sys_link_up(d.cfg.ifaces[i].name, init_mtu);
		}
		int exists = (netd_sys_read_iface_info(d.cfg.ifaces[i].name, &ifindex,
						       mac, &have_mac, &carrier, &speed) == 0);

		netd_iface_init(ic, &d.cfg.ifaces[i], mac, have_mac);
		ic->mtu = init_mtu;
		ic->exists = exists;
		ic->ifindex = ifindex;
		ic->carrier = (ic->cfg.mode == NET_MODE_OFF) ? 0 : carrier;
		ic->speed_mbps = speed;
		if (!have_primary_mac && have_mac && ic->cfg.mode != NET_MODE_OFF) {
			memcpy(primary_mac, mac, 6);
			have_primary_mac = 1;
		}
		if (exists && ic->cfg.mode != NET_MODE_OFF &&
		    ic->cfg.mode != NET_MODE_TAP_PASSIVE &&
		    ic->cfg.mode != NET_MODE_BRIDGE) {
			ic->raw_dhcp_fd = netd_sys_open_dhcp_raw(ifindex);
			ic->raw_arp_fd = netd_sys_open_arp_raw(ifindex);
			join_multicast_iface(&d, ic);
		}
		if (exists && carrier &&
		    ic->cfg.mode != NET_MODE_OFF &&
		    ic->cfg.mode != NET_MODE_TAP_PASSIVE &&
		    ic->cfg.mode != NET_MODE_BRIDGE) {
			struct netd_event ev = { .type = EV_CARRIER_UP, .now_ms = t0 };
			uint32_t acts = netd_fsm_step(ic, &d.cfg, &ev);

			execute_actions(&d, i, acts, t0);
		}
		netd_sys_write_iface_env(ic, d.run_dir);
	}

	netd_mdns_init(&d.mdns, d.cfg.hostname, primary_mac, have_primary_mac);
	netd_mdns_load_leader_file(&d.mdns, d.cfg.leader_file, t0);
	netd_sys_write_state_json(d.ifaces, d.iface_count, &d.mdns, &d.cfg, d.run_dir);
	d.last_state_write_ms = t0;

	while (!stopping) {
		struct pollfd pfds[NETD_MAX_IFACES * 2 + 4];
		int pmap_kind[NETD_MAX_IFACES * 2 + 4]; /* 0=nl, 1=dhcp, 2=arp, 3=mdns, 4=llmnr, 5=nb */
		int pmap_idx[NETD_MAX_IFACES * 2 + 4];
		int nfds = 0;

		if (d.nl_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = d.nl_fd, .events = POLLIN };
			pmap_kind[nfds] = 0;
			pmap_idx[nfds++] = -1;
		}
		for (int i = 0; i < d.iface_count; i++) {
			if (d.ifaces[i].raw_dhcp_fd >= 0) {
				pfds[nfds] = (struct pollfd){ .fd = d.ifaces[i].raw_dhcp_fd, .events = POLLIN };
				pmap_kind[nfds] = 1;
				pmap_idx[nfds++] = i;
			}
			if (d.ifaces[i].raw_arp_fd >= 0) {
				pfds[nfds] = (struct pollfd){ .fd = d.ifaces[i].raw_arp_fd, .events = POLLIN };
				pmap_kind[nfds] = 2;
				pmap_idx[nfds++] = i;
			}
		}
		if (d.mdns_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = d.mdns_fd, .events = POLLIN };
			pmap_kind[nfds] = 3;
			pmap_idx[nfds++] = -1;
		}
		if (d.llmnr_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = d.llmnr_fd, .events = POLLIN };
			pmap_kind[nfds] = 4;
			pmap_idx[nfds++] = -1;
		}
		if (d.netbios_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = d.netbios_fd, .events = POLLIN };
			pmap_kind[nfds] = 5;
			pmap_idx[nfds++] = -1;
		}

		uint64_t now = now_ms();
		int timeout = netd_next_timeout_ms(d.ifaces, d.iface_count, now);

		if (d.mdns.announce_remaining > 0 || d.mdns.goodbye_remaining > 0) {
			if (timeout > 100)
				timeout = 100;
		}
		if (timeout > 250)
			timeout = 250;

		int rc = poll(pfds, (nfds_t)nfds, timeout);

		now = now_ms();
		if (rc > 0) {
			for (int k = 0; k < nfds; k++) {
				int kind = pmap_kind[k];
				int idx = pmap_idx[k];

				if (pfds[k].revents & (POLLERR | POLLHUP | POLLNVAL)) {
					if (kind == 1 && idx >= 0 && d.ifaces[idx].raw_dhcp_fd >= 0) {
						close(d.ifaces[idx].raw_dhcp_fd);
						d.ifaces[idx].raw_dhcp_fd = -1;
						continue;
					}
					if (kind == 2 && idx >= 0 && d.ifaces[idx].raw_arp_fd >= 0) {
						close(d.ifaces[idx].raw_arp_fd);
						d.ifaces[idx].raw_arp_fd = -1;
						continue;
					}
				}
				if (!(pfds[k].revents & POLLIN))
					continue;

				if (kind == 0) {
					uint32_t changed = 0;

					netd_sys_read_netlink(d.nl_fd, d.ifaces, d.iface_count, &changed);
					for (int i = 0; i < d.iface_count && i < 32; i++) {
						if (!(changed & (1u << i)))
							continue;
						struct netd_iface *ic = &d.ifaces[i];

						if (!ic->exists) {
							if (ic->raw_dhcp_fd >= 0) {
								close(ic->raw_dhcp_fd);
								ic->raw_dhcp_fd = -1;
							}
							if (ic->raw_arp_fd >= 0) {
								close(ic->raw_arp_fd);
								ic->raw_arp_fd = -1;
							}
							ic->have_mac = 0;
						} else {
							if (!ic->have_mac) {
								int dummy_idx = ic->ifindex, dummy_car = ic->carrier;

								netd_sys_read_iface_info(ic->cfg.name, &dummy_idx,
											 ic->mac, &ic->have_mac,
											 &dummy_car, &ic->speed_mbps);
								if (ic->have_mac)
									ic->mac_jitter_ms = netd_mac_jitter_ms(ic->mac, NETD_DHCP_JITTER_MAX_MS);
							}
							if (ic->ifindex > 0 &&
							    ic->cfg.mode != NET_MODE_OFF &&
							    ic->cfg.mode != NET_MODE_TAP_PASSIVE &&
							    ic->cfg.mode != NET_MODE_BRIDGE) {
								int opened = 0;

								if (ic->raw_dhcp_fd < 0) {
									ic->raw_dhcp_fd = netd_sys_open_dhcp_raw(ic->ifindex);
									opened = 1;
								}
								if (ic->raw_arp_fd < 0) {
									ic->raw_arp_fd = netd_sys_open_arp_raw(ic->ifindex);
									opened = 1;
								}
								if (opened)
									join_multicast_iface(&d, ic);
							}
						}
						if (ic->cfg.mode == NET_MODE_TAP_PASSIVE ||
						    ic->cfg.mode == NET_MODE_BRIDGE ||
						    ic->cfg.mode == NET_MODE_OFF) {
							netd_sys_read_iface_info(ic->cfg.name, NULL, NULL, NULL,
										 NULL, &ic->speed_mbps);
							netd_sys_write_iface_env(ic, d.run_dir);
							d.state_dirty = 1;
							continue;
						}
						struct netd_event ev = {
							.type = ic->carrier ? EV_CARRIER_UP : EV_CARRIER_DOWN,
							.now_ms = now,
						};
						uint32_t acts = netd_fsm_step(ic, &d.cfg, &ev);

						execute_actions(&d, i, acts, now);
					}
				} else if (kind == 1) {
					handle_raw_dhcp(&d, idx, now);
				} else if (kind == 2) {
					handle_raw_arp(&d, idx, now);
				} else if (kind == 3) {
					handle_mdns_socket(&d, d.mdns_fd, 0);
				} else if (kind == 4) {
					handle_mdns_socket(&d, d.llmnr_fd, 1);
				} else if (kind == 5) {
					handle_netbios_socket(&d);
				}
			}
		}

		reap_udhcpd(&d, now);

		/* Advance all interface timers */
		for (int i = 0; i < d.iface_count; i++) {
			struct netd_event tev = { .type = EV_TICK, .now_ms = now };
			uint32_t acts = netd_fsm_step(&d.ifaces[i], &d.cfg, &tev);

			execute_actions(&d, i, acts, now);
		}

		poll_leader_state(&d, now);
		tick_mdns_bursts(&d, now);

		if (d.state_dirty || now >= d.last_state_write_ms + 5000u) {
			netd_sys_write_state_json(d.ifaces, d.iface_count, &d.mdns, &d.cfg, d.run_dir);
			d.last_state_write_ms = now;
			d.state_dirty = 0;
		}
	}

	/* Graceful shutdown: send mDNS Goodbye and stop all managed udhcpd children */
	broadcast_mdns(&d, 0, 1);
	for (int i = 0; i < d.iface_count; i++) {
		netd_sys_stop_udhcpd(&d.ifaces[i]);
		if (d.ifaces[i].raw_dhcp_fd >= 0)
			close(d.ifaces[i].raw_dhcp_fd);
		if (d.ifaces[i].raw_arp_fd >= 0)
			close(d.ifaces[i].raw_arp_fd);
	}
	if (d.nl_fd >= 0)
		close(d.nl_fd);
	if (d.mdns_fd >= 0)
		close(d.mdns_fd);
	if (d.llmnr_fd >= 0)
		close(d.llmnr_fd);
	if (d.netbios_fd >= 0)
		close(d.netbios_fd);
	return 0;
}
