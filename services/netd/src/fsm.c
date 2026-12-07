// SPDX-License-Identifier: MIT
/*
 * Pure, deterministic per-interface DHCP-client-first + fallback state machine,
 * multi-interface subnet-overlap guard, and metric-ordered DNS resolver builder.
 */
#include "netd.h"

#include <stdio.h>
#include <string.h>

/* Deterministic FNV-1a 32-bit hash of 6-byte MAC -> [0, max_ms]. */
uint32_t netd_mac_jitter_ms(const uint8_t mac[6], uint32_t max_ms)
{
	if (max_ms == 0)
		return 0;
	uint32_t h = 2166136261u;

	for (int i = 0; i < 6; i++) {
		h ^= (uint32_t)mac[i];
		h *= 16777619u;
	}
	return h % (max_ms + 1u);
}

int netd_mac_cmp(const uint8_t a[6], const uint8_t b[6])
{
	return memcmp(a, b, 6);
}

static uint32_t next_xid(struct netd_iface *iface, uint64_t now_ms)
{
	uint32_t h = iface->xid ^ 0x57313730u;

	h ^= (uint32_t)(now_ms & 0xffffffffu);
	for (int i = 0; i < 6; i++) {
		h ^= (uint32_t)iface->mac[i] << ((i & 3) * 8);
		h *= 16777619u;
	}
	if (h == 0)
		h = 0x17000001u;
	iface->xid = h;
	return h;
}

static uint32_t jittered_sentinel_ms(const struct netd_iface *iface, uint32_t base_ms)
{
	/* Deterministic +/-20% jitter using mac_jitter_ms */
	uint32_t span = (base_ms * 2u) / 5u; /* 40% total width */
	uint32_t off = span ? (iface->mac_jitter_ms % (span + 1u)) : 0u;

	return (base_ms - span / 2u) + off;
}

static void reset_effective_fallback(struct netd_iface *iface)
{
	iface->eff_fallback_ip = iface->cfg.static_ip;
	iface->eff_fallback_prefix = iface->cfg.static_prefix;
	iface->eff_pool_start = iface->cfg.pool_start;
	iface->eff_pool_end = iface->cfg.pool_end;
	iface->subnet_shifted = 0;
}

void netd_iface_init(struct netd_iface *iface, const struct netd_iface_cfg *cfg,
		     const uint8_t mac[6], int have_mac)
{
	memset(iface, 0, sizeof(*iface));
	iface->cfg = *cfg;
	iface->ifindex = -1;
	iface->speed_mbps = -1;
	iface->raw_dhcp_fd = -1;
	iface->raw_arp_fd = -1;
	iface->udhcpd_pid = -1;
	iface->mtu = NETD_DEFAULT_MTU;
	if (cfg->mode == NET_MODE_OFF)
		iface->state = NET_OFF;
	else if (cfg->mode == NET_MODE_TAP_PASSIVE)
		iface->state = NET_TAP_PASSIVE;
	else if (cfg->mode == NET_MODE_BRIDGE)
		iface->state = NET_BRIDGE_SLAVE;
	else
		iface->state = NET_DOWN_NO_CARRIER;
	if (have_mac && mac) {
		memcpy(iface->mac, mac, 6);
		iface->have_mac = 1;
	}
	iface->mac_jitter_ms = netd_mac_jitter_ms(iface->mac, NETD_DHCP_JITTER_MAX_MS);
	reset_effective_fallback(iface);
}

static uint32_t enter_probing(struct netd_iface *iface, const struct netd_config *cfg, uint64_t now_ms)
{
	uint32_t acts = ACT_STATE_CHANGED | ACT_SEND_DISCOVER;

	if (iface->mtu != NETD_DEFAULT_MTU && !cfg->export_mtu_force) {
		iface->mtu = NETD_DEFAULT_MTU;
		acts |= ACT_SET_MTU;
	}
	reset_effective_fallback(iface);
	iface->state = NET_PROBING_DHCP;
	iface->state_enter_ms = now_ms;
	next_xid(iface, now_ms);
	iface->discover_sent = 1;
	iface->next_discover_ms = now_ms + 1500u;
	iface->probe_deadline_ms = now_ms + cfg->dhcp_timeout_ms + iface->mac_jitter_ms;
	iface->have_offer = 0;
	iface->requesting = 0;
	iface->request_retries = 0;
	iface->renewing = 0;
	iface->rebinding = 0;
	return acts;
}

static uint32_t enter_down(struct netd_iface *iface, uint64_t now_ms)
{
	uint32_t acts = ACT_STATE_CHANGED;

	if (iface->state == NET_FALLBACK_SERVER || iface->state == NET_STATIC_ONLY)
		acts |= ACT_STOP_UDHCPD;
	if (iface->ip != 0) {
		iface->ip = 0;
		iface->prefix = 0;
		iface->gateway = 0;
		iface->dns_count = 0;
		acts |= ACT_FLUSH_IP | ACT_UPDATE_ROUTES | ACT_UPDATE_DNS;
	}
	iface->carrier = 0;
	iface->state = NET_DOWN_NO_CARRIER;
	iface->state_enter_ms = now_ms;
	reset_effective_fallback(iface);
	iface->have_offer = 0;
	iface->requesting = 0;
	iface->renewing = 0;
	iface->rebinding = 0;
	iface->lease_count = 0;
	return acts;
}

static uint32_t enter_fallback_server(struct netd_iface *iface, uint64_t now_ms)
{
	uint32_t acts = ACT_STATE_CHANGED | ACT_APPLY_IP | ACT_SEND_GARP | ACT_MDNS_ANNOUNCE;

	iface->state = NET_FALLBACK_SERVER;
	iface->state_enter_ms = now_ms;
	iface->ip = iface->eff_fallback_ip;
	iface->prefix = iface->eff_fallback_prefix;
	iface->gateway = 0;
	iface->dns_count = 0;
	if (iface->mtu != iface->cfg.fallback_mtu) {
		iface->mtu = iface->cfg.fallback_mtu;
		acts |= ACT_SET_MTU;
	}
	if (iface->cfg.dhcp_server_enable)
		acts |= ACT_START_UDHCPD;
	iface->sentinel_backoff_ms = NETD_SENTINEL_MIN_MS;
	iface->next_sentinel_ms = now_ms + jittered_sentinel_ms(iface, iface->sentinel_backoff_ms);
	return acts;
}

static uint32_t enter_static_only(struct netd_iface *iface, uint64_t now_ms)
{
	uint32_t acts = ACT_STATE_CHANGED | ACT_APPLY_IP | ACT_SEND_GARP | ACT_MDNS_ANNOUNCE;

	reset_effective_fallback(iface);
	iface->state = NET_STATIC_ONLY;
	iface->state_enter_ms = now_ms;
	iface->ip = iface->cfg.static_ip;
	iface->prefix = iface->cfg.static_prefix;
	iface->gateway = 0;
	iface->dns_count = 0;
	if (iface->mtu != iface->cfg.fallback_mtu) {
		iface->mtu = iface->cfg.fallback_mtu;
		acts |= ACT_SET_MTU;
	}
	if (iface->cfg.dhcp_server_enable)
		acts |= ACT_START_UDHCPD;
	return acts;
}

static uint32_t enter_conflict_static(struct netd_iface *iface, uint64_t now_ms)
{
	uint32_t acts = ACT_STATE_CHANGED | ACT_STOP_UDHCPD | ACT_APPLY_IP | ACT_MDNS_ANNOUNCE;
	uint32_t alt_ip;
	uint8_t alt_prefix;

	/* Prefer non-colliding .253 in the same /24 if target wasn't .253; else RFC 3927 link-local. */
	if (iface->eff_fallback_prefix == 24 && (iface->eff_fallback_ip & 0xffu) != 253u) {
		alt_ip = (iface->eff_fallback_ip & 0xffffff00u) | 253u;
		alt_prefix = 24;
	} else {
		uint32_t host = 10u + ((uint32_t)iface->mac[5] % 200u);

		alt_ip = 0xa9fe4d00u | host; /* 169.254.77.<host>/16 */
		alt_prefix = 16;
	}

	iface->state = NET_CONFLICT_STATIC;
	iface->state_enter_ms = now_ms;
	iface->ip = alt_ip;
	iface->prefix = alt_prefix;
	iface->gateway = 0;
	iface->dns_count = 0;
	if (iface->mtu != NETD_DEFAULT_MTU) {
		iface->mtu = NETD_DEFAULT_MTU;
		acts |= ACT_SET_MTU;
	}
	iface->sentinel_backoff_ms = NETD_CONFLICT_RETRY_MS;
	iface->next_sentinel_ms = now_ms + NETD_SENTINEL_MIN_MS;
	return acts;
}

static int dhcp_matches_iface(const struct netd_iface *iface, const struct netd_dhcp_msg *m)
{
	if (!iface || !m)
		return 0;
	if (m->xid != iface->xid)
		return 0;
	if (iface->have_mac && m->has_chaddr && memcmp(m->chaddr, iface->mac, 6) != 0)
		return 0;
	return 1;
}

static int dhcp_valid_yiaddr(const struct netd_dhcp_msg *m)
{
	if (!m)
		return 0;
	uint8_t prefix = m->subnet_mask ? netd_mask_to_prefix(m->subnet_mask) : 24u;

	return netd_ipv4_is_valid_host(m->yiaddr, prefix);
}

static uint32_t apply_dhcp_lease(struct netd_iface *iface, const struct netd_config *cfg,
				 const struct netd_dhcp_msg *msg, uint64_t now_ms)
{
	uint32_t acts = ACT_STOP_UDHCPD | ACT_UPDATE_ROUTES | ACT_UPDATE_DNS;
	uint8_t new_prefix = msg->subnet_mask ? netd_mask_to_prefix(msg->subnet_mask) : 24;
	uint32_t new_mtu;

	if (cfg->export_mtu_force)
		new_mtu = iface->cfg.fallback_mtu;
	else if (msg->mtu >= 576 && msg->mtu <= 9216)
		new_mtu = msg->mtu;
	else
		new_mtu = NETD_DEFAULT_MTU;

	int ip_changed = (iface->ip != msg->yiaddr || iface->prefix != new_prefix);

	if (iface->mtu != new_mtu) {
		iface->mtu = new_mtu;
		acts |= ACT_SET_MTU;
	}
	if (ip_changed || iface->state != NET_DHCP_LEASED) {
		iface->ip = msg->yiaddr;
		iface->prefix = new_prefix;
		acts |= ACT_APPLY_IP | ACT_MDNS_ANNOUNCE;
	}

	iface->gateway = msg->router;
	iface->dns_count = msg->dns_count > NETD_MAX_DNS ? NETD_MAX_DNS : msg->dns_count;
	for (int i = 0; i < iface->dns_count; i++)
		iface->dns[i] = msg->dns[i];

	iface->server_id = msg->server_id ? msg->server_id : msg->siaddr;
	uint32_t lease = msg->lease_s ? msg->lease_s : 3600u;

	if (lease < 60u)
		lease = 60u;
	if (lease > 604800u)
		lease = 604800u;
	iface->lease_s = lease;
	iface->lease_start_ms = now_ms;

	uint32_t t1 = (msg->t1_s > 0 && msg->t1_s < lease) ? msg->t1_s : (lease / 2u);
	uint32_t t2 = (msg->t2_s > t1 && msg->t2_s < lease) ? msg->t2_s : ((lease * 7u) / 8u);

	iface->t1_ms = now_ms + (uint64_t)t1 * 1000ull;
	iface->t2_ms = now_ms + (uint64_t)t2 * 1000ull;
	iface->expire_ms = now_ms + (uint64_t)lease * 1000ull;
	iface->renewing = 0;
	iface->rebinding = 0;
	iface->requesting = 0;
	iface->have_offer = 0;

	if (iface->state != NET_DHCP_LEASED) {
		iface->state = NET_DHCP_LEASED;
		iface->state_enter_ms = now_ms;
		acts |= ACT_STATE_CHANGED;
	}
	return acts;
}

uint32_t netd_fsm_step(struct netd_iface *iface, const struct netd_config *cfg,
		       const struct netd_event *ev)
{
	if (!iface || !cfg || !ev)
		return ACT_NONE;
	if (iface->cfg.mode == NET_MODE_OFF ||
	    iface->cfg.mode == NET_MODE_TAP_PASSIVE ||
	    iface->cfg.mode == NET_MODE_BRIDGE)
		return ACT_NONE;

	uint64_t now = ev->now_ms;

	/* Universal carrier-loss handling: kill udhcpd and flush IP immediately. */
	if (ev->type == EV_CARRIER_DOWN) {
		if (iface->state == NET_DOWN_NO_CARRIER)
			return ACT_NONE;
		return enter_down(iface, now);
	}

	switch (iface->state) {
	case NET_DOWN_NO_CARRIER:
		if (ev->type == EV_CARRIER_UP) {
			iface->carrier = 1;
			iface->state = NET_DEBOUNCE;
			iface->state_enter_ms = now;
			return ACT_STATE_CHANGED;
		}
		return ACT_NONE;

	case NET_DEBOUNCE:
		if (ev->type == EV_TICK && now >= iface->state_enter_ms + NETD_DEBOUNCE_MS) {
			if (iface->cfg.mode == NET_MODE_STATIC)
				return enter_static_only(iface, now);
			return enter_probing(iface, cfg, now);
		}
		return ACT_NONE;

	case NET_PROBING_DHCP:
		if (ev->type == EV_DHCP_OFFER && ev->dhcp) {
			const struct netd_dhcp_msg *m = ev->dhcp;

			if (!dhcp_matches_iface(iface, m) || !dhcp_valid_yiaddr(m))
				return ACT_NONE;
			if (!m->is_w1700k_fallback) {
				/* Real router ALWAYS wins immediately! */
				iface->best_offer = *m;
				iface->have_offer = 1;
				iface->requesting = 1;
				iface->request_retries = 0;
				iface->request_deadline_ms = now + 1000u;
				return ACT_SEND_REQUEST;
			}
			/* W1700K fallback offer: prefer lowest peer MAC; wait brief grace window for real router */
			if (!iface->have_offer ||
			    (iface->best_offer.is_w1700k_fallback &&
			     m->has_peer_mac && iface->best_offer.has_peer_mac &&
			     netd_mac_cmp(m->peer_mac, iface->best_offer.peer_mac) < 0)) {
				iface->best_offer = *m;
				iface->have_offer = 1;
				iface->offer_wait_deadline_ms = now + 500u;
			}
			return ACT_NONE;
		}
		if (ev->type == EV_DHCP_ACK && ev->dhcp && iface->requesting) {
			if (!dhcp_matches_iface(iface, ev->dhcp) || !dhcp_valid_yiaddr(ev->dhcp))
				return ACT_NONE;
			return apply_dhcp_lease(iface, cfg, ev->dhcp, now);
		}
		if (ev->type == EV_DHCP_NAK && ev->dhcp) {
			if (!dhcp_matches_iface(iface, ev->dhcp))
				return ACT_NONE;
			return enter_probing(iface, cfg, now);
		}
		if (ev->type == EV_TICK) {
			if (iface->requesting) {
				if (now >= iface->request_deadline_ms) {
					if (iface->request_retries < 2) {
						iface->request_retries++;
						iface->request_deadline_ms = now + 1000u;
						return ACT_SEND_REQUEST;
					}
					/* Request timed out -> restart discovery */
					iface->requesting = 0;
					iface->have_offer = 0;
				}
				return ACT_NONE;
			}
			if (iface->have_offer && now >= iface->offer_wait_deadline_ms) {
				iface->requesting = 1;
				iface->request_retries = 0;
				iface->request_deadline_ms = now + 1000u;
				return ACT_SEND_REQUEST;
			}
			/* Check discovery deadline */
			if (now >= iface->probe_deadline_ms) {
				if (iface->cfg.mode == NET_MODE_AUTO) {
					iface->state = NET_ARP_GUARD;
					iface->state_enter_ms = now;
					iface->arp_probes_sent = 1;
					iface->next_arp_ms = now + NETD_ARP_PROBE_INTERVAL_MS;
					return ACT_STATE_CHANGED | ACT_SEND_ARP_PROBE;
				}
				/* NET_MODE_DHCP: keep probing with gentle retry, never start udhcpd */
				return enter_probing(iface, cfg, now);
			}
			/* Scheduled DHCPDISCOVER retries at 0s, 1.5s, 3.5s, 6.0s */
			if (iface->discover_sent < 4 && now >= iface->next_discover_ms) {
				static const uint32_t intervals[4] = { 1500u, 2000u, 2500u, 3000u };
				uint32_t step = intervals[iface->discover_sent < 4 ? iface->discover_sent : 3];

				iface->discover_sent++;
				iface->next_discover_ms = now + step;
				return ACT_SEND_DISCOVER;
			}
		}
		return ACT_NONE;

	case NET_DHCP_LEASED:
		if (ev->type == EV_DHCP_EXPIRE) {
			iface->ip = 0;
			iface->prefix = 0;
			iface->gateway = 0;
			iface->dns_count = 0;
			return ACT_FLUSH_IP | ACT_UPDATE_ROUTES | ACT_UPDATE_DNS | enter_probing(iface, cfg, now);
		}
		if (ev->type == EV_DHCP_NAK) {
			if (!ev->dhcp || !(iface->renewing || iface->rebinding) ||
			    !dhcp_matches_iface(iface, ev->dhcp))
				return ACT_NONE;
			iface->ip = 0;
			iface->prefix = 0;
			iface->gateway = 0;
			iface->dns_count = 0;
			return ACT_FLUSH_IP | ACT_UPDATE_ROUTES | ACT_UPDATE_DNS | enter_probing(iface, cfg, now);
		}
		if (ev->type == EV_DHCP_ACK && ev->dhcp && (iface->renewing || iface->rebinding)) {
			if (dhcp_matches_iface(iface, ev->dhcp) && dhcp_valid_yiaddr(ev->dhcp))
				return apply_dhcp_lease(iface, cfg, ev->dhcp, now);
			return ACT_NONE;
		}
		if (ev->type == EV_TICK) {
			if (now >= iface->expire_ms) {
				iface->ip = 0;
				iface->prefix = 0;
				iface->gateway = 0;
				iface->dns_count = 0;
				return ACT_FLUSH_IP | ACT_UPDATE_ROUTES | ACT_UPDATE_DNS | enter_probing(iface, cfg, now);
			}
			if (now >= iface->t2_ms) {
				if (!iface->rebinding) {
					iface->rebinding = 1;
					iface->renewing = 1;
					next_xid(iface, now);
					iface->next_renew_ms = now + 5000u;
					return ACT_SEND_REQUEST;
				}
				if (now >= iface->next_renew_ms) {
					iface->next_renew_ms = now + 5000u;
					return ACT_SEND_REQUEST;
				}
			} else if (now >= iface->t1_ms) {
				if (!iface->renewing) {
					iface->renewing = 1;
					next_xid(iface, now);
					iface->next_renew_ms = now + 5000u;
					return ACT_SEND_REQUEST;
				}
				if (now >= iface->next_renew_ms) {
					iface->next_renew_ms = now + 5000u;
					return ACT_SEND_REQUEST;
				}
			}
		}
		return ACT_NONE;

	case NET_ARP_GUARD:
		if (ev->type == EV_ARP_CONFLICT)
			return enter_conflict_static(iface, now);
		if (ev->type == EV_SENTINEL_EXTERNAL_DHCP)
			return enter_probing(iface, cfg, now);
		if (ev->type == EV_TICK && now >= iface->next_arp_ms) {
			if (iface->arp_probes_sent < NETD_ARP_PROBE_COUNT) {
				iface->arp_probes_sent++;
				iface->next_arp_ms = now + NETD_ARP_PROBE_INTERVAL_MS;
				return ACT_SEND_ARP_PROBE;
			}
			/* All 3 probes passed without conflict -> enter FALLBACK_SERVER */
			return enter_fallback_server(iface, now);
		}
		return ACT_NONE;

	case NET_FALLBACK_SERVER:
		if (ev->type == EV_SENTINEL_EXTERNAL_DHCP) {
			/* Real DHCP server detected -> immediately kill udhcpd and become a client! */
			iface->ip = 0;
			iface->prefix = 0;
			return ACT_STOP_UDHCPD | ACT_FLUSH_IP | enter_probing(iface, cfg, now);
		}
		if (ev->type == EV_SENTINEL_PEER_FALLBACK) {
			/* Two W1700Ks on same switch: lower MAC stays server, higher MAC yields. */
			if (netd_mac_cmp(ev->peer_mac, iface->mac) < 0) {
				iface->ip = 0;
				iface->prefix = 0;
				return ACT_STOP_UDHCPD | ACT_FLUSH_IP | enter_probing(iface, cfg, now);
			}
			return ACT_NONE;
		}
		if (ev->type == EV_SUBNET_OVERLAP) {
			/* eff_fallback_ip was already shifted by netd_resolve_subnet_overlaps() */
			iface->ip = iface->eff_fallback_ip;
			iface->prefix = iface->eff_fallback_prefix;
			uint32_t acts = ACT_STOP_UDHCPD | ACT_FLUSH_IP | ACT_APPLY_IP | ACT_SEND_GARP | ACT_MDNS_ANNOUNCE;

			if (iface->cfg.dhcp_server_enable)
				acts |= ACT_START_UDHCPD;
			return acts;
		}
		if (ev->type == EV_TICK && now >= iface->next_sentinel_ms) {
			iface->sentinel_xid = next_xid(iface, now) ^ 0xa5a55a5au;
			uint32_t next_b = iface->sentinel_backoff_ms * 2u;

			if (next_b > NETD_SENTINEL_MAX_MS)
				next_b = NETD_SENTINEL_MAX_MS;
			iface->sentinel_backoff_ms = next_b;
			iface->next_sentinel_ms = now + jittered_sentinel_ms(iface, iface->sentinel_backoff_ms);
			return ACT_SEND_SENTINEL;
		}
		return ACT_NONE;

	case NET_CONFLICT_STATIC:
		if (ev->type == EV_SENTINEL_EXTERNAL_DHCP) {
			iface->ip = 0;
			iface->prefix = 0;
			return ACT_FLUSH_IP | enter_probing(iface, cfg, now);
		}
		if (ev->type == EV_TICK && now >= iface->next_sentinel_ms) {
			iface->sentinel_xid = next_xid(iface, now) ^ 0x5a5aa5a5u;
			iface->next_sentinel_ms = now + NETD_CONFLICT_RETRY_MS;
			return ACT_SEND_SENTINEL;
		}
		return ACT_NONE;

	case NET_STATIC_ONLY:
	case NET_OFF:
	case NET_TAP_PASSIVE:
	case NET_BRIDGE_SLAVE:
		return ACT_NONE;
	}
	return ACT_NONE;
}

/*
 * Dynamic multi-interface subnet-overlap guard (§7.5 #3):
 * Real DHCP_LEASED subnets ALWAYS take priority over FALLBACK_SERVER / ARP_GUARD subnets.
 * Returns a bitmask of interface indices whose fallback subnet was shifted.
 */
uint32_t netd_resolve_subnet_overlaps(struct netd_iface *ifaces, int count)
{
	/* Clean backup /24 subnets outside common home/office defaults */
	static const uint32_t backups[] = {
		0xc0a84e01u, /* 192.168.78.1/24 */
		0xc0a84f01u, /* 192.168.79.1/24 */
		0x0a4d0a01u, /* 10.77.10.1/24 */
		0x0a4d0b01u, /* 10.77.11.1/24 */
		0xac1f4d01u, /* 172.31.77.1/24 */
		0xac1f4e01u, /* 172.31.78.1/24 */
	};
	uint32_t shifted_mask = 0;

	if (!ifaces || count <= 0)
		return 0;

	for (int i = 0; i < count && i < 32; i++) {
		struct netd_iface *fb = &ifaces[i];

		if (fb->state != NET_FALLBACK_SERVER && fb->state != NET_ARP_GUARD)
			continue;

		int clash = 0;

		for (int j = 0; j < count; j++) {
			if (i == j)
				continue;
			if (ifaces[j].state == NET_DHCP_LEASED && ifaces[j].ip != 0 &&
			    netd_subnets_overlap(fb->eff_fallback_ip, fb->eff_fallback_prefix,
						 ifaces[j].ip, ifaces[j].prefix)) {
				clash = 1;
				break;
			}
		}
		if (!clash)
			continue;

		/* Pick first backup /24 that does not overlap any active or fallback interface */
		for (size_t b = 0; b < sizeof(backups) / sizeof(backups[0]); b++) {
			uint32_t cand = backups[b];
			int ok = 1;

			for (int j = 0; j < count; j++) {
				if (i == j)
					continue;
				if (ifaces[j].ip != 0 &&
				    netd_subnets_overlap(cand, 24, ifaces[j].ip, ifaces[j].prefix)) {
					ok = 0;
					break;
				}
				if (ifaces[j].eff_fallback_ip != 0 &&
				    (ifaces[j].state == NET_FALLBACK_SERVER || ifaces[j].state == NET_ARP_GUARD) &&
				    netd_subnets_overlap(cand, 24, ifaces[j].eff_fallback_ip,
							 ifaces[j].eff_fallback_prefix)) {
					ok = 0;
					break;
				}
			}
			if (ok) {
				fb->eff_fallback_ip = cand;
				fb->eff_fallback_prefix = 24;
				fb->eff_pool_start = (cand & 0xffffff00u) | 100u;
				fb->eff_pool_end = (cand & 0xffffff00u) | 199u;
				fb->subnet_shifted = 1;
				shifted_mask |= (1u << i);
				break;
			}
		}
	}
	return shifted_mask;
}

/*
 * Build atomic /run/resolv.conf content from DHCP_LEASED interfaces ordered by lowest metric,
 * deduplicated, capped at NETD_MAX_DNS (3) nameservers (§7.5 #4).
 */
int netd_build_resolv_conf(const struct netd_iface *ifaces, int count,
			   char *out, size_t cap)
{
	if (!out || cap < 64)
		return -1;
	int order[NETD_MAX_IFACES];
	int n = count < NETD_MAX_IFACES ? count : NETD_MAX_IFACES;

	for (int i = 0; i < n; i++)
		order[i] = i;
	/* Insertion sort by metric ascending */
	for (int i = 1; i < n; i++) {
		int idx = order[i];
		int j = i - 1;

		while (j >= 0 && ifaces[order[j]].cfg.metric > ifaces[idx].cfg.metric) {
			order[j + 1] = order[j];
			j--;
		}
		order[j + 1] = idx;
	}

	uint32_t seen[NETD_MAX_DNS];
	int seen_n = 0;
	size_t pos = 0;
	int w = snprintf(out, cap, "# Generated by w1700k-netd\n");

	if (w < 0 || (size_t)w >= cap)
		return -1;
	pos = (size_t)w;

	for (int k = 0; k < n && seen_n < NETD_MAX_DNS; k++) {
		const struct netd_iface *ic = &ifaces[order[k]];

		if (ic->state != NET_DHCP_LEASED)
			continue;
		for (int d = 0; d < ic->dns_count && seen_n < NETD_MAX_DNS; d++) {
			uint32_t ip = ic->dns[d];

			if (ip == 0)
				continue;
			int dup = 0;

			for (int s = 0; s < seen_n; s++) {
				if (seen[s] == ip) {
					dup = 1;
					break;
				}
			}
			if (dup)
				continue;
			seen[seen_n++] = ip;
			char ipbuf[20];

			netd_format_ipv4(ip, ipbuf, sizeof(ipbuf));
			w = snprintf(out + pos, cap - pos, "nameserver %s\n", ipbuf);
			if (w < 0 || (size_t)w >= cap - pos)
				return -1;
			pos += (size_t)w;
		}
	}
	return seen_n;
}

int netd_next_timeout_ms(const struct netd_iface *ifaces, int count, uint64_t now_ms)
{
	uint64_t soonest = now_ms + 1000u;

	for (int i = 0; i < count; i++) {
		const struct netd_iface *ic = &ifaces[i];
		uint64_t t = 0;

		switch (ic->state) {
		case NET_DEBOUNCE:
			t = ic->state_enter_ms + NETD_DEBOUNCE_MS;
			break;
		case NET_PROBING_DHCP:
			if (ic->requesting)
				t = ic->request_deadline_ms;
			else if (ic->have_offer)
				t = ic->offer_wait_deadline_ms;
			else {
				t = ic->probe_deadline_ms;
				if (ic->discover_sent < 4 && ic->next_discover_ms < t)
					t = ic->next_discover_ms;
			}
			break;
		case NET_ARP_GUARD:
			t = ic->next_arp_ms;
			break;
		case NET_FALLBACK_SERVER:
		case NET_CONFLICT_STATIC:
			t = ic->next_sentinel_ms;
			break;
		case NET_DHCP_LEASED:
			if (ic->renewing || ic->rebinding)
				t = ic->next_renew_ms < ic->expire_ms ? ic->next_renew_ms : ic->expire_ms;
			else
				t = ic->t1_ms;
			break;
		default:
			break;
		}
		if (t > 0 && t < soonest)
			soonest = t;
	}
	if (soonest <= now_ms)
		return 10;
	uint64_t delta = soonest - now_ms;

	return delta > 1000u ? 1000 : (int)delta;
}
