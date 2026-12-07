// SPDX-License-Identifier: MIT
/*
 * Backward-compatible /etc/w1700k/network.conf parser and udhcpd config builder.
 * Supports all legacy keys unchanged while defaulting new keys safely when absent.
 */
#include "netd.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parse_ul_strict(const char *s, unsigned long *out)
{
	if (!s || !isdigit((unsigned char)s[0]) || !out)
		return -1;
	errno = 0;
	char *end = NULL;
	unsigned long v = strtoul(s, &end, 10);

	if (errno == ERANGE || !end || *end != '\0')
		return -1;
	*out = v;
	return 0;
}

static void default_pool_for_cidr(uint32_t static_ip, uint8_t prefix,
				  uint32_t *pool_start, uint32_t *pool_end)
{
	uint32_t mask = netd_prefix_to_mask(prefix);
	uint32_t net = static_ip & mask;
	uint32_t bcast = net | ~mask;

	if (prefix <= 24) {
		*pool_start = net | 100u;
		*pool_end = net | 199u;
		return;
	}
	uint32_t first = net + 1u;
	uint32_t last = (bcast > net + 1u) ? (bcast - 1u) : first;

	if (first == static_ip && first < last)
		first++;
	if (last == static_ip && last > first)
		last--;
	*pool_start = first;
	*pool_end = last;
}

const char *netd_mode_name(enum netd_mode m)
{
	switch (m) {
	case NET_MODE_AUTO:        return "auto";
	case NET_MODE_STATIC:      return "static";
	case NET_MODE_DHCP:        return "dhcp";
	case NET_MODE_OFF:         return "off";
	case NET_MODE_TAP_PASSIVE: return "tap_passive";
	case NET_MODE_BRIDGE:      return "bridge";
	default:                   return "auto";
	}
}

const char *netd_state_name(enum netd_state s)
{
	switch (s) {
	case NET_DOWN_NO_CARRIER: return "down";
	case NET_DEBOUNCE:        return "debounce";
	case NET_PROBING_DHCP:    return "probing";
	case NET_DHCP_LEASED:     return "dhcp";
	case NET_ARP_GUARD:       return "arp_guard";
	case NET_FALLBACK_SERVER: return "fallback";
	case NET_CONFLICT_STATIC: return "conflict";
	case NET_STATIC_ONLY:     return "static";
	case NET_OFF:             return "off";
	case NET_TAP_PASSIVE:     return "tap_passive";
	case NET_BRIDGE_SLAVE:    return "bridge";
	default:                  return "down";
	}
}

uint32_t netd_prefix_to_mask(uint8_t prefix)
{
	if (prefix == 0)
		return 0u;
	if (prefix >= 32)
		return 0xffffffffu;
	return ~((1u << (32u - prefix)) - 1u);
}

uint8_t netd_mask_to_prefix(uint32_t mask)
{
	uint8_t bits = 0;

	while (bits < 32 && (mask & (1u << (31u - bits))))
		bits++;
	/* Validate contiguous mask */
	if (netd_prefix_to_mask(bits) != mask)
		return 24;
	return bits;
}

int netd_parse_ipv4(const char *s, uint32_t *out)
{
	if (!s || !*s || !out)
		return -1;
	unsigned int o[4] = { 0 };
	const char *p = s;

	for (int i = 0; i < 4; i++) {
		if (!isdigit((unsigned char)*p))
			return -1;
		unsigned int val = 0;
		int digits = 0;

		while (isdigit((unsigned char)*p)) {
			val = val * 10u + (unsigned int)(*p - '0');
			if (val > 255u)
				return -1;
			p++;
			digits++;
		}
		if (digits == 0)
			return -1;
		o[i] = val;
		if (i < 3) {
			if (*p != '.')
				return -1;
			p++;
		}
	}
	if (*p != '\0')
		return -1;
	*out = (o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3];
	return 0;
}

int netd_parse_cidr(const char *s, uint32_t *ip_out, uint8_t *prefix_out)
{
	if (!s || !ip_out || !prefix_out)
		return -1;
	const char *sl = strchr(s, '/');
	char ipbuf[32];

	if (!sl) {
		if (netd_parse_ipv4(s, ip_out) != 0)
			return -1;
		*prefix_out = 24;
		return 0;
	}
	size_t n = (size_t)(sl - s);

	if (n == 0 || n >= sizeof(ipbuf))
		return -1;
	memcpy(ipbuf, s, n);
	ipbuf[n] = '\0';
	if (netd_parse_ipv4(ipbuf, ip_out) != 0)
		return -1;
	char *end = NULL;
	long plen = strtol(sl + 1, &end, 10);

	if (!end || *end != '\0' || plen < 8 || plen > 30)
		return -1;
	*prefix_out = (uint8_t)plen;
	return 0;
}

void netd_format_ipv4(uint32_t ip, char *buf, size_t cap)
{
	snprintf(buf, cap, "%u.%u.%u.%u",
		 (ip >> 24) & 0xffu, (ip >> 16) & 0xffu,
		 (ip >> 8) & 0xffu, ip & 0xffu);
}

int netd_subnets_overlap(uint32_t ip1, uint8_t p1, uint32_t ip2, uint8_t p2)
{
	if (ip1 == 0 || ip2 == 0)
		return 0;
	uint8_t minp = p1 < p2 ? p1 : p2;
	uint32_t mask = netd_prefix_to_mask(minp);

	return (ip1 & mask) == (ip2 & mask);
}

static int parse_mode_str(const char *v, enum netd_mode *out)
{
	if (!strcmp(v, "auto")) {
		*out = NET_MODE_AUTO;
		return 0;
	}
	if (!strcmp(v, "static")) {
		*out = NET_MODE_STATIC;
		return 0;
	}
	if (!strcmp(v, "dhcp")) {
		*out = NET_MODE_DHCP;
		return 0;
	}
	if (!strcmp(v, "off") || !strcmp(v, "none") || !strcmp(v, "disabled")) {
		*out = NET_MODE_OFF;
		return 0;
	}
	if (!strcmp(v, "tap") || !strcmp(v, "tap_passive")) {
		*out = NET_MODE_TAP_PASSIVE;
		return 0;
	}
	return -1;
}

static int parse_pool_endpoint(const char *val, uint32_t base_ip, uint8_t prefix, uint32_t *out)
{
	if (strchr(val, '.'))
		return netd_parse_ipv4(val, out);
	if (prefix != 24)
		return -1;
	char *end = NULL;
	long oct = strtol(val, &end, 10);

	if (!end || *end != '\0' || oct < 1 || oct > 254)
		return -1;
	*out = (base_ip & 0xffffff00u) | (uint32_t)oct;
	return 0;
}

static int valid_ifname(const char *s)
{
	if (!s || !*s || strlen(s) >= NETD_IFNAME_MAX)
		return 0;
	for (const char *p = s; *p; p++) {
		unsigned char c = (unsigned char)*p;

		if (!isalnum(c) && c != '_' && c != '-' && c != '.')
			return 0;
	}
	/* Never manage eth0 (DSA CPU master) or lo */
	if (!strcmp(s, "eth0") || !strcmp(s, "lo"))
		return 0;
	return 1;
}

static int valid_hostname(const char *s)
{
	if (!s || !*s || strlen(s) >= NETD_HOST_MAX)
		return 0;
	for (const char *p = s; *p; p++) {
		unsigned char c = (unsigned char)*p;

		if (!isalnum(c) && c != '-')
			return 0;
	}
	return s[0] != '-' && s[strlen(s) - 1] != '-';
}

static void init_default_iface(struct netd_iface_cfg *ic, const char *name, const char *role,
			       uint32_t ip, uint8_t prefix, uint32_t mtu, uint32_t metric)
{
	memset(ic, 0, sizeof(*ic));
	snprintf(ic->name, sizeof(ic->name), "%s", name);
	snprintf(ic->role, sizeof(ic->role), "%s", role);
	snprintf(ic->config_mode, sizeof(ic->config_mode), "auto");
	ic->mode = NET_MODE_AUTO;
	ic->mode_explicit = 0;
	ic->static_ip = ip;
	ic->static_prefix = prefix;
	ic->fallback_mtu = mtu;
	ic->dhcp_server_enable = 1;
	ic->pool_start = (ip & 0xffffff00u) | 100u;
	ic->pool_end = (ip & 0xffffff00u) | 199u;
	ic->static_lease_s = 3600u;
	ic->metric = metric;
}

void netd_config_defaults(struct netd_config *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->global_mode = NET_MODE_AUTO;
	cfg->export_mtu_force = 0;
	cfg->fallback_ll_alias = 0;
	cfg->dhcp_timeout_ms = NETD_DHCP_DISCOVER_BASE_MS;
	cfg->fallback_lease_s = NETD_FALLBACK_LEASE_DEFAULT;
	cfg->mdns_enable = 1;
	cfg->llmnr_enable = 1;
	cfg->netbios_enable = 0;
	snprintf(cfg->hostname, sizeof(cfg->hostname), "w1700k");
	snprintf(cfg->leader_file, sizeof(cfg->leader_file), "/run/w1700k-mesh/leader.state");

	cfg->iface_count = 4;
	/* Order matches priority metric: eth1 (100), eth2 (110), lan3 (200), lan4 (210) */
	init_default_iface(&cfg->ifaces[0], "eth1", "export",  0x0a4d0001u, 24, 9216u, 100u);
	init_default_iface(&cfg->ifaces[1], "eth2", "export2", 0x0a4d0101u, 24, 9216u, 110u);
	init_default_iface(&cfg->ifaces[2], "lan3", "mgmt",    0xc0a80101u, 24, 1500u, 200u);
	init_default_iface(&cfg->ifaces[3], "lan4", "aux",     0xc0a84d01u, 24, 1500u, 210u);
}

struct raw_pool_strings {
	char start[32];
	char end[32];
	int has_start;
	int has_end;
};

static void strip_quotes(char *s)
{
	size_t n = strlen(s);

	if (n >= 2 && ((s[0] == '"' && s[n - 1] == '"') || (s[0] == '\'' && s[n - 1] == '\''))) {
		memmove(s, s + 1, n - 2);
		s[n - 2] = '\0';
	}
}

static void trim_ws(char *s)
{
	char *p = s;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (p != s)
		memmove(s, p, strlen(p) + 1);
	size_t n = strlen(s);

	while (n > 0 && isspace((unsigned char)s[n - 1]))
		s[--n] = '\0';
}

static const char *slot_default_role(int slot)
{
	switch (slot) {
	case 0:  return "export";
	case 1:  return "export2";
	case 2:  return "mgmt";
	case 3:  return "aux";
	default: return "aux";
	}
}

static void reset_non_l3_mode(struct netd_iface_cfg *ic)
{
	if (ic->mode == NET_MODE_OFF ||
	    ic->mode == NET_MODE_TAP_PASSIVE ||
	    ic->mode == NET_MODE_BRIDGE) {
		ic->mode = NET_MODE_AUTO;
		ic->mode_explicit = 0;
	}
}

static void apply_iface_role(struct netd_iface_cfg *ic, int slot, const char *val)
{
	if (!strcmp(val, "auto")) {
		/* Restore slot default role (export/export2/mgmt/aux) and inherit L3 mode */
		reset_non_l3_mode(ic);
		snprintf(ic->role, sizeof(ic->role), "%s", slot_default_role(slot));
		ic->role_explicit = 0;
		ic->bridge_requested = 0;
		ic->config_mode[0] = '\0';
	} else if (!strcmp(val, "off") || !strcmp(val, "none") || !strcmp(val, "disabled")) {
		snprintf(ic->role, sizeof(ic->role), "off");
		snprintf(ic->config_mode, sizeof(ic->config_mode), "off");
		ic->mode = NET_MODE_OFF;
		ic->mode_explicit = 1;
		ic->role_explicit = 1;
		ic->bridge_requested = 0;
	} else if (!strcmp(val, "tap") || !strcmp(val, "tap_passive")) {
		snprintf(ic->role, sizeof(ic->role), "tap_passive");
		snprintf(ic->config_mode, sizeof(ic->config_mode), "tap_passive");
		ic->mode = NET_MODE_TAP_PASSIVE;
		ic->mode_explicit = 1;
		ic->role_explicit = 1;
		ic->bridge_requested = 0;
	} else if (!strcmp(val, "bridge")) {
		reset_non_l3_mode(ic);
		snprintf(ic->role, sizeof(ic->role), "bridge");
		snprintf(ic->config_mode, sizeof(ic->config_mode), "bridge");
		ic->role_explicit = 1;
		ic->bridge_requested = 1;
	} else if (!strcmp(val, "mgmt") || !strcmp(val, "export") ||
		   !strcmp(val, "export2") || !strcmp(val, "aux")) {
		reset_non_l3_mode(ic);
		snprintf(ic->role, sizeof(ic->role), "%s", val);
		snprintf(ic->config_mode, sizeof(ic->config_mode), "%s", val);
		ic->role_explicit = 1;
		ic->bridge_requested = 0;
	}
}

static void apply_iface_key(struct netd_iface_cfg *ic, int slot, struct raw_pool_strings *ps,
			    const char *suffix, const char *val)
{
	if (!strcmp(suffix, "IF")) {
		if (valid_ifname(val))
			snprintf(ic->name, sizeof(ic->name), "%s", val);
	} else if (!strcmp(suffix, "ADDRESS")) {
		uint32_t ip = 0;
		uint8_t prefix = 24;

		if (netd_parse_cidr(val, &ip, &prefix) == 0) {
			ic->static_ip = ip;
			ic->static_prefix = prefix;
			if (!ps->has_start && !ps->has_end)
				default_pool_for_cidr(ip, prefix, &ic->pool_start, &ic->pool_end);
			else {
				uint32_t ds = 0, de = 0;

				default_pool_for_cidr(ip, prefix, &ds, &de);
				if (!ps->has_start)
					ic->pool_start = ds;
				if (!ps->has_end)
					ic->pool_end = de;
			}
		}
	} else if (!strcmp(suffix, "MTU")) {
		unsigned long m = 0;

		if (parse_ul_strict(val, &m) == 0 && m >= 576 && m <= 9216) {
			ic->fallback_mtu = (uint32_t)m;
			ic->mtu_explicit = 1;
		}
	} else if (!strcmp(suffix, "DHCP")) {
		ic->dhcp_server_enable = (strcmp(val, "0") != 0);
	} else if (!strcmp(suffix, "DHCP_START")) {
		snprintf(ps->start, sizeof(ps->start), "%s", val);
		ps->has_start = 1;
	} else if (!strcmp(suffix, "DHCP_END")) {
		snprintf(ps->end, sizeof(ps->end), "%s", val);
		ps->has_end = 1;
	} else if (!strcmp(suffix, "DHCP_LEASE")) {
		unsigned long l = 0;

		if (parse_ul_strict(val, &l) == 0 && l >= 60 && l <= 86400 * 7)
			ic->static_lease_s = (uint32_t)l;
	} else if (!strcmp(suffix, "ROLE")) {
		apply_iface_role(ic, slot, val);
	} else if (!strcmp(suffix, "MODE")) {
		enum netd_mode m;

		if (parse_mode_str(val, &m) == 0) {
			ic->mode = m;
			ic->mode_explicit = 1;
			ic->bridge_requested = 0;
			if (m == NET_MODE_OFF) {
				snprintf(ic->role, sizeof(ic->role), "off");
				snprintf(ic->config_mode, sizeof(ic->config_mode), "off");
			} else if (m == NET_MODE_TAP_PASSIVE) {
				snprintf(ic->role, sizeof(ic->role), "tap_passive");
				snprintf(ic->config_mode, sizeof(ic->config_mode), "tap_passive");
			} else if (!strcmp(ic->role, "off") ||
				   !strcmp(ic->role, "tap_passive") ||
				   !strcmp(ic->role, "bridge")) {
				snprintf(ic->role, sizeof(ic->role), "%s", slot_default_role(slot));
				ic->role_explicit = 0;
				ic->config_mode[0] = '\0';
			}
		} else {
			apply_iface_role(ic, slot, val);
		}
	} else if (!strcmp(suffix, "METRIC")) {
		unsigned long m = 0;

		if (parse_ul_strict(val, &m) == 0 && m >= 1 && m <= 65535) {
			ic->metric = (uint32_t)m;
			ic->metric_explicit = 1;
		}
	}
}

int netd_config_load_str(struct netd_config *cfg, const char *text)
{
	if (!cfg)
		return -1;
	netd_config_defaults(cfg);
	if (!text)
		return 0;

	struct raw_pool_strings pools[NETD_MAX_IFACES];

	memset(pools, 0, sizeof(pools));

	const char *cur = text;

	while (*cur) {
		const char *nl = strchr(cur, '\n');
		size_t len = nl ? (size_t)(nl - cur) : strlen(cur);
		char line[256];

		if (len >= sizeof(line))
			len = sizeof(line) - 1;
		memcpy(line, cur, len);
		line[len] = '\0';
		cur = nl ? nl + 1 : cur + len;

		/* Strip inline comments outside matching quotes */
		char in_q = 0;

		for (size_t i = 0; line[i]; i++) {
			if (!in_q && (line[i] == '"' || line[i] == '\''))
				in_q = line[i];
			else if (in_q && line[i] == in_q)
				in_q = 0;
			else if (line[i] == '#' && !in_q) {
				line[i] = '\0';
				break;
			}
		}
		trim_ws(line);
		if (!line[0])
			continue;

		char *eq = strchr(line, '=');

		if (!eq)
			continue;
		*eq = '\0';
		char *key = line;
		char *val = eq + 1;

		trim_ws(key);
		trim_ws(val);
		strip_quotes(val);

		if (!strcmp(key, "NET_MODE")) {
			parse_mode_str(val, &cfg->global_mode);
		} else if (!strcmp(key, "EXPORT_MTU_FORCE")) {
			cfg->export_mtu_force = (strcmp(val, "1") == 0);
		} else if (!strcmp(key, "FALLBACK_LL_ALIAS")) {
			cfg->fallback_ll_alias = (strcmp(val, "1") == 0);
		} else if (!strcmp(key, "DHCP_CLIENT_TIMEOUT")) {
			unsigned long t = 0;

			if (parse_ul_strict(val, &t) == 0) {
				if (t >= 1 && t <= 60)
					cfg->dhcp_timeout_ms = (uint32_t)t * 1000u;
				else if (t >= 1000 && t <= 60000)
					cfg->dhcp_timeout_ms = (uint32_t)t;
			}
		} else if (!strcmp(key, "FALLBACK_DHCP_LEASE")) {
			unsigned long l = 0;

			if (parse_ul_strict(val, &l) == 0 && l >= 60 && l <= 86400)
				cfg->fallback_lease_s = (uint32_t)l;
		} else if (!strcmp(key, "MDNS_ENABLE")) {
			cfg->mdns_enable = (strcmp(val, "0") != 0);
		} else if (!strcmp(key, "LLMNR_ENABLE")) {
			cfg->llmnr_enable = (strcmp(val, "0") != 0);
		} else if (!strcmp(key, "NETBIOS_ENABLE")) {
			cfg->netbios_enable = (strcmp(val, "1") == 0);
		} else if (!strcmp(key, "MDNS_HOSTNAME")) {
			if (valid_hostname(val))
				snprintf(cfg->hostname, sizeof(cfg->hostname), "%s", val);
		} else if (!strcmp(key, "MDNS_LEADER_FILE")) {
			if (val[0] == '/' && strlen(val) < sizeof(cfg->leader_file))
				snprintf(cfg->leader_file, sizeof(cfg->leader_file), "%s", val);
		} else if (!strncmp(key, "EXPORT_", 7)) {
			apply_iface_key(&cfg->ifaces[0], 0, &pools[0], key + 7, val);
		} else if (!strncmp(key, "EXPORT2_", 8)) {
			apply_iface_key(&cfg->ifaces[1], 1, &pools[1], key + 8, val);
		} else if (!strncmp(key, "MGMT_", 5)) {
			apply_iface_key(&cfg->ifaces[2], 2, &pools[2], key + 5, val);
		} else if (!strncmp(key, "AUX_", 4)) {
			apply_iface_key(&cfg->ifaces[3], 3, &pools[3], key + 4, val);
		} else if (!strncmp(key, "LAN4_", 5)) {
			apply_iface_key(&cfg->ifaces[3], 3, &pools[3], key + 5, val);
		}
	}

	/* Apply inherited global_mode, role defaults, and finalize pool endpoints */
	for (int i = 0; i < cfg->iface_count; i++) {
		struct netd_iface_cfg *ic = &cfg->ifaces[i];

		if (!ic->mode_explicit) {
			if ((cfg->global_mode == NET_MODE_OFF || cfg->global_mode == NET_MODE_TAP_PASSIVE) &&
			    (ic->role_explicit || ic->bridge_requested))
				ic->mode = NET_MODE_AUTO;
			else
				ic->mode = cfg->global_mode;
		}
		if (ic->mode == NET_MODE_OFF) {
			snprintf(ic->role, sizeof(ic->role), "off");
			snprintf(ic->config_mode, sizeof(ic->config_mode), "off");
			ic->dhcp_server_enable = 0;
			ic->bridge_requested = 0;
		} else if (ic->mode == NET_MODE_TAP_PASSIVE) {
			snprintf(ic->role, sizeof(ic->role), "tap_passive");
			snprintf(ic->config_mode, sizeof(ic->config_mode), "tap_passive");
			ic->dhcp_server_enable = 0;
			ic->bridge_requested = 0;
		} else if (ic->bridge_requested) {
			snprintf(ic->role, sizeof(ic->role), "bridge");
			snprintf(ic->config_mode, sizeof(ic->config_mode), "bridge");
			ic->fallback_mtu = NETD_DEFAULT_MTU;
		} else {
			if (i == 1 && !strcmp(ic->role, "mgmt")) {
				/* EXPORT2_ROLE=mgmt: dedicated 10G/2.5G/1G mgmt (MTU 1500, higher priority) */
				if (!ic->mtu_explicit || ic->fallback_mtu > NETD_DEFAULT_MTU)
					ic->fallback_mtu = NETD_DEFAULT_MTU;
				if (!ic->metric_explicit)
					ic->metric = 50u;
			} else if (i == 1 && !strcmp(ic->role, "export")) {
				if (!ic->mtu_explicit)
					ic->fallback_mtu = 9216u;
			} else if (i == 3 && !strcmp(ic->role, "mgmt")) {
				if (!ic->mtu_explicit || ic->fallback_mtu > NETD_DEFAULT_MTU)
					ic->fallback_mtu = NETD_DEFAULT_MTU;
				if (!ic->metric_explicit)
					ic->metric = 205u;
			} else if (i == 3 && !strcmp(ic->role, "aux")) {
				if (!ic->mtu_explicit || ic->fallback_mtu > NETD_DEFAULT_MTU)
					ic->fallback_mtu = NETD_DEFAULT_MTU;
			}
			if (!ic->config_mode[0] || !ic->role_explicit)
				snprintf(ic->config_mode, sizeof(ic->config_mode), "%s", netd_mode_name(ic->mode));
		}
		if (pools[i].has_start) {
			uint32_t s = 0;

			if (parse_pool_endpoint(pools[i].start, ic->static_ip, ic->static_prefix, &s) == 0)
				ic->pool_start = s;
		}
		if (pools[i].has_end) {
			uint32_t e = 0;

			if (parse_pool_endpoint(pools[i].end, ic->static_ip, ic->static_prefix, &e) == 0)
				ic->pool_end = e;
		}
		if (ic->pool_end < ic->pool_start)
			default_pool_for_cidr(ic->static_ip, ic->static_prefix,
					      &ic->pool_start, &ic->pool_end);
	}
	return 0;
}

static enum netd_mode safe_l3_fallback_mode(const struct netd_config *cfg)
{
	if (cfg->global_mode == NET_MODE_STATIC || cfg->global_mode == NET_MODE_DHCP)
		return cfg->global_mode;
	return NET_MODE_AUTO;
}

/*
 * Finalize bridge requests against actual kernel CONFIG_BRIDGE availability.
 * Anti-brick invariant: never bridges eth1 (index 0); if CONFIG_BRIDGE is absent,
 * degrades bridge-requested ports cleanly back to aux/export2 and records
 * bridge_unsupported without ever touching eth1 or lan3.
 */
void netd_apply_bridge_support(struct netd_config *cfg, int bridge_supported)
{
	if (!cfg)
		return;
	cfg->bridge_supported = bridge_supported ? 1 : 0;
	cfg->bridge_warning = 0;

	/* Never allow primary export (eth1, index 0) to be enslaved into a bridge. */
	if (cfg->iface_count > 0 && cfg->ifaces[0].bridge_requested) {
		cfg->ifaces[0].bridge_requested = 0;
		cfg->ifaces[0].bridge_unsupported = 1;
		cfg->bridge_warning = 1;
		snprintf(cfg->ifaces[0].role, sizeof(cfg->ifaces[0].role), "export");
		cfg->ifaces[0].mode = safe_l3_fallback_mode(cfg);
		if (!cfg->ifaces[0].mtu_explicit)
			cfg->ifaces[0].fallback_mtu = 9216u;
	}

	/* Bridge requires at least one secondary port (lan4 or eth2) to join lan3 into br-lan.
	 * Matches main.c 1:1 so MGMT_ROLE=bridge alone never synthesizes an absent br-lan or
	 * strips lan3 of its L3 IP. */
	int any_bridge = 0;

	for (int i = 1; i < cfg->iface_count; i++) {
		if (i == 2)
			continue;
		if (cfg->ifaces[i].bridge_requested)
			any_bridge = 1;
	}
	if (!any_bridge) {
		if (cfg->iface_count > 2 && cfg->ifaces[2].bridge_requested) {
			struct netd_iface_cfg *mgmt = &cfg->ifaces[2];

			mgmt->bridge_requested = 0;
			if (!cfg->bridge_supported) {
				mgmt->bridge_unsupported = 1;
				cfg->bridge_warning = 1;
			}
			snprintf(mgmt->role, sizeof(mgmt->role), "mgmt");
			mgmt->fallback_mtu = NETD_DEFAULT_MTU;
			if (!mgmt->mode_explicit || mgmt->mode == NET_MODE_BRIDGE ||
			    mgmt->mode == NET_MODE_OFF || mgmt->mode == NET_MODE_TAP_PASSIVE)
				mgmt->mode = safe_l3_fallback_mode(cfg);
		}
		return;
	}

	if (!cfg->bridge_supported) {
		cfg->bridge_warning = 1;
		for (int i = 1; i < cfg->iface_count; i++) {
			struct netd_iface_cfg *ic = &cfg->ifaces[i];

			if (!ic->bridge_requested)
				continue;
			ic->bridge_unsupported = 1;
			if (!ic->mode_explicit || ic->mode == NET_MODE_BRIDGE ||
			    ic->mode == NET_MODE_OFF || ic->mode == NET_MODE_TAP_PASSIVE)
				ic->mode = safe_l3_fallback_mode(cfg);
			if (i == 3) {
				snprintf(ic->role, sizeof(ic->role), "aux");
				ic->fallback_mtu = NETD_DEFAULT_MTU;
			} else if (i == 1) {
				snprintf(ic->role, sizeof(ic->role), "export2");
				if (!ic->mtu_explicit)
					ic->fallback_mtu = 9216u;
			} else if (i == 2) {
				snprintf(ic->role, sizeof(ic->role), "mgmt");
				ic->fallback_mtu = NETD_DEFAULT_MTU;
			}
			/* Preserve config_mode="bridge" so state.json/Hub show requested vs degraded role */
		}
		return;
	}

	/* Kernel supports CONFIG_BRIDGE: synthesize br-lan inheriting lan3's L3 config,
	 * and mark lan3 + requested bridge ports as L2 bridge slaves. */
	int mgmt_idx = cfg->iface_count > 2 ? 2 : -1;
	int have_br = 0;

	for (int i = 0; i < cfg->iface_count; i++) {
		if (!strcmp(cfg->ifaces[i].name, "br-lan")) {
			have_br = 1;
			break;
		}
	}
	if (!have_br && mgmt_idx >= 0 && cfg->iface_count < NETD_MAX_IFACES) {
		struct netd_iface_cfg br = cfg->ifaces[mgmt_idx];

		snprintf(br.name, sizeof(br.name), "br-lan");
		snprintf(br.role, sizeof(br.role), "bridge");
		snprintf(br.config_mode, sizeof(br.config_mode), "bridge");
		br.mode = (br.mode == NET_MODE_OFF || br.mode == NET_MODE_TAP_PASSIVE ||
			   br.mode == NET_MODE_BRIDGE)
			  ? safe_l3_fallback_mode(cfg) : br.mode;
		br.fallback_mtu = NETD_DEFAULT_MTU;
		br.bridge_requested = 0;
		br.bridge_unsupported = 0;
		br.is_bridge_master = 1;
		cfg->ifaces[cfg->iface_count++] = br;
	}

	/* Mark lan3 and requested ports as bridge slaves (zero L3 IP/DHCP/mDNS on slaves) */
	if (mgmt_idx >= 0 &&
	    cfg->ifaces[mgmt_idx].mode != NET_MODE_OFF &&
	    cfg->ifaces[mgmt_idx].mode != NET_MODE_TAP_PASSIVE) {
		cfg->ifaces[mgmt_idx].mode = NET_MODE_BRIDGE;
		snprintf(cfg->ifaces[mgmt_idx].role, sizeof(cfg->ifaces[mgmt_idx].role), "bridge");
		snprintf(cfg->ifaces[mgmt_idx].config_mode, sizeof(cfg->ifaces[mgmt_idx].config_mode), "bridge");
		cfg->ifaces[mgmt_idx].dhcp_server_enable = 0;
	}
	for (int i = 1; i < cfg->iface_count; i++) {
		struct netd_iface_cfg *ic = &cfg->ifaces[i];

		if (!ic->bridge_requested || ic->is_bridge_master)
			continue;
		ic->mode = NET_MODE_BRIDGE;
		snprintf(ic->role, sizeof(ic->role), "bridge");
		snprintf(ic->config_mode, sizeof(ic->config_mode), "bridge");
		ic->dhcp_server_enable = 0;
	}
}

int netd_config_load(struct netd_config *cfg, const char *path)
{
	if (!cfg)
		return -1;
	netd_config_defaults(cfg);
	if (!path)
		return 0;
	FILE *f = fopen(path, "rb");

	if (!f)
		return -1;
	char *buf = malloc(16384);

	if (!buf) {
		fclose(f);
		return -1;
	}
	size_t n = fread(buf, 1, 16383, f);

	fclose(f);
	buf[n] = '\0';
	int rc = netd_config_load_str(cfg, buf);

	free(buf);
	return rc;
}

int netd_format_udhcpd_conf(const struct netd_iface *iface, const char *run_dir,
			    const struct netd_config *cfg, char *out, size_t cap)
{
	if (!iface || !run_dir || !cfg || !out || cap < 128)
		return -1;

	char start_s[20], end_s[20], mask_s[20];
	uint32_t start = iface->eff_pool_start;
	uint32_t end = iface->eff_pool_end;
	uint32_t mask = netd_prefix_to_mask(iface->eff_fallback_prefix);
	uint32_t lease = (iface->state == NET_STATIC_ONLY) ? iface->cfg.static_lease_s : cfg->fallback_lease_s;
	uint32_t max_leases = (end >= start && (end - start) < 254u) ? (end - start + 1u) : 100u;

	netd_format_ipv4(start, start_s, sizeof(start_s));
	netd_format_ipv4(end, end_s, sizeof(end_s));
	netd_format_ipv4(mask, mask_s, sizeof(mask_s));

	/* Option 60 (0x3c) hex-encoded vendor class "w1700k-fallback:aa:bb:cc:dd:ee:ff"
	 * so another W1700K on an unmanaged switch distinguishes fallback servers from routers. */
	char vendor[64];

	snprintf(vendor, sizeof(vendor), "%s:%02x:%02x:%02x:%02x:%02x:%02x",
		 NETD_FALLBACK_VENDOR_PREFIX,
		 iface->mac[0], iface->mac[1], iface->mac[2],
		 iface->mac[3], iface->mac[4], iface->mac[5]);

	char vhex[140];
	size_t vlen = strlen(vendor);
	size_t pos = 0;

	for (size_t i = 0; i < vlen && pos + 2 < sizeof(vhex); i++) {
		static const char hex[] = "0123456789abcdef";
		unsigned char c = (unsigned char)vendor[i];

		vhex[pos++] = hex[c >> 4];
		vhex[pos++] = hex[c & 0x0f];
	}
	vhex[pos] = '\0';

	int n = snprintf(out, cap,
			 "# Generated by w1700k-netd (%s mode)\n"
			 "# Zero Option 3 (router) and zero Option 6 (DNS) to prevent route hijacking.\n"
			 "interface %s\n"
			 "start %s\n"
			 "end %s\n"
			 "max_leases %u\n"
			 "lease_file %s/%s/leases\n"
			 "pidfile %s/%s/pid\n"
			 "option subnet %s\n"
			 "option lease %u\n"
			 "option 0x3c %s\n",
			 netd_state_name(iface->state),
			 iface->cfg.name,
			 start_s, end_s, max_leases,
			 run_dir, iface->cfg.name,
			 run_dir, iface->cfg.name,
			 mask_s, lease, vhex);

	if (n < 0 || (size_t)n >= cap)
		return -1;
	return n;
}
