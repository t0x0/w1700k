// SPDX-License-Identifier: MIT
/*
 * All-interfaces sysfs & IPv4 network inventory for w1700k-hubd (HUB-NIC-01).
 *
 * Strictly read-only, bounded (<= 16 interfaces), zero MAC address reads
 * (never opens /sys/class/net/<if>/address), zero shell execution.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <ifaddrs.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "net_info.h"

static int valid_iface_name(const char *name)
{
	if (!name || !*name || !isalnum((unsigned char)name[0]) ||
	    strcmp(name, "lo") == 0 || strstr(name, "..") != NULL)
		return 0;
	size_t n = strlen(name);

	if (n > 15)
		return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)name[i];

		if (!isalnum(c) && c != '_' && c != '-' && c != '.')
			return 0;
	}
	return 1;
}

static int read_attr_str(const char *net_dir, const char *iface, const char *attr,
			 char *out, size_t cap)
{
	char path[PATH_MAX];
	FILE *f;

	if (!out || cap == 0)
		return -1;
	out[0] = '\0';
	if (snprintf(path, sizeof(path), "%s/%s/%s", net_dir, iface, attr) >= (int)sizeof(path))
		return -1;
	f = fopen(path, "r");
	if (!f)
		return -1;
	if (!fgets(out, (int)cap, f)) {
		fclose(f);
		out[0] = '\0';
		return -1;
	}
	fclose(f);
	size_t n = strlen(out);

	while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' '))
		out[--n] = '\0';
	return 0;
}

static int read_attr_int(const char *net_dir, const char *iface, const char *attr, int *out)
{
	char buf[64];

	if (read_attr_str(net_dir, iface, attr, buf, sizeof(buf)) != 0 || !buf[0])
		return -1;
	char *end = NULL;
	long v = strtol(buf, &end, 10);

	if (end == buf || *end != '\0' || v < INT_MIN || v > INT_MAX)
		return -1;
	*out = (int)v;
	return 0;
}

static int iface_rank(const char *name)
{
	if (!strcmp(name, "eth1")) return 0;
	if (!strcmp(name, "eth2")) return 1;
	if (!strcmp(name, "lan3")) return 2;
	if (!strcmp(name, "lan4")) return 3;
	if (!strcmp(name, "eth0")) return 5;
	return 4;
}

static int cmp_iface(const void *a, const void *b)
{
	const struct net_iface_info *ia = (const struct net_iface_info *)a;
	const struct net_iface_info *ib = (const struct net_iface_info *)b;
	int ra = iface_rank(ia->name);
	int rb = iface_rank(ib->name);

	if (ra != rb)
		return ra - rb;
	return strcmp(ia->name, ib->name);
}

static void assign_role(struct net_iface_info *inf)
{
	inf->internal = 0;
	inf->role[0] = '\0';
	if (!strcmp(inf->name, "eth1")) {
		snprintf(inf->role, sizeof(inf->role), "export");
	} else if (!strcmp(inf->name, "eth2")) {
		snprintf(inf->role, sizeof(inf->role), "export2");
	} else if (!strcmp(inf->name, "lan3")) {
		snprintf(inf->role, sizeof(inf->role), "mgmt");
	} else if (!strcmp(inf->name, "lan4")) {
		snprintf(inf->role, sizeof(inf->role), "aux");
	} else if (!strcmp(inf->name, "eth0")) {
		snprintf(inf->role, sizeof(inf->role), "dsa");
		inf->internal = 1;
	}
}

static void populate_ipv4_addrs(struct net_inventory *inv)
{
	struct ifaddrs *ifaddr = NULL;

	if (getifaddrs(&ifaddr) != 0 || !ifaddr)
		return;
	for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
		if (!ifa->ifa_name || !ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
			continue;
		for (int i = 0; i < inv->count; i++) {
			if (inv->ifaces[i].ipv4[0] == '\0' &&
			    strcmp(inv->ifaces[i].name, ifa->ifa_name) == 0) {
				const struct sockaddr_in *sin =
					(const struct sockaddr_in *)ifa->ifa_addr;

				if (!inet_ntop(AF_INET, &sin->sin_addr,
					       inv->ifaces[i].ipv4,
					       sizeof(inv->ifaces[i].ipv4)))
					inv->ifaces[i].ipv4[0] = '\0';
				break;
			}
		}
	}
	freeifaddrs(ifaddr);
}

int net_info_collect(const char *net_dir, struct net_inventory *out)
{
	if (!out)
		return 0;
	memset(out, 0, sizeof(*out));
	out->eth1_mbps = -1;
	out->eth1_mtu = 0;

	const char *dir_path = (net_dir && *net_dir) ? net_dir : "/sys/class/net";
	DIR *d = opendir(dir_path);

	if (!d)
		return 0;

	struct dirent *de;

	while ((de = readdir(d)) != NULL && out->count < NET_INFO_MAX_IFACES) {
		if (!valid_iface_name(de->d_name))
			continue;
		int mtu = 0;

		if (read_attr_int(dir_path, de->d_name, "mtu", &mtu) != 0 || mtu <= 0 || mtu > 65536)
			continue;

		struct net_iface_info *inf = &out->ifaces[out->count];

		memset(inf, 0, sizeof(*inf));
		snprintf(inf->name, sizeof(inf->name), "%.31s", de->d_name);
		inf->mtu = mtu;
		inf->carrier = -1;
		inf->speed_mbps = -1;

		if (read_attr_str(dir_path, inf->name, "operstate", inf->state, sizeof(inf->state)) != 0 ||
		    !inf->state[0])
			snprintf(inf->state, sizeof(inf->state), "unknown");

		int car = -1;

		if (read_attr_int(dir_path, inf->name, "carrier", &car) == 0 && (car == 0 || car == 1))
			inf->carrier = car;

		int is_down = (inf->carrier == 0) ||
			      !strcmp(inf->state, "down") ||
			      !strcmp(inf->state, "dormant") ||
			      !strcmp(inf->state, "notpresent") ||
			      !strcmp(inf->state, "lowerlayerdown");

		int spd = 0;

		if (is_down) {
			inf->speed_mbps = 0;
		} else if (read_attr_int(dir_path, inf->name, "speed", &spd) == 0 &&
			   spd > 0 && spd <= 400000) {
			inf->speed_mbps = spd;
		} else {
			inf->speed_mbps = -1;
		}

		char dup[16] = "";

		if (!is_down && read_attr_str(dir_path, inf->name, "duplex", dup, sizeof(dup)) == 0 &&
		    (!strcmp(dup, "full") || !strcmp(dup, "half")))
			snprintf(inf->duplex, sizeof(inf->duplex), "%s", dup);

		assign_role(inf);
		out->count++;
	}
	closedir(d);

	if (out->count > 1)
		qsort(out->ifaces, (size_t)out->count, sizeof(out->ifaces[0]), cmp_iface);

	/* Only query live OS IPv4 addresses when inspecting real /sys/class/net so deterministic
	 * tests using a temporary --net-dir never leak host IPs. */
	if (strcmp(dir_path, "/sys/class/net") == 0)
		populate_ipv4_addrs(out);

	for (int i = 0; i < out->count; i++) {
		if (strcmp(out->ifaces[i].name, "eth1") == 0) {
			out->eth1_mbps = out->ifaces[i].speed_mbps;
			out->eth1_mtu = out->ifaces[i].mtu;
			break;
		}
	}
	return out->count;
}
