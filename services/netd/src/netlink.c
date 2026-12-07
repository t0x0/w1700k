// SPDX-License-Identifier: MIT
/*
 * Linux Netlink, raw packet sockets, interface/route configuration, IRQ affinity,
 * udhcpd process supervision, and atomic /run/w1700k-net/ state writers.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "netd.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef IFF_LOWER_UP
#define IFF_LOWER_UP (1u << 16)
#endif

static int write_sysfs(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);

	if (fd < 0)
		return -1;
	size_t n = strlen(val);
	ssize_t w = write(fd, val, n);

	close(fd);
	return (w == (ssize_t)n) ? 0 : -1;
}

static int read_sysfs_line(const char *path, char *buf, size_t cap)
{
	FILE *f = fopen(path, "r");

	if (!f)
		return -1;
	if (!fgets(buf, (int)cap, f)) {
		fclose(f);
		return -1;
	}
	fclose(f);
	size_t n = strlen(buf);

	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
		buf[--n] = '\0';
	return 0;
}

/* Fork/exec `ip ...` without shell invocation. */
static int run_ip_cmd(char *const argv[])
{
	pid_t pid = fork();

	if (pid < 0)
		return -1;
	if (pid == 0) {
		signal(SIGPIPE, SIG_DFL);
		int dn = open("/dev/null", O_RDWR);

		if (dn >= 0) {
			dup2(dn, STDIN_FILENO);
			dup2(dn, STDOUT_FILENO);
			dup2(dn, STDERR_FILENO);
			if (dn > 2)
				close(dn);
		}
		execv("/sbin/ip", argv);
		execv("/usr/sbin/ip", argv);
		execv("/bin/ip", argv);
		execvp("ip", argv);
		_exit(127);
	}
	int st = 0;

	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

int netd_sys_init_kernel(void)
{
	/* Loose reverse-path filtering for multi-interface SSH/HTTP hygiene (§7.5 #2). */
	write_sysfs("/proc/sys/net/ipv4/conf/all/rp_filter", "2\n");
	write_sysfs("/proc/sys/net/ipv4/conf/default/rp_filter", "2\n");

	/* Bring eth0 (DSA CPU master for lan3/lan4) admin-UP with NO IP (§7.1 #1). */
	if (if_nametoindex("eth0") > 0)
		netd_sys_link_up("eth0", NETD_DEFAULT_MTU);

	/* Pin all airoha_eth QDMA IRQs to CPU 0 away from SDR worker CPUs. */
	FILE *f = fopen("/proc/interrupts", "r");

	if (f) {
		char line[512];

		while (fgets(line, sizeof(line), f)) {
			if (!strstr(line, "airoha_eth"))
				continue;
			char *p = line;

			while (*p && isspace((unsigned char)*p))
				p++;
			char *colon = strchr(p, ':');

			if (!colon || colon == p)
				continue;
			*colon = '\0';
			int ok = 1;

			for (const char *c = p; *c; c++) {
				if (!isdigit((unsigned char)*c)) {
					ok = 0;
					break;
				}
			}
			if (!ok)
				continue;
			char irq_path[96];

			snprintf(irq_path, sizeof(irq_path), "/proc/irq/%.16s/smp_affinity_list", p);
			write_sysfs(irq_path, "0\n");
		}
		fclose(f);
	}
	return 0;
}

int netd_sys_set_mtu(const char *ifname, uint32_t mtu)
{
	char mstr[16];

	snprintf(mstr, sizeof(mstr), "%u", mtu);
	char *argv[] = { "ip", "link", "set", "dev", (char *)ifname, "mtu", mstr, NULL };

	return run_ip_cmd(argv);
}

int netd_sys_link_up(const char *ifname, uint32_t mtu)
{
	if (mtu >= 576 && mtu <= 9216)
		netd_sys_set_mtu(ifname, mtu);
	char *argv[] = { "ip", "link", "set", "dev", (char *)ifname, "up", NULL };

	return run_ip_cmd(argv);
}

int netd_sys_link_down(const char *ifname)
{
	if (!ifname || !*ifname)
		return -1;
	char *argv[] = { "ip", "link", "set", "dev", (char *)ifname, "down", NULL };

	return run_ip_cmd(argv);
}

/*
 * Prepare an interface for 100% L2-silent passive tap (T2-21 prep):
 * disable IPv6 RS/DAD, flush IPv4 addresses/routes, set IFF_NOARP, then bring link admin-UP.
 */
int netd_sys_prepare_tap_passive(const char *ifname, uint32_t mtu)
{
	if (!ifname || !*ifname)
		return -1;
	char v6path[96];

	snprintf(v6path, sizeof(v6path), "/proc/sys/net/ipv6/conf/%.15s/disable_ipv6", ifname);
	write_sysfs(v6path, "1\n");
	netd_sys_flush_ip(ifname);

	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (fd >= 0) {
		struct ifreq ifr;

		memset(&ifr, 0, sizeof(ifr));
		snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%.15s", ifname);
		if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
			ifr.ifr_flags |= IFF_NOARP;
			(void)ioctl(fd, SIOCSIFFLAGS, &ifr);
		}
		close(fd);
	}
	return netd_sys_link_up(ifname, mtu);
}

int netd_sys_bridge_supported(void)
{
	const char *ov = getenv("W1700K_NETD_BRIDGE_SUPPORTED");

	if (ov && ov[0] == '0' && ov[1] == '\0')
		return 0;
	if (ov && ov[0] == '1' && ov[1] == '\0')
		return 1;
	return (access("/sys/module/bridge", F_OK) == 0 ||
		access("/proc/sys/net/bridge", F_OK) == 0) ? 1 : 0;
}

int netd_sys_bridge_setup(const char *brname, const char *const *slaves, int nslaves)
{
	if (!brname || !*brname || !slaves || nslaves <= 0 || nslaves > NETD_MAX_IFACES)
		return -1;
	for (int i = 0; i < nslaves; i++) {
		if (!slaves[i] || !slaves[i][0] || if_nametoindex(slaves[i]) == 0)
			return -1;
	}

	int created = 0;

	if (if_nametoindex(brname) == 0) {
		char *add_argv[] = { "ip", "link", "add", "name", (char *)brname, "type", "bridge", NULL };

		if (run_ip_cmd(add_argv) != 0)
			return -1;
		created = 1;
	}

	int enslaved = 0;

	for (int i = 0; i < nslaves; i++) {
		netd_sys_flush_ip(slaves[i]);
		char *m_argv[] = { "ip", "link", "set", "dev", (char *)slaves[i], "master", (char *)brname, NULL };

		if (run_ip_cmd(m_argv) != 0)
			goto rollback;
		netd_sys_link_up(slaves[i], NETD_DEFAULT_MTU);
		enslaved++;
	}
	if (netd_sys_link_up(brname, NETD_DEFAULT_MTU) != 0)
		goto rollback;
	return 0;

rollback:
	/* Roll back cleanly so no existing interface is left enslaved to a down/broken bridge. */
	for (int j = enslaved - 1; j >= 0; j--) {
		char *nm_argv[] = { "ip", "link", "set", "dev", (char *)slaves[j], "nomaster", NULL };

		run_ip_cmd(nm_argv);
	}
	if (created) {
		char *del_argv[] = { "ip", "link", "del", "dev", (char *)brname, NULL };

		run_ip_cmd(del_argv);
	}
	return -1;
}

int netd_sys_flush_ip(const char *ifname)
{
	char *rargv[] = { "ip", "route", "flush", "dev", (char *)ifname, NULL };
	char *aargv[] = { "ip", "-4", "address", "flush", "dev", (char *)ifname, NULL };

	run_ip_cmd(rargv);
	return run_ip_cmd(aargv);
}

int netd_sys_apply_ip(const char *ifname, uint32_t ip, uint8_t prefix,
		      int add_ll_alias, int iface_idx)
{
	char cidr[32], ipbuf[20];

	netd_format_ipv4(ip, ipbuf, sizeof(ipbuf));
	snprintf(cidr, sizeof(cidr), "%s/%u", ipbuf, (unsigned)prefix);

	netd_sys_flush_ip(ifname);
	int rc;

	if (prefix <= 30) {
		char *argv[] = {
			"ip", "-4", "address", "replace", cidr, "brd", "+",
			"dev", (char *)ifname, NULL
		};
		rc = run_ip_cmd(argv);
	} else {
		char *argv[] = {
			"ip", "-4", "address", "replace", cidr,
			"dev", (char *)ifname, NULL
		};
		rc = run_ip_cmd(argv);
	}

	if (rc == 0 && add_ll_alias) {
		char ll[32];

		snprintf(ll, sizeof(ll), "169.254.77.%d/16", 1 + (iface_idx & 0x3f));
		char *largv[] = {
			"ip", "-4", "address", "add", ll, "brd", "+",
			"dev", (char *)ifname, NULL
		};

		run_ip_cmd(largv);
	}
	return rc;
}

int netd_sys_update_default_route(const char *ifname, uint32_t gw, uint32_t metric)
{
	char mstr[16];

	snprintf(mstr, sizeof(mstr), "%u", metric);
	if (gw == 0) {
		char *dargv[] = { "ip", "route", "del", "default", "dev", (char *)ifname, NULL };

		run_ip_cmd(dargv);
		return 0;
	}
	char gwbuf[20];

	netd_format_ipv4(gw, gwbuf, sizeof(gwbuf));
	char *argv[] = {
		"ip", "route", "replace", "default", "via", gwbuf,
		"dev", (char *)ifname, "metric", mstr, NULL
	};
	return run_ip_cmd(argv);
}

int netd_sys_read_iface_info(const char *ifname, int *ifindex, uint8_t mac[6],
			     int *have_mac, int *carrier, int *speed_mbps)
{
	unsigned int idx = if_nametoindex(ifname);

	if (idx == 0) {
		if (ifindex)
			*ifindex = -1;
		if (carrier)
			*carrier = 0;
		if (speed_mbps)
			*speed_mbps = -1;
		return -1;
	}
	if (ifindex)
		*ifindex = (int)idx;

	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (fd >= 0) {
		struct ifreq ifr;

		memset(&ifr, 0, sizeof(ifr));
		snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
		if (mac && ioctl(fd, SIOCGIFHWADDR, &ifr) == 0) {
			memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
			if (have_mac)
				*have_mac = 1;
		}
		if (carrier && ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
			*carrier = (ifr.ifr_flags & IFF_RUNNING) ? 1 : 0;
		}
		close(fd);
	}

	char path[96], buf[64];

	if (carrier) {
		snprintf(path, sizeof(path), "/sys/class/net/%.15s/carrier", ifname);
		if (read_sysfs_line(path, buf, sizeof(buf)) == 0)
			*carrier = (buf[0] == '1') ? 1 : 0;
	}
	if (speed_mbps) {
		*speed_mbps = -1;
		snprintf(path, sizeof(path), "/sys/class/net/%.15s/speed", ifname);
		if (read_sysfs_line(path, buf, sizeof(buf)) == 0) {
			long s = strtol(buf, NULL, 10);

			if (s > 0 && s <= 100000)
				*speed_mbps = (int)s;
		}
	}
	return 0;
}

int netd_sys_open_netlink(void)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);

	if (fd < 0)
		return -1;
	struct sockaddr_nl sa;

	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	sa.nl_groups = RTMGRP_LINK;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

int netd_sys_read_netlink(int nl_fd, struct netd_iface *ifaces, int count,
			  uint32_t *changed_mask)
{
	uint8_t buf[8192];
	uint32_t mask = 0;

	for (;;) {
		ssize_t n = recv(nl_fd, buf, sizeof(buf), 0);

		if (n <= 0)
			break;
		for (struct nlmsghdr *nh = (struct nlmsghdr *)buf;
		     NLMSG_OK(nh, (size_t)n);
		     nh = NLMSG_NEXT(nh, n)) {
			if (nh->nlmsg_type == NLMSG_DONE || nh->nlmsg_type == NLMSG_ERROR)
				break;
			if (nh->nlmsg_type != RTM_NEWLINK && nh->nlmsg_type != RTM_DELLINK)
				continue;
			if (nh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
				continue;
			struct ifinfomsg *ifi = NLMSG_DATA(nh);
			int idx = ifi->ifi_index;

			if (idx <= 0)
				continue;
			int lower_up = (nh->nlmsg_type == RTM_NEWLINK) &&
				       ((ifi->ifi_flags & IFF_LOWER_UP) || (ifi->ifi_flags & IFF_RUNNING));

			for (int i = 0; i < count && i < 32; i++) {
				if (ifaces[i].ifindex == idx ||
				    (nh->nlmsg_type == RTM_NEWLINK && ifaces[i].ifindex < 0 &&
				     (int)if_nametoindex(ifaces[i].cfg.name) == idx)) {
					int was_exists = ifaces[i].exists;

					if (nh->nlmsg_type == RTM_DELLINK) {
						ifaces[i].exists = 0;
						ifaces[i].ifindex = -1;
						ifaces[i].carrier = 0;
						mask |= (1u << i);
					} else {
						ifaces[i].ifindex = idx;
						ifaces[i].exists = 1;
						if (!was_exists || ifaces[i].carrier != lower_up) {
							ifaces[i].carrier = lower_up;
							mask |= (1u << i);
						}
					}
				}
			}
		}
	}
	if (changed_mask)
		*changed_mask = mask;
	return 0;
}

/* Open AF_PACKET raw socket bound to ifindex with BPF filter for UDP port 67/68 (DHCP). */
int netd_sys_open_dhcp_raw(int ifindex)
{
	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_IP));

	if (fd < 0)
		return -1;

	/* BPF: IPv4 (0x0800), proto UDP (17), non-fragment, sport == 67 */
	static struct sock_filter dhcp_bpf[] = {
		/* [0] EtherType == 0x0800 */
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0800, 0, 8),
		/* [2] IP proto == UDP (17) */
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 23),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 6),
		/* [4] Not a fragment (frag offset == 0) */
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 20),
		BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x1fff, 4, 0),
		/* [6] X = IP header length */
		BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 14),
		/* [7] UDP src port == 67 (BOOTPS) */
		BPF_STMT(BPF_LD | BPF_H | BPF_IND, 14),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 67, 0, 1),
		/* [9] Accept up to 1500 bytes */
		BPF_STMT(BPF_RET | BPF_K, 1500),
		/* [10] Reject */
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	struct sock_fprog prog = {
		.len = (unsigned short)(sizeof(dhcp_bpf) / sizeof(dhcp_bpf[0])),
		.filter = dhcp_bpf,
	};

	setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog));

	struct sockaddr_ll sll;

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_IP);
	sll.sll_ifindex = ifindex;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

int netd_sys_open_arp_raw(int ifindex)
{
	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ARP));

	if (fd < 0)
		return -1;

	struct sockaddr_ll sll;

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ARP);
	sll.sll_ifindex = ifindex;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

int netd_sys_send_raw(int fd, int ifindex, const uint8_t *frame, size_t len)
{
	if (fd < 0 || ifindex <= 0 || !frame || len < 14)
		return -1;
	struct sockaddr_ll sll;

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = ifindex;
	sll.sll_halen = 6;
	memcpy(sll.sll_addr, frame, 6);
	ssize_t n = sendto(fd, frame, len, 0, (struct sockaddr *)&sll, sizeof(sll));

	return (n == (ssize_t)len) ? 0 : -1;
}

int netd_sys_write_file_atomic(const char *path, const char *text)
{
	char tmp[512];

	if (!path || !text)
		return -1;
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);

	if (n < 0 || (size_t)n >= sizeof(tmp))
		return -1;
	FILE *f = fopen(tmp, "wb");

	if (!f)
		return -1;
	size_t len = strlen(text);
	int err = (fwrite(text, 1, len, f) != len) || ferror(f);
	int cerr = fclose(f);

	if (err || cerr != 0) {
		unlink(tmp);
		return -1;
	}
	if (rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

static void mkdir_p(const char *dir)
{
	char tmp[256];
	size_t n = strlen(dir);

	if (n == 0 || n >= sizeof(tmp))
		return;
	memcpy(tmp, dir, n + 1);
	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			mkdir(tmp, 0755);
			*p = '/';
		}
	}
	mkdir(tmp, 0755);
}

void netd_sys_stop_udhcpd(struct netd_iface *iface)
{
	if (!iface || iface->udhcpd_pid <= 0)
		return;
	pid_t pid = iface->udhcpd_pid;

	kill(pid, SIGTERM);
	for (int i = 0; i < 20; i++) {
		int st = 0;
		pid_t r = waitpid(pid, &st, WNOHANG);

		if (r == pid || (r < 0 && errno == ECHILD)) {
			iface->udhcpd_pid = -1;
			return;
		}
		usleep(10000);
	}
	kill(pid, SIGKILL);
	int st = 0;

	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	iface->udhcpd_pid = -1;
}

int netd_sys_start_udhcpd(struct netd_iface *iface, const struct netd_config *cfg,
			  const char *run_dir)
{
	if (!iface || !cfg || !run_dir)
		return -1;
	netd_sys_stop_udhcpd(iface);

	char ifdir[256], conf_path[300], lease_path[300], conf_buf[1024];

	snprintf(ifdir, sizeof(ifdir), "%.200s/%.15s", run_dir, iface->cfg.name);
	mkdir_p(ifdir);
	snprintf(conf_path, sizeof(conf_path), "%.255s/udhcpd.conf", ifdir);
	snprintf(lease_path, sizeof(lease_path), "%.255s/leases", ifdir);

	if (netd_format_udhcpd_conf(iface, run_dir, cfg, conf_buf, sizeof(conf_buf)) < 0)
		return -1;
	if (netd_sys_write_file_atomic(conf_path, conf_buf) != 0)
		return -1;

	/* Ensure leases file exists */
	int lfd = open(lease_path, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);

	if (lfd >= 0)
		close(lfd);

	pid_t pid = fork();

	if (pid < 0)
		return -1;
	if (pid == 0) {
		signal(SIGPIPE, SIG_DFL);
		int dn = open("/dev/null", O_RDWR);

		if (dn >= 0) {
			dup2(dn, STDIN_FILENO);
			dup2(dn, STDOUT_FILENO);
			dup2(dn, STDERR_FILENO);
			if (dn > 2)
				close(dn);
		}
		char *argv[] = { "udhcpd", "-f", conf_path, NULL };

		execv("/usr/sbin/udhcpd", argv);
		execv("/sbin/udhcpd", argv);
		execvp("udhcpd", argv);
		_exit(127);
	}
	iface->udhcpd_pid = pid;
	return 0;
}

int netd_sys_count_udhcpd_leases(const char *run_dir, const char *ifname)
{
	char path[300];
	struct stat st;

	snprintf(path, sizeof(path), "%.200s/%.15s/leases", run_dir, ifname);
	if (stat(path, &st) != 0 || st.st_size <= 8)
		return 0;
	/* BusyBox udhcpd lease file: 8-byte timestamp header + N * 36-byte dyn_lease records */
	return (int)((st.st_size - 8) / 36);
}

int netd_sys_write_iface_env(const struct netd_iface *iface, const char *run_dir)
{
	char path[300], buf[512], ipbuf[20], gwbuf[20];

	mkdir_p(run_dir);
	snprintf(path, sizeof(path), "%.240s/%.15s.env", run_dir, iface->cfg.name);
	if (iface->ip)
		netd_format_ipv4(iface->ip, ipbuf, sizeof(ipbuf));
	else
		ipbuf[0] = '\0';
	if (iface->gateway)
		netd_format_ipv4(iface->gateway, gwbuf, sizeof(gwbuf));
	else
		gwbuf[0] = '\0';

	snprintf(buf, sizeof(buf),
		 "IFACE=%s\n"
		 "ROLE=%s\n"
		 "MODE=%s\n"
		 "CONFIG_MODE=%s\n"
		 "STATE=%s\n"
		 "IP=%s\n"
		 "PREFIX=%u\n"
		 "GATEWAY=%s\n"
		 "MTU=%u\n"
		 "SPEED_MBPS=%d\n"
		 "%s",
		 iface->cfg.name,
		 iface->cfg.role,
		 netd_mode_name(iface->cfg.mode),
		 iface->cfg.config_mode[0] ? iface->cfg.config_mode : netd_mode_name(iface->cfg.mode),
		 netd_state_name(iface->state),
		 ipbuf,
		 (unsigned)iface->prefix,
		 gwbuf,
		 iface->mtu,
		 iface->speed_mbps,
		 iface->cfg.bridge_unsupported ? "WARNING=bridge_unsupported\n" : "");
	return netd_sys_write_file_atomic(path, buf);
}

int netd_sys_write_state_json(const struct netd_iface *ifaces, int count,
			      const struct netd_mdns_ctx *mdns,
			      const struct netd_config *cfg,
			      const char *run_dir)
{
	char path[300];
	char buf[8192];
	size_t pos = 0;

	mkdir_p(run_dir);
	snprintf(path, sizeof(path), "%.240s/state.json", run_dir);

	char flabel[NETD_HOST_MAX];

	if (mdns->leader.conflict_suffix >= 2)
		snprintf(flabel, sizeof(flabel), "%.48s-%d",
			 mdns->leader.alias[0] ? mdns->leader.alias : "w1700k",
			 mdns->leader.conflict_suffix);
	else
		snprintf(flabel, sizeof(flabel), "%.56s",
			 mdns->leader.alias[0] ? mdns->leader.alias : "w1700k");

	int w = snprintf(buf + pos, sizeof(buf) - pos,
			 "{\"mode\":\"%s\",\"mdns\":%s,\"llmnr\":%s,\"netbios\":%s,"
			 "\"hostname\":\"%s.local\",\"perm_hostname\":\"%s.local\","
			 "\"leader\":%s,\"mesh_active\":%s,"
			 "\"bridge_supported\":%s,\"warnings\":[%s],\"interfaces\":[",
			 netd_mode_name(cfg->global_mode),
			 cfg->mdns_enable ? "true" : "false",
			 cfg->llmnr_enable ? "true" : "false",
			 cfg->netbios_enable ? "true" : "false",
			 flabel, mdns->perm_host,
			 mdns->leader.is_leader ? "true" : "false",
			 mdns->leader.mesh_active ? "true" : "false",
			 cfg->bridge_supported ? "true" : "false",
			 cfg->bridge_warning ? "\"bridge_unsupported\"" : "");

	if (w < 0 || (size_t)w >= sizeof(buf) - pos)
		return -1;
	pos += (size_t)w;

	for (int i = 0; i < count; i++) {
		const struct netd_iface *ic = &ifaces[i];
		char ipbuf[20] = "", gwbuf[20] = "";

		if (ic->ip)
			netd_format_ipv4(ic->ip, ipbuf, sizeof(ipbuf));
		if (ic->gateway)
			netd_format_ipv4(ic->gateway, gwbuf, sizeof(gwbuf));
		int leases = (ic->state == NET_FALLBACK_SERVER || ic->state == NET_STATIC_ONLY)
			     ? netd_sys_count_udhcpd_leases(run_dir, ic->cfg.name) : 0;
		const char *cmode = ic->cfg.config_mode[0] ? ic->cfg.config_mode : netd_mode_name(ic->cfg.mode);

		w = snprintf(buf + pos, sizeof(buf) - pos,
			     "%s{\"name\":\"%s\",\"role\":\"%s\",\"mode\":\"%s\","
			     "\"config_mode\":\"%s\",\"state\":\"%s\",\"carrier\":%s,\"ip\":%s%s%s,"
			     "\"prefix\":%u,\"gateway\":%s%s%s,\"mtu\":%u,"
			     "\"speed_mbps\":%d,\"dhcp_server\":%s,\"leases\":%d,\"metric\":%u%s}",
			     i > 0 ? "," : "",
			     ic->cfg.name, ic->cfg.role, netd_mode_name(ic->cfg.mode),
			     cmode,
			     netd_state_name(ic->state),
			     ic->carrier ? "true" : "false",
			     ipbuf[0] ? "\"" : "", ipbuf[0] ? ipbuf : "null", ipbuf[0] ? "\"" : "",
			     (unsigned)ic->prefix,
			     gwbuf[0] ? "\"" : "", gwbuf[0] ? gwbuf : "null", gwbuf[0] ? "\"" : "",
			     ic->mtu, ic->speed_mbps,
			     ic->udhcpd_pid > 0 ? "true" : "false",
			     leases, ic->cfg.metric,
			     ic->cfg.bridge_unsupported ? ",\"warning\":\"bridge_unsupported\"" : "");
		if (w < 0 || (size_t)w >= sizeof(buf) - pos)
			return -1;
		pos += (size_t)w;
	}

	w = snprintf(buf + pos, sizeof(buf) - pos, "]}\n");
	if (w < 0 || (size_t)w >= sizeof(buf) - pos)
		return -1;
	return netd_sys_write_file_atomic(path, buf);
}

/* ---- Multicast / PKTINFO UDP sockets for mDNS, LLMNR, NetBIOS -------------------------------- */

int netd_sys_open_multicast_udp(uint16_t port, uint32_t mcast_ip)
{
	(void)mcast_ip;
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
	setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
	setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));
	unsigned char ttl = 255;

	setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
	unsigned char loop = 0;

	setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));

	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

int netd_sys_join_multicast(int fd, uint32_t mcast_ip, int ifindex)
{
	if (fd < 0 || ifindex <= 0)
		return -1;
	struct ip_mreqn mreq;

	memset(&mreq, 0, sizeof(mreq));
	mreq.imr_multiaddr.s_addr = htonl(mcast_ip);
	mreq.imr_address.s_addr = htonl(INADDR_ANY);
	mreq.imr_ifindex = ifindex;
	return setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
}

int netd_sys_open_udp_bind(uint16_t port)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
	setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));

	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = htonl(INADDR_ANY);
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

int netd_sys_recv_pktinfo(int fd, uint8_t *buf, size_t cap,
			  uint32_t *src_ip, uint16_t *src_port, int *ifindex)
{
	struct sockaddr_in sa;
	struct iovec iov = { .iov_base = buf, .iov_len = cap };
	uint8_t ctrl[128];
	struct msghdr msg;

	memset(&msg, 0, sizeof(msg));
	msg.msg_name = &sa;
	msg.msg_namelen = sizeof(sa);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = ctrl;
	msg.msg_controllen = sizeof(ctrl);

	ssize_t n = recvmsg(fd, &msg, 0);

	if (n <= 0)
		return (int)n;
	if (src_ip)
		*src_ip = ntohl(sa.sin_addr.s_addr);
	if (src_port)
		*src_port = ntohs(sa.sin_port);
	if (ifindex)
		*ifindex = -1;

	for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; ) {
		if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO &&
		    cm->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
			struct in_pktinfo pi;

			memcpy(&pi, CMSG_DATA(cm), sizeof(pi));
			if (ifindex)
				*ifindex = pi.ipi_ifindex;
			break;
		}
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
		cm = CMSG_NXTHDR(&msg, cm);
#pragma GCC diagnostic pop
	}
	return (int)n;
}

int netd_sys_send_udp_if(int fd, int ifindex, uint32_t dst_ip, uint16_t dst_port,
			 const uint8_t *buf, size_t len)
{
	if (fd < 0 || ifindex <= 0 || !buf || len == 0)
		return -1;
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(dst_port);
	sa.sin_addr.s_addr = htonl(dst_ip);

	struct iovec iov = { .iov_base = (void *)buf, .iov_len = len };
	uint8_t ctrl[CMSG_SPACE(sizeof(struct in_pktinfo))];
	struct msghdr msg;

	memset(&msg, 0, sizeof(msg));
	memset(ctrl, 0, sizeof(ctrl));
	msg.msg_name = &sa;
	msg.msg_namelen = sizeof(sa);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = ctrl;
	msg.msg_controllen = sizeof(ctrl);

	struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);

	cm->cmsg_level = IPPROTO_IP;
	cm->cmsg_type = IP_PKTINFO;
	cm->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
	struct in_pktinfo pi;

	memset(&pi, 0, sizeof(pi));
	pi.ipi_ifindex = ifindex;
	memcpy(CMSG_DATA(cm), &pi, sizeof(pi));

	ssize_t n = sendmsg(fd, &msg, 0);

	return (n == (ssize_t)len) ? 0 : -1;
}
