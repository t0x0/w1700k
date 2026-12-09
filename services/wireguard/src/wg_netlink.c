// SPDX-License-Identifier: MIT
/*
 * Zero-dependency Linux RTNETLINK + Generic Netlink WireGuard driver.
 * Talks directly to the in-kernel WireGuard module (CONFIG_WIREGUARD=y/m)
 * without requiring external `wg` or `iproute2` binaries.
 */
#define _GNU_SOURCE
#include "wg.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Official Linux UAPI WireGuard Generic Netlink definitions (<linux/wireguard.h>) */
#define W17_WG_GENL_NAME    "wireguard"
#define W17_WG_GENL_VERSION 1

enum {
	W17_WG_CMD_GET_DEVICE = 0,
	W17_WG_CMD_SET_DEVICE = 1,
};

enum {
	W17_WGDEVICE_F_REPLACE_PEERS = 1u << 0,
};

enum {
	W17_WGDEVICE_A_UNSPEC = 0,
	W17_WGDEVICE_A_IFINDEX = 1,
	W17_WGDEVICE_A_IFNAME = 2,
	W17_WGDEVICE_A_PRIVATE_KEY = 3,
	W17_WGDEVICE_A_PUBLIC_KEY = 4,
	W17_WGDEVICE_A_FLAGS = 5,
	W17_WGDEVICE_A_LISTEN_PORT = 6,
	W17_WGDEVICE_A_FWMARK = 7,
	W17_WGDEVICE_A_PEERS = 8,
};

enum {
	W17_WGPEER_F_REMOVE_ME = 1u << 0,
	W17_WGPEER_F_REPLACE_ALLOWEDIPS = 1u << 1,
};

enum {
	W17_WGPEER_A_UNSPEC = 0,
	W17_WGPEER_A_PUBLIC_KEY = 1,
	W17_WGPEER_A_PRESHARED_KEY = 2,
	W17_WGPEER_A_FLAGS = 3,
	W17_WGPEER_A_ENDPOINT = 4,
	W17_WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL = 5,
	W17_WGPEER_A_LAST_HANDSHAKE_TIME = 6,
	W17_WGPEER_A_RX_BYTES = 7,
	W17_WGPEER_A_TX_BYTES = 8,
	W17_WGPEER_A_ALLOWEDIPS = 9,
	W17_WGPEER_A_PROTOCOL_VERSION = 10,
};

enum {
	W17_WGALLOWEDIP_A_UNSPEC = 0,
	W17_WGALLOWEDIP_A_FAMILY = 1,
	W17_WGALLOWEDIP_A_IPADDR = 2,
	W17_WGALLOWEDIP_A_CIDR_MASK = 3,
};

struct w17_timespec64 {
	int64_t tv_sec;
	int64_t tv_nsec;
};

/* ---- Netlink message builder helpers --------------------------------------------------------- */

struct nl_buf {
	uint8_t data[8192];
	size_t cap;
};

static struct nlmsghdr *nl_hdr(struct nl_buf *b)
{
	return (struct nlmsghdr *)(void *)b->data;
}

static int nl_put_attr(struct nl_buf *b, uint16_t type, const void *val, size_t len)
{
	struct nlmsghdr *nh = nl_hdr(b);
	size_t aligned = NLMSG_ALIGN(nh->nlmsg_len);
	size_t alen = NLA_HDRLEN + len;

	if (aligned + NLA_ALIGN(alen) > b->cap)
		return -1;
	struct nlattr *nla = (struct nlattr *)(void *)(b->data + aligned);

	nla->nla_len = (uint16_t)alen;
	nla->nla_type = type;
	if (len > 0 && val)
		memcpy((uint8_t *)nla + NLA_HDRLEN, val, len);
	nh->nlmsg_len = (uint32_t)(aligned + NLA_ALIGN(alen));
	return 0;
}

static int nl_put_str(struct nl_buf *b, uint16_t type, const char *s)
{
	return nl_put_attr(b, type, s, strlen(s) + 1);
}

static int nl_put_u16(struct nl_buf *b, uint16_t type, uint16_t v)
{
	return nl_put_attr(b, type, &v, sizeof(v));
}

static int nl_put_u32(struct nl_buf *b, uint16_t type, uint32_t v)
{
	return nl_put_attr(b, type, &v, sizeof(v));
}

static int nl_put_u8(struct nl_buf *b, uint16_t type, uint8_t v)
{
	return nl_put_attr(b, type, &v, sizeof(v));
}

static struct nlattr *nl_nest_start(struct nl_buf *b, uint16_t type)
{
	struct nlmsghdr *nh = nl_hdr(b);
	size_t aligned = NLMSG_ALIGN(nh->nlmsg_len);

	if (aligned + NLA_HDRLEN > b->cap)
		return NULL;
	struct nlattr *nla = (struct nlattr *)(void *)(b->data + aligned);

	nla->nla_type = type | NLA_F_NESTED;
	nla->nla_len = NLA_HDRLEN;
	nh->nlmsg_len = (uint32_t)(aligned + NLA_HDRLEN);
	return nla;
}

static void nl_nest_end(struct nl_buf *b, struct nlattr *start)
{
	if (!start)
		return;
	struct nlmsghdr *nh = nl_hdr(b);
	size_t off = (size_t)((uint8_t *)start - b->data);

	start->nla_len = (uint16_t)(nh->nlmsg_len - off);
}

static int nl_open(int proto)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, proto);

	if (fd < 0)
		return -1;
	struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };

	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	struct sockaddr_nl sa;

	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int nl_talk_ack(int fd, struct nl_buf *req, int *err_out)
{
	if (err_out)
		*err_out = 0;
	struct sockaddr_nl dst;

	memset(&dst, 0, sizeof(dst));
	dst.nl_family = AF_NETLINK;
	struct nlmsghdr *nh = nl_hdr(req);

	if (sendto(fd, req->data, nh->nlmsg_len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
		if (err_out)
			*err_out = errno;
		return -1;
	}
	uint8_t rbuf[4096] __attribute__((aligned(4)));

	for (;;) {
		ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (err_out)
				*err_out = errno;
			return -1;
		}
		for (struct nlmsghdr *h = (struct nlmsghdr *)(void *)rbuf;
		     NLMSG_OK(h, (unsigned int)n);
		     h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_ERROR) {
				if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
					if (err_out)
						*err_out = EPROTO;
					return -1;
				}
				struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(h);

				if (e->error == 0)
					return 0;
				if (err_out)
					*err_out = -e->error;
				return -1;
			}
			if (h->nlmsg_type == NLMSG_DONE)
				return 0;
		}
	}
}

/* Resolve Generic Netlink family ID for "wireguard". Returns >0 on success, -1 if unavailable. */
static int wg_genl_family_id(void)
{
	int fd = nl_open(NETLINK_GENERIC);

	if (fd < 0)
		return -1;
	struct nl_buf *req = calloc(1, sizeof(*req));

	if (!req) {
		close(fd);
		return -1;
	}
	req->cap = sizeof(req->data);
	struct nlmsghdr *nh = nl_hdr(req);

	nh->nlmsg_type = GENL_ID_CTRL;
	nh->nlmsg_flags = NLM_F_REQUEST;
	nh->nlmsg_seq = 1;
	nh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
	struct genlmsghdr *gh = (struct genlmsghdr *)NLMSG_DATA(nh);

	gh->cmd = CTRL_CMD_GETFAMILY;
	gh->version = 1;
	(void)nl_put_str(req, CTRL_ATTR_FAMILY_NAME, W17_WG_GENL_NAME);

	struct sockaddr_nl dst;

	memset(&dst, 0, sizeof(dst));
	dst.nl_family = AF_NETLINK;
	int fam_id = -1;

	if (sendto(fd, req->data, nh->nlmsg_len, 0, (struct sockaddr *)&dst, sizeof(dst)) > 0) {
		uint8_t rbuf[4096] __attribute__((aligned(4)));
		ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);

		if (n > 0) {
			for (struct nlmsghdr *h = (struct nlmsghdr *)(void *)rbuf;
			     NLMSG_OK(h, (unsigned int)n);
			     h = NLMSG_NEXT(h, n)) {
				if (h->nlmsg_type == NLMSG_ERROR)
					break;
				if (h->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
					continue;
				size_t rem = h->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
				const uint8_t *ap = (const uint8_t *)NLMSG_DATA(h) + GENL_HDRLEN;

				while (rem >= NLA_HDRLEN) {
					const struct nlattr *a = (const struct nlattr *)(const void *)ap;

					if (a->nla_len < NLA_HDRLEN || a->nla_len > rem)
						break;
					if ((a->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID &&
					    a->nla_len >= NLA_HDRLEN + 2) {
						uint16_t id = 0;

						memcpy(&id, ap + NLA_HDRLEN, 2);
						fam_id = (int)id;
						break;
					}
					size_t step = NLA_ALIGN(a->nla_len);

					if (step > rem)
						break;
					ap += step;
					rem -= step;
				}
			}
		}
	}
	free(req);
	close(fd);
	return fam_id;
}

int wg_kernel_supported(void)
{
	return wg_genl_family_id() > 0 ? 1 : 0;
}

/* ---- RTNETLINK link / addr / route operations ------------------------------------------------ */

static int rt_create_wg_link(int rfd, const char *ifname, int *err_out)
{
	struct nl_buf *req = calloc(1, sizeof(*req));

	if (!req)
		return -1;
	req->cap = sizeof(req->data);
	struct nlmsghdr *nh = nl_hdr(req);

	nh->nlmsg_type = RTM_NEWLINK;
	nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
	nh->nlmsg_seq = 1;
	nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	struct ifinfomsg *ifi = (struct ifinfomsg *)NLMSG_DATA(nh);

	ifi->ifi_family = AF_UNSPEC;
	(void)nl_put_str(req, IFLA_IFNAME, ifname);
	struct nlattr *li = nl_nest_start(req, IFLA_LINKINFO);

	(void)nl_put_str(req, IFLA_INFO_KIND, "wireguard");
	nl_nest_end(req, li);

	int err = 0;
	int rc = nl_talk_ack(rfd, req, &err);

	free(req);
	if (rc != 0 && err == EEXIST)
		return 0;
	if (err_out)
		*err_out = err;
	return rc;
}

static int rt_set_link_up_mtu(int rfd, unsigned int ifidx, int mtu, int *err_out)
{
	struct nl_buf *req = calloc(1, sizeof(*req));

	if (!req)
		return -1;
	req->cap = sizeof(req->data);
	struct nlmsghdr *nh = nl_hdr(req);

	nh->nlmsg_type = RTM_SETLINK;
	nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	nh->nlmsg_seq = 2;
	nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	struct ifinfomsg *ifi = (struct ifinfomsg *)NLMSG_DATA(nh);

	ifi->ifi_family = AF_UNSPEC;
	ifi->ifi_index = (int)ifidx;
	ifi->ifi_flags = IFF_UP;
	ifi->ifi_change = IFF_UP;
	if (mtu >= 1280 && mtu <= 9000)
		(void)nl_put_u32(req, IFLA_MTU, (uint32_t)mtu);

	int rc = nl_talk_ack(rfd, req, err_out);

	free(req);
	return rc;
}

static int rt_add_addr(int rfd, unsigned int ifidx, const struct wg_cidr *addr, int *err_out)
{
	struct nl_buf *req = calloc(1, sizeof(*req));

	if (!req)
		return -1;
	req->cap = sizeof(req->data);
	struct nlmsghdr *nh = nl_hdr(req);

	nh->nlmsg_type = RTM_NEWADDR;
	nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
	nh->nlmsg_seq = 3;
	nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
	struct ifaddrmsg *ifa = (struct ifaddrmsg *)NLMSG_DATA(nh);

	ifa->ifa_family = (uint8_t)addr->family;
	ifa->ifa_prefixlen = addr->prefix;
	ifa->ifa_scope = RT_SCOPE_UNIVERSE;
	ifa->ifa_index = ifidx;
	size_t alen = (addr->family == AF_INET6) ? 16u : 4u;

	(void)nl_put_attr(req, IFA_LOCAL, addr->ip, alen);
	(void)nl_put_attr(req, IFA_ADDRESS, addr->ip, alen);

	int err = 0;
	int rc = nl_talk_ack(rfd, req, &err);

	free(req);
	if (rc != 0 && err == EEXIST)
		return 0;
	if (err_out)
		*err_out = err;
	return rc;
}

static void mask_cidr_ip(uint8_t dst[16], const struct wg_cidr *c)
{
	size_t bytes = (c->family == AF_INET6) ? 16u : 4u;

	memset(dst, 0, 16);
	memcpy(dst, c->ip, bytes);
	for (size_t i = 0; i < bytes; i++) {
		int bit_start = (int)(i * 8);

		if (c->prefix <= bit_start) {
			dst[i] = 0;
		} else if (c->prefix < bit_start + 8) {
			int keep = c->prefix - bit_start;
			uint8_t mask = (uint8_t)(0xffu << (8 - keep));

			dst[i] &= mask;
		}
	}
}

static int rt_add_route(int rfd, unsigned int ifidx, const struct wg_cidr *cidr, int *err_out)
{
	struct nl_buf *req = calloc(1, sizeof(*req));

	if (!req)
		return -1;
	req->cap = sizeof(req->data);
	struct nlmsghdr *nh = nl_hdr(req);

	nh->nlmsg_type = RTM_NEWROUTE;
	nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
	nh->nlmsg_seq = 4;
	nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
	struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nh);

	rtm->rtm_family = (uint8_t)cidr->family;
	rtm->rtm_dst_len = cidr->prefix;
	rtm->rtm_table = RT_TABLE_MAIN;
	rtm->rtm_protocol = RTPROT_BOOT;
	rtm->rtm_scope = RT_SCOPE_LINK;
	rtm->rtm_type = RTN_UNICAST;

	if (cidr->prefix > 0) {
		uint8_t net[16];
		size_t alen = (cidr->family == AF_INET6) ? 16u : 4u;

		mask_cidr_ip(net, cidr);
		(void)nl_put_attr(req, RTA_DST, net, alen);
	}
	(void)nl_put_u32(req, RTA_OIF, (uint32_t)ifidx);

	int err = 0;
	int rc = nl_talk_ack(rfd, req, &err);

	free(req);
	if (rc != 0 && err == EEXIST)
		return 0;
	if (err_out)
		*err_out = err;
	return rc;
}

static int resolve_endpoint(const char *ep, struct sockaddr_storage *ss_out, socklen_t *len_out)
{
	char host[128];
	uint16_t port = 0;

	if (wg_parse_endpoint(ep, host, sizeof(host), &port) != 0)
		return -1;
	char port_str[16];

	snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
	struct addrinfo hints, *res = NULL;

	memset(&hints, 0, sizeof(hints));
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_family = AF_UNSPEC;
	if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res)
		return -1;
	if (res->ai_addrlen > sizeof(*ss_out)) {
		freeaddrinfo(res);
		return -1;
	}
	memset(ss_out, 0, sizeof(*ss_out));
	memcpy(ss_out, res->ai_addr, res->ai_addrlen);
	*len_out = res->ai_addrlen;
	freeaddrinfo(res);
	return 0;
}

int wg_iface_up(const struct wg_config *cfg, char *err, size_t err_cap)
{
	if (err && err_cap)
		err[0] = '\0';
	if (wg_config_validate(cfg, 1, err, err_cap) != 0)
		return -1;

	int fam_id = wg_genl_family_id();

	if (fam_id <= 0) {
		if (err && err_cap)
			snprintf(err, err_cap,
				 "kernel lacks CONFIG_WIREGUARD (rebuild/flash system image with CONFIG_WIREGUARD=y)");
		return -1;
	}

	uint8_t priv[WG_KEY_LEN], peer_pub[WG_KEY_LEN], psk[WG_KEY_LEN];
	int has_psk = 0;

	if (wg_b64_decode(cfg->private_key, priv) != 0 ||
	    wg_b64_decode(cfg->peer_public_key, peer_pub) != 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "invalid base64 key");
		return -1;
	}
	if (cfg->preshared_key[0]) {
		if (wg_b64_decode(cfg->preshared_key, psk) != 0) {
			wg_secure_zero(priv, sizeof(priv));
			if (err && err_cap)
				snprintf(err, err_cap, "invalid preshared_key");
			return -1;
		}
		has_psk = 1;
	}

	struct wg_cidr if_addr;
	struct wg_cidr allowed[WG_ALLOWED_MAX];
	size_t n_allowed = 0;

	if (wg_parse_cidr(cfg->address, &if_addr) != 0 ||
	    wg_parse_allowed_ips(cfg->allowed_ips, allowed, WG_ALLOWED_MAX, &n_allowed) != 0) {
		wg_secure_zero(priv, sizeof(priv));
		wg_secure_zero(psk, sizeof(psk));
		if (err && err_cap)
			snprintf(err, err_cap, "invalid CIDR configuration");
		return -1;
	}

	struct sockaddr_storage ep_ss;
	socklen_t ep_len = 0;
	int has_ep = 0;

	if (cfg->endpoint[0]) {
		if (resolve_endpoint(cfg->endpoint, &ep_ss, &ep_len) != 0) {
			wg_secure_zero(priv, sizeof(priv));
			wg_secure_zero(psk, sizeof(psk));
			if (err && err_cap)
				snprintf(err, err_cap, "failed to resolve endpoint '%s'", cfg->endpoint);
			return -1;
		}
		has_ep = 1;
	}

	int rfd = nl_open(NETLINK_ROUTE);
	int gfd = nl_open(NETLINK_GENERIC);
	int nl_err = 0;
	int rc = -1;

	if (rfd < 0 || gfd < 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "netlink socket error: %s", strerror(errno));
		goto cleanup;
	}
	/* Recreate link cleanly when re-applying so stale IPs, routes, and listen_port are flushed */
	if (if_nametoindex(cfg->ifname) != 0)
		(void)wg_iface_down(cfg->ifname, NULL, 0);
	if (rt_create_wg_link(rfd, cfg->ifname, &nl_err) != 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "failed to create %s: %s", cfg->ifname, strerror(nl_err));
		goto cleanup;
	}
	unsigned int ifidx = if_nametoindex(cfg->ifname);

	if (ifidx == 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "interface %s not found after creation", cfg->ifname);
		goto cleanup;
	}

	/* Configure device + peer via WireGuard Generic Netlink */
	struct nl_buf *greq = calloc(1, sizeof(*greq));

	if (!greq)
		goto cleanup;
	greq->cap = sizeof(greq->data);
	struct nlmsghdr *nh = nl_hdr(greq);

	nh->nlmsg_type = (uint16_t)fam_id;
	nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	nh->nlmsg_seq = 10;
	nh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
	struct genlmsghdr *gh = (struct genlmsghdr *)NLMSG_DATA(nh);

	gh->cmd = W17_WG_CMD_SET_DEVICE;
	gh->version = W17_WG_GENL_VERSION;
	(void)nl_put_str(greq, W17_WGDEVICE_A_IFNAME, cfg->ifname);
	(void)nl_put_attr(greq, W17_WGDEVICE_A_PRIVATE_KEY, priv, WG_KEY_LEN);
	(void)nl_put_u32(greq, W17_WGDEVICE_A_FLAGS, W17_WGDEVICE_F_REPLACE_PEERS);
	(void)nl_put_u16(greq, W17_WGDEVICE_A_LISTEN_PORT, (uint16_t)cfg->listen_port);

	struct nlattr *peers_nest = nl_nest_start(greq, W17_WGDEVICE_A_PEERS);
	struct nlattr *peer0 = nl_nest_start(greq, 0);

	(void)nl_put_attr(greq, W17_WGPEER_A_PUBLIC_KEY, peer_pub, WG_KEY_LEN);
	if (has_psk)
		(void)nl_put_attr(greq, W17_WGPEER_A_PRESHARED_KEY, psk, WG_KEY_LEN);
	(void)nl_put_u32(greq, W17_WGPEER_A_FLAGS, W17_WGPEER_F_REPLACE_ALLOWEDIPS);
	if (has_ep)
		(void)nl_put_attr(greq, W17_WGPEER_A_ENDPOINT, &ep_ss, ep_len);
	(void)nl_put_u16(greq, W17_WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
			 (uint16_t)cfg->persistent_keepalive);

	struct nlattr *aips_nest = nl_nest_start(greq, W17_WGPEER_A_ALLOWEDIPS);

	for (size_t i = 0; i < n_allowed; i++) {
		struct nlattr *ae = nl_nest_start(greq, (uint16_t)i);

		(void)nl_put_u16(greq, W17_WGALLOWEDIP_A_FAMILY, (uint16_t)allowed[i].family);
		(void)nl_put_attr(greq, W17_WGALLOWEDIP_A_IPADDR, allowed[i].ip,
				  (allowed[i].family == AF_INET6) ? 16u : 4u);
		(void)nl_put_u8(greq, W17_WGALLOWEDIP_A_CIDR_MASK, allowed[i].prefix);
		nl_nest_end(greq, ae);
	}
	nl_nest_end(greq, aips_nest);
	nl_nest_end(greq, peer0);
	nl_nest_end(greq, peers_nest);

	int grc = nl_talk_ack(gfd, greq, &nl_err);

	wg_secure_zero(greq, sizeof(*greq));
	free(greq);
	if (grc != 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "WG_CMD_SET_DEVICE failed: %s", strerror(nl_err));
		goto cleanup;
	}

	if (rt_add_addr(rfd, ifidx, &if_addr, &nl_err) != 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "failed to set address %s: %s", cfg->address, strerror(nl_err));
		goto cleanup;
	}
	if (rt_set_link_up_mtu(rfd, ifidx, cfg->mtu > 0 ? cfg->mtu : 1420, &nl_err) != 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "failed to bring up %s: %s", cfg->ifname, strerror(nl_err));
		goto cleanup;
	}

	for (size_t i = 0; i < n_allowed; i++) {
		/* Avoid adding a conflicting default route if prefix == 0; non-zero CIDRs are added directly */
		if (allowed[i].prefix == 0)
			continue;
		(void)rt_add_route(rfd, ifidx, &allowed[i], NULL);
	}

	/* Optional L3 LAN forwarding and nftables masquerade NAT */
	if (cfg->forward_lan) {
		if (wg_ip_forward_set(1, err, err_cap) != 0)
			goto cleanup;
		if (cfg->nat_lan) {
			/* Non-fatal if kernel lacks nftables: pure L3 forwarding still works */
			(void)wg_nat_up(cfg->ifname, NULL, 0);
		} else {
			(void)wg_nat_down(NULL, 0);
		}
	} else {
		(void)wg_nat_down(NULL, 0);
	}
	rc = 0;

cleanup:
	wg_secure_zero(priv, sizeof(priv));
	wg_secure_zero(psk, sizeof(psk));
	if (rfd >= 0)
		close(rfd);
	if (gfd >= 0)
		close(gfd);
	return rc;
}

int wg_iface_down(const char *ifname, char *err, size_t err_cap)
{
	if (err && err_cap)
		err[0] = '\0';
	if (!wg_ifname_valid(ifname)) {
		if (err && err_cap)
			snprintf(err, err_cap, "invalid interface name");
		return -1;
	}
	(void)wg_nat_down(NULL, 0);
	unsigned int ifidx = if_nametoindex(ifname);

	if (ifidx == 0)
		return 0; /* already down */
	int rfd = nl_open(NETLINK_ROUTE);

	if (rfd < 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "netlink error: %s", strerror(errno));
		return -1;
	}
	struct nl_buf *req = calloc(1, sizeof(*req));

	if (!req) {
		close(rfd);
		return -1;
	}
	req->cap = sizeof(req->data);
	struct nlmsghdr *nh = nl_hdr(req);

	nh->nlmsg_type = RTM_DELLINK;
	nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	nh->nlmsg_seq = 20;
	nh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	struct ifinfomsg *ifi = (struct ifinfomsg *)NLMSG_DATA(nh);

	ifi->ifi_family = AF_UNSPEC;
	ifi->ifi_index = (int)ifidx;

	int nl_err = 0;
	int rc = nl_talk_ack(rfd, req, &nl_err);

	free(req);
	close(rfd);
	if (rc != 0 && nl_err != ENODEV) {
		if (err && err_cap)
			snprintf(err, err_cap, "failed to delete %s: %s", ifname, strerror(nl_err));
		return -1;
	}
	return 0;
}

static void parse_peer_attrs(const uint8_t *buf, size_t len, struct wg_live_status *out)
{
	const uint8_t *p = buf;
	size_t rem = len;

	while (rem >= NLA_HDRLEN) {
		const struct nlattr *a = (const struct nlattr *)(const void *)p;

		if (a->nla_len < NLA_HDRLEN || a->nla_len > rem)
			break;
		uint16_t t = a->nla_type & NLA_TYPE_MASK;
		const uint8_t *v = p + NLA_HDRLEN;
		size_t vlen = a->nla_len - NLA_HDRLEN;

		if (t == W17_WGPEER_A_PUBLIC_KEY && vlen == WG_KEY_LEN) {
			wg_b64_encode(v, out->peer_public_key);
		} else if (t == W17_WGPEER_A_RX_BYTES && vlen == 8) {
			memcpy(&out->rx_bytes, v, 8);
		} else if (t == W17_WGPEER_A_TX_BYTES && vlen == 8) {
			memcpy(&out->tx_bytes, v, 8);
		} else if (t == W17_WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL && vlen == 2) {
			uint16_t ka = 0;

			memcpy(&ka, v, 2);
			out->persistent_keepalive = (int)ka;
		} else if (t == W17_WGPEER_A_LAST_HANDSHAKE_TIME && vlen >= sizeof(struct w17_timespec64)) {
			struct w17_timespec64 ts;

			memcpy(&ts, v, sizeof(ts));
			if (ts.tv_sec > 0)
				out->last_handshake_sec = (uint64_t)ts.tv_sec;
		} else if (t == W17_WGPEER_A_ENDPOINT && vlen >= sizeof(struct sockaddr_in)) {
			const struct sockaddr *sa = (const struct sockaddr *)(const void *)v;
			char ip[64] = "";

			if (sa->sa_family == AF_INET) {
				const struct sockaddr_in *sin = (const struct sockaddr_in *)(const void *)v;

				if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)))
					snprintf(out->endpoint, sizeof(out->endpoint), "%s:%u",
						 ip, (unsigned)ntohs(sin->sin_port));
			} else if (sa->sa_family == AF_INET6 && vlen >= sizeof(struct sockaddr_in6)) {
				const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)(const void *)v;

				if (inet_ntop(AF_INET6, &s6->sin6_addr, ip, sizeof(ip)))
					snprintf(out->endpoint, sizeof(out->endpoint), "[%s]:%u",
						 ip, (unsigned)ntohs(s6->sin6_port));
			}
		}
		size_t step = NLA_ALIGN(a->nla_len);

		if (step > rem)
			break;
		p += step;
		rem -= step;
	}
}

void wg_iface_status(const struct wg_config *cfg, struct wg_live_status *out)
{
	memset(out, 0, sizeof(*out));
	int fam_id = wg_genl_family_id();

	out->kernel_supported = (fam_id > 0) ? 1 : 0;
	out->ip_forward_active = wg_ip_forward_get();
	out->nat_supported = wg_nat_probe(&out->nat_active);
	if (!cfg || !wg_ifname_valid(cfg->ifname))
		return;

	unsigned int ifidx = if_nametoindex(cfg->ifname);

	if (ifidx == 0)
		return;

	int sfd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (sfd >= 0) {
		struct ifreq ifr;

		memset(&ifr, 0, sizeof(ifr));
		snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", cfg->ifname);
		if (ioctl(sfd, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_UP))
			out->active = 1;
		close(sfd);
	}
	if (fam_id <= 0)
		return;

	int gfd = nl_open(NETLINK_GENERIC);

	if (gfd < 0)
		return;
	struct nl_buf *req = calloc(1, sizeof(*req));

	if (!req) {
		close(gfd);
		return;
	}
	req->cap = sizeof(req->data);
	struct nlmsghdr *nh = nl_hdr(req);

	nh->nlmsg_type = (uint16_t)fam_id;
	nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	nh->nlmsg_seq = 30;
	nh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
	struct genlmsghdr *gh = (struct genlmsghdr *)NLMSG_DATA(nh);

	gh->cmd = W17_WG_CMD_GET_DEVICE;
	gh->version = W17_WG_GENL_VERSION;
	(void)nl_put_str(req, W17_WGDEVICE_A_IFNAME, cfg->ifname);

	struct sockaddr_nl dst;

	memset(&dst, 0, sizeof(dst));
	dst.nl_family = AF_NETLINK;
	if (sendto(gfd, req->data, nh->nlmsg_len, 0, (struct sockaddr *)&dst, sizeof(dst)) > 0) {
		uint8_t rbuf[8192] __attribute__((aligned(4)));

		for (;;) {
			ssize_t n = recv(gfd, rbuf, sizeof(rbuf), 0);

			if (n <= 0)
				break;
			int done = 0;

			for (struct nlmsghdr *h = (struct nlmsghdr *)(void *)rbuf;
			     NLMSG_OK(h, (unsigned int)n);
			     h = NLMSG_NEXT(h, n)) {
				if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
					done = 1;
					break;
				}
				if (h->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
					continue;
				size_t rem = h->nlmsg_len - NLMSG_LENGTH(GENL_HDRLEN);
				const uint8_t *ap = (const uint8_t *)NLMSG_DATA(h) + GENL_HDRLEN;

				while (rem >= NLA_HDRLEN) {
					const struct nlattr *a = (const struct nlattr *)(const void *)ap;

					if (a->nla_len < NLA_HDRLEN || a->nla_len > rem)
						break;
					uint16_t t = a->nla_type & NLA_TYPE_MASK;
					const uint8_t *v = ap + NLA_HDRLEN;
					size_t vlen = a->nla_len - NLA_HDRLEN;

					if (t == W17_WGDEVICE_A_LISTEN_PORT && vlen == 2) {
						uint16_t lp = 0;

						memcpy(&lp, v, 2);
						out->listen_port = (int)lp;
					} else if (t == W17_WGDEVICE_A_PEERS) {
						/* Iterate peer list (take first peer) */
						const uint8_t *pp = v;
						size_t prem = vlen;

						if (prem >= NLA_HDRLEN) {
							const struct nlattr *pa = (const struct nlattr *)(const void *)pp;

							if (pa->nla_len >= NLA_HDRLEN && pa->nla_len <= prem)
								parse_peer_attrs(pp + NLA_HDRLEN,
										 pa->nla_len - NLA_HDRLEN, out);
						}
					}
					size_t step = NLA_ALIGN(a->nla_len);

					if (step > rem)
						break;
					ap += step;
					rem -= step;
				}
			}
			if (done)
				break;
		}
		wg_secure_zero(rbuf, sizeof(rbuf));
	}
	free(req);
	close(gfd);
}
