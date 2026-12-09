// SPDX-License-Identifier: MIT
/*
 * Zero-dependency IPv4 L3 forwarding (/proc/sys/net/ipv4/ip_forward) and
 * Linux nftables Netlink (NFNL_SUBSYS_NFTABLES) LAN masquerade NAT control.
 *
 * Installs an isolated IPv4 table `w1700k_wg` with base chain `postrouting`
 * (hook NF_INET_POST_ROUTING, type "nat", priority 100) and a single rule:
 *   meta iifname == <ifname> && meta oifname != <ifname> masquerade
 * so remote WireGuard clients can reach LAN/mesh peers through this unit
 * without requiring static routes on the upstream LAN router.
 */
#define _GNU_SOURCE
#include "wg.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define WG_NFT_TABLE "w1700k_wg"
#define WG_NFT_CHAIN "postrouting"
#define WG_NFT_PRIO_SRC_NAT 100

static const char *ip_forward_path(void)
{
	const char *env = getenv("W1700K_WG_IP_FORWARD");

	return (env && *env) ? env : "/proc/sys/net/ipv4/ip_forward";
}

int wg_ip_forward_get(void)
{
	int fd = open(ip_forward_path(), O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return 0;
	char buf[8];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);

	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = '\0';
	return (buf[0] == '1') ? 1 : 0;
}

int wg_ip_forward_set(int enable, char *err, size_t err_cap)
{
	if (err && err_cap)
		err[0] = '\0';
	const char *path = ip_forward_path();
	int fd = open(path, O_WRONLY | O_CLOEXEC);

	if (fd < 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "cannot open %s: %s", path, strerror(errno));
		return -1;
	}
	const char *val = enable ? "1\n" : "0\n";
	ssize_t n = write(fd, val, 2);
	int saved = errno;

	close(fd);
	if (n != 2) {
		if (err && err_cap)
			snprintf(err, err_cap, "failed writing %s: %s", path, strerror(saved));
		return -1;
	}
	return 0;
}

/* ---- Minimal nftables Netlink batch builder -------------------------------------------------- */

struct nft_batch {
	uint8_t *buf;
	size_t cap;
	size_t len;
	size_t msg_off;
	int overflow;
};

static struct nlmsghdr *batch_cur_hdr(struct nft_batch *b)
{
	return (struct nlmsghdr *)(void *)(b->buf + b->msg_off);
}

static int batch_begin_msg(struct nft_batch *b, uint16_t type, uint16_t flags,
			   uint32_t seq, uint8_t family, uint16_t res_id)
{
	size_t off = NLMSG_ALIGN(b->len);
	size_t need = NLMSG_LENGTH(sizeof(struct nfgenmsg));

	if (b->overflow || off + NLMSG_ALIGN(need) > b->cap) {
		b->overflow = 1;
		return -1;
	}
	memset(b->buf + off, 0, NLMSG_ALIGN(need));
	b->msg_off = off;
	b->len = off + NLMSG_ALIGN(need);

	struct nlmsghdr *nh = batch_cur_hdr(b);

	nh->nlmsg_type = type;
	nh->nlmsg_flags = flags;
	nh->nlmsg_seq = seq;
	nh->nlmsg_len = (uint32_t)need;

	struct nfgenmsg *ng = (struct nfgenmsg *)NLMSG_DATA(nh);

	ng->nfgen_family = family;
	ng->version = NFNETLINK_V0;
	ng->res_id = htons(res_id);
	return 0;
}

static int batch_put_attr(struct nft_batch *b, uint16_t type, const void *data, size_t dlen)
{
	if (b->overflow)
		return -1;
	struct nlmsghdr *nh = batch_cur_hdr(b);
	size_t cur = b->msg_off + NLMSG_ALIGN(nh->nlmsg_len);
	size_t alen = NLA_HDRLEN + dlen;
	size_t padded = NLA_ALIGN(alen);

	if (cur + padded > b->cap) {
		b->overflow = 1;
		return -1;
	}
	memset(b->buf + cur, 0, padded);
	struct nlattr *nla = (struct nlattr *)(void *)(b->buf + cur);

	nla->nla_type = type;
	nla->nla_len = (uint16_t)alen;
	if (dlen && data)
		memcpy(b->buf + cur + NLA_HDRLEN, data, dlen);
	nh->nlmsg_len = (uint32_t)((cur - b->msg_off) + padded);
	b->len = b->msg_off + NLMSG_ALIGN(nh->nlmsg_len);
	return 0;
}

static int batch_put_str(struct nft_batch *b, uint16_t type, const char *s)
{
	return batch_put_attr(b, type, s, strlen(s) + 1);
}

static int batch_put_be32(struct nft_batch *b, uint16_t type, uint32_t host_val)
{
	uint32_t be = htonl(host_val);

	return batch_put_attr(b, type, &be, sizeof(be));
}

static size_t batch_nest_start(struct nft_batch *b, uint16_t type)
{
	if (b->overflow)
		return 0;
	struct nlmsghdr *nh = batch_cur_hdr(b);
	size_t off = b->msg_off + NLMSG_ALIGN(nh->nlmsg_len);

	if (off + NLA_HDRLEN > b->cap) {
		b->overflow = 1;
		return 0;
	}
	memset(b->buf + off, 0, NLA_HDRLEN);
	struct nlattr *nla = (struct nlattr *)(void *)(b->buf + off);

	nla->nla_type = (uint16_t)(type | NLA_F_NESTED);
	nla->nla_len = NLA_HDRLEN;
	nh->nlmsg_len = (uint32_t)((off - b->msg_off) + NLA_HDRLEN);
	b->len = b->msg_off + NLMSG_ALIGN(nh->nlmsg_len);
	return off;
}

static void batch_nest_end(struct nft_batch *b, size_t start_off)
{
	if (b->overflow || start_off == 0)
		return;
	struct nlmsghdr *nh = batch_cur_hdr(b);
	size_t end_off = b->msg_off + NLMSG_ALIGN(nh->nlmsg_len);
	struct nlattr *nla = (struct nlattr *)(void *)(b->buf + start_off);

	nla->nla_len = (uint16_t)(end_off - start_off);
}

static void batch_add_ifname_cmp(struct nft_batch *b, uint32_t meta_key,
				 uint32_t cmp_op, const char *ifname)
{
	char if16[IFNAMSIZ];

	memset(if16, 0, sizeof(if16));
	snprintf(if16, sizeof(if16), "%s", ifname);

	/* Expression 1: meta <iifname|oifname> -> NFT_REG_1 */
	size_t e1 = batch_nest_start(b, NFTA_LIST_ELEM);

	(void)batch_put_str(b, NFTA_EXPR_NAME, "meta");
	size_t d1 = batch_nest_start(b, NFTA_EXPR_DATA);

	(void)batch_put_be32(b, NFTA_META_DREG, NFT_REG_1);
	(void)batch_put_be32(b, NFTA_META_KEY, meta_key);
	batch_nest_end(b, d1);
	batch_nest_end(b, e1);

	/* Expression 2: cmp NFT_REG_1 <EQ|NEQ> ifname (16-byte NUL-padded) */
	size_t e2 = batch_nest_start(b, NFTA_LIST_ELEM);

	(void)batch_put_str(b, NFTA_EXPR_NAME, "cmp");
	size_t d2 = batch_nest_start(b, NFTA_EXPR_DATA);

	(void)batch_put_be32(b, NFTA_CMP_SREG, NFT_REG_1);
	(void)batch_put_be32(b, NFTA_CMP_OP, cmp_op);
	size_t dv = batch_nest_start(b, NFTA_CMP_DATA);

	(void)batch_put_attr(b, NFTA_DATA_VALUE, if16, sizeof(if16));
	batch_nest_end(b, dv);
	batch_nest_end(b, d2);
	batch_nest_end(b, e2);
}

size_t wg_nat_build_up_batch(const char *ifname, uint8_t *buf, size_t cap)
{
	if (!ifname || !wg_ifname_valid(ifname) || !buf || cap < 512)
		return 0;

	struct nft_batch b = { .buf = buf, .cap = cap, .len = 0, .msg_off = 0, .overflow = 0 };

	/* 1. NFNL_MSG_BATCH_BEGIN */
	(void)batch_begin_msg(&b, NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, 1,
			      AF_UNSPEC, NFNL_SUBSYS_NFTABLES);

	/* 2. NFT_MSG_NEWTABLE: ip table w1700k_wg */
	(void)batch_begin_msg(&b, (uint16_t)((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE),
			      NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK, 2, NFPROTO_IPV4, 0);
	(void)batch_put_str(&b, NFTA_TABLE_NAME, WG_NFT_TABLE);

	/* 3. NFT_MSG_NEWCHAIN: base chain postrouting (type nat, hook postrouting, prio 100) */
	(void)batch_begin_msg(&b, (uint16_t)((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN),
			      NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK, 3, NFPROTO_IPV4, 0);
	(void)batch_put_str(&b, NFTA_CHAIN_TABLE, WG_NFT_TABLE);
	(void)batch_put_str(&b, NFTA_CHAIN_NAME, WG_NFT_CHAIN);
	(void)batch_put_str(&b, NFTA_CHAIN_TYPE, "nat");
	(void)batch_put_be32(&b, NFTA_CHAIN_POLICY, NF_ACCEPT);
	size_t hk = batch_nest_start(&b, NFTA_CHAIN_HOOK);

	(void)batch_put_be32(&b, NFTA_HOOK_HOOKNUM, NF_INET_POST_ROUTING);
	(void)batch_put_be32(&b, NFTA_HOOK_PRIORITY, (uint32_t)WG_NFT_PRIO_SRC_NAT);
	batch_nest_end(&b, hk);

	/* 4. NFT_MSG_NEWRULE: iifname == <ifname> && oifname != <ifname> masquerade */
	(void)batch_begin_msg(&b, (uint16_t)((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE),
			      NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK,
			      4, NFPROTO_IPV4, 0);
	(void)batch_put_str(&b, NFTA_RULE_TABLE, WG_NFT_TABLE);
	(void)batch_put_str(&b, NFTA_RULE_CHAIN, WG_NFT_CHAIN);
	size_t exprs = batch_nest_start(&b, NFTA_RULE_EXPRESSIONS);

	batch_add_ifname_cmp(&b, NFT_META_IIFNAME, NFT_CMP_EQ, ifname);
	batch_add_ifname_cmp(&b, NFT_META_OIFNAME, NFT_CMP_NEQ, ifname);
	size_t em = batch_nest_start(&b, NFTA_LIST_ELEM);

	(void)batch_put_str(&b, NFTA_EXPR_NAME, "masq");
	batch_nest_end(&b, em);
	batch_nest_end(&b, exprs);

	/* 5. NFNL_MSG_BATCH_END */
	(void)batch_begin_msg(&b, NFNL_MSG_BATCH_END, NLM_F_REQUEST, 5,
			      AF_UNSPEC, NFNL_SUBSYS_NFTABLES);

	return b.overflow ? 0 : b.len;
}

static size_t build_del_batch(uint8_t *buf, size_t cap)
{
	struct nft_batch b = { .buf = buf, .cap = cap, .len = 0, .msg_off = 0, .overflow = 0 };

	(void)batch_begin_msg(&b, NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, 1,
			      AF_UNSPEC, NFNL_SUBSYS_NFTABLES);
	(void)batch_begin_msg(&b, (uint16_t)((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_DELTABLE),
			      NLM_F_REQUEST | NLM_F_ACK, 2, NFPROTO_IPV4, 0);
	(void)batch_put_str(&b, NFTA_TABLE_NAME, WG_NFT_TABLE);
	(void)batch_begin_msg(&b, NFNL_MSG_BATCH_END, NLM_F_REQUEST, 3,
			      AF_UNSPEC, NFNL_SUBSYS_NFTABLES);
	return b.overflow ? 0 : b.len;
}

static int nfnl_open(void)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);

	if (fd < 0)
		return -1;
	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };

	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	struct sockaddr_nl sa;

	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int nfnl_send_and_ack(int fd, const uint8_t *buf, size_t len, int expect_acks, int *err_out)
{
	if (err_out)
		*err_out = 0;
	struct sockaddr_nl dst;

	memset(&dst, 0, sizeof(dst));
	dst.nl_family = AF_NETLINK;
	if (sendto(fd, buf, len, 0, (struct sockaddr *)&dst, sizeof(dst)) != (ssize_t)len) {
		if (err_out)
			*err_out = errno;
		return -1;
	}

	uint8_t rbuf[4096] __attribute__((aligned(4)));
	int got_acks = 0;

	while (got_acks < expect_acks) {
		ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);

		if (n <= 0) {
			if (err_out)
				*err_out = (n < 0) ? errno : EIO;
			return -1;
		}
		for (struct nlmsghdr *h = (struct nlmsghdr *)(void *)rbuf;
		     NLMSG_OK(h, (unsigned int)n);
		     h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_ERROR &&
			    h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
				struct nlmsgerr *ne = (struct nlmsgerr *)NLMSG_DATA(h);

				if (ne->error != 0) {
					if (err_out)
						*err_out = -ne->error;
					return -1;
				}
				got_acks++;
			}
		}
	}
	return 0;
}

int wg_nat_down(char *err, size_t err_cap)
{
	if (err && err_cap)
		err[0] = '\0';
	int fd = nfnl_open();

	if (fd < 0)
		return 0; /* netfilter disabled -> nothing to tear down */

	uint8_t buf[512] __attribute__((aligned(4)));
	size_t blen = build_del_batch(buf, sizeof(buf));
	int nl_err = 0;
	int rc = 0;

	if (blen > 0) {
		rc = nfnl_send_and_ack(fd, buf, blen, 1, &nl_err);
		if (rc != 0 && (nl_err == ENOENT || nl_err == EOPNOTSUPP ||
				nl_err == EPROTONOSUPPORT || nl_err == EAFNOSUPPORT))
			rc = 0;
	}
	close(fd);
	if (rc != 0 && err && err_cap)
		snprintf(err, err_cap, "nftables NAT teardown failed: %s", strerror(nl_err));
	return rc;
}

int wg_nat_up(const char *ifname, char *err, size_t err_cap)
{
	if (err && err_cap)
		err[0] = '\0';
	if (!ifname || !wg_ifname_valid(ifname)) {
		if (err && err_cap)
			snprintf(err, err_cap, "invalid interface name");
		return -1;
	}
	/* Clear any previous w1700k_wg table so re-apply is idempotent */
	(void)wg_nat_down(NULL, 0);

	int fd = nfnl_open();

	if (fd < 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "kernel lacks nftables netlink (%s)", strerror(errno));
		return -1;
	}

	uint8_t buf[2048] __attribute__((aligned(4)));
	size_t blen = wg_nat_build_up_batch(ifname, buf, sizeof(buf));

	if (blen == 0) {
		close(fd);
		if (err && err_cap)
			snprintf(err, err_cap, "failed building nftables NAT batch");
		return -1;
	}
	int nl_err = 0;
	int rc = nfnl_send_and_ack(fd, buf, blen, 3, &nl_err);

	close(fd);
	if (rc != 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "nftables masquerade setup failed: %s", strerror(nl_err));
		return -1;
	}
	return 0;
}

int wg_nat_probe(int *active_out)
{
	if (active_out)
		*active_out = 0;
	int fd = nfnl_open();

	if (fd < 0)
		return 0;

	uint8_t buf[256] __attribute__((aligned(4)));
	struct nft_batch b = { .buf = buf, .cap = sizeof(buf), .len = 0, .msg_off = 0, .overflow = 0 };

	(void)batch_begin_msg(&b, (uint16_t)((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETTABLE),
			      NLM_F_REQUEST | NLM_F_ACK, 1, NFPROTO_IPV4, 0);
	(void)batch_put_str(&b, NFTA_TABLE_NAME, WG_NFT_TABLE);

	struct sockaddr_nl dst;

	memset(&dst, 0, sizeof(dst));
	dst.nl_family = AF_NETLINK;
	int supported = 0;

	if (!b.overflow &&
	    sendto(fd, buf, b.len, 0, (struct sockaddr *)&dst, sizeof(dst)) == (ssize_t)b.len) {
		uint8_t rbuf[2048] __attribute__((aligned(4)));
		ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);

		if (n > 0) {
			for (struct nlmsghdr *h = (struct nlmsghdr *)(void *)rbuf;
			     NLMSG_OK(h, (unsigned int)n);
			     h = NLMSG_NEXT(h, n)) {
				if (h->nlmsg_type ==
				    (uint16_t)((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE)) {
					supported = 1;
					if (active_out)
						*active_out = 1;
					break;
				}
				if (h->nlmsg_type == NLMSG_ERROR &&
				    h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
					struct nlmsgerr *ne = (struct nlmsgerr *)NLMSG_DATA(h);
					int e = -ne->error;

					/* ENOENT means NF_TABLES is active, table just doesn't exist yet */
					if (e == ENOENT || e == EPERM || e == EACCES)
						supported = 1;
					break;
				}
			}
		}
	}
	close(fd);
	return supported;
}
