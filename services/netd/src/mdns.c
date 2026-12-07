// SPDX-License-Identifier: MIT
/*
 * Modular RFC 6762 mDNS + DNS-SD, RFC 4795 LLMNR, and opt-in RFC 1002 NetBIOS-NS responder.
 * Designed so standalone units and T3-01 multi-unit clusters share a single floating-leader
 * hostname mechanism (w1700k.local / w1700k + permanent w1700k-<id>.local).
 */
#include "netd.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DNS_TYPE_A   1u
#define DNS_TYPE_PTR 12u
#define DNS_TYPE_TXT 16u
#define DNS_TYPE_SRV 33u
#define DNS_TYPE_ANY 255u

#define DNS_CLASS_IN       1u
#define DNS_CLASS_FLUSH_IN 0x8001u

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
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int ci_eq(const char *a, const char *b)
{
	while (*a && *b) {
		if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
			return 0;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static void build_floating_label(const struct netd_leader_state *ls, char *out, size_t cap)
{
	const char *base = (ls->alias[0]) ? ls->alias : "w1700k";

	if (ls->conflict_suffix >= 2)
		snprintf(out, cap, "%.48s-%d", base, ls->conflict_suffix);
	else
		snprintf(out, cap, "%.56s", base);
}

void netd_mdns_init(struct netd_mdns_ctx *ctx, const char *base_host,
		    const uint8_t primary_mac[6], int have_mac)
{
	memset(ctx, 0, sizeof(*ctx));
	const char *base = (base_host && base_host[0]) ? base_host : "w1700k";

	if (have_mac && primary_mac) {
		/* Last 4 hex digits of eth1 MAC — zero serial leakage (§9.6). */
		snprintf(ctx->perm_host, sizeof(ctx->perm_host), "%.48s-%02x%02x",
			 base, primary_mac[4], primary_mac[5]);
	} else {
		snprintf(ctx->perm_host, sizeof(ctx->perm_host), "%.48s-0000", base);
	}
	/* Standalone default until /run/w1700k-mesh/leader.state appears */
	ctx->leader.mesh_active = 0;
	ctx->leader.is_leader = 1;
	ctx->leader.epoch = 0;
	snprintf(ctx->leader.alias, sizeof(ctx->leader.alias), "%.56s", base);
	ctx->leader.conflict_suffix = 0;
	ctx->http_port = 80;
	ctx->ssh_port = 22;
}

int netd_mdns_parse_leader_str(const char *text, const char *default_alias,
			       struct netd_leader_state *out)
{
	if (!out)
		return -1;
	memset(out, 0, sizeof(*out));
	snprintf(out->alias, sizeof(out->alias), "%.56s",
		 (default_alias && default_alias[0]) ? default_alias : "w1700k");

	if (!text) {
		out->mesh_active = 0;
		out->is_leader = 1;
		return 0;
	}

	out->mesh_active = 1;
	int role_leader = 0;
	int lease_valid = 0;

	const char *cur = text;

	while (*cur) {
		const char *nl = strchr(cur, '\n');
		size_t len = nl ? (size_t)(nl - cur) : strlen(cur);
		char line[128];

		if (len >= sizeof(line))
			len = sizeof(line) - 1;
		memcpy(line, cur, len);
		line[len] = '\0';
		cur = nl ? nl + 1 : cur + len;

		/* Trim CR/whitespace */
		while (len > 0 && isspace((unsigned char)line[len - 1]))
			line[--len] = '\0';
		char *p = line;

		while (*p && isspace((unsigned char)*p))
			p++;
		if (!*p || *p == '#')
			continue;
		char *eq = strchr(p, '=');

		if (!eq)
			continue;
		*eq = '\0';
		char *k = p;
		char *v = eq + 1;

		if (!strcmp(k, "role")) {
			role_leader = (!strcmp(v, "leader") || !strcmp(v, "LEADER"));
		} else if (!strcmp(k, "lease_valid")) {
			lease_valid = (!strcmp(v, "1") || !strcmp(v, "true"));
		} else if (!strcmp(k, "epoch")) {
			out->epoch = strtoull(v, NULL, 10);
		} else if (!strcmp(k, "alias") && v[0]) {
			int ok = 1;

			for (const char *c = v; *c; c++) {
				if (!isalnum((unsigned char)*c) && *c != '-') {
					ok = 0;
					break;
				}
			}
			if (ok && strlen(v) < 56)
				snprintf(out->alias, sizeof(out->alias), "%s", v);
		}
	}

	out->is_leader = (role_leader && lease_valid) ? 1 : 0;
	return 0;
}

/*
 * Apply a new leader state. Returns:
 *   1 if transitioned to leader / new epoch (scheduled 3x Cache-Flush gratuitous burst)
 *  -1 if stepped down from leader (scheduled 2x Goodbye TTL=0 burst)
 *   0 if unchanged
 */
int netd_mdns_apply_leader(struct netd_mdns_ctx *ctx,
			   const struct netd_leader_state *next, uint64_t now_ms)
{
	if (!ctx || !next)
		return 0;
	int was_leader = ctx->leader.is_leader;
	uint64_t old_epoch = ctx->leader.epoch;
	int old_suffix = ctx->leader.conflict_suffix;

	ctx->leader = *next;
	if (!next->mesh_active)
		ctx->leader.conflict_suffix = old_suffix;

	if (!was_leader && ctx->leader.is_leader) {
		/* New leader: wait 250ms then 3x gratuitous Cache-Flush at 0, 400, 1200ms (§9.6) */
		ctx->goodbye_remaining = 0;
		ctx->announce_remaining = 3;
		ctx->next_announce_ms = now_ms + 250u;
		return 1;
	}
	if (was_leader && !ctx->leader.is_leader) {
		/* Graceful step-down: 2x Goodbye TTL=0 */
		ctx->announce_remaining = 0;
		ctx->goodbye_remaining = 2;
		ctx->next_goodbye_ms = now_ms;
		return -1;
	}
	if (ctx->leader.is_leader && ctx->leader.epoch != old_epoch) {
		ctx->announce_remaining = 3;
		ctx->next_announce_ms = now_ms + 250u;
		return 1;
	}
	return 0;
}

int netd_mdns_load_leader_file(struct netd_mdns_ctx *ctx, const char *path,
			       uint64_t now_ms)
{
	if (!ctx || !path)
		return 0;
	struct netd_leader_state next;
	FILE *f = fopen(path, "rb");

	if (!f) {
		netd_mdns_parse_leader_str(NULL, ctx->leader.alias, &next);
		return netd_mdns_apply_leader(ctx, &next, now_ms);
	}
	char buf[1024];
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);

	fclose(f);
	buf[n] = '\0';
	netd_mdns_parse_leader_str(buf, ctx->leader.alias, &next);
	return netd_mdns_apply_leader(ctx, &next, now_ms);
}

/* Decode DNS name with RFC 1035 compression pointer safety (loop + bounds guard). */
static int dns_decode_name(const uint8_t *pkt, size_t len, size_t off,
			   char *out, size_t out_cap, size_t *next_off)
{
	size_t pos = off;
	size_t opos = 0;
	int jumped = 0;
	int jumps = 0;

	if (!pkt || !out || out_cap < 2 || off >= len)
		return -1;
	out[0] = '\0';

	while (pos < len) {
		uint8_t lab = pkt[pos];

		if (lab == 0) {
			if (!jumped && next_off)
				*next_off = pos + 1;
			out[opos] = '\0';
			return 0;
		}
		if ((lab & 0xc0u) == 0xc0u) {
			if (pos + 1 >= len)
				return -1;
			uint16_t ptr = (uint16_t)(((lab & 0x3fu) << 8) | pkt[pos + 1]);

			if (ptr >= len || ++jumps > 8)
				return -1;
			if (!jumped && next_off)
				*next_off = pos + 2;
			jumped = 1;
			pos = ptr;
			continue;
		}
		if ((lab & 0xc0u) != 0)
			return -1; /* Invalid label type */
		pos++;
		if (pos + lab > len)
			return -1;
		if (opos > 0) {
			if (opos + 1 >= out_cap)
				return -1;
			out[opos++] = '.';
		}
		if (opos + lab >= out_cap)
			return -1;
		memcpy(out + opos, pkt + pos, lab);
		opos += lab;
		pos += lab;
	}
	return -1;
}

static size_t dns_encode_name(const char *name, uint8_t *out, size_t cap)
{
	size_t pos = 0;
	const char *p = name;

	while (*p) {
		const char *dot = strchr(p, '.');
		size_t llen = dot ? (size_t)(dot - p) : strlen(p);

		if (llen == 0 || llen > 63 || pos + 1 + llen >= cap)
			return 0;
		out[pos++] = (uint8_t)llen;
		memcpy(out + pos, p, llen);
		pos += llen;
		if (!dot)
			break;
		p = dot + 1;
	}
	if (pos >= cap)
		return 0;
	out[pos++] = 0;
	return pos;
}

static size_t dns_put_rr_a(uint8_t *buf, size_t pos, size_t cap,
			   const char *fqdn, uint16_t rrclass,
			   uint32_t ttl, uint32_t ip)
{
	size_t nlen = dns_encode_name(fqdn, buf + pos, cap - pos);

	if (nlen == 0 || pos + nlen + 14 > cap)
		return 0;
	pos += nlen;
	put_be16(buf + pos, DNS_TYPE_A);
	put_be16(buf + pos + 2, rrclass);
	put_be32(buf + pos + 4, ttl);
	put_be16(buf + pos + 8, 4);
	put_be32(buf + pos + 10, ip);
	return pos + 14;
}

static size_t dns_put_rr_ptr(uint8_t *buf, size_t pos, size_t cap,
			     const char *owner, uint32_t ttl, const char *target)
{
	size_t olen = dns_encode_name(owner, buf + pos, cap - pos);

	if (olen == 0 || pos + olen + 10 >= cap)
		return 0;
	uint8_t rdata[256];
	size_t rlen = dns_encode_name(target, rdata, sizeof(rdata));

	if (rlen == 0 || pos + olen + 10 + rlen > cap)
		return 0;
	pos += olen;
	put_be16(buf + pos, DNS_TYPE_PTR);
	put_be16(buf + pos + 2, DNS_CLASS_IN);
	put_be32(buf + pos + 4, ttl);
	put_be16(buf + pos + 8, (uint16_t)rlen);
	memcpy(buf + pos + 10, rdata, rlen);
	return pos + 10 + rlen;
}

static size_t dns_put_rr_srv(uint8_t *buf, size_t pos, size_t cap,
			     const char *owner, uint16_t rrclass, uint32_t ttl,
			     uint16_t port, const char *target)
{
	size_t olen = dns_encode_name(owner, buf + pos, cap - pos);

	if (olen == 0 || pos + olen + 16 >= cap)
		return 0;
	uint8_t tdata[256];
	size_t tlen = dns_encode_name(target, tdata, sizeof(tdata));

	if (tlen == 0 || pos + olen + 16 + tlen > cap)
		return 0;
	pos += olen;
	put_be16(buf + pos, DNS_TYPE_SRV);
	put_be16(buf + pos + 2, rrclass);
	put_be32(buf + pos + 4, ttl);
	put_be16(buf + pos + 8, (uint16_t)(6 + tlen));
	put_be16(buf + pos + 10, 0);	/* priority */
	put_be16(buf + pos + 12, 0);	/* weight */
	put_be16(buf + pos + 14, port);
	memcpy(buf + pos + 16, tdata, tlen);
	return pos + 16 + tlen;
}

static size_t dns_put_rr_txt(uint8_t *buf, size_t pos, size_t cap,
			     const char *owner, uint16_t rrclass, uint32_t ttl,
			     const char *txt)
{
	size_t olen = dns_encode_name(owner, buf + pos, cap - pos);
	size_t tlen = txt ? strlen(txt) : 0;

	if (tlen > 255)
		tlen = 255;
	size_t rlen = tlen ? (1 + tlen) : 1;

	if (olen == 0 || pos + olen + 10 + rlen > cap)
		return 0;
	pos += olen;
	put_be16(buf + pos, DNS_TYPE_TXT);
	put_be16(buf + pos + 2, rrclass);
	put_be32(buf + pos + 4, ttl);
	put_be16(buf + pos + 8, (uint16_t)rlen);
	if (tlen) {
		buf[pos + 10] = (uint8_t)tlen;
		memcpy(buf + pos + 11, txt, tlen);
	} else {
		buf[pos + 10] = 0;
	}
	return pos + 10 + rlen;
}

static int ip_in_list(uint32_t ip, const uint32_t *list, size_t n)
{
	if (!list)
		return 0;
	for (size_t i = 0; i < n; i++) {
		if (list[i] == ip)
			return 1;
	}
	return 0;
}

/*
 * Check incoming mDNS response (QR=1) for floating hostname conflict when standalone.
 */
static void check_mdns_conflict(struct netd_mdns_ctx *ctx, const uint8_t *pkt,
				size_t len, uint32_t iface_ip,
				const uint32_t *local_ips, size_t n_local_ips,
				int *conflict_changed)
{
	if (ctx->leader.mesh_active || !ctx->leader.is_leader || iface_ip == 0)
		return;
	uint16_t qd = get_be16(pkt + 4);
	uint16_t an = get_be16(pkt + 6);
	size_t off = 12;
	char qname[256];

	for (uint16_t i = 0; i < qd && off < len; i++) {
		size_t next = 0;

		if (dns_decode_name(pkt, len, off, qname, sizeof(qname), &next) != 0 || next + 4 > len)
			return;
		off = next + 4;
	}

	char flabel[NETD_HOST_MAX], ffqdn[96];

	build_floating_label(&ctx->leader, flabel, sizeof(flabel));
	snprintf(ffqdn, sizeof(ffqdn), "%s.local", flabel);

	for (uint16_t i = 0; i < an && off < len; i++) {
		size_t next = 0;

		if (dns_decode_name(pkt, len, off, qname, sizeof(qname), &next) != 0 || next + 10 > len)
			return;
		uint16_t rtype = get_be16(pkt + next);
		uint32_t ttl = get_be32(pkt + next + 4);
		uint16_t rdlen = get_be16(pkt + next + 8);

		off = next + 10;
		if (off + rdlen > len)
			return;
		if (rtype == DNS_TYPE_A && rdlen == 4 && ttl > 0 && ci_eq(qname, ffqdn)) {
			uint32_t other_ip = get_be32(pkt + off);

			if (other_ip != 0 && other_ip != iface_ip &&
			    !ip_in_list(other_ip, local_ips, n_local_ips)) {
				/* Unpaired conflict: RFC 6762 tie-break -> rename to w1700k-2.local
				 * Bump at most once per packet and cap at 999. */
				if (other_ip < iface_ip) {
					int next_s = ctx->leader.conflict_suffix < 2
						     ? 2 : ctx->leader.conflict_suffix + 1;

					if (next_s > 999)
						next_s = 999;
					if (next_s != ctx->leader.conflict_suffix) {
						ctx->leader.conflict_suffix = next_s;
						if (conflict_changed)
							*conflict_changed = 1;
					}
					return;
				}
			}
		}
		off += rdlen;
	}
}

static size_t mdns_handle_query_impl(struct netd_mdns_ctx *ctx,
				     const uint8_t *pkt, size_t len,
				     uint32_t iface_ip,
				     const uint32_t *local_ips, size_t n_local_ips,
				     int is_llmnr,
				     uint8_t *resp, size_t resp_cap,
				     int *conflict_changed)
{
	if (conflict_changed)
		*conflict_changed = 0;
	if (!ctx || !pkt || !resp || len < 12 || resp_cap < 64 || iface_ip == 0)
		return 0;

	uint16_t id = get_be16(pkt + 0);
	uint16_t flags = get_be16(pkt + 2);
	uint16_t qdcount = get_be16(pkt + 4);

	/* QR bit = 1 means response */
	if (flags & 0x8000u) {
		if (!is_llmnr)
			check_mdns_conflict(ctx, pkt, len, iface_ip,
					    local_ips, n_local_ips, conflict_changed);
		return 0;
	}
	/* Opcode must be standard query (0) */
	if ((flags & 0x7800u) != 0 || qdcount == 0 || qdcount > 16)
		return 0;

	char flabel[NETD_HOST_MAX], ffqdn[96], pfqdn[96];

	build_floating_label(&ctx->leader, flabel, sizeof(flabel));
	snprintf(ffqdn, sizeof(ffqdn), "%s.local", flabel);
	snprintf(pfqdn, sizeof(pfqdn), "%s.local", ctx->perm_host);

	const char *svc_host = ctx->leader.is_leader ? flabel : ctx->perm_host;
	const char *svc_fqdn = ctx->leader.is_leader ? ffqdn : pfqdn;
	uint32_t svc_ttl = ctx->leader.is_leader ? NETD_MDNS_TTL_FLOATING : NETD_MDNS_TTL_PERMANENT;
	char http_inst[128], ssh_inst[128];

	snprintf(http_inst, sizeof(http_inst), "%s._http._tcp.local", svc_host);
	snprintf(ssh_inst, sizeof(ssh_inst), "%s._ssh._tcp.local", svc_host);

	/* RFC 4795 LLMNR: single question, echo query ID and question section */
	if (is_llmnr) {
		if (qdcount != 1)
			return 0;
		char qname[256];
		size_t next = 0;

		if (dns_decode_name(pkt, len, 12, qname, sizeof(qname), &next) != 0 || next + 4 > len)
			return 0;
		uint16_t qtype = get_be16(pkt + next);
		uint16_t qclass = get_be16(pkt + next + 2) & 0x7fffu;

		if (qclass != DNS_CLASS_IN || (qtype != DNS_TYPE_A && qtype != DNS_TYPE_ANY))
			return 0;

		uint32_t ttl = 0;
		const char *ans_name = NULL;

		if (ctx->leader.is_leader && ci_eq(qname, flabel)) {
			ans_name = flabel;
			ttl = NETD_MDNS_TTL_FLOATING;
		} else if (ci_eq(qname, ctx->perm_host)) {
			ans_name = ctx->perm_host;
			ttl = NETD_MDNS_TTL_PERMANENT;
		} else {
			return 0;
		}

		size_t qsec_len = (next + 4) - 12;
		size_t need = 12u + qsec_len + strlen(ans_name) + 18u;

		if (need > resp_cap)
			return 0;
		memset(resp, 0, 12);
		put_be16(resp + 0, id);
		put_be16(resp + 2, 0x8000u); /* QR=1, C=0, TC=0, T=0, RCODE=0 */
		put_be16(resp + 4, 1);       /* QDCOUNT=1 */
		put_be16(resp + 6, 1);       /* ANCOUNT=1 */
		memcpy(resp + 12, pkt + 12, qsec_len);
		size_t pos = dns_put_rr_a(resp, 12 + qsec_len, resp_cap,
					  ans_name, DNS_CLASS_IN, ttl, iface_ip);

		return pos > 12 + qsec_len ? pos : 0;
	}

	/* RFC 6762 mDNS: build response with all matching answers */
	memset(resp, 0, 12);
	put_be16(resp + 0, 0);       /* mDNS responses MUST have ID=0 */
	put_be16(resp + 2, 0x8400u); /* QR=1, AA=1 */
	size_t pos = 12;
	uint16_t ancount = 0;
	uint16_t arcount = 0;
	int added_float_a = 0, added_perm_a = 0;
	int added_http_ptr = 0, added_ssh_ptr = 0;
	int want_add_http = 0, want_add_ssh = 0, want_add_svc_a = 0;

	size_t off = 12;

	for (uint16_t q = 0; q < qdcount && off < len; q++) {
		char qname[256];
		size_t next = 0;

		if (dns_decode_name(pkt, len, off, qname, sizeof(qname), &next) != 0 || next + 4 > len)
			break;
		uint16_t qtype = get_be16(pkt + next);
		uint16_t qclass = get_be16(pkt + next + 2) & 0x7fffu;

		off = next + 4;
		if (qclass != DNS_CLASS_IN && qclass != 255u)
			continue;

		if ((qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY) &&
		    ctx->leader.is_leader && ci_eq(qname, ffqdn) && !added_float_a) {
			size_t np = dns_put_rr_a(resp, pos, resp_cap, ffqdn,
						 DNS_CLASS_FLUSH_IN, NETD_MDNS_TTL_FLOATING, iface_ip);

			if (np) {
				pos = np;
				ancount++;
				added_float_a = 1;
			}
		} else if ((qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY) &&
			   ci_eq(qname, pfqdn) && !added_perm_a) {
			size_t np = dns_put_rr_a(resp, pos, resp_cap, pfqdn,
						 DNS_CLASS_FLUSH_IN, NETD_MDNS_TTL_PERMANENT, iface_ip);

			if (np) {
				pos = np;
				ancount++;
				added_perm_a = 1;
			}
		} else if ((qtype == DNS_TYPE_PTR || qtype == DNS_TYPE_ANY) &&
			   ci_eq(qname, "_services._dns-sd._udp.local")) {
			size_t np = dns_put_rr_ptr(resp, pos, resp_cap,
						   "_services._dns-sd._udp.local",
						   NETD_MDNS_TTL_PERMANENT, "_http._tcp.local");

			if (np) {
				pos = np;
				ancount++;
			}
			np = dns_put_rr_ptr(resp, pos, resp_cap,
					    "_services._dns-sd._udp.local",
					    NETD_MDNS_TTL_PERMANENT, "_ssh._tcp.local");
			if (np) {
				pos = np;
				ancount++;
			}
		} else if ((qtype == DNS_TYPE_PTR || qtype == DNS_TYPE_ANY) &&
			   ci_eq(qname, "_http._tcp.local") && !added_http_ptr) {
			size_t np = dns_put_rr_ptr(resp, pos, resp_cap,
						   "_http._tcp.local", svc_ttl, http_inst);

			if (np) {
				pos = np;
				ancount++;
				added_http_ptr = 1;
				want_add_http = 1;
				want_add_svc_a = 1;
			}
		} else if ((qtype == DNS_TYPE_PTR || qtype == DNS_TYPE_ANY) &&
			   ci_eq(qname, "_ssh._tcp.local") && !added_ssh_ptr) {
			size_t np = dns_put_rr_ptr(resp, pos, resp_cap,
						   "_ssh._tcp.local", svc_ttl, ssh_inst);

			if (np) {
				pos = np;
				ancount++;
				added_ssh_ptr = 1;
				want_add_ssh = 1;
				want_add_svc_a = 1;
			}
		} else if (ci_eq(qname, http_inst)) {
			if (qtype == DNS_TYPE_SRV || qtype == DNS_TYPE_ANY) {
				size_t np = dns_put_rr_srv(resp, pos, resp_cap, http_inst,
							   DNS_CLASS_FLUSH_IN, svc_ttl,
							   ctx->http_port, svc_fqdn);

				if (np) {
					pos = np;
					ancount++;
					want_add_svc_a = 1;
				}
			}
			if (qtype == DNS_TYPE_TXT || qtype == DNS_TYPE_ANY) {
				size_t np = dns_put_rr_txt(resp, pos, resp_cap, http_inst,
							   DNS_CLASS_FLUSH_IN, svc_ttl, "path=/");

				if (np) {
					pos = np;
					ancount++;
				}
			}
		} else if (ci_eq(qname, ssh_inst)) {
			if (qtype == DNS_TYPE_SRV || qtype == DNS_TYPE_ANY) {
				size_t np = dns_put_rr_srv(resp, pos, resp_cap, ssh_inst,
							   DNS_CLASS_FLUSH_IN, svc_ttl,
							   ctx->ssh_port, svc_fqdn);

				if (np) {
					pos = np;
					ancount++;
					want_add_svc_a = 1;
				}
			}
			if (qtype == DNS_TYPE_TXT || qtype == DNS_TYPE_ANY) {
				size_t np = dns_put_rr_txt(resp, pos, resp_cap, ssh_inst,
							   DNS_CLASS_FLUSH_IN, svc_ttl, "");

				if (np) {
					pos = np;
					ancount++;
				}
			}
		}
	}

	if (ancount == 0)
		return 0;

	/* Additional records for DNS-SD PTR/SRV queries */
	if (want_add_http) {
		size_t np = dns_put_rr_srv(resp, pos, resp_cap, http_inst,
					   DNS_CLASS_FLUSH_IN, svc_ttl, ctx->http_port, svc_fqdn);

		if (np) {
			pos = np;
			arcount++;
		}
		np = dns_put_rr_txt(resp, pos, resp_cap, http_inst,
				    DNS_CLASS_FLUSH_IN, svc_ttl, "path=/");
		if (np) {
			pos = np;
			arcount++;
		}
	}
	if (want_add_ssh) {
		size_t np = dns_put_rr_srv(resp, pos, resp_cap, ssh_inst,
					   DNS_CLASS_FLUSH_IN, svc_ttl, ctx->ssh_port, svc_fqdn);

		if (np) {
			pos = np;
			arcount++;
		}
		np = dns_put_rr_txt(resp, pos, resp_cap, ssh_inst,
				    DNS_CLASS_FLUSH_IN, svc_ttl, "");
		if (np) {
			pos = np;
			arcount++;
		}
	}
	if (want_add_svc_a) {
		int already = ctx->leader.is_leader ? added_float_a : added_perm_a;

		if (!already) {
			size_t np = dns_put_rr_a(resp, pos, resp_cap, svc_fqdn,
						 DNS_CLASS_FLUSH_IN, svc_ttl, iface_ip);

			if (np) {
				pos = np;
				arcount++;
			}
		}
	}

	put_be16(resp + 6, ancount);
	put_be16(resp + 10, arcount);
	return pos;
}

size_t netd_mdns_handle_query(struct netd_mdns_ctx *ctx,
			      const uint8_t *pkt, size_t len,
			      uint32_t iface_ip, int is_llmnr,
			      uint8_t *resp, size_t resp_cap)
{
	return mdns_handle_query_impl(ctx, pkt, len, iface_ip, NULL, 0,
				      is_llmnr, resp, resp_cap, NULL);
}

/*
 * Build unsolicited gratuitous Cache-Flush announcement (goodbye=0) or Goodbye TTL=0 (goodbye=1).
 */
size_t netd_mdns_build_announce(const struct netd_mdns_ctx *ctx,
				uint32_t iface_ip, int floating_only,
				int goodbye, uint8_t *resp, size_t resp_cap)
{
	if (!ctx || !resp || resp_cap < 128 || iface_ip == 0)
		return 0;

	char flabel[NETD_HOST_MAX], ffqdn[96], pfqdn[96];

	build_floating_label(&ctx->leader, flabel, sizeof(flabel));
	snprintf(ffqdn, sizeof(ffqdn), "%s.local", flabel);
	snprintf(pfqdn, sizeof(pfqdn), "%s.local", ctx->perm_host);

	memset(resp, 0, 12);
	put_be16(resp + 2, 0x8400u); /* QR=1, AA=1 */
	size_t pos = 12;
	uint16_t ancount = 0;

	if (!floating_only) {
		uint32_t ttl = goodbye ? 0u : NETD_MDNS_TTL_PERMANENT;
		size_t np = dns_put_rr_a(resp, pos, resp_cap, pfqdn,
					 DNS_CLASS_FLUSH_IN, ttl, iface_ip);

		if (np) {
			pos = np;
			ancount++;
		}
	}

	if (ctx->leader.is_leader || (goodbye && floating_only)) {
		uint32_t ttl = goodbye ? 0u : NETD_MDNS_TTL_FLOATING;
		size_t np = dns_put_rr_a(resp, pos, resp_cap, ffqdn,
					 DNS_CLASS_FLUSH_IN, ttl, iface_ip);

		if (np) {
			pos = np;
			ancount++;
		}
	}

	if (ancount == 0)
		return 0;
	put_be16(resp + 6, ancount);
	return pos;
}

/* ---- Opt-in RFC 1002 NetBIOS-NS (UDP 137) ---------------------------------------------------- */

int netd_netbios_encode_name(const char *label, uint8_t out[34])
{
	if (!label || !*label || !out)
		return -1;
	uint8_t padded[16];

	memset(padded, ' ', 15);
	padded[15] = 0x00; /* Workstation service suffix */
	size_t n = strlen(label);

	if (n > 15)
		n = 15;
	for (size_t i = 0; i < n; i++)
		padded[i] = (uint8_t)toupper((unsigned char)label[i]);

	out[0] = 32;
	for (int i = 0; i < 16; i++) {
		out[1 + i * 2]     = (uint8_t)('A' + ((padded[i] >> 4) & 0x0fu));
		out[1 + i * 2 + 1] = (uint8_t)('A' + (padded[i] & 0x0fu));
	}
	out[33] = 0;
	return 0;
}

int netd_netbios_decode_name(const uint8_t *wire, size_t len, char *out, size_t cap)
{
	if (!wire || !out || len < 34 || cap < 16)
		return -1;
	if (wire[0] != 32 || wire[33] != 0)
		return -1;

	uint8_t raw[16];

	for (int i = 0; i < 16; i++) {
		uint8_t hi = wire[1 + i * 2];
		uint8_t lo = wire[1 + i * 2 + 1];

		if (hi < 'A' || hi > 'P' || lo < 'A' || lo > 'P')
			return -1;
		raw[i] = (uint8_t)(((hi - 'A') << 4) | (lo - 'A'));
	}
	/* Accept 0x00 (workstation) or 0x20 (file server) suffix */
	if (raw[15] != 0x00 && raw[15] != 0x20)
		return -1;

	size_t n = 15;

	while (n > 0 && raw[n - 1] == ' ')
		n--;
	if (n == 0 || n >= cap)
		return -1;
	memcpy(out, raw, n);
	out[n] = '\0';
	return 0;
}

size_t netd_netbios_handle_query(const struct netd_mdns_ctx *ctx,
				 const uint8_t *pkt, size_t len,
				 uint32_t iface_ip,
				 uint8_t *resp, size_t resp_cap)
{
	/* RFC 1002 Name Query Request: 12-byte header + 34-byte encoded name + 4-byte QTYPE/QCLASS = 50 bytes */
	if (!ctx || !pkt || !resp || len < 50 || resp_cap < 62 || iface_ip == 0)
		return 0;

	uint16_t flags = get_be16(pkt + 2);
	uint16_t qdcount = get_be16(pkt + 4);

	if ((flags & 0xf800u) != 0 || qdcount != 1)
		return 0;
	uint16_t qtype = get_be16(pkt + 46);
	uint16_t qclass = get_be16(pkt + 48);

	if (qtype != 0x0020u || qclass != 0x0001u)
		return 0;

	char name[32];

	if (netd_netbios_decode_name(pkt + 12, len - 12, name, sizeof(name)) != 0)
		return 0;

	char flabel[NETD_HOST_MAX];

	build_floating_label(&ctx->leader, flabel, sizeof(flabel));
	uint32_t ttl = 0;

	if (ctx->leader.is_leader && ci_eq(name, flabel))
		ttl = NETD_MDNS_TTL_FLOATING;
	else if (ci_eq(name, ctx->perm_host))
		ttl = NETD_MDNS_TTL_PERMANENT;
	else
		return 0;

	/* Positive Name Query Response (62 bytes) */
	memset(resp, 0, 62);
	resp[0] = pkt[0];
	resp[1] = pkt[1];
	put_be16(resp + 2, 0x8500u); /* R=1, OPCODE=0, AA=1, RD=1 */
	put_be16(resp + 4, 0);       /* QDCOUNT=0 */
	put_be16(resp + 6, 1);       /* ANCOUNT=1 */
	memcpy(resp + 12, pkt + 12, 34);
	put_be16(resp + 46, 0x0020u); /* TYPE=NB */
	put_be16(resp + 48, 0x0001u); /* CLASS=IN */
	put_be32(resp + 50, ttl);
	put_be16(resp + 54, 6);       /* RDLENGTH=6 */
	put_be16(resp + 56, 0x0000u); /* NB_FLAGS=B-node unique */
	put_be32(resp + 58, iface_ip);
	return 62;
}

/* ---- Per-interface L2-silence & mode guard (off / tap_passive / bridge slave) ---------------- */

int netd_mdns_iface_allowed(const struct netd_iface *ic)
{
	if (!ic || !ic->exists || !ic->carrier || ic->ip == 0 || ic->ifindex <= 0)
		return 0;
	if (ic->cfg.mode == NET_MODE_OFF ||
	    ic->cfg.mode == NET_MODE_TAP_PASSIVE ||
	    ic->cfg.mode == NET_MODE_BRIDGE)
		return 0;
	if (!strcmp(ic->cfg.role, "off") || !strcmp(ic->cfg.role, "tap_passive"))
		return 0;
	return ic->state == NET_DHCP_LEASED || ic->state == NET_FALLBACK_SERVER ||
	       ic->state == NET_STATIC_ONLY || ic->state == NET_CONFLICT_STATIC;
}

size_t netd_mdns_handle_iface_query(struct netd_mdns_ctx *ctx,
				    const struct netd_iface *ic,
				    const uint8_t *pkt, size_t len,
				    int is_llmnr,
				    uint8_t *resp, size_t resp_cap)
{
	return netd_mdns_handle_iface_query_ex(ctx, ic, NULL, 0, pkt, len,
					       is_llmnr, resp, resp_cap, NULL);
}

size_t netd_mdns_handle_iface_query_ex(struct netd_mdns_ctx *ctx,
				       const struct netd_iface *ic,
				       const uint32_t *local_ips, size_t n_local_ips,
				       const uint8_t *pkt, size_t len,
				       int is_llmnr,
				       uint8_t *resp, size_t resp_cap,
				       int *conflict_changed)
{
	if (conflict_changed)
		*conflict_changed = 0;
	if (!netd_mdns_iface_allowed(ic))
		return 0;
	return mdns_handle_query_impl(ctx, pkt, len, ic->ip, local_ips, n_local_ips,
				      is_llmnr, resp, resp_cap, conflict_changed);
}

size_t netd_mdns_build_iface_announce(const struct netd_mdns_ctx *ctx,
				      const struct netd_iface *ic,
				      int floating_only, int goodbye,
				      uint8_t *resp, size_t resp_cap)
{
	if (!netd_mdns_iface_allowed(ic))
		return 0;
	return netd_mdns_build_announce(ctx, ic->ip, floating_only, goodbye, resp, resp_cap);
}

size_t netd_netbios_handle_iface_query(struct netd_mdns_ctx *ctx,
				       const struct netd_iface *ic,
				       const uint8_t *pkt, size_t len,
				       uint8_t *resp, size_t resp_cap)
{
	if (!netd_mdns_iface_allowed(ic))
		return 0;
	return netd_netbios_handle_query(ctx, pkt, len, ic->ip, resp, resp_cap);
}
