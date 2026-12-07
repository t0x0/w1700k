// SPDX-License-Identifier: MIT
/*
 * Wire protocol encoding/decoding, replay-window defense, and input validators
 * for w1700k-meshd.
 */
#include "mesh.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>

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

static void put_be64(uint8_t *p, uint64_t v)
{
	put_be32(p, (uint32_t)(v >> 32));
	put_be32(p + 4, (uint32_t)(v & 0xffffffffu));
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

static uint64_t get_be64(const uint8_t *p)
{
	return ((uint64_t)get_be32(p) << 32) | (uint64_t)get_be32(p + 4);
}

static void copy_fixed_str(uint8_t *dst, size_t dst_len, const char *src)
{
	memset(dst, 0, dst_len);
	if (!src)
		return;
	size_t n = strnlen(src, dst_len);

	if (n > 0)
		memcpy(dst, src, n);
}

static void sanitize_hostname(const char *src, char *dst, size_t dst_cap)
{
	if (!dst || dst_cap == 0)
		return;
	size_t o = 0;

	if (src) {
		for (size_t i = 0; src[i] != '\0' && o + 1 < dst_cap; i++) {
			unsigned char c = (unsigned char)src[i];

			if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			    (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')
				dst[o++] = (char)c;
		}
	}
	dst[o] = '\0';
}

static void read_fixed_str(const uint8_t *src, size_t src_len, char *dst, size_t dst_cap)
{
	if (!dst || dst_cap == 0)
		return;
	size_t n = 0;

	while (n < src_len && n + 1 < dst_cap && src[n] != '\0') {
		unsigned char c = src[n];

		if (c < 0x20u || c >= 0x7fu)
			break;
		dst[n] = (char)c;
		n++;
	}
	dst[n] = '\0';
}

int mesh_replay_check(struct mesh_replay_win *win, uint64_t seq)
{
	if (!win || seq == 0)
		return -1;
	if (!win->initialized) {
		win->initialized = 1;
		win->max_seq = seq;
		win->bitmap = 1ull;
		return 0;
	}
	if (seq > win->max_seq) {
		uint64_t diff = seq - win->max_seq;

		if (diff >= 64ull)
			win->bitmap = 1ull;
		else
			win->bitmap = (win->bitmap << diff) | 1ull;
		win->max_seq = seq;
		return 0;
	}
	uint64_t diff = win->max_seq - seq;

	if (diff >= 64ull)
		return -1;
	uint64_t bit = 1ull << diff;

	if (win->bitmap & bit)
		return -1;
	win->bitmap |= bit;
	return 0;
}

void mesh_sanitize_serial(const char *in, char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	if (!in)
		return;
	const char *p = in;

	while (*p && isspace((unsigned char)*p))
		p++;
	size_t n = 0;

	while (*p && n + 1 < cap) {
		unsigned char c = (unsigned char)*p++;

		if (c == '\r' || c == '\n')
			break;
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == ':')
			out[n++] = (char)c;
	}
	out[n] = '\0';
}

int mesh_node_id_valid(const char *id)
{
	if (!id || !id[0])
		return 0;
	size_t len = 0;

	for (const char *p = id; *p; p++) {
		unsigned char c = (unsigned char)*p;

		if (!isalnum(c) && c != '-' && c != '_')
			return 0;
		len++;
		if (len > 8u)
			return 0;
	}
	return 1;
}

int mesh_role_valid(const char *role)
{
	static const char *const allowed[] = {
		"idle", "sniffer", "sigwatch", "sniffer+sigwatch",
		"droneid", "spectrum", "elrs", "esb", "esb-video",
		"fpv", "ddc", "auracast", "ism", "radar", "sdr", "gpsview"
	};

	if (!role || !role[0])
		return 0;
	for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
		if (strcmp(role, allowed[i]) == 0)
			return 1;
	}
	return 0;
}

int mesh_http_port_valid(uint16_t port)
{
	/* Allow standard Hub HTTP port 80 and unprivileged ports >= 1024; reject privileged ports (e.g. SSH 22) */
	return port == 80u || port >= 1024u;
}

int mesh_ipv4_is_valid_unicast(uint32_t ip_host_order)
{
	/* Reject 0.0.0.0/8, multicast 224.0.0.0/4, broadcast/reserved 240.0.0.0/4 */
	if ((ip_host_order & 0xff000000u) == 0u)
		return 0;
	if ((ip_host_order & 0xe0000000u) == 0xe0000000u)
		return 0;
	return 1;
}

int mesh_ipv4_is_private_lan(uint32_t ip_host_order)
{
	/* RFC 1918 private LANs (10/8 incl. 10.77.x.x fallback, 172.16/12, 192.168/16),
	 * RFC 3927 link-local (169.254/16 excl. 169.254.169.254), and RFC 6598 (100.64/10). */
	if ((ip_host_order & 0xff000000u) == 0x0a000000u)
		return 1;
	if ((ip_host_order & 0xfff00000u) == 0xac100000u)
		return 1;
	if ((ip_host_order & 0xffff0000u) == 0xc0a80000u)
		return 1;
	if ((ip_host_order & 0xffff0000u) == 0xa9fe0000u && ip_host_order != 0xa9fea9feu)
		return 1;
	if ((ip_host_order & 0xffc00000u) == 0x64400000u)
		return 1;
	return 0;
}

int mesh_ipv4_is_fallback_lan(uint32_t ip_host_order)
{
	/* Isolated fallback server subnet 10.77.0.0/24 (§9.4) */
	return (ip_host_order & 0xffffff00u) == 0x0a4d0000u;
}

void mesh_format_ipv4(uint32_t ip, char *buf, size_t cap)
{
	if (!buf || cap == 0)
		return;
	snprintf(buf, cap, "%u.%u.%u.%u",
		 (unsigned)((ip >> 24) & 0xffu),
		 (unsigned)((ip >> 16) & 0xffu),
		 (unsigned)((ip >> 8) & 0xffu),
		 (unsigned)(ip & 0xffu));
}

int mesh_parse_ipv4(const char *s, uint32_t *out)
{
	struct in_addr a;

	if (!s || !out)
		return -1;
	if (inet_pton(AF_INET, s, &a) != 1)
		return -1;
	*out = ntohl(a.s_addr);
	return 0;
}

int mesh_packet_encode(const struct mesh_packet *pkt,
		       const uint8_t *key, int sign,
		       uint8_t out[MESH_PACKET_SIZE])
{
	if (!pkt || !out)
		return -1;
	if (pkt->msg_type < MESH_MSG_BEACON || pkt->msg_type > MESH_MSG_ROLE_ACK)
		return -1;
	if (!mesh_node_id_valid(pkt->node_id))
		return -1;

	memset(out, 0, MESH_PACKET_SIZE);
	out[0] = MESH_MAGIC_0;
	out[1] = MESH_MAGIC_1;
	out[2] = MESH_MAGIC_2;
	out[3] = MESH_MAGIC_3;
	out[4] = MESH_PROTO_VERSION;
	out[5] = pkt->msg_type;
	uint8_t flags = pkt->flags;

	if (sign && key)
		flags |= MESH_FLAG_AUTH;
	else
		flags &= (uint8_t)~MESH_FLAG_AUTH;
	out[6] = flags;
	if (pkt->has_temp) {
		int v = (int)pkt->temp_c + 50;

		if (v < 1)
			v = 1;
		else if (v > 255)
			v = 255;
		out[7] = (uint8_t)v;
	} else {
		out[7] = 0;
	}

	copy_fixed_str(out + 8, 8, pkt->node_id);
	memcpy(out + 16, pkt->mac, 6);
	put_be16(out + 22, pkt->http_port);
	put_be16(out + 24, pkt->mesh_port);
	put_be16(out + 26, pkt->leader_prio);
	put_be32(out + 28, pkt->advertise_ip);
	put_be64(out + 32, pkt->epoch);
	put_be64(out + 40, pkt->seq);
	put_be32(out + 48, pkt->uptime_s);
	put_be32(out + 52, pkt->caps_mask);
	copy_fixed_str(out + 56, 16, pkt->active_svc);
	copy_fixed_str(out + 72, 16, pkt->assigned_role);
	copy_fixed_str(out + 88, 16, pkt->target_node_id);
	copy_fixed_str(out + 104, 24, pkt->perm_host);
	char s_clean[MESH_SERIAL_MAX];

	mesh_sanitize_serial(pkt->serial, s_clean, sizeof(s_clean));
	copy_fixed_str(out + 128, 32, s_clean);

	if (sign && key)
		mesh_hmac_sha256(key, MESH_KEY_LEN, out, MESH_HMAC_OFFSET, out + MESH_HMAC_OFFSET);
	return 0;
}

int mesh_packet_decode(const uint8_t *in, size_t len,
		       struct mesh_packet *out)
{
	if (!in || !out || (len != MESH_PACKET_SIZE && len != MESH_PACKET_V1_SIZE))
		return -1;
	if (in[0] != MESH_MAGIC_0 || in[1] != MESH_MAGIC_1 ||
	    in[2] != MESH_MAGIC_2 || in[3] != MESH_MAGIC_3)
		return -1;
	if (in[4] != MESH_PROTO_VERSION)
		return -1;
	if (in[5] < MESH_MSG_BEACON || in[5] > MESH_MSG_ROLE_ACK)
		return -1;

	memset(out, 0, sizeof(*out));
	out->version = in[4];
	out->msg_type = in[5];
	out->flags = in[6];
	if (in[7] != 0) {
		int t = (int)in[7] - 50;

		if (t < -128)
			t = -128;
		else if (t > 127)
			t = 127;
		out->has_temp = 1;
		out->temp_c = (int8_t)t;
	}
	read_fixed_str(in + 8, 8, out->node_id, sizeof(out->node_id));
	if (!mesh_node_id_valid(out->node_id))
		return -1;
	memcpy(out->mac, in + 16, 6);
	out->http_port = get_be16(in + 22);
	out->mesh_port = get_be16(in + 24);
	out->leader_prio = get_be16(in + 26);
	out->advertise_ip = get_be32(in + 28);
	out->epoch = get_be64(in + 32);
	out->seq = get_be64(in + 40);
	out->uptime_s = get_be32(in + 48);
	out->caps_mask = get_be32(in + 52);
	read_fixed_str(in + 56, 16, out->active_svc, sizeof(out->active_svc));
	read_fixed_str(in + 72, 16, out->assigned_role, sizeof(out->assigned_role));
	read_fixed_str(in + 88, 16, out->target_node_id, sizeof(out->target_node_id));
	char raw_host[MESH_HOST_MAX];

	read_fixed_str(in + 104, 24, raw_host, sizeof(raw_host));
	sanitize_hostname(raw_host, out->perm_host, sizeof(out->perm_host));
	if (len == MESH_PACKET_SIZE) {
		char raw_serial[MESH_SERIAL_MAX];

		read_fixed_str(in + 128, 32, raw_serial, sizeof(raw_serial));
		mesh_sanitize_serial(raw_serial, out->serial, sizeof(out->serial));
		memcpy(out->hmac, in + MESH_HMAC_OFFSET, MESH_HMAC_LEN);
	} else {
		memcpy(out->hmac, in + MESH_HMAC_V1_OFFSET, MESH_HMAC_LEN);
	}
	return 0;
}

int mesh_packet_verify(const uint8_t *in, size_t len,
		       const uint8_t key[MESH_KEY_LEN])
{
	if (!in || !key || (len != MESH_PACKET_SIZE && len != MESH_PACKET_V1_SIZE))
		return -1;
	if (!(in[6] & MESH_FLAG_AUTH))
		return -1;
	size_t hmac_off = (len == MESH_PACKET_SIZE) ? MESH_HMAC_OFFSET : MESH_HMAC_V1_OFFSET;
	uint8_t expected[MESH_HMAC_LEN];

	mesh_hmac_sha256(key, MESH_KEY_LEN, in, hmac_off, expected);
	int diff = mesh_ct_memcmp(expected, in + hmac_off, MESH_HMAC_LEN);

	mesh_secure_zero(expected, sizeof(expected));
	return diff == 0 ? 0 : -1;
}
