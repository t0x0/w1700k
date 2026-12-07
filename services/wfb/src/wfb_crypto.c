// SPDX-License-Identifier: MIT
/*
 * Pure C11 cryptographic primitives for w1700k-wfbd:
 *   - RFC 7539 ChaCha20-Poly1305 AEAD (constant-time tag verify, zero heap alloc)
 *   - SHA-1 + Base64 for RFC 6455 WebSocket Sec-WebSocket-Accept
 *   - Safe 32-byte key file loader (raw 32 bytes or 64-char hex, never logs key)
 */
#include "wfb.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

void wfb_secure_zero(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;

	while (len--)
		*p++ = 0;
}

int wfb_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len)
{
	uint8_t diff = 0;

	for (size_t i = 0; i < len; i++)
		diff |= (uint8_t)(a[i] ^ b[i]);
	return diff == 0;
}

static uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void wr_le64(uint8_t *p, uint64_t v)
{
	wr_le32(p, (uint32_t)(v & 0xffffffffu));
	wr_le32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t rotl32(uint32_t x, int n)
{
	return (x << n) | (x >> (32 - n));
}

/* ---- RFC 7539 ChaCha20 ----------------------------------------------------------------------- */

#define CHACHA_QR(a, b, c, d) do { \
	(a) += (b); (d) ^= (a); (d) = rotl32((d), 16); \
	(c) += (d); (b) ^= (c); (b) = rotl32((b), 12); \
	(a) += (b); (d) ^= (a); (d) = rotl32((d), 8);  \
	(c) += (d); (b) ^= (c); (b) = rotl32((b), 7);  \
} while (0)

static void chacha20_block(const uint8_t key[32], uint32_t counter,
			   const uint8_t nonce[12], uint8_t out[64])
{
	uint32_t st[16];
	uint32_t x[16];

	st[0]  = 0x61707865u;
	st[1]  = 0x3320646eu;
	st[2]  = 0x79622d32u;
	st[3]  = 0x6b206574u;
	for (int i = 0; i < 8; i++)
		st[4 + i] = rd_le32(key + i * 4);
	st[12] = counter;
	st[13] = rd_le32(nonce + 0);
	st[14] = rd_le32(nonce + 4);
	st[15] = rd_le32(nonce + 8);

	memcpy(x, st, sizeof(st));
	for (int i = 0; i < 10; i++) {
		CHACHA_QR(x[0], x[4], x[8],  x[12]);
		CHACHA_QR(x[1], x[5], x[9],  x[13]);
		CHACHA_QR(x[2], x[6], x[10], x[14]);
		CHACHA_QR(x[3], x[7], x[11], x[15]);
		CHACHA_QR(x[0], x[5], x[10], x[15]);
		CHACHA_QR(x[1], x[6], x[11], x[12]);
		CHACHA_QR(x[2], x[7], x[8],  x[13]);
		CHACHA_QR(x[3], x[4], x[9],  x[14]);
	}
	for (int i = 0; i < 16; i++)
		wr_le32(out + i * 4, x[i] + st[i]);
	wfb_secure_zero(st, sizeof(st));
	wfb_secure_zero(x, sizeof(x));
}

static void chacha20_xor(const uint8_t key[32], uint32_t counter,
			 const uint8_t nonce[12], const uint8_t *in,
			 uint8_t *out, size_t len)
{
	uint8_t ks[64];
	size_t off = 0;

	while (off < len) {
		chacha20_block(key, counter++, nonce, ks);
		size_t chunk = len - off;

		if (chunk > 64u)
			chunk = 64u;
		for (size_t i = 0; i < chunk; i++)
			out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
		off += chunk;
	}
	wfb_secure_zero(ks, sizeof(ks));
}

/* ---- RFC 7539 Poly1305 (26-bit limb Donna) --------------------------------------------------- */

struct poly1305_ctx {
	uint32_t r[5];
	uint32_t h[5];
	uint32_t pad[4];
	uint8_t  buf[16];
	size_t   leftover;
};

static void poly1305_init(struct poly1305_ctx *st, const uint8_t key[32])
{
	st->r[0] = (rd_le32(key + 0))       & 0x03ffffffu;
	st->r[1] = (rd_le32(key + 3)  >> 2) & 0x03ffff03u;
	st->r[2] = (rd_le32(key + 6)  >> 4) & 0x03ffc0ffu;
	st->r[3] = (rd_le32(key + 9)  >> 6) & 0x03f03fffu;
	st->r[4] = (rd_le32(key + 12) >> 8) & 0x000fffffu;

	st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0;
	st->pad[0] = rd_le32(key + 16);
	st->pad[1] = rd_le32(key + 20);
	st->pad[2] = rd_le32(key + 24);
	st->pad[3] = rd_le32(key + 28);
	st->leftover = 0;
}

static void poly1305_blocks(struct poly1305_ctx *st, const uint8_t *m,
			    size_t bytes, int is_final)
{
	uint32_t hibit = is_final ? 0u : (1u << 24);
	uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
	uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
	uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];

	while (bytes >= 16u) {
		h0 += (rd_le32(m + 0))       & 0x03ffffffu;
		h1 += (rd_le32(m + 3)  >> 2) & 0x03ffffffu;
		h2 += (rd_le32(m + 6)  >> 4) & 0x03ffffffu;
		h3 += (rd_le32(m + 9)  >> 6) & 0x03ffffffu;
		h4 += (rd_le32(m + 12) >> 8) | hibit;

		uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 +
			      (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
		uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 +
			      (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
		uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 +
			      (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
		uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 +
			      (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
		uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 +
			      (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

		uint32_t c;

		c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x03ffffffu; d1 += c;
		c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x03ffffffu; d2 += c;
		c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x03ffffffu; d3 += c;
		c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x03ffffffu; d4 += c;
		c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x03ffffffu; h0 += c * 5u;
		c = (h0 >> 26);           h0 &= 0x03ffffffu;               h1 += c;

		m += 16;
		bytes -= 16;
	}
	st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void poly1305_update(struct poly1305_ctx *st, const uint8_t *m, size_t bytes)
{
	if (st->leftover > 0) {
		size_t want = 16u - st->leftover;

		if (want > bytes)
			want = bytes;
		memcpy(st->buf + st->leftover, m, want);
		st->leftover += want;
		m += want;
		bytes -= want;
		if (st->leftover < 16u)
			return;
		poly1305_blocks(st, st->buf, 16u, 0);
		st->leftover = 0;
	}
	if (bytes >= 16u) {
		size_t full = bytes & ~(size_t)15u;

		poly1305_blocks(st, m, full, 0);
		m += full;
		bytes -= full;
	}
	if (bytes > 0) {
		memcpy(st->buf, m, bytes);
		st->leftover = bytes;
	}
}

static void poly1305_finish(struct poly1305_ctx *st, uint8_t mac[16])
{
	if (st->leftover > 0) {
		st->buf[st->leftover] = 1u;
		for (size_t i = st->leftover + 1u; i < 16u; i++)
			st->buf[i] = 0;
		poly1305_blocks(st, st->buf, 16u, 1);
	}

	uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
	uint32_t c;

	c = h1 >> 26; h1 &= 0x03ffffffu; h2 += c;
	c = h2 >> 26; h2 &= 0x03ffffffu; h3 += c;
	c = h3 >> 26; h3 &= 0x03ffffffu; h4 += c;
	c = h4 >> 26; h4 &= 0x03ffffffu; h0 += c * 5u;
	c = h0 >> 26; h0 &= 0x03ffffffu; h1 += c;

	/* Compute h + 5 - 2^130 */
	uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x03ffffffu;
	uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x03ffffffu;
	uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x03ffffffu;
	uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x03ffffffu;
	uint32_t g4 = h4 + c - (1u << 26);

	/* Select h if h < p, else g (constant time) */
	uint32_t mask = (g4 >> 31) - 1u;

	g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
	mask = ~mask;
	h0 = (h0 & mask) | g0;
	h1 = (h1 & mask) | g1;
	h2 = (h2 & mask) | g2;
	h3 = (h3 & mask) | g3;
	h4 = (h4 & mask) | g4;

	/* Pack 5x26 -> 4x32 */
	h0 = (h0)       | (h1 << 26);
	h1 = (h1 >> 6)  | (h2 << 20);
	h2 = (h2 >> 12) | (h3 << 14);
	h3 = (h3 >> 18) | (h4 << 8);

	/* mac = (h + pad) mod 2^128 */
	uint64_t f;

	f = (uint64_t)h0 + st->pad[0];            h0 = (uint32_t)f;
	f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
	f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
	f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;

	wr_le32(mac + 0,  h0);
	wr_le32(mac + 4,  h1);
	wr_le32(mac + 8,  h2);
	wr_le32(mac + 12, h3);

	wfb_secure_zero(st, sizeof(*st));
}

static void poly1305_aead_tag(const uint8_t otk[32],
			      const uint8_t *aad, size_t aad_len,
			      const uint8_t *ct, size_t ct_len,
			      uint8_t tag[16])
{
	static const uint8_t zeros[16] = { 0 };
	struct poly1305_ctx st;
	uint8_t lens[16];

	poly1305_init(&st, otk);
	if (aad && aad_len > 0) {
		poly1305_update(&st, aad, aad_len);
		if (aad_len & 15u)
			poly1305_update(&st, zeros, 16u - (aad_len & 15u));
	}
	if (ct && ct_len > 0) {
		poly1305_update(&st, ct, ct_len);
		if (ct_len & 15u)
			poly1305_update(&st, zeros, 16u - (ct_len & 15u));
	}
	wr_le64(lens + 0, (uint64_t)aad_len);
	wr_le64(lens + 8, (uint64_t)ct_len);
	poly1305_update(&st, lens, sizeof(lens));
	poly1305_finish(&st, tag);
}

void wfb_aead_encrypt(const uint8_t key[WFB_AEAD_KEY_LEN],
		      const uint8_t nonce[WFB_AEAD_NONCE_LEN],
		      const uint8_t *aad, size_t aad_len,
		      const uint8_t *pt, size_t pt_len,
		      uint8_t *ct, uint8_t tag[WFB_AEAD_TAG_LEN])
{
	uint8_t block0[64];

	chacha20_block(key, 0u, nonce, block0);
	if (pt_len > 0)
		chacha20_xor(key, 1u, nonce, pt, ct, pt_len);
	poly1305_aead_tag(block0, aad, aad_len, ct, pt_len, tag);
	wfb_secure_zero(block0, sizeof(block0));
}

int wfb_aead_decrypt(const uint8_t key[WFB_AEAD_KEY_LEN],
		     const uint8_t nonce[WFB_AEAD_NONCE_LEN],
		     const uint8_t *aad, size_t aad_len,
		     const uint8_t *ct, size_t ct_len,
		     const uint8_t tag[WFB_AEAD_TAG_LEN],
		     uint8_t *pt)
{
	uint8_t block0[64];
	uint8_t expected[16];

	chacha20_block(key, 0u, nonce, block0);
	poly1305_aead_tag(block0, aad, aad_len, ct, ct_len, expected);
	int ok = wfb_ct_memeq(expected, tag, 16u);

	wfb_secure_zero(block0, sizeof(block0));
	wfb_secure_zero(expected, sizeof(expected));
	if (!ok) {
		if (pt && ct_len > 0)
			wfb_secure_zero(pt, ct_len);
		return -1;
	}
	if (ct_len > 0)
		chacha20_xor(key, 1u, nonce, ct, pt, ct_len);
	return 0;
}

/* ---- SHA-1 + Base64 for RFC 6455 WebSocket Handshake ----------------------------------------- */

static uint32_t rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static void wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)(v & 0xffu);
}

static void sha1_transform(uint32_t state[5], const uint8_t blk[64])
{
	uint32_t w[80];

	for (int i = 0; i < 16; i++)
		w[i] = rd_be32(blk + i * 4);
	for (int i = 16; i < 80; i++)
		w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

	uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];

	for (int i = 0; i < 80; i++) {
		uint32_t f, k;

		if (i < 20) {
			f = (b & c) | ((~b) & d);
			k = 0x5a827999u;
		} else if (i < 40) {
			f = b ^ c ^ d;
			k = 0x6ed9eba1u;
		} else if (i < 60) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8f1bbcdcu;
		} else {
			f = b ^ c ^ d;
			k = 0xca62c1d6u;
		}
		uint32_t t = rotl32(a, 5) + f + e + k + w[i];

		e = d; d = c; c = rotl32(b, 30); b = a; a = t;
	}
	state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

void wfb_sha1(const uint8_t *data, size_t len, uint8_t digest[20])
{
	uint32_t state[5] = {
		0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u
	};
	size_t off = 0;

	while (off + 64u <= len) {
		sha1_transform(state, data + off);
		off += 64u;
	}
	uint8_t tail[128];
	size_t rem = len - off;

	memset(tail, 0, sizeof(tail));
	if (rem > 0)
		memcpy(tail, data + off, rem);
	tail[rem] = 0x80u;
	size_t pad_len = (rem + 1u + 8u <= 64u) ? 64u : 128u;
	uint64_t bit_len = (uint64_t)len * 8u;

	wr_be32(tail + pad_len - 8u, (uint32_t)(bit_len >> 32));
	wr_be32(tail + pad_len - 4u, (uint32_t)(bit_len & 0xffffffffu));
	sha1_transform(state, tail);
	if (pad_len == 128u)
		sha1_transform(state, tail + 64u);
	for (int i = 0; i < 5; i++)
		wr_be32(digest + i * 4, state[i]);
}

size_t wfb_base64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap)
{
	static const char tbl[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	size_t needed = ((in_len + 2u) / 3u) * 4u + 1u;

	if (!out || out_cap < needed)
		return 0;
	size_t o = 0;

	for (size_t i = 0; i < in_len; i += 3u) {
		uint32_t v = ((uint32_t)in[i]) << 16;

		if (i + 1u < in_len)
			v |= ((uint32_t)in[i + 1u]) << 8;
		if (i + 2u < in_len)
			v |= (uint32_t)in[i + 2u];
		out[o++] = tbl[(v >> 18) & 0x3fu];
		out[o++] = tbl[(v >> 12) & 0x3fu];
		out[o++] = (i + 1u < in_len) ? tbl[(v >> 6) & 0x3fu] : '=';
		out[o++] = (i + 2u < in_len) ? tbl[v & 0x3fu] : '=';
	}
	out[o] = '\0';
	return o;
}

int wfb_ws_accept_key(const char *client_key, char *out, size_t out_cap)
{
	static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

	if (!client_key || !out || out_cap < 29u)
		return -1;
	size_t klen = strlen(client_key);

	if (klen < 16u || klen > 64u)
		return -1;
	uint8_t concat[128];
	size_t glen = sizeof(guid) - 1u;

	if (klen + glen > sizeof(concat))
		return -1;
	memcpy(concat, client_key, klen);
	memcpy(concat + klen, guid, glen);
	uint8_t digest[20];

	wfb_sha1(concat, klen + glen, digest);
	return wfb_base64_encode(digest, sizeof(digest), out, out_cap) == 28u ? 0 : -1;
}

/* ---- Key File Loader (32 raw bytes or 64 hex chars; never logs key) -------------------------- */

static int hex_nibble(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

int wfb_load_key_file(const char *path, uint8_t key_out[WFB_AEAD_KEY_LEN])
{
	if (!path || !path[0] || !key_out)
		return -1;
	FILE *fp = fopen(path, "rb");

	if (!fp)
		return -1;
	uint8_t raw[128];
	size_t n = fread(raw, 1, sizeof(raw), fp);
	int f_err = ferror(fp);
	int extra = fgetc(fp);

	fclose(fp);
	if (f_err || extra != EOF) {
		wfb_secure_zero(raw, sizeof(raw));
		return -1;
	}
	if (n == WFB_AEAD_KEY_LEN) {
		memcpy(key_out, raw, WFB_AEAD_KEY_LEN);
		wfb_secure_zero(raw, sizeof(raw));
		return 0;
	}
	/* Trim trailing whitespace for hex-encoded key files */
	while (n > 0 && isspace(raw[n - 1u]))
		n--;
	size_t start = 0;

	while (start < n && isspace(raw[start]))
		start++;
	if (n - start == WFB_AEAD_KEY_LEN * 2u) {
		for (size_t i = 0; i < WFB_AEAD_KEY_LEN; i++) {
			int hi = hex_nibble(raw[start + i * 2u]);
			int lo = hex_nibble(raw[start + i * 2u + 1u]);

			if (hi < 0 || lo < 0) {
				wfb_secure_zero(raw, sizeof(raw));
				wfb_secure_zero(key_out, WFB_AEAD_KEY_LEN);
				return -1;
			}
			key_out[i] = (uint8_t)((hi << 4) | lo);
		}
		wfb_secure_zero(raw, sizeof(raw));
		return 0;
	}
	wfb_secure_zero(raw, sizeof(raw));
	return -1;
}
