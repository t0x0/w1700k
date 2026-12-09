// SPDX-License-Identifier: MIT
/*
 * RFC 7748 Curve25519 (X25519) key derivation & strict WireGuard Base64 codec.
 * Adapted from TweetNaCl public-domain constant-time Montgomery ladder.
 */
#define _GNU_SOURCE
#include "wg.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

typedef int64_t gf[16];

static const gf _121665 = { 0xDB41, 1 };

void wg_secure_zero(void *p, size_t n)
{
	volatile uint8_t *vp = (volatile uint8_t *)p;

	while (n--)
		*vp++ = 0;
}

static void car25519(gf o)
{
	for (int i = 0; i < 16; i++) {
		o[i] += (1ll << 16);
		int64_t c = o[i] >> 16;

		o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
		o[i] -= (int64_t)((uint64_t)c << 16);
	}
}

static void sel25519(gf p, gf q, int b)
{
	int64_t c = ~(int64_t)(b - 1);

	for (int i = 0; i < 16; i++) {
		int64_t t = c & (p[i] ^ q[i]);

		p[i] ^= t;
		q[i] ^= t;
	}
}

static void pack25519(uint8_t *o, const gf n)
{
	gf m, t;

	for (int i = 0; i < 16; i++)
		t[i] = n[i];
	car25519(t);
	car25519(t);
	car25519(t);
	for (int j = 0; j < 2; j++) {
		m[0] = t[0] - 0xffed;
		for (int i = 1; i < 15; i++) {
			m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
			m[i - 1] &= 0xffff;
		}
		m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
		int b = (int)((m[15] >> 16) & 1);

		m[14] &= 0xffff;
		sel25519(t, m, 1 - b);
	}
	for (int i = 0; i < 16; i++) {
		o[2 * i] = (uint8_t)(t[i] & 0xff);
		o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xff);
	}
}

static void unpack25519(gf o, const uint8_t *n)
{
	for (int i = 0; i < 16; i++)
		o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
	o[15] &= 0x7fff;
}

static void gf_add(gf o, const gf a, const gf b)
{
	for (int i = 0; i < 16; i++)
		o[i] = a[i] + b[i];
}

static void gf_sub(gf o, const gf a, const gf b)
{
	for (int i = 0; i < 16; i++)
		o[i] = a[i] - b[i];
}

static void gf_mul(gf o, const gf a, const gf b)
{
	int64_t t[31];

	for (int i = 0; i < 31; i++)
		t[i] = 0;
	for (int i = 0; i < 16; i++)
		for (int j = 0; j < 16; j++)
			t[i + j] += a[i] * b[j];
	for (int i = 0; i < 15; i++)
		t[i] += 38 * t[i + 16];
	for (int i = 0; i < 16; i++)
		o[i] = t[i];
	car25519(o);
	car25519(o);
}

static void gf_sq(gf o, const gf a)
{
	gf_mul(o, a, a);
}

static void gf_inv(gf o, const gf i)
{
	gf c;

	for (int a = 0; a < 16; a++)
		c[a] = i[a];
	for (int a = 253; a >= 0; a--) {
		gf_sq(c, c);
		if (a != 2 && a != 4)
			gf_mul(c, c, i);
	}
	for (int a = 0; a < 16; a++)
		o[a] = c[a];
}

static void scalarmult(uint8_t q[32], const uint8_t n[32], const uint8_t p[32])
{
	uint8_t z[32];
	int64_t x[80];
	gf a, b, c, d, e, f;

	memcpy(z, n, 32);
	z[31] = (uint8_t)((z[31] & 127) | 64);
	z[0] &= 248;
	unpack25519(x, p);
	for (int i = 0; i < 16; i++) {
		b[i] = x[i];
		d[i] = a[i] = c[i] = 0;
	}
	a[0] = d[0] = 1;
	for (int i = 254; i >= 0; i--) {
		int r = (z[i >> 3] >> (i & 7)) & 1;

		sel25519(a, b, r);
		sel25519(c, d, r);
		gf_add(e, a, c);
		gf_sub(a, a, c);
		gf_add(c, b, d);
		gf_sub(b, b, d);
		gf_sq(d, e);
		gf_sq(f, a);
		gf_mul(a, c, a);
		gf_mul(c, b, e);
		gf_add(e, a, c);
		gf_sub(a, a, c);
		gf_sq(b, a);
		gf_sub(c, d, f);
		gf_mul(a, c, _121665);
		gf_add(a, a, d);
		gf_mul(c, c, a);
		gf_mul(a, d, f);
		gf_mul(d, b, x);
		gf_sq(b, e);
		sel25519(a, b, r);
		sel25519(c, d, r);
	}
	for (int i = 0; i < 16; i++) {
		x[i + 16] = a[i];
		x[i + 32] = c[i];
		x[i + 48] = b[i];
		x[i + 64] = d[i];
	}
	gf_inv(x + 32, x + 32);
	gf_mul(x + 16, x + 16, x + 32);
	pack25519(q, x + 16);
	wg_secure_zero(z, sizeof(z));
}

void wg_x25519_pubkey(const uint8_t priv[WG_KEY_LEN], uint8_t pub[WG_KEY_LEN])
{
	static const uint8_t basepoint[32] = { 9 };

	scalarmult(pub, priv, basepoint);
}

static const char B64_ALPHA[] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void wg_b64_encode(const uint8_t in[WG_KEY_LEN], char out[WG_KEY_B64_LEN])
{
	size_t o = 0;

	for (size_t i = 0; i < 30; i += 3) {
		uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];

		out[o++] = B64_ALPHA[(v >> 18) & 63];
		out[o++] = B64_ALPHA[(v >> 12) & 63];
		out[o++] = B64_ALPHA[(v >> 6) & 63];
		out[o++] = B64_ALPHA[v & 63];
	}
	/* Final 2 bytes (indices 30, 31) -> 3 chars + '=' */
	uint32_t v = ((uint32_t)in[30] << 16) | ((uint32_t)in[31] << 8);

	out[o++] = B64_ALPHA[(v >> 18) & 63];
	out[o++] = B64_ALPHA[(v >> 12) & 63];
	out[o++] = B64_ALPHA[(v >> 6) & 63];
	out[o++] = '=';
	out[o] = '\0';
}

static int b64_val(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return (int)(c - 'A');
	if (c >= 'a' && c <= 'z')
		return (int)(c - 'a' + 26);
	if (c >= '0' && c <= '9')
		return (int)(c - '0' + 52);
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

int wg_b64_decode(const char *in, uint8_t out[WG_KEY_LEN])
{
	if (!in || strlen(in) != 44u || in[43] != '=')
		return -1;
	size_t o = 0;

	for (size_t i = 0; i < 40; i += 4) {
		int a = b64_val((unsigned char)in[i]);
		int b = b64_val((unsigned char)in[i + 1]);
		int c = b64_val((unsigned char)in[i + 2]);
		int d = b64_val((unsigned char)in[i + 3]);

		if (a < 0 || b < 0 || c < 0 || d < 0)
			return -1;
		uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;

		out[o++] = (uint8_t)((v >> 16) & 0xff);
		out[o++] = (uint8_t)((v >> 8) & 0xff);
		out[o++] = (uint8_t)(v & 0xff);
	}
	int a = b64_val((unsigned char)in[40]);
	int b = b64_val((unsigned char)in[41]);
	int c = b64_val((unsigned char)in[42]);

	if (a < 0 || b < 0 || c < 0 || (c & 3) != 0)
		return -1;
	uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6);

	out[o++] = (uint8_t)((v >> 16) & 0xff);
	out[o++] = (uint8_t)((v >> 8) & 0xff);
	return 0;
}

static int fill_random(uint8_t *buf, size_t len)
{
	size_t done = 0;

	while (done < len) {
		ssize_t r = getrandom(buf + done, len - done, 0);

		if (r > 0) {
			done += (size_t)r;
			continue;
		}
		if (r < 0 && errno == EINTR)
			continue;
		break;
	}
	if (done == len)
		return 0;
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return -1;
	while (done < len) {
		ssize_t r = read(fd, buf + done, len - done);

		if (r > 0)
			done += (size_t)r;
		else if (r < 0 && errno == EINTR)
			continue;
		else
			break;
	}
	close(fd);
	return (done == len) ? 0 : -1;
}

int wg_generate_keypair(char priv_b64[WG_KEY_B64_LEN], char pub_b64[WG_KEY_B64_LEN])
{
	uint8_t priv[WG_KEY_LEN], pub[WG_KEY_LEN];

	if (fill_random(priv, sizeof(priv)) != 0)
		return -1;
	priv[0] &= 248;
	priv[31] = (uint8_t)((priv[31] & 127) | 64);
	wg_x25519_pubkey(priv, pub);
	wg_b64_encode(priv, priv_b64);
	wg_b64_encode(pub, pub_b64);
	wg_secure_zero(priv, sizeof(priv));
	wg_secure_zero(pub, sizeof(pub));
	return 0;
}

int wg_generate_psk(char psk_b64[WG_KEY_B64_LEN])
{
	uint8_t psk[WG_KEY_LEN];

	if (fill_random(psk, sizeof(psk)) != 0)
		return -1;
	wg_b64_encode(psk, psk_b64);
	wg_secure_zero(psk, sizeof(psk));
	return 0;
}

int wg_derive_pubkey_b64(const char *priv_b64, char pub_b64[WG_KEY_B64_LEN])
{
	uint8_t priv[WG_KEY_LEN], pub[WG_KEY_LEN];

	if (wg_b64_decode(priv_b64, priv) != 0)
		return -1;
	wg_x25519_pubkey(priv, pub);
	wg_b64_encode(pub, pub_b64);
	wg_secure_zero(priv, sizeof(priv));
	wg_secure_zero(pub, sizeof(pub));
	return 0;
}
