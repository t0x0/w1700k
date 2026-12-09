// SPDX-License-Identifier: MIT
/*
 * BLE 5.x 1M/2M GFSK Physical Layer, Extended Advertising / BIGInfo / BAAS / BASE Parser,
 * FIPS-197 AES-128 / RFC 4493 AES-CMAC / BLE h8 / RFC 3610 AES-128-CCM Crypto,
 * and Auracast BIS Receiver.
 */
#include "auracast_ble.h"
#include "hw/mt7996/iq_format.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* ---- Common Helpers ------------------------------------------------------------------------ */

void auracast_secure_zero(void *p, size_t n)
{
	volatile uint8_t *vp = (volatile uint8_t *)p;

	while (n--)
		*vp++ = 0;
}

int auracast_ct_memeq(const uint8_t *a, const uint8_t *b, size_t n)
{
	uint8_t diff = 0;

	for (size_t i = 0; i < n; i++)
		diff |= (uint8_t)(a[i] ^ b[i]);
	return diff == 0;
}

uint64_t auracast_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static uint16_t rd_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_le24(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

static uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint8_t bitrev8(uint8_t b)
{
	b = (uint8_t)(((b & 0xf0u) >> 4) | ((b & 0x0fu) << 4));
	b = (uint8_t)(((b & 0xccu) >> 2) | ((b & 0x33u) << 2));
	b = (uint8_t)(((b & 0xaau) >> 1) | ((b & 0x55u) << 1));
	return b;
}

/* ---- BLE Channel Map, Whitening, CRC-24 & BIS Access Address ------------------------------- */

uint32_t ble_channel_freq_mhz(uint8_t ch)
{
	if (ch == 37u)
		return 2402u;
	if (ch == 38u)
		return 2426u;
	if (ch == 39u)
		return 2480u;
	if (ch <= 10u)
		return 2404u + 2u * (uint32_t)ch;
	if (ch <= 36u)
		return 2428u + 2u * (uint32_t)(ch - 11u);
	return 2402u;
}

int ble_freq_to_channel(uint32_t freq_mhz)
{
	if (freq_mhz < 2402u || freq_mhz > 2480u || (freq_mhz & 1u) != 0)
		return -1;
	if (freq_mhz == 2402u)
		return 37;
	if (freq_mhz == 2426u)
		return 38;
	if (freq_mhz == 2480u)
		return 39;
	if (freq_mhz <= 2424u)
		return (int)((freq_mhz - 2404u) / 2u);
	return (int)(11u + (freq_mhz - 2428u) / 2u);
}

void ble_whiten(uint8_t *buf, size_t len, uint8_t channel)
{
	uint8_t lfsr = (uint8_t)((channel & 0x3fu) | 0x40u);

	for (size_t i = 0; i < len; i++) {
		uint8_t mask = 0;

		for (int b = 0; b < 8; b++) {
			if (lfsr & 1u)
				mask |= (uint8_t)(1u << b);
			uint8_t fb = (uint8_t)(lfsr & 1u);

			lfsr >>= 1;
			if (fb)
				lfsr ^= 0x44u;
		}
		buf[i] ^= mask;
	}
}

uint32_t ble_crc24(const uint8_t *data, size_t len, uint32_t crc_init)
{
	uint32_t crc = crc_init & 0x00ffffffu;

	for (size_t i = 0; i < len; i++) {
		uint8_t d = data[i];

		for (int b = 0; b < 8; b++) {
			uint32_t in_bit = (uint32_t)((d >> b) & 1u);
			uint32_t fb = ((crc >> 23) & 1u) ^ in_bit;

			crc = (crc << 1) & 0x00ffffffu;
			if (fb)
				crc ^= 0x00065bu;
		}
	}
	return crc;
}

void ble_crc24_encode(uint32_t crc, uint8_t out[3])
{
	/* Bluetooth Core Spec Vol 6 Part B §3.1.1: pos 23 transmitted first */
	out[0] = bitrev8((uint8_t)((crc >> 16) & 0xffu));
	out[1] = bitrev8((uint8_t)((crc >> 8) & 0xffu));
	out[2] = bitrev8((uint8_t)(crc & 0xffu));
}

uint32_t ble_derive_bis_aa(uint32_t seed_aa, uint8_t bis_num)
{
	/* Bluetooth Core Spec v5.2+ Vol 6 Part B §2.1.2 */
	uint32_t d = (35u * (uint32_t)bis_num + 42u) & 0x7fu;
	uint32_t d0 = (d >> 0) & 1u;
	uint32_t d1 = (d >> 1) & 1u;
	uint32_t d2 = (d >> 2) & 1u;
	uint32_t d3 = (d >> 3) & 1u;
	uint32_t d4 = (d >> 4) & 1u;
	uint32_t d5 = (d >> 5) & 1u;
	uint32_t d6 = (d >> 6) & 1u;
	uint32_t dw = (d0 << 31) | (d0 << 30) | (d6 << 29) |
		      (d1 << 28) | (d1 << 27) | (d5 << 26) |
		      (d2 << 25) | (d2 << 24) | (d4 << 23) |
		      (d3 << 22) | (d3 << 21) | (d4 << 20) |
		      (d5 << 19) | (d6 << 18);

	return seed_aa ^ dw;
}

/* ---- Compact FIPS-197 AES-128, RFC 4493 AES-CMAC, BLE h8 & RFC 3610 AES-128-CCM ------------ */

static const uint8_t AES_SBOX[256] = {
	0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
	0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
	0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
	0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
	0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
	0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
	0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
	0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
	0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
	0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
	0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
	0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
	0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
	0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
	0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
	0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static uint8_t aes_xtime(uint8_t x)
{
	return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

static void aes128_expand_key(const uint8_t key[16], uint8_t rk[176])
{
	static const uint8_t rcon[10] = {
		0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
	};
	memcpy(rk, key, 16);
	for (int i = 4; i < 44; i++) {
		uint8_t t[4];

		memcpy(t, rk + (i - 1) * 4, 4);
		if ((i & 3) == 0) {
			uint8_t tmp = t[0];

			t[0] = (uint8_t)(AES_SBOX[t[1]] ^ rcon[i / 4 - 1]);
			t[1] = AES_SBOX[t[2]];
			t[2] = AES_SBOX[t[3]];
			t[3] = AES_SBOX[tmp];
		}
		for (int j = 0; j < 4; j++)
			rk[i * 4 + j] = (uint8_t)(rk[(i - 4) * 4 + j] ^ t[j]);
	}
}

void auracast_aes128_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
	uint8_t rk[176];
	uint8_t s[16];

	aes128_expand_key(key, rk);
	for (int i = 0; i < 16; i++)
		s[i] = (uint8_t)(in[i] ^ rk[i]);

	for (int r = 1; r <= 10; r++) {
		uint8_t t[16];

		/* SubBytes + ShiftRows */
		t[0]  = AES_SBOX[s[0]];  t[4]  = AES_SBOX[s[4]];
		t[8]  = AES_SBOX[s[8]];  t[12] = AES_SBOX[s[12]];
		t[1]  = AES_SBOX[s[5]];  t[5]  = AES_SBOX[s[9]];
		t[9]  = AES_SBOX[s[13]]; t[13] = AES_SBOX[s[1]];
		t[2]  = AES_SBOX[s[10]]; t[6]  = AES_SBOX[s[14]];
		t[10] = AES_SBOX[s[2]];  t[14] = AES_SBOX[s[6]];
		t[3]  = AES_SBOX[s[15]]; t[7]  = AES_SBOX[s[3]];
		t[11] = AES_SBOX[s[7]];  t[15] = AES_SBOX[s[11]];

		if (r < 10) {
			/* MixColumns */
			for (int c = 0; c < 4; c++) {
				uint8_t a0 = t[c * 4 + 0];
				uint8_t a1 = t[c * 4 + 1];
				uint8_t a2 = t[c * 4 + 2];
				uint8_t a3 = t[c * 4 + 3];
				uint8_t ax = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);

				s[c * 4 + 0] = (uint8_t)(a0 ^ ax ^ aes_xtime((uint8_t)(a0 ^ a1)));
				s[c * 4 + 1] = (uint8_t)(a1 ^ ax ^ aes_xtime((uint8_t)(a1 ^ a2)));
				s[c * 4 + 2] = (uint8_t)(a2 ^ ax ^ aes_xtime((uint8_t)(a2 ^ a3)));
				s[c * 4 + 3] = (uint8_t)(a3 ^ ax ^ aes_xtime((uint8_t)(a3 ^ a0)));
			}
		} else {
			memcpy(s, t, 16);
		}
		for (int i = 0; i < 16; i++)
			s[i] ^= rk[r * 16 + i];
	}
	memcpy(out, s, 16);
	auracast_secure_zero(rk, sizeof(rk));
	auracast_secure_zero(s, sizeof(s));
}

static void cmac_subkey_shift(const uint8_t in[16], uint8_t out[16])
{
	uint8_t msb = (uint8_t)((in[0] & 0x80u) ? 0x87u : 0x00u);

	for (int i = 0; i < 15; i++)
		out[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
	out[15] = (uint8_t)((in[15] << 1) ^ msb);
}

void auracast_aes_cmac(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t mac[16])
{
	uint8_t zero[16] = { 0 };
	uint8_t l[16], k1[16], k2[16], x[16], last[16];

	auracast_aes128_encrypt(key, zero, l);
	cmac_subkey_shift(l, k1);
	cmac_subkey_shift(k1, k2);

	size_t n_blocks = (len + 15u) / 16u;
	int complete = (len > 0 && (len % 16u) == 0);

	if (n_blocks == 0) {
		n_blocks = 1;
		complete = 0;
	}

	memset(x, 0, sizeof(x));
	for (size_t b = 0; b + 1 < n_blocks; b++) {
		uint8_t y[16];

		for (int i = 0; i < 16; i++)
			y[i] = (uint8_t)(x[i] ^ msg[b * 16u + (size_t)i]);
		auracast_aes128_encrypt(key, y, x);
	}

	size_t off = (n_blocks - 1u) * 16u;
	size_t rem = (len >= off) ? (len - off) : 0u;

	if (rem > 16u)
		rem = 16u;
	memset(last, 0, sizeof(last));
	if (rem > 0)
		memcpy(last, msg + off, rem);
	if (complete) {
		for (int i = 0; i < 16; i++)
			last[i] ^= k1[i];
	} else {
		last[rem] = 0x80u;
		for (int i = 0; i < 16; i++)
			last[i] ^= k2[i];
	}
	for (int i = 0; i < 16; i++)
		last[i] ^= x[i];
	auracast_aes128_encrypt(key, last, mac);

	auracast_secure_zero(l, sizeof(l));
	auracast_secure_zero(k1, sizeof(k1));
	auracast_secure_zero(k2, sizeof(k2));
	auracast_secure_zero(x, sizeof(x));
	auracast_secure_zero(last, sizeof(last));
}

void auracast_derive_gsk(const uint8_t broadcast_code[16], const uint8_t gskd[16],
			 uint8_t gsk_out[16])
{
	/* Bluetooth Core Spec Vol 3 Part H §2.2.10 & BAP §3.7.2:
	 *   salt  = s1("BIG1") = AES-CMAC(0^16, "BIG1")
	 *   IGLTK = h7(salt, Broadcast_Code) = AES-CMAC(salt, Broadcast_Code)
	 *   GLTK  = h6(IGLTK, "BIG2") = AES-CMAC(IGLTK, "BIG2")
	 *   GSK   = h8(GLTK, GSKD, "BIG3") = AES-CMAC(AES-CMAC(GSKD, GLTK), "BIG3") */
	static const uint8_t zero[16] = { 0 };
	static const uint8_t big1[4] = { 'B', 'I', 'G', '1' };
	static const uint8_t big2[4] = { 'B', 'I', 'G', '2' };
	static const uint8_t big3[4] = { 'B', 'I', 'G', '3' };
	uint8_t salt[16], igltk[16], gltk[16], ik[16];

	auracast_aes_cmac(zero, big1, sizeof(big1), salt);
	auracast_aes_cmac(salt, broadcast_code, 16, igltk);
	auracast_aes_cmac(igltk, big2, sizeof(big2), gltk);
	auracast_aes_cmac(gskd, gltk, 16, ik);
	auracast_aes_cmac(ik, big3, sizeof(big3), gsk_out);

	auracast_secure_zero(salt, sizeof(salt));
	auracast_secure_zero(igltk, sizeof(igltk));
	auracast_secure_zero(gltk, sizeof(gltk));
	auracast_secure_zero(ik, sizeof(ik));
}

void auracast_make_bis_nonce(uint64_t payload_cnt, uint32_t bis_aa, const uint8_t giv[8],
			     uint8_t nonce[13])
{
	/* Core Spec Vol 6 Part E §2.1:
	 *   nonce[0..4] = 39-bit bisPayloadCounter | (direction=1 << 39)
	 *   IV[31:0]  = GIV[31:0] XOR BIS_Access_Address (little-endian)
	 *   IV[63:32] = GIV[63:32] */
	nonce[0] = (uint8_t)(payload_cnt & 0xffu);
	nonce[1] = (uint8_t)((payload_cnt >> 8) & 0xffu);
	nonce[2] = (uint8_t)((payload_cnt >> 16) & 0xffu);
	nonce[3] = (uint8_t)((payload_cnt >> 24) & 0xffu);
	nonce[4] = (uint8_t)(((payload_cnt >> 32) & 0x7fu) | 0x80u);
	memcpy(nonce + 5, giv, 8);
	nonce[5] ^= (uint8_t)(bis_aa & 0xffu);
	nonce[6] ^= (uint8_t)((bis_aa >> 8) & 0xffu);
	nonce[7] ^= (uint8_t)((bis_aa >> 16) & 0xffu);
	nonce[8] ^= (uint8_t)((bis_aa >> 24) & 0xffu);
}

static void ccm_compute_cbc_mac(const uint8_t key[16], const uint8_t nonce[13],
				const uint8_t *aad, size_t aad_len,
				const uint8_t *pt, size_t pt_len,
				uint8_t tag[16])
{
	/* RFC 3610: L = 2 (q = 2 -> L' = 1), M = 4 (M' = 1) */
	uint8_t b0[16];

	b0[0] = (uint8_t)((aad_len > 0 ? 0x40u : 0x00u) | (1u << 3) | 1u);
	memcpy(b0 + 1, nonce, 13);
	b0[14] = (uint8_t)((pt_len >> 8) & 0xffu);
	b0[15] = (uint8_t)(pt_len & 0xffu);
	auracast_aes128_encrypt(key, b0, tag);

	if (aad_len > 0) {
		uint8_t blk[16];
		size_t pos = 0;

		memset(blk, 0, sizeof(blk));
		blk[0] = (uint8_t)((aad_len >> 8) & 0xffu);
		blk[1] = (uint8_t)(aad_len & 0xffu);
		size_t first = aad_len < 14u ? aad_len : 14u;

		memcpy(blk + 2, aad, first);
		for (int i = 0; i < 16; i++)
			blk[i] ^= tag[i];
		auracast_aes128_encrypt(key, blk, tag);
		pos = first;

		while (pos < aad_len) {
			size_t chunk = (aad_len - pos < 16u) ? (aad_len - pos) : 16u;

			memset(blk, 0, sizeof(blk));
			memcpy(blk, aad + pos, chunk);
			for (int i = 0; i < 16; i++)
				blk[i] ^= tag[i];
			auracast_aes128_encrypt(key, blk, tag);
			pos += chunk;
		}
	}

	size_t off = 0;

	while (off < pt_len) {
		uint8_t blk[16];
		size_t chunk = (pt_len - off < 16u) ? (pt_len - off) : 16u;

		memset(blk, 0, sizeof(blk));
		memcpy(blk, pt + off, chunk);
		for (int i = 0; i < 16; i++)
			blk[i] ^= tag[i];
		auracast_aes128_encrypt(key, blk, tag);
		off += chunk;
	}
}

static void ccm_ctr_crypt(const uint8_t key[16], const uint8_t nonce[13],
			  const uint8_t *in, size_t len, uint8_t *out, uint8_t s0[16])
{
	uint8_t ctr[16];
	uint8_t ks[16];

	ctr[0] = 1u; /* L' = L - 1 = 1 */
	memcpy(ctr + 1, nonce, 13);
	ctr[14] = 0;
	ctr[15] = 0;
	auracast_aes128_encrypt(key, ctr, s0);

	size_t off = 0;
	uint16_t blk_idx = 1;

	while (off < len) {
		ctr[14] = (uint8_t)(blk_idx >> 8);
		ctr[15] = (uint8_t)(blk_idx & 0xffu);
		auracast_aes128_encrypt(key, ctr, ks);
		size_t chunk = (len - off < 16u) ? (len - off) : 16u;

		for (size_t i = 0; i < chunk; i++)
			out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
		off += chunk;
		blk_idx++;
	}
	auracast_secure_zero(ks, sizeof(ks));
}

int auracast_aes128_ccm_encrypt(const uint8_t key[16], const uint8_t nonce[13],
				const uint8_t *aad, size_t aad_len,
				const uint8_t *pt, size_t pt_len,
				uint8_t *ct, uint8_t mic[4])
{
	if (!key || !nonce || !mic || pt_len > 65535u || aad_len > 65279u)
		return -1;
	uint8_t tag[16], s0[16];

	ccm_compute_cbc_mac(key, nonce, aad, aad_len, pt, pt_len, tag);
	ccm_ctr_crypt(key, nonce, pt, pt_len, ct, s0);
	for (int i = 0; i < 4; i++)
		mic[i] = (uint8_t)(tag[i] ^ s0[i]);
	auracast_secure_zero(tag, sizeof(tag));
	auracast_secure_zero(s0, sizeof(s0));
	return 0;
}

int auracast_aes128_ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13],
				const uint8_t *aad, size_t aad_len,
				const uint8_t *ct, size_t ct_len,
				const uint8_t mic[4], uint8_t *pt)
{
	if (!key || !nonce || !mic || ct_len > 65535u || aad_len > 65279u)
		return -1;
	uint8_t tag[16], s0[16], expected_mic[4];

	ccm_ctr_crypt(key, nonce, ct, ct_len, pt, s0);
	ccm_compute_cbc_mac(key, nonce, aad, aad_len, pt, ct_len, tag);
	for (int i = 0; i < 4; i++)
		expected_mic[i] = (uint8_t)(tag[i] ^ s0[i]);

	int ok = auracast_ct_memeq(expected_mic, mic, 4);

	auracast_secure_zero(tag, sizeof(tag));
	auracast_secure_zero(s0, sizeof(s0));
	auracast_secure_zero(expected_mic, sizeof(expected_mic));
	if (!ok) {
		if (pt && ct_len > 0)
			auracast_secure_zero(pt, ct_len);
		return -1;
	}
	return 0;
}

/* ---- Stream Table Management --------------------------------------------------------------- */

static struct auracast_stream *find_or_alloc_stream(struct auracast_ble_engine *eng,
						    uint32_t broadcast_id,
						    uint64_t now_ms, int *idx_out)
{
	int free_idx = -1;
	int oldest_idx = 0;
	uint64_t oldest_ms = UINT64_MAX;

	for (int i = 0; i < AURACAST_MAX_STREAMS; i++) {
		if (eng->streams[i].in_use && eng->streams[i].broadcast_id == broadcast_id) {
			if (idx_out)
				*idx_out = i;
			return &eng->streams[i];
		}
		if (!eng->streams[i].in_use && free_idx < 0)
			free_idx = i;
		if (eng->streams[i].in_use && eng->streams[i].last_seen_ms < oldest_ms) {
			oldest_ms = eng->streams[i].last_seen_ms;
			oldest_idx = i;
		}
	}

	int slot = (free_idx >= 0) ? free_idx : oldest_idx;
	struct auracast_stream *s = &eng->streams[slot];

	auracast_secure_zero(s, sizeof(*s));
	s->in_use = 1;
	s->broadcast_id = broadcast_id;
	s->sample_rate = 48000u;
	s->frame_us = 10000u;
	s->octets_per_frame = 80u;
	s->channels = 1u;
	s->bis_num = 1u;
	s->phy = 2u;
	s->rssi_dbm = -70.0f;
	s->last_seen_ms = now_ms;
	eng->dec_cfg_sr[slot] = 0;
	eng->dec_cfg_us[slot] = 0;
	eng->dec_cfg_ch[slot] = 0;
	if (idx_out)
		*idx_out = slot;
	return s;
}

static void refresh_stream_gsk(struct auracast_ble_engine *eng, struct auracast_stream *s)
{
	if (!s || !s->in_use || !s->big.valid || !s->big.encrypted)
		return;
	if (!eng->has_broadcast_code) {
		auracast_secure_zero(s->gsk, sizeof(s->gsk));
		s->has_gsk = 0;
		s->unlocked = 0;
		return;
	}
	auracast_derive_gsk(eng->broadcast_code, s->big.gskd, s->gsk);
	s->has_gsk = 1;
}

void auracast_ble_init(struct auracast_ble_engine *eng, auracast_pcm_cb cb, void *ctx)
{
	if (!eng)
		return;
	memset(eng, 0, sizeof(*eng));
	eng->wb_bb = calloc(AURACAST_BB_WIN_PAIRS * 2u, sizeof(int8_t));
	eng->pcm_cb = cb;
	eng->pcm_ctx = ctx;
	eng->last_rssi_dbm = -90.0f;
}

void auracast_ble_reset(struct auracast_ble_engine *eng)
{
	if (!eng)
		return;
	auracast_pcm_cb cb = eng->pcm_cb;
	void *ctx = eng->pcm_ctx;
	int8_t *saved_wb = eng->wb_bb;
	uint8_t saved_code[AURACAST_CODE_LEN];
	int had_code = eng->has_broadcast_code;

	memcpy(saved_code, eng->broadcast_code, sizeof(saved_code));
	auracast_secure_zero(eng->streams, sizeof(eng->streams));
	memset(eng, 0, sizeof(*eng));
	eng->wb_bb = saved_wb;
	if (eng->wb_bb)
		memset(eng->wb_bb, 0, AURACAST_BB_WIN_PAIRS * 2u);
	eng->pcm_cb = cb;
	eng->pcm_ctx = ctx;
	eng->last_rssi_dbm = -90.0f;
	if (had_code) {
		memcpy(eng->broadcast_code, saved_code, sizeof(saved_code));
		eng->has_broadcast_code = 1;
	}
	auracast_secure_zero(saved_code, sizeof(saved_code));
}

void auracast_ble_destroy(struct auracast_ble_engine *eng)
{
	if (!eng)
		return;
	auracast_secure_zero(eng->broadcast_code, sizeof(eng->broadcast_code));
	auracast_secure_zero(eng->streams, sizeof(eng->streams));
	eng->has_broadcast_code = 0;
	if (eng->wb_bb) {
		free(eng->wb_bb);
		eng->wb_bb = NULL;
	}
}

void auracast_ble_set_code(struct auracast_ble_engine *eng, const uint8_t *code, size_t len)
{
	if (!eng)
		return;
	auracast_secure_zero(eng->broadcast_code, sizeof(eng->broadcast_code));
	if (!code || len == 0) {
		eng->has_broadcast_code = 0;
	} else {
		size_t copy_len = len > AURACAST_CODE_LEN ? AURACAST_CODE_LEN : len;

		memcpy(eng->broadcast_code, code, copy_len);
		eng->has_broadcast_code = 1;
	}
	for (int i = 0; i < AURACAST_MAX_STREAMS; i++) {
		if (eng->streams[i].in_use && eng->streams[i].big.encrypted) {
			eng->streams[i].unlocked = 0;
			refresh_stream_gsk(eng, &eng->streams[i]);
		}
	}
}

void auracast_ble_clear_code(struct auracast_ble_engine *eng)
{
	auracast_ble_set_code(eng, NULL, 0);
}

void auracast_ble_select_stream(struct auracast_ble_engine *eng, uint32_t broadcast_id)
{
	if (!eng)
		return;
	eng->selected_broadcast_id = broadcast_id;
}

/* ---- BIGInfo (0x2C), BAAS (0x1852), BASE (0x1851) & Extended Advertising Parser ------------ */

static uint64_t read_bits_le(const uint8_t *buf, size_t bit_off, size_t n_bits)
{
	uint64_t val = 0;

	for (size_t i = 0; i < n_bits; i++) {
		size_t pos = bit_off + i;
		uint64_t b = (uint64_t)((buf[pos >> 3] >> (pos & 7u)) & 1u);

		val |= (b << i);
	}
	return val;
}

static void write_bits_le(uint8_t *buf, size_t bit_off, size_t n_bits, uint64_t val)
{
	for (size_t i = 0; i < n_bits; i++) {
		size_t pos = bit_off + i;

		if ((val >> i) & 1u)
			buf[pos >> 3] |= (uint8_t)(1u << (pos & 7u));
		else
			buf[pos >> 3] &= (uint8_t)~(1u << (pos & 7u));
	}
}

int auracast_ble_parse_biginfo(const uint8_t *data, size_t len, struct auracast_biginfo *out)
{
	if (!data || !out || (len != 33u && len != 57u))
		return -1;
	memset(out, 0, sizeof(*out));
	/* Bluetooth Core Spec v5.2+ Vol 6 Part B §4.4.6.11 BIGInfo ACAD layout (bit offsets):
	 *   0..13  : BIG_Offset (14)
	 *   14     : BIG_Offset_Units (1)
	 *   15..26 : ISO_Interval (12)
	 *   27..31 : Num_BIS (5)
	 *   32..36 : NSE (5)
	 *   37..39 : BN (3)
	 *   40..59 : Sub_Interval (20)
	 *   60..63 : PTO (4)
	 *   64..83 : BIS_Spacing (20)
	 *   84..87 : IRC (4)
	 *   88..95 : Max_PDU (8)
	 *   96..103: RFU (8)
	 *  104..135: SeedAccessAddress (32)
	 *  136..155: SDU_Interval (20)
	 *  156..167: Max_SDU (12)
	 *  168..183: BaseCRCInit (16)
	 *  184..220: ChM (37)
	 *  221..223: PHY (3)
	 *  224..262: bisPayloadCount (39)
	 *  263     : Framing (1)
	 *  264..327: GIV (64, only when len == 57)
	 *  328..455: GSKD (128, only when len == 57) */
	out->iso_interval    = (uint16_t)read_bits_le(data, 15, 12);
	out->num_bis         = (uint8_t)read_bits_le(data, 27, 5);
	out->nse             = (uint8_t)read_bits_le(data, 32, 5);
	out->bn              = (uint8_t)read_bits_le(data, 37, 3);
	out->seed_aa         = (uint32_t)read_bits_le(data, 104, 32);
	out->sdu_interval_us = (uint32_t)read_bits_le(data, 136, 20);
	out->max_sdu         = (uint16_t)read_bits_le(data, 156, 12);
	out->base_crc_init   = (uint16_t)read_bits_le(data, 168, 16);
	for (int i = 0; i < 5; i++)
		out->chm[i] = (uint8_t)read_bits_le(data, (size_t)(184 + i * 8),
						    (i == 4) ? 5u : 8u);
	out->phy             = (uint8_t)read_bits_le(data, 221, 3);
	out->bis_payload_cnt = read_bits_le(data, 224, 39);
	out->framing         = (uint8_t)read_bits_le(data, 263, 1);
	if (out->num_bis == 0)
		out->num_bis = 1;
	for (uint8_t b = 0; b < 4; b++)
		out->bis_aa[b] = ble_derive_bis_aa(out->seed_aa, (uint8_t)(b + 1u));

	if (len == 57u) {
		out->encrypted = 1;
		memcpy(out->giv, data + 33, 8);
		memcpy(out->gskd, data + 41, 16);
	}
	out->valid = 1;
	return 0;
}

static uint32_t ltv_sampling_freq_hz(uint8_t code)
{
	switch (code) {
	case 0x03: return 16000u;
	case 0x05: return 24000u;
	case 0x06: return 32000u;
	case 0x08: return 48000u;
	default:   return 0u;
	}
}

static uint8_t hz_to_ltv_sampling_freq(uint32_t sr)
{
	switch (sr) {
	case 16000u: return 0x03u;
	case 24000u: return 0x05u;
	case 32000u: return 0x06u;
	default:     return 0x08u; /* 48 kHz */
	}
}

static void parse_ltv_codec_cfg(const uint8_t *ltv, size_t len,
				uint32_t *sr_out, uint16_t *us_out,
				uint16_t *octets_out, uint8_t *ch_out)
{
	size_t off = 0;

	while (off + 2u <= len) {
		uint8_t item_len = ltv[off];

		if (item_len < 1u || off + 1u + item_len > len)
			break;
		uint8_t type = ltv[off + 1u];
		const uint8_t *val = ltv + off + 2u;
		size_t vlen = (size_t)item_len - 1u;

		if (type == 0x01u && vlen >= 1u) {
			uint32_t sr = ltv_sampling_freq_hz(val[0]);

			if (sr > 0)
				*sr_out = sr;
		} else if (type == 0x02u && vlen >= 1u) {
			*us_out = (val[0] == 0x00u) ? 7500u : 10000u;
		} else if (type == 0x03u && vlen >= 4u) {
			uint32_t alloc = rd_le32(val);
			int bits = 0;

			for (int i = 0; i < 32; i++)
				if ((alloc >> i) & 1u)
					bits++;
			if (bits >= 2)
				*ch_out = 2u;
			else if (bits == 1)
				*ch_out = 1u;
		} else if (type == 0x04u && vlen >= 2u) {
			uint16_t oct = rd_le16(val);

			if (oct >= 16u && oct <= AURACAST_MAX_FRAME_BYTES)
				*octets_out = oct;
		}
		off += 1u + item_len;
	}
}

static void parse_base_service_data(const uint8_t *data, size_t len,
				    uint32_t *sr_out, uint16_t *us_out,
				    uint16_t *octets_out, uint8_t *ch_out)
{
	/* BASE Level 1: Presentation_Delay (3 B) + Num_Subgroups (1 B) */
	if (len < 4u)
		return;
	uint8_t num_sg = data[3];
	size_t off = 4u;

	if (num_sg == 0)
		return;
	/* Parse first LC3 subgroup (Level 2 + Level 3) */
	if (off + 7u > len)
		return;
	uint8_t num_bis = data[off++];
	uint8_t codec_id = data[off];

	off += 5u; /* 1-byte coding format + 2-byte company + 2-byte vendor */
	uint8_t cc_len = data[off++];

	if (off + cc_len > len)
		return;
	if (codec_id == 0x06u) /* Bluetooth SIG LC3 */
		parse_ltv_codec_cfg(data + off, cc_len, sr_out, us_out, octets_out, ch_out);
	off += cc_len;
	if (off >= len)
		return;
	uint8_t meta_len = data[off++];

	if (off + meta_len > len)
		return;
	off += meta_len;

	uint8_t bis_count = 0;

	for (uint8_t b = 0; b < num_bis && off + 2u <= len; b++) {
		off++; /* BIS_index */
		uint8_t l3_len = data[off++];

		if (off + l3_len > len)
			break;
		if (codec_id == 0x06u)
			parse_ltv_codec_cfg(data + off, l3_len, sr_out, us_out, octets_out, ch_out);
		off += l3_len;
		bis_count++;
	}
	if (bis_count >= 2 && *ch_out < 2)
		*ch_out = 2u;
}

static void sanitize_broadcast_name(const uint8_t *src, size_t len, char out[AURACAST_MAX_NAME])
{
	size_t j = 0;

	for (size_t i = 0; i < len && j + 1u < AURACAST_MAX_NAME; i++) {
		uint8_t c = src[i];

		if (c >= 0x20u && c <= 0x7eu && c != '<' && c != '>' && c != '"' && c != '\\')
			out[j++] = (char)c;
	}
	out[j] = '\0';
}

static void parse_ad_structures(const uint8_t *ad, size_t len,
				uint32_t *broadcast_id_out, int *have_bid,
				char name_out[AURACAST_MAX_NAME], int *have_name,
				uint32_t *sr, uint16_t *us, uint16_t *octets, uint8_t *ch,
				int *have_base,
				struct auracast_biginfo *big, int *have_big)
{
	size_t off = 0;

	while (off + 2u <= len) {
		uint8_t elen = ad[off];

		if (elen < 1u || off + 1u + elen > len)
			break;
		uint8_t etype = ad[off + 1u];
		const uint8_t *eval = ad + off + 2u;
		size_t vlen = (size_t)elen - 1u;

		if (etype == AURACAST_AD_SVC_DATA_16 && vlen >= 2u) {
			uint16_t uuid = rd_le16(eval);

			if (uuid == AURACAST_UUID_BAAS && vlen >= 5u) {
				*broadcast_id_out = rd_le24(eval + 2u);
				*have_bid = 1;
			} else if (uuid == AURACAST_UUID_BASE && vlen >= 6u) {
				parse_base_service_data(eval + 2u, vlen - 2u, sr, us, octets, ch);
				*have_base = 1;
			}
		} else if (etype == AURACAST_AD_BROADCAST_NAME && vlen > 0) {
			sanitize_broadcast_name(eval, vlen, name_out);
			if (name_out[0] != '\0')
				*have_name = 1;
		} else if (etype == AURACAST_AD_BIGINFO && (vlen == 33u || vlen == 57u)) {
			if (auracast_ble_parse_biginfo(eval, vlen, big) == 0)
				*have_big = 1;
		}
		off += 1u + elen;
	}
}

int auracast_ble_ingest_ext_adv(struct auracast_ble_engine *eng, const uint8_t *pdu,
				size_t len, float rssi_dbm, uint64_t now_ms)
{
	if (!eng || !pdu || len < 4u)
		return -1;

	uint8_t pdu_type = (uint8_t)(pdu[0] & 0x0fu);
	uint8_t plen = pdu[1];

	if (pdu_type != 0x07u || (size_t)plen + 2u > len || plen < 2u)
		return -1;

	uint8_t eh_len = (uint8_t)(pdu[2] & 0x3fu);

	if ((size_t)eh_len + 1u > (size_t)plen)
		return -1;

	uint8_t adv_addr[6] = { 0 };
	int have_addr = 0;
	const uint8_t *acad = NULL;
	size_t acad_len = 0;

	if (eh_len > 0) {
		uint8_t flags = pdu[3];
		size_t pos = 4u;
		size_t eh_end = 3u + (size_t)eh_len;

		if (flags & 0x01u) { /* AdvA */
			if (pos + 6u > eh_end)
				return -1;
			memcpy(adv_addr, pdu + pos, 6);
			have_addr = 1;
			pos += 6u;
		}
		if (flags & 0x02u) { /* TargetA */
			if (pos + 6u > eh_end)
				return -1;
			pos += 6u;
		}
		if (flags & 0x04u) { /* CTEInfo */
			if (pos + 1u > eh_end)
				return -1;
			pos += 1u;
		}
		if (flags & 0x08u) { /* AdvDataInfo */
			if (pos + 2u > eh_end)
				return -1;
			pos += 2u;
		}
		if (flags & 0x10u) { /* AuxPtr */
			if (pos + 3u > eh_end)
				return -1;
			pos += 3u;
		}
		if (flags & 0x20u) { /* SyncInfo */
			if (pos + 18u > eh_end)
				return -1;
			pos += 18u;
		}
		if (flags & 0x40u) { /* TxPower */
			if (pos + 1u > eh_end)
				return -1;
			pos += 1u;
		}
		if (pos < eh_end) { /* ACAD (may carry BIGInfo 0x2C!) */
			acad = pdu + pos;
			acad_len = eh_end - pos;
		}
	}

	const uint8_t *adv_data = pdu + 3u + eh_len;
	size_t adv_data_len = (size_t)plen - 1u - (size_t)eh_len;

	uint32_t bid = 0;
	int have_bid = 0, have_name = 0, have_base = 0, have_big = 0;
	char name[AURACAST_MAX_NAME] = { 0 };
	uint32_t sr = 48000u;
	uint16_t us = 10000u;
	uint16_t octets = 80u;
	uint8_t ch = 1u;
	struct auracast_biginfo big;

	memset(&big, 0, sizeof(big));

	if (acad && acad_len > 0)
		parse_ad_structures(acad, acad_len, &bid, &have_bid, name, &have_name,
				    &sr, &us, &octets, &ch, &have_base, &big, &have_big);
	if (adv_data_len > 0)
		parse_ad_structures(adv_data, adv_data_len, &bid, &have_bid, name, &have_name,
				    &sr, &us, &octets, &ch, &have_base, &big, &have_big);

	if (!have_bid && !have_base && !have_big)
		return 0;

	/* Fallback Broadcast_ID derived from SeedAA if only periodic BIGInfo arrived */
	if (!have_bid && have_big)
		bid = big.seed_aa & 0x00ffffffu;

	int slot = -1;
	struct auracast_stream *s = find_or_alloc_stream(eng, bid, now_ms, &slot);

	if (!s)
		return -1;

	if (have_addr)
		memcpy(s->adv_addr, adv_addr, 6);
	if (have_name)
		memcpy(s->name, name, sizeof(s->name));
	else if (s->name[0] == '\0')
		memcpy(s->name, "Auracast Broadcast", 19);

	if (have_base) {
		s->sample_rate = sr;
		s->frame_us = us;
		s->octets_per_frame = octets;
		s->channels = ch;
	}
	if (have_big) {
		int changed_enc = (s->big.valid &&
				   (s->big.encrypted != big.encrypted ||
				    memcmp(s->big.gskd, big.gskd, 16) != 0));
		s->big = big;
		s->encrypted = big.encrypted;
		s->phy = (big.phy == 1u) ? 2u : 1u;
		if (!big.encrypted) {
			auracast_secure_zero(s->gsk, sizeof(s->gsk));
			s->has_gsk = 0;
			s->unlocked = 0;
		} else if (changed_enc || !s->has_gsk) {
			refresh_stream_gsk(eng, s);
		}
		if (big.encrypted && !s->unlocked && big.bis_payload_cnt > 0u)
			s->have_last_cnt = 0;
		eng->stats.biginfo_ok++;
	}

	s->rssi_dbm = rssi_dbm;
	s->adv_packets++;
	s->last_seen_ms = now_ms;
	eng->last_rssi_dbm = rssi_dbm;
	eng->stats.ext_adv_ok++;
	return 1;
}

/* ---- BIS ISO PDU Receiver -> AES-128-CCM Decrypt -> LC3 Decode + PLC ----------------------- */

static int find_stream_by_bis_aa(const struct auracast_ble_engine *eng, uint32_t aa,
				 uint8_t *bis_num_out)
{
	for (int i = 0; i < AURACAST_MAX_STREAMS; i++) {
		const struct auracast_stream *s = &eng->streams[i];

		if (!s->in_use || !s->big.valid)
			continue;
		uint8_t n = s->big.num_bis > 4u ? 4u : s->big.num_bis;

		for (uint8_t b = 0; b < n; b++) {
			if (s->big.bis_aa[b] == aa) {
				if (bis_num_out)
					*bis_num_out = (uint8_t)(b + 1u);
				return i;
			}
		}
	}
	return -1;
}

static void ensure_decoder(struct auracast_ble_engine *eng, int slot,
			   const struct auracast_stream *s)
{
	if (eng->dec_cfg_sr[slot] == (int)s->sample_rate &&
	    eng->dec_cfg_us[slot] == (int)s->frame_us &&
	    eng->dec_cfg_ch[slot] == (int)s->channels &&
	    eng->decoders[slot].initialized)
		return;
	if (auracast_lc3_init(&eng->decoders[slot], s->sample_rate, s->frame_us, s->channels) == 0) {
		eng->dec_cfg_sr[slot] = (int)s->sample_rate;
		eng->dec_cfg_us[slot] = (int)s->frame_us;
		eng->dec_cfg_ch[slot] = (int)s->channels;
	}
}

static int stream_is_active_audio(const struct auracast_ble_engine *eng,
				  const struct auracast_stream *s)
{
	if (eng->selected_broadcast_id != 0)
		return s->broadcast_id == eng->selected_broadcast_id;
	/* Auto-select: prefer the first stream that is currently playable (plaintext or unlocked) */
	for (int i = 0; i < AURACAST_MAX_STREAMS; i++) {
		const struct auracast_stream *c = &eng->streams[i];

		if (!c->in_use)
			continue;
		if (!c->encrypted || c->unlocked)
			return c->broadcast_id == s->broadcast_id;
	}
	return 1;
}

int auracast_ble_ingest_bis(struct auracast_ble_engine *eng, uint32_t access_addr,
			    const uint8_t *pdu, size_t len, float rssi_dbm, uint64_t now_ms)
{
	if (!eng || !pdu || len < 2u)
		return -1;

	uint8_t bis_num = 1u;
	int slot = find_stream_by_bis_aa(eng, access_addr, &bis_num);

	if (slot < 0)
		return 0;

	struct auracast_stream *s = &eng->streams[slot];
	uint8_t hdr = pdu[0];
	uint8_t plen = pdu[1];
	uint8_t llid = hdr & 0x03u;

	if ((size_t)plen + 2u > len)
		return -1;

	s->rssi_dbm = rssi_dbm;
	s->last_seen_ms = now_ms;
	s->bis_num = bis_num;
	eng->last_rssi_dbm = rssi_dbm;

	/* BT Core Spec Vol 6 Part B §2.6.2:
	 *   LLID == 3 -> BIG Control PDU (e.g. BIG_CHANNEL_MAP_IND / BIG_TERMINATE_IND)
	 *   LLID == 2 -> Framed ISO Data PDU (segmentation header, not raw unframed LC3)
	 *   plen == 0 -> Empty padding PDU
	 * Never feed control, framed, or empty PDUs into the unframed LC3 decoder. */
	if (llid == 3u || llid == 2u || plen == 0u)
		return 0;

	/* Estimate dropped BIS intervals from elapsed monotonic time (NOT CSSN, which is the
	 * Control Subevent Sequence Number and remains constant on normal audio PDUs). */
	uint64_t interval_ms = (s->big.sdu_interval_us >= 1000u)
				       ? (((uint64_t)s->big.sdu_interval_us + 500u) / 1000u)
				       : 10u;
	if (interval_ms == 0u)
		interval_ms = 10u;
	uint64_t est_lost = 0;

	if (s->have_last_cnt && s->last_bis_ms > 0u && now_ms > s->last_bis_ms) {
		uint64_t dt_ms = now_ms - s->last_bis_ms;

		if (dt_ms >= interval_ms + (interval_ms / 2u) && dt_ms <= interval_ms * 8u) {
			uint64_t steps = (dt_ms + interval_ms / 2u) / interval_ms;

			if (steps > 1u)
				est_lost = steps - 1u;
		}
	}

	uint64_t expected = s->have_last_cnt ? (s->last_bis_cnt + 1u) : s->big.bis_payload_cnt;
	uint64_t cur_cnt = expected;
	uint64_t lost = 0;

	ensure_decoder(eng, slot, s);
	int16_t pcm[AURACAST_MAX_SAMPLES * AURACAST_MAX_CHANNELS];

	const uint8_t *payload = pdu + 2u;
	size_t payload_len = plen;
	uint8_t dec_buf[BLE_MAX_PDU_LEN];

	if (s->encrypted) {
		if (payload_len <= 4u) {
			s->decrypt_errors++;
			eng->stats.decrypt_err++;
			return -1;
		}
		if (!s->has_gsk) {
			/* Locked stream — count packet, wait for user Broadcast_Code.
			 * Never add wall-clock est_lost while locked so VM/CPU scheduling
			 * jitter cannot push last_bis_cnt ahead of the true BIS counter. */
			s->bis_packets++;
			s->have_last_cnt = 1;
			s->last_bis_cnt = expected;
			s->last_bis_ms = now_ms;
			eng->stats.bis_ok++;
			return 1;
		}
		size_t ct_len = payload_len - 4u;
		const uint8_t *mic = payload + ct_len;
		/* BT Core Spec Vol 6 Part E §2.1: AAD masks both CSSN [4:2] and CSTF [5] to 0 */
		uint8_t aad = (uint8_t)(hdr & 0xc3u);
		int ok = 0;

		/* Search contiguous nonce window [expected .. expected + 15] to recover from
		 * dropped BIS subevents without relying on unauthenticated header bits. */
		for (uint64_t off = 0; off < 16u; off++) {
			uint64_t try_cnt = expected + off;
			uint8_t nonce[13];

			auracast_make_bis_nonce(try_cnt, access_addr, s->big.giv, nonce);
			if (auracast_aes128_ccm_decrypt(s->gsk, nonce, &aad, 1u,
							payload, ct_len, mic, dec_buf) == 0) {
				cur_cnt = try_cnt;
				ok = 1;
				break;
			}
		}
		/* Initial unlock only (still locked): also search bounded backward window
		 * and around authoritative BIGInfo bis_payload_cnt in case locked-phase
		 * packet counting drifted relative to the broadcaster's 39-bit counter. */
		if (!ok && !s->unlocked) {
			uint64_t back_max = expected < 32u ? expected : 32u;

			for (uint64_t off = 1u; off <= back_max; off++) {
				uint64_t try_cnt = expected - off;
				uint8_t nonce[13];

				auracast_make_bis_nonce(try_cnt, access_addr, s->big.giv, nonce);
				if (auracast_aes128_ccm_decrypt(s->gsk, nonce, &aad, 1u,
								payload, ct_len, mic, dec_buf) == 0) {
					cur_cnt = try_cnt;
					ok = 1;
					break;
				}
			}
			if (!ok && s->big.bis_payload_cnt != expected) {
				for (uint64_t off = 0; off < 24u; off++) {
					uint64_t try_cnt = s->big.bis_payload_cnt + off;
					uint8_t nonce[13];

					auracast_make_bis_nonce(try_cnt, access_addr, s->big.giv, nonce);
					if (auracast_aes128_ccm_decrypt(s->gsk, nonce, &aad, 1u,
									payload, ct_len, mic, dec_buf) == 0) {
						cur_cnt = try_cnt;
						ok = 1;
						break;
					}
				}
			}
		}
		if (!ok) {
			/* Keep BIS payload counter tracking synchronized across wrong-code attempts
			 * while still locked so entering the correct Broadcast_Code later unlocks
			 * immediately. Do not add wall-clock est_lost while locked. Once unlocked,
			 * never let a spoofed/corrupt packet clobber counter sync or knock the
			 * stream offline, and never emit unauthenticated PLC. */
			if (!s->unlocked) {
				s->have_last_cnt = 1;
				s->last_bis_cnt = expected;
				s->last_bis_ms = now_ms;
			}
			s->decrypt_errors++;
			eng->stats.decrypt_err++;
			return -1;
		}
		lost = (s->have_last_cnt && cur_cnt > expected) ? (cur_cnt - expected) : 0u;
		s->unlocked = 1;
		eng->stats.decrypt_ok++;
		payload = dec_buf;
		payload_len = ct_len;
	} else {
		lost = est_lost;
		cur_cnt = expected + lost;
	}

	/* Emit PLC frames for verified dropped BIS packets before decoding current packet */
	if (lost > 0 && eng->decoders[slot].initialized) {
		uint64_t cap_lost = lost > 4u ? 4u : lost;

		s->bis_lost += lost;
		eng->stats.bis_lost += lost;
		for (uint64_t k = 0; k < cap_lost; k++) {
			int nf = auracast_lc3_decode(&eng->decoders[slot], NULL, 0,
						     pcm, AURACAST_MAX_SAMPLES);
			if (nf > 0) {
				s->plc_frames++;
				eng->stats.plc_frames++;
				if (eng->pcm_cb && stream_is_active_audio(eng, s))
					eng->pcm_cb(eng->pcm_ctx, s->broadcast_id,
						    s->sample_rate, s->channels,
						    pcm, (size_t)nf);
			}
		}
	}

	s->bis_packets++;
	s->have_last_cnt = 1;
	s->last_bis_cnt = cur_cnt;
	s->last_bis_ms = now_ms;
	eng->stats.bis_ok++;

	if (eng->decoders[slot].initialized && payload_len > 0) {
		int nf = auracast_lc3_decode(&eng->decoders[slot], payload, payload_len,
					     pcm, AURACAST_MAX_SAMPLES);
		if (nf > 0) {
			eng->stats.lc3_frames++;
			if (eng->pcm_cb && stream_is_active_audio(eng, s))
				eng->pcm_cb(eng->pcm_ctx, s->broadcast_id,
					    s->sample_rate, s->channels,
					    pcm, (size_t)nf);
		}
	}
	auracast_secure_zero(dec_buf, sizeof(dec_buf));
	return 1;
}

/* ---- BLE 1M/2M GFSK Modulator & Demodulator ------------------------------------------------ */

size_t auracast_ble_frame_packet(uint32_t access_addr, uint8_t channel, uint32_t crc_init,
				 const uint8_t *pdu, size_t pdu_len,
				 uint8_t *pkt_out, size_t max_len)
{
	if (!pdu || !pkt_out || pdu_len < 2u || pdu_len > BLE_MAX_PDU_LEN)
		return 0;
	size_t total = 1u + 4u + pdu_len + 3u;

	if (total > max_len)
		return 0;

	/* BLE 1M preamble: 0xAA if LSB of AA is 0, else 0x55 */
	pkt_out[0] = (access_addr & 1u) ? 0x55u : 0xaau;
	wr_le32(pkt_out + 1u, access_addr);
	memcpy(pkt_out + 5u, pdu, pdu_len);

	uint32_t crc = ble_crc24(pdu, pdu_len, crc_init);

	ble_crc24_encode(crc, pkt_out + 5u + pdu_len);
	ble_whiten(pkt_out + 5u, pdu_len + 3u, channel);
	return total;
}

size_t auracast_gfsk_mod(const uint8_t *raw_pkt, size_t pkt_len, int sps,
			 int8_t *iq_out, size_t max_iq_pairs)
{
	if (!raw_pkt || !iq_out || pkt_len == 0 || sps < 2 || sps > 16)
		return 0;
	size_t n_bits = pkt_len * 8u;
	size_t pad = (size_t)sps * 4u;
	size_t total = pad + n_bits * (size_t)sps + pad;

	if (total > max_iq_pairs)
		return 0;

	/* Modulation index h = 0.5 -> phase step = +/- pi / (2 * sps) per sample */
	const float dphi_step = (float)(M_PI * 0.5) / (float)sps;
	float phase = 0.0f;
	size_t out_idx = 0;

	for (size_t i = 0; i < pad; i++) {
		iq_out[out_idx * 2u] = 0;
		iq_out[out_idx * 2u + 1u] = 0;
		out_idx++;
	}

	float prev_sym = 0.0f;

	for (size_t bi = 0; bi < n_bits; bi++) {
		uint8_t bit = (uint8_t)((raw_pkt[bi >> 3] >> (bi & 7u)) & 1u);
		float sym = bit ? 1.0f : -1.0f;
		float next_sym = sym;

		if (bi + 1u < n_bits) {
			uint8_t nb = (uint8_t)((raw_pkt[(bi + 1u) >> 3] >> ((bi + 1u) & 7u)) & 1u);

			next_sym = nb ? 1.0f : -1.0f;
		}
		/* Mild BT=0.5 Gaussian pulse shaping (0.15, 0.70, 0.15 across symbol edges) */
		for (int s = 0; s < sps; s++) {
			float shaped = sym;

			if (s == 0)
				shaped = 0.85f * sym + 0.15f * prev_sym;
			else if (s == sps - 1)
				shaped = 0.85f * sym + 0.15f * next_sym;
			phase += shaped * dphi_step;
			if (phase > (float)M_PI)
				phase -= 2.0f * (float)M_PI;
			else if (phase < -(float)M_PI)
				phase += 2.0f * (float)M_PI;

			float ci = cosf(phase) * 96.0f;
			float cq = sinf(phase) * 96.0f;

			iq_out[out_idx * 2u] = (int8_t)ci;
			iq_out[out_idx * 2u + 1u] = (int8_t)cq;
			out_idx++;
		}
		prev_sym = sym;
	}

	for (size_t i = 0; i < pad; i++) {
		iq_out[out_idx * 2u] = 0;
		iq_out[out_idx * 2u + 1u] = 0;
		out_idx++;
	}
	return out_idx;
}

static int is_known_aa(const struct auracast_ble_engine *eng, uint32_t aa,
		       uint32_t *crc_init_out, int *is_adv_out)
{
	if (aa == BLE_ADV_ACCESS_ADDR) {
		*crc_init_out = BLE_ADV_CRC_INIT;
		*is_adv_out = 1;
		return 1;
	}
	for (int i = 0; i < AURACAST_MAX_STREAMS; i++) {
		const struct auracast_stream *s = &eng->streams[i];

		if (!s->in_use || !s->big.valid)
			continue;
		uint8_t n = s->big.num_bis > 4u ? 4u : s->big.num_bis;

		for (uint8_t b = 0; b < n; b++) {
			if (s->big.bis_aa[b] == aa) {
				*crc_init_out = ((uint32_t)s->big.base_crc_init << 8) |
						(uint32_t)(b + 1u);
				*is_adv_out = 0;
				return 1;
			}
		}
	}
	return 0;
}

static uint8_t sample_bit_at(const int8_t *iq, size_t n_pairs, size_t idx, int sps)
{
	/* Integrate FM discriminator (I[k-1]*Q[k] - Q[k-1]*I[k]) over symbol center window */
	int64_t acc = 0;
	int half = sps > 2 ? (sps / 2) : 1;
	size_t start = idx > (size_t)(half / 2) ? idx - (size_t)(half / 2) : 1u;
	size_t end = start + (size_t)half;

	if (end >= n_pairs)
		end = n_pairs - 1u;
	for (size_t k = start; k <= end; k++) {
		int32_t i0 = iq[(k - 1u) * 2u];
		int32_t q0 = iq[(k - 1u) * 2u + 1u];
		int32_t i1 = iq[k * 2u];
		int32_t q1 = iq[k * 2u + 1u];

		acc += (int64_t)(i0 * q1 - q0 * i1);
	}
	return acc >= 0 ? 1u : 0u;
}

static int auracast_gfsk_demod_window(struct auracast_ble_engine *eng, const int8_t *iq,
				      size_t n_pairs, int sps, uint8_t channel,
				      uint64_t now_ms, size_t min_end_pair)
{
	if (!eng || !iq || n_pairs < (size_t)sps * 48u || sps < 2 || sps > 16)
		return 0;

	/* Estimate slice power -> approximate RSSI dBm */
	double pwr_sum = 0.0;
	size_t stride = n_pairs > 2048u ? (n_pairs / 1024u) : 1u;
	size_t cnt = 0;

	for (size_t i = 0; i < n_pairs; i += stride) {
		float vi = (float)iq[i * 2u] / 128.0f;
		float vq = (float)iq[i * 2u + 1u] / 128.0f;

		pwr_sum += (double)(vi * vi + vq * vq);
		cnt++;
	}
	float mean_pwr = cnt > 0 ? (float)(pwr_sum / (double)cnt) : 1e-6f;
	float rssi_dbm = -10.0f + 10.0f * log10f(mean_pwr + 1e-7f);

	int decoded = 0;

	/* Scan symbol phases 0..sps-1 to tolerate arbitrary arrival offset */
	for (int phase = 0; phase < sps; phase++) {
		uint32_t shift = 0;
		size_t n_syms = (n_pairs - (size_t)phase) / (size_t)sps;

		if (n_syms < 48u)
			continue;

		for (size_t sym = 1u; sym < n_syms; sym++) {
			size_t idx = (size_t)phase + sym * (size_t)sps;
			uint8_t bit = sample_bit_at(iq, n_pairs, idx, sps);

			shift = (shift >> 1) | ((uint32_t)bit << 31);
			if (sym < 33u)
				continue;

			uint32_t crc_init = 0;
			int is_adv = 0;

			if (!is_known_aa(eng, shift, &crc_init, &is_adv))
				continue;

			/* Extract 2-byte whitened header first */
			if (sym + 16u + 24u >= n_syms)
				break;

			uint8_t raw[BLE_MAX_PDU_LEN + 3u];

			for (size_t bi = 0; bi < 2u; bi++) {
				uint8_t byte_val = 0;

				for (int b = 0; b < 8; b++) {
					size_t sidx = (size_t)phase +
						      (sym + 1u + bi * 8u + (size_t)b) * (size_t)sps;
					uint8_t v = sample_bit_at(iq, n_pairs, sidx, sps);

					byte_val |= (uint8_t)(v << b);
				}
				raw[bi] = byte_val;
			}

			uint8_t hdr_chk[2] = { raw[0], raw[1] };

			ble_whiten(hdr_chk, 2u, channel);
			size_t plen = hdr_chk[1];
			size_t total_bytes = 2u + plen + 3u;

			if (plen > BLE_MAX_PDU_LEN - 2u ||
			    sym + total_bytes * 8u >= n_syms)
				continue;

			/* Skip packets that already completed before the sliding window cutoff */
			size_t end_pair = (size_t)phase + (sym + total_bytes * 8u) * (size_t)sps;

			if (end_pair < min_end_pair) {
				sym += total_bytes * 8u;
				shift = 0;
				continue;
			}

			for (size_t bi = 2u; bi < total_bytes; bi++) {
				uint8_t byte_val = 0;

				for (int b = 0; b < 8; b++) {
					size_t sidx = (size_t)phase +
						      (sym + 1u + bi * 8u + (size_t)b) * (size_t)sps;
					uint8_t v = sample_bit_at(iq, n_pairs, sidx, sps);

					byte_val |= (uint8_t)(v << b);
				}
				raw[bi] = byte_val;
			}

			ble_whiten(raw, total_bytes, channel);
			uint32_t calc_crc = ble_crc24(raw, 2u + plen, crc_init);
			uint8_t calc_bytes[3];

			ble_crc24_encode(calc_crc, calc_bytes);
			if (memcmp(calc_bytes, raw + 2u + plen, 3u) != 0) {
				eng->stats.ble_crc_err++;
				continue;
			}

			eng->stats.ble_pkts_ok++;
			decoded++;
			if (is_adv)
				auracast_ble_ingest_ext_adv(eng, raw, 2u + plen, rssi_dbm, now_ms);
			else
				auracast_ble_ingest_bis(eng, shift, raw, 2u + plen, rssi_dbm, now_ms);

			/* Skip past decoded packet to avoid duplicate matches on other phases */
			sym += total_bytes * 8u;
			shift = 0;
		}
		if (decoded > 0)
			break;
	}
	return decoded;
}

int auracast_gfsk_demod(struct auracast_ble_engine *eng, const int8_t *iq, size_t n_pairs,
			int sps, uint8_t channel, uint64_t now_ms)
{
	return auracast_gfsk_demod_window(eng, iq, n_pairs, sps, channel, now_ms, 0u);
}

void auracast_unpack_mt7996_iq8(const uint32_t *words, size_t n_words, int8_t *iq_out)
{
	/* Per include/hw/mt7996/iq_format.h: I in [29:16], Q in [13:0] (signed 14-bit). */
	for (size_t i = 0; i < n_words; i++) {
		uint32_t w = words[i];

		iq_out[i * 2u]      = (int8_t)(MT7996_IQ_GET_I(w) >> 6);
		iq_out[i * 2u + 1u] = (int8_t)(MT7996_IQ_GET_Q(w) >> 6);
	}
}

int auracast_process_iq_slice(struct auracast_ble_engine *eng, const int8_t *iq, size_t n_pairs,
			      uint32_t sample_rate_hz, uint32_t center_freq_mhz,
			      uint8_t hint_channel, uint64_t now_ms)
{
	if (!eng || !iq || n_pairs < 64u)
		return 0;

	eng->stats.iq_slices++;

	/* Direct baseband 1M/2M BLE IQ (e.g. 4 Msps -> 4 sps for 1M, 8 Msps -> 4 sps for 2M) */
	if (sample_rate_hz <= 8000000u) {
		int sps = (int)(sample_rate_hz / 1000000u);

		if (sps < 2)
			sps = 2;
		if (sps > 8)
			sps = 4;
		return auracast_gfsk_demod(eng, iq, n_pairs, sps, hint_channel, now_ms);
	}

	/* Wideband W1700K Band 0 radio IQ (40 / 80 / 160 Msps):
	 * Boxcar-decimate to 4 Msps (4 sps @ 1M PHY) continuously into sliding 16384-pair
	 * baseband window with 9216-pair overlap tail so full-length Auracast ExtAdv/BIGInfo/BIS
	 * packets spanning dozens of 2048-sample radio slices decode cleanly without duplicates. */
	if (!eng->wb_bb)
		return 0;
	uint32_t decim = sample_rate_hz / 4000000u;

	if (decim < 2u)
		decim = 2u;
	int ch = ble_freq_to_channel(center_freq_mhz);

	if (ch < 0)
		ch = hint_channel;

	int total_decoded = 0;

	for (size_t i = 0; i < n_pairs; i++) {
		eng->wb_acc_i += iq[i * 2u];
		eng->wb_acc_q += iq[i * 2u + 1u];
		eng->wb_acc_cnt++;
		if (eng->wb_acc_cnt >= decim) {
			eng->wb_bb[eng->wb_bb_len * 2u] =
				(int8_t)(eng->wb_acc_i / (int32_t)decim);
			eng->wb_bb[eng->wb_bb_len * 2u + 1u] =
				(int8_t)(eng->wb_acc_q / (int32_t)decim);
			eng->wb_bb_len++;
			eng->wb_acc_i = 0;
			eng->wb_acc_q = 0;
			eng->wb_acc_cnt = 0;

			if (eng->wb_bb_len >= AURACAST_BB_WIN_PAIRS) {
				total_decoded += auracast_gfsk_demod_window(
					eng, eng->wb_bb, eng->wb_bb_len, 4,
					(uint8_t)ch, now_ms, eng->wb_scan_from);
				size_t shift = AURACAST_BB_WIN_PAIRS - AURACAST_BB_OVERLAP_PAIRS;

				memmove(eng->wb_bb,
					eng->wb_bb + shift * 2u,
					AURACAST_BB_OVERLAP_PAIRS * 2u);
				eng->wb_bb_len = AURACAST_BB_OVERLAP_PAIRS;
				eng->wb_scan_from = AURACAST_BB_OVERLAP_PAIRS;
			}
		}
	}
	return total_decoded;
}

/* ---- Synthetic Packet Builders (--demo & Unit Tests) --------------------------------------- */

static size_t encode_biginfo(const struct auracast_biginfo *big, uint8_t *out, size_t max_len)
{
	size_t need = big->encrypted ? 57u : 33u;

	if (max_len < need)
		return 0;
	memset(out, 0, need);
	write_bits_le(out, 15, 12, big->iso_interval ? big->iso_interval : 8u);
	write_bits_le(out, 27, 5, big->num_bis ? big->num_bis : 1u);
	write_bits_le(out, 32, 5, big->nse ? big->nse : 2u);
	write_bits_le(out, 37, 3, big->bn ? big->bn : 1u);
	write_bits_le(out, 88, 8, big->max_sdu ? big->max_sdu : 120u);
	write_bits_le(out, 104, 32, big->seed_aa);
	write_bits_le(out, 136, 20, big->sdu_interval_us ? big->sdu_interval_us : 10000u);
	write_bits_le(out, 156, 12, big->max_sdu ? big->max_sdu : 120u);
	write_bits_le(out, 168, 16, big->base_crc_init);
	for (int i = 0; i < 5; i++)
		write_bits_le(out, (size_t)(184 + i * 8), (i == 4) ? 5u : 8u, big->chm[i]);
	write_bits_le(out, 221, 3, big->phy);
	write_bits_le(out, 224, 39, big->bis_payload_cnt);
	write_bits_le(out, 263, 1, big->framing);
	if (big->encrypted) {
		memcpy(out + 33, big->giv, 8);
		memcpy(out + 41, big->gskd, 16);
	}
	return need;
}

size_t auracast_build_ext_adv_pdu(uint32_t broadcast_id, const char *name,
				  uint32_t sample_rate, uint16_t frame_us,
				  uint8_t channels, uint16_t octets_per_frame,
				  const struct auracast_biginfo *big,
				  uint8_t *pdu_out, size_t max_len)
{
	if (!pdu_out || max_len < 160u)
		return 0;

	/* Build ACAD (BIGInfo 0x2C if supplied) */
	uint8_t acad[64];
	size_t acad_len = 0;

	if (big && big->valid) {
		uint8_t bi[57];
		size_t bi_len = encode_biginfo(big, bi, sizeof(bi));

		if (bi_len > 0 && bi_len + 2u <= sizeof(acad)) {
			acad[0] = (uint8_t)(bi_len + 1u);
			acad[1] = AURACAST_AD_BIGINFO;
			memcpy(acad + 2u, bi, bi_len);
			acad_len = bi_len + 2u;
		}
	}

	/* Build AdvData: BAAS (0x1852) + Broadcast Name (0x30) + BASE (0x1851) */
	uint8_t adv[160];
	size_t alen = 0;

	/* 1. BAAS (0x16, UUID 0x1852, 3-byte Broadcast_ID) */
	adv[alen++] = 6u;
	adv[alen++] = AURACAST_AD_SVC_DATA_16;
	wr_le16(adv + alen, AURACAST_UUID_BAAS);
	alen += 2u;
	adv[alen++] = (uint8_t)(broadcast_id & 0xffu);
	adv[alen++] = (uint8_t)((broadcast_id >> 8) & 0xffu);
	adv[alen++] = (uint8_t)((broadcast_id >> 16) & 0xffu);

	/* 2. Broadcast Name (0x30) */
	if (name && name[0] != '\0') {
		size_t nlen = strlen(name);

		if (nlen > 36u)
			nlen = 36u;
		adv[alen++] = (uint8_t)(nlen + 1u);
		adv[alen++] = AURACAST_AD_BROADCAST_NAME;
		memcpy(adv + alen, name, nlen);
		alen += nlen;
	}

	/* 3. BASE (0x16, UUID 0x1851, Level 1 + Level 2 LC3 LTVs + Level 3) */
	uint8_t base[48];
	size_t blen = 0;

	base[blen++] = 0x40u; base[blen++] = 0x9cu; base[blen++] = 0x00u; /* 40 ms delay */
	base[blen++] = 1u; /* Num_Subgroups = 1 */
	base[blen++] = 1u; /* Num_BIS = 1 */
	base[blen++] = 0x06u; /* Codec_ID = LC3 */
	base[blen++] = 0; base[blen++] = 0; base[blen++] = 0; base[blen++] = 0;
	/* Codec Specific Configuration LTVs: 0x01 SR, 0x02 dur, 0x03 ch alloc, 0x04 octets */
	uint8_t cc[18];
	size_t ccl = 0;

	cc[ccl++] = 2u; cc[ccl++] = 0x01u; cc[ccl++] = hz_to_ltv_sampling_freq(sample_rate);
	cc[ccl++] = 2u; cc[ccl++] = 0x02u; cc[ccl++] = (frame_us == 7500u) ? 0x00u : 0x01u;
	cc[ccl++] = 5u; cc[ccl++] = 0x03u;
	wr_le32(cc + ccl, (channels >= 2u) ? 0x00000003u : 0x00000001u);
	ccl += 4u;
	cc[ccl++] = 3u; cc[ccl++] = 0x04u;
	wr_le16(cc + ccl, octets_per_frame);
	ccl += 2u;

	base[blen++] = (uint8_t)ccl;
	memcpy(base + blen, cc, ccl);
	blen += ccl;
	base[blen++] = 0u; /* Metadata len */
	base[blen++] = 1u; /* BIS_index = 1 */
	base[blen++] = 0u; /* L3 codec cfg len */

	adv[alen++] = (uint8_t)(blen + 3u);
	adv[alen++] = AURACAST_AD_SVC_DATA_16;
	wr_le16(adv + alen, AURACAST_UUID_BASE);
	alen += 2u;
	memcpy(adv + alen, base, blen);
	alen += blen;

	/* Extended Header: flags (1) + optional AdvA (6, omitted in encrypted AUX_SYNC_IND so eh_len <= 63) + ACAD */
	int include_adva = (1u + 6u + acad_len <= 63u);
	size_t eh_len = 1u + (include_adva ? 6u : 0u) + acad_len;

	if (eh_len > 63u)
		return 0;
	size_t plen = 1u + eh_len + alen;

	if (plen > BLE_MAX_PDU_LEN - 2u || plen + 2u > max_len)
		return 0;

	pdu_out[0] = 0x07u; /* ADV_EXT_IND / AUX_SYNC_IND */
	pdu_out[1] = (uint8_t)plen;
	pdu_out[2] = (uint8_t)(eh_len & 0x3fu);
	pdu_out[3] = include_adva ? 0x01u : 0x00u;
	size_t eh_pos = 4u;

	if (include_adva) {
		/* Synthetic locally-administered non-private demo address derived from broadcast_id */
		pdu_out[eh_pos++] = (uint8_t)(broadcast_id & 0xffu);
		pdu_out[eh_pos++] = (uint8_t)((broadcast_id >> 8) & 0xffu);
		pdu_out[eh_pos++] = (uint8_t)((broadcast_id >> 16) & 0xffu);
		pdu_out[eh_pos++] = 0x00u;
		pdu_out[eh_pos++] = 0x5eu;
		pdu_out[eh_pos++] = 0x02u; /* locally administered unicast bit */
	}
	if (acad_len > 0)
		memcpy(pdu_out + eh_pos, acad, acad_len);
	memcpy(pdu_out + 3u + eh_len, adv, alen);
	return plen + 2u;
}

size_t auracast_build_bis_pdu(const struct auracast_biginfo *big, uint8_t bis_num,
			      uint64_t payload_cnt, const uint8_t *gsk,
			      const uint8_t *lc3_frame, size_t lc3_len,
			      uint8_t *pdu_out, size_t max_len)
{
	if (!big || !lc3_frame || !pdu_out || lc3_len == 0)
		return 0;
	size_t mic_len = big->encrypted ? 4u : 0u;
	size_t plen = lc3_len + mic_len;

	if (plen > 251u || plen + 2u > max_len)
		return 0;

	/* Header: LLID=0 (unframed complete SDU), CSSN=0, CSTF=0 per BT Core Spec Vol 6 Part B §2.6.2 */
	uint8_t hdr = 0x00u;

	pdu_out[0] = hdr;
	pdu_out[1] = (uint8_t)plen;

	if (big->encrypted) {
		if (!gsk)
			return 0;
		uint8_t nonce[13];
		uint8_t aad = (uint8_t)(hdr & 0xc3u);
		uint32_t bis_aa = (bis_num >= 1u && bis_num <= 4u && big->bis_aa[bis_num - 1u] != 0u)
					  ? big->bis_aa[bis_num - 1u]
					  : ble_derive_bis_aa(big->seed_aa, bis_num);

		auracast_make_bis_nonce(payload_cnt, bis_aa, big->giv, nonce);
		if (auracast_aes128_ccm_encrypt(gsk, nonce, &aad, 1u,
						lc3_frame, lc3_len,
						pdu_out + 2u, pdu_out + 2u + lc3_len) != 0)
			return 0;
	} else {
		memcpy(pdu_out + 2u, lc3_frame, lc3_len);
	}
	return plen + 2u;
}
