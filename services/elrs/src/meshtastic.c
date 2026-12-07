// SPDX-License-Identifier: MIT
/*
 * Live 2.4 GHz Meshtastic LoRa demodulator, AES-128/256-CTR decryptor,
 * Protobuf decoder, and bounded node/chat state engine (T2-09).
 */
#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "meshtastic.h"

#define MESH_N_MAX 2048		/* SF11 = 2048 chips */
#define MESH_SF_SLOTS 3		/* SF7 (0), SF9 (1), SF11 (2) */
#define MESH_MAX_SYMS 640	/* max LoRa symbols per 255B frame */
#define MESH_DEDUP_CAP 32

const struct mesh_preset_spec mesh_presets[MESH_PRESET_COUNT] = {
	[MESH_PRESET_LONG_FAST] = {
		.id = MESH_PRESET_LONG_FAST,
		.name = "LONG_FAST",
		.sf = 11,
		.bw_hz = 812500.0,
		.cr = 1,
		.ldro = 0,
		.preamble_syms = 16,
		.sample_rate_hz = 1625000.0,
		.max_toa_s = 0.28,
	},
	[MESH_PRESET_SHORT_FAST] = {
		.id = MESH_PRESET_SHORT_FAST,
		.name = "SHORT_FAST",
		.sf = 7,
		.bw_hz = 812500.0,
		.cr = 1,
		.ldro = 0,
		.preamble_syms = 16,
		.sample_rate_hz = 1625000.0,
		.max_toa_s = 0.06,
	},
	[MESH_PRESET_SHORT_TURBO] = {
		.id = MESH_PRESET_SHORT_TURBO,
		.name = "SHORT_TURBO",
		.sf = 7,
		.bw_hz = 1625000.0,
		.cr = 1,
		.ldro = 0,
		.preamble_syms = 16,
		.sample_rate_hz = 3250000.0,
		.max_toa_s = 0.04,
	},
	[MESH_PRESET_LONG_MODERATE] = {
		.id = MESH_PRESET_LONG_MODERATE,
		.name = "LONG_MODERATE",
		.sf = 11,
		.bw_hz = 406250.0,
		.cr = 4,
		.ldro = 0,
		.preamble_syms = 16,
		.sample_rate_hz = 812500.0,
		.max_toa_s = 0.45,
	},
	[MESH_PRESET_MEDIUM_FAST] = {
		.id = MESH_PRESET_MEDIUM_FAST,
		.name = "MEDIUM_FAST",
		.sf = 9,
		.bw_hz = 812500.0,
		.cr = 1,
		.ldro = 0,
		.preamble_syms = 16,
		.sample_rate_hz = 1625000.0,
		.max_toa_s = 0.12,
	},
};

/* Default Meshtastic public channel key (AQ== -> 0x01 expands to this 16-byte AES-128 key). */
static const uint8_t MESH_DEFAULT_PSK[16] = {
	0xd4, 0xf1, 0xbb, 0x3a, 0x20, 0x29, 0x07, 0x59,
	0xf0, 0xbc, 0xff, 0xab, 0xcf, 0x4e, 0x69, 0x01,
};

int mesh_preset_from_name(const char *name, enum mesh_preset_id *out)
{
	if (!name || !out)
		return -1;
	if (!strcmp(name, "AUTO")) {
		*out = MESH_PRESET_AUTO;
		return 0;
	}
	for (int i = 0; i < MESH_PRESET_COUNT; i++) {
		if (!strcmp(name, mesh_presets[i].name)) {
			*out = (enum mesh_preset_id)i;
			return 0;
		}
	}
	return -1;
}

const char *mesh_preset_name(enum mesh_preset_id id)
{
	if (id == MESH_PRESET_AUTO)
		return "AUTO";
	if (id < 0 || id >= MESH_PRESET_COUNT)
		return "AUTO";
	return mesh_presets[id].name;
}

const struct mesh_preset_spec *mesh_preset_get(enum mesh_preset_id id)
{
	if (id < 0 || id >= MESH_PRESET_COUNT)
		return &mesh_presets[MESH_PRESET_LONG_FAST];
	return &mesh_presets[id];
}

static void secure_zero(void *p, size_t n)
{
	volatile uint8_t *v = (volatile uint8_t *)p;

	while (n--)
		*v++ = 0;
}

/* ---- Pure-C11 AES-128 / AES-256 CTR (FIPS-197 + NIST SP 800-38A) ------------------------------ */

static const uint8_t AES_SBOX[256] = {
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

static const uint8_t AES_RCON[11] = {
	0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
};

static inline uint8_t xtime(uint8_t x)
{
	return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
}

static void aes_key_expand(const uint8_t *key, int key_len, uint8_t rk[240], int *nr_out)
{
	int nk = key_len / 4;		/* 4 for AES-128, 8 for AES-256 */
	int nr = nk + 6;		/* 10 for AES-128, 14 for AES-256 */
	int total_words = 4 * (nr + 1);

	memcpy(rk, key, (size_t)key_len);
	for (int i = nk; i < total_words; i++) {
		uint8_t t[4];

		memcpy(t, rk + 4 * (i - 1), 4);
		if (i % nk == 0) {
			uint8_t tmp = t[0];

			t[0] = AES_SBOX[t[1]] ^ AES_RCON[i / nk];
			t[1] = AES_SBOX[t[2]];
			t[2] = AES_SBOX[t[3]];
			t[3] = AES_SBOX[tmp];
		} else if (nk > 6 && (i % nk) == 4) {
			t[0] = AES_SBOX[t[0]];
			t[1] = AES_SBOX[t[1]];
			t[2] = AES_SBOX[t[2]];
			t[3] = AES_SBOX[t[3]];
		}
		for (int b = 0; b < 4; b++)
			rk[4 * i + b] = rk[4 * (i - nk) + b] ^ t[b];
	}
	*nr_out = nr;
}

static void aes_encrypt_block(const uint8_t rk[240], int nr, const uint8_t in[16], uint8_t out[16])
{
	uint8_t s[16];

	for (int i = 0; i < 16; i++)
		s[i] = in[i] ^ rk[i];

	for (int round = 1; round <= nr; round++) {
		/* SubBytes */
		for (int i = 0; i < 16; i++)
			s[i] = AES_SBOX[s[i]];

		/* ShiftRows (column-major state) */
		uint8_t t = s[1];
		s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
		t = s[2]; s[2] = s[10]; s[10] = t;
		t = s[6]; s[6] = s[14]; s[14] = t;
		t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

		/* MixColumns (all rounds except final) */
		if (round < nr) {
			for (int c = 0; c < 4; c++) {
				uint8_t *col = s + 4 * c;
				uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
				uint8_t xr = a0 ^ a1 ^ a2 ^ a3;

				col[0] ^= xr ^ xtime(a0 ^ a1);
				col[1] ^= xr ^ xtime(a1 ^ a2);
				col[2] ^= xr ^ xtime(a2 ^ a3);
				col[3] ^= xr ^ xtime(a3 ^ a0);
			}
		}

		/* AddRoundKey */
		const uint8_t *rkp = rk + 16 * round;
		for (int i = 0; i < 16; i++)
			s[i] ^= rkp[i];
	}
	memcpy(out, s, 16);
}

void mesh_build_nonce(uint32_t packet_id, uint32_t from_node, uint8_t nonce[16])
{
	memset(nonce, 0, 16);
	/* packet_id (uint64_t LE, upper 32 bits zero) at bytes 0..7 */
	nonce[0] = (uint8_t)(packet_id & 0xFFu);
	nonce[1] = (uint8_t)((packet_id >> 8) & 0xFFu);
	nonce[2] = (uint8_t)((packet_id >> 16) & 0xFFu);
	nonce[3] = (uint8_t)((packet_id >> 24) & 0xFFu);
	/* from_node (uint32_t LE) at bytes 8..11 */
	nonce[8] = (uint8_t)(from_node & 0xFFu);
	nonce[9] = (uint8_t)((from_node >> 8) & 0xFFu);
	nonce[10] = (uint8_t)((from_node >> 16) & 0xFFu);
	nonce[11] = (uint8_t)((from_node >> 24) & 0xFFu);
	/* bytes 12..15 = 32-bit big-endian CTR block counter starting at 0 */
}

void mesh_aes_ctr(const uint8_t *key, int key_len, const uint8_t nonce[16],
		  const uint8_t *in, uint8_t *out, size_t len)
{
	if (len == 0)
		return;
	if (!key || (key_len != 16 && key_len != 32)) {
		if (in != out)
			memcpy(out, in, len);
		return;
	}
	uint8_t rk[240];
	uint8_t ctr[16], ks[16];
	int nr = 10;

	aes_key_expand(key, key_len, rk, &nr);
	memcpy(ctr, nonce, 16);

	size_t off = 0;
	while (off < len) {
		aes_encrypt_block(rk, nr, ctr, ks);
		size_t chunk = len - off;

		if (chunk > 16)
			chunk = 16;
		for (size_t i = 0; i < chunk; i++)
			out[off + i] = in[off + i] ^ ks[i];
		off += chunk;

		/* Increment 32-bit big-endian counter in ctr[12..15] */
		for (int k = 15; k >= 12; k--) {
			if (++ctr[k] != 0)
				break;
		}
	}
	secure_zero(rk, sizeof(rk));
	secure_zero(ks, sizeof(ks));
}

int mesh_expand_psk(const uint8_t *raw_psk, size_t raw_len, uint8_t key_out[32], int *key_len_out)
{
	if (!key_out || !key_len_out)
		return -1;
	memset(key_out, 0, 32);
	if (raw_len == 0) {
		*key_len_out = 0;
		return 0;
	}
	if (!raw_psk || raw_len > 32)
		return -1;
	if (raw_len == 1) {
		if (raw_psk[0] == 0x00u) {
			*key_len_out = 0;
			return 0;
		}
		memcpy(key_out, MESH_DEFAULT_PSK, 16);
		key_out[15] = (uint8_t)(MESH_DEFAULT_PSK[15] + raw_psk[0] - 1u);
		*key_len_out = 16;
		return 0;
	}
	if (raw_len <= 16) {
		memcpy(key_out, raw_psk, raw_len);
		*key_len_out = 16;
		return 0;
	}
	memcpy(key_out, raw_psk, raw_len);
	*key_len_out = 32;
	return 0;
}

static int b64_val(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return (int)(c - 'A');
	if (c >= 'a' && c <= 'z')
		return (int)(c - 'a') + 26;
	if (c >= '0' && c <= '9')
		return (int)(c - '0') + 52;
	if (c == '+' || c == '-')
		return 62;
	if (c == '/' || c == '_')
		return 63;
	return -1;
}

int mesh_base64_decode(const char *b64, uint8_t *out, size_t out_cap, size_t *out_len)
{
	if (!b64 || !out || !out_len)
		return -1;
	size_t n = strlen(b64);

	if (n == 0) {
		*out_len = 0;
		return 0;
	}
	if ((n & 3u) != 0 || n > 64)
		return -1;

	size_t pos = 0;
	for (size_t i = 0; i < n; i += 4) {
		int v0 = b64_val((unsigned char)b64[i]);
		int v1 = b64_val((unsigned char)b64[i + 1]);
		int pad2 = (b64[i + 2] == '=');
		int pad3 = (b64[i + 3] == '=');
		int v2 = pad2 ? 0 : b64_val((unsigned char)b64[i + 2]);
		int v3 = pad3 ? 0 : b64_val((unsigned char)b64[i + 3]);

		if (v0 < 0 || v1 < 0 || (!pad2 && v2 < 0) || (!pad3 && v3 < 0))
			return -1;
		if (pad2 && !pad3)
			return -1;
		if ((pad2 || pad3) && i + 4 != n)
			return -1;

		uint32_t triple = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) |
				  ((uint32_t)v2 << 6) | (uint32_t)v3;
		if (pos >= out_cap)
			return -1;
		out[pos++] = (uint8_t)((triple >> 16) & 0xFFu);
		if (!pad2) {
			if (pos >= out_cap)
				return -1;
			out[pos++] = (uint8_t)((triple >> 8) & 0xFFu);
		}
		if (!pad3) {
			if (pos >= out_cap)
				return -1;
			out[pos++] = (uint8_t)(triple & 0xFFu);
		}
	}
	*out_len = pos;
	return 0;
}

uint16_t mesh_lora_crc16(const uint8_t *data, size_t len)
{
	uint16_t crc = 0x0000u;

	if (!data || len == 0)
		return 0;
	if (len == 1)
		return data[0];
	for (size_t i = 0; i < len - 2; i++) {
		crc ^= (uint16_t)((uint16_t)data[i] << 8);
		for (int b = 0; b < 8; b++)
			crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x1021u) : (uint16_t)(crc << 1);
	}
	crc ^= (uint16_t)(((uint16_t)data[len - 2] << 8) | (uint16_t)data[len - 1]);
	return crc;
}

uint8_t mesh_channel_hash(const char *name, const uint8_t *key, size_t key_len)
{
	uint8_t h = 0;

	if (name) {
		for (const unsigned char *p = (const unsigned char *)name; *p; p++)
			h ^= *p;
	}
	if (key) {
		for (size_t i = 0; i < key_len; i++)
			h ^= key[i];
	}
	return h;
}

/* ---- Standard LoRa PHY Demodulator (SF7 / SF9 / SF11, explicit header, sync 0x2B) ------------- */

struct mesh_sf_table {
	int sf;
	int n;
	int log2n;
	uint16_t bitrev[MESH_N_MAX];
	float tw_re[MESH_N_MAX];
	float tw_im[MESH_N_MAX];
	float up_re[MESH_N_MAX];
	float up_im[MESH_N_MAX];
	float dn_re[MESH_N_MAX];
	float dn_im[MESH_N_MAX];
};

struct mesh_rx {
	struct mesh_sf_table tab[MESH_SF_SLOTS];	/* 0: SF7, 1: SF9, 2: SF11 */
	float fft_re[MESH_N_MAX];
	float fft_im[MESH_N_MAX];
	float cfo_re[MESH_N_MAX];
	float cfo_im[MESH_N_MAX];
	uint16_t syms[MESH_MAX_SYMS];
	uint16_t alt_syms[MESH_MAX_SYMS];
};

static int sf_to_slot(int sf)
{
	if (sf == 7)
		return 0;
	if (sf == 9)
		return 1;
	if (sf == 11)
		return 2;
	return -1;
}

static void init_sf_table(struct mesh_sf_table *t, int sf)
{
	const double pi = 3.14159265358979323846;

	t->sf = sf;
	t->n = 1 << sf;
	t->log2n = sf;
	for (int i = 0; i < t->n; i++) {
		int r = 0;

		for (int b = 0; b < sf; b++)
			r = (r << 1) | ((i >> b) & 1);
		t->bitrev[i] = (uint16_t)r;
	}
	for (int len = 2; len <= t->n; len <<= 1) {
		int half = len >> 1;

		for (int j = 0; j < half; j++) {
			double a = -2.0 * pi * (double)j / (double)len;

			t->tw_re[half + j] = (float)cos(a);
			t->tw_im[half + j] = (float)sin(a);
		}
	}
	for (int k = 0; k < t->n; k++) {
		double kf = (double)k;
		double phi = 2.0 * pi * (kf * kf / (2.0 * (double)t->n) - 0.5 * kf);
		float c = (float)cos(phi), s = (float)sin(phi);

		t->up_re[k] = c;
		t->up_im[k] = s;
		t->dn_re[k] = c;
		t->dn_im[k] = -s;
	}
}

struct mesh_rx *mesh_rx_new(void)
{
	struct mesh_rx *rx = calloc(1, sizeof(*rx));

	if (!rx)
		return NULL;
	init_sf_table(&rx->tab[0], 7);
	init_sf_table(&rx->tab[1], 9);
	init_sf_table(&rx->tab[2], 11);
	return rx;
}

void mesh_rx_free(struct mesh_rx *rx)
{
	free(rx);
}

static void mesh_fft(const struct mesh_sf_table *t, float *restrict re, float *restrict im)
{
	const int n = t->n;

	for (int len = 2; len <= n; len <<= 1) {
		const int half = len >> 1;
		const float *restrict wr_tab = t->tw_re + half;
		const float *restrict wi_tab = t->tw_im + half;

		for (int i = 0; i < n; i += len) {
			float *restrict r0 = re + i, *restrict i0 = im + i;
			float *restrict r1 = r0 + half, *restrict i1 = i0 + half;

			for (int j = 0; j < half; j++) {
				float wr = wr_tab[j], wi = wi_tab[j];
				float vr = r1[j], vi = i1[j];
				float tr = vr * wr - vi * wi;
				float ti = vr * wi + vi * wr;
				float ur = r0[j], ui = i0[j];

				r0[j] = ur + tr;
				i0[j] = ui + ti;
				r1[j] = ur - tr;
				i1[j] = ui - ti;
			}
		}
	}
}

static inline int wrap_signed(int d, int n)
{
	int half = n >> 1;

	d %= n;
	if (d >= half)
		d -= n;
	if (d < -half)
		d += n;
	return d;
}

static int dechirp_ref(struct mesh_rx *rx, const struct mesh_sf_table *t,
		       const cf *samples, const float *ref_re, const float *ref_im,
		       float *peak_out, float *mean_out, float *frac_out, double *pwr_out)
{
	const int n = t->n;
	float *re = rx->fft_re;
	float *im = rx->fft_im;
	double pwr = 0.0;

	for (int k = 0; k < n; k++) {
		cf s = samples[k * 2];
		float sr = crealf(s), si = cimagf(s);
		float rr = ref_re[k], ri = ref_im[k];
		int dst = t->bitrev[k];

		pwr += (double)(sr * sr + si * si);
		re[dst] = sr * rr - si * ri;
		im[dst] = sr * ri + si * rr;
	}
	mesh_fft(t, re, im);

	int best = 0;
	float best_m = -1.0f, sum = 0.0f;

	for (int k = 0; k < n; k++) {
		float m = re[k] * re[k] + im[k] * im[k];

		sum += m;
		if (m > best_m) {
			best_m = m;
			best = k;
		}
	}
	if (peak_out)
		*peak_out = best_m;
	if (mean_out)
		*mean_out = (sum - best_m) / (float)(n > 1 ? n - 1 : 1);
	if (pwr_out)
		*pwr_out = pwr;
	if (frac_out) {
		int bm = (best - 1) & (n - 1);
		int bp = (best + 1) & (n - 1);
		float a = sqrtf(re[bm] * re[bm] + im[bm] * im[bm]);
		float b = sqrtf(best_m);
		float c = sqrtf(re[bp] * re[bp] + im[bp] * im[bp]);
		float denom = a - 2.0f * b + c;

		*frac_out = fabsf(denom) > 1e-9f ? 0.5f * (a - c) / denom : 0.0f;
	}
	return best;
}

static uint8_t hamming_decode_nibble(uint8_t cw, int cr, int *uncorr)
{
	uint8_t d = cw & 0x0Fu;

	if (cr <= 2)
		return d;
	uint8_t d0 = d & 1u;
	uint8_t d1 = (d >> 1) & 1u;
	uint8_t d2 = (d >> 2) & 1u;
	uint8_t d3 = (d >> 3) & 1u;
	uint8_t s0 = ((cw >> 4) & 1u) ^ d0 ^ d1 ^ d2;
	uint8_t s1 = ((cw >> 5) & 1u) ^ d1 ^ d2 ^ d3;
	uint8_t s2 = ((cw >> 6) & 1u) ^ d0 ^ d1 ^ d3;

	if (cr == 3) {
		uint8_t syn = (uint8_t)(s0 | (s1 << 1) | (s2 << 2));

		switch (syn) {
		case 5: d ^= 1u; break;
		case 7: d ^= 2u; break;
		case 3: d ^= 4u; break;
		case 6: d ^= 8u; break;
		default: break;
		}
		return d;
	}
	/* CR 4/8: SECDED */
	uint8_t s3 = ((cw >> 7) & 1u) ^ d0 ^ d2 ^ d3;
	uint8_t syn = (uint8_t)(s0 | (s1 << 1) | (s2 << 2) | (s3 << 3));

	switch (syn) {
	case 0: case 1: case 2: case 4: case 8: break;
	case 13: d ^= 1u; break;
	case 7:  d ^= 2u; break;
	case 11: d ^= 4u; break;
	case 14: d ^= 8u; break;
	default:
		if (uncorr)
			(*uncorr)++;
		break;
	}
	return d;
}

static uint16_t gray_demap(uint16_t bin, int sf, int reduced)
{
	int n = 1 << sf;
	int adj = ((int)bin - 1) & (n - 1);
	uint16_t q = reduced ? (uint16_t)(((adj + 2) >> 2) & ((1 << (sf - 2)) - 1)) : (uint16_t)adj;

	return (uint16_t)(q ^ (q >> 1));
}

/* Standard LoRa diagonal deinterleaver (matches gr-lora_sdr / Semtech SX127x/SX1280).
 * Reads `cw_len` (`4+cr`) symbols of `ppm` bits each and writes `ppm` nibbles. */
static void deinterleave_block(const uint16_t *syms, int sf, int reduced, int cr,
			       uint8_t *nibbles_out, int *uncorr)
{
	int ppm = reduced ? (sf - 2) : sf;
	int cw_len = 4 + cr;
	uint16_t g[8] = { 0 };

	for (int s = 0; s < cw_len; s++)
		g[s] = gray_demap(syms[s], sf, reduced);

	for (int k = 0; k < ppm; k++) {
		uint8_t cw = 0;

		for (int i = 0; i < cw_len; i++) {
			int bit_idx = ppm - 1 - ((k + i) % ppm);
			uint8_t bit = (uint8_t)((g[i] >> bit_idx) & 1u);

			cw |= (uint8_t)(bit << (cw_len - 1 - i));
		}
		nibbles_out[k] = hamming_decode_nibble(cw, cr, uncorr);
	}
}

static int verify_lora_header(const uint8_t nib[5], int *pay_len, int *cr, int *crc_en)
{
	uint8_t h0 = nib[0] & 0x0Fu;
	uint8_t h1 = nib[1] & 0x0Fu;
	uint8_t h2 = nib[2] & 0x0Fu;
	uint8_t c4 = (uint8_t)(((h0 >> 3) ^ (h0 >> 2) ^ (h0 >> 1) ^ h0) & 1u);
	uint8_t c3 = (uint8_t)(((h0 >> 3) ^ (h1 >> 3) ^ (h1 >> 2) ^ (h1 >> 1) ^ h2) & 1u);
	uint8_t c2 = (uint8_t)(((h0 >> 2) ^ (h1 >> 3) ^ h1 ^ (h2 >> 3) ^ (h2 >> 1)) & 1u);
	uint8_t c1 = (uint8_t)(((h0 >> 1) ^ (h1 >> 2) ^ h1 ^ (h2 >> 2) ^ (h2 >> 1) ^ h2) & 1u);
	uint8_t c0 = (uint8_t)((h0 ^ (h1 >> 1) ^ (h2 >> 3) ^ (h2 >> 2) ^ (h2 >> 1) ^ h2) & 1u);

	if ((nib[3] & 0x0Fu) != c4)
		return 0;
	if ((nib[4] & 0x0Fu) != (uint8_t)((c3 << 3) | (c2 << 2) | (c1 << 1) | c0))
		return 0;

	int len = (int)((h0 << 4) | h1);
	int c = (int)((h2 >> 1) & 0x07u);
	int crc = (int)(h2 & 0x01u);

	if (c < 1 || c > 4 || !crc || len < MESH_HDR_BYTES + 2 || len > MESH_MAX_PAYLOAD)
		return 0;
	*pay_len = len;
	*cr = c;
	*crc_en = crc;
	return 1;
}

static int decode_lora_symbols(const uint16_t *syms, int n_syms, int sf, int ldro,
			       uint8_t *out_bytes, int *out_len, int *out_cr)
{
	if (n_syms < 8)
		return 0;
	uint8_t hdr_nibs[16] = { 0 };
	int hdr_ppm = sf - 2;
	int uncorr = 0;

	deinterleave_block(syms, sf, 1, 4, hdr_nibs, &uncorr);
	if (uncorr > 0)
		return 0;

	int pay_len = 0, cr = 0, crc_en = 0;
	if (!verify_lora_header(hdr_nibs, &pay_len, &cr, &crc_en))
		return 0;

	int total_bytes = pay_len + (crc_en ? 2 : 0);
	int total_nibs = 5 + total_bytes * 2;
	int rem_nibs = total_nibs > hdr_ppm ? total_nibs - hdr_ppm : 0;
	int pay_ppm = ldro ? (sf - 2) : sf;
	int pay_rdd = 4 + cr;
	int n_blocks = (rem_nibs + pay_ppm - 1) / pay_ppm;
	int need_syms = 8 + n_blocks * pay_rdd;

	if (n_syms < need_syms || need_syms > MESH_MAX_SYMS)
		return 0;

	uint8_t nibs[2 * (MESH_MAX_PAYLOAD + 2) + 16];
	int nib_pos = 0;

	for (int k = 5; k < hdr_ppm && nib_pos < total_bytes * 2; k++)
		nibs[nib_pos++] = hdr_nibs[k];

	for (int b = 0; b < n_blocks; b++) {
		uint8_t bnib[16] = { 0 };
		int b_uncorr = 0;

		deinterleave_block(syms + 8 + b * pay_rdd, sf, ldro, cr, bnib, &b_uncorr);
		for (int k = 0; k < pay_ppm && nib_pos < total_bytes * 2; k++)
			nibs[nib_pos++] = bnib[k];
	}
	if (nib_pos < total_bytes * 2)
		return 0;

	uint8_t raw[MESH_MAX_PAYLOAD + 2];
	uint8_t w = 0xFFu;

	for (int i = 0; i < total_bytes; i++) {
		uint8_t byte = (uint8_t)((nibs[2 * i] & 0x0Fu) | ((nibs[2 * i + 1] & 0x0Fu) << 4));

		if (i < pay_len) {
			byte ^= w;
			uint8_t fb = (uint8_t)(((w >> 7) ^ (w >> 5) ^ (w >> 4) ^ (w >> 3)) & 1u);

			w = (uint8_t)((w << 1) | fb);
		}
		raw[i] = byte;
	}

	uint16_t calc_crc = mesh_lora_crc16(raw, (size_t)pay_len);
	uint16_t rx_crc = (uint16_t)((uint16_t)raw[pay_len] | ((uint16_t)raw[pay_len + 1] << 8));

	if (calc_crc != rx_crc)
		return 0;

	memcpy(out_bytes, raw, (size_t)pay_len);
	*out_len = pay_len;
	*out_cr = cr;
	return need_syms;
}

int mesh_rx_demod(struct mesh_rx *rx, enum mesh_preset_id preset,
		  const cf *samples, int n_samples,
		  struct mesh_phy_pkt *out, int max_out)
{
	if (preset < 0 || preset >= MESH_PRESET_COUNT)
		return 0;
	const struct mesh_preset_spec *spec = mesh_preset_get(preset);
	int slot = sf_to_slot(spec->sf);

	if (!rx || !samples || !out || max_out <= 0 || slot < 0)
		return 0;

	const struct mesh_sf_table *t = &rx->tab[slot];
	const int sf = t->sf;
	const int n = t->n;
	const int sym_len = 2 * n;
	const int sw0_exp = (int)(((MESH_SYNC_WORD >> 4) & 0x0Fu) * 8u);	/* 16 */
	const int sw1_exp = (int)((MESH_SYNC_WORD & 0x0Fu) * 8u);		/* 88 */

	if (n_samples < 16 * sym_len)
		return 0;

	int found = 0;
	int pos = 0;

	while (pos + 14 * sym_len <= n_samples && found < max_out) {
		float pk0 = 0.0f, mn0 = 0.0f;
		int k0 = dechirp_ref(rx, t, samples + pos, t->dn_re, t->dn_im, &pk0, &mn0, NULL, NULL);

		if (pk0 < 7.0f * (mn0 + 1e-9f)) {
			pos += sym_len;
			continue;
		}

		/* Count consecutive coherent preamble upchirps. */
		int consec = 1;
		int cur = pos + sym_len;

		while (cur + sym_len <= n_samples && consec < 32) {
			float pk = 0.0f, mn = 0.0f;
			int k = dechirp_ref(rx, t, samples + cur, t->dn_re, t->dn_im, &pk, &mn, NULL, NULL);

			if (pk < 7.0f * (mn + 1e-9f) || abs(wrap_signed(k - k0, n)) > 1)
				break;
			consec++;
			cur += sym_len;
		}
		if (consec < 4) {
			pos = cur;
			continue;
		}

		/* Locate downchirp SFD within the next 6 symbols after preamble ends. */
		int sfd_pos = -1;
		int k_dn = 0;

		for (int step = 0; step < 6 && cur + (step + 2) * sym_len <= n_samples; step++) {
			float pd = 0.0f, md = 0.0f;
			int kd = dechirp_ref(rx, t, samples + cur + step * sym_len, t->up_re, t->up_im,
					     &pd, &md, NULL, NULL);

			if (pd > 7.0f * (md + 1e-9f)) {
				float pd2 = 0.0f, md2 = 0.0f;
				int kd2 = dechirp_ref(rx, t, samples + cur + (step + 1) * sym_len,
						      t->up_re, t->up_im, &pd2, &md2, NULL, NULL);

				if (pd2 > 7.0f * (md2 + 1e-9f) && abs(wrap_signed(kd2 - kd, n)) <= 1) {
					sfd_pos = cur + step * sym_len;
					k_dn = kd;
					break;
				}
			}
		}
		if (sfd_pos < 0) {
			pos = cur;
			continue;
		}

		/* Refine SFD alignment & CFO, and strictly validate Meshtastic sync word 0x2B (sw0=16, sw1=88). */
		float pku0 = 0.0f, mnu0 = 0.0f;
		int ku_here = (sfd_pos >= 3 * sym_len)
				  ? dechirp_ref(rx, t, samples + sfd_pos - 3 * sym_len, t->dn_re, t->dn_im,
						&pku0, &mnu0, NULL, NULL)
				  : k0;
		int best_sfd = sfd_pos;
		double cfo_bins = 0.0;
		float best_score = -1.0f;

		double base_diff = (double)wrap_signed(ku_here - k_dn, n);

		for (int wrap = -1; wrap <= 2; wrap++) {
			double diff = base_diff + (double)wrap * (double)n;
			int cand_base = sfd_pos - (int)llround(diff);

			for (int d = -4; d <= 4; d++) {
				int cand = cand_base + d;

				if (cand < 3 * sym_len || cand + 2 * sym_len > n_samples)
					continue;
				float pku = 0.0f, mnu = 0.0f, fbu = 0.0f;
				float pks0 = 0.0f, mns0 = 0.0f;
				float pks1 = 0.0f, mns1 = 0.0f;
				float pk1 = 0.0f, mn1 = 0.0f, fb1 = 0.0f;
				float pk2 = 0.0f, mn2 = 0.0f;
				int ku = dechirp_ref(rx, t, samples + cand - 3 * sym_len, t->dn_re, t->dn_im,
						     &pku, &mnu, &fbu, NULL);
				int ks0 = dechirp_ref(rx, t, samples + cand - 2 * sym_len, t->dn_re, t->dn_im,
						      &pks0, &mns0, NULL, NULL);
				int ks1 = dechirp_ref(rx, t, samples + cand - 1 * sym_len, t->dn_re, t->dn_im,
						      &pks1, &mns1, NULL, NULL);
				int kd1 = dechirp_ref(rx, t, samples + cand, t->up_re, t->up_im,
						      &pk1, &mn1, &fb1, NULL);
				dechirp_ref(rx, t, samples + cand + sym_len, t->up_re, t->up_im,
					    &pk2, &mn2, NULL, NULL);

				int cfo_diff = abs(wrap_signed(ku - kd1, n));
				double cfo_est = 0.5 * ((double)wrap_signed(ku, n) + fbu +
							(double)wrap_signed(kd1, n) + fb1);
				int s0_diff = wrap_signed(ks0 - ku, n);
				int s1_diff = wrap_signed(ks1 - ku, n);

				if (cfo_diff > 1 || fabs(cfo_est) > (double)n * 0.25)
					continue;
				if (pks0 < 5.0f * (mns0 + 1e-9f) || pks1 < 5.0f * (mns1 + 1e-9f))
					continue;
				if (abs(wrap_signed(s0_diff - sw0_exp, n)) > 2 ||
				    abs(wrap_signed(s1_diff - sw1_exp, n)) > 2)
					continue;

				float score = pk1 + pk2 + pku + pks0 + pks1;
				if (score > best_score) {
					best_score = score;
					best_sfd = cand;
					cfo_bins = cfo_est;
				}
			}
		}
		if (best_score < 0.0f) {
			pos = sfd_pos + 2 * sym_len;
			continue;
		}

		/* Build fused CFO-derotated downchirp reference into heap scratch. */
		double cfo_hz = cfo_bins * (spec->bw_hz / (double)n);
		double phase_step = -6.28318530717958647692 * cfo_bins / (double)n;
		double sr = cos(phase_step), si = sin(phase_step);
		double cr = 1.0, ci = 0.0;

		for (int k = 0; k < n; k++) {
			if ((k & 63) == 0 && k > 0) {
				double ang = phase_step * (double)k;

				cr = cos(ang);
				ci = sin(ang);
			}
			float rr = (float)cr, ri = (float)ci;

			rx->cfo_re[k] = t->dn_re[k] * rr - t->dn_im[k] * ri;
			rx->cfo_im[k] = t->dn_re[k] * ri + t->dn_im[k] * rr;
			double nr = cr * sr - ci * si;
			double ni = cr * si + ci * sr;

			cr = nr;
			ci = ni;
		}

		int payload_start = best_sfd + 4 * n + n / 2;
		if (payload_start + 8 * sym_len > n_samples) {
			pos = best_sfd + 2 * sym_len;
			continue;
		}

		/* Try nominal alignment, then +/- 1 sample (half-chip) if header/CRC fails. */
		static const int shifts[3] = { 0, 1, -1 };
		int decoded_syms = 0;
		struct mesh_phy_pkt pkt;

		memset(&pkt, 0, sizeof(pkt));
		for (int si_idx = 0; si_idx < 3 && !decoded_syms; si_idx++) {
			int pstart = payload_start + shifts[si_idx];

			if (pstart < 0 || pstart + 8 * sym_len > n_samples)
				continue;

			/* Demodulate first 8 symbols to parse explicit header. */
			double pwr_sum = 0.0, snr_sum = 0.0;
			uint8_t hdr_nibs[16];
			int uncorr = 0;

			for (int s = 0; s < 8; s++) {
				float pk = 0.0f, mn = 0.0f;
				double pwr = 0.0;

				rx->syms[s] = (uint16_t)dechirp_ref(rx, t, samples + pstart + s * sym_len,
								    rx->cfo_re, rx->cfo_im,
								    &pk, &mn, NULL, &pwr);
				pwr_sum += pwr / (double)n;
				snr_sum += (double)pk / ((double)mn + 1e-9);
			}
			deinterleave_block(rx->syms, sf, 1, 4, hdr_nibs, &uncorr);
			int pay_len = 0, pcr = 0, crc_en = 0;

			if (uncorr > 0 || !verify_lora_header(hdr_nibs, &pay_len, &pcr, &crc_en))
				continue;

			int total_bytes = pay_len + 2;
			int total_nibs = 5 + total_bytes * 2;
			int hdr_ppm = sf - 2;
			int rem_nibs = total_nibs > hdr_ppm ? total_nibs - hdr_ppm : 0;
			int pay_ppm = spec->ldro ? (sf - 2) : sf;
			int pay_rdd = 4 + pcr;
			int n_blocks = (rem_nibs + pay_ppm - 1) / pay_ppm;
			int need_syms = 8 + n_blocks * pay_rdd;

			if (need_syms > MESH_MAX_SYMS || pstart + need_syms * sym_len > n_samples)
				continue;

			for (int s = 8; s < need_syms; s++) {
				float pk = 0.0f, mn = 0.0f;
				double pwr = 0.0;

				rx->syms[s] = (uint16_t)dechirp_ref(rx, t, samples + pstart + s * sym_len,
								    rx->cfo_re, rx->cfo_im,
								    &pk, &mn, NULL, &pwr);
				pwr_sum += pwr / (double)n;
				snr_sum += (double)pk / ((double)mn + 1e-9);
			}

			int dec_len = 0, dec_cr = 0;
			int ok_syms = decode_lora_symbols(rx->syms, need_syms, sf, spec->ldro,
							  pkt.bytes, &dec_len, &dec_cr);
			if (ok_syms > 0) {
				int pre_start = best_sfd - (spec->preamble_syms + 2) * sym_len;

				pkt.preset = preset;
				pkt.sf = sf;
				pkt.cr = dec_cr;
				pkt.crc_present = 1;
				pkt.len = dec_len;
				pkt.sample_offset = pre_start >= 0 ? pre_start : pos;
				pkt.end_offset = pstart + ok_syms * sym_len;
				pkt.cfo_hz = (float)cfo_hz;
				pkt.power = (float)(pwr_sum / (double)ok_syms);
				double lin_snr = (snr_sum / (double)ok_syms - 1.0) / (double)n;

				pkt.snr_db = (float)(10.0 * log10(lin_snr > 1e-4 ? lin_snr : 1e-4));
				decoded_syms = ok_syms;
			}
		}

		if (decoded_syms > 0) {
			out[found++] = pkt;
			pos = pkt.end_offset;
		} else {
			pos = best_sfd + 2 * sym_len;
		}
	}
	return found;
}

/* ---- Meshtastic OTA Header + Zero-Dep Protobuf Wire Decoder ----------------------------------- */

static inline uint32_t read_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline float bits_to_f32(uint32_t u)
{
	float f = 0.0f;

	memcpy(&f, &u, sizeof(f));
	return f;
}

static inline double mesh_fin(double v)
{
	return isfinite(v) ? v : 0.0;
}

int mesh_parse_ota_hdr(const uint8_t *frame, size_t len, struct mesh_ota_hdr *hdr)
{
	if (!frame || !hdr || len < MESH_HDR_BYTES + 2 || len > MESH_MAX_PAYLOAD)
		return -1;
	memset(hdr, 0, sizeof(*hdr));
	hdr->to = read_le32(frame + 0);
	hdr->from = read_le32(frame + 4);
	hdr->id = read_le32(frame + 8);
	uint8_t flags = frame[12];

	hdr->hop_limit = flags & 0x07u;
	hdr->want_ack = (flags >> 3) & 0x01u;
	hdr->via_mqtt = (flags >> 4) & 0x01u;
	hdr->hop_start = (flags >> 5) & 0x07u;
	hdr->channel_hash = frame[13];
	hdr->next_hop = frame[14];
	hdr->relay_node = frame[15];
	if (hdr->from == 0 || hdr->id == 0)
		return -1;
	return 0;
}

/* Strict UTF-8 validation + control-char check. Returns 1 if clean valid UTF-8, 0 otherwise. */
static int validate_utf8_text(const uint8_t *src, size_t len, char *dst, size_t dst_cap, int allow_nl)
{
	if (!src || !dst || dst_cap < 2 || len == 0)
		return 0;
	size_t i = 0, out = 0;

	while (i < len) {
		uint8_t c = src[i];

		if (c < 0x80u) {
			if (c < 0x20u) {
				if (!allow_nl || (c != '\n' && c != '\r' && c != '\t'))
					return 0;
			} else if (c == 0x7Fu) {
				return 0;
			}
			if (out + 1 < dst_cap)
				dst[out++] = (char)c;
			i++;
		} else if ((c & 0xE0u) == 0xC0u) {
			if (i + 1 >= len || (src[i + 1] & 0xC0u) != 0x80u)
				return 0;
			uint32_t cp = ((uint32_t)(c & 0x1Fu) << 6) | (uint32_t)(src[i + 1] & 0x3Fu);

			if (cp < 0x80u)
				return 0;	/* overlong */
			if (out + 2 < dst_cap) {
				dst[out++] = (char)src[i];
				dst[out++] = (char)src[i + 1];
			}
			i += 2;
		} else if ((c & 0xF0u) == 0xE0u) {
			if (i + 2 >= len || (src[i + 1] & 0xC0u) != 0x80u || (src[i + 2] & 0xC0u) != 0x80u)
				return 0;
			uint32_t cp = ((uint32_t)(c & 0x0Fu) << 12) |
				      ((uint32_t)(src[i + 1] & 0x3Fu) << 6) |
				      (uint32_t)(src[i + 2] & 0x3Fu);

			if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu))
				return 0;
			if (out + 3 < dst_cap) {
				dst[out++] = (char)src[i];
				dst[out++] = (char)src[i + 1];
				dst[out++] = (char)src[i + 2];
			}
			i += 3;
		} else if ((c & 0xF8u) == 0xF0u) {
			if (i + 3 >= len || (src[i + 1] & 0xC0u) != 0x80u ||
			    (src[i + 2] & 0xC0u) != 0x80u || (src[i + 3] & 0xC0u) != 0x80u)
				return 0;
			uint32_t cp = ((uint32_t)(c & 0x07u) << 18) |
				      ((uint32_t)(src[i + 1] & 0x3Fu) << 12) |
				      ((uint32_t)(src[i + 2] & 0x3Fu) << 6) |
				      (uint32_t)(src[i + 3] & 0x3Fu);

			if (cp < 0x10000u || cp > 0x10FFFFu)
				return 0;
			if (out + 4 < dst_cap) {
				dst[out++] = (char)src[i];
				dst[out++] = (char)src[i + 1];
				dst[out++] = (char)src[i + 2];
				dst[out++] = (char)src[i + 3];
			}
			i += 4;
		} else {
			return 0;
		}
	}
	dst[out] = '\0';
	return out > 0;
}

struct pb_cursor {
	const uint8_t *p;
	size_t len;
	size_t off;
};

static int pb_read_varint(struct pb_cursor *c, uint64_t *val)
{
	uint64_t v = 0;
	int shift = 0;

	while (c->off < c->len && shift < 64) {
		uint8_t b = c->p[c->off++];

		if (shift == 63 && (b & 0xFEu) != 0)
			return 0;
		v |= (uint64_t)(b & 0x7Fu) << shift;
		if ((b & 0x80u) == 0) {
			*val = v;
			return 1;
		}
		shift += 7;
	}
	return 0;
}

static int pb_next(struct pb_cursor *c, uint32_t *field, uint32_t *wt,
		   uint64_t *varint, const uint8_t **bytes, size_t *blen, uint32_t *f32)
{
	uint64_t tag = 0;

	if (c->off >= c->len)
		return 0;
	if (!pb_read_varint(c, &tag))
		return -1;
	uint32_t w = (uint32_t)(tag & 0x07u);
	uint32_t f = (uint32_t)(tag >> 3);

	if (f == 0)
		return -1;
	*field = f;
	*wt = w;
	*varint = 0;
	*bytes = NULL;
	*blen = 0;
	*f32 = 0;

	switch (w) {
	case 0:
		return pb_read_varint(c, varint) ? 1 : -1;
	case 1:
		if (c->off + 8 > c->len)
			return -1;
		c->off += 8;
		return 1;
	case 2: {
		uint64_t l = 0;

		if (!pb_read_varint(c, &l) || l > c->len - c->off)
			return -1;
		*bytes = c->p + c->off;
		*blen = (size_t)l;
		c->off += (size_t)l;
		return 1;
	}
	case 5:
		if (c->off + 4 > c->len)
			return -1;
		*f32 = read_le32(c->p + c->off);
		c->off += 4;
		return 1;
	default:
		return -1;
	}
}

static int decode_position_pb(const uint8_t *buf, size_t len, struct mesh_decoded_pkt *out)
{
	struct pb_cursor c = { buf, len, 0 };
	uint32_t f, wt, f32;
	uint64_t vi;
	const uint8_t *b;
	size_t bl;
	int got_lat = 0, got_lon = 0;
	int32_t lat_i = 0, lon_i = 0;
	int r;

	while ((r = pb_next(&c, &f, &wt, &vi, &b, &bl, &f32)) > 0) {
		if (f == 1 && wt == 5) {
			lat_i = (int32_t)f32;
			got_lat = 1;
		} else if (f == 2 && wt == 5) {
			lon_i = (int32_t)f32;
			got_lon = 1;
		} else if (f == 3 && wt == 0) {
			out->alt_m = (int32_t)vi;
		} else if (f == 4 && wt == 5) {
			out->pos_time = f32;
		} else if (f == 15 && wt == 0) {
			out->ground_speed = (uint32_t)vi;
		} else if (f == 19 && wt == 0) {
			out->sats_in_view = (uint32_t)vi;
		} else if (f == 23 && wt == 0) {
			out->precision_bits = (uint32_t)vi;
		}
	}
	if (r < 0 || !got_lat || !got_lon)
		return 0;
	double lat = (double)lat_i * 1e-7;
	double lon = (double)lon_i * 1e-7;

	if (!isfinite(lat) || !isfinite(lon) || fabs(lat) > 90.0 || fabs(lon) > 180.0)
		return 0;
	if (lat_i == 0 && lon_i == 0)
		return 0;
	if (out->alt_m < -1000 || out->alt_m > 60000)
		return 0;
	out->has_pos = 1;
	out->lat = lat;
	out->lon = lon;
	return 1;
}

static int decode_nodeinfo_pb(const uint8_t *buf, size_t len, struct mesh_decoded_pkt *out)
{
	struct pb_cursor c = { buf, len, 0 };
	uint32_t f, wt, f32;
	uint64_t vi;
	const uint8_t *b;
	size_t bl;
	int got_any = 0;
	int r;

	while ((r = pb_next(&c, &f, &wt, &vi, &b, &bl, &f32)) > 0) {
		if (f == 1 && wt == 2 && bl > 0) {
			if (!validate_utf8_text(b, bl, out->user_id, sizeof(out->user_id), 0))
				return 0;
			got_any = 1;
		} else if (f == 2 && wt == 2 && bl > 0) {
			if (!validate_utf8_text(b, bl, out->long_name, sizeof(out->long_name), 0))
				return 0;
			got_any = 1;
		} else if (f == 3 && wt == 2 && bl > 0) {
			if (!validate_utf8_text(b, bl, out->short_name, sizeof(out->short_name), 0))
				return 0;
			got_any = 1;
		} else if (f == 5 && wt == 0) {
			out->hw_model = (uint32_t)vi;
		}
	}
	if (r < 0 || !got_any)
		return 0;
	out->has_nodeinfo = 1;
	return 1;
}

static int decode_dev_metrics_pb(const uint8_t *buf, size_t len, struct mesh_decoded_pkt *out)
{
	struct pb_cursor c = { buf, len, 0 };
	uint32_t f, wt, f32;
	uint64_t vi;
	const uint8_t *b;
	size_t bl;
	int got_any = 0;
	int r;

	while ((r = pb_next(&c, &f, &wt, &vi, &b, &bl, &f32)) > 0) {
		if (f == 1 && wt == 0) {
			if (vi > 200u)
				return 0;
			out->has_battery = 1;
			out->battery_level = (uint32_t)vi;
			got_any = 1;
		} else if (f == 2 && wt == 5) {
			float v = bits_to_f32(f32);

			if (!isfinite(v) || v < 0.0f || v > 30.0f)
				return 0;
			out->has_voltage = 1;
			out->voltage = v;
			got_any = 1;
		} else if (f == 3 && wt == 5) {
			float v = bits_to_f32(f32);

			if (!isfinite(v) || v < 0.0f || v > 100.0f)
				return 0;
			out->has_ch_util = 1;
			out->channel_utilization = v;
			got_any = 1;
		} else if (f == 4 && wt == 5) {
			float v = bits_to_f32(f32);

			if (!isfinite(v) || v < 0.0f || v > 100.0f)
				return 0;
			out->has_air_util = 1;
			out->air_util_tx = v;
			got_any = 1;
		} else if (f == 5 && wt == 0) {
			out->has_uptime = 1;
			out->uptime_seconds = (uint32_t)vi;
			got_any = 1;
		}
	}
	if (r < 0 || !got_any)
		return 0;
	out->has_dev_metrics = 1;
	return 1;
}

static int decode_env_metrics_pb(const uint8_t *buf, size_t len, struct mesh_decoded_pkt *out)
{
	struct pb_cursor c = { buf, len, 0 };
	uint32_t f, wt, f32;
	uint64_t vi;
	const uint8_t *b;
	size_t bl;
	int got_any = 0;
	int r;

	while ((r = pb_next(&c, &f, &wt, &vi, &b, &bl, &f32)) > 0) {
		if (f == 1 && wt == 5) {
			float v = bits_to_f32(f32);

			if (!isfinite(v) || v < -60.0f || v > 120.0f)
				return 0;
			out->has_temp = 1;
			out->temperature = v;
			got_any = 1;
		} else if (f == 2 && wt == 5) {
			float v = bits_to_f32(f32);

			if (!isfinite(v) || v < 0.0f || v > 100.0f)
				return 0;
			out->has_humidity = 1;
			out->relative_humidity = v;
			got_any = 1;
		} else if (f == 3 && wt == 5) {
			float v = bits_to_f32(f32);

			if (!isfinite(v) || v < 200.0f || v > 1200.0f)
				return 0;
			out->has_pressure = 1;
			out->barometric_pressure = v;
			got_any = 1;
		}
	}
	if (r < 0 || !got_any)
		return 0;
	out->has_env_metrics = 1;
	return 1;
}

static int decode_telemetry_pb(const uint8_t *buf, size_t len, struct mesh_decoded_pkt *out)
{
	struct pb_cursor c = { buf, len, 0 };
	uint32_t f, wt, f32;
	uint64_t vi;
	const uint8_t *b;
	size_t bl;
	int r;

	while ((r = pb_next(&c, &f, &wt, &vi, &b, &bl, &f32)) > 0) {
		if (f == 1 && wt == 5) {
			out->tlm_time = f32;
		} else if (f == 2 && wt == 2 && bl > 0) {
			if (!decode_dev_metrics_pb(b, bl, out))
				return 0;
		} else if (f == 3 && wt == 2 && bl > 0) {
			if (!decode_env_metrics_pb(b, bl, out))
				return 0;
		}
	}
	return r == 0 && (out->has_dev_metrics || out->has_env_metrics);
}

int mesh_decode_protobuf(const uint8_t *buf, size_t len, struct mesh_decoded_pkt *out)
{
	if (!buf || !out || len < 2 || len > MESH_MAX_DATA)
		return -1;
	struct pb_cursor c = { buf, len, 0 };
	uint32_t f, wt, f32;
	uint64_t vi;
	const uint8_t *b;
	size_t bl;
	int got_port = 0;
	const uint8_t *pl = NULL;
	size_t pl_len = 0;
	int r;

	while ((r = pb_next(&c, &f, &wt, &vi, &b, &bl, &f32)) > 0) {
		if (f == 1 && wt == 0) {
			if (vi == 0 || vi > 511u)
				return -1;
			out->portnum = (uint32_t)vi;
			got_port = 1;
		} else if (f == 2 && wt == 2) {
			pl = b;
			pl_len = bl;
		} else if (f == 3 && wt == 0) {
			out->want_response = vi != 0;
		} else if (f == 4 && wt == 5) {
			out->dest = f32;
		} else if (f == 5 && wt == 5) {
			out->source = f32;
		} else if (f == 6 && wt == 5) {
			out->request_id = f32;
		} else if (f == 7 && wt == 5) {
			out->reply_id = f32;
		} else if (f > 32) {
			/* Reject implausible unknown high field numbers (strong wrong-key filter). */
			return -1;
		}
	}
	if (r < 0 || !got_port || !pl || pl_len == 0)
		return -1;

	switch (out->portnum) {
	case MESH_PORT_TEXT_MESSAGE:
		if (!validate_utf8_text(pl, pl_len, out->text, sizeof(out->text), 1))
			return -1;
		out->has_text = 1;
		return 0;
	case MESH_PORT_POSITION:
		return decode_position_pb(pl, pl_len, out) ? 0 : -1;
	case MESH_PORT_NODEINFO:
		return decode_nodeinfo_pb(pl, pl_len, out) ? 0 : -1;
	case MESH_PORT_TELEMETRY:
		return decode_telemetry_pb(pl, pl_len, out) ? 0 : -1;
	default:
		/* Reject unknown/unhandled ports to avoid false positives on wrong keys. */
		return -1;
	}
}

int mesh_decrypt_and_decode(const uint8_t *frame, size_t len,
			    const uint8_t *custom_key, int custom_key_len, int has_custom,
			    struct mesh_decoded_pkt *out)
{
	struct mesh_ota_hdr hdr = { 0 };

	if (!out || mesh_parse_ota_hdr(frame, len, &hdr) != 0)
		return -1;
	if (len < MESH_HDR_BYTES + 2 || len > MESH_MAX_PAYLOAD)
		return -1;

	const uint8_t *ct = frame + MESH_HDR_BYTES;
	size_t ct_len = len - MESH_HDR_BYTES;
	uint8_t nonce[16] = { 0 };
	uint8_t pt[MESH_MAX_DATA] = { 0 };

	mesh_build_nonce(hdr.id, hdr.from, nonce);

	/* 1. Try user-supplied custom PSK first (if configured). */
	if (has_custom) {
		memset(out, 0, sizeof(*out));
		out->hdr = hdr;
		mesh_aes_ctr(custom_key, custom_key_len, nonce, ct, pt, ct_len);
		if (mesh_decode_protobuf(pt, ct_len, out) == 0) {
			out->decrypted_with_custom = 1;
			secure_zero(pt, sizeof(pt));
			return 0;
		}
	}

	/* 2. Try default Meshtastic public channel key AQ==. */
	memset(out, 0, sizeof(*out));
	out->hdr = hdr;
	mesh_aes_ctr(MESH_DEFAULT_PSK, 16, nonce, ct, pt, ct_len);
	if (mesh_decode_protobuf(pt, ct_len, out) == 0) {
		out->decrypted_with_custom = 0;
		secure_zero(pt, sizeof(pt));
		return 0;
	}

	secure_zero(pt, sizeof(pt));
	return -1;
}

/* ---- Thread-safe Meshtastic State, Bounded Node/Message Rings & JSON -------------------------- */

struct mesh_node {
	int used;
	uint32_t num;
	char short_name[MESH_MAX_SHORT];
	char long_name[MESH_MAX_NAME];
	uint32_t hw_model;
	int has_pos;
	double lat;
	double lon;
	int32_t alt_m;
	uint32_t precision_bits;
	int has_battery;
	uint32_t battery_pct;
	int has_voltage;
	float voltage_v;
	int has_ch_util;
	float ch_util;
	int has_air_util;
	float air_util_tx;
	int has_uptime;
	uint32_t uptime_s;
	int has_temp;
	float temp_c;
	int has_humidity;
	float humidity_pct;
	int has_pressure;
	float pressure_hpa;
	float rssi_dbm;
	float snr_db;
	int hops_away;
	uint8_t channel_hash;
	enum mesh_preset_id preset;
	uint32_t packets;
	uint64_t last_seen_ns;
};

struct mesh_msg {
	int used;
	uint32_t id;
	uint32_t from;
	uint32_t to;
	uint8_t channel_hash;
	enum mesh_preset_id preset;
	int hops_away;
	int want_ack;
	int via_mqtt;
	float rssi_dbm;
	float snr_db;
	uint64_t t_ns;
	char text[MESH_MAX_TEXT];
};

struct mesh_dedup {
	uint32_t from;
	uint32_t id;
};

struct mesh_state {
	pthread_mutex_t lock;
	enum mesh_preset_id preset;
	elrs_event_fn emit;
	void *emit_ctx;

	int has_custom_psk;
	uint8_t custom_key[32];
	int custom_key_len;

	struct mesh_stats stats;
	struct mesh_node nodes[MESH_MAX_NODES];
	int n_nodes;

	struct mesh_msg msgs[MESH_MAX_MSGS];
	unsigned int msg_head;	/* next write index (monotonic) */

	struct mesh_dedup dedup[MESH_DEDUP_CAP];
	unsigned int dedup_idx;
};

struct mesh_state *mesh_state_new(enum mesh_preset_id preset, elrs_event_fn emit, void *emit_ctx)
{
	struct mesh_state *st = calloc(1, sizeof(*st));

	if (!st)
		return NULL;
	pthread_mutex_init(&st->lock, NULL);
	st->preset = (preset == MESH_PRESET_AUTO || (preset >= 0 && preset < MESH_PRESET_COUNT))
			 ? preset
			 : MESH_PRESET_AUTO;
	st->emit = emit;
	st->emit_ctx = emit_ctx;
	return st;
}

void mesh_state_free(struct mesh_state *st)
{
	if (!st)
		return;
	secure_zero(st->custom_key, sizeof(st->custom_key));
	pthread_mutex_destroy(&st->lock);
	free(st);
}

void mesh_state_clear(struct mesh_state *st)
{
	if (!st)
		return;
	pthread_mutex_lock(&st->lock);
	memset(st->nodes, 0, sizeof(st->nodes));
	st->n_nodes = 0;
	memset(st->msgs, 0, sizeof(st->msgs));
	st->msg_head = 0;
	memset(st->dedup, 0, sizeof(st->dedup));
	st->dedup_idx = 0;
	pthread_mutex_unlock(&st->lock);
}

void mesh_state_set_preset(struct mesh_state *st, enum mesh_preset_id preset)
{
	if (!st || (preset != MESH_PRESET_AUTO && (preset < 0 || preset >= MESH_PRESET_COUNT)))
		return;
	pthread_mutex_lock(&st->lock);
	st->preset = preset;
	pthread_mutex_unlock(&st->lock);
}

enum mesh_preset_id mesh_state_get_preset(const struct mesh_state *st)
{
	if (!st)
		return MESH_PRESET_AUTO;
	struct mesh_state *ms = (struct mesh_state *)st;
	enum mesh_preset_id p;

	pthread_mutex_lock(&ms->lock);
	p = ms->preset;
	pthread_mutex_unlock(&ms->lock);
	return p;
}

int mesh_state_set_psk_b64(struct mesh_state *st, const char *b64, int *key_bits_out)
{
	if (!st || !b64)
		return -1;
	if (b64[0] == '\0') {
		mesh_state_clear_psk(st);
		if (key_bits_out)
			*key_bits_out = 128;
		return 0;
	}
	uint8_t raw[32] = { 0 };
	uint8_t key[32] = { 0 };
	size_t raw_len = 0;
	int klen = 0;

	if (mesh_base64_decode(b64, raw, sizeof(raw), &raw_len) != 0) {
		secure_zero(raw, sizeof(raw));
		return -1;
	}
	if (mesh_expand_psk(raw, raw_len, key, &klen) != 0) {
		secure_zero(raw, sizeof(raw));
		return -1;
	}
	pthread_mutex_lock(&st->lock);
	secure_zero(st->custom_key, sizeof(st->custom_key));
	memcpy(st->custom_key, key, 32);
	st->custom_key_len = klen;
	st->has_custom_psk = 1;
	pthread_mutex_unlock(&st->lock);

	secure_zero(raw, sizeof(raw));
	secure_zero(key, sizeof(key));
	if (key_bits_out)
		*key_bits_out = klen * 8;
	return 0;
}

void mesh_state_clear_psk(struct mesh_state *st)
{
	if (!st)
		return;
	pthread_mutex_lock(&st->lock);
	secure_zero(st->custom_key, sizeof(st->custom_key));
	st->custom_key_len = 0;
	st->has_custom_psk = 0;
	pthread_mutex_unlock(&st->lock);
}

int mesh_state_has_custom_psk(const struct mesh_state *st)
{
	if (!st)
		return 0;
	struct mesh_state *ms = (struct mesh_state *)st;
	int h;

	pthread_mutex_lock(&ms->lock);
	h = ms->has_custom_psk;
	pthread_mutex_unlock(&ms->lock);
	return h;
}

void mesh_state_note_scan(struct mesh_state *st)
{
	if (!st)
		return;
	pthread_mutex_lock(&st->lock);
	st->stats.bursts_scanned++;
	pthread_mutex_unlock(&st->lock);
}

void mesh_state_note_crc_fail(struct mesh_state *st)
{
	if (!st)
		return;
	pthread_mutex_lock(&st->lock);
	st->stats.crc_fail++;
	pthread_mutex_unlock(&st->lock);
}

static struct mesh_node *find_or_alloc_node_locked(struct mesh_state *st, uint32_t num)
{
	int free_idx = -1;
	int oldest_idx = 0;
	uint64_t oldest_ns = UINT64_MAX;

	for (int i = 0; i < MESH_MAX_NODES; i++) {
		if (st->nodes[i].used) {
			if (st->nodes[i].num == num)
				return &st->nodes[i];
			if (st->nodes[i].last_seen_ns < oldest_ns) {
				oldest_ns = st->nodes[i].last_seen_ns;
				oldest_idx = i;
			}
		} else if (free_idx < 0) {
			free_idx = i;
		}
	}
	int idx = free_idx >= 0 ? free_idx : oldest_idx;
	struct mesh_node *n = &st->nodes[idx];

	if (!n->used)
		st->n_nodes++;
	memset(n, 0, sizeof(*n));
	n->used = 1;
	n->num = num;
	return n;
}

static const char *port_name_str(uint32_t portnum)
{
	switch (portnum) {
	case MESH_PORT_TEXT_MESSAGE: return "TEXT_MESSAGE_APP";
	case MESH_PORT_POSITION:     return "POSITION_APP";
	case MESH_PORT_NODEINFO:     return "NODEINFO_APP";
	case MESH_PORT_TELEMETRY:    return "TELEMETRY_APP";
	default:                     return "UNKNOWN";
	}
}

int mesh_state_feed(struct mesh_state *st, const struct mesh_phy_pkt *phy,
		    double freq_hz, float rssi_dbm, uint64_t t_ns)
{
	if (!st || !phy)
		return 0;

	uint8_t custom_key[32] = { 0 };
	int custom_klen = 0, has_custom = 0;

	pthread_mutex_lock(&st->lock);
	st->stats.phy_pkts++;
	has_custom = st->has_custom_psk;
	if (has_custom) {
		memcpy(custom_key, st->custom_key, 32);
		custom_klen = st->custom_key_len;
	}
	pthread_mutex_unlock(&st->lock);

	struct mesh_decoded_pkt dec = { 0 };
	int ok = mesh_decrypt_and_decode(phy->bytes, (size_t)phy->len,
					 has_custom ? custom_key : NULL, custom_klen, has_custom, &dec);
	secure_zero(custom_key, sizeof(custom_key));

	if (ok != 0) {
		pthread_mutex_lock(&st->lock);
		st->stats.decrypt_fail++;
		pthread_mutex_unlock(&st->lock);
		return 0;
	}

	int hops_away = dec.hdr.hop_start >= dec.hdr.hop_limit
			    ? (int)(dec.hdr.hop_start - dec.hdr.hop_limit)
			    : 0;
	char from_name[MESH_MAX_SHORT] = "";
	int is_dup = 0;

	pthread_mutex_lock(&st->lock);
	for (int i = 0; i < MESH_DEDUP_CAP; i++) {
		if (st->dedup[i].from == dec.hdr.from && st->dedup[i].id == dec.hdr.id) {
			is_dup = 1;
			break;
		}
	}
	if (is_dup) {
		pthread_mutex_unlock(&st->lock);
		return 1;
	}
	st->dedup[st->dedup_idx++ % MESH_DEDUP_CAP] = (struct mesh_dedup){
		.from = dec.hdr.from,
		.id = dec.hdr.id,
	};

	st->stats.packets++;
	struct mesh_node *node = find_or_alloc_node_locked(st, dec.hdr.from);

	enum mesh_preset_id concrete_preset =
		(phy->preset >= 0 && phy->preset < MESH_PRESET_COUNT) ? phy->preset : MESH_PRESET_LONG_FAST;

	node->packets++;
	node->last_seen_ns = t_ns;
	node->rssi_dbm = rssi_dbm;
	node->snr_db = phy->snr_db;
	node->hops_away = hops_away;
	node->channel_hash = dec.hdr.channel_hash;
	node->preset = concrete_preset;

	if (dec.has_nodeinfo) {
		st->stats.nodeinfos++;
		if (dec.short_name[0])
			snprintf(node->short_name, sizeof(node->short_name), "%s", dec.short_name);
		if (dec.long_name[0])
			snprintf(node->long_name, sizeof(node->long_name), "%s", dec.long_name);
		if (dec.hw_model)
			node->hw_model = dec.hw_model;
	}
	if (dec.has_pos) {
		st->stats.positions++;
		node->has_pos = 1;
		node->lat = dec.lat;
		node->lon = dec.lon;
		node->alt_m = dec.alt_m;
		node->precision_bits = dec.precision_bits;
	}
	if (dec.has_dev_metrics || dec.has_env_metrics) {
		st->stats.telemetries++;
		if (dec.has_battery) {
			node->has_battery = 1;
			node->battery_pct = dec.battery_level;
		}
		if (dec.has_voltage) {
			node->has_voltage = 1;
			node->voltage_v = dec.voltage;
		}
		if (dec.has_ch_util) {
			node->has_ch_util = 1;
			node->ch_util = dec.channel_utilization;
		}
		if (dec.has_air_util) {
			node->has_air_util = 1;
			node->air_util_tx = dec.air_util_tx;
		}
		if (dec.has_uptime) {
			node->has_uptime = 1;
			node->uptime_s = dec.uptime_seconds;
		}
		if (dec.has_temp) {
			node->has_temp = 1;
			node->temp_c = dec.temperature;
		}
		if (dec.has_humidity) {
			node->has_humidity = 1;
			node->humidity_pct = dec.relative_humidity;
		}
		if (dec.has_pressure) {
			node->has_pressure = 1;
			node->pressure_hpa = dec.barometric_pressure;
		}
	}
	if (node->short_name[0])
		snprintf(from_name, sizeof(from_name), "%s", node->short_name);

	if (dec.has_text && !is_dup) {
		st->stats.text_msgs++;
		struct mesh_msg *m = &st->msgs[st->msg_head++ % MESH_MAX_MSGS];

		memset(m, 0, sizeof(*m));
		m->used = 1;
		m->id = dec.hdr.id;
		m->from = dec.hdr.from;
		m->to = dec.hdr.to;
		m->channel_hash = dec.hdr.channel_hash;
		m->preset = concrete_preset;
		m->hops_away = hops_away;
		m->want_ack = dec.hdr.want_ack;
		m->via_mqtt = dec.hdr.via_mqtt;
		m->rssi_dbm = rssi_dbm;
		m->snr_db = phy->snr_db;
		m->t_ns = t_ns;
		snprintf(m->text, sizeof(m->text), "%s", dec.text);
	}
	pthread_mutex_unlock(&st->lock);

	/* Emit SSE JSON event (never includes PSK). */
	if (st->emit && !is_dup) {
		char ev[1536];
		struct elrs_sb sb;

		elrs_sb_init(&sb, ev, sizeof(ev));
		elrs_sb_printf(&sb,
			       "{\"event\":\"meshtastic\",\"t_ns\":%llu,\"preset\":\"%s\","
			       "\"freq_hz\":%.0f,\"sf\":%d,\"cr\":\"4/%d\","
			       "\"id\":%u,\"from\":\"!%08x\",\"to\":\"!%08x\","
			       "\"channel_hash\":%u,\"hops_away\":%d,\"hop_limit\":%u,\"hop_start\":%u,"
			       "\"want_ack\":%s,\"via_mqtt\":%s,"
			       "\"rssi_dbm\":%.1f,\"snr_db\":%.1f,\"portnum\":%u,\"port_name\":\"%s\"",
			       (unsigned long long)t_ns, mesh_preset_name(concrete_preset),
			       mesh_fin(freq_hz), phy->sf, 4 + phy->cr,
			       dec.hdr.id, dec.hdr.from, dec.hdr.to,
			       (unsigned)dec.hdr.channel_hash, hops_away,
			       (unsigned)dec.hdr.hop_limit, (unsigned)dec.hdr.hop_start,
			       dec.hdr.want_ack ? "true" : "false",
			       dec.hdr.via_mqtt ? "true" : "false",
			       mesh_fin((double)rssi_dbm), mesh_fin((double)phy->snr_db),
			       dec.portnum, port_name_str(dec.portnum));
		if (from_name[0]) {
			elrs_sb_puts(&sb, ",\"from_name\":");
			elrs_sb_put_json_str(&sb, from_name);
		}
		if (dec.has_text) {
			elrs_sb_puts(&sb, ",\"text\":");
			elrs_sb_put_json_str(&sb, dec.text);
		}
		if (dec.has_pos) {
			elrs_sb_printf(&sb,
				       ",\"position\":{\"lat\":%.7f,\"lon\":%.7f,\"alt_m\":%d,"
				       "\"precision_bits\":%u,\"time\":%u,\"sats\":%u}",
				       mesh_fin(dec.lat), mesh_fin(dec.lon), (int)dec.alt_m,
				       dec.precision_bits, dec.pos_time, dec.sats_in_view);
		}
		if (dec.has_nodeinfo) {
			elrs_sb_puts(&sb, ",\"nodeinfo\":{\"short_name\":");
			elrs_sb_put_json_str(&sb, dec.short_name);
			elrs_sb_puts(&sb, ",\"long_name\":");
			elrs_sb_put_json_str(&sb, dec.long_name);
			elrs_sb_printf(&sb, ",\"hw_model\":%u}", dec.hw_model);
		}
		if (dec.has_dev_metrics || dec.has_env_metrics) {
			int first = 1;

			elrs_sb_puts(&sb, ",\"telemetry\":{");
			if (dec.has_battery) {
				elrs_sb_printf(&sb, "%s\"battery_pct\":%u", first ? "" : ",", dec.battery_level);
				first = 0;
			}
			if (dec.has_voltage) {
				elrs_sb_printf(&sb, "%s\"voltage_v\":%.2f", first ? "" : ",", mesh_fin((double)dec.voltage));
				first = 0;
			}
			if (dec.has_ch_util) {
				elrs_sb_printf(&sb, "%s\"ch_util\":%.2f", first ? "" : ",", mesh_fin((double)dec.channel_utilization));
				first = 0;
			}
			if (dec.has_air_util) {
				elrs_sb_printf(&sb, "%s\"air_util_tx\":%.2f", first ? "" : ",", mesh_fin((double)dec.air_util_tx));
				first = 0;
			}
			if (dec.has_uptime) {
				elrs_sb_printf(&sb, "%s\"uptime_s\":%u", first ? "" : ",", dec.uptime_seconds);
				first = 0;
			}
			if (dec.has_temp) {
				elrs_sb_printf(&sb, "%s\"temp_c\":%.2f", first ? "" : ",", mesh_fin((double)dec.temperature));
				first = 0;
			}
			if (dec.has_humidity) {
				elrs_sb_printf(&sb, "%s\"humidity_pct\":%.1f", first ? "" : ",", mesh_fin((double)dec.relative_humidity));
				first = 0;
			}
			if (dec.has_pressure) {
				elrs_sb_printf(&sb, "%s\"pressure_hpa\":%.1f", first ? "" : ",", mesh_fin((double)dec.barometric_pressure));
			}
			elrs_sb_puts(&sb, "}");
		}
		elrs_sb_puts(&sb, "}");
		if (!sb.truncated)
			st->emit(st->emit_ctx, ev, sb.len);
	}
	return 1;
}

void mesh_state_stats(const struct mesh_state *st, struct mesh_stats *out,
		      int *active_nodes, int *active_msgs)
{
	if (!st)
		return;
	struct mesh_state *ms = (struct mesh_state *)st;

	pthread_mutex_lock(&ms->lock);
	if (out)
		*out = ms->stats;
	if (active_nodes)
		*active_nodes = ms->n_nodes;
	if (active_msgs)
		*active_msgs = (int)(ms->msg_head < MESH_MAX_MSGS ? ms->msg_head : MESH_MAX_MSGS);
	pthread_mutex_unlock(&ms->lock);
}

static const char *lookup_short_name_locked(const struct mesh_state *st, uint32_t num)
{
	for (int i = 0; i < MESH_MAX_NODES; i++) {
		if (st->nodes[i].used && st->nodes[i].num == num && st->nodes[i].short_name[0])
			return st->nodes[i].short_name;
	}
	return "";
}

size_t mesh_state_json(const struct mesh_state *st, const char *mode_str, char *buf, size_t cap)
{
	struct elrs_sb sb;

	elrs_sb_init(&sb, buf, cap);
	if (!st || cap < 256) {
		elrs_sb_puts(&sb, "{\"mode\":\"elrs\",\"preset\":\"AUTO\",\"nodes\":[],\"messages\":[],\"truncated\":false}\n");
		return sb.len;
	}
	struct mesh_state *ms = (struct mesh_state *)st;
	int truncated = 0;

	pthread_mutex_lock(&ms->lock);
	elrs_sb_puts(&sb, "{\"mode\":");
	elrs_sb_put_json_str(&sb, mode_str ? mode_str : "elrs");
	if (ms->preset == MESH_PRESET_AUTO) {
		elrs_sb_printf(&sb,
			       ",\"preset\":\"AUTO\",\"sf\":0,\"bw_khz\":0.00,\"cr\":\"auto\",");
	} else {
		const struct mesh_preset_spec *sp = mesh_preset_get(ms->preset);

		elrs_sb_printf(&sb,
			       ",\"preset\":\"%s\",\"sf\":%d,\"bw_khz\":%.2f,\"cr\":\"4/%d\",",
			       sp->name, sp->sf, sp->bw_hz / 1e3, 4 + sp->cr);
	}
	elrs_sb_printf(&sb,
		       "\"psk_custom\":%s,"
		       "\"stats\":{\"bursts_scanned\":%llu,\"phy_pkts\":%llu,\"crc_fail\":%llu,"
		       "\"decrypt_fail\":%llu,\"packets\":%llu,\"text_msgs\":%llu,"
		       "\"positions\":%llu,\"nodeinfos\":%llu,\"telemetries\":%llu},"
		       "\"nodes\":[",
		       ms->has_custom_psk ? "true" : "false",
		       (unsigned long long)ms->stats.bursts_scanned,
		       (unsigned long long)ms->stats.phy_pkts,
		       (unsigned long long)ms->stats.crc_fail,
		       (unsigned long long)ms->stats.decrypt_fail,
		       (unsigned long long)ms->stats.packets,
		       (unsigned long long)ms->stats.text_msgs,
		       (unsigned long long)ms->stats.positions,
		       (unsigned long long)ms->stats.nodeinfos,
		       (unsigned long long)ms->stats.telemetries);

	/* Reserve room for closing nodes/messages/truncated trailer so JSON is always valid. */
	const size_t reserve = 160;
	int first_node = 1;

	for (int i = 0; i < MESH_MAX_NODES; i++) {
		const struct mesh_node *n = &ms->nodes[i];

		if (!n->used)
			continue;
		size_t mark = sb.len;

		elrs_sb_printf(&sb, "%s{\"node_id\":\"!%08x\",\"num\":%u,\"short_name\":",
			       first_node ? "" : ",", n->num, n->num);
		elrs_sb_put_json_str(&sb, n->short_name);
		elrs_sb_puts(&sb, ",\"long_name\":");
		elrs_sb_put_json_str(&sb, n->long_name);
		elrs_sb_printf(&sb, ",\"hw_model\":%u", n->hw_model);
		if (n->has_pos)
			elrs_sb_printf(&sb, ",\"lat\":%.7f,\"lon\":%.7f,\"alt_m\":%d,\"precision_bits\":%u",
				       mesh_fin(n->lat), mesh_fin(n->lon), (int)n->alt_m, n->precision_bits);
		if (n->has_battery)
			elrs_sb_printf(&sb, ",\"battery_pct\":%u", n->battery_pct);
		if (n->has_voltage)
			elrs_sb_printf(&sb, ",\"voltage_v\":%.2f", mesh_fin((double)n->voltage_v));
		if (n->has_ch_util)
			elrs_sb_printf(&sb, ",\"ch_util\":%.2f", mesh_fin((double)n->ch_util));
		if (n->has_air_util)
			elrs_sb_printf(&sb, ",\"air_util_tx\":%.2f", mesh_fin((double)n->air_util_tx));
		if (n->has_uptime)
			elrs_sb_printf(&sb, ",\"uptime_s\":%u", n->uptime_s);
		if (n->has_temp)
			elrs_sb_printf(&sb, ",\"temp_c\":%.2f", mesh_fin((double)n->temp_c));
		if (n->has_humidity)
			elrs_sb_printf(&sb, ",\"humidity_pct\":%.1f", mesh_fin((double)n->humidity_pct));
		if (n->has_pressure)
			elrs_sb_printf(&sb, ",\"pressure_hpa\":%.1f", mesh_fin((double)n->pressure_hpa));
		elrs_sb_printf(&sb,
			       ",\"rssi_dbm\":%.1f,\"snr_db\":%.1f,\"hops_away\":%d,"
			       "\"channel_hash\":%u,\"preset\":\"%s\",\"packets\":%u,\"last_seen_ns\":%llu}",
			       mesh_fin((double)n->rssi_dbm), mesh_fin((double)n->snr_db), n->hops_away,
			       (unsigned)n->channel_hash, mesh_preset_name(n->preset), n->packets,
			       (unsigned long long)n->last_seen_ns);

		if (sb.truncated || sb.len + reserve >= sb.cap) {
			sb.len = mark;
			sb.buf[sb.len] = '\0';
			sb.truncated = 0;
			truncated = 1;
			break;
		}
		first_node = 0;
	}

	elrs_sb_puts(&sb, "],\"messages\":[");
	unsigned int total_msgs = ms->msg_head < MESH_MAX_MSGS ? ms->msg_head : MESH_MAX_MSGS;
	unsigned int start_idx = ms->msg_head > MESH_MAX_MSGS ? (ms->msg_head - MESH_MAX_MSGS) : 0;
	int first_msg = 1;

	for (unsigned int k = 0; k < total_msgs; k++) {
		const struct mesh_msg *m = &ms->msgs[(start_idx + k) % MESH_MAX_MSGS];

		if (!m->used)
			continue;
		size_t mark = sb.len;
		const char *sname = lookup_short_name_locked(ms, m->from);

		elrs_sb_printf(&sb, "%s{\"id\":%u,\"from\":\"!%08x\",\"from_name\":",
			       first_msg ? "" : ",", m->id, m->from);
		elrs_sb_put_json_str(&sb, sname);
		elrs_sb_printf(&sb,
			       ",\"to\":\"!%08x\",\"channel_hash\":%u,\"preset\":\"%s\",\"hops_away\":%d,"
			       "\"want_ack\":%s,\"via_mqtt\":%s,"
			       "\"rssi_dbm\":%.1f,\"snr_db\":%.1f,\"t_ns\":%llu,\"text\":",
			       m->to, (unsigned)m->channel_hash, mesh_preset_name(m->preset), m->hops_away,
			       m->want_ack ? "true" : "false",
			       m->via_mqtt ? "true" : "false",
			       mesh_fin((double)m->rssi_dbm), mesh_fin((double)m->snr_db),
			       (unsigned long long)m->t_ns);
		elrs_sb_put_json_str(&sb, m->text);
		elrs_sb_puts(&sb, "}");

		if (sb.truncated || sb.len + 48 >= sb.cap) {
			sb.len = mark;
			sb.buf[sb.len] = '\0';
			sb.truncated = 0;
			truncated = 1;
			break;
		}
		first_msg = 0;
	}
	pthread_mutex_unlock(&ms->lock);

	elrs_sb_printf(&sb, "],\"truncated\":%s}\n", truncated ? "true" : "false");
	return sb.len;
}
