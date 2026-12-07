// SPDX-License-Identifier: MIT
/*
 * Pure-C11 zero-dependency Baseline JPEG encoder (ITU-T T.81 Annex K)
 * supporting YUV420 color and Y8 monochrome frames.
 * Zero libjpeg dependency; bounded stack usage (< 2 KiB).
 */
#include "fpv.h"

#include <math.h>
#include <pthread.h>
#include <string.h>

static const uint8_t k_zigzag[64] = {
	 0,  1,  5,  6, 14, 15, 27, 28,
	 2,  4,  7, 13, 16, 26, 29, 42,
	 3,  8, 12, 17, 25, 30, 41, 43,
	 9, 11, 18, 24, 31, 40, 44, 53,
	10, 19, 23, 32, 39, 45, 52, 54,
	20, 22, 33, 38, 46, 51, 55, 60,
	21, 34, 37, 47, 50, 56, 59, 61,
	35, 36, 48, 49, 57, 58, 62, 63,
};

static const uint8_t k_std_luma_q[64] = {
	16, 11, 10, 16,  24,  40,  51,  61,
	12, 12, 14, 19,  26,  58,  60,  55,
	14, 13, 16, 24,  40,  57,  69,  56,
	14, 17, 22, 29,  51,  87,  80,  62,
	18, 22, 37, 56,  68, 109, 103,  77,
	24, 35, 55, 64,  81, 104, 113,  92,
	49, 64, 78, 87, 103, 121, 120, 101,
	72, 92, 95, 98, 112, 100, 103,  99,
};

static const uint8_t k_std_chroma_q[64] = {
	17, 18, 24, 47, 99, 99, 99, 99,
	18, 21, 26, 66, 99, 99, 99, 99,
	24, 26, 56, 99, 99, 99, 99, 99,
	47, 66, 99, 99, 99, 99, 99, 99,
	99, 99, 99, 99, 99, 99, 99, 99,
	99, 99, 99, 99, 99, 99, 99, 99,
	99, 99, 99, 99, 99, 99, 99, 99,
	99, 99, 99, 99, 99, 99, 99, 99,
};

/* Annex K.3 standard Huffman tables */
static const uint8_t k_dc_luma_bits[16] = { 0,1,5,1,1,1,1,1,1,0,0,0,0,0,0,0 };
static const uint8_t k_dc_luma_val[12]  = { 0,1,2,3,4,5,6,7,8,9,10,11 };

static const uint8_t k_dc_chroma_bits[16] = { 0,3,1,1,1,1,1,1,1,1,1,0,0,0,0,0 };
static const uint8_t k_dc_chroma_val[12]  = { 0,1,2,3,4,5,6,7,8,9,10,11 };

static const uint8_t k_ac_luma_bits[16] = { 0,2,1,3,3,2,4,3,5,5,4,4,0,0,1,125 };
static const uint8_t k_ac_luma_val[162] = {
	0x01,0x02,0x03,0x00,0x04,0x11,0x05,0x12,0x21,0x31,0x41,0x06,0x13,0x51,0x61,0x07,
	0x22,0x71,0x14,0x32,0x81,0x91,0xa1,0x08,0x23,0x42,0xb1,0xc1,0x15,0x52,0xd1,0xf0,
	0x24,0x33,0x62,0x72,0x82,0x09,0x0a,0x16,0x17,0x18,0x19,0x1a,0x25,0x26,0x27,0x28,
	0x29,0x2a,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x43,0x44,0x45,0x46,0x47,0x48,0x49,
	0x4a,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x63,0x64,0x65,0x66,0x67,0x68,0x69,
	0x6a,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x83,0x84,0x85,0x86,0x87,0x88,0x89,
	0x8a,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,
	0xa8,0xa9,0xaa,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xc2,0xc3,0xc4,0xc5,
	0xc6,0xc7,0xc8,0xc9,0xca,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,0xe1,0xe2,
	0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,
	0xf9,0xfa,
};

static const uint8_t k_ac_chroma_bits[16] = { 0,2,1,2,4,4,3,4,7,5,4,4,0,1,2,119 };
static const uint8_t k_ac_chroma_val[162] = {
	0x00,0x01,0x02,0x03,0x11,0x04,0x05,0x21,0x31,0x06,0x12,0x41,0x51,0x07,0x61,0x71,
	0x13,0x22,0x32,0x81,0x08,0x14,0x42,0x91,0xa1,0xb1,0xc1,0x09,0x23,0x33,0x52,0xf0,
	0x15,0x62,0x72,0xd1,0x0a,0x16,0x24,0x34,0xe1,0x25,0xf1,0x17,0x18,0x19,0x1a,0x26,
	0x27,0x28,0x29,0x2a,0x35,0x36,0x37,0x38,0x39,0x3a,0x43,0x44,0x45,0x46,0x47,0x48,
	0x49,0x4a,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x63,0x64,0x65,0x66,0x67,0x68,
	0x69,0x6a,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x82,0x83,0x84,0x85,0x86,0x87,
	0x88,0x89,0x8a,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0xa2,0xa3,0xa4,0xa5,
	0xa6,0xa7,0xa8,0xa9,0xaa,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xc2,0xc3,
	0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,
	0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,
	0xf9,0xfa,
};

struct huff_lut {
	uint16_t code[256];
	uint8_t size[256];
};

static pthread_once_t g_huff_once = PTHREAD_ONCE_INIT;
static struct huff_lut g_dc_luma, g_dc_chroma, g_ac_luma, g_ac_chroma;

static void build_huff_lut(struct huff_lut *lut, const uint8_t bits[16], const uint8_t *vals)
{
	memset(lut, 0, sizeof(*lut));
	uint16_t code = 0;
	int k = 0;

	for (int len = 1; len <= 16; len++) {
		for (int i = 0; i < bits[len - 1]; i++) {
			uint8_t sym = vals[k++];

			lut->code[sym] = code;
			lut->size[sym] = (uint8_t)len;
			code++;
		}
		code <<= 1;
	}
}

static void init_huff_luts(void)
{
	build_huff_lut(&g_dc_luma, k_dc_luma_bits, k_dc_luma_val);
	build_huff_lut(&g_dc_chroma, k_dc_chroma_bits, k_dc_chroma_val);
	build_huff_lut(&g_ac_luma, k_ac_luma_bits, k_ac_luma_val);
	build_huff_lut(&g_ac_chroma, k_ac_chroma_bits, k_ac_chroma_val);
}

static void ensure_huff_luts(void)
{
	pthread_once(&g_huff_once, init_huff_luts);
}

struct jwriter {
	uint8_t *buf;
	size_t cap;
	size_t len;
	int overflow;
	uint32_t bitbuf;
	int bitcnt;
};

static inline void jw_byte(struct jwriter *w, uint8_t b)
{
	if (w->len < w->cap)
		w->buf[w->len++] = b;
	else
		w->overflow = 1;
}

static inline void jw_bytes(struct jwriter *w, const uint8_t *p, size_t n)
{
	if (w->len + n <= w->cap) {
		memcpy(w->buf + w->len, p, n);
		w->len += n;
	} else {
		w->overflow = 1;
	}
}

static inline void jw_u16(struct jwriter *w, uint16_t v)
{
	jw_byte(w, (uint8_t)(v >> 8));
	jw_byte(w, (uint8_t)(v & 0xff));
}

static inline void jw_put_bits(struct jwriter *w, uint32_t bits, int nbits)
{
	w->bitbuf = (w->bitbuf << nbits) | (bits & ((1u << nbits) - 1u));
	w->bitcnt += nbits;
	while (w->bitcnt >= 8) {
		w->bitcnt -= 8;
		uint8_t b = (uint8_t)((w->bitbuf >> w->bitcnt) & 0xffu);

		jw_byte(w, b);
		if (b == 0xffu)
			jw_byte(w, 0x00u);
	}
}

static void jw_flush_bits(struct jwriter *w)
{
	if (w->bitcnt > 0)
		jw_put_bits(w, 0x7fu, 8 - w->bitcnt);
}

/* Fast AAN 8x8 forward DCT (in-place on 64 floats, already level-shifted by -128). */
static void fdct_8x8(float d[64])
{
	/* Rows */
	for (int i = 0; i < 64; i += 8) {
		float t0 = d[i + 0] + d[i + 7], t7 = d[i + 0] - d[i + 7];
		float t1 = d[i + 1] + d[i + 6], t6 = d[i + 1] - d[i + 6];
		float t2 = d[i + 2] + d[i + 5], t5 = d[i + 2] - d[i + 5];
		float t3 = d[i + 3] + d[i + 4], t4 = d[i + 3] - d[i + 4];

		float t10 = t0 + t3, t13 = t0 - t3;
		float t11 = t1 + t2, t12 = t1 - t2;

		d[i + 0] = t10 + t11;
		d[i + 4] = t10 - t11;
		float z1 = (t12 + t13) * 0.707106781f;

		d[i + 2] = t13 + z1;
		d[i + 6] = t13 - z1;

		t10 = t4 + t5;
		t11 = t5 + t6;
		t12 = t6 + t7;
		float z5 = (t10 - t12) * 0.382683433f;
		float z2 = 0.541196100f * t10 + z5;
		float z4 = 1.306562965f * t12 + z5;
		float z3 = t11 * 0.707106781f;
		float z11 = t7 + z3, z13 = t7 - z3;

		d[i + 5] = z13 + z2;
		d[i + 3] = z13 - z2;
		d[i + 1] = z11 + z4;
		d[i + 7] = z11 - z4;
	}
	/* Columns */
	for (int i = 0; i < 8; i++) {
		float t0 = d[i + 0] + d[i + 56], t7 = d[i + 0] - d[i + 56];
		float t1 = d[i + 8] + d[i + 48], t6 = d[i + 8] - d[i + 48];
		float t2 = d[i + 16] + d[i + 40], t5 = d[i + 16] - d[i + 40];
		float t3 = d[i + 24] + d[i + 32], t4 = d[i + 24] - d[i + 32];

		float t10 = t0 + t3, t13 = t0 - t3;
		float t11 = t1 + t2, t12 = t1 - t2;

		d[i + 0] = t10 + t11;
		d[i + 32] = t10 - t11;
		float z1 = (t12 + t13) * 0.707106781f;

		d[i + 16] = t13 + z1;
		d[i + 48] = t13 - z1;

		t10 = t4 + t5;
		t11 = t5 + t6;
		t12 = t6 + t7;
		float z5 = (t10 - t12) * 0.382683433f;
		float z2 = 0.541196100f * t10 + z5;
		float z4 = 1.306562965f * t12 + z5;
		float z3 = t11 * 0.707106781f;
		float z11 = t7 + z3, z13 = t7 - z3;

		d[i + 40] = z13 + z2;
		d[i + 24] = z13 - z2;
		d[i + 8] = z11 + z4;
		d[i + 56] = z11 - z4;
	}
}

static void init_quant_tables(int quality, uint8_t q_luma[64], uint8_t q_chroma[64],
			      float f_luma[64], float f_chroma[64])
{
	static const float aan_scale[8] = {
		1.0f, 1.387039845f, 1.306562965f, 1.175875602f,
		1.0f, 0.785694958f, 0.541196100f, 0.275899379f,
	};
	if (quality < 10)
		quality = 10;
	if (quality > 98)
		quality = 98;
	int scale = (quality < 50) ? (5000 / quality) : (200 - quality * 2);

	for (int i = 0; i < 64; i++) {
		int ql = ((int)k_std_luma_q[i] * scale + 50) / 100;
		int qc = ((int)k_std_chroma_q[i] * scale + 50) / 100;

		if (ql < 1) ql = 1;
		if (ql > 255) ql = 255;
		if (qc < 1) qc = 1;
		if (qc > 255) qc = 255;
		q_luma[k_zigzag[i]] = (uint8_t)ql;
		q_chroma[k_zigzag[i]] = (uint8_t)qc;

		int r = i >> 3;
		int c = i & 7;
		float s = 8.0f * aan_scale[r] * aan_scale[c];

		f_luma[i] = 1.0f / (s * (float)ql);
		f_chroma[i] = 1.0f / (s * (float)qc);
	}
}

static inline int bit_category(int val)
{
	int v = val < 0 ? -val : val;
	int n = 0;

	while (v > 0) {
		v >>= 1;
		n++;
	}
	return n;
}

static int encode_block(struct jwriter *w, float block[64], const float fquant[64],
			const struct huff_lut *dc_lut, const struct huff_lut *ac_lut,
			int prev_dc)
{
	fdct_8x8(block);
	int16_t zz[64];

	for (int i = 0; i < 64; i++) {
		float v = block[i] * fquant[i];
		int qv = 0;

		if (isfinite(v)) {
			if (v > 1023.0f)
				qv = 1023;
			else if (v < -1023.0f)
				qv = -1023;
			else
				qv = (v >= 0.0f) ? (int)(v + 0.5f) : (int)(v - 0.5f);
		}
		zz[k_zigzag[i]] = (int16_t)qv;
	}

	int dc = zz[0];
	int diff = dc - prev_dc;
	int cat = bit_category(diff);

	if (cat > 11) {
		cat = 11;
		diff = (diff < 0) ? -2047 : 2047;
		dc = prev_dc + diff;
	}
	jw_put_bits(w, dc_lut->code[cat], dc_lut->size[cat]);
	if (cat > 0) {
		uint32_t bits = (uint32_t)(diff < 0 ? (diff + ((1 << cat) - 1)) : diff);

		jw_put_bits(w, bits, cat);
	}

	int last_nz = 63;

	while (last_nz > 0 && zz[last_nz] == 0)
		last_nz--;
	if (last_nz == 0) {
		jw_put_bits(w, ac_lut->code[0x00], ac_lut->size[0x00]);
		return dc;
	}

	int i = 1;

	while (i <= last_nz) {
		int zeros = 0;

		while (i <= last_nz && zz[i] == 0) {
			zeros++;
			i++;
		}
		while (zeros >= 16) {
			jw_put_bits(w, ac_lut->code[0xf0], ac_lut->size[0xf0]);
			zeros -= 16;
		}
		int v = zz[i++];
		int c = bit_category(v);

		if (c > 10) {
			c = 10;
			v = (v < 0) ? -1023 : 1023;
		}
		uint8_t sym = (uint8_t)((zeros << 4) | c);

		jw_put_bits(w, ac_lut->code[sym], ac_lut->size[sym]);
		uint32_t bits = (uint32_t)(v < 0 ? (v + ((1 << c) - 1)) : v);

		jw_put_bits(w, bits, c);
	}
	if (last_nz < 63)
		jw_put_bits(w, ac_lut->code[0x00], ac_lut->size[0x00]);
	return dc;
}

static void write_dqt(struct jwriter *w, uint8_t id, const uint8_t q[64])
{
	jw_u16(w, 0xffdb);
	jw_u16(w, 67);
	jw_byte(w, id);
	jw_bytes(w, q, 64);
}

static void write_dht(struct jwriter *w, uint8_t tc_th, const uint8_t bits[16],
		      const uint8_t *vals, size_t nvals)
{
	jw_u16(w, 0xffc4);
	jw_u16(w, (uint16_t)(19 + nvals));
	jw_byte(w, tc_th);
	jw_bytes(w, bits, 16);
	jw_bytes(w, vals, nvals);
}

static void load_block_8x8(const uint8_t *plane, int stride, int h, int bx, int by, float dst[64])
{
	for (int r = 0; r < 8; r++) {
		int ry = by + r;

		if (ry >= h)
			ry = h - 1;
		const uint8_t *row = plane + ry * stride;

		for (int c = 0; c < 8; c++) {
			int rx = bx + c;

			if (rx >= stride)
				rx = stride - 1;
			dst[r * 8 + c] = (float)row[rx] - 128.0f;
		}
	}
}

size_t fpv_jpeg_encode(const uint8_t *y, const uint8_t *u, const uint8_t *v,
		       int width, int height, int color, int quality,
		       uint8_t *out, size_t out_cap)
{
	if (!y || !out || out_cap < 1024 || width <= 0 || height <= 0)
		return 0;
	if (color && (!u || !v))
		color = 0;
	ensure_huff_luts();

	uint8_t q_luma[64], q_chroma[64];
	float f_luma[64], f_chroma[64];

	init_quant_tables(quality, q_luma, q_chroma, f_luma, f_chroma);

	struct jwriter w;

	memset(&w, 0, sizeof(w));
	w.buf = out;
	w.cap = out_cap;

	/* SOI + APP0 (JFIF 1.01) */
	jw_u16(&w, 0xffd8);
	jw_u16(&w, 0xffe0);
	jw_u16(&w, 16);
	jw_bytes(&w, (const uint8_t *)"JFIF\0", 5);
	jw_byte(&w, 1);
	jw_byte(&w, 1);
	jw_byte(&w, 0);
	jw_u16(&w, 1);
	jw_u16(&w, 1);
	jw_byte(&w, 0);
	jw_byte(&w, 0);

	/* DQT */
	write_dqt(&w, 0, q_luma);
	if (color)
		write_dqt(&w, 1, q_chroma);

	/* SOF0 */
	jw_u16(&w, 0xffc0);
	jw_u16(&w, (uint16_t)(8 + (color ? 9 : 3)));
	jw_byte(&w, 8);
	jw_u16(&w, (uint16_t)height);
	jw_u16(&w, (uint16_t)width);
	jw_byte(&w, color ? 3 : 1);
	if (color) {
		jw_byte(&w, 1); jw_byte(&w, 0x22); jw_byte(&w, 0);
		jw_byte(&w, 2); jw_byte(&w, 0x11); jw_byte(&w, 1);
		jw_byte(&w, 3); jw_byte(&w, 0x11); jw_byte(&w, 1);
	} else {
		jw_byte(&w, 1); jw_byte(&w, 0x11); jw_byte(&w, 0);
	}

	/* DHT */
	write_dht(&w, 0x00, k_dc_luma_bits, k_dc_luma_val, sizeof(k_dc_luma_val));
	write_dht(&w, 0x10, k_ac_luma_bits, k_ac_luma_val, sizeof(k_ac_luma_val));
	if (color) {
		write_dht(&w, 0x01, k_dc_chroma_bits, k_dc_chroma_val, sizeof(k_dc_chroma_val));
		write_dht(&w, 0x11, k_ac_chroma_bits, k_ac_chroma_val, sizeof(k_ac_chroma_val));
	}

	/* SOS */
	jw_u16(&w, 0xffda);
	jw_u16(&w, (uint16_t)(6 + (color ? 6 : 2)));
	jw_byte(&w, color ? 3 : 1);
	if (color) {
		jw_byte(&w, 1); jw_byte(&w, 0x00);
		jw_byte(&w, 2); jw_byte(&w, 0x11);
		jw_byte(&w, 3); jw_byte(&w, 0x11);
	} else {
		jw_byte(&w, 1); jw_byte(&w, 0x00);
	}
	jw_byte(&w, 0);
	jw_byte(&w, 63);
	jw_byte(&w, 0);

	float blk[64];
	int dc_y = 0, dc_u = 0, dc_v = 0;

	if (color) {
		int cw = width / 2;
		int ch = height / 2;

		for (int my = 0; my < height; my += 16) {
			for (int mx = 0; mx < width; mx += 16) {
				load_block_8x8(y, width, height, mx,     my,     blk);
				dc_y = encode_block(&w, blk, f_luma, &g_dc_luma, &g_ac_luma, dc_y);
				load_block_8x8(y, width, height, mx + 8, my,     blk);
				dc_y = encode_block(&w, blk, f_luma, &g_dc_luma, &g_ac_luma, dc_y);
				load_block_8x8(y, width, height, mx,     my + 8, blk);
				dc_y = encode_block(&w, blk, f_luma, &g_dc_luma, &g_ac_luma, dc_y);
				load_block_8x8(y, width, height, mx + 8, my + 8, blk);
				dc_y = encode_block(&w, blk, f_luma, &g_dc_luma, &g_ac_luma, dc_y);

				load_block_8x8(u, cw, ch, mx / 2, my / 2, blk);
				dc_u = encode_block(&w, blk, f_chroma, &g_dc_chroma, &g_ac_chroma, dc_u);
				load_block_8x8(v, cw, ch, mx / 2, my / 2, blk);
				dc_v = encode_block(&w, blk, f_chroma, &g_dc_chroma, &g_ac_chroma, dc_v);
				if (w.overflow)
					return 0;
			}
		}
	} else {
		for (int my = 0; my < height; my += 8) {
			for (int mx = 0; mx < width; mx += 8) {
				load_block_8x8(y, width, height, mx, my, blk);
				dc_y = encode_block(&w, blk, f_luma, &g_dc_luma, &g_ac_luma, dc_y);
				if (w.overflow)
					return 0;
			}
		}
	}

	jw_flush_bits(&w);
	jw_u16(&w, 0xffd9);
	return w.overflow ? 0 : w.len;
}
