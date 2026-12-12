/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Host unit tests for kernel/w1700k_sdr/soapy_frame.h:
 *  - 24-byte big-endian StreamDatagramHeader wire bytes & timestamps
 *  - MTU / max_elems / sub-slicing & cross-page fragment boundaries
 *  - CS12 bit-exact packing/unpacking against upstream SoapyRemote ClientStreamData.cpp
 *  - MT7996 raw14 DMA word -> CS12 direct SWAR packer equivalence & cross-page packing
 */
#define _DEFAULT_SOURCE
#include "harness.h"
#include "soapy_frame.h"
#include "hw/mt7996/iq_format.h"
#include "w1700k_sdr.h"

static void test_stream_header_wire(void)
{
	u8 buf[SOAPY_DGRAM_HDR_BYTES];
	u32 bytes = 0, seq = 0, elems = 0;
	s32 flags = 0;
	s64 ts = 0;
	const u8 expected[24] = {
		0x00, 0x00, 0x05, 0xac,	/* bytes = 1452 (24 + 357*4) */
		0x12, 0x34, 0x56, 0x78,	/* sequence */
		0x00, 0x00, 0x01, 0x65,	/* elems = 357 */
		0x00, 0x00, 0x00, 0x04,	/* flags = SOAPY_SDR_HAS_TIME (1<<2) */
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef /* time_ns */
	};

	soapy_dgram_write_header(buf, 1452U, 0x12345678U, 357U,
				 SOAPY_SDR_FLAG_HAS_TIME, (s64)0x0123456789abcdefULL);
	CHECK(memcmp(buf, expected, sizeof(expected)) == 0);

	soapy_dgram_read_header(buf, &bytes, &seq, &elems, &flags, &ts);
	CHECK(bytes == 1452U);
	CHECK(seq == 0x12345678U);
	CHECK(elems == 357U);
	CHECK(flags == SOAPY_SDR_FLAG_HAS_TIME);
	CHECK((u64)ts == 0x0123456789abcdefULL);

	/* Negative error code in elems (stream status/error path) and negative timestamp. */
	soapy_dgram_write_header(buf, 24U, 0U, (u32)-4, -1, -123456789LL);
	soapy_dgram_read_header(buf, &bytes, &seq, &elems, &flags, &ts);
	CHECK(bytes == 24U);
	CHECK((s32)elems == -4);
	CHECK(flags == -1);
	CHECK(ts == -123456789LL);
}

static void test_mtu_and_subslicing(void)
{
	struct soapy_frag_desc frags[8];
	int nfrags;

	/* Edge cases: too-small MTU or zero elem_bytes. */
	CHECK(soapy_dgram_max_elems(0, 4) == 0);
	CHECK(soapy_dgram_max_elems(72, 4) == 0);
	CHECK(soapy_dgram_max_elems(75, 4) == 0);
	CHECK(soapy_dgram_max_elems(75, 3) == 1);
	CHECK(soapy_dgram_max_elems(76, 4) == 1);
	CHECK(soapy_dgram_max_elems(1500, 0) == 0);

	/* Standard 1500 MTU (xfer = 1452, payload = 1428). */
	CHECK(soapy_dgram_max_elems(1500, SOAPY_CS16_ELEM_BYTES) == 357U);
	CHECK(soapy_dgram_max_payload(1500, SOAPY_CS16_ELEM_BYTES) == 1428U);
	CHECK(soapy_slice_chunk_count(2048U, 357U) == 6U);

	CHECK(soapy_dgram_max_elems(1500, SOAPY_CS12_ELEM_BYTES) == 476U);
	CHECK(soapy_dgram_max_payload(1500, SOAPY_CS12_ELEM_BYTES) == 1428U);
	CHECK(soapy_slice_chunk_count(2048U, 476U) == 5U);

	/* Jumbo 9000 / 9216 MTU: whole 8192B (2048-elem) slice fits in 1 datagram. */
	CHECK(soapy_dgram_max_elems(9000, SOAPY_CS16_ELEM_BYTES) == 2232U);
	CHECK(soapy_slice_chunk_count(2048U, 2232U) == 1U);
	CHECK(soapy_dgram_max_elems(9216, SOAPY_CS16_ELEM_BYTES) == 2286U);
	CHECK(soapy_dgram_max_elems(9000, SOAPY_CS12_ELEM_BYTES) == 2976U);
	CHECK(soapy_slice_chunk_count(2048U, 2976U) == 1U);

	/* MTU > 65500 clamps cleanly so u16 UDP/IP lengths never overflow. */
	CHECK(soapy_dgram_max_elems(100000, 4) == soapy_dgram_max_elems(SOAPY_MAX_IP_MTU, 4));

	/* Walk all 6 CS16 sub-slices of an 8192B slice (2 x 4096B pages) at MTU 1500. */
	{
		const u32 max_elems = soapy_dgram_max_elems(1500, 4);
		u32 elem_off = 0, total_covered = 0, dgrams = 0;

		while (elem_off < 2048U) {
			u32 n = (2048U - elem_off) < max_elems ? (2048U - elem_off) : max_elems;
			u32 byte_off = elem_off * 4U;
			u32 chunk_bytes = n * 4U;
			u32 sum = 0;

			nfrags = soapy_plan_page_frags(byte_off, chunk_bytes, 4096U, frags, 8);
			CHECK(nfrags == 1 || nfrags == 2);
			for (int i = 0; i < nfrags; i++) {
				CHECK(frags[i].page_idx < 2U);
				CHECK(frags[i].page_off + frags[i].len <= 4096U);
				CHECK(frags[i].page_idx * 4096U + frags[i].page_off == byte_off + sum);
				sum += frags[i].len;
			}
			CHECK(sum == chunk_bytes);
			/* Sub-slice #2 starts at 2856 and spans across the 4096B boundary to 4284. */
			if (dgrams == 2U) {
				CHECK(nfrags == 2);
				CHECK(frags[0].page_idx == 0U && frags[0].page_off == 2856U && frags[0].len == 1240U);
				CHECK(frags[1].page_idx == 1U && frags[1].page_off == 0U && frags[1].len == 188U);
			}
			total_covered += chunk_bytes;
			elem_off += n;
			dgrams++;
		}
		CHECK(dgrams == 6U);
		CHECK(total_covered == 8192U);
	}

	/* Jumbo 1-datagram slice: 2 exact 4096B page frags. */
	nfrags = soapy_plan_page_frags(0U, 8192U, 4096U, frags, 8);
	CHECK(nfrags == 2);
	CHECK(frags[0].page_idx == 0U && frags[0].page_off == 0U && frags[0].len == 4096U);
	CHECK(frags[1].page_idx == 1U && frags[1].page_off == 0U && frags[1].len == 4096U);

	/* Error cases: non-power-of-two page_size, overflow, max_frags too small. */
	CHECK(soapy_plan_page_frags(0U, 4096U, 0U, frags, 8) == -EINVAL);
	CHECK(soapy_plan_page_frags(0U, 4096U, 3000U, frags, 8) == -EINVAL);
	CHECK(soapy_plan_page_frags(0xfffff000U, 0x2000U, 4096U, frags, 8) == -EINVAL);
	CHECK(soapy_plan_page_frags(0U, 8192U, 4096U, frags, 1) == -E2BIG);
}

/* Reference scalar implementation copied verbatim from upstream ClientStreamData.cpp. */
static void ref_cs16_to_cs12(const s16 *in_iq, size_t elems, u8 *out)
{
	for (size_t j = 0; j < elems; j++) {
		u16 i = (u16)in_iq[2U * j + 0U];
		u16 q = (u16)in_iq[2U * j + 1U];

		out[3U * j + 0U] = (u8)(i >> 4);
		out[3U * j + 1U] = (u8)((q & 0xf0U) | (i >> 12));
		out[3U * j + 2U] = (u8)(q >> 8);
	}
}

static void test_cs12_bit_exact(void)
{
	/* Odd length (7 samples) tests both 64-bit SWAR pair loop and scalar tail. */
	const s16 vec[14] = {
		0, 0,
		(s16)0x7ff0, (s16)0x8000,	/* +2047<<4, -2048<<4 */
		(s16)0xfff0, (s16)0x0010,	/* -1<<4, +1<<4 */
		(s16)0x1234, (s16)0x5678,	/* low nibbles truncated */
		(s16)-12345, (s16)23456,
		(s16)-32768, (s16)32767,
		(s16)0xabc0, (s16)0xdef0,
	};
	u8 got[21], ref[21];
	s16 unpacked[14];

	soapy_pack_cs16_to_cs12(vec, 7, got);
	ref_cs16_to_cs12(vec, 7, ref);
	CHECK(memcmp(got, ref, sizeof(ref)) == 0);

	/* Explicit hand-checked wire bytes for vec[1] = (+2047<<4 = 0x7ff0, -2048<<4 = 0x8000):
	 * b0 = 0x7ff0 >> 4 = 0xff
	 * b1 = (0x8000 & 0xf0) | (0x7ff0 >> 12) = 0x00 | 0x07 = 0x07
	 * b2 = 0x8000 >> 8 = 0x80
	 */
	CHECK(got[3] == 0xffU && got[4] == 0x07U && got[5] == 0x80U);

	/* Round-trip unpack preserves top 12 bits exactly (low 4 bits zeroed). */
	soapy_unpack_cs12_to_cs16(got, 7, unpacked);
	for (size_t k = 0; k < 14; k++)
		CHECK(unpacked[k] == (s16)((u16)vec[k] & 0xfff0U));
}

static void test_raw14_to_cs12_equivalence(void)
{
	/* Full 8192B slice (2048 MT7996 14-bit words) across 2 x 4096B pages. */
	u32 words[2048];
	s16 cs16[4096];
	u8 direct[6144], via_cs16[6144], paged[6144];
	s16 unpacked[4096];

	/* Deterministic pattern covering all 14-bit extremes + pseudo-random values. */
	for (size_t k = 0; k < 2048; k++) {
		int i14, q14;

		if (k == 0) {
			i14 = 0; q14 = 0;
		} else if (k == 1) {
			i14 = MT7996_IQ_MAX; q14 = MT7996_IQ_MIN;
		} else if (k == 2) {
			i14 = -1; q14 = 1;
		} else if (k == 3) {
			i14 = -4; q14 = 4;
		} else {
			i14 = ((int)((k * 373U + 19U) & 0x3fffU)) - 8192;
			q14 = ((int)((k * 997U + 511U) & 0x3fffU)) - 8192;
		}
		words[k] = MT7996_IQ_WORD(i14, q14);
		/* Left-justified full-scale 16-bit (I14 << 2, Q14 << 2). */
		cs16[2U * k + 0U] = (s16)(i14 * 4);
		cs16[2U * k + 1U] = (s16)(q14 * 4);
	}

	soapy_pack_raw14_to_cs12(words, 2048, direct);
	soapy_pack_cs16_to_cs12(cs16, 2048, via_cs16);
	CHECK(memcmp(direct, via_cs16, sizeof(direct)) == 0);

	/* Test odd length (3 elements) tail path too. */
	{
		u8 odd_a[9], odd_b[9];

		soapy_pack_raw14_to_cs12(words, 3, odd_a);
		soapy_pack_cs16_to_cs12(cs16, 3, odd_b);
		CHECK(memcmp(odd_a, odd_b, sizeof(odd_a)) == 0);
	}

	/* Simulate kernel page-by-page sub-sliced CS12 packing at MTU 1500 across 2 pages. */
	{
		const u8 *pages[2] = { (const u8 *)words, (const u8 *)words + 4096U };
		const u32 max_elems = soapy_dgram_max_elems(1500, SOAPY_CS12_ELEM_BYTES);
		u32 elem_off = 0, out_off = 0;

		while (elem_off < 2048U) {
			u32 n = (2048U - elem_off) < max_elems ? (2048U - elem_off) : max_elems;
			u32 cur_byte = elem_off * 4U;
			u32 rem_bytes = n * 4U;

			while (rem_bytes > 0) {
				u32 pg_idx = cur_byte / 4096U;
				u32 pg_off = cur_byte & 4095U;
				u32 take = rem_bytes < (4096U - pg_off) ? rem_bytes : (4096U - pg_off);
				u32 take_elems = take >> 2;

				soapy_pack_raw14_to_cs12((const u32 *)(pages[pg_idx] + pg_off),
							 take_elems, paged + out_off);
				out_off += take_elems * 3U;
				cur_byte += take;
				rem_bytes -= take;
			}
			elem_off += n;
		}
		CHECK(out_off == 6144U);
		CHECK(memcmp(paged, direct, sizeof(direct)) == 0);
	}

	/* Verify unpacked CS12 matches top 12 bits of original 14-bit samples. */
	soapy_unpack_cs12_to_cs16(direct, 2048, unpacked);
	for (size_t k = 0; k < 2048; k++) {
		int i14 = MT7996_IQ_GET_I(words[k]);
		int q14 = MT7996_IQ_GET_Q(words[k]);
		/* Top 12 bits of 14-bit sample = (x >> 2) << 4 in 16-bit */
		s16 exp_i = (s16)((i14 >> 2) * 16);
		s16 exp_q = (s16)((q14 >> 2) * 16);

		CHECK(unpacked[2U * k + 0U] == exp_i);
		CHECK(unpacked[2U * k + 1U] == exp_q);
	}
}

static void test_uapi_flags_abi(void)
{
	CHECK(sizeof(struct w1700k_sdr_stream_export) == 32U);
	CHECK((W1700K_SDR_EXPORT_SOAPY_CS16 & W1700K_SDR_EXPORT_SHORT) == 0U);
	CHECK((W1700K_SDR_EXPORT_SOAPY_CS12 & W1700K_SDR_EXPORT_SHORT) == 0U);
	CHECK((W1700K_SDR_EXPORT_SOAPY_CS16 & W1700K_SDR_EXPORT_SOAPY_CS12) == 0U);
	CHECK((W1700K_SDR_EXPORT_FLAGS & W1700K_SDR_EXPORT_SOAPY_CS16) != 0U);
	CHECK((W1700K_SDR_EXPORT_FLAGS & W1700K_SDR_EXPORT_SOAPY_CS12) != 0U);
}

int main(void)
{
	test_stream_header_wire();
	test_mtu_and_subslicing();
	test_cs12_bit_exact();
	test_raw14_to_cs12_equivalence();
	test_uapi_flags_abi();
	printf("soapy-frame-test: %lu checks ok\n", checks);
	return 0;
}
