/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * SoapyRemote UDP datagram framing & CS12 packing helpers shared between
 * kernel/w1700k_sdr/export.c and host C unit tests.
 *
 * Wire format matches upstream pothosware/SoapyRemote (SoapyStreamEndpoint.cpp
 * and ClientStreamData.cpp):
 *  - 24-byte big-endian StreamDatagramHeader:
 *      uint32_t bytes;    // total UDP payload bytes (24 + sample_bytes)
 *      uint32_t sequence; // monotonic datagram sequence counter
 *      uint32_t elems;    // complex sample count (or negative error code)
 *      int32_t  flags;    // SoapySDR stream flags (SOAPY_SDR_HAS_TIME = 1<<2)
 *      int64_t  time;     // timestamp in nanoseconds
 *  - Effective payload MTU: xfer = mtu - 48 (IPv6 + UDP headroom, matching
 *    PROTO_HEADER_SIZE in SoapyStreamEndpoint.cpp), max_elems = (xfer - 24) / elem_bytes.
 *  - CS12 (3 bytes per complex sample, matching ClientStreamData.cpp):
 *      b0 = (uint8_t)(i16 >> 4);
 *      b1 = (uint8_t)((q16 & 0xf0) | (i16 >> 12));
 *      b2 = (uint8_t)(q16 >> 8);
 *    where i16, q16 are signed 16-bit full-scale samples (top 12 bits packed).
 *    For MT7996 raw 14-bit DMA words (I in [29:16], Q in [13:0]), shifting to
 *    left-justified 16-bit (I14 << 2, Q14 << 2) yields:
 *      b0 = (uint8_t)(w >> 18);
 *      b1 = (uint8_t)(((w << 2) & 0xf0u) | ((w >> 26) & 0x0fu));
 *      b2 = (uint8_t)(w >> 6);
 */
#ifndef W1700K_SDR_SOAPY_FRAME_H
#define W1700K_SDR_SOAPY_FRAME_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifndef W1700K_SDR_TEST_HARNESS_H
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;
#else
typedef int16_t s16;
typedef int64_t s64;
#endif
#endif

#define SOAPY_DGRAM_HDR_BYTES 24U
#define SOAPY_PROTO_HDR_BYTES 48U	/* IPv6 (40) + UDP (8), upstream SoapyStreamEndpoint */
#define SOAPY_DEFAULT_MTU 1500U
#define SOAPY_MAX_IP_MTU 65500U		/* prevents u16 UDP/IP length overflow */
#define SOAPY_CS16_ELEM_BYTES 4U
#define SOAPY_CS12_ELEM_BYTES 3U
#define SOAPY_SDR_FLAG_HAS_TIME (1 << 2)

struct soapy_frag_desc {
	u32 page_idx;
	u32 page_off;
	u32 len;
};

static inline void soapy_put_be32(u8 *dst, u32 v)
{
	dst[0] = (u8)(v >> 24);
	dst[1] = (u8)(v >> 16);
	dst[2] = (u8)(v >> 8);
	dst[3] = (u8)v;
}

static inline void soapy_put_be64(u8 *dst, u64 v)
{
	soapy_put_be32(dst, (u32)(v >> 32));
	soapy_put_be32(dst + 4, (u32)v);
}

static inline u32 soapy_get_be32(const u8 *src)
{
	return ((u32)src[0] << 24) | ((u32)src[1] << 16) |
	       ((u32)src[2] << 8) | (u32)src[3];
}

static inline u64 soapy_get_be64(const u8 *src)
{
	return ((u64)soapy_get_be32(src) << 32) | (u64)soapy_get_be32(src + 4);
}

static inline void soapy_put_le16_u(u8 *dst, u16 v)
{
	dst[0] = (u8)v;
	dst[1] = (u8)(v >> 8);
}

static inline void soapy_put_le32_u(u8 *dst, u32 v)
{
	dst[0] = (u8)v;
	dst[1] = (u8)(v >> 8);
	dst[2] = (u8)(v >> 16);
	dst[3] = (u8)(v >> 24);
}

static inline void soapy_dgram_write_header(u8 dst[SOAPY_DGRAM_HDR_BYTES],
					    u32 total_bytes, u32 sequence,
					    u32 elems, s32 flags, s64 time_ns)
{
	soapy_put_be32(dst + 0, total_bytes);
	soapy_put_be32(dst + 4, sequence);
	soapy_put_be32(dst + 8, elems);
	soapy_put_be32(dst + 12, (u32)flags);
	soapy_put_be64(dst + 16, (u64)time_ns);
}

static inline void soapy_dgram_read_header(const u8 src[SOAPY_DGRAM_HDR_BYTES],
					   u32 *total_bytes, u32 *sequence,
					   u32 *elems, s32 *flags, s64 *time_ns)
{
	if (total_bytes)
		*total_bytes = soapy_get_be32(src + 0);
	if (sequence)
		*sequence = soapy_get_be32(src + 4);
	if (elems)
		*elems = soapy_get_be32(src + 8);
	if (flags)
		*flags = (s32)soapy_get_be32(src + 12);
	if (time_ns)
		*time_ns = (s64)soapy_get_be64(src + 16);
}

/* Maximum complex samples per UDP datagram for a given endpoint MTU and element size. */
static inline u32 soapy_dgram_max_elems(u32 mtu, u32 elem_bytes)
{
	u32 eff;

	if (!elem_bytes || mtu <= SOAPY_PROTO_HDR_BYTES + SOAPY_DGRAM_HDR_BYTES)
		return 0;
	eff = mtu > SOAPY_MAX_IP_MTU ? SOAPY_MAX_IP_MTU : mtu;
	return (eff - SOAPY_PROTO_HDR_BYTES - SOAPY_DGRAM_HDR_BYTES) / elem_bytes;
}

static inline u32 soapy_dgram_max_payload(u32 mtu, u32 elem_bytes)
{
	return soapy_dgram_max_elems(mtu, elem_bytes) * elem_bytes;
}

static inline u32 soapy_slice_chunk_count(u32 total_elems, u32 max_elems)
{
	if (!max_elems)
		return 0;
	if (!total_elems)
		return 0;
	return (total_elems + max_elems - 1U) / max_elems;
}

/*
 * Plan page-aligned fragment descriptors covering [slice_byte_off, slice_byte_off + chunk_bytes)
 * inside a slice backed by `page_size`-byte pages.
 * Returns number of fragments written (>= 0), or -EINVAL / -E2BIG on invalid inputs.
 */
static inline int soapy_plan_page_frags(u32 slice_byte_off, u32 chunk_bytes,
					u32 page_size, struct soapy_frag_desc *frags,
					u32 max_frags)
{
	u32 rem = chunk_bytes;
	u32 cur = slice_byte_off;
	u32 count = 0;

	if (!page_size || (page_size & (page_size - 1U)))
		return -EINVAL;
	if (cur + chunk_bytes < cur)
		return -EINVAL;
	while (rem > 0) {
		u32 pg_idx = cur / page_size;
		u32 pg_off = cur & (page_size - 1U);
		u32 avail = page_size - pg_off;
		u32 take = rem < avail ? rem : avail;

		if (count >= max_frags)
			return -E2BIG;
		if (frags) {
			frags[count].page_idx = pg_idx;
			frags[count].page_off = pg_off;
			frags[count].len = take;
		}
		count++;
		cur += take;
		rem -= take;
	}
	return (int)count;
}

/*
 * Pack signed 16-bit interleaved I/Q pairs (`elems` complex samples = 2 * elems int16_t)
 * into upstream SoapyRemote CS12 (3 bytes per complex sample).
 * Uses 64-bit SWAR (2 complex samples -> 6 bytes per loop iteration), endian-safe and
 * free of unaligned pointer UB.
 */
static inline void soapy_pack_cs16_to_cs12(const s16 *in_iq, size_t elems, u8 *out)
{
	size_t k = 0;

	for (; k + 2U <= elems; k += 2U) {
		u16 i0 = (u16)in_iq[2U * k + 0U];
		u16 q0 = (u16)in_iq[2U * k + 1U];
		u16 i1 = (u16)in_iq[2U * k + 2U];
		u16 q1 = (u16)in_iq[2U * k + 3U];
		u64 w = (u64)i0 | ((u64)q0 << 16) | ((u64)i1 << 32) | ((u64)q1 << 48);
		u32 p0 = (u32)((w >> 4) & 0xffU) |
			 (u32)((((w >> 16) & 0xf0U) | ((w >> 12) & 0x0fU)) << 8) |
			 (u32)(((w >> 24) & 0xffU) << 16) |
			 (u32)(((w >> 36) & 0xffU) << 24);
		u16 p1 = (u16)(((w >> 48) & 0xf0U) | ((w >> 44) & 0x0fU)) |
			 (u16)(((w >> 56) & 0xffU) << 8);

		soapy_put_le32_u(out, p0);
		soapy_put_le16_u(out + 4, p1);
		out += 6U;
	}
	if (k < elems) {
		u16 i0 = (u16)in_iq[2U * k + 0U];
		u16 q0 = (u16)in_iq[2U * k + 1U];

		out[0] = (u8)(i0 >> 4);
		out[1] = (u8)((q0 & 0xf0U) | (i0 >> 12));
		out[2] = (u8)(q0 >> 8);
	}
}

/* Exact upstream ClientStreamData.cpp CS12 -> CS16 unpacker (top 12 bits preserved). */
static inline void soapy_unpack_cs12_to_cs16(const u8 *in, size_t elems, s16 *out_iq)
{
	size_t k;

	for (k = 0; k < elems; k++) {
		u16 b0 = (u16)in[3U * k + 0U];
		u16 b1 = (u16)in[3U * k + 1U];
		u16 b2 = (u16)in[3U * k + 2U];

		out_iq[2U * k + 0U] = (s16)(u16)((b1 << 12) | (b0 << 4));
		out_iq[2U * k + 1U] = (s16)(u16)((b2 << 8) | (b1 & 0xf0U));
	}
}

/*
 * Pack MT7996 raw 14-bit DMA words (I in [29:16], Q in [13:0]) directly into
 * upstream SoapyRemote CS12 (3 bytes per complex sample) in one 64-bit SWAR pass.
 * Equivalent to left-justifying 14-bit I/Q to 16-bit (<< 2) and running
 * soapy_pack_cs16_to_cs12(). Never mutates input words.
 */
static inline void soapy_pack_raw14_to_cs12(const u32 *in_words, size_t elems, u8 *out)
{
	size_t k = 0;

	for (; k + 2U <= elems; k += 2U) {
		u32 w0 = in_words[k + 0U];
		u32 w1 = in_words[k + 1U];
		u32 p0 = ((w0 >> 18) & 0xffU) |
			 ((((w0 << 2) & 0xf0U) | ((w0 >> 26) & 0x0fU)) << 8) |
			 (((w0 >> 6) & 0xffU) << 16) |
			 (((w1 >> 18) & 0xffU) << 24);
		u16 p1 = (u16)((((w1 << 2) & 0xf0U) | ((w1 >> 26) & 0x0fU)) |
			       (((w1 >> 6) & 0xffU) << 8));

		soapy_put_le32_u(out, p0);
		soapy_put_le16_u(out + 4, p1);
		out += 6U;
	}
	if (k < elems) {
		u32 w0 = in_words[k];

		out[0] = (u8)(w0 >> 18);
		out[1] = (u8)(((w0 << 2) & 0xf0U) | ((w0 >> 26) & 0x0fU));
		out[2] = (u8)(w0 >> 6);
	}
}

#endif /* W1700K_SDR_SOAPY_FRAME_H */
