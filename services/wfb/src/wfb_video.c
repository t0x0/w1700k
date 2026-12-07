// SPDX-License-Identifier: MIT
/*
 * Pure C11 RTP (RFC 6184 H.264 / RFC 7798 H.265) & Annex-B NAL Depacketizer,
 * VPS/SPS/PPS cache, H.264 SPS resolution/profile parser, and valid H.264 Baseline
 * I_PCM frame synthesizer for hardware-free --demo testing.
 */
#include "wfb.h"

#include <stdio.h>
#include <string.h>

static uint16_t rd_be16(const uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static uint32_t rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

/* ---- Exp-Golomb Bitstream Reader (H.264 SPS parser) ------------------------------------------ */

struct br {
	const uint8_t *buf;
	size_t len;
	size_t bit_pos;
};

static int br_read_bit(struct br *b, uint32_t *out)
{
	if (b->bit_pos >= b->len * 8u)
		return -1;
	size_t byte_i = b->bit_pos >> 3;
	unsigned shift = 7u - (unsigned)(b->bit_pos & 7u);

	*out = (b->buf[byte_i] >> shift) & 1u;
	b->bit_pos++;
	return 0;
}

static int br_read_bits(struct br *b, unsigned n, uint32_t *out)
{
	uint32_t v = 0;

	for (unsigned i = 0; i < n; i++) {
		uint32_t bit = 0;

		if (br_read_bit(b, &bit) != 0)
			return -1;
		v = (v << 1) | bit;
	}
	*out = v;
	return 0;
}

static int br_read_ue(struct br *b, uint32_t *out)
{
	unsigned zeros = 0;
	uint32_t bit = 0;

	while (zeros < 31u) {
		if (br_read_bit(b, &bit) != 0)
			return -1;
		if (bit)
			break;
		zeros++;
	}
	if (zeros >= 31u)
		return -1;
	uint32_t rem = 0;

	if (zeros > 0 && br_read_bits(b, zeros, &rem) != 0)
		return -1;
	*out = ((1u << zeros) - 1u) + rem;
	return 0;
}

static int br_read_se(struct br *b, int32_t *out)
{
	uint32_t u = 0;

	if (br_read_ue(b, &u) != 0)
		return -1;
	if (u & 1u)
		*out = (int32_t)((u + 1u) >> 1);
	else
		*out = -(int32_t)(u >> 1);
	return 0;
}

/* Strip emulation prevention 0x03 bytes from EBSP into RBSP */
static size_t ebsp_to_rbsp(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap)
{
	size_t o = 0;
	int zeros = 0;

	for (size_t i = 0; i < in_len; i++) {
		if (zeros == 2 && in[i] == 0x03u) {
			zeros = 0;
			continue;
		}
		if (o >= out_cap)
			break;
		out[o++] = in[i];
		zeros = (in[i] == 0) ? (zeros + 1) : 0;
	}
	return o;
}

int wfb_video_parse_h264_sps(const uint8_t *nal, size_t len,
			     uint16_t *width_out, uint16_t *height_out,
			     char *codec_str_out, size_t codec_cap)
{
	if (!nal || len < 5u || (nal[0] & 0x1fu) != 7u)
		return -1;
	uint8_t rbsp[WFB_PARAM_MAX_LEN];
	size_t rlen = ebsp_to_rbsp(nal + 1, len - 1u, rbsp, sizeof(rbsp));

	if (rlen < 4u)
		return -1;
	uint8_t profile_idc = rbsp[0];
	uint8_t constraints = rbsp[1];
	uint8_t level_idc = rbsp[2];

	if (codec_str_out && codec_cap >= 16u) {
		snprintf(codec_str_out, codec_cap, "avc1.%02x%02x%02x",
			 (unsigned)profile_idc, (unsigned)constraints, (unsigned)level_idc);
	}

	struct br br = { .buf = rbsp + 3, .len = rlen - 3u, .bit_pos = 0 };
	uint32_t sps_id = 0, tmp = 0;

	if (br_read_ue(&br, &sps_id) != 0)
		return -1;

	uint32_t chroma_fmt = 1u;

	if (profile_idc == 100 || profile_idc == 110 || profile_idc == 122 ||
	    profile_idc == 244 || profile_idc == 44  || profile_idc == 83  ||
	    profile_idc == 86  || profile_idc == 118 || profile_idc == 128) {
		if (br_read_ue(&br, &chroma_fmt) != 0 || chroma_fmt > 3u)
			return -1;
		if (chroma_fmt == 3u && br_read_bits(&br, 1, &tmp) != 0)
			return -1;
		if (br_read_ue(&br, &tmp) != 0 || br_read_ue(&br, &tmp) != 0)
			return -1;
		if (br_read_bits(&br, 1, &tmp) != 0)
			return -1;
		uint32_t seq_scale = 0;

		if (br_read_bits(&br, 1, &seq_scale) != 0)
			return -1;
		if (seq_scale) {
			/* Skip scaling lists if present; cannot safely guess beyond here */
			return 0;
		}
	}

	uint32_t log2_max_fn = 0, poc_type = 0;

	if (br_read_ue(&br, &log2_max_fn) != 0 || br_read_ue(&br, &poc_type) != 0)
		return -1;
	if (poc_type == 0u) {
		if (br_read_ue(&br, &tmp) != 0)
			return -1;
	} else if (poc_type == 1u) {
		int32_t stmp = 0;
		uint32_t n_ref = 0;

		if (br_read_bits(&br, 1, &tmp) != 0 ||
		    br_read_se(&br, &stmp) != 0 ||
		    br_read_se(&br, &stmp) != 0 ||
		    br_read_ue(&br, &n_ref) != 0 || n_ref > 256u)
			return -1;
		for (uint32_t i = 0; i < n_ref; i++) {
			if (br_read_se(&br, &stmp) != 0)
				return -1;
		}
	}

	uint32_t max_ref = 0, gaps = 0, pic_w_mbs = 0, pic_h_map = 0, frame_mbs_only = 0;

	if (br_read_ue(&br, &max_ref) != 0 ||
	    br_read_bits(&br, 1, &gaps) != 0 ||
	    br_read_ue(&br, &pic_w_mbs) != 0 ||
	    br_read_ue(&br, &pic_h_map) != 0 ||
	    br_read_bits(&br, 1, &frame_mbs_only) != 0)
		return -1;
	if (!frame_mbs_only && br_read_bits(&br, 1, &tmp) != 0)
		return -1;
	if (br_read_bits(&br, 1, &tmp) != 0)
		return -1;

	uint32_t crop_flag = 0, crop_l = 0, crop_r = 0, crop_t = 0, crop_b = 0;

	if (br_read_bits(&br, 1, &crop_flag) != 0)
		return -1;
	if (crop_flag) {
		if (br_read_ue(&br, &crop_l) != 0 ||
		    br_read_ue(&br, &crop_r) != 0 ||
		    br_read_ue(&br, &crop_t) != 0 ||
		    br_read_ue(&br, &crop_b) != 0)
			return -1;
	}

	if (pic_w_mbs > 512u || pic_h_map > 512u)
		return -1;

	uint64_t w = ((uint64_t)pic_w_mbs + 1ull) * 16ull;
	uint64_t h = (uint64_t)(2u - frame_mbs_only) * ((uint64_t)pic_h_map + 1ull) * 16ull;
	uint64_t crop_unit_x = (chroma_fmt == 1u || chroma_fmt == 2u) ? 2ull : 1ull;
	uint64_t crop_unit_y = ((chroma_fmt == 1u) ? 2ull : 1ull) * (uint64_t)(2u - frame_mbs_only);
	uint64_t crop_x = ((uint64_t)crop_l + (uint64_t)crop_r) * crop_unit_x;
	uint64_t crop_y = ((uint64_t)crop_t + (uint64_t)crop_b) * crop_unit_y;

	if (crop_x >= w || crop_y >= h)
		return -1;
	w -= crop_x;
	h -= crop_y;
	if (w == 0 || w > 7680ull || h == 0 || h > 4320ull)
		return -1;
	if (width_out)
		*width_out = (uint16_t)w;
	if (height_out)
		*height_out = (uint16_t)h;
	return 0;
}

/* ---- NAL Emission, Param Caching & FPS Tracking ---------------------------------------------- */

void wfb_video_init(struct wfb_video *v, wfb_nal_emit_fn emit, void *emit_ctx)
{
	if (!v)
		return;
	memset(v, 0, sizeof(*v));
	v->emit = emit;
	v->emit_ctx = emit_ctx;
}

void wfb_video_reset(struct wfb_video *v)
{
	if (!v)
		return;
	wfb_nal_emit_fn emit = v->emit;
	void *ctx = v->emit_ctx;
	enum wfb_codec forced = v->forced_codec;

	memset(v, 0, sizeof(*v));
	v->emit = emit;
	v->emit_ctx = ctx;
	v->forced_codec = forced;
}

void wfb_video_set_codec_hint(struct wfb_video *v, enum wfb_codec hint)
{
	if (!v)
		return;
	v->forced_codec = hint;
	if (hint != WFB_CODEC_UNKNOWN) {
		v->codec = hint;
		if (hint == WFB_CODEC_H265 && v->codec_str[0] == '\0')
			snprintf(v->codec_str, sizeof(v->codec_str), "hev1.1.6.L93.B0");
		else if (hint == WFB_CODEC_H264 && v->codec_str[0] == '\0')
			snprintf(v->codec_str, sizeof(v->codec_str), "avc1.42e01e");
	}
}

static void emit_nal(struct wfb_video *v, enum wfb_codec codec, const uint8_t *nal,
		     size_t nal_len, uint32_t pts_ms, int marker, uint64_t now_ms)
{
	if (!nal || nal_len == 0 || nal_len > WFB_MAX_NAL_SIZE)
		return;
	if (v->codec == WFB_CODEC_UNKNOWN)
		v->codec = codec;

	uint8_t flags = marker ? WFB_WS_FLAG_END_OF_AU : 0u;
	uint8_t nal_type = 0;
	int is_vcl = 0;

	if (codec == WFB_CODEC_H264) {
		nal_type = (uint8_t)(nal[0] & 0x1fu);
		if (nal_type == 7u) {
			flags |= WFB_WS_FLAG_PARAM_SET;
			if (nal_len <= WFB_PARAM_MAX_LEN) {
				memcpy(v->sps, nal, nal_len);
				v->sps_len = nal_len;
			}
			wfb_video_parse_h264_sps(nal, nal_len, &v->width, &v->height,
						 v->codec_str, sizeof(v->codec_str));
		} else if (nal_type == 8u) {
			flags |= WFB_WS_FLAG_PARAM_SET;
			if (nal_len <= WFB_PARAM_MAX_LEN) {
				memcpy(v->pps, nal, nal_len);
				v->pps_len = nal_len;
			}
		} else if (nal_type == 5u) {
			flags |= WFB_WS_FLAG_KEYFRAME;
			v->idr_count++;
			is_vcl = 1;
		} else if (nal_type >= 1u && nal_type <= 4u) {
			is_vcl = 1;
		}
		if (v->codec_str[0] == '\0')
			snprintf(v->codec_str, sizeof(v->codec_str), "avc1.42e01e");
	} else if (codec == WFB_CODEC_H265 && nal_len >= 2u) {
		nal_type = (uint8_t)((nal[0] >> 1) & 0x3fu);
		if (nal_type == 32u) {
			flags |= WFB_WS_FLAG_PARAM_SET;
			if (nal_len <= WFB_PARAM_MAX_LEN) {
				memcpy(v->vps, nal, nal_len);
				v->vps_len = nal_len;
			}
		} else if (nal_type == 33u) {
			flags |= WFB_WS_FLAG_PARAM_SET;
			if (nal_len <= WFB_PARAM_MAX_LEN) {
				memcpy(v->sps, nal, nal_len);
				v->sps_len = nal_len;
			}
		} else if (nal_type == 34u) {
			flags |= WFB_WS_FLAG_PARAM_SET;
			if (nal_len <= WFB_PARAM_MAX_LEN) {
				memcpy(v->pps, nal, nal_len);
				v->pps_len = nal_len;
			}
		} else if (nal_type == 19u || nal_type == 20u || nal_type == 21u) {
			flags |= WFB_WS_FLAG_KEYFRAME;
			v->idr_count++;
			is_vcl = 1;
		} else if (nal_type <= 31u) {
			is_vcl = 1;
		}
		if (v->codec_str[0] == '\0')
			snprintf(v->codec_str, sizeof(v->codec_str), "hev1.1.6.L93.B0");
	}

	v->nal_count++;
	v->bytes_out += nal_len;

	if (is_vcl) {
		if (v->frame_win_start_ms == 0)
			v->frame_win_start_ms = now_ms;
		v->frame_win_count++;
		if (now_ms > v->frame_win_start_ms && now_ms - v->frame_win_start_ms >= 1000u) {
			v->fps = (double)v->frame_win_count * 1000.0 /
				 (double)(now_ms - v->frame_win_start_ms);
			v->frame_win_start_ms = now_ms;
			v->frame_win_count = 0;
		} else if (v->fps == 0.0 && now_ms > v->frame_win_start_ms + 100u) {
			v->fps = (double)v->frame_win_count * 1000.0 /
				 (double)(now_ms - v->frame_win_start_ms);
		}
	}

	if (v->emit)
		v->emit(v->emit_ctx, codec, flags, nal_type, pts_ms, nal, nal_len);
}

/* ---- Annex-B Byte-Stream Splitter ------------------------------------------------------------ */

static int has_start_code(const uint8_t *p, size_t len, size_t *sc_len)
{
	if (len >= 4u && p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1u) {
		*sc_len = 4u;
		return 1;
	}
	if (len >= 3u && p[0] == 0 && p[1] == 0 && p[2] == 1u) {
		*sc_len = 3u;
		return 1;
	}
	return 0;
}

static enum wfb_codec sniff_annexb_codec(struct wfb_video *v, const uint8_t *nal, size_t len)
{
	if (v->forced_codec != WFB_CODEC_UNKNOWN)
		return v->forced_codec;
	if (v->codec != WFB_CODEC_UNKNOWN)
		return v->codec;
	if (len >= 2u && (nal[0] & 0x80u) == 0) {
		uint8_t h265_t = (uint8_t)((nal[0] >> 1) & 0x3fu);
		uint8_t tid = (uint8_t)(nal[1] & 0x07u);

		if (tid >= 1u && (h265_t == 32u || h265_t == 33u || h265_t == 34u ||
				  h265_t == 19u || h265_t == 20u))
			return WFB_CODEC_H265;
	}
	return WFB_CODEC_H264;
}

static void feed_annexb(struct wfb_video *v, const uint8_t *buf, size_t len, uint64_t now_ms)
{
	size_t pos = 0;
	size_t sc = 0;

	while (pos < len) {
		if (!has_start_code(buf + pos, len - pos, &sc)) {
			pos++;
			continue;
		}
		size_t nal_start = pos + sc;
		size_t next = nal_start;

		while (next < len) {
			size_t nsc = 0;

			if (has_start_code(buf + next, len - next, &nsc))
				break;
			next++;
		}
		if (next > nal_start) {
			enum wfb_codec c = sniff_annexb_codec(v, buf + nal_start, next - nal_start);

			emit_nal(v, c, buf + nal_start, next - nal_start,
				 (uint32_t)(now_ms & 0xffffffffu), (next >= len), now_ms);
		}
		pos = next;
	}
}

/* ---- RTP H.264 (RFC 6184) & H.265 (RFC 7798) Depacketizer ------------------------------------ */

static enum wfb_codec sniff_rtp_codec(struct wfb_video *v, const uint8_t *pl, size_t len)
{
	if (v->forced_codec != WFB_CODEC_UNKNOWN)
		return v->forced_codec;
	if (len == 0)
		return WFB_CODEC_H264;
	uint8_t b0 = pl[0];
	uint8_t h264_t = (uint8_t)(b0 & 0x1fu);

	if (len >= 2u && (b0 & 0x80u) == 0) {
		uint8_t h265_t = (uint8_t)((b0 >> 1) & 0x3fu);
		uint8_t tid = (uint8_t)(pl[1] & 0x07u);

		/* Unambiguous H.265 parameter sets (VPS=32, SPS=33, PPS=34) or AP(48)/FU(49) */
		if (tid >= 1u && (h265_t == 32u || h265_t == 33u || h265_t == 34u || h265_t == 48u))
			return WFB_CODEC_H265;
		if (tid >= 1u && h265_t == 49u && len >= 3u) {
			/* H.265 FU has (b0 & 0x1f)==2 (rare H.264 DPA) and tid=1 */
			if (v->codec == WFB_CODEC_H265 || v->vps_len > 0 ||
			    (pl[1] == 0x01u && ((pl[2] & 0x3fu) <= 34u)))
				return WFB_CODEC_H265;
		}
	}
	if (v->codec != WFB_CODEC_UNKNOWN)
		return v->codec;
	if (h264_t == 7u || h264_t == 8u || h264_t == 5u || h264_t == 24u || h264_t == 28u)
		return WFB_CODEC_H264;
	return WFB_CODEC_H264;
}

static void feed_rtp_h264(struct wfb_video *v, const uint8_t *pl, size_t len,
			  uint32_t pts_ms, int marker, uint64_t now_ms)
{
	if (len == 0)
		return;
	uint8_t hdr = pl[0];

	if (hdr & 0x80u) /* forbidden_zero_bit must be 0 */
		return;
	uint8_t ntype = (uint8_t)(hdr & 0x1fu);

	if (ntype >= 1u && ntype <= 23u) {
		v->fu_active = 0;
		emit_nal(v, WFB_CODEC_H264, pl, len, pts_ms, marker, now_ms);
	} else if (ntype == 24u) {
		/* STAP-A: multiple [be16 size][nal] */
		v->fu_active = 0;
		size_t pos = 1u;

		while (pos + 2u <= len) {
			uint16_t nsz = rd_be16(pl + pos);

			pos += 2u;
			if (nsz == 0 || pos + nsz > len)
				break;
			emit_nal(v, WFB_CODEC_H264, pl + pos, nsz, pts_ms,
				 marker && (pos + nsz == len), now_ms);
			pos += nsz;
		}
	} else if (ntype == 28u && len >= 2u) {
		/* FU-A fragmented NAL */
		uint8_t fu_hdr = pl[1];
		int start = (fu_hdr & 0x80u) != 0;
		int end   = (fu_hdr & 0x40u) != 0;
		uint8_t orig_type = (uint8_t)(fu_hdr & 0x1fu);
		const uint8_t *frag = pl + 2u;
		size_t flen = len - 2u;

		if (start) {
			v->fu_active = 1;
			v->fu_codec = WFB_CODEC_H264;
			v->fu_nal_type = orig_type;
			v->fu_pts_ms = pts_ms;
			v->fu_buf[0] = (uint8_t)((hdr & 0xe0u) | orig_type);
			v->fu_len = 1u;
		}
		if (!v->fu_active || v->fu_codec != WFB_CODEC_H264 || orig_type != v->fu_nal_type) {
			if (!start)
				v->fu_active = 0;
			return;
		}
		if (v->fu_len + flen > WFB_MAX_NAL_SIZE) {
			v->fu_active = 0;
			return;
		}
		if (flen > 0) {
			memcpy(v->fu_buf + v->fu_len, frag, flen);
			v->fu_len += flen;
		}
		if (end) {
			v->fu_active = 0;
			emit_nal(v, WFB_CODEC_H264, v->fu_buf, v->fu_len, v->fu_pts_ms,
				 marker, now_ms);
		}
	}
}

static void feed_rtp_h265(struct wfb_video *v, const uint8_t *pl, size_t len,
			  uint32_t pts_ms, int marker, uint64_t now_ms)
{
	if (len < 2u || (pl[0] & 0x80u) != 0)
		return;
	uint8_t ntype = (uint8_t)((pl[0] >> 1) & 0x3fu);

	if (ntype <= 47u) {
		v->fu_active = 0;
		emit_nal(v, WFB_CODEC_H265, pl, len, pts_ms, marker, now_ms);
	} else if (ntype == 48u) {
		/* AP (Aggregation Packet): multiple [be16 size][nal] */
		v->fu_active = 0;
		size_t pos = 2u;

		while (pos + 2u <= len) {
			uint16_t nsz = rd_be16(pl + pos);

			pos += 2u;
			if (nsz < 2u || pos + nsz > len)
				break;
			emit_nal(v, WFB_CODEC_H265, pl + pos, nsz, pts_ms,
				 marker && (pos + nsz == len), now_ms);
			pos += nsz;
		}
	} else if (ntype == 49u && len >= 3u) {
		/* FU (Fragmentation Unit) */
		uint8_t fu_hdr = pl[2];
		int start = (fu_hdr & 0x80u) != 0;
		int end   = (fu_hdr & 0x40u) != 0;
		uint8_t orig_type = (uint8_t)(fu_hdr & 0x3fu);
		const uint8_t *frag = pl + 3u;
		size_t flen = len - 3u;

		if (start) {
			v->fu_active = 1;
			v->fu_codec = WFB_CODEC_H265;
			v->fu_nal_type = orig_type;
			v->fu_pts_ms = pts_ms;
			v->fu_buf[0] = (uint8_t)((pl[0] & 0x81u) | (orig_type << 1));
			v->fu_buf[1] = pl[1];
			v->fu_len = 2u;
		}
		if (!v->fu_active || v->fu_codec != WFB_CODEC_H265 || orig_type != v->fu_nal_type) {
			if (!start)
				v->fu_active = 0;
			return;
		}
		if (v->fu_len + flen > WFB_MAX_NAL_SIZE) {
			v->fu_active = 0;
			return;
		}
		if (flen > 0) {
			memcpy(v->fu_buf + v->fu_len, frag, flen);
			v->fu_len += flen;
		}
		if (end) {
			v->fu_active = 0;
			emit_nal(v, WFB_CODEC_H265, v->fu_buf, v->fu_len, v->fu_pts_ms,
				 marker, now_ms);
		}
	}
}

void wfb_video_feed_packet(struct wfb_video *v, const uint8_t *pkt, size_t len, uint64_t now_ms)
{
	if (!v || !pkt || len < 3u)
		return;
	size_t sc = 0;

	if (has_start_code(pkt, len, &sc)) {
		feed_annexb(v, pkt, len, now_ms);
		return;
	}

	/* RFC 3550 RTP packet */
	if (len < 12u || (pkt[0] >> 6) != 2u)
		return;
	uint8_t cc = (uint8_t)(pkt[0] & 0x0fu);
	int has_pad = (pkt[0] & 0x20u) != 0;
	int has_ext = (pkt[0] & 0x10u) != 0;
	int marker  = (pkt[1] & 0x80u) != 0;
	uint16_t seq = rd_be16(pkt + 2);
	uint32_t rtp_ts = rd_be32(pkt + 4);
	size_t hdr_len = 12u + (size_t)cc * 4u;

	if (hdr_len > len)
		return;
	if (has_ext) {
		if (hdr_len + 4u > len)
			return;
		uint16_t ext_words = rd_be16(pkt + hdr_len + 2u);

		hdr_len += 4u + (size_t)ext_words * 4u;
		if (hdr_len > len)
			return;
	}
	size_t pl_len = len - hdr_len;

	if (has_pad) {
		if (pl_len == 0)
			return;
		uint8_t pad = pkt[len - 1u];

		if (pad == 0 || (size_t)pad > pl_len)
			return;
		pl_len -= pad;
	}
	if (pl_len == 0)
		return;

	v->rtp_packets++;
	if (v->have_seq) {
		uint16_t delta = (uint16_t)(seq - v->last_seq);

		if (delta == 0)
			return; /* duplicate RTP packet */
		if (delta > 1u && delta < 1000u) {
			v->rtp_lost += (uint64_t)(delta - 1u);
			v->fu_active = 0; /* discard broken FU on sequence gap */
		}
	}
	v->have_seq = 1;
	v->last_seq = seq;
	v->last_rtp_ts = rtp_ts;
	v->have_rtp_ts = 1;

	uint32_t pts_ms = rtp_ts / 90u;
	const uint8_t *pl = pkt + hdr_len;
	enum wfb_codec codec = sniff_rtp_codec(v, pl, pl_len);

	if (codec == WFB_CODEC_H265)
		feed_rtp_h265(v, pl, pl_len, pts_ms, marker, now_ms);
	else
		feed_rtp_h264(v, pl, pl_len, pts_ms, marker, now_ms);
}

/* ---- Valid Minimal H.264 Baseline 128x96 I_PCM Synthesizer (--demo) -------------------------- */

struct bw {
	uint8_t *buf;
	size_t cap;
	size_t bit_pos;
	int overflow;
};

static void bw_put_bit(struct bw *b, unsigned bit)
{
	size_t byte_i = b->bit_pos >> 3;

	if (byte_i >= b->cap) {
		b->overflow = 1;
		return;
	}
	if ((b->bit_pos & 7u) == 0)
		b->buf[byte_i] = 0;
	if (bit & 1u)
		b->buf[byte_i] |= (uint8_t)(1u << (7u - (b->bit_pos & 7u)));
	b->bit_pos++;
}

static void bw_put_bits(struct bw *b, uint32_t val, unsigned n)
{
	for (unsigned i = n; i > 0; i--)
		bw_put_bit(b, (val >> (i - 1u)) & 1u);
}

static void bw_put_ue(struct bw *b, uint32_t v)
{
	uint32_t x = v + 1u;
	unsigned bits = 0;

	for (uint32_t t = x; t > 0; t >>= 1)
		bits++;
	for (unsigned i = 1; i < bits; i++)
		bw_put_bit(b, 0);
	bw_put_bits(b, x, bits);
}

static void bw_put_se(struct bw *b, int32_t v)
{
	uint32_t u = (v <= 0) ? (uint32_t)(-2 * v) : (uint32_t)(2 * v - 1);

	bw_put_ue(b, u);
}

static void bw_align_zero(struct bw *b)
{
	while (b->bit_pos & 7u)
		bw_put_bit(b, 0);
}

static size_t bw_finish_rbsp(struct bw *b)
{
	bw_put_bit(b, 1);
	bw_align_zero(b);
	return b->overflow ? 0 : (b->bit_pos >> 3);
}

static size_t rbsp_to_ebsp_nal(uint8_t nal_hdr, const uint8_t *rbsp, size_t rlen,
			       uint8_t *out, size_t cap)
{
	if (!out || cap < 2u || rlen == 0)
		return 0;
	size_t o = 0;
	int zeros = 0;

	out[o++] = nal_hdr;
	for (size_t i = 0; i < rlen; i++) {
		if (zeros == 2 && rbsp[i] <= 3u) {
			if (o >= cap)
				return 0;
			out[o++] = 0x03u;
			zeros = 0;
		}
		if (o >= cap)
			return 0;
		out[o++] = rbsp[i];
		zeros = (rbsp[i] == 0) ? (zeros + 1) : 0;
	}
	return o;
}

size_t wfb_demo_build_sps(uint8_t *out, size_t cap)
{
	uint8_t rbsp[64];
	struct bw bw = { .buf = rbsp, .cap = sizeof(rbsp) };

	bw_put_bits(&bw, 66u, 8);   /* profile_idc = Baseline (66) */
	bw_put_bits(&bw, 0xe0u, 8); /* constraint_set0|1|2 */
	bw_put_bits(&bw, 30u, 8);   /* level_idc = 3.0 */
	bw_put_ue(&bw, 0);          /* sps_id */
	bw_put_ue(&bw, 0);          /* log2_max_frame_num_minus4 */
	bw_put_ue(&bw, 2);          /* pic_order_cnt_type = 2 */
	bw_put_ue(&bw, 1);          /* max_num_ref_frames */
	bw_put_bit(&bw, 0);         /* gaps_in_frame_num_value_allowed_flag */
	bw_put_ue(&bw, 7);          /* pic_width_in_mbs_minus1 = 7 -> 128 px */
	bw_put_ue(&bw, 5);          /* pic_height_in_map_units_minus1 = 5 -> 96 px */
	bw_put_bit(&bw, 1);         /* frame_mbs_only_flag */
	bw_put_bit(&bw, 1);         /* direct_8x8_inference_flag */
	bw_put_bit(&bw, 0);         /* frame_cropping_flag */
	bw_put_bit(&bw, 0);         /* vui_parameters_present_flag */
	size_t rlen = bw_finish_rbsp(&bw);

	return rbsp_to_ebsp_nal(0x67u, rbsp, rlen, out, cap);
}

size_t wfb_demo_build_pps(uint8_t *out, size_t cap)
{
	uint8_t rbsp[32];
	struct bw bw = { .buf = rbsp, .cap = sizeof(rbsp) };

	bw_put_ue(&bw, 0);          /* pps_id */
	bw_put_ue(&bw, 0);          /* sps_id */
	bw_put_bit(&bw, 0);         /* entropy_coding_mode_flag (CAVLC) */
	bw_put_bit(&bw, 0);         /* bottom_field_pic_order_in_frame_present_flag */
	bw_put_ue(&bw, 0);          /* num_slice_groups_minus1 */
	bw_put_ue(&bw, 0);          /* num_ref_idx_l0_default_active_minus1 */
	bw_put_ue(&bw, 0);          /* num_ref_idx_l1_default_active_minus1 */
	bw_put_bit(&bw, 0);         /* weighted_pred_flag */
	bw_put_bits(&bw, 0, 2);     /* weighted_bipred_idc */
	bw_put_se(&bw, 0);          /* pic_init_qp_minus26 */
	bw_put_se(&bw, 0);          /* pic_init_qs_minus26 */
	bw_put_se(&bw, 0);          /* chroma_qp_index_offset */
	bw_put_bit(&bw, 0);         /* deblocking_filter_control_present_flag */
	bw_put_bit(&bw, 0);         /* constrained_intra_pred_flag */
	bw_put_bit(&bw, 0);         /* redundant_pic_cnt_present_flag */
	size_t rlen = bw_finish_rbsp(&bw);

	return rbsp_to_ebsp_nal(0x68u, rbsp, rlen, out, cap);
}

size_t wfb_demo_build_idr(uint8_t *out, size_t cap, uint32_t frame_idx)
{
	/* 8x6 macroblocks (128x96) of I_PCM color bars + moving telemetry stripe */
	static const uint8_t bar_y[8]  = { 210, 195, 170, 145, 106,  81,  51,  28 };
	static const uint8_t bar_cb[8] = { 128,  44, 156,  72, 184, 100, 212, 128 };
	static const uint8_t bar_cr[8] = { 128, 142,  44,  58, 198, 212, 114, 128 };

	/* 48 MBs * 386 bytes + header < 19000 bytes; write directly into out+1 then escape in-place?
	 * Keep stack tiny: write header + MBs directly into out (pixels are in [28..235], never 0x00,
	 * and we only need 0x03 escaping if two zero bytes occur in header/UE!). */
	if (!out || cap < 19200u)
		return 0;

	/* First build tiny slice header into stack buf */
	uint8_t hdr[32];
	struct bw bw = { .buf = hdr, .cap = sizeof(hdr) };

	bw_put_ue(&bw, 0);                    /* first_mb_in_slice */
	bw_put_ue(&bw, 7);                    /* slice_type = I (all) */
	bw_put_ue(&bw, 0);                    /* pic_parameter_set_id */
	bw_put_bits(&bw, 0, 4);               /* frame_num = 0 for IDR */
	bw_put_ue(&bw, frame_idx & 0x3fu);    /* idr_pic_id */
	bw_put_bit(&bw, 0);                   /* no_output_of_prior_pics_flag */
	bw_put_bit(&bw, 0);                   /* long_term_reference_flag */
	bw_put_se(&bw, 0);                    /* slice_qp_delta */

	/* We emit all 48 macroblocks directly using a streaming bit/byte writer into out */
	/* Copy slice header bits into out + 1 with EBSP escaping at end? Better: since we can
	 * write directly to a caller-provided cap>=19200 buffer, use out+1 as RBSP scratch,
	 * wait: escaping needs at most ~64 extra bytes, so check zero runs on the fly! */
	size_t o = 0;

	out[o++] = 0x65u; /* IDR NAL header */
	/* Flush slice header bytes with bit continuity into a small working state */
	uint32_t bitbuf = 0;
	int bitcnt = 0;
	int zeros = 0;

#define EMIT_BYTE(bval) do { \
	uint8_t _bv = (uint8_t)(bval); \
	if (zeros == 2 && _bv <= 3u) { \
		if (o >= cap) return 0; \
		out[o++] = 0x03u; \
		zeros = 0; \
	} \
	if (o >= cap) return 0; \
	out[o++] = _bv; \
	zeros = (_bv == 0) ? (zeros + 1) : 0; \
} while (0)

#define PUT_BIT(bval) do { \
	bitbuf = (bitbuf << 1) | ((uint32_t)(bval) & 1u); \
	bitcnt++; \
	if (bitcnt == 8) { \
		EMIT_BYTE(bitbuf & 0xffu); \
		bitcnt = 0; \
		bitbuf = 0; \
	} \
} while (0)

	for (size_t i = 0; i < bw.bit_pos; i++) {
		unsigned b = (hdr[i >> 3] >> (7u - (i & 7u))) & 1u;

		PUT_BIT(b);
	}

	uint32_t bar_shift = (frame_idx / 4u) & 7u;
	uint32_t sweep_row = (frame_idx * 2u) % 96u;

	for (unsigned mby = 0; mby < 6u; mby++) {
		for (unsigned mbx = 0; mbx < 8u; mbx++) {
			/* ue(25) = 26 = 0b11010 -> 4 zeros + 11010 = 000011010 (9 bits) */
			PUT_BIT(0); PUT_BIT(0); PUT_BIT(0); PUT_BIT(0);
			PUT_BIT(1); PUT_BIT(1); PUT_BIT(0); PUT_BIT(1); PUT_BIT(0);
			/* pcm_alignment_zero_bit until byte-aligned */
			while (bitcnt != 0)
				PUT_BIT(0);

			unsigned ci = (mbx + bar_shift) & 7u;
			uint8_t yv = bar_y[ci];
			uint8_t cb = bar_cb[ci];
			uint8_t cr = bar_cr[ci];

			for (unsigned r = 0; r < 16u; r++) {
				unsigned py = mby * 16u + r;
				int is_bar = (py >= sweep_row && py < sweep_row + 4u);
				uint8_t yrow = is_bar ? 235u : yv;

				for (unsigned c = 0; c < 16u; c++)
					EMIT_BYTE(yrow);
			}
			for (unsigned i = 0; i < 64u; i++)
				EMIT_BYTE(cb);
			for (unsigned i = 0; i < 64u; i++)
				EMIT_BYTE(cr);
		}
	}
	/* RBSP trailing bits */
	PUT_BIT(1);
	while (bitcnt != 0)
		PUT_BIT(0);

#undef PUT_BIT
#undef EMIT_BYTE
	return o;
}
