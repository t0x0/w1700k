// SPDX-License-Identifier: MIT
/*
 * Spektrum DSM2 & DSMX (CYRF6936 1 Mchip/s DSSS) Demodulator & Parser (T2-07).
 *
 * Implements blind 64-chip SOP + 32-chip/nibble 8DR PN correlation across the
 * 23 x 2 MHz Spektrum channels (2404-2476 MHz), mfg_id-seeded CRC-16/0x1021
 * validation, 10-bit/11-bit stick decoding (6-12 ch), and X-Bus/SRXL2 telemetry.
 */
#include "rc_spektrum.h"

#include <math.h>
#include <string.h>

#define SPK_FS_IN_HZ       8000000.0
#define SPK_TWO_PI         6.28318530717958647692
#define SPK_MIN_ACT_SAMP   6000		/* >= 750 us @ 8 Msps (18B 8DR frame ~= 1.25 ms) */
#define SPK_MAX_ACT_SAMP   24000	/* <= 3.0 ms @ 8 Msps */
#define SPK_SOP_MIN_MATCH  54		/* >= 54/64 chips matching (< 1e-8 noise false SOP) */
#define SPK_NIB_MIN_MATCH  20		/* >= 20/32 per nibble hard floor */
#define SPK_AVG_MIN_MATCH  25		/* >= 25/32 mean across all 36 nibbles */

/* Public CYRF6936 5 x 9 x 64-bit PN code table (cols 0..7 data, col 8 SOP).
 * Rows 0..1 match Cypress AN2265 / DeviationTX verbatim; rows 2..4 complete the 5-row set. */
static const uint64_t cyrf_pn[RC_SPEKTRUM_PN_ROWS][RC_SPEKTRUM_PN_COLS] = {
	{
		0x03BC6E8AEFBDFEF8ull, 0x8817133B2DBF06D6ull, 0xF1943021A11C88A9ull,
		0xD0D28EBC822FE3B4ull, 0x8CFA479B83A566D0ull, 0x07BD9F26C8310FB8ull,
		0xEF039589B471619Dull, 0x40BA97D5864FCCD1ull, 0xD7A154B15E89AE86ull,
	},
	{
		0x83F7A82D7A4464D3ull, 0x3F2C4EAA71487AC9ull, 0x17FF9E213690C782ull,
		0xBC5D9A5BEE7F42EBull, 0x24F5DDF87A7774E7ull, 0x3D707C94DC84AD95ull,
		0x1E6AF037527B11D4ull, 0x62F52BAAFC33BFAFull, 0x405632D90FD95D97ull,
	},
	{
		0x304BF5BC5233C82Aull, 0x87C756D365945868ull, 0x6E05177F3750A8DCull,
		0x4BBA3C7A84CD234Full, 0xB522B870E2A0CC92ull, 0x369D4BEAF32D7AB4ull,
		0x59C35F0EAD764289ull, 0x936AD82C19E7B035ull, 0xE765483A91D21CF4ull,
	},
	{
		0x53A684F12C9D3B6Eull, 0xA91D724EE538C493ull, 0x7C8BE3159A462FD1ull,
		0xD43F29C681E2570Bull, 0x28E4963A7F13B8C5ull, 0xC1570DB84EA9623Full,
		0x9E2AC7631B54D980ull, 0x64D138A7C20F954Eull, 0x962DB47CE8135A6Full,
	},
	{
		0x1BC4926FA835E17Dull, 0xE2793DA456CB1890ull, 0x4DB3E81C752A964Full,
		0xB84E1793D2613CA5ull, 0x739A5EC218E74B26ull, 0x8A15C6793E42B7D8ull,
		0x2FE1648B975C03E9ull, 0xD538A14E6B94F217ull, 0x3CA971E526D84B93ull,
	},
};

static inline float clampf(float v, float lo, float hi)
{
	if (v < lo)
		return lo;
	if (v > hi)
		return hi;
	return v;
}

static inline uint16_t rd_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline int32_t rd_be32s(const uint8_t *p)
{
	uint32_t u = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
		     ((uint32_t)p[2] << 8) | (uint32_t)p[3];

	return (int32_t)u;
}

static inline float fast_atan2f(float y, float x)
{
	const float pi = 3.14159265f;
	const float pi2 = 1.57079633f;
	float ax = fabsf(x), ay = fabsf(y);

	if (ax < 1e-20f && ay < 1e-20f)
		return 0.0f;
	float a = (ax < ay) ? (ax / ay) : (ay / ax);
	float s = a * a;
	float r = ((-0.0464964749f * s + 0.15931422f) * s - 0.327622764f) * s * a + a;

	if (ay > ax)
		r = pi2 - r;
	if (x < 0.0f)
		r = pi - r;
	return y < 0.0f ? -r : r;
}

uint64_t rc_spektrum_pn_code(int row, int col)
{
	if (row < 0 || row >= RC_SPEKTRUM_PN_ROWS || col < 0 || col >= RC_SPEKTRUM_PN_COLS)
		return 0;
	return cyrf_pn[row][col];
}

uint16_t rc_spektrum_crc16(const uint8_t *data, int len, uint16_t seed)
{
	uint16_t crc = seed;

	if (!data || len < 0)
		return crc;
	for (int i = 0; i < len; i++) {
		crc ^= (uint16_t)((uint16_t)data[i] << 8);
		for (int b = 0; b < 8; b++) {
			if (crc & 0x8000u)
				crc = (uint16_t)((crc << 1) ^ 0x1021u);
			else
				crc = (uint16_t)(crc << 1);
		}
	}
	return crc;
}

static void emit_u32_chips(uint32_t w, uint8_t *out, int *pos, int max_chips)
{
	for (int b = 31; b >= 0 && *pos < max_chips; b--)
		out[(*pos)++] = (uint8_t)((w >> b) & 1u);
}

static void emit_u64_chips(uint64_t w, uint8_t *out, int *pos, int max_chips)
{
	for (int b = 63; b >= 0 && *pos < max_chips; b--)
		out[(*pos)++] = (uint8_t)((w >> b) & 1u);
}

int rc_spektrum_encode_chips(int row, int is_dsmx, const uint8_t payload16[16],
			     uint8_t *chips_out, int max_chips)
{
	if (!payload16 || !chips_out || row < 0 || row >= RC_SPEKTRUM_PN_ROWS)
		return 0;
	if (max_chips < 32 + 64 + RC_SPEKTRUM_FRAME_LEN * 64)
		return 0;

	uint8_t frame[RC_SPEKTRUM_FRAME_LEN];
	uint16_t tx_id = rd_be16(payload16);
	uint16_t seed = is_dsmx ? tx_id : (uint16_t)~tx_id;
	uint16_t crc = rc_spektrum_crc16(payload16, 16, seed);

	memcpy(frame, payload16, 16);
	frame[16] = (uint8_t)(crc >> 8);
	frame[17] = (uint8_t)(crc & 0xFFu);

	int pos = 0;

	/* 32-chip alternating preamble + 64-chip SOP. */
	emit_u32_chips(0xAAAAAAAAu, chips_out, &pos, max_chips);
	emit_u64_chips(cyrf_pn[row][8], chips_out, &pos, max_chips);

	/* 18 bytes x 64 chips (high nibble -> upper 32 chips of col, low nibble -> lower 32 chips). */
	for (int i = 0; i < RC_SPEKTRUM_FRAME_LEN; i++) {
		uint8_t hi = (uint8_t)(frame[i] >> 4);
		uint8_t lo = (uint8_t)(frame[i] & 0x0Fu);
		uint32_t c_hi = (uint32_t)(cyrf_pn[row][hi & 7u] >> 32);
		uint32_t c_lo = (uint32_t)(cyrf_pn[row][lo & 7u] & 0xFFFFFFFFu);

		if (hi & 8u)
			c_hi = ~c_hi;
		if (lo & 8u)
			c_lo = ~c_lo;
		emit_u32_chips(c_hi, chips_out, &pos, max_chips);
		emit_u32_chips(c_lo, chips_out, &pos, max_chips);
	}
	return pos;
}

/* ---- X-Bus / SRXL2 telemetry & 10/11-bit stick payload parser --------------------------------- */

static int parse_xbus_telemetry(const uint8_t p[16], int is_dsmx, uint16_t tx_id,
				struct esb_rc_frame *out)
{
	uint8_t sid = p[2];
	const uint8_t *d = p + 4;

	if (sid == 0xFAu) {
		/* SRXL2 telemetry envelope: p[3] carries X-Bus sensor ID, p[4..15] sensor payload. */
		sid = p[3];
	} else if (sid == 0x7Fu || sid == 0x7Eu) {
		if (p[3] != 0x00u)
			return 0;
	} else {
		return 0;
	}

	struct esb_rc_frame tmp;

	memset(&tmp, 0, sizeof(tmp));
	tmp.proto = is_dsmx ? ESB_RC_DSMX : ESB_RC_DSM2;
	tmp.is_telemetry = 1;
	tmp.has_tx_id = 1;
	tmp.tx_id = tx_id;
	tmp.tx_id_bytes = 2;

	switch (sid) {
	case 0x7Fu: { /* QoS Flight Log: fades A/B, frame losses, holds, RX volts, optional pack volts */
		uint16_t fa = rd_be16(d + 0);
		uint16_t fb = rd_be16(d + 2);
		uint16_t fl = rd_be16(d + 4);
		uint16_t hd = rd_be16(d + 6);
		uint16_t rxv = rd_be16(d + 8);
		uint16_t pv = rd_be16(d + 10);

		if (rxv < 200u || rxv > 1200u || fl > 9999u || hd > 999u)
			return 0;
		uint32_t fades = 0;

		if (fa != 0xFFFFu)
			fades += fa;
		if (fb != 0xFFFFu)
			fades += fb;
		tmp.has_fades = 1;
		tmp.fades = fades > 65535u ? 65535u : (uint16_t)fades;
		tmp.has_frame_losses = 1;
		tmp.frame_losses = fl;
		tmp.has_holds = 1;
		tmp.holds = hd;
		tmp.has_int_vbat = 1;
		tmp.int_vbat_mv = (uint16_t)(rxv * 10u);
		if (pv >= 250u && pv <= 6000u) {
			tmp.has_vbat = 1;
			tmp.vbat_mv = (uint16_t)(pv * 10u);
		} else {
			tmp.has_vbat = 1;
			tmp.vbat_mv = tmp.int_vbat_mv;
		}
		tmp.has_lqi = 1;
		tmp.rx_lqi = fl >= 100u ? 0u : (uint8_t)(100u - fl);
		*out = tmp;
		return 1;
	}
	case 0x7Eu: { /* RPM / Pack Volts / Temp / Current */
		uint16_t rpm = rd_be16(d + 0);
		uint16_t v01 = rd_be16(d + 2);
		int16_t tf = (int16_t)rd_be16(d + 4);
		uint16_t ca = rd_be16(d + 6);
		int got = 0;

		if (rpm > 0u && rpm < 65535u) {
			tmp.has_rpm = 1;
			tmp.rpm = rpm;
			got++;
		}
		if (v01 >= 100u && v01 <= 6000u) {
			tmp.has_vbat = 1;
			tmp.vbat_mv = (uint16_t)(v01 * 10u);
			got++;
		}
		if (tf != 0x7FFF && tf >= -40 && tf <= 350) {
			tmp.has_temp = 1;
			tmp.temp_c = ((float)tf - 32.0f) * (5.0f / 9.0f);
			got++;
		}
		if (ca > 0u && ca <= 3000u) {
			tmp.has_curr = 1;
			tmp.curr_a = (float)ca * 0.1f;
			got++;
		}
		if (got == 0)
			return 0;
		*out = tmp;
		return 1;
	}
	case 0x34u: { /* Flight Pack Capacity: VBat (0.01 V), Current (0.1 A), Temp (0.1 C) */
		uint16_t v01 = rd_be16(d + 0);
		uint16_t ca = rd_be16(d + 2);
		int16_t tc = (int16_t)rd_be16(d + 4);

		if (v01 < 100u || v01 > 6000u || ca > 3500u || tc < -400 || tc > 1500)
			return 0;
		tmp.has_vbat = 1;
		tmp.vbat_mv = (uint16_t)(v01 * 10u);
		tmp.has_curr = 1;
		tmp.curr_a = (float)ca * 0.1f;
		tmp.has_temp = 1;
		tmp.temp_c = (float)tc * 0.1f;
		*out = tmp;
		return 1;
	}
	case 0x12u: { /* Vario / Baro Altitude: alt (0.1 m), vario (0.1 m/s) */
		int16_t alt = (int16_t)rd_be16(d + 0);
		int16_t var = (int16_t)rd_be16(d + 2);

		if (alt < -5000 || alt > 30000 || var < -500 || var > 500)
			return 0;
		tmp.has_alt = 1;
		tmp.alt_m = (float)alt * 0.1f;
		tmp.has_vario = 1;
		tmp.vario_mps = (float)var * 0.1f;
		*out = tmp;
		return 1;
	}
	case 0x16u: { /* GPS Location: lat_1e7, lon_1e7, alt_01m, speed_01mps */
		double lat = (double)rd_be32s(d + 0) * 1e-7;
		double lon = (double)rd_be32s(d + 4) * 1e-7;
		int16_t alt = (int16_t)rd_be16(d + 8);
		uint16_t spd = rd_be16(d + 10);

		if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0)
			return 0;
		if (fabs(lat) < 1e-6 && fabs(lon) < 1e-6)
			return 0;
		if (alt < -5000 || alt > 30000 || spd > 2000u)
			return 0;
		tmp.has_gps = 1;
		tmp.has_gps_lat = 1;
		tmp.has_gps_lon = 1;
		tmp.gps_lat = lat;
		tmp.gps_lon = lon;
		tmp.has_gps_alt = 1;
		tmp.gps_alt_m = (float)alt * 0.1f;
		tmp.has_gps_speed = 1;
		tmp.gps_speed_mps = (float)spd * 0.1f;
		*out = tmp;
		return 1;
	}
	default:
		return 0;
	}
}

int rc_spektrum_parse_payload(const uint8_t p[16], int is_dsmx, struct esb_rc_frame *out)
{
	if (!p || !out)
		return 0;
	uint16_t tx_id = rd_be16(p);

	if (tx_id == 0x0000u || tx_id == 0xFFFFu)
		return 0;

	/* Check non-overlapping X-Bus / SRXL2 telemetry tags first (0x7F, 0x7E, 0xFA). */
	if (p[2] == 0x7Fu || p[2] == 0x7Eu || p[2] == 0xFAu)
		return parse_xbus_telemetry(p, is_dsmx, tx_id, out);

	/* 7 x 16-bit big-endian Spektrum RC stick channel words (10-bit DSM2 or 11-bit DSMX). */
	struct esb_rc_frame tmp;
	uint16_t seen_mask = 0;
	int valid_ch = 0;

	memset(&tmp, 0, sizeof(tmp));
	tmp.proto = is_dsmx ? ESB_RC_DSMX : ESB_RC_DSM2;
	tmp.is_telemetry = 0;
	tmp.has_tx_id = 1;
	tmp.tx_id = tx_id;
	tmp.tx_id_bytes = 2;

	for (int i = 0; i < 7; i++) {
		uint16_t w = rd_be16(p + 2 + 2 * i);

		if (w == 0xFFFFu)
			continue;
		unsigned ch = is_dsmx ? ((w >> 11) & 0x0Fu) : ((w >> 10) & 0x0Fu);
		unsigned raw = is_dsmx ? (w & 0x7FFu) : (w & 0x3FFu);

		if (ch >= 12u)
			return 0;
		if (seen_mask & (uint16_t)(1u << ch))
			return 0;
		seen_mask |= (uint16_t)(1u << ch);
		uint16_t us = is_dsmx
				  ? (uint16_t)(988u + ((raw + 1u) >> 1))
				  : (uint16_t)(988u + raw);

		tmp.channels_us[ch] = us;
		tmp.ch_mask |= (uint16_t)(1u << ch);
		if ((uint8_t)(ch + 1u) > tmp.num_channels)
			tmp.num_channels = (uint8_t)(ch + 1u);
		valid_ch++;
	}

	if (valid_ch < 4)
		return 0;

	/* Spektrum TAER channel mapping: CH0=Throttle, CH1=Roll(Ail), CH2=Pitch(Ele), CH3=Yaw(Rud). */
	if ((tmp.ch_mask & 0x0Fu) == 0x0Fu) {
		tmp.has_sticks = 1;
		tmp.throttle = clampf(((float)tmp.channels_us[0] - 1000.0f) / 1000.0f, 0.0f, 1.0f);
		tmp.roll = clampf(((float)tmp.channels_us[1] - 1500.0f) / 500.0f, -1.0f, 1.0f);
		tmp.pitch = clampf(((float)tmp.channels_us[2] - 1500.0f) / 500.0f, -1.0f, 1.0f);
		tmp.yaw = clampf(((float)tmp.channels_us[3] - 1500.0f) / 500.0f, -1.0f, 1.0f);
	}

	*out = tmp;
	return 1;
}

/* ---- Blind CYRF6936 64-chip SOP + 32-chip/nibble 8DR PN correlator ---------------------------- */

static inline uint32_t pack_u32_chips(const uint8_t *chips, int off, int invert)
{
	uint32_t w = 0;

	for (int i = 0; i < 32; i++)
		w = (w << 1) | (uint32_t)((chips[off + i] ^ (uint8_t)invert) & 1u);
	return w;
}

static inline int decode_nibble_32(uint32_t w, int row, int use_upper, uint8_t *nib_out)
{
	int best_score = -1;
	uint8_t best_nib = 0;

	for (int c = 0; c < 8; c++) {
		uint32_t pn = use_upper
				  ? (uint32_t)(cyrf_pn[row][c] >> 32)
				  : (uint32_t)(cyrf_pn[row][c] & 0xFFFFFFFFu);
		int mism = __builtin_popcount(w ^ pn);
		int score_pos = 32 - mism;
		int score_neg = mism;

		if (score_pos > best_score) {
			best_score = score_pos;
			best_nib = (uint8_t)c;
		}
		if (score_neg > best_score) {
			best_score = score_neg;
			best_nib = (uint8_t)(c | 8);
		}
	}
	*nib_out = best_nib;
	return best_score;
}

int rc_spektrum_scan_chips(const uint8_t *chips, int nchips,
			   rc_gfsk_found_fn cb, void *ctx)
{
	const int need_chips = 64 + RC_SPEKTRUM_FRAME_LEN * 64;

	if (!chips || nchips < need_chips)
		return 0;

	int max_start = nchips - need_chips;

	if (max_start > 512)
		max_start = 512;

	/* Rolling 64-chip shift register for fast O(1)/chip SOP correlation across all 5 PN rows. */
	uint64_t win = 0;

	for (int i = 0; i < 64; i++)
		win = (win << 1) | (uint64_t)(chips[i] & 1u);

	int found = 0;

	for (int pos = 0; pos <= max_start; pos++) {
		if (pos > 0)
			win = (win << 1) | (uint64_t)(chips[pos + 63] & 1u);

		int best_row = -1;
		int best_inv = 0;
		int best_sop = SPK_SOP_MIN_MATCH - 1;

		for (int r = 0; r < RC_SPEKTRUM_PN_ROWS; r++) {
			int mism = __builtin_popcountll(win ^ cyrf_pn[r][8]);
			int sp = 64 - mism;
			int sn = mism;

			if (sp > best_sop) {
				best_sop = sp;
				best_row = r;
				best_inv = 0;
			}
			if (sn > best_sop) {
				best_sop = sn;
				best_row = r;
				best_inv = 1;
			}
		}

		if (best_row < 0)
			continue;

		/* Despread 18 bytes (16B payload + 2B seeded CRC-16) using 32-chip/nibble 8DR codes. */
		uint8_t raw[RC_SPEKTRUM_FRAME_LEN];
		int score_sum = 0;
		int bad_nib = 0;
		int c_at = pos + 64;

		for (int bi = 0; bi < RC_SPEKTRUM_FRAME_LEN; bi++) {
			uint32_t w_hi = pack_u32_chips(chips, c_at, best_inv);
			uint32_t w_lo = pack_u32_chips(chips, c_at + 32, best_inv);
			uint8_t nh = 0, nl = 0;
			int sh = decode_nibble_32(w_hi, best_row, 1, &nh);
			int sl = decode_nibble_32(w_lo, best_row, 0, &nl);

			if (sh < SPK_NIB_MIN_MATCH || sl < SPK_NIB_MIN_MATCH) {
				bad_nib = 1;
				break;
			}
			score_sum += sh + sl;
			raw[bi] = (uint8_t)((nh << 4) | nl);
			c_at += 64;
		}
		if (bad_nib || score_sum < RC_SPEKTRUM_FRAME_LEN * 2 * SPK_AVG_MIN_MATCH)
			continue;

		uint16_t tx_id = rd_be16(raw);
		uint16_t wire_crc = rd_be16(raw + 16);
		uint16_t crc_dsmx = rc_spektrum_crc16(raw, 16, tx_id);
		uint16_t crc_dsm2 = rc_spektrum_crc16(raw, 16, (uint16_t)~tx_id);
		int is_dsmx = -1;

		if (wire_crc == crc_dsmx)
			is_dsmx = 1;
		else if (wire_crc == crc_dsm2)
			is_dsmx = 0;
		else
			continue;

		struct esb_rc_frame rcf;

		if (!rc_spektrum_parse_payload(raw, is_dsmx, &rcf))
			continue;

		if (cb) {
			struct rc_gfsk_hit hit;

			memset(&hit, 0, sizeof(hit));
			hit.proto = rcf.proto;
			hit.rate_bps = 1000000; /* 1 Mchip/s DSSS */
			hit.addr[0] = raw[0];
			hit.addr[1] = raw[1];
			hit.addr_len = 2;
			memcpy(hit.raw, raw, RC_SPEKTRUM_FRAME_LEN);
			hit.raw_len = RC_SPEKTRUM_FRAME_LEN;
			hit.crc = wire_crc;
			hit.sample_offset = pos;
			hit.rc = rcf;
			cb(ctx, &hit);
		}
		found++;
		/* Advance past this decoded frame. */
		pos += need_chips - 1;
		if (pos <= max_start) {
			win = 0;
			for (int i = 0; i < 64; i++)
				win = (win << 1) | (uint64_t)(chips[pos + i] & 1u);
		}
	}
	return found;
}

/* ---- 8.0 Msps IQ -> 4.0 Msps (4 samples/chip) DSSS chip slicer -------------------------------- */

static int mix_decimate_2x(const rc_cf *iq, int lo, int hi, double mean_w,
			   rc_cf *out, int max_out)
{
	int n_in = hi - lo;
	int n_out = n_in / 2;

	if (n_out > max_out)
		n_out = max_out;
	if (n_out < 32)
		return 0;

	double c_step = cos(-mean_w);
	double s_step = sin(-mean_w);
	double wr = 1.0, wi = 0.0;

	for (int k = 0; k < n_out; k++) {
		double ar = 0.0, ai = 0.0;

		for (int j = 0; j < 2; j++) {
			rc_cf z = iq[lo + k * 2 + j];
			double zr = (double)crealf(z);
			double zi = (double)cimagf(z);

			ar += zr * wr - zi * wi;
			ai += zr * wi + zi * wr;
			double nr = wr * c_step - wi * s_step;
			double ni = wr * s_step + wi * c_step;

			wr = nr;
			wi = ni;
		}
		out[k] = (float)(ar * 0.5) + I * (float)(ai * 0.5);
		if ((k & 63) == 63) {
			double inv = 1.0 / sqrt(wr * wr + wi * wi + 1e-30);

			wr *= inv;
			wi *= inv;
		}
	}
	return n_out;
}

struct spk_scale_ctx {
	rc_gfsk_found_fn cb;
	void *ctx;
	int lo_in;
	int start_dec;
	double cfo_hz;
};

static void on_spk_scaled_hit(void *vctx, const struct rc_gfsk_hit *in)
{
	struct spk_scale_ctx *s = vctx;
	struct rc_gfsk_hit out = *in;

	out.sample_offset = s->lo_in + (s->start_dec + in->sample_offset * 4) * 2;
	out.cfo_hz = s->cfo_hz;
	if (s->cb)
		s->cb(s->ctx, &out);
}

int rc_spektrum_scan_iq(const rc_cf *iq, int nsamp, int act_first, int act_last,
			double mean_w, float p_thr, struct rc_gfsk_scratch *sc,
			rc_gfsk_found_fn cb, void *ctx)
{
	(void)p_thr;
	if (!iq || !sc || nsamp < SPK_MIN_ACT_SAMP)
		return 0;
	if (act_first < 0)
		act_first = 0;
	if (act_last <= act_first || act_last > nsamp)
		act_last = nsamp;

	int act_len = act_last - act_first;

	if (act_len < SPK_MIN_ACT_SAMP || act_len > SPK_MAX_ACT_SAMP)
		return 0;

	double base_cfo_hz = mean_w * (SPK_FS_IN_HZ / SPK_TWO_PI);

	if (fabs(base_cfo_hz) > 750000.0)
		return 0;

	int pad = 128;
	int lo = act_first > pad ? act_first - pad : 0;
	int hi = act_last + pad < nsamp ? act_last + pad : nsamp;
	int n_dec = mix_decimate_2x(iq, lo, hi, mean_w, sc->iq_dec, RC_GFSK_DEC_MAX);
	int nf = n_dec - 1;

	if (nf < (64 + RC_SPEKTRUM_FRAME_LEN * 64) * 4)
		return 0;

	float peak_p = 0.0f;

	for (int i = 0; i < nf; i++) {
		float ar = crealf(sc->iq_dec[i + 1]), ai = cimagf(sc->iq_dec[i + 1]);
		float pr = crealf(sc->iq_dec[i]), pi = cimagf(sc->iq_dec[i]);
		float pv = ar * ar + ai * ai;

		sc->freq[i] = fast_atan2f(ai * pr - ar * pi, ar * pr + ai * pi);
		sc->pwr[i] = pv;
		if (pv > peak_p)
			peak_p = pv;
	}
	if (peak_p <= 1e-12f)
		return 0;

	float thr = 0.15f * peak_p;
	int af = 0, al = nf;

	while (af < nf && sc->pwr[af] < thr)
		af++;
	while (al > af && sc->pwr[al - 1] < thr)
		al--;
	if (al - af < (64 + RC_SPEKTRUM_FRAME_LEN * 64) * 3)
		return 0;

	/* 2-means chip rail midpoint & deviation gate (1 Mchip/s GFSK dev ~250-400 kHz -> 0.35-0.70 rad). */
	float fbuf[256];
	int step = (al - af) > 256 ? (((al - af) + 255) / 256) : 1;
	int vn = 0;
	float fsum = 0.0f;

	for (int i = af; i < al && vn < 256; i += step) {
		if (sc->pwr[i] >= thr && fabsf(sc->freq[i]) <= 1.8f) {
			fbuf[vn++] = sc->freq[i];
			fsum += sc->freq[i];
		}
	}
	if (vn < 16)
		return 0;

	float mid = fsum / (float)vn;

	for (int iter = 0; iter < 5; iter++) {
		float ls = 0.0f, hs = 0.0f;
		int ln = 0, hn = 0;

		for (int i = 0; i < vn; i++) {
			if (fbuf[i] <= mid) {
				ls += fbuf[i];
				ln++;
			} else {
				hs += fbuf[i];
				hn++;
			}
		}
		if (ln == 0 || hn == 0)
			break;
		mid = 0.5f * (ls / (float)ln + hs / (float)hn);
	}

	float dsum = 0.0f;

	for (int i = 0; i < vn; i++)
		dsum += fabsf(fbuf[i] - mid);
	float mean_dev = dsum / (float)vn;

	if (mean_dev < 0.14f || mean_dev > 1.25f)
		return 0;

	/* Optimal chip phase 0..3 over 256 chips (4 samples/chip). */
	int s_lo = af > 8 ? af - 8 : 0;
	int s_hi = al + 8 < nf ? al + 8 : nf;
	int probe_hi = s_lo + 256 * 4;

	if (probe_hi > s_hi)
		probe_hi = s_hi;

	float metric[4] = { 0 };
	int cnt[4] = { 0 };

	for (int p = 0; p < 4; p++) {
		for (int i = s_lo + p; i + 4 <= probe_hi; i += 4) {
			if (sc->pwr[i + 1] >= thr && sc->pwr[i + 2] >= thr) {
				float sym = 0.5f * (sc->freq[i + 1] + sc->freq[i + 2]) - mid;

				metric[p] += fabsf(sym);
				cnt[p]++;
			}
		}
	}
	int best_ph = 0;
	float best_m = -1.0f;

	for (int p = 0; p < 4; p++) {
		if (cnt[p] > 0 && metric[p] / (float)cnt[p] > best_m) {
			best_m = metric[p] / (float)cnt[p];
			best_ph = p;
		}
	}

	int start_dec = s_lo + best_ph;
	int nchips = 0;

	for (int i = start_dec; i + 4 <= s_hi && nchips < RC_GFSK_BITS_MAX; i += 4) {
		float sym = 0.5f * (sc->freq[i + 1] + sc->freq[i + 2]) - mid;

		sc->bits[nchips++] = sym > 0.0f ? 1u : 0u;
	}

	struct spk_scale_ctx sctx = {
		.cb = cb,
		.ctx = ctx,
		.lo_in = lo,
		.start_dec = start_dec,
		.cfo_hz = base_cfo_hz + (double)mid * ((SPK_FS_IN_HZ / 2.0) / SPK_TWO_PI),
	};

	return rc_spektrum_scan_chips(sc->bits, nchips, on_spk_scaled_hit, &sctx);
}

int rc_spektrum_scan_iq_auto(const rc_cf *iq, int nsamp, struct rc_gfsk_scratch *sc,
			     rc_gfsk_found_fn cb, void *ctx)
{
	if (!iq || !sc || nsamp < SPK_MIN_ACT_SAMP)
		return 0;

	float peak_p = 0.0f;

	for (int i = 0; i < nsamp; i += 4) {
		float r = crealf(iq[i]), im = cimagf(iq[i]);
		float p = r * r + im * im;

		if (p > peak_p)
			peak_p = p;
	}
	if (peak_p <= 1e-12f)
		return 0;

	float thr = 0.20f * peak_p;
	int af = 0, al = nsamp;

	while (af < nsamp && (crealf(iq[af]) * crealf(iq[af]) + cimagf(iq[af]) * cimagf(iq[af])) < thr)
		af++;
	while (al > af && (crealf(iq[al - 1]) * crealf(iq[al - 1]) + cimagf(iq[al - 1]) * cimagf(iq[al - 1])) < thr)
		al--;
	if (al - af < SPK_MIN_ACT_SAMP)
		return 0;

	int step = (al - af) > 1024 ? (((al - af) / 1024) | 1) : 1;
	double fsum = 0.0;
	int fn = 0;

	for (int i = af; i + 1 < al; i += step) {
		float ar = crealf(iq[i + 1]), ai = cimagf(iq[i + 1]);
		float pr = crealf(iq[i]), pi = cimagf(iq[i]);

		if (ar * ar + ai * ai >= thr) {
			float f = fast_atan2f(ai * pr - ar * pi, ar * pr + ai * pi);

			if (fabsf(f) <= 1.4f) {
				fsum += (double)f;
				fn++;
			}
		}
	}
	double mean_w = fn > 0 ? (fsum / (double)fn) : 0.0;

	return rc_spektrum_scan_iq(iq, nsamp, af, al, mean_w, thr, sc, cb, ctx);
}
