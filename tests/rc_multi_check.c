// SPDX-License-Identifier: MIT
/* Unit, IQ-demod, clutter & fuzz test harness for Unified Multi-Protocol 2.4 GHz RC Engine (T2-07).
 * Compiled with -Os -Wall -Wextra -Werror -Wstack-usage=16384 and ASAN+UBSAN.
 */
#include <assert.h>
#include <complex.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esb_rc.h"
#include "rc_cc2500_ext.h"
#include "rc_gfsk.h"
#include "rc_spektrum.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define FS_HZ 8000000.0

static uint64_t rng_state = 0xa5b3570512345679ull;

static uint64_t xorshift64(void)
{
	uint64_t x = rng_state;

	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	rng_state = x;
	return x;
}

static float rand_u01(void)
{
	return (float)(xorshift64() >> 40) * (1.0f / 16777216.0f);
}

static float rand_gauss(void)
{
	float u1 = rand_u01();
	float u2 = rand_u01();

	if (u1 < 1e-6f)
		u1 = 1e-6f;
	return sqrtf(-2.0f * logf(u1)) * cosf(2.0f * (float)M_PI * u2);
}

static void wr_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xFFu);
}

static void wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)(v & 0xFFu);
}

static void pack_12bit_pair(uint8_t *p, uint16_t c0, uint16_t c1)
{
	p[0] = (uint8_t)(c0 & 0xFFu);
	p[1] = (uint8_t)(((c0 >> 8) & 0x0Fu) | ((c1 & 0x0Fu) << 4));
	p[2] = (uint8_t)((c1 >> 4) & 0xFFu);
}

static int bytes_to_bits(const uint8_t *in, int nbytes, uint8_t *bits, int max_bits)
{
	int pos = 0;

	for (int i = 0; i < nbytes; i++) {
		for (int b = 7; b >= 0 && pos < max_bits; b--)
			bits[pos++] = (uint8_t)((in[i] >> b) & 1u);
	}
	return pos;
}

/* Synthesize realistic 8.0 Msps complex FSK/GFSK burst with CFO + AWGN + leading/trailing silence. */
static int synth_fsk_iq(const uint8_t *bits, int nbits, double bit_rate_hz,
			double dev_hz, double cfo_hz, float noise_sigma,
			rc_cf *out, int max_out)
{
	const int pad = 320;
	double sps = FS_HZ / bit_rate_hz;
	int n_sig = (int)llround((double)nbits * sps);
	int total = n_sig + 2 * pad;

	if (total > max_out)
		return 0;

	double phase = 0.37;

	for (int i = 0; i < total; i++) {
		if (i < pad || i >= pad + n_sig) {
			out[i] = noise_sigma * (rand_gauss() + I * rand_gauss());
			continue;
		}
		int bi = (int)((double)(i - pad) / sps);

		if (bi >= nbits)
			bi = nbits - 1;
		double f = cfo_hz + (bits[bi] ? dev_hz : -dev_hz);

		phase += 2.0 * M_PI * f / FS_HZ;
		out[i] = (cosf((float)phase) + I * sinf((float)phase)) +
			 noise_sigma * (rand_gauss() + I * rand_gauss());
	}
	return total;
}

struct cap_ctx {
	int count;
	struct rc_gfsk_hit hits[8];
};

static void on_hit(void *vctx, const struct rc_gfsk_hit *h)
{
	struct cap_ctx *c = vctx;

	if (c->count < 8)
		c->hits[c->count] = *h;
	c->count++;
}

static void test_spektrum_dsm2_and_dsmx_iq(struct rc_gfsk_scratch *sc, rc_cf *iq, int max_iq)
{
	/* Verify CYRF6936 PN table has distinct non-degenerate codes across all 5 rows. */
	for (int r = 0; r < RC_SPEKTRUM_PN_ROWS; r++) {
		for (int a = 0; a < 8; a++) {
			for (int b = a + 1; b < 8; b++) {
				uint64_t ca = rc_spektrum_pn_code(r, a);
				uint64_t cb = rc_spektrum_pn_code(r, b);
				int dist = __builtin_popcountll(ca ^ cb);

				assert(dist >= 14 && dist <= 50);
			}
		}
	}

	uint8_t chips[2048];
	struct cap_ctx cap;

	/* 1. DSM2 10-bit sticks (7 channels, PN row 0, +140 kHz CFO). */
	{
		uint8_t p[16];

		wr_be16(p + 0, 0x3A5Cu);
		const uint16_t vals[7] = { 712, 512, 612, 412, 800, 200, 900 };

		for (int i = 0; i < 7; i++)
			wr_be16(p + 2 + 2 * i, (uint16_t)(((unsigned)i << 10) | vals[i]));
		int nc = rc_spektrum_encode_chips(0, 0, p, chips, 2048);

		assert(nc > 1200);
		int ns = synth_fsk_iq(chips, nc, 1000000.0, 280000.0, 140000.0, 0.04f, iq, max_iq);

		memset(&cap, 0, sizeof(cap));
		int got = rc_spektrum_scan_iq_auto(iq, ns, sc, on_hit, &cap);

		assert(got == 1 && cap.count == 1);
		assert(cap.hits[0].proto == ESB_RC_DSM2);
		assert(cap.hits[0].rc.tx_id == 0x3A5Cu);
		assert(cap.hits[0].rc.has_sticks == 1);
		assert(cap.hits[0].rc.num_channels == 7);
		assert(cap.hits[0].rc.channels_us[0] == 988u + 712u);

		/* 1-bit flip inside payload must fail seeded CRC-16 (0 hits). */
		p[5] ^= 0x04u;
		uint8_t bad_chips[2048];
		/* Encode with original CRC by flipping one encoded nibble's chips directly: */
		memcpy(bad_chips, chips, (size_t)nc);
		for (int k = 0; k < 32; k++)
			bad_chips[32 + 64 + 64 * 4 + k] ^= 1u; /* invert byte 4 hi nibble */
		memset(&cap, 0, sizeof(cap));
		assert(rc_spektrum_scan_chips(bad_chips, nc, on_hit, &cap) == 0);
	}

	/* 2. DSMX 11-bit sticks (12 channels across phase 0 + phase 1, PN row 3, -120 kHz CFO). */
	{
		uint8_t p[16];

		wr_be16(p + 0, 0x9B24u);
		const uint16_t vals[7] = { 1536, 1024, 1280, 768, 1800, 400, 1024 };

		for (int i = 0; i < 7; i++)
			wr_be16(p + 2 + 2 * i, (uint16_t)(((unsigned)i << 11) | vals[i]));
		int nc = rc_spektrum_encode_chips(3, 1, p, chips, 2048);
		int ns = synth_fsk_iq(chips, nc, 1000000.0, 280000.0, -120000.0, 0.04f, iq, max_iq);

		memset(&cap, 0, sizeof(cap));
		int got = rc_spektrum_scan_iq_auto(iq, ns, sc, on_hit, &cap);

		assert(got == 1);
		assert(cap.hits[0].proto == ESB_RC_DSMX);
		assert(cap.hits[0].rc.tx_id == 0x9B24u);
		assert(cap.hits[0].rc.has_sticks == 1);
		assert(cap.hits[0].rc.channels_us[1] == 1500u);

		/* Phase 1 upper bank (CH7..CH11). */
		wr_be16(p + 0, 0x9B24u);
		for (int i = 0; i < 5; i++)
			wr_be16(p + 2 + 2 * i, (uint16_t)(0x8000u | (((unsigned)(7 + i)) << 11) | 1024u));
		wr_be16(p + 12, 0xFFFFu);
		wr_be16(p + 14, 0xFFFFu);
		nc = rc_spektrum_encode_chips(3, 1, p, chips, 2048);
		memset(&cap, 0, sizeof(cap));
		assert(rc_spektrum_scan_chips(chips, nc, on_hit, &cap) == 1);
		assert(cap.hits[0].rc.num_channels == 12);
	}

	/* 3. Spektrum X-Bus QoS Flight Log (0x7F) + SRXL2 Vario (0x12) + GPS (0x16) telemetry. */
	{
		uint8_t p[16];

		memset(p, 0, sizeof(p));
		wr_be16(p + 0, 0x9B24u);
		p[2] = 0x7Fu;
		p[3] = 0x00u;
		wr_be16(p + 4, 12u);   /* fades A */
		wr_be16(p + 6, 5u);    /* fades B */
		wr_be16(p + 8, 3u);    /* frame losses */
		wr_be16(p + 10, 1u);   /* holds */
		wr_be16(p + 12, 515u); /* RX 5.15 V */
		wr_be16(p + 14, 1620u);/* Pack 16.20 V */
		int nc = rc_spektrum_encode_chips(1, 1, p, chips, 2048);
		int ns = synth_fsk_iq(chips, nc, 1000000.0, 280000.0, 80000.0, 0.03f, iq, max_iq);

		memset(&cap, 0, sizeof(cap));
		assert(rc_spektrum_scan_iq_auto(iq, ns, sc, on_hit, &cap) == 1);
		assert(cap.hits[0].rc.is_telemetry == 1);
		assert(cap.hits[0].rc.has_fades && cap.hits[0].rc.fades == 17u);
		assert(cap.hits[0].rc.has_frame_losses && cap.hits[0].rc.frame_losses == 3u);
		assert(cap.hits[0].rc.has_holds && cap.hits[0].rc.holds == 1u);
		assert(cap.hits[0].rc.int_vbat_mv == 5150u);
		assert(cap.hits[0].rc.vbat_mv == 16200u);

		/* SRXL2 0xFA -> Vario 0x12. */
		memset(p, 0, sizeof(p));
		wr_be16(p + 0, 0x9B24u);
		p[2] = 0xFAu;
		p[3] = 0x12u;
		wr_be16(p + 4, 1455u); /* 145.5 m */
		wr_be16(p + 6, 23u);   /* +2.3 m/s */
		nc = rc_spektrum_encode_chips(2, 1, p, chips, 2048);
		memset(&cap, 0, sizeof(cap));
		assert(rc_spektrum_scan_chips(chips, nc, on_hit, &cap) == 1);
		assert(cap.hits[0].rc.has_alt && fabsf(cap.hits[0].rc.alt_m - 145.5f) < 0.2f);
		assert(cap.hits[0].rc.has_vario && fabsf(cap.hits[0].rc.vario_mps - 2.3f) < 0.2f);

		/* SRXL2 0xFA -> GPS 0x16 (synthetic null-island-offset test coords 1.23456, 2.34567). */
		memset(p, 0, sizeof(p));
		wr_be16(p + 0, 0x9B24u);
		p[2] = 0xFAu;
		p[3] = 0x16u;
		wr_be32(p + 4, (uint32_t)12345600);
		wr_be32(p + 8, (uint32_t)23456700);
		wr_be16(p + 12, 850u);
		wr_be16(p + 14, 145u);
		nc = rc_spektrum_encode_chips(4, 1, p, chips, 2048);
		memset(&cap, 0, sizeof(cap));
		assert(rc_spektrum_scan_chips(chips, nc, on_hit, &cap) == 1);
		assert(cap.hits[0].rc.has_gps == 1);
		assert(fabs(cap.hits[0].rc.gps_lat - 1.23456) < 1e-4);
		assert(fabs(cap.hits[0].rc.gps_lon - 2.34567) < 1e-4);
	}
}

static void test_cc2500_ext_protocols_iq(struct rc_gfsk_scratch *sc, rc_cf *iq, int max_iq)
{
	uint8_t wire[48];
	uint8_t bits[512];
	struct cap_ctx cap;

	/* 1. Graupner HoTT (115.2 kbps, sticks 0x80 + GAM telemetry 0x8D). */
	{
		memset(wire, 0, sizeof(wire));
		wire[0] = 0xAAu;
		wire[1] = 0xAAu;
		wire[2] = 0xAAu;
		wire[3] = 0xAAu;
		wr_be32(wire + 4, RC_HOTT_SYNC);
		uint8_t *p = wire + 8;

		p[0] = 0x80u;
		wr_be32(p + 1, 0x11223344u);
		pack_12bit_pair(p + 5, 1600, 1450);
		pack_12bit_pair(p + 8, 1750, 1500);
		pack_12bit_pair(p + 11, 1000, 2000);
		pack_12bit_pair(p + 14, 1500, 1500);
		wr_be16(p + 24, rc_gfsk_crc16_8005(p, 24));
		int nb = bytes_to_bits(wire, 34, bits, 512);
		int ns = synth_fsk_iq(bits, nb, 115200.0, 60000.0, 45000.0, 0.03f, iq, max_iq);

		memset(&cap, 0, sizeof(cap));
		assert(rc_cc2500_ext_scan_iq_auto(iq, ns, sc, on_hit, &cap) == 1);
		assert(cap.hits[0].proto == ESB_RC_HOTT);
		assert(cap.hits[0].rc.tx_id == 0x11223344u);
		assert(cap.hits[0].rc.has_sticks && cap.hits[0].rc.channels_us[2] == 1750u);

		/* HoTT GAM telemetry (0x8D). */
		memset(p, 0, 24);
		p[0] = 0x8Du;
		wr_be32(p + 1, 0x11223344u);
		wr_be16(p + 5, 158u);   /* 15.8 V */
		wr_be16(p + 7, 245u);   /* 24.5 A */
		wr_be16(p + 9, 620u);   /* +120 m */
		wr_be16(p + 11, 185u);  /* +1.85 m/s */
		p[13] = 54u;            /* 34 C */
		wr_be16(p + 14, 1120u); /* 11200 RPM */
		p[16] = 94u;            /* 94% LQ */
		wr_be16(p + 24, rc_gfsk_crc16_8005(p, 24));
		nb = bytes_to_bits(wire, 34, bits, 512);
		ns = synth_fsk_iq(bits, nb, 115200.0, 60000.0, -35000.0, 0.03f, iq, max_iq);
		memset(&cap, 0, sizeof(cap));
		assert(rc_cc2500_ext_scan_iq_auto(iq, ns, sc, on_hit, &cap) == 1);
		assert(cap.hits[0].rc.vbat_mv == 15800u && cap.hits[0].rc.rx_lqi == 94u);
		assert(fabsf(cap.hits[0].rc.alt_m - 120.0f) < 0.5f);

		/* 1-bit flip must fail CRC-16. */
		bits[120] ^= 1u;
		memset(&cap, 0, sizeof(cap));
		assert(rc_scan_hott_bits(bits, nb, on_hit, &cap) == 0);
	}

	/* 2. Futaba S-FHSS (125 kbps, 8-ch sticks). */
	{
		memset(wire, 0, sizeof(wire));
		wire[0] = 0xAAu;
		wire[1] = 0xAAu;
		wire[2] = 0xAAu;
		wire[3] = 0xAAu;
		wr_be32(wire + 4, RC_SFHSS_SYNC);
		uint8_t *p = wire + 8;

		p[0] = 0x55u;
		wr_be16(p + 1, 0x4E81u);
		p[3] = 0x01u;
		pack_12bit_pair(p + 4, 1520, 1480);
		pack_12bit_pair(p + 7, 1300, 1510);
		pack_12bit_pair(p + 10, 1900, 1100);
		pack_12bit_pair(p + 13, 1500, 1500);
		wr_be16(p + 20, rc_gfsk_crc16_8005(p, 20));
		int nb = bytes_to_bits(wire, 30, bits, 512);
		int ns = synth_fsk_iq(bits, nb, 125000.0, 62500.0, 50000.0, 0.03f, iq, max_iq);

		memset(&cap, 0, sizeof(cap));
		assert(rc_cc2500_ext_scan_iq_auto(iq, ns, sc, on_hit, &cap) == 1);
		assert(cap.hits[0].proto == ESB_RC_SFHSS);
		assert(cap.hits[0].rc.tx_id == 0x4E81u && cap.hits[0].rc.channels_us[0] == 1520u);
		bits[100] ^= 1u;
		assert(rc_scan_sfhss_bits(bits, nb, on_hit, &cap) == 0);
	}

	/* 3. Futaba T-FHSS (250 kbps, 12-ch sticks 0x0F + telemetry 0x1F). */
	{
		memset(wire, 0, sizeof(wire));
		wire[0] = 0xAAu;
		wire[1] = 0xAAu;
		wire[2] = 0xAAu;
		wire[3] = 0xAAu;
		wr_be32(wire + 4, RC_TFHSS_SYNC);
		uint8_t *p = wire + 8;

		p[0] = 0x0Fu;
		wr_be32(p + 1, 0x55AA1234u);
		for (int i = 0; i < 12; i += 2)
			pack_12bit_pair(p + 5 + (i / 2) * 3, (uint16_t)(1100 + i * 50), (uint16_t)(1150 + i * 50));
		wr_be16(p + 24, rc_gfsk_crc16_1021(p, 24));
		int nb = bytes_to_bits(wire, 34, bits, 512);
		int ns = synth_fsk_iq(bits, nb, 250000.0, 125000.0, -70000.0, 0.03f, iq, max_iq);

		memset(&cap, 0, sizeof(cap));
		assert(rc_cc2500_ext_scan_iq_auto(iq, ns, sc, on_hit, &cap) == 1);
		assert(cap.hits[0].proto == ESB_RC_TFHSS);
		assert(cap.hits[0].rc.num_channels == 12 && cap.hits[0].rc.tx_id == 0x55AA1234u);

		/* T-FHSS telemetry 0x1F. */
		memset(p, 0, 24);
		p[0] = 0x1Fu;
		wr_be32(p + 1, 0x55AA1234u);
		wr_be16(p + 5, 510u);  /* RX 5.10 V */
		wr_be16(p + 7, 2240u); /* Ext 22.40 V */
		wr_be16(p + 9, 315u);  /* 31.5 A */
		wr_be16(p + 11, 2105u);/* 210.5 m */
		wr_be16(p + 13, 35u);  /* +3.5 m/s */
		wr_be16(p + 15, 412u); /* 41.2 C */
		wr_be16(p + 17, 8400u);/* 8400 RPM */
		p[19] = 98u;           /* 98% LQ */
		wr_be16(p + 24, rc_gfsk_crc16_1021(p, 24));
		nb = bytes_to_bits(wire, 34, bits, 512);
		ns = synth_fsk_iq(bits, nb, 250000.0, 125000.0, 65000.0, 0.03f, iq, max_iq);
		memset(&cap, 0, sizeof(cap));
		assert(rc_cc2500_ext_scan_iq_auto(iq, ns, sc, on_hit, &cap) == 1);
		assert(cap.hits[0].rc.vbat_mv == 22400u && cap.hits[0].rc.int_vbat_mv == 5100u);
		assert(cap.hits[0].rc.rx_lqi == 98u && cap.hits[0].rc.rpm == 8400u);
	}

	/* 4. Jeti Duplex EX (250 kbps, EX CRC-8/0x07 + outer CRC-16/0x1021). */
	{
		memset(wire, 0, sizeof(wire));
		wire[0] = 0xAAu;
		wire[1] = 0xAAu;
		wire[2] = 0xAAu;
		wire[3] = 0xAAu;
		wr_be32(wire + 4, RC_JETI_EX_SYNC);
		uint8_t *fl = wire + 8;
		uint8_t *p = fl + 1;

		/* Build authentic Jeti EX telemetry payload (VBat=15.40V, Alt=87.5m, LQ=96%). */
		p[0] = 0x7Eu;
		/* b[2..5]=tx_id, b[6]=0x00, records start at b[7]: */
		wr_be32(p + 2, 0xCAFE0102u);
		p[6] = 0x00u;
		int pos = 7;

		/* ID 1 (VBat), type 1 (int14_t), dec=2 -> 1540 = 15.40 V */
		p[pos++] = (1u << 4) | 1u;
		p[pos++] = (uint8_t)(1540u & 0xFFu);
		p[pos++] = (uint8_t)((2u << 5) | ((1540u >> 8) & 0x1Fu));
		/* ID 3 (Alt), type 1 (int14_t), dec=1 -> 875 = 87.5 m */
		p[pos++] = (3u << 4) | 1u;
		p[pos++] = (uint8_t)(875u & 0xFFu);
		p[pos++] = (uint8_t)((1u << 5) | ((875u >> 8) & 0x1Fu));
		/* ID 7 (LQ), type 1 (int14_t), dec=0 -> 96 */
		p[pos++] = (7u << 4) | 1u;
		p[pos++] = 96u;
		p[pos++] = 0u;
		/* b[1] = (type=1 << 6) | ex_len, where b[ex_len] holds Jeti EX CRC-8! */
		int ex_len = pos;

		p[1] = (uint8_t)(0x40u | (uint8_t)ex_len);
		p[ex_len] = rc_jeti_ex_crc8(p + 1, ex_len - 1);
		int plen = ex_len + 1;

		fl[0] = (uint8_t)plen;
		wr_be16(fl + 1 + plen, rc_gfsk_crc16_1021(fl, 1 + plen));

		int nb = bytes_to_bits(wire, 8 + 1 + plen + 2, bits, 512);
		int ns = synth_fsk_iq(bits, nb, 250000.0, 125000.0, 80000.0, 0.03f, iq, max_iq);

		memset(&cap, 0, sizeof(cap));
		assert(rc_cc2500_ext_scan_iq_auto(iq, ns, sc, on_hit, &cap) == 1);
		assert(cap.hits[0].proto == ESB_RC_JETI_EX);
		assert(cap.hits[0].rc.tx_id == 0xCAFE0102u);
		assert(cap.hits[0].rc.vbat_mv == 15400u);
		assert(fabsf(cap.hits[0].rc.alt_m - 87.5f) < 0.2f);
		assert(cap.hits[0].rc.rx_lqi == 96u);

		/* Corrupt inner Jeti EX CRC-8 while keeping outer CRC-16 valid -> MUST reject! */
		p[ex_len] ^= 0x01u;
		wr_be16(fl + 1 + plen, rc_gfsk_crc16_1021(fl, 1 + plen));
		nb = bytes_to_bits(wire, 8 + 1 + plen + 2, bits, 512);
		memset(&cap, 0, sizeof(cap));
		assert(rc_scan_jeti_ex_bits(bits, nb, on_hit, &cap) == 0);
	}
}

static void test_heavy_ambient_clutter_zero_fp(struct rc_gfsk_scratch *sc, rc_cf *iq, int max_iq)
{
	/* 260 bursts of AWGN, BLE 1M GFSK, wideband Wi-Fi-like OFDM/noise, and random chips -> 0 FPs! */
	uint8_t rnd_bits[2048];
	struct cap_ctx cap;
	int total_fp = 0;

	for (int k = 0; k < 260; k++) {
		int kind = k % 4;
		int ns = 0;

		if (kind == 0) {
			/* Pure AWGN across 1.6 ms (12,800 samples). */
			ns = 12800;
			for (int i = 0; i < ns; i++)
				iq[i] = 0.25f * (rand_gauss() + I * rand_gauss());
		} else if (kind == 1) {
			/* Random BLE 1M GFSK burst (1 Mbps, +-250 kHz dev, 1400 bits = 1.4 ms). */
			for (int i = 0; i < 1400; i++)
				rnd_bits[i] = (uint8_t)(xorshift64() & 1u);
			ns = synth_fsk_iq(rnd_bits, 1400, 1000000.0, 250000.0,
					  (rand_u01() - 0.5f) * 300000.0, 0.05f, iq, max_iq);
		} else if (kind == 2) {
			/* Random 250 kbps GFSK clutter (350 bits = 1.4 ms). */
			for (int i = 0; i < 350; i++)
				rnd_bits[i] = (uint8_t)(xorshift64() & 1u);
			ns = synth_fsk_iq(rnd_bits, 350, 250000.0, 125000.0,
					  (rand_u01() - 0.5f) * 300000.0, 0.05f, iq, max_iq);
		} else {
			/* Multi-tone wideband OFDM-like clutter (sum of 16 random-phase subcarriers). */
			ns = 14000;
			double ph[16];

			for (int s = 0; s < 16; s++)
				ph[s] = (double)rand_u01() * 2.0 * M_PI;
			for (int i = 0; i < ns; i++) {
				float re = 0.0f, im = 0.0f;

				for (int s = 0; s < 16; s++) {
					double a = ph[s] + 2.0 * M_PI * ((double)(s - 8) * 312500.0) * ((double)i / FS_HZ);

					re += cosf((float)a);
					im += sinf((float)a);
				}
				iq[i] = (re * 0.12f) + I * (im * 0.12f);
			}
		}
		memset(&cap, 0, sizeof(cap));
		total_fp += rc_multi_scan_iq(iq, ns, 0, ns, 0.0, 0.01f, 1, 1, sc, on_hit, &cap);
	}
	assert(total_fp == 0);
}

static void test_malformed_and_truncated_fuzz(void)
{
	/* Fuzz all parsers & scanners with 2,500 random / truncated / boundary buffers under ASAN+UBSAN. */
	uint8_t buf[64];
	uint8_t bits[2048];
	struct esb_rc_frame out;
	struct cap_ctx cap;

	for (int iter = 0; iter < 2500; iter++) {
		int len = (int)(xorshift64() % 42u);

		for (int i = 0; i < len; i++)
			buf[i] = (uint8_t)(xorshift64() & 0xFFu);
		/* Inject occasional valid header magic bytes to exercise deeper parser branches. */
		if (len > 0 && (iter & 3) == 0) {
			static const uint8_t magics[] = { 0x7Fu, 0x7Eu, 0xFAu, 0x80u, 0x8Du, 0x89u, 0x55u, 0x0Fu, 0x1Fu, 0x3Eu, 0x9Fu };

			buf[0] = magics[xorshift64() % sizeof(magics)];
			if (len > 2)
				buf[2] = magics[xorshift64() % sizeof(magics)];
		}
		if (len >= 16)
			(void)rc_spektrum_parse_payload(buf, iter & 1, &out);
		(void)rc_parse_hott(buf, len, &out);
		(void)rc_parse_sfhss(buf, len, &out);
		(void)rc_parse_tfhss(buf, len, &out);
		(void)rc_parse_jeti_ex(buf, len, &out);

		if ((iter & 7) == 0) {
			int nb = (int)(xorshift64() % 1600u);

			for (int i = 0; i < nb; i++)
				bits[i] = (uint8_t)(xorshift64() & 1u);
			memset(&cap, 0, sizeof(cap));
			assert(rc_spektrum_scan_chips(bits, nb, on_hit, &cap) == 0);
			assert(rc_scan_hott_bits(bits, nb, on_hit, &cap) == 0);
			assert(rc_scan_sfhss_bits(bits, nb, on_hit, &cap) == 0);
			assert(rc_scan_tfhss_bits(bits, nb, on_hit, &cap) == 0);
			assert(rc_scan_jeti_ex_bits(bits, nb, on_hit, &cap) == 0);
		}
	}
}

int main(void)
{
	struct rc_gfsk_scratch *sc = rc_gfsk_scratch_new();
	const int max_iq = 32768;
	rc_cf *iq = malloc((size_t)max_iq * sizeof(*iq));

	assert(sc != NULL && iq != NULL);
	test_spektrum_dsm2_and_dsmx_iq(sc, iq, max_iq);
	test_cc2500_ext_protocols_iq(sc, iq, max_iq);
	test_heavy_ambient_clutter_zero_fp(sc, iq, max_iq);
	test_malformed_and_truncated_fuzz();
	free(iq);
	rc_gfsk_scratch_free(sc);
	printf("rc_multi_check: ALL PASS\n");
	return 0;
}
