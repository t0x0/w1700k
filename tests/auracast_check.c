// SPDX-License-Identifier: MIT
/*
 * ASAN + UBSAN verification harness for w1700k-auracastd (T2-19):
 *   - BLE channel map, whitening (Core Spec ch37 0x8D vector), CRC-24, BIS AA derivation
 *   - FIPS-197 AES-128, RFC 4493 AES-CMAC, BLE h8/s1 GSK derivation, RFC 3610 AES-128-CCM
 *   - Pure-C LC3 encoder/decoder (16/24/32/48 kHz, 7.5/10 ms, mono/stereo) + PLC
 *   - Full GFSK mod -> demod -> ExtAdv/BIGInfo/BAAS/BASE -> AES-CCM -> LC3 -> PCM pipeline
 *   - Malformed / truncated PDU + LC3 fuzzing
 */
#include "auracast.h"
#include "auracast_ble.h"
#include "auracast_lc3.h"
#include "hw/mt7996/iq_format.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static void test_ble_phy_primitives(void)
{
	assert(ble_channel_freq_mhz(37) == 2402u);
	assert(ble_channel_freq_mhz(38) == 2426u);
	assert(ble_channel_freq_mhz(39) == 2480u);
	assert(ble_channel_freq_mhz(0) == 2404u);
	assert(ble_channel_freq_mhz(11) == 2428u);
	assert(ble_freq_to_channel(2402u) == 37);
	assert(ble_freq_to_channel(2426u) == 38);
	assert(ble_freq_to_channel(2480u) == 39);
	assert(ble_freq_to_channel(2428u) == 11);
	assert(ble_freq_to_channel(2403u) == -1);

	/* Bluetooth Core Spec Vol 6 Part C §3.1: Channel 37 first whitening byte is 0x8D */
	uint8_t z[16] = { 0 };

	ble_whiten(z, sizeof(z), 37u);
	assert(z[0] == 0x8du);
	/* Whitening is an involution */
	ble_whiten(z, sizeof(z), 37u);
	for (size_t i = 0; i < sizeof(z); i++)
		assert(z[i] == 0);

	/* CRC-24 determinism & error sensitivity */
	const uint8_t msg[8] = { 0x07, 0x06, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };
	uint32_t c1 = ble_crc24(msg, sizeof(msg), BLE_ADV_CRC_INIT);
	uint8_t msg2[8];

	memcpy(msg2, msg, sizeof(msg));
	msg2[4] ^= 0x01u;
	uint32_t c2 = ble_crc24(msg2, sizeof(msg2), BLE_ADV_CRC_INIT);
	assert(c1 != c2);

	/* BIS AA derivation yields unique valid AAs per BIS index */
	uint32_t saa = 0x51a2b3c4u;
	uint32_t aa1 = ble_derive_bis_aa(saa, 1u);
	uint32_t aa2 = ble_derive_bis_aa(saa, 2u);
	uint32_t aa3 = ble_derive_bis_aa(saa, 3u);
	assert(aa1 != saa && aa1 != aa2 && aa2 != aa3 && aa1 != aa3);
	assert((aa1 & 0xffffu) == (saa & 0xffffu));
}

static void test_aes_cmac_ccm_crypto(void)
{
	/* 1. FIPS-197 Appendix B AES-128 exact vector */
	const uint8_t k_fips[16] = {
		0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
		0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
	};
	const uint8_t pt_fips[16] = {
		0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
		0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
	};
	const uint8_t exp_fips[16] = {
		0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,
		0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
	};
	uint8_t ct_fips[16];

	auracast_aes128_encrypt(k_fips, pt_fips, ct_fips);
	assert(memcmp(ct_fips, exp_fips, 16) == 0);

	/* 2. RFC 4493 §4 AES-CMAC exact vectors (len = 0, 16, 40) */
	const uint8_t k_cmac[16] = {
		0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
		0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
	};
	const uint8_t m_cmac[40] = {
		0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
		0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
		0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,
		0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
		0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11
	};
	const uint8_t exp_cmac0[16] = {
		0xbb,0x1d,0x69,0x29,0xe9,0x59,0x37,0x28,
		0x7f,0xa3,0x7d,0x12,0x9b,0x75,0x67,0x46
	};
	const uint8_t exp_cmac16[16] = {
		0x07,0x0a,0x16,0xb4,0x6b,0x4d,0x41,0x44,
		0xf7,0x9b,0xdd,0x9d,0xd0,0x4a,0x28,0x7c
	};
	const uint8_t exp_cmac40[16] = {
		0xdf,0xa6,0x67,0x47,0xde,0x9a,0xe6,0x30,
		0x30,0xca,0x32,0x61,0x14,0x97,0xc8,0x27
	};
	uint8_t mac[16];

	auracast_aes_cmac(k_cmac, m_cmac, 0, mac);
	assert(memcmp(mac, exp_cmac0, 16) == 0);
	auracast_aes_cmac(k_cmac, m_cmac, 16, mac);
	assert(memcmp(mac, exp_cmac16, 16) == 0);
	auracast_aes_cmac(k_cmac, m_cmac, 40, mac);
	assert(memcmp(mac, exp_cmac40, 16) == 0);

	/* 3. BLE Broadcast_Code -> GSK + AES-128-CCM round-trip & tamper rejection */
	uint8_t code[16] = "AURACAST-TEST01";
	uint8_t wrong_code[16] = "WRONG-KEY-00000";
	uint8_t gskd[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
	uint8_t giv[8] = { 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80 };
	uint8_t gsk[16], wrong_gsk[16], nonce[13];

	auracast_derive_gsk(code, gskd, gsk);
	auracast_derive_gsk(wrong_code, gskd, wrong_gsk);
	assert(memcmp(gsk, wrong_gsk, 16) != 0);

	uint32_t test_bis_aa = ble_derive_bis_aa(0x51a2b3c4u, 1u);

	auracast_make_bis_nonce(12345ull, test_bis_aa, giv, nonce);
	assert(nonce[5] == (uint8_t)(giv[0] ^ (test_bis_aa & 0xffu)));
	assert(nonce[6] == (uint8_t)(giv[1] ^ ((test_bis_aa >> 8) & 0xffu)));
	assert(nonce[7] == (uint8_t)(giv[2] ^ ((test_bis_aa >> 16) & 0xffu)));
	assert(nonce[8] == (uint8_t)(giv[3] ^ ((test_bis_aa >> 24) & 0xffu)));
	uint8_t aad = 0x00u;
	const uint8_t pt[48] = "LC3 Auracast BIS audio frame payload test 12345";
	uint8_t ct[48], dec[48], mic[4];

	assert(auracast_aes128_ccm_encrypt(gsk, nonce, &aad, 1u, pt, sizeof(pt), ct, mic) == 0);
	assert(memcmp(ct, pt, sizeof(pt)) != 0);
	assert(auracast_aes128_ccm_decrypt(gsk, nonce, &aad, 1u, ct, sizeof(ct), mic, dec) == 0);
	assert(memcmp(dec, pt, sizeof(pt)) == 0);

	/* Wrong key must fail and zero output */
	assert(auracast_aes128_ccm_decrypt(wrong_gsk, nonce, &aad, 1u, ct, sizeof(ct), mic, dec) != 0);
	for (size_t i = 0; i < sizeof(dec); i++)
		assert(dec[i] == 0);

	/* Tampered MIC must fail */
	mic[0] ^= 0x01u;
	assert(auracast_aes128_ccm_decrypt(gsk, nonce, &aad, 1u, ct, sizeof(ct), mic, dec) != 0);
	mic[0] ^= 0x01u;

	/* Tampered AAD must fail */
	uint8_t bad_aad = 0x20u;
	assert(auracast_aes128_ccm_decrypt(gsk, nonce, &bad_aad, 1u, ct, sizeof(ct), mic, dec) != 0);
}

static void test_lc3_roundtrip_and_plc(void)
{
	const uint32_t srs[4] = { 16000u, 24000u, 32000u, 48000u };
	const uint16_t durs[4] = { 10000u, 10000u, 7500u, 10000u };
	const uint8_t chs[4] = { 1u, 1u, 1u, 2u };
	const size_t octs[4] = { 48u, 64u, 64u, 160u };

	struct auracast_lc3_dec *dec = calloc(1u, sizeof(*dec));

	assert(dec != NULL);

	for (int t = 0; t < 4; t++) {
		assert(auracast_lc3_init(dec, srs[t], durs[t], chs[t]) == 0);
		size_t n = dec->frame_samples;
		int16_t in_pcm[AURACAST_MAX_SAMPLES * 2];
		int16_t out_pcm[AURACAST_MAX_SAMPLES * 2];
		uint8_t frame[AURACAST_MAX_FRAME_BYTES];

		for (size_t i = 0; i < n; i++) {
			double ph = 2.0 * M_PI * 1000.0 * (double)i / (double)srs[t];

			in_pcm[i * chs[t]] = (int16_t)(sin(ph) * 18000.0);
			if (chs[t] == 2u)
				in_pcm[i * chs[t] + 1u] = (int16_t)(cos(ph * 0.5) * 16000.0);
		}
		int enc_len = auracast_lc3_encode(srs[t], durs[t], chs[t],
						  in_pcm, n, frame, octs[t]);
		assert(enc_len == (int)octs[t]);

		int got = auracast_lc3_decode(dec, frame, (size_t)enc_len,
					      out_pcm, AURACAST_MAX_SAMPLES);
		assert(got == (int)n);

		/* Verify positive SNR on reconstructed sine wave */
		double sig = 0.0, err = 0.0;

		for (size_t i = 0; i < n * chs[t]; i++) {
			double a = (double)in_pcm[i];
			double b = (double)out_pcm[i];

			sig += a * a;
			err += (a - b) * (a - b);
		}
		double snr_db = 10.0 * log10(sig / (err + 1.0));

		assert(snr_db > 12.0);

		/* Verify PLC on dropped frame produces smooth non-zero decayed audio */
		int plc_got = auracast_lc3_decode(dec, NULL, 0, out_pcm, AURACAST_MAX_SAMPLES);

		assert(plc_got == (int)n);
		double plc_e = 0.0;

		for (size_t i = 0; i < n * chs[t]; i++)
			plc_e += (double)out_pcm[i] * (double)out_pcm[i];
		assert(plc_e > 1e5);
	}
	free(dec);
}

struct cb_capture {
	int      calls;
	uint32_t last_bid;
	uint32_t last_sr;
	uint8_t  last_ch;
	double   total_energy;
};

static void on_pcm(void *ctx, uint32_t bid, uint32_t sr, uint8_t ch,
		   const int16_t *pcm, size_t frames)
{
	struct cb_capture *cap = (struct cb_capture *)ctx;

	cap->calls++;
	cap->last_bid = bid;
	cap->last_sr = sr;
	cap->last_ch = ch;
	for (size_t i = 0; i < frames * ch; i++)
		cap->total_energy += (double)pcm[i] * (double)pcm[i];
}

static void test_full_gfsk_auracast_pipeline(void)
{
	struct auracast_ble_engine *eng = calloc(1u, sizeof(*eng));

	assert(eng != NULL);
	struct cb_capture cap;

	memset(&cap, 0, sizeof(cap));
	auracast_ble_init(eng, on_pcm, &cap);

	struct auracast_biginfo big_enc;

	memset(&big_enc, 0, sizeof(big_enc));
	big_enc.valid = 1;
	big_enc.seed_aa = 0x62b4c5d6u;
	big_enc.num_bis = 1u;
	big_enc.nse = 2u;
	big_enc.bn = 1u;
	big_enc.iso_interval = 8u;
	big_enc.sdu_interval_us = 10000u;
	big_enc.max_sdu = 80u;
	big_enc.base_crc_init = 0x55aa;
	big_enc.phy = 1u;
	big_enc.encrypted = 1;
	for (int i = 0; i < 8; i++)
		big_enc.giv[i] = (uint8_t)(0x21 + i);
	for (int i = 0; i < 16; i++)
		big_enc.gskd[i] = (uint8_t)(0x80 + i);
	big_enc.bis_aa[0] = ble_derive_bis_aa(big_enc.seed_aa, 1u);

	uint8_t code[16] = { 0 };
	uint8_t gsk[16];

	memcpy(code, "SECRET-CAST", 11);
	auracast_derive_gsk(code, big_enc.gskd, gsk);

	/* 1. Modulate & demodulate ExtAdv + encrypted BIGInfo over GFSK */
	uint8_t pdu[BLE_MAX_PDU_LEN];
	uint8_t pkt[BLE_MAX_PKT_BYTES];
	int8_t *iq = malloc(16384u * 2u);

	assert(iq != NULL);
	size_t plen = auracast_build_ext_adv_pdu(0xabcdefu, "Gate 7 Encrypted",
						 24000u, 10000u, 1u, 64u,
						 &big_enc, pdu, sizeof(pdu));
	assert(plen > 0);
	size_t klen = auracast_ble_frame_packet(BLE_ADV_ACCESS_ADDR, 38u, BLE_ADV_CRC_INIT,
						pdu, plen, pkt, sizeof(pkt));
	assert(klen > 0);
	size_t np = auracast_gfsk_mod(pkt, klen, 4, iq, 16384u);

	assert(np > 0);
	assert(auracast_process_iq_slice(eng, iq, np, 4000000u, 2426u, 38u, 1000u) == 1);
	assert(eng->stats.ext_adv_ok == 1u);
	assert(eng->stats.biginfo_ok == 1u);
	assert(eng->streams[0].in_use == 1);
	assert(eng->streams[0].broadcast_id == 0xabcdefu);
	assert(strcmp(eng->streams[0].name, "Gate 7 Encrypted") == 0);
	assert(eng->streams[0].encrypted == 1);
	assert(eng->streams[0].unlocked == 0);

	/* 2. Prepare LC3 frame */
	int16_t src_pcm[240];
	uint8_t lc3_buf[64];

	for (size_t i = 0; i < 240; i++)
		src_pcm[i] = (int16_t)(sin(2.0 * M_PI * 660.0 * (double)i / 24000.0) * 20000.0);
	assert(auracast_lc3_encode(24000u, 10000u, 1u, src_pcm, 240u, lc3_buf, 64u) == 64);

	/* 3. Wrong code rejects decrypt across 50 consecutive BIS packets (including heavy
	 *    25 ms VM scheduling jitter for a 10 ms cadence) WITHOUT wedging counter sync! */
	auracast_ble_set_code(eng, (const uint8_t *)"WRONG", 5);
	uint32_t crc_init = ((uint32_t)big_enc.base_crc_init << 8) | 1u;
	uint64_t ts_ms = 1010u;

	for (uint64_t seq = 0; seq < 50u; seq++) {
		size_t bplen = auracast_build_bis_pdu(&big_enc, 1u, seq, gsk, lc3_buf, 64u, pdu, sizeof(pdu));

		klen = auracast_ble_frame_packet(big_enc.bis_aa[0], 12u, crc_init, pdu, bplen, pkt, sizeof(pkt));
		np = auracast_gfsk_mod(pkt, klen, 4, iq, 16384u);
		assert(auracast_process_iq_slice(eng, iq, np, 4000000u, 2430u, 12u, ts_ms) == 1);
		ts_ms += (seq >= 25u) ? 25u : 10u;
	}
	assert(eng->stats.decrypt_err == 50u);
	assert(eng->streams[0].unlocked == 0);
	assert(cap.calls == 0);

	/* 4. Correct code unlocks immediately at seq 50 (plus drop seq 51 -> PLC on seq 52!) */
	auracast_ble_set_code(eng, (const uint8_t *)"SECRET-CAST", 11);
	for (uint64_t seq = 50u; seq < 53u; seq++) {
		if (seq == 51u)
			continue; /* simulate dropped BIS subevent to trigger PLC! */
		size_t bplen = auracast_build_bis_pdu(&big_enc, 1u, seq, gsk, lc3_buf, 64u, pdu, sizeof(pdu));

		klen = auracast_ble_frame_packet(big_enc.bis_aa[0], 12u, crc_init, pdu, bplen, pkt, sizeof(pkt));
		np = auracast_gfsk_mod(pkt, klen, 4, iq, 16384u);
		assert(auracast_process_iq_slice(eng, iq, np, 4000000u, 2430u, 12u, 1600u + seq * 10u) == 1);
	}
	assert(eng->streams[0].unlocked == 1);
	assert(eng->stats.decrypt_ok == 2u);
	assert(eng->stats.bis_lost == 1u);
	assert(eng->stats.plc_frames == 1u);
	assert(eng->stats.lc3_frames == 2u);
	assert(cap.calls == 3); /* seq 50 + PLC(51) + seq 52 */
	assert(cap.last_bid == 0xabcdefu);
	assert(cap.last_sr == 24000u);
	assert(cap.total_energy > 1e8);

	auracast_ble_destroy(eng);
	free(iq);
	free(eng);
}

static void test_mt7996_iq_word_and_40msps_multislice(void)
{
	/* Verify MT7996 packed IQ word unpacking (I in [29:16], Q in [13:0]) AND continuous
	 * 40 Msps -> 4 Msps multi-slice accumulation across 2048-sample hardware slices! */
	struct auracast_ble_engine *eng = calloc(1u, sizeof(*eng));

	assert(eng != NULL);
	auracast_ble_init(eng, NULL, NULL);

	struct auracast_biginfo big;

	memset(&big, 0, sizeof(big));
	big.valid = 1;
	big.seed_aa = 0x54321098u;
	big.num_bis = 1u;
	big.iso_interval = 8u;
	big.sdu_interval_us = 10000u;
	big.max_sdu = 100u;
	big.base_crc_init = 0x3344u;
	big.phy = 0u;
	big.encrypted = 0;

	uint8_t pdu[BLE_MAX_PDU_LEN];
	uint8_t pkt[BLE_MAX_PKT_BYTES];
	int8_t *bb4 = malloc(16384u * 2u);

	assert(bb4 != NULL);
	size_t plen = auracast_build_ext_adv_pdu(0x778899u, "MT7996 Live RF Test",
						 48000u, 10000u, 1u, 100u,
						 &big, pdu, sizeof(pdu));
	assert(plen > 60u);
	size_t klen = auracast_ble_frame_packet(BLE_ADV_ACCESS_ADDR, 38u, BLE_ADV_CRC_INIT,
						pdu, plen, pkt, sizeof(pkt));
	size_t np4 = auracast_gfsk_mod(pkt, klen, 4, bb4, 16384u);

	assert(np4 > 2500u); /* > 625 symbols @ 4 sps -> spans > 12 hardware 2048-sample slices */

	/* Place packet so it straddles the 16384-pair window boundary (start @ 14000 pairs)
	 * and verify it decodes EXACTLY ONCE with zero duplicates across subsequent slices! */
	const size_t total_bb4 = 26000u;
	const size_t total_40m = total_bb4 * 10u;
	uint32_t *hw_words = calloc(total_40m, sizeof(uint32_t));
	int8_t *slice_iq = malloc(AURACAST_SLICE_SAMPLES * 2u);

	assert(hw_words && slice_iq);

	for (size_t i = 0; i < np4; i++) {
		int32_t vi = (int32_t)bb4[i * 2u] * 64;
		int32_t vq = (int32_t)bb4[i * 2u + 1u] * 64;
		uint32_t word = MT7996_IQ_WORD(vi, vq);
		size_t base = (14000u + i) * 10u;

		for (size_t k = 0; k < 10u; k++)
			hw_words[base + k] = word;
	}

	/* Feed one 2048-sample MT7996 slice at a time, identically to run_radio_loop() */
	for (size_t off = 0; off + AURACAST_SLICE_SAMPLES <= total_40m; off += AURACAST_SLICE_SAMPLES) {
		auracast_unpack_mt7996_iq8(hw_words + off, AURACAST_SLICE_SAMPLES, slice_iq);
		auracast_process_iq_slice(eng, slice_iq, AURACAST_SLICE_SAMPLES,
					  40000000u, 2426u, 38u, 2000u);
	}

	assert(eng->stats.ext_adv_ok == 1u);
	assert(eng->stats.biginfo_ok == 1u);
	assert(eng->streams[0].in_use == 1);
	assert(eng->streams[0].broadcast_id == 0x778899u);
	assert(strcmp(eng->streams[0].name, "MT7996 Live RF Test") == 0);

	auracast_ble_destroy(eng);
	free(slice_iq);
	free(hw_words);
	free(bb4);
	free(eng);
}

static void test_fuzz_malformed_inputs(void)
{
	struct auracast_ble_engine *eng = calloc(1u, sizeof(*eng));
	struct auracast_lc3_dec *dec = calloc(1u, sizeof(*dec));

	assert(eng && dec);
	auracast_ble_init(eng, NULL, NULL);
	assert(auracast_lc3_init(dec, 48000u, 10000u, 1u) == 0);

	uint32_t rng = 0x12345678u;
	uint8_t buf[300];
	int16_t pcm[AURACAST_MAX_SAMPLES * 2];
	struct auracast_biginfo bi;

	for (int iter = 0; iter < 500; iter++) {
		size_t len = (size_t)(rng % sizeof(buf));

		for (size_t i = 0; i < len; i++) {
			rng ^= rng << 13;
			rng ^= rng >> 17;
			rng ^= rng << 5;
			buf[i] = (uint8_t)(rng & 0xffu);
		}
		(void)auracast_ble_parse_biginfo(buf, len, &bi);
		(void)auracast_ble_ingest_ext_adv(eng, buf, len, -80.0f, (uint64_t)iter);
		(void)auracast_ble_ingest_bis(eng, rng, buf, len, -80.0f, (uint64_t)iter);
		(void)auracast_lc3_decode(dec, buf, len, pcm, AURACAST_MAX_SAMPLES);
	}

	auracast_ble_destroy(eng);
	free(dec);
	free(eng);
}

static void test_batch4_bis_spec_and_plc_regressions(void)
{
	/* 1. BT Core Spec Vol 6 Part E §2.1: BIS CCM IV = GIV XOR zero-extended 32-bit LE bis_aa */
	const uint8_t giv[8] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 };
	uint32_t bis_aa = 0xAABBCCDDu;
	uint8_t nonce[13];

	auracast_make_bis_nonce(0x0102030405ull, bis_aa, giv, nonce);
	assert(nonce[0] == 0x05u && nonce[1] == 0x04u && nonce[2] == 0x03u &&
	       nonce[3] == 0x02u && nonce[4] == (uint8_t)(0x01u | 0x80u));
	assert(nonce[5] == (uint8_t)(0x10u ^ 0xDDu));
	assert(nonce[6] == (uint8_t)(0x20u ^ 0xCCu));
	assert(nonce[7] == (uint8_t)(0x30u ^ 0xBBu));
	assert(nonce[8] == (uint8_t)(0x40u ^ 0xAAu));
	assert(nonce[9] == 0x50u && nonce[10] == 0x60u && nonce[11] == 0x70u && nonce[12] == 0x80u);

	struct auracast_ble_engine *eng = calloc(1u, sizeof(*eng));
	struct cb_capture cap;

	assert(eng != NULL);
	memset(&cap, 0, sizeof(cap));
	auracast_ble_init(eng, on_pcm, &cap);

	struct auracast_biginfo big;

	memset(&big, 0, sizeof(big));
	big.valid = 1;
	big.seed_aa = 0x13579BDFu;
	big.num_bis = 1u;
	big.bn = 1u;
	big.iso_interval = 8u;
	big.sdu_interval_us = 10000u;
	big.max_sdu = 64u;
	big.base_crc_init = 0x2233u;
	big.phy = 1u;
	big.encrypted = 0;
	big.bis_aa[0] = ble_derive_bis_aa(big.seed_aa, 1u);

	uint8_t pdu[BLE_MAX_PDU_LEN];
	size_t plen = auracast_build_ext_adv_pdu(0x111222u, "Const CSSN", 24000u, 10000u, 1u, 64u,
						 &big, pdu, sizeof(pdu));
	assert(plen > 0);
	assert(auracast_ble_ingest_ext_adv(eng, pdu, plen, -50.0f, 1000u) == 1);

	int16_t src_pcm[240];
	uint8_t lc3_buf[64];

	for (size_t i = 0; i < 240; i++)
		src_pcm[i] = (int16_t)(sin(2.0 * M_PI * 500.0 * (double)i / 24000.0) * 18000.0);
	assert(auracast_lc3_encode(24000u, 10000u, 1u, src_pcm, 240u, lc3_buf, 64u) == 64);

	/* 2. Consecutive unencrypted BIS packets with constant CSSN=0 MUST NOT emit bogus PLC */
	for (uint64_t seq = 0; seq < 6u; seq++) {
		size_t bplen = auracast_build_bis_pdu(&big, 1u, seq, NULL, lc3_buf, 64u, pdu, sizeof(pdu));

		assert(pdu[0] == 0x00u); /* CSSN=0, LLID=0 */
		assert(auracast_ble_ingest_bis(eng, big.bis_aa[0], pdu, bplen, -50.0f, 1010u + seq * 10u) == 1);
	}
	assert(eng->stats.lc3_frames == 6u);
	assert(eng->stats.plc_frames == 0u);
	assert(eng->stats.bis_lost == 0u);

	/* 3. LLID==3 (BIG Control) & plen==0 (empty PDU) MUST be ignored cleanly */
	uint8_t ctrl_pdu[8] = { 0x03u, 4u, 0x00u, 0x01u, 0x02u, 0x03u };
	uint8_t empty_pdu[2] = { 0x00u, 0u };

	assert(auracast_ble_ingest_bis(eng, big.bis_aa[0], ctrl_pdu, 6u, -50.0f, 1070u) == 0);
	assert(auracast_ble_ingest_bis(eng, big.bis_aa[0], empty_pdu, 2u, -50.0f, 1075u) == 0);
	assert(eng->stats.lc3_frames == 6u);
	assert(eng->stats.plc_frames == 0u);

	/* 4. Encrypted BIS: CSTF bit (0x20) masked in AAD (0xc3) AND spoofed bad-MIC packet emits 0 PLC! */
	big.seed_aa = 0x2468ACE0u;
	big.bis_aa[0] = ble_derive_bis_aa(big.seed_aa, 1u);
	big.encrypted = 1;
	for (int i = 0; i < 8; i++)
		big.giv[i] = (uint8_t)(0x31 + i);
	for (int i = 0; i < 16; i++)
		big.gskd[i] = (uint8_t)(0x90 + i);
	uint8_t code[16] = { 0 }, gsk[16];

	memcpy(code, "SPEC-TEST-KEY", 13);
	auracast_derive_gsk(code, big.gskd, gsk);
	plen = auracast_build_ext_adv_pdu(0x333444u, "Enc CSTF", 24000u, 10000u, 1u, 64u,
					  &big, pdu, sizeof(pdu));
	assert(auracast_ble_ingest_ext_adv(eng, pdu, plen, -50.0f, 2000u) == 1);
	auracast_ble_set_code(eng, (const uint8_t *)"SPEC-TEST-KEY", 13);

	/* Valid encrypted BIS seq=0 with CSTF bit (0x20) toggled after build -> still authenticates! */
	size_t bplen = auracast_build_bis_pdu(&big, 1u, 0u, gsk, lc3_buf, 64u, pdu, sizeof(pdu));

	pdu[0] |= 0x20u; /* CSTF bit must be masked out by AAD = hdr & 0xc3 */
	assert(auracast_ble_ingest_bis(eng, big.bis_aa[0], pdu, bplen, -50.0f, 2010u) == 1);
	assert(eng->stats.decrypt_ok == 1u);

	/* Spoofed/corrupt MIC packet 50ms later MUST fail decrypt, emit 0 PLC frames,
	 * and NOT desync counter tracking for the next legitimate packet (seq=1)! */
	uint64_t plc_before = eng->stats.plc_frames;

	bplen = auracast_build_bis_pdu(&big, 1u, 5u, gsk, lc3_buf, 64u, pdu, sizeof(pdu));
	pdu[bplen - 1u] ^= 0xffu; /* corrupt MIC */
	assert(auracast_ble_ingest_bis(eng, big.bis_aa[0], pdu, bplen, -50.0f, 2060u) == -1);
	assert(eng->stats.decrypt_err == 1u);
	assert(eng->stats.plc_frames == plc_before);

	bplen = auracast_build_bis_pdu(&big, 1u, 1u, gsk, lc3_buf, 64u, pdu, sizeof(pdu));
	assert(auracast_ble_ingest_bis(eng, big.bis_aa[0], pdu, bplen, -50.0f, 2020u) == 1);
	assert(eng->stats.decrypt_ok == 2u);
	assert(eng->stats.plc_frames == plc_before);

	auracast_ble_destroy(eng);
	free(eng);
}

int main(void)
{
	test_ble_phy_primitives();
	test_aes_cmac_ccm_crypto();
	test_lc3_roundtrip_and_plc();
	test_full_gfsk_auracast_pipeline();
	test_mt7996_iq_word_and_40msps_multislice();
	test_fuzz_malformed_inputs();
	test_batch4_bis_spec_and_plc_regressions();
	puts("auracast_check: ALL PASS");
	return 0;
}
