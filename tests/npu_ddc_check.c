/* SPDX-License-Identifier: MIT */
/*
 * Verification harness for T3-08: AN7581 8-Core RISC-V NPU Q15 DDC Coprocessor.
 *
 * Tests:
 *   1. A53 silicon-hazard guard: rejects every address in 0x1e900000..0x1ebfffff,
 *      misaligned/out-of-range offsets, and RO debug writes; accepts documented
 *      safe boot/mailbox/MIB/L2C registers and validates mock HW boot sequence.
 *   2. Exact Q15 half-band tap quantization against services/common/src/ddc_taps.h.
 *   3. Quarter-wave Q15 NCO SFDR (> 80 dB) on coherent and non-coherent tones.
 *   4. Exact MT7996_IQ_WORD unpacking sign (+f mixed down to DC, DC subtraction,
 *      optional << 1 scaling).
 *   5. Multi-stage /2, /4, /8, /16 passband accuracy (< 0.5 dB vs float64 ref)
 *      and out-of-band alias rejection (> 55 dB).
 *   6. 8-hart concurrent POSIX thread ring simulation (both lock-free MPMC CAS
 *      and per-hart partitioned modes) with bit-for-bit CPU Q15 reference match
 *      and malformed/zero-length/overflow/hazard-phys job rejection.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hw/an7581/memmap.h"
#include "hw/an7581/npu.h"
#include "hw/an7581/npu_ddc_abi.h"
#include "hw/mt7996/iq_format.h"
#include "ddc_taps.h"
#include "npu_ddc.h"
#include "../../../firmware/npu/ddc_q15.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
		g_failures++; \
	} \
} while (0)

/* ------------------------------------------------------------------------ */
/* Float64 reference DDC using exact services/common/src/ddc_taps.h taps    */
/* ------------------------------------------------------------------------ */

static void ref_hb_stage_f64(const double *in_i, const double *in_q, uint32_t n_in,
			     const float *h, uint32_t n_side,
			     double *out_i, double *out_q)
{
	uint32_t pairs = n_in / 2u;
	uint32_t ev_off = 2u * n_side - 1u;
	uint32_t od_off = n_side;
	double *ev_i = (double *)calloc(ev_off + pairs, sizeof(double));
	double *ev_q = (double *)calloc(ev_off + pairs, sizeof(double));
	double *od_i = (double *)calloc(od_off + pairs, sizeof(double));
	double *od_q = (double *)calloc(od_off + pairs, sizeof(double));

	for (uint32_t k = 0u; k < pairs; k++) {
		ev_i[ev_off + k] = in_i[2u * k];
		ev_q[ev_off + k] = in_q[2u * k];
		od_i[od_off + k] = in_i[2u * k + 1u];
		od_q[od_off + k] = in_q[2u * k + 1u];
	}
	for (uint32_t i = 0u; i < pairs; i++) {
		double ai = 0.5 * od_i[i];
		double aq = 0.5 * od_q[i];
		for (uint32_t j = 0u; j < n_side; j++) {
			double hj = (double)h[j];
			ai += hj * (ev_i[i + n_side - 1u - j] + ev_i[i + n_side + j]);
			aq += hj * (ev_q[i + n_side - 1u - j] + ev_q[i + n_side + j]);
		}
		out_i[i] = ai;
		out_q[i] = aq;
	}
	free(ev_i);
	free(ev_q);
	free(od_i);
	free(od_q);
}

static uint32_t ref_ddc_f64(const uint32_t *words, uint32_t n_in,
			    double freq_offset_hz, double fs_hz,
			    uint32_t decim_stage_mask,
			    double *out_i, double *out_q)
{
	double *cur_i = (double *)calloc(n_in, sizeof(double));
	double *cur_q = (double *)calloc(n_in, sizeof(double));
	double *nxt_i = (double *)calloc(n_in, sizeof(double));
	double *nxt_q = (double *)calloc(n_in, sizeof(double));

	for (uint32_t k = 0u; k < n_in; k++) {
		double xi = (double)MT7996_IQ_GET_I(words[k]);
		double xq = (double)MT7996_IQ_GET_Q(words[k]);
		double ang = -2.0 * M_PI * (freq_offset_hz / fs_hz) * (double)k;
		double c = cos(ang);
		double s = sin(ang);
		cur_i[k] = xi * c - xq * s;
		cur_q[k] = xi * s + xq * c;
	}

	uint32_t n = n_in;
	const float *taps[4];
	uint32_t sides[4];
	uint32_t ns = 0u;

	if (decim_stage_mask & NPU_DDC_STAGE_EXTRA_FIRST) {
		taps[ns] = ddc_hb_first; sides[ns] = DDC_HB_FIRST_SIDE; ns++;
	}
	if (decim_stage_mask & NPU_DDC_STAGE_FIRST) {
		taps[ns] = ddc_hb_first; sides[ns] = DDC_HB_FIRST_SIDE; ns++;
	}
	if (decim_stage_mask & NPU_DDC_STAGE_WIDE) {
		taps[ns] = ddc_hb_wide; sides[ns] = DDC_HB_WIDE_SIDE; ns++;
	}
	if (decim_stage_mask & NPU_DDC_STAGE_SHARP) {
		taps[ns] = ddc_hb_sharp; sides[ns] = DDC_HB_SHARP_SIDE; ns++;
	}

	for (uint32_t s = 0u; s < ns; s++) {
		ref_hb_stage_f64(cur_i, cur_q, n, taps[s], sides[s], nxt_i, nxt_q);
		n /= 2u;
		memcpy(cur_i, nxt_i, n * sizeof(double));
		memcpy(cur_q, nxt_q, n * sizeof(double));
	}
	memcpy(out_i, cur_i, n * sizeof(double));
	memcpy(out_q, cur_q, n * sizeof(double));

	free(cur_i);
	free(cur_q);
	free(nxt_i);
	free(nxt_q);
	return n;
}

/* ------------------------------------------------------------------------ */
/* Test 1: A53 Silicon Hazard Guard & Safe MMIO Boot Sequence               */
/* ------------------------------------------------------------------------ */

static void test_silicon_hazard_guard(void)
{
	/* Exhaustive boundary & stride sweep of forbidden 0x1e900000..0x1ebfffff. */
	static const uint64_t forbidden_phys[] = {
		0x1e900000ULL, 0x1e900004ULL, 0x1e90fffcULL, 0x1e910000ULL,
		0x1ea00000ULL, 0x1eb00000ULL, 0x1ebffff8ULL, 0x1ebffffcULL,
		0x1ebfffffULL,
		/* Out-of-block and misaligned addresses */
		0x00000000ULL, 0x1e800000ULL, 0x1e8ffffcULL, 0x1ec13000ULL,
		0x1ec06001ULL, 0x1ec06002ULL, 0x84000000ULL, 0xffffffffULL
	};
	for (size_t i = 0; i < sizeof(forbidden_phys) / sizeof(forbidden_phys[0]); i++) {
		CHECK(!npu_ddc_a53_phys_is_safe_read(forbidden_phys[i]),
		      "forbidden phys 0x%llx was wrongly allowed",
		      (unsigned long long)forbidden_phys[i]);
	}

	/* Sweep every 4 KiB page inside 0x1e900000..0x1ebfffff. */
	for (uint32_t ofs = 0u; ofs < AN7581_NPU_SRAM_WINDOW_SIZE; ofs += 0x1000u) {
		CHECK(!npu_ddc_a53_offset_is_safe_read(ofs),
		      "forbidden NPU offset +0x%x allowed for read", ofs);
		CHECK(!npu_ddc_a53_offset_is_safe_write(ofs),
		      "forbidden NPU offset +0x%x allowed for write", ofs);
		CHECK(!npu_ddc_a53_phys_is_safe_read((uint64_t)AN7581_NPU_BASE + (uint64_t)ofs),
		      "forbidden NPU phys 0x%x allowed", AN7581_NPU_BASE + ofs);
	}

	/* Verify safe documented registers are accepted. */
	static const uint32_t safe_rw_offsets[] = {
		AN7581_NPU_BOOT_TRIGGER,
		AN7581_NPU_BOOT_CONFIG,
		AN7581_NPU_BOOT_BASE(0u),
		AN7581_NPU_BOOT_BASE(7u),
		AN7581_NPU_MBOX_INT_STATUS,
		AN7581_NPU_MBOX_INT_MASK(0u),
		AN7581_NPU_MBQ0_CTRL(0u),
		AN7581_NPU_MBQ0_CTRL(3u),
		AN7581_NPU_MBQ8_CTRL(0u),
		AN7581_NPU_MBQ8_CTRL(3u),
		AN7581_NPU_MIB(0u),
		AN7581_NPU_MIB(AN7581_NPU_MIB_DRAM_SCRATCH),
		AN7581_NPU_MIB(31u),
		AN7581_NPU_L2C_EN,
		AN7581_NPU_WDT_TIMER_CTRL(0u),
		AN7581_NPU_WDT_TIMER_CTRL(7u)
	};
	for (size_t i = 0; i < sizeof(safe_rw_offsets) / sizeof(safe_rw_offsets[0]); i++) {
		uint32_t ofs = safe_rw_offsets[i];
		CHECK(npu_ddc_a53_offset_is_safe_read(ofs), "safe offset +0x%x rejected for read", ofs);
		CHECK(npu_ddc_a53_offset_is_safe_write(ofs), "safe offset +0x%x rejected for write", ofs);
		CHECK(npu_ddc_a53_phys_is_safe_read((uint64_t)AN7581_NPU_BASE + (uint64_t)ofs),
		      "safe phys 0x%x rejected", AN7581_NPU_BASE + ofs);
	}

	/* PC_DBG registers are RO: safe to read, rejected for write. */
	for (uint32_t c = 0u; c < AN7581_NPU_NUM_CORES; c++) {
		uint32_t pc_ofs = AN7581_NPU_PC_DBG(c) + AN7581_NPU_PC_DBG_PC;
		CHECK(npu_ddc_a53_offset_is_safe_read(pc_ofs), "PC_DBG(%u) read rejected", c);
		CHECK(!npu_ddc_a53_offset_is_safe_write(pc_ofs), "PC_DBG(%u) write wrongly allowed", c);
	}

	/* Mock safe register bank test: verify MMIO helpers reject hazard offsets & perform boot. */
	uint32_t *mock_regs = (uint32_t *)calloc(AN7581_NPU_REGS_SIZE / 4u, sizeof(uint32_t));
	CHECK(mock_regs != NULL, "calloc mock_regs");

	npu_ddc_config_t cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.mock_regs = mock_regs;

	npu_ddc_ctx_t ctx;
	CHECK(npu_ddc_init(&ctx, &cfg) == 0, "npu_ddc_init mock_regs failed");

	uint32_t val = 0xdeadbeefu;
	CHECK(npu_ddc_mmio_read32(&ctx, 0x000000u, &val) == -EACCES && val == 0u,
	      "read at +0x000000 not blocked with -EACCES");
	CHECK(npu_ddc_mmio_read32(&ctx, 0x2ffffcu, &val) == -EACCES && val == 0u,
	      "read at +0x2ffffc not blocked with -EACCES");
	CHECK(npu_ddc_mmio_write32(&ctx, 0x000000u, 1u) == -EACCES,
	      "write at +0x000000 not blocked with -EACCES");
	CHECK(npu_ddc_mmio_write32(&ctx, AN7581_NPU_PC_DBG(0u), 1u) == -EACCES,
	      "write to RO PC_DBG not blocked");

	/* Invalid boot params rejected (hazard window, BL31 ATF, misalignment, 32-bit wrap). */
	CHECK(npu_ddc_hw_boot(&ctx, AN7581_RSV_NPU_BIN_BASE, 0u, NPU_DDC_DEFAULT_RING_PHYS, 0) == -EINVAL,
	      "0-byte firmware boot not rejected");
	CHECK(npu_ddc_hw_boot(&ctx, 0x1e900000u, 4096u, NPU_DDC_DEFAULT_RING_PHYS, 0) == -EACCES,
	      "hazard firmware address not rejected with -EACCES");
	CHECK(npu_ddc_hw_boot(&ctx, AN7581_RSV_NPU_BIN_BASE, 4096u, 0x1e900000u, 0) == -EACCES,
	      "hazard ring_phys not rejected with -EACCES");
	CHECK(npu_ddc_hw_boot(&ctx, AN7581_DRAM_BASE, 4096u, NPU_DDC_DEFAULT_RING_PHYS, 0) == -EINVAL,
	      "BL31 ATF firmware address not rejected");
	CHECK(npu_ddc_hw_boot(&ctx, AN7581_RSV_NPU_BIN_BASE, 4096u, AN7581_DRAM_BASE, 0) == -EINVAL,
	      "BL31 ATF ring_phys not rejected");
	CHECK(npu_ddc_hw_boot(&ctx, AN7581_RSV_NPU_BIN_BASE, 4096u, 0x84200040u, 0) == -EINVAL,
	      "non-4KiB-aligned ring_phys not rejected");
	CHECK(npu_ddc_hw_boot(&ctx, 0xfffff800u, 4096u, NPU_DDC_DEFAULT_RING_PHYS, 0) == -EINVAL,
	      "wrapping fw_phys + fw_bytes not rejected");
	CHECK(npu_ddc_hw_boot(&ctx, AN7581_RSV_NPU_BIN_BASE, 4096u, 0xfffff000u, 0) == -EINVAL,
	      "wrapping ring_phys + sizeof(ring) not rejected");
	CHECK(npu_ddc_hw_boot(&ctx, NPU_DDC_DEFAULT_RING_PHYS, 4096u, NPU_DDC_DEFAULT_RING_PHYS, 0) == -EINVAL,
	      "identical fw_phys and ring_phys overlap not rejected");
	CHECK(npu_ddc_hw_boot(&ctx, NPU_DDC_DEFAULT_RING_PHYS - 1024u, 2048u, NPU_DDC_DEFAULT_RING_PHYS, 0) == -EINVAL,
	      "partial fw_phys / ring_phys overlap not rejected");
	CHECK(npu_ddc_hw_boot(&ctx, NPU_DDC_DEFAULT_RING_PHYS + 1024u, 2048u, NPU_DDC_DEFAULT_RING_PHYS, 0) == -EINVAL,
	      "fw_phys inside ring_phys not rejected");

	/* npu_ddc_init() must also reject hazardous, ATF, unaligned, out-of-window, & wrapping ring_phys. */
	{
		npu_ddc_ctx_t bad_ctx;
		npu_ddc_config_t bad_cfg;

		memset(&bad_cfg, 0, sizeof(bad_cfg));
		bad_cfg.allow_hw = 1;
		bad_cfg.dram_ring_phys = 0x1e900000u;
		CHECK(npu_ddc_init(&bad_ctx, &bad_cfg) == -EACCES,
		      "init with hazard dram_ring_phys=0x1e900000 not blocked with -EACCES");

		bad_cfg.dram_ring_phys = 0x1ebff000u;
		CHECK(npu_ddc_init(&bad_ctx, &bad_cfg) == -EACCES,
		      "init with hazard dram_ring_phys=0x1ebff000 not blocked with -EACCES");

		bad_cfg.dram_ring_phys = AN7581_DRAM_BASE;
		CHECK(npu_ddc_init(&bad_ctx, &bad_cfg) == -EINVAL,
		      "init with BL31 ATF dram_ring_phys=0x80000000 not rejected");

		bad_cfg.dram_ring_phys = 0x84200040u;
		CHECK(npu_ddc_init(&bad_ctx, &bad_cfg) == -EINVAL,
		      "init with non-4KiB-aligned dram_ring_phys not rejected");

		bad_cfg.dram_ring_phys = 0xfffff000u;
		bad_cfg.dram_limit = 0xffffffc0u;
		CHECK(npu_ddc_init(&bad_ctx, &bad_cfg) == -EINVAL,
		      "init with wrapping dram_ring_phys=0xfffff000 not rejected");

		bad_cfg.dram_base = 0x84000000u;
		bad_cfg.dram_limit = 0xffffffe0u;
		bad_cfg.dram_ring_phys = 0x84200000u;
		CHECK(npu_ddc_init(&bad_ctx, &bad_cfg) == -EINVAL,
		      "init with dram_limit > 0xffffffc0 not rejected");

		bad_cfg.dram_base = 0x84000000u;
		bad_cfg.dram_limit = 0x84100000u;
		bad_cfg.dram_ring_phys = 0x84200000u;
		CHECK(npu_ddc_init(&bad_ctx, &bad_cfg) == -EINVAL,
		      "init with ring_phys outside [dram_base, dram_limit) not rejected");

		CHECK(!npu_ddc_dram_range_is_safe(0x1e900000u, 4096u, 4096u), "dram_range_is_safe hazard");
		CHECK(!npu_ddc_dram_range_is_safe(0x80000000u, 4096u, 4096u), "dram_range_is_safe ATF");
		CHECK(!npu_ddc_dram_range_is_safe(0xfffff000u, 8192u, 4096u), "dram_range_is_safe wrap");
		CHECK(npu_ddc_dram_range_is_safe(0x84200000u, (uint32_t)sizeof(struct npu_ddc_ring), 4096u),
		      "dram_range_is_safe valid ring rejected");
	}

	/* Valid boot sequence populates MIB(10), BOOT_BASE(0..7), BOOT_CONFIG, BOOT_TRIGGER, L2C_EN. */
	CHECK(npu_ddc_hw_boot(&ctx, AN7581_RSV_NPU_BIN_BASE, 4652u, NPU_DDC_DEFAULT_RING_PHYS, 1) == 0,
	      "valid hw_boot failed");

	CHECK(npu_ddc_mmio_read32(&ctx, AN7581_NPU_MIB(AN7581_NPU_MIB_DRAM_SCRATCH), &val) == 0 &&
	      val == NPU_DDC_DEFAULT_RING_PHYS, "MIB(10) mismatch: 0x%x", val);
	CHECK(npu_ddc_mmio_read32(&ctx, AN7581_NPU_L2C_EN, &val) == 0 &&
	      val == AN7581_NPU_L2C_EN_EN, "L2C_EN mismatch: 0x%x", val);
	for (uint32_t c = 0u; c < AN7581_NPU_NUM_CORES; c++) {
		CHECK(npu_ddc_mmio_read32(&ctx, AN7581_NPU_BOOT_BASE(c), &val) == 0 &&
		      val == AN7581_RSV_NPU_BIN_BASE, "BOOT_BASE(%u) mismatch: 0x%x", c, val);
	}
	CHECK(npu_ddc_mmio_read32(&ctx, AN7581_NPU_BOOT_CONFIG, &val) == 0 &&
	      val == AN7581_NPU_BOOT_CONFIG_ALL, "BOOT_CONFIG mismatch: 0x%x", val);
	CHECK(npu_ddc_mmio_read32(&ctx, AN7581_NPU_BOOT_TRIGGER, &val) == 0 &&
	      val == AN7581_NPU_BOOT_TRIGGER_GO, "BOOT_TRIGGER mismatch: 0x%x", val);
	uint32_t tok1 = 0u, tok2 = 0u;
	CHECK(npu_ddc_mmio_read32(&ctx, AN7581_NPU_MIB(NPU_DDC_MIB_BOOT_TOKEN), &tok1) == 0 &&
	      tok1 != 0u && tok1 != NPU_DDC_POOL_BSS_DONE_MAGIC,
	      "MIB(12) boot token 1 invalid: 0x%x", tok1);
	CHECK(npu_ddc_hw_boot(&ctx, AN7581_RSV_NPU_BIN_BASE, 4652u, NPU_DDC_DEFAULT_RING_PHYS, 0) == 0,
	      "second valid hw_boot failed");
	CHECK(npu_ddc_mmio_read32(&ctx, AN7581_NPU_MIB(NPU_DDC_MIB_BOOT_TOKEN), &tok2) == 0 &&
	      tok2 != 0u && tok2 != NPU_DDC_POOL_BSS_DONE_MAGIC && tok2 != tok1,
	      "MIB(12) boot token 2 not distinct from boot 1: 0x%x vs 0x%x", tok2, tok1);

	npu_ddc_destroy(&ctx);
	free(mock_regs);
}

/* ------------------------------------------------------------------------ */
/* Test 2: Exact Q15 Half-Band Tap Quantization vs ddc_taps.h               */
/* ------------------------------------------------------------------------ */

static void test_q15_taps_match_ddc_taps_h(void)
{
	for (uint32_t i = 0u; i < DDC_HB_FIRST_SIDE; i++) {
		long long want = llround((double)ddc_hb_first[i] * 32768.0);
		CHECK(npu_ddc_q15_hb_first[i] == (int16_t)want,
		      "hb_first[%u]=%d want %lld", i, npu_ddc_q15_hb_first[i], want);
	}
	for (uint32_t i = 0u; i < DDC_HB_WIDE_SIDE; i++) {
		long long want = llround((double)ddc_hb_wide[i] * 32768.0);
		CHECK(npu_ddc_q15_hb_wide[i] == (int16_t)want,
		      "hb_wide[%u]=%d want %lld", i, npu_ddc_q15_hb_wide[i], want);
	}
	for (uint32_t i = 0u; i < DDC_HB_SHARP_SIDE; i++) {
		long long want = llround((double)ddc_hb_sharp[i] * 32768.0);
		CHECK(npu_ddc_q15_hb_sharp[i] == (int16_t)want,
		      "hb_sharp[%u]=%d want %lld", i, npu_ddc_q15_hb_sharp[i], want);
	}
}

/* ------------------------------------------------------------------------ */
/* Test 3: Q15 Quarter-Wave NCO SFDR (> 80 dB)                              */
/* ------------------------------------------------------------------------ */

static void test_q15_nco_sfdr(void)
{
	enum { N = 1024 };
	int16_t in_cs16[2 * N];
	int16_t out_cs16[2 * N];

	/* Constant full-scale real carrier mixed by coherent bin k=137. */
	for (int i = 0; i < N; i++) {
		in_cs16[2 * i] = 28000;
		in_cs16[2 * i + 1] = 0;
	}

	const int target_bin = 137;
	/* Positive rotation +target_bin/N: step = +round(target_bin/N * 2^32). */
	int32_t step = (int32_t)(uint32_t)llround(((double)target_bin / (double)N) * 4294967296.0);

	npu_ddc_job_req_t req;
	memset(&req, 0, sizeof(req));
	req.in_buf = in_cs16;
	req.out_iq = out_cs16;
	req.n_samples = N;
	req.nco_phase_q31 = 0;
	req.nco_step_q31 = step;
	req.decim_stage_mask = NPU_DDC_DECIM_1;
	req.flags = NPU_DDC_FLAG_IN_CS16;

	npu_ddc_job_result_t res;
	CHECK(npu_ddc_exec_cpu(&req, &res) == 0, "NCO SFDR exec failed");
	CHECK(res.out_samples == N, "out_samples=%u", res.out_samples);

	/* Exact complex DFT across all N bins. */
	double sig_pwr = 0.0;
	double max_spur_pwr = 0.0;
	for (int k = 0; k < N; k++) {
		double re = 0.0, im = 0.0;
		double w = -2.0 * M_PI * (double)k / (double)N;
		for (int n = 0; n < N; n++) {
			double a = w * (double)n;
			double c = cos(a), s = sin(a);
			double xi = (double)out_cs16[2 * n];
			double xq = (double)out_cs16[2 * n + 1];
			re += xi * c - xq * s;
			im += xi * s + xq * c;
		}
		double p = re * re + im * im;
		if (k == target_bin)
			sig_pwr = p;
		else if (p > max_spur_pwr)
			max_spur_pwr = p;
	}
	double sfdr_db = 10.0 * log10(sig_pwr / (max_spur_pwr + 1e-30));
	printf("  [Q15 NCO] coherent bin=%d (N=%d) SFDR = %.2f dB\n", target_bin, N, sfdr_db);
	CHECK(sfdr_db > 80.0, "Q15 NCO SFDR %.2f dB <= 80 dB", sfdr_db);

	/* Second SFDR test with N=1536 (non-power-of-2, denominator 3*512) so 2/3 of
	 * samples land strictly between quarter-wave LUT entries and stress linear interp. */
	{
		enum { N2 = 1536 };
		int16_t *in2 = (int16_t *)malloc(2u * N2 * sizeof(int16_t));
		int16_t *out2 = (int16_t *)malloc(2u * N2 * sizeof(int16_t));
		CHECK(in2 != NULL && out2 != NULL, "malloc NCO interp buffers");
		for (int i = 0; i < N2; i++) {
			in2[2 * i] = 28000;
			in2[2 * i + 1] = 0;
		}
		const int bin2 = 197;
		req.in_buf = in2;
		req.out_iq = out2;
		req.n_samples = N2;
		req.nco_phase_q31 = 0x00123456; /* non-zero fractional initial phase */
		req.nco_step_q31 = (int32_t)(uint32_t)llround(((double)bin2 / (double)N2) * 4294967296.0);
		CHECK(npu_ddc_exec_cpu(&req, &res) == 0, "NCO interp SFDR exec failed");

		double sig2 = 0.0, spur2 = 0.0;
		for (int k = 0; k < N2; k++) {
			double re = 0.0, im = 0.0;
			double w = -2.0 * M_PI * (double)k / (double)N2;
			for (int n = 0; n < N2; n++) {
				double a = w * (double)n;
				double c = cos(a), s = sin(a);
				double xi = (double)out2[2 * n];
				double xq = (double)out2[2 * n + 1];
				re += xi * c - xq * s;
				im += xi * s + xq * c;
			}
			double p = re * re + im * im;
			if (k == bin2)
				sig2 = p;
			else if (p > spur2)
				spur2 = p;
		}
		double sfdr2_db = 10.0 * log10(sig2 / (spur2 + 1e-30));
		printf("  [Q15 NCO] interp bin=%d (N=%d) SFDR = %.2f dB\n", bin2, N2, sfdr2_db);
		CHECK(sfdr2_db > 85.0, "Q15 NCO interpolated SFDR %.2f dB <= 85 dB", sfdr2_db);
		free(in2);
		free(out2);
	}

	/* Also verify LUT max error against double precision across 4096 angles. */
	double max_abs_err = 0.0;
	for (uint32_t i = 0u; i < 4096u; i++) {
		uint32_t phase = i * (0x100000u + 73u);
		int16_t c15, s15;
		npu_ddc_q15_nco_cs(phase, &c15, &s15);
		double ang = 2.0 * M_PI * ((double)phase / 4294967296.0);
		double ec = fabs((double)c15 / 32767.0 - cos(ang));
		double es = fabs((double)s15 / 32767.0 - sin(ang));
		if (ec > max_abs_err) max_abs_err = ec;
		if (es > max_abs_err) max_abs_err = es;
	}
	printf("  [Q15 NCO] max sin/cos error = %.6f (%.2f dB)\n",
	       max_abs_err, 20.0 * log10(max_abs_err + 1e-12));
	CHECK(max_abs_err < 1.0e-4, "Q15 NCO LUT error %.6f too large", max_abs_err);
}

/* ------------------------------------------------------------------------ */
/* Test 4: Exact MT7996_IQ_WORD Sign (+f -> DC), DC Sub & << 1 Scaling      */
/* ------------------------------------------------------------------------ */

static void test_mt7996_unpack_and_sign(void)
{
	enum { N = 1024 };
	const double fs = 80e6;
	const double f_sig = +10e6; /* +f baseband tone */
	const double amp = 6000.0;
	uint32_t words[N];
	int16_t out_iq[2 * N];

	/* Verify negative & extreme 14-bit two's complement word round-trip. */
	uint32_t w_ext = MT7996_IQ_WORD(-8192, 8191);
	CHECK(MT7996_IQ_GET_I(w_ext) == -8192 && MT7996_IQ_GET_Q(w_ext) == 8191,
	      "MT7996_IQ_WORD extreme sign-extension failed");

	/* Inject +10 MHz tone + DC offset (dc_i = 420, dc_q = -315). */
	for (int n = 0; n < N; n++) {
		double ang = 2.0 * M_PI * (f_sig / fs) * (double)n;
		int xi = (int)llround(amp * cos(ang)) + 420;
		int xq = (int)llround(amp * sin(ang)) - 315;
		words[n] = MT7996_IQ_WORD(xi, xq);
	}

	npu_ddc_job_req_t req;
	memset(&req, 0, sizeof(req));
	req.in_buf = words;
	req.out_iq = out_iq;
	req.n_samples = N;
	req.nco_phase_q31 = 0;
	req.nco_step_q31 = npu_ddc_nco_step_q31(f_sig, fs);
	req.decim_stage_mask = NPU_DDC_DECIM_4;
	req.flags = NPU_DDC_FLAG_IN_MT7996 | NPU_DDC_FLAG_DC_SUB;
	req.dc_i = 420;
	req.dc_q = -315;

	npu_ddc_job_result_t res;
	CHECK(npu_ddc_exec_cpu(&req, &res) == 0, "MT7996 +f->DC exec failed");
	CHECK(res.out_samples == N / 4, "out_samples=%u", res.out_samples);

	/* Steady-state samples (after 32-sample FIR transient) must sit at DC = (+6000, 0). */
	double sum_i = 0.0, sum_q = 0.0;
	int cnt = 0;
	for (uint32_t k = 40u; k < res.out_samples - 8u; k++) {
		sum_i += (double)out_iq[2u * k];
		sum_q += (double)out_iq[2u * k + 1u];
		cnt++;
	}
	double mean_i = sum_i / (double)cnt;
	double mean_q = sum_q / (double)cnt;
	double gain_err_db = 20.0 * log10(fabs(mean_i) / amp);
	double q_leak_db = 20.0 * log10((fabs(mean_q) + 1e-6) / amp);

	printf("  [MT7996 +f->DC] mean_I=%.2f mean_Q=%.2f gain_err=%.4f dB Q_leak=%.1f dB\n",
	       mean_i, mean_q, gain_err_db, q_leak_db);
	CHECK(mean_i > 5900.0 && mean_i < 6100.0, "expected +6000 DC I, got %.2f", mean_i);
	CHECK(fabs(gain_err_db) < 0.2, "DC magnitude error %.3f dB >= 0.2 dB", gain_err_db);
	CHECK(q_leak_db < -55.0, "quadrature leakage %.1f dB >= -55 dB", q_leak_db);

	/* Opposite-sign tone (-15 MHz) with +15 MHz NCO mixes to -30 MHz -> rejected by /4 FIR. */
	for (int n = 0; n < N; n++) {
		double ang = 2.0 * M_PI * (-15e6 / fs) * (double)n;
		words[n] = MT7996_IQ_WORD((int)llround(amp * cos(ang)), (int)llround(amp * sin(ang)));
	}
	req.nco_step_q31 = npu_ddc_nco_step_q31(+15e6, fs);
	req.flags = NPU_DDC_FLAG_IN_MT7996;
	CHECK(npu_ddc_exec_cpu(&req, &res) == 0, "image rejection exec failed");

	double pwr = 0.0;
	cnt = 0;
	for (uint32_t k = 40u; k < res.out_samples - 8u; k++) {
		double oi = (double)out_iq[2u * k];
		double oq = (double)out_iq[2u * k + 1u];
		pwr += oi * oi + oq * oq;
		cnt++;
	}
	double img_rej_db = 20.0 * log10(amp / (sqrt(pwr / (double)cnt) + 1e-9));
	printf("  [MT7996 sign]   image -15 MHz rejection = %.2f dB\n", img_rej_db);
	CHECK(img_rej_db > 55.0, "opposite-sign image rejection %.2f dB <= 55 dB", img_rej_db);
}

/* ------------------------------------------------------------------------ */
/* Test 5: Multi-Stage /2, /4, /8, /16 Accuracy & Alias Rejection           */
/* ------------------------------------------------------------------------ */

static void test_multistage_decimation(void)
{
	static const struct {
		const char *name;
		uint32_t mask;
		uint32_t decim;
		double alias_offset_frac; /* offset from NCO center as fraction of fs */
	} cases[] = {
		{ "/2",  NPU_DDC_DECIM_2,  2u,  0.35 },   /* sharp stopband >= 0.2875*fs */
		{ "/4",  NPU_DDC_DECIM_4,  4u,  0.17 },   /* sharp@fs/2 stopband >= 0.14375*fs */
		{ "/8",  NPU_DDC_DECIM_8,  8u,  0.085 },  /* sharp@fs/4 stopband >= 0.0719*fs */
		{ "/16", NPU_DDC_DECIM_16, 16u, 0.045 },  /* sharp@fs/8 stopband >= 0.036*fs */
	};

	const uint32_t N = NPU_DDC_MAX_SAMPLES_PER_JOB; /* 2048 */
	const double fs = 160e6;
	const double nco_f = +12.5e6;
	const double amp = 6000.0;
	uint32_t *words = (uint32_t *)malloc(N * sizeof(uint32_t));
	int16_t *out_q15 = (int16_t *)malloc(2u * N * sizeof(int16_t));
	double *ref_i = (double *)malloc(N * sizeof(double));
	double *ref_q = (double *)malloc(N * sizeof(double));

	for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
		uint32_t D = cases[c].decim;
		/* 1. Passband tone inside output passband: f_pb = nco_f + 0.06 * (fs / D). */
		double f_pb = nco_f + 0.06 * (fs / (double)D);
		for (uint32_t n = 0u; n < N; n++) {
			double ang = 2.0 * M_PI * (f_pb / fs) * (double)n;
			words[n] = MT7996_IQ_WORD((int)llround(amp * cos(ang)),
						  (int)llround(amp * sin(ang)));
		}

		npu_ddc_job_req_t req;
		memset(&req, 0, sizeof(req));
		req.in_buf = words;
		req.out_iq = out_q15;
		req.n_samples = N;
		req.nco_phase_q31 = 0;
		req.nco_step_q31 = npu_ddc_nco_step_q31(nco_f, fs);
		req.decim_stage_mask = cases[c].mask;
		req.flags = NPU_DDC_FLAG_IN_MT7996;

		npu_ddc_job_result_t res;
		CHECK(npu_ddc_exec_cpu(&req, &res) == 0, "%s passband exec failed", cases[c].name);
		CHECK(res.out_samples == N / D, "%s out_samples=%u want %u",
		      cases[c].name, res.out_samples, N / D);

		uint32_t ref_n = ref_ddc_f64(words, N, nco_f, fs, cases[c].mask, ref_i, ref_q);
		CHECK(ref_n == res.out_samples, "%s ref_n mismatch", cases[c].name);

		/* Skip causal startup transient (32 output samples). */
		uint32_t settle = 36u;
		double pwr_q15 = 0.0, pwr_ref = 0.0, err_sq = 0.0;
		uint32_t cnt = 0u;
		for (uint32_t k = settle; k < res.out_samples; k++) {
			double qi = (double)out_q15[2u * k];
			double qq = (double)out_q15[2u * k + 1u];
			double ri = ref_i[k];
			double rq = ref_q[k];
			pwr_q15 += qi * qi + qq * qq;
			pwr_ref += ri * ri + rq * rq;
			double di = qi - ri, dq = qq - rq;
			err_sq += di * di + dq * dq;
			cnt++;
		}
		double mag_err_db = 10.0 * log10(pwr_q15 / pwr_ref);
		double rmse = sqrt(err_sq / (double)cnt);

		/* 2. Out-of-band alias tone rejection. */
		double f_alias = nco_f + cases[c].alias_offset_frac * fs;
		for (uint32_t n = 0u; n < N; n++) {
			double ang = 2.0 * M_PI * (f_alias / fs) * (double)n;
			words[n] = MT7996_IQ_WORD((int)llround(amp * cos(ang)),
						  (int)llround(amp * sin(ang)));
		}
		CHECK(npu_ddc_exec_cpu(&req, &res) == 0, "%s alias exec failed", cases[c].name);

		double alias_pwr = 0.0;
		cnt = 0u;
		for (uint32_t k = settle; k < res.out_samples; k++) {
			double qi = (double)out_q15[2u * k];
			double qq = (double)out_q15[2u * k + 1u];
			alias_pwr += qi * qi + qq * qq;
			cnt++;
		}
		double rej_db = 20.0 * log10(amp / (sqrt(alias_pwr / (double)cnt) + 1e-9));

		printf("  [DDC %-3s] passband err = %+.4f dB (RMSE %.2f LSB), alias rej = %.2f dB\n",
		       cases[c].name, mag_err_db, rmse, rej_db);
		CHECK(fabs(mag_err_db) < 0.5, "%s passband error %.4f dB >= 0.5 dB", cases[c].name, mag_err_db);
		CHECK(rmse < 4.0, "%s RMSE %.2f LSB too large", cases[c].name, rmse);
		CHECK(rej_db > 55.0, "%s alias rejection %.2f dB <= 55 dB", cases[c].name, rej_db);
	}

	free(words);
	free(out_q15);
	free(ref_i);
	free(ref_q);
}

/* ------------------------------------------------------------------------ */
/* Test 6: 8-Hart Concurrent Lock-Free Ring Simulation + Error Injection    */
/* ------------------------------------------------------------------------ */

struct sim_dram {
	uint8_t *mem;
	uint32_t base_phys;
	uint32_t size;
};

static void *sim_phys_map(uint32_t phys_addr, uint32_t bytes, void *user)
{
	struct sim_dram *d = (struct sim_dram *)user;

	if (phys_addr < d->base_phys || bytes == 0u)
		return NULL;
	uint32_t off = phys_addr - d->base_phys;
	if (off > d->size || bytes > d->size - off)
		return NULL;
	return d->mem + off;
}

struct hart_thread_arg {
	struct npu_ddc_ring *ring;
	struct sim_dram *dram;
	uint32_t hart_id;
};

static void *hart_worker_thread(void *arg)
{
	struct hart_thread_arg *a = (struct hart_thread_arg *)arg;
	struct npu_ddc_q15_scratch *scratch = npu_ddc_scratch_alloc();
	uint32_t part_cursor = a->hart_id;

	__atomic_store_n(&a->ring->harts[a->hart_id].state, NPU_DDC_HART_READY, __ATOMIC_RELEASE);

	for (;;) {
		uint32_t hf = __atomic_load_n(&a->ring->ctrl.host_flags, __ATOMIC_ACQUIRE);
		int did = npu_ddc_worker_step(a->ring, a->hart_id, &part_cursor,
					      sim_phys_map, a->dram, scratch);
		if (hf & NPU_DDC_CTRL_STOP)
			break;
		if (did <= 0)
			sched_yield();
	}

	npu_ddc_scratch_free(scratch);
	return NULL;
}

static void run_8hart_mode_test(int partitioned, uint32_t n_jobs)
{
	const uint32_t dram_base = NPU_DDC_DEFAULT_DRAM_BASE;
	const uint32_t dram_size = 2u * 1024u * 1024u;
	struct sim_dram dram;
	dram.mem = (uint8_t *)calloc(1u, dram_size);
	dram.base_phys = dram_base;
	dram.size = dram_size;
	CHECK(dram.mem != NULL, "calloc sim dram");

	struct npu_ddc_ring *ring = NULL;
	CHECK(posix_memalign((void **)&ring, NPU_DDC_CACHE_LINE, sizeof(*ring)) == 0 && ring != NULL,
	      "posix_memalign ring");
	uint32_t host_flags = NPU_DDC_CTRL_RUN | (partitioned ? NPU_DDC_CTRL_PARTITIONED : 0u);
	const uint32_t sim_fw_phys = dram_base + 0x1e0000u;
	const uint32_t sim_fw_bytes = 4864u;
	const uint32_t sim_ring_phys = dram_base + 0x1f0000u;
	npu_ddc_ring_init(ring, dram_base, dram_base + dram_size, host_flags);
	ring->ctrl.fw_phys = sim_fw_phys;
	ring->ctrl.fw_bytes = sim_fw_bytes;
	ring->ctrl.ring_phys = sim_ring_phys;

	npu_ddc_config_t cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.mock_ring = ring;
	cfg.dram_base = dram_base;
	cfg.dram_limit = dram_base + dram_size;
	cfg.partitioned_mode = partitioned;

	npu_ddc_ctx_t ctx;
	CHECK(npu_ddc_init(&ctx, &cfg) == 0, "init mock ring ctx");
	CHECK(npu_ddc_backend(&ctx) == NPU_DDC_BACKEND_MOCK_RING, "expected MOCK_RING backend");

	pthread_t tids[NPU_DDC_NUM_HARTS];
	struct hart_thread_arg args[NPU_DDC_NUM_HARTS];
	for (uint32_t h = 0u; h < NPU_DDC_NUM_HARTS; h++) {
		args[h].ring = ring;
		args[h].dram = &dram;
		args[h].hart_id = h;
		CHECK(pthread_create(&tids[h], NULL, hart_worker_thread, &args[h]) == 0,
		      "pthread_create hart %u", h);
	}

	/* Prepare n_jobs distinct burst jobs in simulated DRAM (64 slots reused per chunk). */
	static const uint32_t masks[5] = {
		NPU_DDC_DECIM_1, NPU_DDC_DECIM_2, NPU_DDC_DECIM_4, NPU_DDC_DECIM_8, NPU_DDC_DECIM_16
	};
	npu_ddc_job_req_t *reqs = (npu_ddc_job_req_t *)calloc(n_jobs, sizeof(*reqs));
	npu_ddc_job_result_t *results = (npu_ddc_job_result_t *)calloc(n_jobs, sizeof(*results));
	uint32_t slot_stride = NPU_DDC_MAX_SAMPLES_PER_JOB * 4u; /* 8 KiB per input/output buffer */

	/* Process in waves of <= 64 so simulated DRAM slots don't collide across waves. */
	uint32_t done_total = 0u;
	while (done_total < n_jobs) {
		uint32_t wave = n_jobs - done_total;
		if (wave > NPU_DDC_MAX_JOBS)
			wave = NPU_DDC_MAX_JOBS;

		for (uint32_t k = 0u; k < wave; k++) {
			uint32_t j = done_total + k;
			uint32_t in_off = k * slot_stride;
			uint32_t out_off = (NPU_DDC_MAX_JOBS + k) * slot_stride;
			uint32_t mask = masks[j % 5u];
			uint32_t decim = npu_ddc_stage_decim_factor(mask);
			uint32_t nsamp = 256u + ((j * 64u) % 512u);
			nsamp -= nsamp % decim;
			if (nsamp < 64u)
				nsamp = 64u;

			uint32_t *in_w = (uint32_t *)(void *)(dram.mem + in_off);
			for (uint32_t s = 0u; s < nsamp; s++) {
				int xi = (int)(((j * 131u + s * 37u) % 12000u)) - 6000;
				int xq = (int)(((j * 97u + s * 53u) % 12000u)) - 6000;
				in_w[s] = MT7996_IQ_WORD(xi, xq);
			}

			reqs[k].in_buf = in_w;
			reqs[k].out_iq = (int16_t *)(void *)(dram.mem + out_off);
			reqs[k].in_phys = dram_base + in_off;
			reqs[k].out_phys = dram_base + out_off;
			reqs[k].n_samples = nsamp;
			reqs[k].nco_phase_q31 = (int32_t)(j * 0x01010101u);
			reqs[k].nco_step_q31 = npu_ddc_nco_step_q31(((double)(int)(j % 17u) - 8.0) * 1.5e6, 80e6);
			reqs[k].decim_stage_mask = mask;
			reqs[k].flags = NPU_DDC_FLAG_IN_MT7996 | NPU_DDC_FLAG_NOTIFY_MBQ8 |
					((j & 1u) ? NPU_DDC_FLAG_DC_SUB : 0u);
			reqs[k].dc_i = (int16_t)((j % 7u) * 15u);
			reqs[k].dc_q = (int16_t)(-((int)(j % 5u) * 11));
		}

		CHECK(npu_ddc_exec_batch(&ctx, reqs, wave, results) == 0,
		      "exec_batch wave failed (partitioned=%d)", partitioned);

		/* Verify bit-for-bit match against direct CPU Q15 reference for every job. */
		int16_t ref_out[2 * NPU_DDC_MAX_SAMPLES_PER_JOB];
		for (uint32_t k = 0u; k < wave; k++) {
			npu_ddc_job_req_t cpu_req = reqs[k];
			cpu_req.out_iq = ref_out;
			npu_ddc_job_result_t cpu_res;

			CHECK(npu_ddc_exec_cpu(&cpu_req, &cpu_res) == 0, "cpu ref failed");
			CHECK(results[k].status == NPU_DDC_JOB_DONE, "job %u status=%u err=%u",
			      done_total + k, results[k].status, results[k].error_code);
			CHECK(results[k].error_code == NPU_DDC_ERR_OK, "job %u err=%u",
			      done_total + k, results[k].error_code);
			CHECK(results[k].worker_hart < NPU_DDC_NUM_HARTS, "bad worker_hart=%u",
			      results[k].worker_hart);
			if (partitioned) {
				CHECK(results[k].worker_hart == (results[k].job_seq & 7u),
				      "partitioned job %u ran on hart %u want %u",
				      results[k].job_seq, results[k].worker_hart,
				      results[k].job_seq & 7u);
			}
			CHECK(results[k].out_samples == cpu_res.out_samples, "out_samples mismatch");
			CHECK(results[k].end_phase_q31 == cpu_res.end_phase_q31, "end_phase mismatch");
			CHECK(memcmp(reqs[k].out_iq, ref_out, cpu_res.out_samples * 4u) == 0,
			      "job %u output NOT bit-for-bit identical to CPU Q15 reference!",
			      done_total + k);
		}
		done_total += wave;
	}

	/* Verify malformed / zero-length / overflow / hazard-phys jobs are cleanly rejected. */
	struct {
		uint32_t in_phys;
		uint32_t out_phys;
		uint32_t n_samples;
		uint32_t mask;
		uint32_t flags;
		uint32_t want_err;
	} bad_jobs[] = {
		{ dram_base, dram_base + 4096u, 0u, NPU_DDC_DECIM_2, 0u, NPU_DDC_ERR_BAD_SAMPLES },
		{ dram_base, dram_base + 4096u, NPU_DDC_MAX_SAMPLES_PER_JOB + 16u, NPU_DDC_DECIM_2, 0u, NPU_DDC_ERR_BAD_SAMPLES },
		{ dram_base, dram_base + 4096u, 30u, NPU_DDC_DECIM_8, 0u, NPU_DDC_ERR_BAD_SAMPLES },
		{ dram_base, dram_base + 4096u, 64u, 0x80u, 0u, NPU_DDC_ERR_BAD_STAGE },
		{ dram_base, dram_base + 4096u, 64u, NPU_DDC_DECIM_2, 0x100u, NPU_DDC_ERR_BAD_FLAGS },
		{ AN7581_NPU_SRAM_WINDOW_BASE, dram_base + 4096u, 64u, NPU_DDC_DECIM_2, 0u, NPU_DDC_ERR_BAD_PHYS },
		{ dram_base + 2u, dram_base + 4096u, 64u, NPU_DDC_DECIM_2, 0u, NPU_DDC_ERR_BAD_PHYS },
		{ 0xfffffffcu, dram_base + 4096u, 64u, NPU_DDC_DECIM_2, 0u, NPU_DDC_ERR_BAD_PHYS },
		/* Non-64B-aligned out_phys (false-sharing hazard on non-coherent Rocket D-cache) */
		{ dram_base, dram_base + 0x80004u, 64u, NPU_DDC_DECIM_2, 0u, NPU_DDC_ERR_BAD_PHYS },
		/* out_phys overlapping shared descriptor ring or NPU firmware image */
		{ dram_base, sim_ring_phys, 64u, NPU_DDC_DECIM_2, 0u, NPU_DDC_ERR_BAD_PHYS },
		{ dram_base, sim_fw_phys, 64u, NPU_DDC_DECIM_2, 0u, NPU_DDC_ERR_BAD_PHYS },
	};
	size_t n_bad = sizeof(bad_jobs) / sizeof(bad_jobs[0]);
	npu_ddc_job_req_t bad_reqs[16];
	npu_ddc_job_result_t bad_res[16];
	memset(bad_reqs, 0, sizeof(bad_reqs));
	for (size_t i = 0; i < n_bad; i++) {
		bad_reqs[i].in_phys = bad_jobs[i].in_phys;
		bad_reqs[i].out_phys = bad_jobs[i].out_phys;
		bad_reqs[i].n_samples = bad_jobs[i].n_samples;
		bad_reqs[i].decim_stage_mask = bad_jobs[i].mask;
		bad_reqs[i].flags = bad_jobs[i].flags;
	}
	CHECK(npu_ddc_exec_batch(&ctx, bad_reqs, n_bad, bad_res) == 0, "bad batch exec failed");
	for (size_t i = 0; i < n_bad; i++) {
		CHECK(bad_res[i].status == NPU_DDC_JOB_ERROR &&
		      bad_res[i].error_code == bad_jobs[i].want_err,
		      "bad job %zu status=%u err=%u want %u",
		      i, bad_res[i].status, bad_res[i].error_code, bad_jobs[i].want_err);
	}

	/* Stop all 8 harts cleanly and check telemetry tallies. */
	__atomic_store_n(&ring->ctrl.host_flags, host_flags | NPU_DDC_CTRL_STOP, __ATOMIC_RELEASE);
	for (uint32_t h = 0u; h < NPU_DDC_NUM_HARTS; h++)
		pthread_join(tids[h], NULL);

	uint32_t sum_done = 0u, sum_err = 0u;
	for (uint32_t h = 0u; h < NPU_DDC_NUM_HARTS; h++) {
		sum_done += ring->harts[h].jobs_done;
		sum_err += ring->harts[h].jobs_err;
		if (partitioned) {
			CHECK(ring->harts[h].jobs_done == n_jobs / NPU_DDC_NUM_HARTS,
			      "partitioned hart %u jobs_done=%u want %u",
			      h, ring->harts[h].jobs_done, n_jobs / NPU_DDC_NUM_HARTS);
		}
	}
	CHECK(sum_done == n_jobs, "sum_done=%u want %u", sum_done, n_jobs);
	CHECK(sum_err == (uint32_t)n_bad, "sum_err=%u want %zu", sum_err, n_bad);
	CHECK(ring->claim.completed_count == n_jobs + (uint32_t)n_bad,
	      "completed_count=%u", ring->claim.completed_count);
	CHECK(ring->claim.mbq8_seq == n_jobs, "mbq8_seq=%u want %u", ring->claim.mbq8_seq, n_jobs);

	printf("  [8-Hart %-11s] %u valid jobs bit-exact + %zu malformed rejected cleanly (MBQ8=%u)\n",
	       partitioned ? "partitioned" : "MPMC-CAS", sum_done, n_bad, ring->claim.mbq8_seq);

	npu_ddc_destroy(&ctx);
	free(reqs);
	free(results);
	free(ring);
	free(dram.mem);
}

static void test_cpu_fallback_api(void)
{
	/* Default init without W1700K_NPU_ENABLE must select safe CPU_Q15 fallback. */
	npu_ddc_ctx_t ctx;
	CHECK(npu_ddc_init(&ctx, NULL) == 0, "default init failed");
	CHECK(npu_ddc_backend(&ctx) == NPU_DDC_BACKEND_CPU_Q15, "expected CPU_Q15 fallback");

	uint32_t in_w[128];
	int16_t out_a[256], out_b[256];
	for (int i = 0; i < 128; i++)
		in_w[i] = MT7996_IQ_WORD((i * 53) % 4000 - 2000, (i * 29) % 4000 - 2000);

	npu_ddc_job_req_t req;
	memset(&req, 0, sizeof(req));
	req.in_buf = in_w;
	req.out_iq = out_a;
	req.n_samples = 128u;
	req.nco_step_q31 = npu_ddc_nco_step_q31(5e6, 40e6);
	req.decim_stage_mask = NPU_DDC_DECIM_8;
	req.flags = NPU_DDC_FLAG_IN_MT7996;

	uint32_t seq = 999u;
	npu_ddc_job_result_t r1, r2;
	CHECK(npu_ddc_submit(&ctx, &req, &seq) == 0 && seq == 0u, "submit failed");
	CHECK(npu_ddc_poll(&ctx, seq, &r1) == 1 && r1.status == NPU_DDC_JOB_DONE, "poll failed");
	CHECK(r1.worker_hart == NPU_DDC_WORKER_CPU_FALLBACK, "expected CPU fallback worker id");

	req.out_iq = out_b;
	CHECK(npu_ddc_exec_cpu(&req, &r2) == 0, "exec_cpu failed");
	CHECK(r1.out_samples == r2.out_samples && memcmp(out_a, out_b, r1.out_samples * 4u) == 0,
	      "submit/poll vs exec_cpu mismatch");

	npu_ddc_destroy(&ctx);
}

static void test_batch_abort_and_timeout(void)
{
	struct npu_ddc_ring *ring = NULL;
	CHECK(posix_memalign((void **)&ring, NPU_DDC_CACHE_LINE, sizeof(*ring)) == 0 && ring != NULL,
	      "posix_memalign abort ring");

	npu_ddc_config_t cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.mock_ring = ring;
	cfg.dram_base = NPU_DDC_DEFAULT_DRAM_BASE;
	cfg.dram_limit = NPU_DDC_DEFAULT_DRAM_LIMIT;
	cfg.batch_timeout_ms = 25u;

	npu_ddc_job_req_t req;
	memset(&req, 0, sizeof(req));
	req.in_phys = NPU_DDC_DEFAULT_DRAM_BASE;
	req.out_phys = NPU_DDC_DEFAULT_DRAM_BASE + 4096u;
	req.n_samples = 64u;
	req.decim_stage_mask = NPU_DDC_DECIM_2;

	/* 1. Hart trapped -> immediate -EIO instead of hanging forever. */
	npu_ddc_ring_init(ring, cfg.dram_base, cfg.dram_limit, NPU_DDC_CTRL_RUN);
	ring->harts[3].state = NPU_DDC_HART_TRAPPED;
	npu_ddc_ctx_t ctx;
	CHECK(npu_ddc_init(&ctx, &cfg) == 0, "abort ctx init");
	CHECK(npu_ddc_exec_batch(&ctx, &req, 1u, NULL) == -EIO,
	      "expected -EIO when a hart is trapped");
	npu_ddc_destroy(&ctx);

	/* 2. CTRL_STOP -> immediate -ECANCELED. */
	npu_ddc_ring_init(ring, cfg.dram_base, cfg.dram_limit, NPU_DDC_CTRL_RUN | NPU_DDC_CTRL_STOP);
	CHECK(npu_ddc_init(&ctx, &cfg) == 0, "stop ctx init");
	CHECK(npu_ddc_exec_batch(&ctx, &req, 1u, NULL) == -ECANCELED,
	      "expected -ECANCELED when CTRL_STOP set");
	npu_ddc_destroy(&ctx);

	/* 3. Stalled ring with no workers -> -ETIMEDOUT within batch_timeout_ms. */
	npu_ddc_ring_init(ring, cfg.dram_base, cfg.dram_limit, NPU_DDC_CTRL_RUN);
	CHECK(npu_ddc_init(&ctx, &cfg) == 0, "timeout ctx init");
	CHECK(npu_ddc_exec_batch(&ctx, &req, 1u, NULL) == -ETIMEDOUT,
	      "expected -ETIMEDOUT on stalled ring");
	npu_ddc_destroy(&ctx);

	free(ring);
}

int main(void)
{
	printf("Running T3-08 AN7581 8-Core NPU Q15 DDC verification harness...\n");
	test_silicon_hazard_guard();
	test_q15_taps_match_ddc_taps_h();
	test_q15_nco_sfdr();
	test_mt7996_unpack_and_sign();
	test_multistage_decimation();
	test_cpu_fallback_api();
	test_batch_abort_and_timeout();
	run_8hart_mode_test(0, 160u); /* MPMC atomic CAS mode across 2.5x ring wrap */
	run_8hart_mode_test(1, 128u); /* Per-hart partitioned mode across 2x ring wrap */

	if (g_failures == 0) {
		printf("ALL T3-08 NPU DDC CHECKS PASSED!\n");
		return 0;
	}
	fprintf(stderr, "FAILED with %d errors.\n", g_failures);
	return 1;
}
