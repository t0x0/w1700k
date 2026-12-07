/* SPDX-License-Identifier: MIT */
/*
 * Shared Cortex-A53 <-> 8-Core RV32IMAC NPU Fixed-Point Q15 DDC ABI.
 *
 * Included by both the bare-metal RV32IMAC NPU firmware (firmware/npu/) and
 * the Cortex-A53 / host coprocessor bridge (services/common/src/npu_ddc.{h,c}).
 *
 * Cache-coherency contract (memmap.h, npu.h):
 *   - Neither the Cortex-A53 cluster nor the AN7581 NPU is I/O-coherent.
 *   - Every shared control block, producer line, consumer claim line, per-hart
 *     telemetry block, and job descriptor is padded and aligned to 64 bytes
 *     (AN7581_CPU_CACHE_LINE) to eliminate false sharing and partial-line
 *     writeback corruption.
 *   - NPU cores issue CDISCARD.D.L1 before reading host-written lines and
 *     CFLUSH.D.L1 after writing output samples, descriptors, and telemetry.
 *
 * Silicon hazard contract (memmap.h, npu.h):
 *   - Cortex-A53 reads anywhere in 0x1e900000..0x1ebfffff (NPU +0..+0x2fffff)
 *     hard-lock the entire SoC until power cycle.
 *   - All A53 MMIO accesses MUST pass the compile-time and runtime safe-window
 *     guards below, restricting A53 strictly to documented register pages in
 *     0x1ec00000..0x1ec12fff (+0x300000..+0x312fff).
 */
#ifndef HW_AN7581_NPU_DDC_ABI_H
#define HW_AN7581_NPU_DDC_ABI_H

#include <stddef.h>
#include <stdint.h>

#include "memmap.h"
#include "npu.h"

/* ======================================================================== */
/* ABI constants                                                            */
/* ======================================================================== */

#define NPU_DDC_ABI_MAGIC               0x4344444eu /* "NDDC" little-endian */
#define NPU_DDC_ABI_VERSION             1u
#define NPU_DDC_CACHE_LINE              64u
#define NPU_DDC_NUM_HARTS               8u
#define NPU_DDC_MAX_JOBS                64u
#define NPU_DDC_JOB_MASK                (NPU_DDC_MAX_JOBS - 1u)

/* One MT7996 IQ slice = 2048 complex samples (8 KiB raw). */
#define NPU_DDC_MAX_SAMPLES_PER_JOB     2048u

/* Banked pool RAM layout: 8 harts x 32 KiB = 256 KiB (<= 480 KiB pool RAM).
 * 32 KiB spacing avoids all bank contention on the 8 Rocket cores (npu.h). */
#define NPU_DDC_HART_POOL_STRIDE        0x00008000u
#define NPU_DDC_HART_STACK_BYTES        0x00001000u
#define NPU_DDC_POOL_SYNC_BASE          (AN7581_NPU_LOCAL_POOL_BASE + 0x00070000u)
#define NPU_DDC_POOL_BSS_DONE_ADDR      (NPU_DDC_POOL_SYNC_BASE + 0x00u)
#define NPU_DDC_POOL_CLAIM_TAIL_ADDR    (NPU_DDC_POOL_SYNC_BASE + 0x40u)
#define NPU_DDC_POOL_MBQ8_SEQ_ADDR      (NPU_DDC_POOL_SYNC_BASE + 0x80u)
#define NPU_DDC_POOL_MBQ8_LOCK_ADDR     (NPU_DDC_POOL_SYNC_BASE + 0xc0u)
#define NPU_DDC_POOL_BSS_DONE_MAGIC     0x52445931u /* "RDY1" */
#define NPU_DDC_MIB_BOOT_TOKEN          12u         /* per-boot nonce written by A53 before BOOT_TRIGGER */

/* Maximum raw firmware image size budget (< 16 KiB). */
#define NPU_DDC_FW_MAX_BYTES            16384u

/* ======================================================================== */
/* Compile-time & runtime A53 silicon-hazard MMIO guards                    */
/* ======================================================================== */

#define NPU_DDC_SAFE_REGS_OFS_MIN       (AN7581_NPU_REGS_BASE - AN7581_NPU_BASE)
#define NPU_DDC_SAFE_REGS_OFS_MAX       (NPU_DDC_SAFE_REGS_OFS_MIN + AN7581_NPU_REGS_SIZE - 4u)
#define NPU_DDC_FORBIDDEN_READ_BASE     AN7581_NPU_SRAM_WINDOW_BASE
#define NPU_DDC_FORBIDDEN_READ_END      (AN7581_NPU_SRAM_WINDOW_BASE + AN7581_NPU_SRAM_WINDOW_SIZE)

/* Safe DRAM window for NPU code, descriptor ring, and job buffers:
 * starts strictly above BL31 ATF (0x80000000..0x801fffff) and stops one cache
 * line below 4 GiB so RV32 32-bit cache-line loops can never wrap around. */
#define NPU_DDC_DRAM_SAFE_BASE          (AN7581_DRAM_BASE + AN7581_RSV_ATF_SIZE)
#define NPU_DDC_DRAM_SAFE_LIMIT         0xffffffc0u
#define NPU_DDC_PAGE_SIZE               4096u

/* Pure constant-expression predicates usable inside _Static_assert(). */
#define NPU_DDC_A53_OFFSET_IS_SAFE_WINDOW(ofs) \
	(((uint32_t)(ofs) >= NPU_DDC_SAFE_REGS_OFS_MIN) && \
	 ((uint32_t)(ofs) <= NPU_DDC_SAFE_REGS_OFS_MAX) && \
	 (((uint32_t)(ofs) & 3u) == 0u))

#define NPU_DDC_A53_PHYS_IS_SAFE_WINDOW(phys) \
	(((uint64_t)(phys) >= (uint64_t)AN7581_NPU_REGS_BASE) && \
	 ((uint64_t)(phys) <= ((uint64_t)AN7581_NPU_REGS_BASE + (uint64_t)AN7581_NPU_REGS_SIZE - 4ULL)) && \
	 (((uint64_t)(phys) & 3ULL) == 0ULL))

#define NPU_DDC_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)

#define NPU_DDC_ASSERT_SAFE_A53_OFFSET(ofs) \
	NPU_DDC_STATIC_ASSERT(NPU_DDC_A53_OFFSET_IS_SAFE_WINDOW(ofs), \
			      "NPU A53 MMIO offset falls in forbidden 0x1e900000..0x1ebfffff hazard window or is misaligned")

#define NPU_DDC_ASSERT_SAFE_A53_PHYS(phys) \
	NPU_DDC_STATIC_ASSERT(NPU_DDC_A53_PHYS_IS_SAFE_WINDOW(phys), \
			      "NPU A53 physical address falls in forbidden 0x1e900000..0x1ebfffff hazard window or is misaligned")

/* Verify documented control/mailbox/boot registers satisfy the compile-time guard. */
NPU_DDC_ASSERT_SAFE_A53_OFFSET(AN7581_NPU_BOOT_TRIGGER);
NPU_DDC_ASSERT_SAFE_A53_OFFSET(AN7581_NPU_BOOT_CONFIG);
NPU_DDC_ASSERT_SAFE_A53_OFFSET(AN7581_NPU_BOOT_BASE(0u));
NPU_DDC_ASSERT_SAFE_A53_OFFSET(AN7581_NPU_BOOT_BASE(7u));
NPU_DDC_ASSERT_SAFE_A53_OFFSET(AN7581_NPU_MBOX_INT_STATUS);
NPU_DDC_ASSERT_SAFE_A53_OFFSET(AN7581_NPU_MBQ0_CTRL(0u));
NPU_DDC_ASSERT_SAFE_A53_OFFSET(AN7581_NPU_MBQ8_CTRL(3u));
NPU_DDC_ASSERT_SAFE_A53_OFFSET(AN7581_NPU_MIB(AN7581_NPU_MIB_DRAM_SCRATCH));
NPU_DDC_ASSERT_SAFE_A53_OFFSET(AN7581_NPU_MIB(NPU_DDC_MIB_BOOT_TOKEN));
NPU_DDC_ASSERT_SAFE_A53_OFFSET(AN7581_NPU_L2C_EN);
NPU_DDC_ASSERT_SAFE_A53_PHYS((uint64_t)AN7581_NPU_BASE + (uint64_t)AN7581_NPU_BOOT_TRIGGER);

/* Runtime check: returns 1 iff npu_offset is a documented safe A53 NPU register.
 * Strictly rejects all offsets in 0x000000..0x2fffff (0x1e900000..0x1ebfffff). */
static inline int npu_ddc_a53_offset_is_documented_safe(uint32_t ofs)
{
	if (!NPU_DDC_A53_OFFSET_IS_SAFE_WINDOW(ofs))
		return 0;

	/* Per-core PC/SP/LR debug: 0x305000 + 0x100*c + {0,4,8}, c=0..7 */
	if (ofs >= 0x305000u && ofs <= 0x305708u) {
		uint32_t sub = ofs & 0xffu;
		uint32_t core = (ofs - 0x305000u) >> 8u;
		if (core < AN7581_NPU_NUM_CORES && sub <= 0x8u)
			return 1;
		return 0;
	}

	/* Cluster boot control: BOOT_TRIGGER, BOOT_CONFIG, BOOT_BASE(0..7) */
	if (ofs == AN7581_NPU_BOOT_TRIGGER || ofs == AN7581_NPU_BOOT_CONFIG)
		return 1;
	if (ofs >= AN7581_NPU_BOOT_BASE(0u) && ofs <= AN7581_NPU_BOOT_BASE(7u))
		return 1;

	/* Host <-> NPU mailbox (INT_STATUS, INT_MASK 0..7, MBQ0, MBQ8) */
	if (ofs == AN7581_NPU_MBOX_INT_STATUS)
		return 1;
	if (ofs >= AN7581_NPU_MBOX_INT_MASK(0u) && ofs <= AN7581_NPU_MBOX_INT_MASK(7u))
		return 1;
	if (ofs >= AN7581_NPU_MBQ0_CTRL(0u) && ofs <= AN7581_NPU_MBQ0_CTRL(3u))
		return 1;
	if (ofs >= AN7581_NPU_MBQ8_CTRL(0u) && ofs <= AN7581_NPU_MBQ8_CTRL(3u))
		return 1;

	/* MIB scratch words 0..31 */
	if (ofs >= AN7581_NPU_MIB(0u) && ofs <= AN7581_NPU_MIB(31u))
		return 1;

	/* L2C enable */
	if (ofs == AN7581_NPU_L2C_EN)
		return 1;

	/* Per-core WDT control: 0x310100 + 0x100*c, c=0..7 */
	if (ofs >= AN7581_NPU_WDT_TIMER_CTRL(0u) && ofs <= AN7581_NPU_WDT_TIMER_CTRL(7u)) {
		if ((ofs & 0xffu) == 0x00u)
			return 1;
		return 0;
	}

	return 0;
}

static inline int npu_ddc_a53_phys_is_documented_safe(uint64_t phys)
{
	if (!NPU_DDC_A53_PHYS_IS_SAFE_WINDOW(phys))
		return 0;
	return npu_ddc_a53_offset_is_documented_safe((uint32_t)(phys - (uint64_t)AN7581_NPU_BASE));
}

/* Strict DRAM physical range check for NPU code, ring, and IQ buffers.
 * Rejects 0x1e900000..0x1ebfffff (A53 hard-lock window), BL31 ATF
 * (0x80000000..0x801fffff), misaligned addresses, and 32-bit wraparound. */
static inline int npu_ddc_dram_phys_range_is_safe(uint32_t phys, uint32_t bytes, uint32_t align)
{
	if (bytes == 0u || align == 0u || (align & (align - 1u)) != 0u)
		return 0;
	if ((phys & (align - 1u)) != 0u)
		return 0;
	/* Explicitly reject the entire A53 hard-lock hazard window. */
	if (phys >= NPU_DDC_FORBIDDEN_READ_BASE && phys < NPU_DDC_FORBIDDEN_READ_END)
		return 0;
	if (phys < NPU_DDC_DRAM_SAFE_BASE || phys >= NPU_DDC_DRAM_SAFE_LIMIT)
		return 0;
	if (bytes > NPU_DDC_DRAM_SAFE_LIMIT - phys)
		return 0;
	return 1;
}

/* ======================================================================== */
/* Decimation stages, flags, status & error codes                           */
/* ======================================================================== */

/* Bitmask of cascaded symmetric Q15 half-band FIR stages (executed in order:
 * EXTRA_FIRST -> FIRST -> WIDE -> SHARP). Each active bit halves the rate. */
#define NPU_DDC_STAGE_FIRST             (1u << 0) /* 7-tap  ddc_hb_first */
#define NPU_DDC_STAGE_WIDE              (1u << 1) /* 15-tap ddc_hb_wide  */
#define NPU_DDC_STAGE_SHARP             (1u << 2) /* 47-tap ddc_hb_sharp */
#define NPU_DDC_STAGE_EXTRA_FIRST       (1u << 3) /* extra 7-tap pre-stage for /16 */
#define NPU_DDC_STAGE_VALID_MASK        0x0fu

/* Standard decimation factor presets (/1, /2, /4, /8, /16). */
#define NPU_DDC_DECIM_1                 0x0u
#define NPU_DDC_DECIM_2                 (NPU_DDC_STAGE_SHARP)
#define NPU_DDC_DECIM_4                 (NPU_DDC_STAGE_WIDE | NPU_DDC_STAGE_SHARP)
#define NPU_DDC_DECIM_8                 (NPU_DDC_STAGE_FIRST | NPU_DDC_STAGE_WIDE | NPU_DDC_STAGE_SHARP)
#define NPU_DDC_DECIM_16                (NPU_DDC_STAGE_EXTRA_FIRST | NPU_DDC_STAGE_FIRST | \
					 NPU_DDC_STAGE_WIDE | NPU_DDC_STAGE_SHARP)

/* Job flags */
#define NPU_DDC_FLAG_IN_MT7996          0u          /* default: 32-bit packed MT7996_IQ_WORD */
#define NPU_DDC_FLAG_IN_CS16            (1u << 0)   /* interleaved int16_t I, Q input */
#define NPU_DDC_FLAG_DC_SUB             (1u << 1)   /* subtract dc_i / dc_q before mixing */
#define NPU_DDC_FLAG_NOTIFY_MBQ8        (1u << 2)   /* pulse MBQ8 doorbell on completion */
#define NPU_DDC_FLAG_BYPASS_NCO         (1u << 3)   /* bypass NCO complex mixer */
#define NPU_DDC_FLAG_MT7996_SHIFT1      (1u << 4)   /* shift unpacked 14-bit IQ << 1 to 15-bit Q15 */
#define NPU_DDC_FLAG_VALID_MASK         0x1fu

/* Control block host_flags */
#define NPU_DDC_CTRL_RUN                (1u << 0)   /* normal worker operation */
#define NPU_DDC_CTRL_STOP               (1u << 1)   /* request all harts to drain & park in WFI */
#define NPU_DDC_CTRL_PARTITIONED        (1u << 2)   /* slot % 8 == hart_id ownership (no inter-hart L1 sharing) */

/* Job descriptor status */
#define NPU_DDC_JOB_FREE                0u
#define NPU_DDC_JOB_QUEUED              1u
#define NPU_DDC_JOB_RUNNING             2u
#define NPU_DDC_JOB_DONE                3u
#define NPU_DDC_JOB_ERROR               4u

/* Job error codes */
#define NPU_DDC_ERR_OK                  0u
#define NPU_DDC_ERR_BAD_SAMPLES         1u /* n_samples == 0, > MAX, or not multiple of decim */
#define NPU_DDC_ERR_BAD_STAGE           2u /* unknown bit in decim_stage_mask */
#define NPU_DDC_ERR_BAD_FLAGS           3u /* unknown bit in flags */
#define NPU_DDC_ERR_BAD_PHYS            4u /* unaligned or out-of-DRAM / hazard physical address */
#define NPU_DDC_ERR_OVERFLOW            5u /* address arithmetic overflow */

/* Per-hart state */
#define NPU_DDC_HART_OFFLINE            0u
#define NPU_DDC_HART_READY              1u
#define NPU_DDC_HART_BUSY               2u
#define NPU_DDC_HART_STOPPED            3u
#define NPU_DDC_HART_TRAPPED            4u

static inline uint32_t npu_ddc_stage_decim_factor(uint32_t stage_mask)
{
	uint32_t decim = 1u;

	if (stage_mask & ~NPU_DDC_STAGE_VALID_MASK)
		return 0u;
	if (stage_mask & NPU_DDC_STAGE_EXTRA_FIRST)
		decim <<= 1u;
	if (stage_mask & NPU_DDC_STAGE_FIRST)
		decim <<= 1u;
	if (stage_mask & NPU_DDC_STAGE_WIDE)
		decim <<= 1u;
	if (stage_mask & NPU_DDC_STAGE_SHARP)
		decim <<= 1u;
	return decim;
}

/* ======================================================================== */
/* Cache-line-aligned shared ring structures (64-byte granularity)          */
/* ======================================================================== */

/* Strictly A53-written, NPU-read-only control cache line (never flushed by NPU). */
struct npu_ddc_ctrl {
	uint32_t magic;            /* +0x00: NPU_DDC_ABI_MAGIC */
	uint32_t version;          /* +0x04: NPU_DDC_ABI_VERSION */
	uint32_t ring_size;        /* +0x08: NPU_DDC_MAX_JOBS */
	uint32_t num_harts;        /* +0x0c: NPU_DDC_NUM_HARTS */
	uint32_t dram_base;        /* +0x10: lowest permitted DRAM phys for job buffers */
	uint32_t dram_limit;       /* +0x14: exclusive upper DRAM phys bound (<= 0xffffffc0) */
	uint32_t host_flags;       /* +0x18: NPU_DDC_CTRL_* */
	uint32_t ring_phys;        /* +0x1c: DRAM phys addr of this ring (0 if unset) */
	uint32_t fw_phys;          /* +0x20: DRAM phys addr of NPU firmware (0 if unset) */
	uint32_t fw_bytes;         /* +0x24: NPU firmware footprint bytes (0 if unset) */
	uint32_t reserved[6];      /* +0x28..0x3f */
};

/* Return 1 iff [a_addr, a_addr+a_len) and [b_addr, b_addr+b_len) overlap on any
 * 64-byte non-coherent cache line. */
static inline int npu_ddc_ranges_overlap_cl(uint32_t a_addr, uint32_t a_len,
					    uint32_t b_addr, uint32_t b_len)
{
	if (a_len == 0u || b_len == 0u)
		return 0;
	uint64_t mask = (uint64_t)(NPU_DDC_CACHE_LINE - 1u);
	uint64_t a0 = (uint64_t)a_addr & ~mask;
	uint64_t a1 = ((uint64_t)a_addr + (uint64_t)a_len + mask) & ~mask;
	uint64_t b0 = (uint64_t)b_addr & ~mask;
	uint64_t b1 = ((uint64_t)b_addr + (uint64_t)b_len + mask) & ~mask;

	return (a0 < b1 && b0 < a1) ? 1 : 0;
}

struct npu_ddc_prod_line {
	uint32_t submit_head;      /* +0x00: monotonic count of submitted jobs (A53-written) */
	uint32_t reserved[15];     /* +0x04..0x3f */
};

struct npu_ddc_claim_line {
	uint32_t claim_tail;       /* +0x00: atomic claim cursor (harts 0..7) */
	uint32_t completed_count;  /* +0x04: atomic completion count */
	uint32_t mbq8_seq;         /* +0x08: monotonic MBQ8 notification counter */
	uint32_t reserved[13];     /* +0x0c..0x3f */
};

struct npu_ddc_hart_state {
	uint32_t hart_id;          /* +0x00: 0..7 */
	uint32_t state;            /* +0x04: NPU_DDC_HART_* */
	uint32_t jobs_done;        /* +0x08: successful jobs completed by this hart */
	uint32_t jobs_err;         /* +0x0c: failed/rejected jobs observed by this hart */
	uint32_t last_job_seq;     /* +0x10: sequence number of most recent job */
	uint32_t trap_mcause;      /* +0x14: RV32 mcause if TRAPPED */
	uint32_t trap_mepc;        /* +0x18: RV32 mepc if TRAPPED */
	uint32_t trap_mtval;       /* +0x1c: RV32 mtval if TRAPPED */
	uint32_t fw_version;       /* +0x20: firmware version published by this hart */
	uint32_t reserved[7];      /* +0x24..0x3f */
};

struct npu_ddc_job_desc {
	uint32_t in_phys;          /* +0x00: 4-byte aligned DRAM phys addr of input IQ */
	uint32_t out_phys;         /* +0x04: 4-byte aligned DRAM phys addr of output int16_t I/Q */
	uint32_t n_samples;        /* +0x08: input complex samples (1..NPU_DDC_MAX_SAMPLES_PER_JOB) */
	int32_t  nco_phase_q31;    /* +0x0c: initial NCO phase (2^32 = 1 full cycle = 2*pi rad) */
	int32_t  nco_step_q31;     /* +0x10: per-sample NCO phase delta (-round(f/fs * 2^32)) */
	uint32_t decim_stage_mask; /* +0x14: NPU_DDC_STAGE_* bitmask */
	uint32_t flags;            /* +0x18: NPU_DDC_FLAG_* */
	int16_t  dc_i;             /* +0x1c: optional DC offset I subtracted when FLAG_DC_SUB set */
	int16_t  dc_q;             /* +0x1e: optional DC offset Q subtracted when FLAG_DC_SUB set */
	uint32_t job_seq;          /* +0x20: monotonic job sequence assigned by A53 */
	uint32_t status;           /* +0x24: NPU_DDC_JOB_* */
	uint32_t out_samples;      /* +0x28: number of complex samples written to out_phys */
	int32_t  end_phase_q31;    /* +0x2c: NCO phase after the final input sample */
	uint32_t worker_hart;      /* +0x30: hart_id (0..7) or 0xffffffff for CPU fallback */
	uint32_t error_code;       /* +0x34: NPU_DDC_ERR_* */
	uint32_t cycles;           /* +0x38: RV32 mcycle delta (0 on CPU fallback) */
	uint32_t reserved;         /* +0x3c: zero */
};

struct npu_ddc_ring {
	struct npu_ddc_ctrl       ctrl;                       /* +0x0000 (64 B) */
	struct npu_ddc_prod_line  prod;                       /* +0x0040 (64 B) */
	struct npu_ddc_claim_line claim;                      /* +0x0080 (64 B) */
	struct npu_ddc_hart_state harts[NPU_DDC_NUM_HARTS];   /* +0x00c0 (512 B) */
	struct npu_ddc_job_desc   jobs[NPU_DDC_MAX_JOBS];     /* +0x02c0 (4096 B) */
};

/* ======================================================================== */
/* ABI layout static assertions (shared by RV32IMAC, AArch64, x86_64)       */
/* ======================================================================== */

NPU_DDC_STATIC_ASSERT(sizeof(struct npu_ddc_ctrl) == NPU_DDC_CACHE_LINE,
		      "npu_ddc_ctrl must be exactly 64 bytes");
NPU_DDC_STATIC_ASSERT(sizeof(struct npu_ddc_prod_line) == NPU_DDC_CACHE_LINE,
		      "npu_ddc_prod_line must be exactly 64 bytes");
NPU_DDC_STATIC_ASSERT(sizeof(struct npu_ddc_claim_line) == NPU_DDC_CACHE_LINE,
		      "npu_ddc_claim_line must be exactly 64 bytes");
NPU_DDC_STATIC_ASSERT(sizeof(struct npu_ddc_hart_state) == NPU_DDC_CACHE_LINE,
		      "npu_ddc_hart_state must be exactly 64 bytes");
NPU_DDC_STATIC_ASSERT(sizeof(struct npu_ddc_job_desc) == NPU_DDC_CACHE_LINE,
		      "npu_ddc_job_desc must be exactly 64 bytes");
NPU_DDC_STATIC_ASSERT((sizeof(struct npu_ddc_ring) % NPU_DDC_CACHE_LINE) == 0u,
		      "npu_ddc_ring must be a multiple of 64 bytes");
NPU_DDC_STATIC_ASSERT(sizeof(struct npu_ddc_ring) == 4800u,
		      "npu_ddc_ring ABI size mismatch");
NPU_DDC_STATIC_ASSERT(offsetof(struct npu_ddc_ring, prod) == 64u,
		      "prod must start at cache line 1");
NPU_DDC_STATIC_ASSERT(offsetof(struct npu_ddc_ring, claim) == 128u,
		      "claim must start at cache line 2");
NPU_DDC_STATIC_ASSERT(offsetof(struct npu_ddc_ring, harts) == 192u,
		      "harts must start at cache line 3");
NPU_DDC_STATIC_ASSERT(offsetof(struct npu_ddc_ring, jobs) == 704u,
		      "jobs must start at cache line 11");
NPU_DDC_STATIC_ASSERT(offsetof(struct npu_ddc_job_desc, status) == 0x24u,
		      "job_desc.status offset mismatch");
NPU_DDC_STATIC_ASSERT((NPU_DDC_MAX_JOBS & (NPU_DDC_MAX_JOBS - 1u)) == 0u,
		      "NPU_DDC_MAX_JOBS must be a power of 2");
NPU_DDC_STATIC_ASSERT((NPU_DDC_NUM_HARTS * NPU_DDC_HART_POOL_STRIDE) <= AN7581_NPU_LOCAL_POOL_SIZE,
		      "per-hart banked pool RAM exceeds 480 KiB pool size");

#endif /* HW_AN7581_NPU_DDC_ABI_H */
