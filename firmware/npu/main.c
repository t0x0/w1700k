/* SPDX-License-Identifier: MIT */
/*
 * AN7581 8-Core RV32IMAC Fixed-Point Q15 DDC Coprocessor Firmware.
 *
 * Pure integer RV32IMAC (ZERO floating-point instructions):
 *   - All 8 Rocket harts (mhartid 0..7) read the shared DRAM descriptor ring
 *     address from AN7581_NPU_MIB(AN7581_NPU_MIB_DRAM_SCRATCH) (0x1ec0c168).
 *   - Harts claim burst-DDC jobs either atomically via RV32A lr.w/sc.w CAS on
 *     uncached pool RAM (NPU_DDC_POOL_CLAIM_TAIL_ADDR) or via zero-contention
 *     per-hart slot partitioning (NPU_DDC_CTRL_PARTITIONED: slot % 8 == hart).
 *   - Each hart executes the exact Q15 NCO + 7/15/47-tap half-band FIR kernel
 *     (ddc_q15.h) using its dedicated 32 KiB banked pool RAM scratchpad.
 *   - Explicit Rocket L1 D-cache maintenance (CDISCARD.D.L1 before host reads,
 *     CFLUSH.D.L1 after output/descriptor writes) preserves coherency with A53.
 *   - Optional completion doorbell via host mailbox MBQ8 (0x1ec0c0b0..bc).
 */
#include <stdint.h>

#include "hw/an7581/memmap.h"
#include "hw/an7581/npu.h"
#include "hw/an7581/npu_ddc_abi.h"
#include "ddc_q15.h"

#define NPU_DDC_FW_VERSION 0x00010000u /* v1.0.0 */

NPU_DDC_STATIC_ASSERT((AN7581_NPU_BASE + AN7581_NPU_MIB(NPU_DDC_MIB_BOOT_TOKEN)) == 0x1ec0c170u,
		      "crt0.S NPU_MIB_BOOT_TOKEN_ADDR must match AN7581_NPU_MIB(NPU_DDC_MIB_BOOT_TOKEN)");

extern void npu_cflush_line(void *addr);
extern void npu_cdiscard_line(void *addr);
extern char _start[];
extern char __bss_end[];

static volatile struct npu_ddc_ring *g_ring_cache;

static inline uint32_t npu_mmio_read32(uint32_t npu_offset)
{
	return *(const volatile uint32_t *)(uintptr_t)(AN7581_NPU_BASE + npu_offset);
}

static inline void npu_mmio_write32(uint32_t npu_offset, uint32_t val)
{
	*(volatile uint32_t *)(uintptr_t)(AN7581_NPU_BASE + npu_offset) = val;
}

static inline uint32_t npu_rdcycle(void)
{
	uint32_t c;

	__asm__ volatile("rdcycle %0" : "=r"(c));
	return c;
}

static inline void npu_fence(void)
{
	__asm__ volatile("fence rw, rw" ::: "memory");
}

static inline void npu_cdiscard_range(const void *addr, uint32_t bytes)
{
	if (bytes == 0u)
		return;
	uintptr_t start = (uintptr_t)addr & ~(uintptr_t)(NPU_DDC_CACHE_LINE - 1u);
	uint32_t offset = (uint32_t)((uintptr_t)addr - start);
	uint32_t lines = ((bytes - 1u) + offset) / NPU_DDC_CACHE_LINE + 1u;

	for (uint32_t i = 0u; i < lines; i++)
		npu_cdiscard_line((void *)(start + (uintptr_t)i * NPU_DDC_CACHE_LINE));
}

static inline void npu_cflush_range(void *addr, uint32_t bytes)
{
	if (bytes == 0u)
		return;
	uintptr_t start = (uintptr_t)addr & ~(uintptr_t)(NPU_DDC_CACHE_LINE - 1u);
	uint32_t offset = (uint32_t)((uintptr_t)addr - start);
	uint32_t lines = ((bytes - 1u) + offset) / NPU_DDC_CACHE_LINE + 1u;

	for (uint32_t i = 0u; i < lines; i++)
		npu_cflush_line((void *)(start + (uintptr_t)i * NPU_DDC_CACHE_LINE));
}

/* RV32A atomic fetch-add on uncached pool RAM. */
static inline uint32_t npu_amoadd_u32(volatile uint32_t *ptr, uint32_t val)
{
	uint32_t old;

	__asm__ volatile("amoadd.w.aqrl %0, %2, (%1)"
			 : "=&r"(old)
			 : "r"(ptr), "r"(val)
			 : "memory");
	return old;
}

/* RV32A lock-free CAS claim: if *cursor < submit_head, increments *cursor and
 * returns 1 with *out_seq = old cursor; else returns 0. */
static inline int npu_try_claim_atomic(volatile uint32_t *cursor, uint32_t submit_head,
				       uint32_t *out_seq)
{
	for (;;) {
		uint32_t cur, next, status;

		__asm__ volatile("lr.w.aq %0, (%1)" : "=&r"(cur) : "r"(cursor) : "memory");
		if ((int32_t)(submit_head - cur) <= 0)
			return 0;
		next = cur + 1u;
		__asm__ volatile("sc.w.rl %0, %2, (%1)"
				 : "=&r"(status)
				 : "r"(cursor), "r"(next)
				 : "memory");
		if (status == 0u) {
			*out_seq = cur;
			return 1;
		}
	}
}

/* Strict physical DRAM bounds check: prevents a corrupted descriptor from ever
 * steering an NPU core into hazardous MMIO/SRAM windows (npu.h) or BL31 ATF. */
static int npu_phys_range_valid(uint32_t addr, uint32_t len, uint32_t align,
				uint32_t dram_base, uint32_t dram_limit)
{
	if (!npu_ddc_dram_phys_range_is_safe(addr, len, align))
		return 0;
	if (dram_base < NPU_DDC_DRAM_SAFE_BASE || dram_limit <= dram_base ||
	    dram_limit > NPU_DDC_DRAM_SAFE_LIMIT)
		return 0;
	if (addr < dram_base || addr >= dram_limit)
		return 0;
	if (len > dram_limit - addr)
		return 0;
	return 1;
}

/* RV32A spinlock on uncached pool RAM to serialize 4-word MBQ8 doorbell writes. */
static inline void npu_spin_lock(volatile uint32_t *lock)
{
	uint32_t prev;

	do {
		__asm__ volatile("amoswap.w.aq %0, %2, (%1)"
				 : "=&r"(prev)
				 : "r"(lock), "r"(1u)
				 : "memory");
	} while (prev != 0u);
}

static inline void npu_spin_unlock(volatile uint32_t *lock)
{
	__asm__ volatile("amoswap.w.rl zero, zero, (%0)" :: "r"(lock) : "memory");
}

static void npu_ring_mbq8(uint32_t ring_phys, uint32_t job_seq)
{
	volatile uint32_t *lock_ptr = (volatile uint32_t *)(uintptr_t)NPU_DDC_POOL_MBQ8_LOCK_ADDR;
	volatile uint32_t *seq_ptr = (volatile uint32_t *)(uintptr_t)NPU_DDC_POOL_MBQ8_SEQ_ADDR;
	uint32_t msg = AN7581_NPU_MBOX_MSG_DONE | (1u << 2u); /* DONE | STATUS=1 */

	npu_spin_lock(lock_ptr);
	uint32_t mbq_seq = npu_amoadd_u32(seq_ptr, 1u) + 1u;

	npu_mmio_write32(AN7581_NPU_MBQ8_CTRL(0u), ring_phys);
	npu_mmio_write32(AN7581_NPU_MBQ8_CTRL(1u), job_seq);
	npu_mmio_write32(AN7581_NPU_MBQ8_CTRL(2u), mbq_seq);
	npu_fence();
	npu_mmio_write32(AN7581_NPU_MBQ8_CTRL(3u), msg);
	npu_fence();
	npu_spin_unlock(lock_ptr);
}

void npu_ddc_on_trap(uint32_t hart_id, uint32_t mcause, uint32_t mepc, uint32_t mtval)
{
	volatile struct npu_ddc_ring *ring = g_ring_cache;

	if (ring && hart_id < NPU_DDC_NUM_HARTS) {
		volatile struct npu_ddc_hart_state *hs = &ring->harts[hart_id];
		hs->hart_id = hart_id;
		hs->trap_mcause = mcause;
		hs->trap_mepc = mepc;
		hs->trap_mtval = mtval;
		hs->state = NPU_DDC_HART_TRAPPED;
		npu_cflush_range((void *)(uintptr_t)hs, sizeof(*hs));
	}
}

void npu_ddc_main(uint32_t hart_id)
{
	if (hart_id >= NPU_DDC_NUM_HARTS)
		return;

	/* Locate shared DRAM ring published by A53 in safe MIB(10) register. */
	uint32_t ring_phys = npu_mmio_read32(AN7581_NPU_MIB(AN7581_NPU_MIB_DRAM_SCRATCH));
	uint32_t fw_start = (uint32_t)(uintptr_t)_start;
	uint32_t fw_len = (uint32_t)((uintptr_t)__bss_end - (uintptr_t)_start);
	if (!npu_ddc_dram_phys_range_is_safe(ring_phys, (uint32_t)sizeof(struct npu_ddc_ring),
					     NPU_DDC_CACHE_LINE) ||
	    npu_ddc_ranges_overlap_cl(ring_phys, (uint32_t)sizeof(struct npu_ddc_ring),
				      fw_start, fw_len)) {
		return;
	}

	struct npu_ddc_ring *ring = (struct npu_ddc_ring *)(uintptr_t)ring_phys;
	g_ring_cache = ring;

	/* ring->ctrl is strictly A53-written / NPU-read-only: never flush it! */
	npu_cdiscard_range(&ring->ctrl, sizeof(ring->ctrl));
	if (ring->ctrl.magic != NPU_DDC_ABI_MAGIC ||
	    ring->ctrl.version != NPU_DDC_ABI_VERSION ||
	    ring->ctrl.ring_size != NPU_DDC_MAX_JOBS ||
	    ring->ctrl.num_harts != NPU_DDC_NUM_HARTS) {
		return;
	}

	uint32_t dram_base = ring->ctrl.dram_base;
	uint32_t dram_limit = ring->ctrl.dram_limit;
	if (dram_base < NPU_DDC_DRAM_SAFE_BASE ||
	    dram_limit <= dram_base ||
	    dram_limit > NPU_DDC_DRAM_SAFE_LIMIT) {
		return;
	}

	/* Per-hart scratchpad at the base of this hart's 32 KiB pool RAM bank. */
	struct npu_ddc_q15_scratch *scratch =
		(struct npu_ddc_q15_scratch *)(uintptr_t)(AN7581_NPU_LOCAL_POOL_BASE +
							  hart_id * NPU_DDC_HART_POOL_STRIDE);

	struct npu_ddc_hart_state *hs = &ring->harts[hart_id];
	hs->hart_id = hart_id;
	hs->state = NPU_DDC_HART_READY;
	hs->jobs_done = 0u;
	hs->jobs_err = 0u;
	hs->last_job_seq = 0u;
	hs->trap_mcause = 0u;
	hs->trap_mepc = 0u;
	hs->trap_mtval = 0u;
	hs->fw_version = NPU_DDC_FW_VERSION;
	npu_cflush_range(hs, sizeof(*hs));

	volatile uint32_t *pool_claim =
		(volatile uint32_t *)(uintptr_t)NPU_DDC_POOL_CLAIM_TAIL_ADDR;
	uint32_t part_next = hart_id;

	for (;;) {
		npu_cdiscard_range(&ring->ctrl, sizeof(ring->ctrl));
		uint32_t host_flags = ring->ctrl.host_flags;
		if (host_flags & NPU_DDC_CTRL_STOP) {
			hs->state = NPU_DDC_HART_STOPPED;
			npu_cflush_range(hs, sizeof(*hs));
			if (hart_id == 0u) {
				/* Clear pool ready flag so a subsequent warm reset re-synchronizes
				 * Harts 1..7 behind Hart 0's .bss & claim_tail reset. */
				*(volatile uint32_t *)(uintptr_t)NPU_DDC_POOL_BSS_DONE_ADDR = 0u;
				npu_fence();
			}
			return;
		}

		npu_cdiscard_range(&ring->prod, sizeof(ring->prod));
		uint32_t submit_head = ring->prod.submit_head;
		uint32_t seq = 0u;
		int claimed = 0;

		if (host_flags & NPU_DDC_CTRL_PARTITIONED) {
			if ((int32_t)(submit_head - part_next) > 0) {
				seq = part_next;
				part_next += NPU_DDC_NUM_HARTS;
				claimed = 1;
			}
		} else {
			claimed = npu_try_claim_atomic(pool_claim, submit_head, &seq);
		}

		if (!claimed)
			continue;

		struct npu_ddc_job_desc *job = &ring->jobs[seq & NPU_DDC_JOB_MASK];
		/* Spin-discard until the A53's descriptor writeback is visible in DRAM. */
		for (;;) {
			npu_cdiscard_range(job, sizeof(*job));
			if (job->status == NPU_DDC_JOB_QUEUED)
				break;
			npu_cdiscard_range(&ring->ctrl, sizeof(ring->ctrl));
			if (ring->ctrl.host_flags & NPU_DDC_CTRL_STOP) {
				hs->state = NPU_DDC_HART_STOPPED;
				npu_cflush_range(hs, sizeof(*hs));
				if (hart_id == 0u) {
					*(volatile uint32_t *)(uintptr_t)NPU_DDC_POOL_BSS_DONE_ADDR = 0u;
					npu_fence();
				}
				return;
			}
		}

		hs->state = NPU_DDC_HART_BUSY;
		uint32_t c0 = npu_rdcycle();
		uint32_t err = NPU_DDC_ERR_OK;
		uint32_t out_n = 0u;
		int32_t end_phase = job->nco_phase_q31;

		uint32_t decim = npu_ddc_stage_decim_factor(job->decim_stage_mask);
		if (job->flags & ~NPU_DDC_FLAG_VALID_MASK) {
			err = NPU_DDC_ERR_BAD_FLAGS;
		} else if (decim == 0u) {
			err = NPU_DDC_ERR_BAD_STAGE;
		} else if (job->n_samples == 0u ||
			   job->n_samples > NPU_DDC_MAX_SAMPLES_PER_JOB ||
			   (job->n_samples % decim) != 0u) {
			err = NPU_DDC_ERR_BAD_SAMPLES;
		} else {
			uint32_t in_bytes = job->n_samples * 4u;
			uint32_t out_bytes = (job->n_samples / decim) * 4u;

			if (!npu_phys_range_valid(job->in_phys, in_bytes, 4u, dram_base, dram_limit) ||
			    !npu_phys_range_valid(job->out_phys, out_bytes, NPU_DDC_CACHE_LINE,
						  dram_base, dram_limit) ||
			    npu_ddc_ranges_overlap_cl(job->out_phys, out_bytes,
						      ring_phys, (uint32_t)sizeof(struct npu_ddc_ring)) ||
			    npu_ddc_ranges_overlap_cl(job->out_phys, out_bytes, fw_start, fw_len)) {
				err = NPU_DDC_ERR_BAD_PHYS;
			} else {
				const void *in_ptr = (const void *)(uintptr_t)job->in_phys;
				int16_t *out_ptr = (int16_t *)(uintptr_t)job->out_phys;

				npu_cdiscard_range(in_ptr, in_bytes);
				err = npu_ddc_q15_exec(in_ptr, out_ptr, job->n_samples,
						       job->nco_phase_q31, job->nco_step_q31,
						       job->decim_stage_mask, job->flags,
						       job->dc_i, job->dc_q, scratch,
						       &out_n, &end_phase);
				if (err == NPU_DDC_ERR_OK)
					npu_cflush_range(out_ptr, out_n * 4u);
			}
		}

		uint32_t c1 = npu_rdcycle();
		uint32_t job_flags = job->flags;
		uint32_t job_seq_val = job->job_seq;

		if (err == NPU_DDC_ERR_OK)
			hs->jobs_done++;
		else
			hs->jobs_err++;
		hs->last_job_seq = job_seq_val;
		hs->state = NPU_DDC_HART_READY;
		npu_cflush_range(hs, sizeof(*hs));

		job->out_samples = out_n;
		job->end_phase_q31 = end_phase;
		job->worker_hart = hart_id;
		job->error_code = err;
		job->cycles = c1 - c0;
		job->status = (err == NPU_DDC_ERR_OK) ? NPU_DDC_JOB_DONE : NPU_DDC_JOB_ERROR;
		npu_cflush_range(job, sizeof(*job));

		if (job_flags & NPU_DDC_FLAG_NOTIFY_MBQ8)
			npu_ring_mbq8(ring_phys, job_seq_val);
	}
}
