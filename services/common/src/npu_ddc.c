/* SPDX-License-Identifier: MIT */
/*
 * Cortex-A53 <-> AN7581 8-Core RV32IMAC NPU Q15 DDC Coprocessor Bridge.
 *
 * Uses the exact same pure-integer Q15 NCO + 7/15/47-tap half-band FIR kernel
 * header (firmware/npu/ddc_q15.h) as the bare-metal RV32IMAC NPU firmware so
 * hardware and CPU fallback outputs are bit-for-bit identical.
 */
#define _POSIX_C_SOURCE 200809L

#include "npu_ddc.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "../../../firmware/npu/ddc_q15.h"

/* Compile-time verification that we NEVER map the forbidden 0x1e900000..0x1ebfffff window. */
NPU_DDC_STATIC_ASSERT(AN7581_NPU_REGS_BASE == AN7581_NPU_SRAM_WINDOW_BASE + AN7581_NPU_SRAM_WINDOW_SIZE,
		      "NPU safe register base must start immediately after forbidden SRAM window");
NPU_DDC_STATIC_ASSERT(NPU_DDC_SAFE_REGS_OFS_MIN == 0x300000u,
		      "safe NPU register offset floor must be +0x300000");

int npu_ddc_a53_offset_is_safe_read(uint32_t npu_offset)
{
	return npu_ddc_a53_offset_is_documented_safe(npu_offset);
}

int npu_ddc_a53_offset_is_safe_write(uint32_t npu_offset)
{
	if (!npu_ddc_a53_offset_is_documented_safe(npu_offset))
		return 0;
	/* Per-core PC/SP/LR debug registers are read-only (npu.h). */
	if (npu_offset >= 0x305000u && npu_offset <= 0x305708u)
		return 0;
	return 1;
}

int npu_ddc_a53_phys_is_safe_read(uint64_t phys_addr)
{
	/* Explicitly reject the entire A53 hard-lock window 0x1e900000..0x1ebfffff. */
	if (phys_addr >= (uint64_t)NPU_DDC_FORBIDDEN_READ_BASE &&
	    phys_addr < (uint64_t)NPU_DDC_FORBIDDEN_READ_END) {
		return 0;
	}
	return npu_ddc_a53_phys_is_documented_safe(phys_addr);
}

int npu_ddc_dram_range_is_safe(uint32_t phys_addr, uint32_t bytes, uint32_t align)
{
	return npu_ddc_dram_phys_range_is_safe(phys_addr, bytes, align);
}

static int npu_ddc_phys_hits_hazard_window(uint32_t phys_addr, uint32_t bytes)
{
	uint64_t start = (uint64_t)phys_addr;
	uint64_t end = start + (uint64_t)(bytes ? bytes : 1u);

	return (start < (uint64_t)NPU_DDC_FORBIDDEN_READ_END &&
		end > (uint64_t)NPU_DDC_FORBIDDEN_READ_BASE) ? 1 : 0;
}

static int npu_ddc_validate_dram_window(uint32_t dram_base, uint32_t dram_limit, uint32_t ring_phys)
{
	if (npu_ddc_phys_hits_hazard_window(ring_phys, (uint32_t)sizeof(struct npu_ddc_ring)) ||
	    npu_ddc_phys_hits_hazard_window(dram_base, 4u))
		return -EACCES;
	if (dram_base < NPU_DDC_DRAM_SAFE_BASE ||
	    dram_limit <= dram_base ||
	    dram_limit > NPU_DDC_DRAM_SAFE_LIMIT)
		return -EINVAL;
	if (!npu_ddc_dram_phys_range_is_safe(ring_phys, (uint32_t)sizeof(struct npu_ddc_ring),
					     NPU_DDC_PAGE_SIZE))
		return -EINVAL;
	if (ring_phys < dram_base || ring_phys >= dram_limit ||
	    (uint32_t)sizeof(struct npu_ddc_ring) > dram_limit - ring_phys)
		return -EINVAL;
	return 0;
}

int npu_ddc_mmio_read32(const npu_ddc_ctx_t *ctx, uint32_t npu_offset, uint32_t *out_val)
{
	if (!out_val)
		return -EINVAL;
	*out_val = 0u;
	if (!npu_ddc_a53_offset_is_safe_read(npu_offset))
		return -EACCES;
	if (!ctx || !ctx->mmio_regs)
		return -ENODEV;

	uint32_t reg_idx = (npu_offset - NPU_DDC_SAFE_REGS_OFS_MIN) >> 2u;
	if (reg_idx >= (AN7581_NPU_REGS_SIZE >> 2u))
		return -EACCES;

	*out_val = ctx->mmio_regs[reg_idx];
	__atomic_thread_fence(__ATOMIC_ACQUIRE);
	return 0;
}

int npu_ddc_mmio_write32(const npu_ddc_ctx_t *ctx, uint32_t npu_offset, uint32_t val)
{
	if (!npu_ddc_a53_offset_is_safe_write(npu_offset))
		return -EACCES;
	if (!ctx || !ctx->mmio_regs)
		return -ENODEV;

	uint32_t reg_idx = (npu_offset - NPU_DDC_SAFE_REGS_OFS_MIN) >> 2u;
	if (reg_idx >= (AN7581_NPU_REGS_SIZE >> 2u))
		return -EACCES;

	__atomic_thread_fence(__ATOMIC_RELEASE);
	ctx->mmio_regs[reg_idx] = val;
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
	return 0;
}

int npu_ddc_hw_boot(npu_ddc_ctx_t *ctx, uint32_t fw_phys, size_t fw_bytes,
		    uint32_t ring_phys, int enable_l2c)
{
	if (!ctx || !ctx->mmio_regs)
		return -ENODEV;
	if (fw_bytes == 0u || fw_bytes > AN7581_NPU_RV32_IMAGE_MAX)
		return -EINVAL;
	if (npu_ddc_phys_hits_hazard_window(fw_phys, (uint32_t)fw_bytes) ||
	    npu_ddc_phys_hits_hazard_window(ring_phys, (uint32_t)sizeof(struct npu_ddc_ring)))
		return -EACCES;
	if (!npu_ddc_dram_phys_range_is_safe(fw_phys, (uint32_t)fw_bytes, 4u))
		return -EINVAL;
	if (!npu_ddc_dram_phys_range_is_safe(ring_phys, (uint32_t)sizeof(struct npu_ddc_ring),
					     NPU_DDC_PAGE_SIZE))
		return -EINVAL;
	/* Reject overlapping firmware image and shared descriptor ring regions (64B cache-line safe). */
	if (npu_ddc_ranges_overlap_cl(fw_phys, (uint32_t)fw_bytes,
				      ring_phys, (uint32_t)sizeof(struct npu_ddc_ring)))
		return -EINVAL;
	if (ctx->ring) {
		ctx->ring->ctrl.ring_phys = ring_phys;
		ctx->ring->ctrl.fw_phys = fw_phys;
		ctx->ring->ctrl.fw_bytes = (uint32_t)fw_bytes;
		__atomic_thread_fence(__ATOMIC_RELEASE);
	}

	int rc = npu_ddc_mmio_write32(ctx, AN7581_NPU_MIB(AN7581_NPU_MIB_DRAM_SCRATCH), ring_phys);
	if (rc != 0)
		return rc;
	rc = npu_ddc_mmio_write32(ctx, AN7581_NPU_MIB(AN7581_NPU_MIB_SRAM_SIZE),
				  AN7581_NPU_MIB_SRAM_SIZE_VAL);
	if (rc != 0)
		return rc;
	/* Publish a fresh nonzero boot token in MIB(12) so crt0.S secondary harts
	 * never pass on a stale pool SRAM word after a trap or abnormal warm reset. */
	{
		static uint32_t boot_seq = 0u;
		uint32_t prev_token = 0u;
		struct timespec ts;
		uint32_t token = 0u;

		(void)npu_ddc_mmio_read32(ctx, AN7581_NPU_MIB(NPU_DDC_MIB_BOOT_TOKEN), &prev_token);
		if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
			token = (uint32_t)ts.tv_nsec ^ ((uint32_t)ts.tv_sec * 2654435761u);
		token ^= ((uint32_t)getpid() << 16u) ^ (++boot_seq * 0x9e3779b9u);
		while (token == 0u || token == NPU_DDC_POOL_BSS_DONE_MAGIC || token == prev_token)
			token++;
		rc = npu_ddc_mmio_write32(ctx, AN7581_NPU_MIB(NPU_DDC_MIB_BOOT_TOKEN), token);
		if (rc != 0)
			return rc;
	}

	if (enable_l2c) {
		rc = npu_ddc_mmio_write32(ctx, AN7581_NPU_L2C_EN, AN7581_NPU_L2C_EN_EN);
		if (rc != 0)
			return rc;
	}

	for (uint32_t core = 0u; core < AN7581_NPU_NUM_CORES; core++) {
		rc = npu_ddc_mmio_write32(ctx, AN7581_NPU_BOOT_BASE(core), fw_phys);
		if (rc != 0)
			return rc;
	}
	rc = npu_ddc_mmio_write32(ctx, AN7581_NPU_BOOT_CONFIG, AN7581_NPU_BOOT_CONFIG_ALL);
	if (rc != 0)
		return rc;
	return npu_ddc_mmio_write32(ctx, AN7581_NPU_BOOT_TRIGGER, AN7581_NPU_BOOT_TRIGGER_GO);
}

struct npu_ddc_q15_scratch *npu_ddc_scratch_alloc(void)
{
	return (struct npu_ddc_q15_scratch *)calloc(1u, sizeof(struct npu_ddc_q15_scratch));
}

void npu_ddc_scratch_free(struct npu_ddc_q15_scratch *scratch)
{
	free(scratch);
}

void npu_ddc_ring_init(struct npu_ddc_ring *ring, uint32_t dram_base, uint32_t dram_limit,
		       uint32_t host_flags)
{
	if (!ring)
		return;
	/* Zero with volatile 32-bit stores instead of memset() so AArch64 libc DC ZVA
	 * never triggers SIGBUS on O_SYNC /dev/mem Device mappings. */
	volatile uint32_t *words = (volatile uint32_t *)(void *)ring;
	size_t nwords = sizeof(*ring) / sizeof(uint32_t);
	for (size_t i = 0u; i < nwords; i++)
		words[i] = 0u;
	ring->ctrl.magic = NPU_DDC_ABI_MAGIC;
	ring->ctrl.version = NPU_DDC_ABI_VERSION;
	ring->ctrl.ring_size = NPU_DDC_MAX_JOBS;
	ring->ctrl.num_harts = NPU_DDC_NUM_HARTS;
	ring->ctrl.dram_base = dram_base;
	ring->ctrl.dram_limit = dram_limit;
	ring->ctrl.host_flags = host_flags;
	for (uint32_t h = 0u; h < NPU_DDC_NUM_HARTS; h++)
		ring->harts[h].hart_id = h;
	__atomic_thread_fence(__ATOMIC_RELEASE);
}

static int npu_ddc_env_hw_enabled(void)
{
	const char *v = getenv("W1700K_NPU_ENABLE");

	return (v && strcmp(v, "1") == 0) ? 1 : 0;
}

static int npu_ddc_try_map_hw(npu_ddc_ctx_t *ctx)
{
	/* Defense-in-depth: re-verify DRAM/ring bounds before ever touching /dev/mem. */
	if (!ctx || npu_ddc_validate_dram_window(ctx->dram_base, ctx->dram_limit, ctx->ring_phys) != 0)
		return -1;
	/* Only attempt /dev/mem safe register mapping on AArch64 Linux when opted in. */
#if defined(__linux__) && defined(__aarch64__)
	int fd = open("/dev/mem", O_RDWR | O_SYNC | O_CLOEXEC);
	if (fd < 0)
		return -1;
	/* Map ONLY AN7581_NPU_REGS_BASE (0x1ec00000, size 0x13000).
	 * The 0x1e900000..0x1ebfffff hard-lock window is NEVER mapped. */
	void *regs = mmap(NULL, AN7581_NPU_REGS_SIZE, PROT_READ | PROT_WRITE,
			  MAP_SHARED, fd, (off_t)AN7581_NPU_REGS_BASE);
	if (regs == MAP_FAILED) {
		close(fd);
		return -1;
	}
	void *ring_map = mmap(NULL, sizeof(struct npu_ddc_ring), PROT_READ | PROT_WRITE,
			      MAP_SHARED, fd, (off_t)ctx->ring_phys);
	if (ring_map == MAP_FAILED) {
		munmap(regs, AN7581_NPU_REGS_SIZE);
		close(fd);
		return -1;
	}
	ctx->mmio_fd = fd;
	ctx->mmio_regs = (volatile uint32_t *)regs;
	ctx->mmio_owned = 1;
	ctx->ring = (struct npu_ddc_ring *)ring_map;
	ctx->ring_owned = 1;
	return 0;
#else
	(void)ctx;
	return -1;
#endif
}

int npu_ddc_init(npu_ddc_ctx_t *ctx, const npu_ddc_config_t *cfg)
{
	if (!ctx)
		return -EINVAL;
	memset(ctx, 0, sizeof(*ctx));
	ctx->mmio_fd = -1;
	ctx->backend = NPU_DDC_BACKEND_CPU_Q15;
	ctx->dram_base = (cfg && cfg->dram_base) ? cfg->dram_base : NPU_DDC_DEFAULT_DRAM_BASE;
	ctx->dram_limit = (cfg && cfg->dram_limit) ? cfg->dram_limit : NPU_DDC_DEFAULT_DRAM_LIMIT;
	if (cfg && cfg->dram_ring_phys) {
		ctx->ring_phys = cfg->dram_ring_phys;
	} else if (ctx->dram_base == NPU_DDC_DEFAULT_DRAM_BASE &&
		   ctx->dram_limit >= NPU_DDC_DEFAULT_RING_PHYS + sizeof(struct npu_ddc_ring)) {
		ctx->ring_phys = NPU_DDC_DEFAULT_RING_PHYS;
	} else {
		ctx->ring_phys = ctx->dram_base;
	}
	ctx->partitioned_mode = cfg ? cfg->partitioned_mode : 1;
	ctx->batch_timeout_ms = (cfg && cfg->batch_timeout_ms)
					? cfg->batch_timeout_ms
					: NPU_DDC_DEFAULT_BATCH_TIMEOUT_MS;

	/* Unconditionally validate DRAM & ring physical bounds so a hazardous
	 * 0x1e900000..0x1ebfffff, BL31 ATF, misaligned, or wrapping address can
	 * NEVER reach /dev/mem mmap(). */
	int vrc = npu_ddc_validate_dram_window(ctx->dram_base, ctx->dram_limit, ctx->ring_phys);
	if (vrc != 0)
		return vrc;

	ctx->cpu_scratch = npu_ddc_scratch_alloc();
	if (!ctx->cpu_scratch)
		return -ENOMEM;

	/* Mock ring / MMIO mode for unit & 8-hart concurrency tests. */
	if (cfg && (cfg->mock_regs || cfg->mock_ring)) {
		ctx->mmio_regs = cfg->mock_regs;
		ctx->ring = cfg->mock_ring;
		ctx->backend = cfg->mock_ring ? NPU_DDC_BACKEND_MOCK_RING : NPU_DDC_BACKEND_CPU_Q15;
		return 0;
	}

	int want_hw = (cfg && cfg->allow_hw) || npu_ddc_env_hw_enabled();
	if (want_hw && npu_ddc_try_map_hw(ctx) == 0) {
		uint32_t flags = NPU_DDC_CTRL_RUN |
				 (ctx->partitioned_mode ? NPU_DDC_CTRL_PARTITIONED : 0u);
		npu_ddc_ring_init(ctx->ring, ctx->dram_base, ctx->dram_limit, flags);
		ctx->ring->ctrl.ring_phys = ctx->ring_phys;
		__atomic_thread_fence(__ATOMIC_RELEASE);
		ctx->backend = NPU_DDC_BACKEND_HW_NPU;
		return 0;
	}

	/* Transparent fallback to exact CPU Q15 execution. */
	ctx->backend = NPU_DDC_BACKEND_CPU_Q15;
	return 0;
}

void npu_ddc_destroy(npu_ddc_ctx_t *ctx)
{
	if (!ctx)
		return;
	if (ctx->ring && ctx->ring_owned) {
		__atomic_store_n(&ctx->ring->ctrl.host_flags, NPU_DDC_CTRL_STOP, __ATOMIC_RELEASE);
		munmap(ctx->ring, sizeof(struct npu_ddc_ring));
	}
	if (ctx->mmio_regs && ctx->mmio_owned)
		munmap((void *)(uintptr_t)ctx->mmio_regs, AN7581_NPU_REGS_SIZE);
	if (ctx->mmio_fd >= 0)
		close(ctx->mmio_fd);
	npu_ddc_scratch_free(ctx->cpu_scratch);
	memset(ctx, 0, sizeof(*ctx));
	ctx->mmio_fd = -1;
}

npu_ddc_backend_t npu_ddc_backend(const npu_ddc_ctx_t *ctx)
{
	return ctx ? ctx->backend : NPU_DDC_BACKEND_CPU_Q15;
}

int32_t npu_ddc_nco_step_q31(double freq_offset_hz, double sample_rate_hz)
{
	if (sample_rate_hz <= 0.0 || !isfinite(freq_offset_hz) || !isfinite(sample_rate_hz))
		return 0;
	/* Mix +freq_offset_hz down to DC: step = -freq_offset_hz / sample_rate_hz * 2^32. */
	double norm = -freq_offset_hz / sample_rate_hz;
	norm -= floor(norm + 0.5);
	double scaled = norm * 4294967296.0;
	int64_t step = llround(scaled);

	return (int32_t)(uint32_t)step;
}

static int npu_ddc_exec_cpu_with_scratch(const npu_ddc_job_req_t *req,
					 struct npu_ddc_q15_scratch *scratch,
					 uint32_t job_seq,
					 npu_ddc_job_result_t *out_res)
{
	if (!req || !scratch || !out_res)
		return -EINVAL;
	memset(out_res, 0, sizeof(*out_res));
	out_res->job_seq = job_seq;
	out_res->worker_hart = NPU_DDC_WORKER_CPU_FALLBACK;

	uint32_t out_n = 0u;
	int32_t end_phase = req->nco_phase_q31;
	uint32_t err = npu_ddc_q15_exec(req->in_buf, req->out_iq, req->n_samples,
					req->nco_phase_q31, req->nco_step_q31,
					req->decim_stage_mask, req->flags,
					req->dc_i, req->dc_q, scratch,
					&out_n, &end_phase);
	out_res->out_samples = out_n;
	out_res->end_phase_q31 = end_phase;
	out_res->error_code = err;
	out_res->status = (err == NPU_DDC_ERR_OK) ? NPU_DDC_JOB_DONE : NPU_DDC_JOB_ERROR;
	return (err == NPU_DDC_ERR_OK) ? 0 : -EINVAL;
}

int npu_ddc_exec_cpu(const npu_ddc_job_req_t *req, npu_ddc_job_result_t *out_res)
{
	if (!req || !out_res)
		return -EINVAL;
	struct npu_ddc_q15_scratch *scratch = npu_ddc_scratch_alloc();
	if (!scratch)
		return -ENOMEM;
	int rc = npu_ddc_exec_cpu_with_scratch(req, scratch, 0u, out_res);
	npu_ddc_scratch_free(scratch);
	return rc;
}

int npu_ddc_submit(npu_ddc_ctx_t *ctx, const npu_ddc_job_req_t *req, uint32_t *out_job_seq)
{
	if (!ctx || !req)
		return -EINVAL;

	uint32_t seq = ctx->next_seq;
	uint32_t slot = seq & NPU_DDC_JOB_MASK;

	if (ctx->backend == NPU_DDC_BACKEND_CPU_Q15) {
		if (!ctx->cpu_scratch)
			return -ENODEV;
		npu_ddc_job_result_t res = {0};
		(void)npu_ddc_exec_cpu_with_scratch(req, ctx->cpu_scratch, seq, &res);
		ctx->cpu_results[slot] = res;
		ctx->next_seq = seq + 1u;
		if (out_job_seq)
			*out_job_seq = seq;
		return 0;
	}

	if (!ctx->ring)
		return -ENODEV;

	struct npu_ddc_job_desc *desc = &ctx->ring->jobs[slot];
	uint32_t cur_status = __atomic_load_n(&desc->status, __ATOMIC_ACQUIRE);
	if (cur_status == NPU_DDC_JOB_QUEUED || cur_status == NPU_DDC_JOB_RUNNING)
		return -EAGAIN;

	desc->in_phys = req->in_phys;
	desc->out_phys = req->out_phys;
	desc->n_samples = req->n_samples;
	desc->nco_phase_q31 = req->nco_phase_q31;
	desc->nco_step_q31 = req->nco_step_q31;
	desc->decim_stage_mask = req->decim_stage_mask;
	desc->flags = req->flags;
	desc->dc_i = req->dc_i;
	desc->dc_q = req->dc_q;
	desc->job_seq = seq;
	desc->out_samples = 0u;
	desc->end_phase_q31 = req->nco_phase_q31;
	desc->worker_hart = 0u;
	desc->error_code = NPU_DDC_ERR_OK;
	desc->cycles = 0u;
	desc->reserved = 0u;
	__atomic_store_n(&desc->status, NPU_DDC_JOB_QUEUED, __ATOMIC_RELEASE);

	ctx->next_seq = seq + 1u;
	__atomic_store_n(&ctx->ring->prod.submit_head, ctx->next_seq, __ATOMIC_RELEASE);

	if (out_job_seq)
		*out_job_seq = seq;
	return 0;
}

int npu_ddc_poll(npu_ddc_ctx_t *ctx, uint32_t job_seq, npu_ddc_job_result_t *out_res)
{
	if (!ctx || !out_res)
		return -EINVAL;

	uint32_t slot = job_seq & NPU_DDC_JOB_MASK;
	if (ctx->backend == NPU_DDC_BACKEND_CPU_Q15) {
		const npu_ddc_job_result_t *r = &ctx->cpu_results[slot];
		if (r->job_seq != job_seq || r->status == NPU_DDC_JOB_FREE)
			return -ENOENT;
		*out_res = *r;
		return 1;
	}

	if (!ctx->ring)
		return -ENODEV;

	const struct npu_ddc_job_desc *desc = &ctx->ring->jobs[slot];
	uint32_t st = __atomic_load_n(&desc->status, __ATOMIC_ACQUIRE);
	if (st == NPU_DDC_JOB_QUEUED || st == NPU_DDC_JOB_RUNNING)
		return 0;
	if (st == NPU_DDC_JOB_FREE)
		return -ENOENT;
	if (desc->job_seq != job_seq)
		return -ENOENT;

	out_res->job_seq = desc->job_seq;
	out_res->status = st;
	out_res->out_samples = desc->out_samples;
	out_res->end_phase_q31 = desc->end_phase_q31;
	out_res->worker_hart = desc->worker_hart;
	out_res->error_code = desc->error_code;
	out_res->cycles = desc->cycles;
	return 1;
}

static uint64_t npu_ddc_now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0u;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int npu_ddc_ring_check_abort(const npu_ddc_ctx_t *ctx)
{
	if (!ctx || !ctx->ring || ctx->backend == NPU_DDC_BACKEND_CPU_Q15)
		return 0;
	uint32_t hf = __atomic_load_n(&ctx->ring->ctrl.host_flags, __ATOMIC_ACQUIRE);
	if (hf & NPU_DDC_CTRL_STOP)
		return -ECANCELED;
	uint32_t stopped = 0u;
	for (uint32_t h = 0u; h < NPU_DDC_NUM_HARTS; h++) {
		uint32_t st = __atomic_load_n(&ctx->ring->harts[h].state, __ATOMIC_ACQUIRE);
		if (st == NPU_DDC_HART_TRAPPED)
			return -EIO;
		if (st == NPU_DDC_HART_STOPPED)
			stopped++;
	}
	if (stopped == NPU_DDC_NUM_HARTS)
		return -ECANCELED;
	return 0;
}

int npu_ddc_exec_batch(npu_ddc_ctx_t *ctx, const npu_ddc_job_req_t *reqs, size_t count,
		       npu_ddc_job_result_t *results)
{
	if (!ctx || (!reqs && count > 0u))
		return -EINVAL;

	uint32_t timeout_ms = ctx->batch_timeout_ms ? ctx->batch_timeout_ms
						    : NPU_DDC_DEFAULT_BATCH_TIMEOUT_MS;
	uint64_t start_ms = npu_ddc_now_ms();
	size_t idx = 0u;
	while (idx < count) {
		size_t chunk = count - idx;
		if (chunk > NPU_DDC_MAX_JOBS)
			chunk = NPU_DDC_MAX_JOBS;

		uint32_t seqs[NPU_DDC_MAX_JOBS];
		for (size_t k = 0u; k < chunk; k++) {
			int rc;
			uint32_t spins = 0u;
			do {
				rc = npu_ddc_submit(ctx, &reqs[idx + k], &seqs[k]);
				if (rc == -EAGAIN) {
					int abort_rc = npu_ddc_ring_check_abort(ctx);
					if (abort_rc != 0)
						return abort_rc;
					if ((++spins & 255u) == 0u &&
					    npu_ddc_now_ms() - start_ms >= (uint64_t)timeout_ms)
						return -ETIMEDOUT;
				}
			} while (rc == -EAGAIN);
			if (rc != 0)
				return rc;
		}
		for (size_t k = 0u; k < chunk; k++) {
			npu_ddc_job_result_t r;
			int ready;
			uint32_t spins = 0u;
			do {
				ready = npu_ddc_poll(ctx, seqs[k], &r);
				if (ready == 0) {
					int abort_rc = npu_ddc_ring_check_abort(ctx);
					if (abort_rc != 0)
						return abort_rc;
					if ((++spins & 255u) == 0u &&
					    npu_ddc_now_ms() - start_ms >= (uint64_t)timeout_ms)
						return -ETIMEDOUT;
				}
			} while (ready == 0);
			if (ready < 0)
				return ready;
			if (results)
				results[idx + k] = r;
		}
		idx += chunk;
	}
	return 0;
}

static int npu_ddc_phys_range_valid(uint32_t addr, uint32_t len, uint32_t align,
				    uint32_t dram_base, uint32_t dram_limit)
{
	if (!npu_ddc_dram_phys_range_is_safe(addr, len, align))
		return 0;
	if (dram_base < NPU_DDC_DRAM_SAFE_BASE ||
	    dram_limit <= dram_base ||
	    dram_limit > NPU_DDC_DRAM_SAFE_LIMIT)
		return 0;
	if (addr < dram_base || addr >= dram_limit)
		return 0;
	if (len > dram_limit - addr)
		return 0;
	return 1;
}

int npu_ddc_worker_step(struct npu_ddc_ring *ring, uint32_t hart_id, uint32_t *part_cursor,
			npu_ddc_phys_map_fn phys_map, void *map_user,
			struct npu_ddc_q15_scratch *scratch)
{
	if (!ring || !phys_map || !scratch || hart_id >= NPU_DDC_NUM_HARTS)
		return -EINVAL;
	if (ring->ctrl.magic != NPU_DDC_ABI_MAGIC || ring->ctrl.version != NPU_DDC_ABI_VERSION)
		return -EINVAL;

	uint32_t host_flags = __atomic_load_n(&ring->ctrl.host_flags, __ATOMIC_ACQUIRE);
	if (host_flags & NPU_DDC_CTRL_STOP) {
		__atomic_store_n(&ring->harts[hart_id].state, NPU_DDC_HART_STOPPED, __ATOMIC_RELEASE);
		return 0;
	}

	uint32_t submit_head = __atomic_load_n(&ring->prod.submit_head, __ATOMIC_ACQUIRE);
	uint32_t seq = 0u;
	int claimed = 0;

	if (host_flags & NPU_DDC_CTRL_PARTITIONED) {
		if (!part_cursor)
			return -EINVAL;
		uint32_t next = *part_cursor;
		if ((int32_t)(submit_head - next) > 0) {
			seq = next;
			*part_cursor = next + NPU_DDC_NUM_HARTS;
			claimed = 1;
		}
	} else {
		uint32_t cur = __atomic_load_n(&ring->claim.claim_tail, __ATOMIC_ACQUIRE);
		while ((int32_t)(submit_head - cur) > 0) {
			if (__atomic_compare_exchange_n(&ring->claim.claim_tail, &cur, cur + 1u,
							1, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
				seq = cur;
				claimed = 1;
				break;
			}
		}
	}

	if (!claimed)
		return 0;

	struct npu_ddc_job_desc *job = &ring->jobs[seq & NPU_DDC_JOB_MASK];
	/* Ensure descriptor is published before executing. */
	while (__atomic_load_n(&job->status, __ATOMIC_ACQUIRE) != NPU_DDC_JOB_QUEUED)
		;
	__atomic_store_n(&job->status, NPU_DDC_JOB_RUNNING, __ATOMIC_RELEASE);
	__atomic_store_n(&ring->harts[hart_id].state, NPU_DDC_HART_BUSY, __ATOMIC_RELEASE);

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

		if (!npu_ddc_phys_range_valid(job->in_phys, in_bytes, 4u,
					      ring->ctrl.dram_base, ring->ctrl.dram_limit) ||
		    !npu_ddc_phys_range_valid(job->out_phys, out_bytes, NPU_DDC_CACHE_LINE,
					      ring->ctrl.dram_base, ring->ctrl.dram_limit) ||
		    (ring->ctrl.ring_phys &&
		     npu_ddc_ranges_overlap_cl(job->out_phys, out_bytes,
					       ring->ctrl.ring_phys, (uint32_t)sizeof(struct npu_ddc_ring))) ||
		    (ring->ctrl.fw_phys && ring->ctrl.fw_bytes &&
		     npu_ddc_ranges_overlap_cl(job->out_phys, out_bytes,
					       ring->ctrl.fw_phys, ring->ctrl.fw_bytes))) {
			err = NPU_DDC_ERR_BAD_PHYS;
		} else {
			const void *in_ptr = phys_map(job->in_phys, in_bytes, map_user);
			int16_t *out_ptr = (int16_t *)phys_map(job->out_phys, out_bytes, map_user);

			if (!in_ptr || !out_ptr) {
				err = NPU_DDC_ERR_BAD_PHYS;
			} else {
				err = npu_ddc_q15_exec(in_ptr, out_ptr, job->n_samples,
						       job->nco_phase_q31, job->nco_step_q31,
						       job->decim_stage_mask, job->flags,
						       job->dc_i, job->dc_q, scratch,
						       &out_n, &end_phase);
			}
		}
	}

	uint32_t job_flags = job->flags;
	uint32_t job_seq_val = job->job_seq;

	job->out_samples = out_n;
	job->end_phase_q31 = end_phase;
	job->worker_hart = hart_id;
	job->error_code = err;
	job->cycles = 0u;

	if (err == NPU_DDC_ERR_OK)
		ring->harts[hart_id].jobs_done++;
	else
		ring->harts[hart_id].jobs_err++;
	ring->harts[hart_id].last_job_seq = job_seq_val;
	__atomic_fetch_add(&ring->claim.completed_count, 1u, __ATOMIC_ACQ_REL);
	if (job_flags & NPU_DDC_FLAG_NOTIFY_MBQ8)
		__atomic_fetch_add(&ring->claim.mbq8_seq, 1u, __ATOMIC_ACQ_REL);
	__atomic_store_n(&ring->harts[hart_id].state, NPU_DDC_HART_READY, __ATOMIC_RELEASE);

	/* Publish DONE/ERROR last: producer may reuse this slot immediately after. */
	__atomic_store_n(&job->status,
			 (err == NPU_DDC_ERR_OK) ? NPU_DDC_JOB_DONE : NPU_DDC_JOB_ERROR,
			 __ATOMIC_RELEASE);
	return 1;
}
