/* SPDX-License-Identifier: MIT */
/*
 * Cortex-A53 <-> AN7581 8-Core RV32IMAC NPU Q15 DDC Coprocessor Bridge.
 *
 * Features:
 *   - Strict compile-time AND runtime silicon-hazard guard rejecting any
 *     Cortex-A53 access to 0x1e900000..0x1ebfffff (SoC hard-lock window).
 *   - Hardware MMIO path maps ONLY AN7581_NPU_REGS_BASE (0x1ec00000, +0x300000)
 *     and is strictly opt-in via W1700K_NPU_ENABLE=1 (or cfg->allow_hw = 1).
 *   - Transparent CPU Q15 fallback (npu_ddc_exec_cpu) executing the exact same
 *     pure-integer Q15 NCO + 7/15/47-tap half-band FIR kernel (firmware/npu/ddc_q15.h)
 *     for bit-identical output on any Linux / ARM64 / x86_64 host or default
 *     W1700K kernel with &npu { status = "disabled"; }.
 */
#ifndef W1700K_COMMON_NPU_DDC_H
#define W1700K_COMMON_NPU_DDC_H

#include <stddef.h>
#include <stdint.h>

#include "hw/an7581/memmap.h"
#include "hw/an7581/npu.h"
#include "hw/an7581/npu_ddc_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NPU_DDC_WORKER_CPU_FALLBACK 0xffffffffu
#define NPU_DDC_DEFAULT_BATCH_TIMEOUT_MS 5000u
#define NPU_DDC_DEFAULT_RING_PHYS   (AN7581_RSV_NPU_BIN_BASE + 0x00200000u)
#define NPU_DDC_DEFAULT_DRAM_BASE   AN7581_RSV_NPU_BIN_BASE
#define NPU_DDC_DEFAULT_DRAM_LIMIT  (AN7581_RSV_NPU_BIN_BASE + AN7581_RSV_NPU_BIN_SIZE)

struct npu_ddc_q15_scratch;

typedef enum {
	NPU_DDC_BACKEND_CPU_Q15 = 0,
	NPU_DDC_BACKEND_HW_NPU = 1,
	NPU_DDC_BACKEND_MOCK_RING = 2
} npu_ddc_backend_t;

typedef struct {
	int allow_hw;                  /* 0 = force CPU fallback unless W1700K_NPU_ENABLE=1 */
	int partitioned_mode;          /* 1 = per-hart slot % 8 ownership (safe on non-coherent DRAM) */
	uint32_t dram_ring_phys;       /* 0 -> NPU_DDC_DEFAULT_RING_PHYS */
	uint32_t dram_base;            /* 0 -> NPU_DDC_DEFAULT_DRAM_BASE */
	uint32_t dram_limit;           /* 0 -> NPU_DDC_DEFAULT_DRAM_LIMIT */
	uint32_t batch_timeout_ms;     /* 0 -> NPU_DDC_DEFAULT_BATCH_TIMEOUT_MS */
	/* Optional test hooks (never set in production): */
	volatile uint32_t *mock_regs;  /* length AN7581_NPU_REGS_SIZE / 4 (maps +0x300000..+0x312fff) */
	struct npu_ddc_ring *mock_ring;
} npu_ddc_config_t;

typedef struct {
	const void *in_buf;            /* CPU pointer (MT7996 uint32_t words or CS16 int16_t pairs) */
	int16_t *out_iq;               /* CPU pointer to interleaved int16_t I, Q output */
	uint32_t in_phys;              /* DRAM phys address for HW / ring execution */
	uint32_t out_phys;             /* DRAM phys address for HW / ring execution */
	uint32_t n_samples;            /* 1..NPU_DDC_MAX_SAMPLES_PER_JOB, multiple of decim */
	int32_t  nco_phase_q31;        /* initial NCO phase (2^32 = 2*pi rad) */
	int32_t  nco_step_q31;         /* per-sample phase increment (-round(f/fs * 2^32)) */
	uint32_t decim_stage_mask;     /* NPU_DDC_STAGE_* / NPU_DDC_DECIM_* */
	uint32_t flags;                /* NPU_DDC_FLAG_* */
	int16_t  dc_i;                 /* optional DC offset I (when NPU_DDC_FLAG_DC_SUB set) */
	int16_t  dc_q;                 /* optional DC offset Q (when NPU_DDC_FLAG_DC_SUB set) */
} npu_ddc_job_req_t;

typedef struct {
	uint32_t job_seq;
	uint32_t status;               /* NPU_DDC_JOB_* */
	uint32_t out_samples;
	int32_t  end_phase_q31;
	uint32_t worker_hart;          /* 0..7 or NPU_DDC_WORKER_CPU_FALLBACK */
	uint32_t error_code;           /* NPU_DDC_ERR_* */
	uint32_t cycles;
} npu_ddc_job_result_t;

typedef struct {
	npu_ddc_backend_t backend;
	volatile uint32_t *mmio_regs;  /* maps ONLY 0x1ec00000..0x1ec12fff (never 0x1e900000..0x1ebfffff) */
	int mmio_fd;
	int mmio_owned;
	struct npu_ddc_ring *ring;
	int ring_owned;
	uint32_t ring_phys;
	uint32_t dram_base;
	uint32_t dram_limit;
	uint32_t next_seq;
	uint32_t batch_timeout_ms;
	int partitioned_mode;
	struct npu_ddc_q15_scratch *cpu_scratch;
	npu_ddc_job_result_t cpu_results[NPU_DDC_MAX_JOBS];
} npu_ddc_ctx_t;

typedef void *(*npu_ddc_phys_map_fn)(uint32_t phys_addr, uint32_t bytes, void *user);

/* Safe A53 MMIO & DRAM hazard-guard checks (reject 0x1e900000..0x1ebfffff & BL31 ATF). */
int npu_ddc_a53_offset_is_safe_read(uint32_t npu_offset);
int npu_ddc_a53_offset_is_safe_write(uint32_t npu_offset);
int npu_ddc_a53_phys_is_safe_read(uint64_t phys_addr);
int npu_ddc_dram_range_is_safe(uint32_t phys_addr, uint32_t bytes, uint32_t align);

/* Safe MMIO accessors (return 0 on success, -EACCES if offset is forbidden, -EINVAL on bad args). */
int npu_ddc_mmio_read32(const npu_ddc_ctx_t *ctx, uint32_t npu_offset, uint32_t *out_val);
int npu_ddc_mmio_write32(const npu_ddc_ctx_t *ctx, uint32_t npu_offset, uint32_t val);

/* Program safe boot/MIB registers to start all 8 NPU harts on an image in DRAM. */
int npu_ddc_hw_boot(npu_ddc_ctx_t *ctx, uint32_t fw_phys, size_t fw_bytes,
		    uint32_t ring_phys, int enable_l2c);

/* Lifecycle. Defaults safely to CPU Q15 fallback unless opted in + hardware available. */
int npu_ddc_init(npu_ddc_ctx_t *ctx, const npu_ddc_config_t *cfg);
void npu_ddc_destroy(npu_ddc_ctx_t *ctx);
npu_ddc_backend_t npu_ddc_backend(const npu_ddc_ctx_t *ctx);

/* Job submission, polling, batch execution, and direct CPU Q15 execution. */
int npu_ddc_submit(npu_ddc_ctx_t *ctx, const npu_ddc_job_req_t *req, uint32_t *out_job_seq);
int npu_ddc_poll(npu_ddc_ctx_t *ctx, uint32_t job_seq, npu_ddc_job_result_t *out_res);
int npu_ddc_exec_batch(npu_ddc_ctx_t *ctx, const npu_ddc_job_req_t *reqs, size_t count,
		       npu_ddc_job_result_t *results);
int npu_ddc_exec_cpu(const npu_ddc_job_req_t *req, npu_ddc_job_result_t *out_res);

/* Compute Q0.31 NCO phase step to shift a baseband tone at +freq_offset_hz down to DC. */
int32_t npu_ddc_nco_step_q31(double freq_offset_hz, double sample_rate_hz);

/* Lock-free ring initialization and concurrent worker step (matches firmware/npu/main.c). */
void npu_ddc_ring_init(struct npu_ddc_ring *ring, uint32_t dram_base, uint32_t dram_limit,
		       uint32_t host_flags);
int npu_ddc_worker_step(struct npu_ddc_ring *ring, uint32_t hart_id, uint32_t *part_cursor,
			npu_ddc_phys_map_fn phys_map, void *map_user,
			struct npu_ddc_q15_scratch *scratch);

/* Allocate/free per-worker Q15 scratchpad (keeps thread stacks tiny). */
struct npu_ddc_q15_scratch *npu_ddc_scratch_alloc(void);
void npu_ddc_scratch_free(struct npu_ddc_q15_scratch *scratch);

#ifdef __cplusplus
}
#endif

#endif /* W1700K_COMMON_NPU_DDC_H */
