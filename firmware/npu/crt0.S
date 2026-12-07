/* SPDX-License-Identifier: MIT */
/*
 * Bare-metal RV32IMAC startup for the AN7581 8-core Rocket NPU cluster.
 *
 * Entry: all enabled harts (mhartid 0..7) start at _start (AN7581_RSV_NPU_BIN_BASE,
 * 0x84000000) when the host writes AN7581_NPU_BOOT_BASE(0..7), BOOT_CONFIG=0xff,
 * and BOOT_TRIGGER=1 (npu.h).
 *
 * Stack layout: each hart gets the top of its dedicated 32 KiB bank in NPU pool
 * RAM (0x3e800000 + (mhartid + 1) * 0x8000), eliminating bank contention across
 * all 8 cores (npu.h).
 */
#define POOL_BASE              0x3e800000
#define HART_POOL_STRIDE       0x00008000
#define POOL_SYNC_BASE         0x3e870000
#define BSS_DONE_MAGIC         0x52445931
/* AN7581_NPU_BASE (0x1e900000) + AN7581_NPU_MIB(12) (0x30c170) */
#define NPU_MIB_BOOT_TOKEN_ADDR 0x1ec0c170

.section .text.entry,"ax"
.global _start
.balign 4
_start:
	/* Interrupts off on every hart; pure polled DRAM ring execution. */
	csrci mstatus, 8
	csrw mie, zero

	/* Install safe trap handler before touching any memory. */
	la t0, npu_trap_handler
	csrw mtvec, t0

	/* Validate mhartid in 0..7. */
	csrr a0, mhartid
	li t0, 8
	bgeu a0, t0, npu_park

	/* Per-hart stack at top of its 32 KiB pool RAM bank (16-byte aligned). */
	addi t1, a0, 1
	slli t1, t1, 15
	li t2, POOL_BASE
	add sp, t2, t1

	/* Load per-boot synchronization token from MIB(12); default to BSS_DONE_MAGIC
	 * when an external loader leaves MIB(12) == 0. A fresh nonzero token written by
	 * A53 before BOOT_TRIGGER guarantees harts 1..7 never pass on a stale pool SRAM
	 * word left behind after a trap or abnormal warm reset. */
	li t0, NPU_MIB_BOOT_TOKEN_ADDR
	lw t3, 0(t0)
	bnez t3, 0f
	li t3, BSS_DONE_MAGIC
0:

	/* Hart 0 zeroes .bss and pool sync words, then releases harts 1..7. */
	bnez a0, 3f

	la t0, __bss_start
	la t1, __bss_end
1:
	bgeu t0, t1, 12f
	sw zero, 0(t0)
	addi t0, t0, 4
	j 1b
12:
	/* Flush zeroed .bss lines from Hart 0's non-coherent L1 D-cache to DRAM
	 * before releasing Harts 1..7. */
	la t0, __bss_start
	andi t0, t0, -64
	la t1, __bss_end
	fence rw, rw
13:
	bgeu t0, t1, 2f
	mv a0, t0
	.word 0xfc050073        /* CFLUSH.D.L1 a0 */
	addi t0, t0, 64
	j 13b
2:
	fence rw, rw
	li a0, 0                /* restore hart_id = 0 in a0 */
	li t0, POOL_SYNC_BASE
	sw zero, 0x40(t0)       /* claim_tail = 0 */
	sw zero, 0x80(t0)       /* mbq8_seq = 0 */
	sw zero, 0xc0(t0)       /* mbq8_lock = 0 */
	fence rw, rw
	sw t3, 0x00(t0)         /* publish BSS ready token */
	fence rw, rw
	j 4f

3:
	/* Secondary harts wait for hart 0 to finish .bss initialization. */
	li t0, POOL_SYNC_BASE
31:
	lw t2, 0x00(t0)
	bne t2, t3, 31b
	fence rw, rw

4:
	/* Call C entry: npu_ddc_main(uint32_t hart_id). */
	call npu_ddc_main

.global npu_park
.balign 4
npu_park:
	wfi
	j npu_park

/* Rocket L1 D-cache maintenance (include/hw/an7581/npu.h):
 *   CFLUSH.D.L1(a0)   = 0xfc000073 | (10 << 15) = 0xfc050073
 *   CDISCARD.D.L1(a0) = 0xfc200073 | (10 << 15) = 0xfc250073 */
.section .text,"ax"
.global npu_cflush_line
.balign 4
npu_cflush_line:
	fence rw, rw
	.word 0xfc050073
	fence rw, rw
	ret

.global npu_cdiscard_line
.balign 4
npu_cdiscard_line:
	fence rw, rw
	.word 0xfc250073
	fence rw, rw
	ret

/* Safe trap handler: record mcause/mepc/mtval in hart telemetry and park. */
.global npu_trap_handler
.balign 4
npu_trap_handler:
	csrr a0, mhartid
	csrr a1, mcause
	csrr a2, mepc
	csrr a3, mtval
	call npu_ddc_on_trap
	j npu_park
