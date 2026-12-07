/* SPDX-License-Identifier: MIT */
/* WM-side zero-copy TX DMA bridge (compiled only when WM_WITH_TX=1).
 *
 * Exposes MT7996_PROBE_TXBR_* (0x0090ff00..0x0090ff3f) to the host:
 *   - CTRL == MT7996_PROBE_TXBR_CTRL_COPY (1):
 *       One-shot hardware MEM_DMA transfer of LEN bytes from SRC (ULM1/CRAM)
 *       to DST (DSP0/1/2 DTCM), >850 MB/s with zero WM CPU payload copy.
 *   - CTRL == MT7996_PROBE_TXBR_CTRL_BRIDGE (2):
 *       Drains completed host->WM WFDMA0 TX17 packets from MCU_DMA0 RX0
 *       (0x54000500) directly into the target DSP core's DTCM ring via MEM_DMA,
 *       advancing HEAD_ADDR and re-arming MCU_DMA0 RX0 descriptors.
 */
#ifndef WM_TX_BRIDGE_H
#define WM_TX_BRIDGE_H

#include <stdint.h>

#include "hw/mt7996/dsp.h"
#include "hw/mt7996/mcu_dma.h"
#include "hw/mt7996/probe_page.h"

#define TXBR_DESC_BYTES 16u
/* Status codes written to MT7996_PROBE_TXBR_STATUS. */
#define TXBR_STATUS_OK          0u
#define TXBR_STATUS_BAD_LEN     1u
#define TXBR_STATUS_TIMEOUT     2u
#define TXBR_STATUS_DENIED      3u
#define TXBR_STATUS_BAD_ADDR    4u
/* Fixed uncached ULM1 addresses in the free probe-page tail (0x0090ff40..0x0090ff7f):
 * 2 TX descriptors (+0x40..+0x5f) and 2 RX descriptors (+0x60..+0x7f).
 * Keeps ULM1 wm.c free of .bss sections and avoids any D-cache coherency hazard for MEM_DMA. */
#define TXBR_MEM_TX_DESC ((volatile uint32_t *)(uintptr_t)(MT7996_PROBE_TXBR_BASE + 0x40u))
#define TXBR_MEM_RX_DESC ((volatile uint32_t *)(uintptr_t)(MT7996_PROBE_TXBR_BASE + 0x60u))

/* True iff DSP core b (0..2) is enabled and out of reset (touching a disabled DSP
 * core's ITCM/DTCM window hard-hangs the MT7996 AHB bus until power cycle). */
static int txbr_dsp_core_ready(uint32_t b)
{
	uint32_t bit = MT7996_DSP_CORE_BIT(b);

	return (R32(MT7996_DSP_CORE_ENABLE) & bit) && !(R32(MT7996_DSP_CORE_RESET) & bit);
}

/* Guard any address in the 0x86000000..0x86ffffff DSP aperture against disabled cores,
 * enforce 4-byte alignment, and when !unlocked reject guard.h read-forbidden apertures
 * (eFuse controller 0x70021000..+0x1000 and CONN semaphores 0x7c070000..+0x400). */
static int txbr_addr_safe(uint32_t addr, uint32_t bytes, int unlocked)
{
	if (!bytes || (addr & 3u) || (bytes & 3u) || addr > 0xffffffffu - bytes)
		return 0;
	uint32_t end = addr + bytes - 1u;
	if (!unlocked) {
		/* Reject eFuse controller (0x70021000..0x70021fff) and CONN semaphores
		 * (0x7c070000..0x7c0703ff, where reads acquire hardware semaphores). */
		if (addr < 0x70022000u && end >= 0x70021000u)
			return 0;
		if (addr < 0x7c070400u && end >= 0x7c070000u)
			return 0;
	}
	if ((addr & 0xff000000u) != 0x86000000u && (end & 0xff000000u) != 0x86000000u)
		return 1;
	for (uint32_t b = 0; b < MT7996_DSP_NUM; b++) {
		uint32_t dtcm = MT7996_DSP_MCU_DTCM(b);
		uint32_t itcm = MT7996_DSP_MCU_ITCM(b);

		if (addr >= dtcm && addr + bytes <= dtcm + MT7996_DSP_DTCM_SIZE)
			return txbr_dsp_core_ready(b);
		if (addr >= itcm && addr + bytes <= itcm + MT7996_DSP_ITCM_SIZE)
			return txbr_dsp_core_ready(b);
	}
	return 0;
}

/* True iff [addr, addr + bytes) is 4-byte aligned and strictly inside an enabled
 * DSP core's DTCM (when !unlocked, restricted strictly to DSP_TX_MB_OFFSET
 * [0x0080..0x0100) or DSP_TX_UNIFIED_BUF [0x8000..0xfc00) so OCC_BOX/REQ and
 * occ.c .data/.bss/twiddles in 0x0000..0x007f and 0x0100..0x7fff stay untouched). */
static int txbr_dsp_dtcm_ok(uint32_t addr, uint32_t bytes, int unlocked)
{
	if (!bytes || (addr & 3u) || (bytes & 3u) || addr > 0xffffffffu - bytes)
		return 0;
	for (uint32_t b = 0; b < MT7996_DSP_NUM; b++) {
		uint32_t base = MT7996_DSP_MCU_DTCM(b);

		if (addr < base || addr + bytes > base + MT7996_DSP_DTCM_SIZE)
			continue;
		if (!unlocked) {
			uint32_t off = addr - base;
			uint32_t end = off + bytes;
			int in_mb = (off >= 0x0080u && end <= 0x0100u);
			int in_buf = (off >= 0x8000u && end <= 0xfc00u);

			if (!in_mb && !in_buf)
				return 0;
		}
		return txbr_dsp_core_ready(b);
	}
	return 0;
}

static uint32_t txbr_mem_dma_copy(uint32_t src, uint32_t dst, uint32_t bytes)
{
	const uint32_t base = MT7996_MEM_DMA_BASE;
	volatile uint32_t *tx_desc = TXBR_MEM_TX_DESC;
	volatile uint32_t *rx_desc = TXBR_MEM_RX_DESC;
	uint32_t t0 = rdcycle();
	uint32_t glo;

	if (!bytes || (bytes & 3u) || bytes > 16380u)
		return 1u;

	/* Stop MEM_DMA TX0/RX0 before programming single-shot descriptors. */
	glo = R32(MT7996_MCU_DMA_GLO_CFG(base));
	R32(MT7996_MCU_DMA_GLO_CFG(base)) =
		glo & ~(MT7996_MCU_DMA_GLO_TX_DMA_EN | MT7996_MCU_DMA_GLO_RX_DMA_EN);
	for (uint32_t i = 0; i < 10000u; i++) {
		if (!(R32(MT7996_MCU_DMA_GLO_CFG(base)) &
		      (MT7996_MCU_DMA_GLO_TX_DMA_BUSY | MT7996_MCU_DMA_GLO_RX_DMA_BUSY)))
			break;
	}
	R32(MT7996_MCU_DMA_RST_DTX_PTR(base)) = 1u;
	R32(MT7996_MCU_DMA_RST_DRX_PTR(base)) = 1u;

	tx_desc[0] = src;
	tx_desc[1] = (bytes << 16) | (1u << 30);	/* SDL0 | LS0 */
	tx_desc[2] = 0u;
	tx_desc[3] = 0u;
	tx_desc[4] = 0u;
	tx_desc[5] = 0u;
	tx_desc[6] = 0u;
	tx_desc[7] = 0u;

	rx_desc[0] = dst;
	rx_desc[1] = (bytes << 16);
	rx_desc[2] = 0u;
	rx_desc[3] = 0u;
	rx_desc[4] = 0u;
	rx_desc[5] = 0u;
	rx_desc[6] = 0u;
	rx_desc[7] = 0u;
	asm volatile("fence" ::: "memory");

	R32(MT7996_MCU_DMA_TX_BASE(base, 0)) = (uint32_t)(uintptr_t)tx_desc;
	R32(MT7996_MCU_DMA_TX_CNT(base, 0)) = 2u;
	R32(MT7996_MCU_DMA_TX_CIDX(base, 0)) = 0u;

	R32(MT7996_MCU_DMA_RX_BASE(base, 0)) = (uint32_t)(uintptr_t)rx_desc;
	R32(MT7996_MCU_DMA_RX_CNT(base, 0)) = 2u;
	R32(MT7996_MCU_DMA_RX_CIDX(base, 0)) = 1u;

	R32(MT7996_MCU_DMA_GLO_CFG(base)) =
		MT7996_MCU_DMA_GLO_TX_DMA_EN | MT7996_MCU_DMA_GLO_RX_DMA_EN |
		MT7996_MCU_DMA_GLO_TX_WB_DDONE | MT7996_MCU_DMA_GLO_RX_WB_DDONE |
		(3u << 4);
	asm volatile("fence" ::: "memory");

	R32(MT7996_MCU_DMA_TX_CIDX(base, 0)) = 1u;
	uint32_t ret = TXBR_STATUS_TIMEOUT;
	for (uint32_t i = 0; i < 200000u; i++) {
		if (rx_desc[1] & (1u << 31)) {	/* DDONE */
			ret = TXBR_STATUS_OK;
			break;
		}
	}
	R32(MT7996_PROBE_TXBR_CYCLES) = rdcycle() - t0;
	/* Quiesce MEM_DMA back to idle (TX/RX disabled, pointers reset) so occ_start()
	 * never sees DMA_BUSY or a stale TX_CIDX != TX_DIDX after TXBR finishes. */
	R32(MT7996_MCU_DMA_GLO_CFG(base)) =
		glo & ~(MT7996_MCU_DMA_GLO_TX_DMA_EN | MT7996_MCU_DMA_GLO_RX_DMA_EN |
			MT7996_MCU_DMA_GLO_TX_DMA_BUSY | MT7996_MCU_DMA_GLO_RX_DMA_BUSY);
	for (uint32_t i = 0; i < 10000u; i++) {
		if (!(R32(MT7996_MCU_DMA_GLO_CFG(base)) &
		      (MT7996_MCU_DMA_GLO_TX_DMA_BUSY | MT7996_MCU_DMA_GLO_RX_DMA_BUSY)))
			break;
	}
	R32(MT7996_MCU_DMA_RST_DTX_PTR(base)) = 1u;
	R32(MT7996_MCU_DMA_RST_DRX_PTR(base)) = 1u;
	R32(MT7996_MCU_DMA_TX_CIDX(base, 0)) = 0u;
	R32(MT7996_MCU_DMA_RX_CIDX(base, 0)) = 0u;
	return ret;
}

static void tx_bridge_step(void);

static void tx_bridge_init(void)
{
	for (uint32_t i = 0; i < MT7996_PROBE_TXBR_WORDS; i++)
		R32(MT7996_PROBE_TXBR_BASE + 4u * i) = 0u;
	R32(MT7996_PROBE_TXBR_STEP_FN) = (uint32_t)(uintptr_t)tx_bridge_step;
	asm volatile("fence" ::: "memory");
	R32(MT7996_PROBE_TXBR_MAGIC) = MT7996_PROBE_TXBR_MAGIC_VAL;
}

static void tx_bridge_drain_rx0(int unlocked)
{
	const uint32_t dbase = MT7996_MCU_DMA0_BASE;
	uint32_t rx_base = R32(MT7996_MCU_DMA_RX_BASE(dbase, 0));
	uint32_t rx_cnt = HW_GET(MT7996_MCU_DMA_RING_MAX_CNT, R32(MT7996_MCU_DMA_RX_CNT(dbase, 0)));
	uint32_t cidx = HW_GET(MT7996_MCU_DMA_RING_IDX, R32(MT7996_MCU_DMA_RX_CIDX(dbase, 0)));
	uint32_t didx = HW_GET(MT7996_MCU_DMA_RING_IDX, R32(MT7996_MCU_DMA_RX_DIDX(dbase, 0)));
	uint32_t ring_base = R32(MT7996_PROBE_TXBR_RING_BASE);
	uint32_t ring_mask = R32(MT7996_PROBE_TXBR_RING_MASK);
	uint32_t head_addr = R32(MT7996_PROBE_TXBR_HEAD_ADDR);
	uint32_t tail_addr = R32(MT7996_PROBE_TXBR_TAIL_ADDR);

	if (!rx_base || !rx_cnt || !ring_base || !ring_mask || !head_addr || !tail_addr)
		return;
	if (ring_mask == 0xffffffffu || (ring_mask & (ring_mask + 1u)) != 0u) {
		R32(MT7996_PROBE_TXBR_STATUS) = TXBR_STATUS_BAD_ADDR;
		return;
	}
	uint32_t ring_words = ring_mask + 1u;
	if (ring_words <= 16u || ring_words > (MT7996_DSP_DTCM_SIZE >> 2)) {
		R32(MT7996_PROBE_TXBR_STATUS) = TXBR_STATUS_BAD_ADDR;
		return;
	}
	if (!txbr_dsp_dtcm_ok(ring_base, ring_words * 4u, unlocked) ||
	    !txbr_dsp_dtcm_ok(head_addr, 4u, unlocked) ||
	    !txbr_dsp_dtcm_ok(tail_addr, 4u, unlocked)) {
		R32(MT7996_PROBE_TXBR_STATUS) = TXBR_STATUS_BAD_ADDR;
		return;
	}

	uint32_t next = (cidx + 1u) % rx_cnt;
	if (next == didx)
		return;

	volatile uint32_t *desc = (volatile uint32_t *)(uintptr_t)(rx_base + next * TXBR_DESC_BYTES);
	uint32_t ctrl = desc[1];
	if (!(ctrl & (1u << 31)))	/* DDONE not set */
		return;

	uint32_t buf_addr = desc[0];
	uint32_t len = (ctrl >> 16) & 0x3fffu;
	uint32_t words = len >> 2;
	if (!words || (len & 3u) || words >= ring_words - 16u) {
		R32(MT7996_PROBE_TXBR_DROPS) = R32(MT7996_PROBE_TXBR_DROPS) + 1u;
		desc[1] = (4096u << 16);
		asm volatile("fence" ::: "memory");
		R32(MT7996_MCU_DMA_RX_CIDX(dbase, 0)) = next;
		return;
	}

	uint32_t head = R32(head_addr);
	uint32_t tail = R32(tail_addr);
	uint32_t used = head - tail;
	if (used >= ring_words || (ring_words - used) <= words + 16u)
		return;		/* backpressure: leave descriptor for next poll */

	uint32_t pos = head & ring_mask;
	uint32_t first_w = ring_words - pos;
	if (first_w > words)
		first_w = words;
	uint32_t err = txbr_mem_dma_copy(buf_addr, ring_base + pos * 4u, first_w * 4u);
	if (!err && words > first_w)
		err = txbr_mem_dma_copy(buf_addr + first_w * 4u, ring_base, (words - first_w) * 4u);

	if (!err) {
		asm volatile("fence" ::: "memory");
		R32(head_addr) = head + words;
		R32(MT7996_PROBE_TXBR_FRAMES) = R32(MT7996_PROBE_TXBR_FRAMES) + 1u;
		R32(MT7996_PROBE_TXBR_BYTES) = R32(MT7996_PROBE_TXBR_BYTES) + words * 4u;
	} else {
		R32(MT7996_PROBE_TXBR_DROPS) = R32(MT7996_PROBE_TXBR_DROPS) + 1u;
	}
	R32(MT7996_PROBE_TXBR_STATUS) = err;

	/* Re-arm MCU_DMA0 RX0 descriptor for the next host WFDMA0 TX17 packet. */
	desc[1] = (4096u << 16);
	asm volatile("fence" ::: "memory");
	R32(MT7996_MCU_DMA_RX_CIDX(dbase, 0)) = next;
}

static void tx_bridge_step(void)
{
	uint32_t ctrl = R32(MT7996_PROBE_TXBR_CTRL);

	if (ctrl == MT7996_PROBE_TXBR_CTRL_IDLE)
		return;
	int unlocked = ctl_unlocked();
	if (!unlocked && !ctl_loopback_ok()) {
		R32(MT7996_PROBE_OWN_WM_DENIED) = R32(MT7996_PROBE_OWN_WM_DENIED) + 1u;
		R32(MT7996_PROBE_TXBR_STATUS) = TXBR_STATUS_DENIED;
		asm volatile("fence" ::: "memory");
		R32(MT7996_PROBE_TXBR_CTRL) = MT7996_PROBE_TXBR_CTRL_IDLE;
		return;
	}
	if (ctrl == MT7996_PROBE_TXBR_CTRL_COPY) {
		uint32_t src = R32(MT7996_PROBE_TXBR_SRC);
		uint32_t dst = R32(MT7996_PROBE_TXBR_DST);
		uint32_t len = R32(MT7996_PROBE_TXBR_LEN);
		uint32_t err;

		if (!txbr_addr_safe(src, len, unlocked) ||
		    !(unlocked ? txbr_addr_safe(dst, len, 1) : txbr_dsp_dtcm_ok(dst, len, 0))) {
			err = TXBR_STATUS_BAD_ADDR;
		} else {
			err = txbr_mem_dma_copy(src, dst, len);
		}
		R32(MT7996_PROBE_TXBR_STATUS) = err;
		asm volatile("fence" ::: "memory");
		R32(MT7996_PROBE_TXBR_CTRL) = MT7996_PROBE_TXBR_CTRL_IDLE;
	} else if (ctrl == MT7996_PROBE_TXBR_CTRL_BRIDGE) {
		tx_bridge_drain_rx0(unlocked);
	}
}

#endif /* WM_TX_BRIDGE_H */
