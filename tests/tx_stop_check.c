/* SPDX-License-Identifier: MIT
 * Fatal ASAN+UBSAN + strict GCC (-Os -Wall -Wextra -Werror) unit test harness
 * for w1700k-txd stop & ensure_radio_up launch-timeout fixes:
 *
 *   1. WM liveness gating (WM_MAGIC, WM_STATE_RUNNING, advancing WM_BEATS):
 *      - cold/EBUSY, bad magic, trapped WM, and stalled WM all return cleanly
 *        from tx_stop_all_bands() with ZERO CTL ops and ZERO DTCM access.
 *   2. MT7996_DSP_CORE_ENABLE guard:
 *      - Never reads MT7996_DSP_MCU_DTCM(b) when band b's DSP core is clock-gated;
 *        only writes DSP_CMD_IDLE on enabled cores matching DSP_TX_MAGIC.
 *   3. Fast-fail error propagation in tx_dfe_disarm / adie_loopback_disable /
 *      adie_tx_antenna_disable / tx_stop_all_bands:
 *      - Bails out immediately on the FIRST run_ops() timeout or error instead
 *        of burning 96 x 1.0 s (~96-140 s), and re-locks WM_UNLOCK before return.
 *   4. ensure_radio_up() WM liveness check:
 *      - Triggers do_bringup() when WM is trapped, stalled, or unloaded;
 *        skips bringup only when WM_MAGIC + WM_STATE_RUNNING + advancing WM_BEATS.
 */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct dev;
struct radio_io;

static int g_mock_bringup_calls = 0;
static int g_mock_bringup_rc = 0;
static uint32_t g_mock_bringup_last_bw = 0;

static int mock_do_bringup(struct dev *d, const struct radio_io *io, uint32_t bw)
{
	(void)d;
	(void)io;
	g_mock_bringup_calls++;
	g_mock_bringup_last_bw = bw;
	return g_mock_bringup_rc;
}

#define TX_HAL_DO_BRINGUP mock_do_bringup
#include "radio_tx_hal.h"

enum fake_fail_mode {
	FAIL_NONE = 0,
	FAIL_IOCTL_ERR = 1,
	FAIL_CTL_STATUS = 2,
	FAIL_CTL_TIMEOUT = 3,
};

struct fake_radio {
	int ctl_err_all;
	uint32_t wm_magic;
	uint32_t wm_version;
	uint32_t wm_beats;
	uint32_t wm_state;
	uint32_t beats_step;

	uint32_t wm_unlock_word;
	unsigned wm_unlock_writes;
	unsigned wm_lock_writes;

	uint32_t ctl_req;
	uint32_t ctl_ack;
	uint32_t ctl_status;
	uint32_t ctl_res[15];
	uint32_t ops[15][4];
	unsigned op_count;
	unsigned ctl_ops_submitted;

	unsigned fail_on_op_num;
	enum fake_fail_mode fail_mode;

	uint32_t dsp_core_enable;
	uint32_t dsp_dtcm_magic[3];
	unsigned dtcm_reads[3];
	unsigned dtcm_idle_writes[3];
	unsigned dfe_ops;
	unsigned adie_ops;
	unsigned nap_calls;
};

static void fake_radio_init_live(struct fake_radio *f)
{
	memset(f, 0, sizeof(*f));
	f->wm_magic = WM_MAGIC;
	f->wm_version = WM_VERSION;
	f->wm_beats = 100u;
	f->wm_state = WM_STATE_RUNNING;
	f->beats_step = 1u;
	f->dsp_core_enable = 0x7u;
}

static void fake_nap(void *ctx, int ms)
{
	struct fake_radio *f = ctx;
	(void)ms;
	f->nap_calls++;
	f->wm_beats += f->beats_step;
}

static int fake_ctl(void *ctx, const uint32_t *a, const uint32_t *v, int n,
		    uint32_t ra, uint32_t *rv, int rn)
{
	struct fake_radio *f = ctx;

	if (f->ctl_err_all != 0)
		return f->ctl_err_all;

	/* Read path */
	if (n == 0 && rn > 0) {
		if (ra == WM_STATUS && rn == 4) {
			rv[WM_MAGIC_AT / 4] = f->wm_magic;
			rv[WM_VERSION_AT / 4] = f->wm_version;
			rv[WM_BEATS_AT / 4] = f->wm_beats;
			rv[WM_STATE_AT / 4] = f->wm_state;
			return 0;
		}
		if (ra == MT7996_PROBE_CTL_REQ && rn == 1) {
			rv[0] = f->ctl_req;
			return 0;
		}
		if (ra == MT7996_PROBE_CTL_ACK && rn == 2) {
			rv[0] = f->ctl_ack;
			rv[1] = f->ctl_status;
			return 0;
		}
		if (ra == MT7996_PROBE_CTL_RES(0) && rn >= 1 && rn <= 15) {
			for (int i = 0; i < rn; i++)
				rv[i] = f->ctl_res[i];
			return 0;
		}
		return -EINVAL;
	}

	/* Write path */
	if (n == 1 && a[0] == WM_STATUS + WM_UNLOCK) {
		f->wm_unlock_word = v[0];
		if (v[0] == 0u)
			f->wm_lock_writes++;
		else
			f->wm_unlock_writes++;
		return 0;
	}

	int saw_req = 0;
	for (int i = 0; i < n; i++) {
		uint32_t addr = a[i];
		uint32_t val = v[i];
		if (addr == MT7996_PROBE_CTL_COUNT) {
			f->op_count = val;
		} else if (addr == MT7996_PROBE_CTL_REQ) {
			f->ctl_req = val;
			saw_req = 1;
		} else if (addr >= MT7996_PROBE_CTL_OP(0) &&
			   addr < MT7996_PROBE_CTL_OP(15)) {
			unsigned rel = addr - MT7996_PROBE_CTL_OP(0);
			unsigned idx = rel / 16u;
			unsigned word = (rel % 16u) / 4u;
			if (idx < 15u && word < 4u)
				f->ops[idx][word] = val;
		}
	}

	if (!saw_req)
		return 0;

	f->ctl_ops_submitted++;
	if (f->fail_on_op_num > 0u && f->ctl_ops_submitted == f->fail_on_op_num) {
		if (f->fail_mode == FAIL_IOCTL_ERR)
			return -EIO;
		if (f->fail_mode == FAIL_CTL_TIMEOUT)
			return 0; /* leave ctl_ack stale -> real run_ops() timeout */
		if (f->fail_mode == FAIL_CTL_STATUS) {
			f->ctl_ack = f->ctl_req;
			f->ctl_status = 1u;
			return 0;
		}
	}

	assert(f->op_count >= 1u && f->op_count <= 15u);
	for (unsigned k = 0; k < f->op_count; k++) {
		uint32_t op = f->ops[k][0];
		uint32_t addr = f->ops[k][1];
		uint32_t val = f->ops[k][2];
		f->ctl_res[k] = 0u;

		if (op == MT7996_PROBE_CTL_OP_R32) {
			if (addr == MT7996_DSP_CORE_ENABLE) {
				f->ctl_res[k] = f->dsp_core_enable;
			} else {
				for (uint32_t b = 0; b < 3u; b++) {
					if (addr == MT7996_DSP_MCU_DTCM(b)) {
						/* Touching a clock-gated DSP DTCM hangs the AHB bus! */
						assert((f->dsp_core_enable & MT7996_DSP_CORE_BIT(b)) != 0u);
						f->dtcm_reads[b]++;
						f->ctl_res[k] = f->dsp_dtcm_magic[b];
					}
				}
			}
		} else if (op == MT7996_PROBE_CTL_OP_W32) {
			int is_dtcm = 0;
			for (uint32_t b = 0; b < 3u; b++) {
				if (addr == MT7996_DSP_MCU_DTCM(b) + 0x08u) {
					assert((f->dsp_core_enable & MT7996_DSP_CORE_BIT(b)) != 0u);
					if (val == DSP_CMD_IDLE)
						f->dtcm_idle_writes[b]++;
					is_dtcm = 1;
				}
			}
			if (!is_dtcm && (addr & 0xff000000u) == 0x83000000u)
				f->dfe_ops++;
		} else if (op == MT7996_PROBE_CTL_OP_RMW32) {
			if ((addr & 0xff000000u) == 0x83000000u)
				f->dfe_ops++;
		} else if (op == MT7996_PROBE_CTL_OP_AW || op == MT7996_PROBE_CTL_OP_ARMW) {
			f->adie_ops++;
		}
	}

	f->ctl_ack = f->ctl_req;
	f->ctl_status = 0u;
	return 0;
}

static void test_wm_liveness_gating(void)
{
	struct fake_radio f;
	struct radio_io io = { .ctl = fake_ctl, .nap = fake_nap, .ctx = &f };

	/* 1. Driver returns -EBUSY (FW_OWN_STAT == 1 after cold boot or --reset) */
	fake_radio_init_live(&f);
	f.ctl_err_all = -EBUSY;
	assert(wm_is_alive(&io) == 0);
	assert(tx_stop_all_bands(&io) == 1);
	assert(f.ctl_ops_submitted == 0u);
	assert(f.wm_unlock_writes == 0u);
	assert(f.wm_lock_writes == 0u);

	/* 2. Zero / invalid WM_MAGIC (unloaded WM) */
	fake_radio_init_live(&f);
	f.wm_magic = 0u;
	assert(wm_is_alive(&io) == 0);
	assert(tx_stop_all_bands(&io) == 1);
	assert(f.ctl_ops_submitted == 0u);
	assert(f.nap_calls == 0u);

	/* 3. Valid WM_MAGIC but WM_STATE == WM_STATE_TRAPPED */
	fake_radio_init_live(&f);
	f.wm_state = WM_STATE_TRAPPED;
	assert(wm_is_alive(&io) == 0);
	assert(tx_stop_all_bands(&io) == 1);
	assert(f.ctl_ops_submitted == 0u);
	assert(f.nap_calls == 0u);

	/* 4. Valid WM_MAGIC + WM_STATE_RUNNING, but WM_BEATS frozen (stalled WM) */
	fake_radio_init_live(&f);
	f.beats_step = 0u;
	assert(wm_is_alive(&io) == 0);
	assert(f.nap_calls == 20u);
	f.nap_calls = 0u;
	assert(tx_stop_all_bands(&io) == 1);
	assert(f.ctl_ops_submitted == 0u);
	assert(f.wm_unlock_writes == 0u);

	/* 5. Healthy WM (WM_MAGIC + WM_STATE_RUNNING + advancing WM_BEATS) */
	fake_radio_init_live(&f);
	assert(wm_is_alive(&io) == 1);
	assert(f.nap_calls == 1u);

	printf("[PASS] test_wm_liveness_gating\n");
}

static void test_dsp_core_enable_guard(void)
{
	struct fake_radio f;
	struct radio_io io = { .ctl = fake_ctl, .nap = fake_nap, .ctx = &f };

	/* Case A: Bands 0 & 2 enabled, band 1 clock-gated (ENABLE = 0x5) */
	fake_radio_init_live(&f);
	f.dsp_core_enable = 0x5u;
	f.dsp_dtcm_magic[0] = DSP_TX_MAGIC;
	f.dsp_dtcm_magic[1] = DSP_TX_MAGIC; /* must NEVER be read */
	f.dsp_dtcm_magic[2] = 0x12345678u;  /* enabled, not TX magic */

	assert(tx_stop_all_bands(&io) == 0);
	assert(f.dtcm_reads[0] == 1u && f.dtcm_idle_writes[0] == 1u);
	assert(f.dtcm_reads[1] == 0u && f.dtcm_idle_writes[1] == 0u);
	assert(f.dtcm_reads[2] == 1u && f.dtcm_idle_writes[2] == 0u);
	assert(f.dfe_ops > 0u);
	assert(f.adie_ops > 0u);
	assert(f.wm_unlock_writes == 1u);
	assert(f.wm_lock_writes == 1u);
	assert(f.wm_unlock_word == 0u);

	/* Case B: All 3 DSP cores clock-gated (ENABLE = 0x0) */
	fake_radio_init_live(&f);
	f.dsp_core_enable = 0x0u;
	assert(tx_stop_all_bands(&io) == 0);
	assert(f.dtcm_reads[0] == 0u && f.dtcm_reads[1] == 0u && f.dtcm_reads[2] == 0u);
	assert(f.wm_unlock_writes == 1u && f.wm_lock_writes == 1u && f.wm_unlock_word == 0u);

	printf("[PASS] test_dsp_core_enable_guard\n");
}

static void test_fast_fail_on_first_run_ops_timeout(void)
{
	struct fake_radio f;
	struct radio_io io = { .ctl = fake_ctl, .nap = fake_nap, .ctx = &f };

	/* Case A: Real run_ops() CTL_ACK timeout on op #1 (DSP_CORE_ENABLE read).
	 * Must bail out after 1 op (~1 s) instead of burning 96 ops (~96-140 s). */
	fake_radio_init_live(&f);
	f.fail_on_op_num = 1u;
	f.fail_mode = FAIL_CTL_TIMEOUT;
	double t0 = now_sec();
	assert(tx_stop_all_bands(&io) == -1);
	double dt = now_sec() - t0;
	assert(f.ctl_ops_submitted == 1u);
	assert(f.dtcm_reads[0] == 0u && f.dtcm_reads[1] == 0u && f.dtcm_reads[2] == 0u);
	assert(f.wm_unlock_writes == 1u);
	assert(f.wm_lock_writes == 1u);
	assert(f.wm_unlock_word == 0u);
	assert(dt < 5.0);

	/* Case B: Failure on first op of tx_dfe_disarm(0) (op #3 after DSP_CORE_ENABLE + DTCM(0)) */
	fake_radio_init_live(&f);
	f.dsp_core_enable = 0x7u;
	f.dsp_dtcm_magic[0] = 0u;
	f.fail_on_op_num = 3u;
	f.fail_mode = FAIL_CTL_STATUS;
	assert(tx_stop_all_bands(&io) == -1);
	assert(f.ctl_ops_submitted == 3u);
	assert(f.dtcm_reads[1] == 0u && f.dtcm_reads[2] == 0u);
	assert(f.wm_lock_writes == 1u && f.wm_unlock_word == 0u);

	/* Case C: Failure inside adie_tx_antenna_disable(0) -> adie_loopback_disable(0) */
	fake_radio_init_live(&f);
	f.dsp_core_enable = 0x0u; /* skip DTCM reads: op 1=DSP_CORE_ENABLE, 2..7=dfe_disarm(0), 8=ePA off, 9=loopback op 1 */
	f.fail_on_op_num = 9u;
	f.fail_mode = FAIL_IOCTL_ERR;
	assert(tx_stop_all_bands(&io) == -1);
	assert(f.ctl_ops_submitted == 9u);
	assert(f.wm_lock_writes == 1u && f.wm_unlock_word == 0u);

	/* Case D: Direct per-helper error propagation on all 3 bands */
	for (uint32_t b = 0; b < 3u; b++) {
		fake_radio_init_live(&f);
		f.fail_on_op_num = 1u;
		f.fail_mode = FAIL_CTL_STATUS;
		assert(tx_dfe_disarm(&io, b) == -1);
		assert(f.ctl_ops_submitted == 1u);

		fake_radio_init_live(&f);
		f.fail_on_op_num = 1u;
		f.fail_mode = FAIL_CTL_STATUS;
		assert(adie_loopback_disable(&io, b) == -1);
		assert(f.ctl_ops_submitted == 1u);

		fake_radio_init_live(&f);
		f.fail_on_op_num = 1u;
		f.fail_mode = FAIL_CTL_STATUS;
		assert(adie_tx_antenna_disable(&io, b) == -1);
		assert(f.ctl_ops_submitted == 1u);
	}

	printf("[PASS] test_fast_fail_on_first_run_ops_timeout (timeout dt=%.2fs, ops=1)\n", dt);
}

static void test_ensure_radio_up(void)
{
	struct dev d = { .fd = -1 };
	struct fake_radio f;
	struct radio_io io = { .ctl = fake_ctl, .nap = fake_nap, .ctx = &f };

	/* 1. Healthy live WM: skips do_bringup() */
	fake_radio_init_live(&f);
	g_mock_bringup_calls = 0;
	g_mock_bringup_rc = 0;
	assert(ensure_radio_up(&d, &io, 1u) == 0);
	assert(g_mock_bringup_calls == 0);

	/* 2. Valid WM_MAGIC but trapped: MUST trigger do_bringup() */
	fake_radio_init_live(&f);
	f.wm_state = WM_STATE_TRAPPED;
	g_mock_bringup_calls = 0;
	assert(ensure_radio_up(&d, &io, 2u) == 0);
	assert(g_mock_bringup_calls == 1);
	assert(g_mock_bringup_last_bw == 2u);

	/* 3. Valid WM_MAGIC + WM_STATE_RUNNING but stalled beats: MUST trigger do_bringup() */
	fake_radio_init_live(&f);
	f.beats_step = 0u;
	g_mock_bringup_calls = 0;
	assert(ensure_radio_up(&d, &io, 0u) == 0);
	assert(g_mock_bringup_calls == 1);

	/* 4. Unloaded / bad magic: MUST trigger do_bringup() and propagate error */
	fake_radio_init_live(&f);
	f.wm_magic = 0u;
	g_mock_bringup_calls = 0;
	g_mock_bringup_rc = -1;
	assert(ensure_radio_up(&d, &io, 0u) == -1);
	assert(g_mock_bringup_calls == 1);

	printf("[PASS] test_ensure_radio_up\n");
}

int main(void)
{
	test_wm_liveness_gating();
	test_dsp_core_enable_guard();
	test_fast_fail_on_first_run_ops_timeout();
	test_ensure_radio_up();
	printf("ALL tx_stop_check TESTS PASSED\n");
	return 0;
}
