# AN7581 8-Core RISC-V NPU Fixed-Point Q15 DDC Coprocessor (`T3-08`)

The Airoha AN7581 SoC carries an eight-core **800 MHz RV32IMAC** Rocket NPU cluster (`~6.4 Gops/s` integer throughput, `480 KiB` banked pool RAM, `256 KiB` L2C scratch RAM) that sits idle in the default W1700K SDR image (`&npu { status = "disabled"; }`).

This subsystem provides a **pure-integer Q15 digital down-converter (DDC) coprocessor** that offloads complex NCO frequency translation and cascaded `7 / 15 / 47`-tap symmetric half-band decimation (`/2`, `/4`, `/8`, `/16`) onto the 8 NPU harts, freeing the four Cortex-A53 cores for floating-point OFDM, Viterbi, Turbo, and DSSS demodulation. On hosts or default units without NPU hardware enabled, the A53 bridge transparently falls back to executing the **exact same bit-identical Q15 kernel** on CPU.

---

## 1. Critical Silicon Hazard Boundaries

All hardware constants and hazard rules derive directly from [`include/hw/an7581/npu.h`](../include/hw/an7581/npu.h) and [`include/hw/an7581/memmap.h`](../include/hw/an7581/memmap.h):

| Hazard | Silicon Behavior | Enforcement in `T3-08` |
| --- | --- | --- |
| **A53 read of `0x1e900000..0x1ebfffff`** (NPU `+0..+0x2fffff`) | **Hard-locks the entire SoC** until power cycle (no panic, no watchdog recovery). | **3-layer defense:** (1) `npu_ddc.c` maps *only* `AN7581_NPU_REGS_BASE` (`0x1ec00000`, `0x13000` bytes) — the hazard window is never mapped into virtual memory; (2) compile-time `_Static_assert` macros (`NPU_DDC_ASSERT_SAFE_A53_OFFSET/PHYS`); (3) runtime whitelist (`npu_ddc_a53_offset_is_safe_read/write`, `npu_ddc_a53_phys_is_safe_read`) returning `-EACCES` before any pointer dereference. |
| **NPU wild writes to `0x3e800000..0x3e900000` / `0x1e900000`** | Writing outside valid pool/DRAM windows hangs the SoC (`npu.h`). | NPU firmware validates every job descriptor's `in_phys` and `out_phys` against 4-byte alignment, non-wrapping length, and `[ctrl.dram_base, ctrl.dram_limit)` inside the safe DRAM window above BL31 ATF (`0x80200000..0xffffffc0`) before dereferencing. |
| **No FPU on NPU cores (`misa = RV32IMAC`)** | Any RV32F/RV32D instruction traps with `mcause = 2` (illegal instruction). | Pure integer Q15 C11 kernel compiled with `-march=rv32imac_zicsr -mabi=ilp32`; `firmware/npu/build.py` verifies `EF_RISCV_FLOAT_ABI == 0`, `.riscv.attributes`, and decodes every 16-bit/32-bit `.text` instruction confirming **0 FP opcodes**. |
| **Non-coherent L1 D-caches** | Neither A53 nor NPU is I/O-coherent (`memmap.h`). | Every ABI control block, producer line, consumer claim line, per-hart telemetry block, and job descriptor is padded to **64 bytes** (`AN7581_CPU_CACHE_LINE`). NPU firmware executes Rocket `CDISCARD.D.L1` (`0xfc200073`) before host reads and `CFLUSH.D.L1` (`0xfc000073`) after output/descriptor writes. |
| **MT7996 PCIe inbound to `0x1e890000`** | Does not land in NPU RAM and wedges MT7996 host commands until reset. | MT7996 DMA writes exclusively to SoC DRAM (`w1700k_sdr.ko` stream ring); NPU reads IQ slices from DRAM and stages intermediate FIR arrays in banked NPU pool RAM (`0x3e800000`). |
| **Default boot & SquashFS budget** | Default `&npu` must stay disabled; rollback-safe rootfs cap is `<= 5,500,000 B`. | `platform/linux/dts/an7581-w1700k-sdr.dts` keeps `&npu { status = "disabled"; }` untouched; NPU HW mode is strictly opt-in (`W1700K_NPU_ENABLE=1`), and `w1700k_npu_ddc.bin` is a standalone `< 16 KiB` artifact (`4,808 B` raw) adding `0 B` to the default rootfs. |

---

## 2. DRAM Bandwidth Math (`40–320 Msps`)

The NPU shares the DDR4 controller with Cortex-A53 and PCIe (`memmap.h`, `npu.h`):

- **Measured NPU cluster DRAM read ceiling:** `1.55–1.69 GB/s` idle, **`1.09 GB/s`** while a PCIe master writes `1.28 GB/s` into DRAM.
- **Measured total write-heavy DRAM ceiling:** `~2.5 GB/s` shared across PCIe, A53, and NPU.

| Radio Rate | MT7996 PCIe Write (`32 b/s`) | NPU Burst-DDC Input Read (1–4 ch) | NPU Decimated Output Write (`/4`..`/8`) | Headroom / Regime |
| --- | ---: | ---: | ---: | --- |
| **40 Msps** | `160 MB/s` | `160 MB/s` | `20–40 MB/s` | **Ample** (~85% DRAM headroom) |
| **80 Msps** | `320 MB/s` | `320 MB/s` | `40–80 MB/s` | **Ample** (~70% DRAM headroom) |
| **160 Msps** | `640 MB/s` | `640 MB/s` | `80–160 MB/s` | **Optimal** (fits comfortably within `1.09 GB/s` concurrent NPU read ceiling; target coprocessor offload for 2.4 GHz `w1700k-sniffd` / `w1700k-esbd` and candidate for `w1700k-ddcd`) |
| **320 Msps** | `1,280 MB/s` | `1,280 MB/s` | `160–320 MB/s` | **DRAM-saturated** (PCIe alone consumes half the bus; prefer burst-triggered slices rather than continuous full-rate NPU copy) |

Banked pool RAM (`0x3e800000`, `480 KiB`) provides **`1.6 GB/s` aggregate across all 8 cores with zero bank contention at `32 KiB` spacing** (`npu.h`). Each hart `h` (`0..7`) receives a dedicated `32 KiB` bank (`0x3e800000 + h * 0x8000`, `256 KiB` total) holding its `12.4 KiB` Q15 ping-pong scratchpad (`struct npu_ddc_q15_scratch`) and `4 KiB` stack.

---

## 3. Shared Lock-Free DRAM ABI (`include/hw/an7581/npu_ddc_abi.h`)

All structures are checked by compile-time `_Static_assert` on both RV32ILP32 and 64-bit hosts (`sizeof(struct npu_ddc_ring) == 4800 B`):

| Offset | Size | Structure | Owner / Coherency Role |
| --- | ---: | --- | --- |
| `+0x0000` | `64 B` | `struct npu_ddc_ctrl` | Strictly A53-written / NPU-read-only: magic (`"NDDC"`), ABI v1, `ring_size = 64`, `num_harts = 8`, `[dram_base, dram_limit)` (`0x80200000..0xffffffc0`), `host_flags` (`RUN`, `STOP`, `PARTITIONED`) |
| `+0x0040` | `64 B` | `struct npu_ddc_prod_line` | Monotonic `submit_head` (A53-written, NPU `CDISCARD.D.L1` before read) |
| `+0x0080` | `64 B` | `struct npu_ddc_claim_line` | Atomic `claim_tail`, `completed_count`, `mbq8_seq` |
| `+0x00c0` | `512 B` | `struct npu_ddc_hart_state[8]` | One 64 B cache line per hart: `state`, `jobs_done`, `jobs_err`, `last_job_seq`, `fw_version`, trap CSRs (`mcause`/`mepc`/`mtval`) |
| `+0x02c0` | `4096 B` | `struct npu_ddc_job_desc[64]` | 64 × 64 B descriptors: `(in_phys, out_phys, n_samples, nco_phase_q31, nco_step_q31, decim_stage_mask, flags, dc_i, dc_q, job_seq, status, out_samples, end_phase_q31, worker_hart, error_code, cycles)` |

Two lock-free claiming modes are supported:
- **Per-hart partitioned mode (`NPU_DDC_CTRL_PARTITIONED`, default for non-coherent AN7581 DRAM):** Hart `h` owns ring slots `(seq & 7) == h`, requiring zero inter-hart L1 coherency in DRAM.
- **MPMC atomic CAS mode:** Harts dynamically claim jobs using RV32A `lr.w.aq`/`sc.w.rl` on uncached pool RAM (`0x3e870040`) or C11 atomic CAS on host simulations.

Completion can be polled via `job->status` (`NPU_DDC_JOB_DONE` / `NPU_DDC_JOB_ERROR`) or signaled via the AN7581 host mailbox `MBQ8` (`AN7581_NPU_MBQ8_CTRL(0..3)` at `+0x30c0b0..+0x30c0bc`) when `NPU_DDC_FLAG_NOTIFY_MBQ8` is set.

---

## 4. Pure-Integer Q15 DSP Kernel (`firmware/npu/ddc_q15.h`)

Both `firmware/npu/main.c` (RV32IMAC) and `services/common/src/npu_ddc.c` (A53/host CPU fallback) include `firmware/npu/ddc_q15.h`, guaranteeing **bit-for-bit identical output**:

1. **Input Unpacking:** Unpacks `MT7996_IQ_WORD` (`I` in `[29:16]`, `Q` in `[13:0]`, signed 14-bit two's complement where baseband `+f` maps to `LO + f`) or interleaved `CS16`, with optional DC subtraction (`NPU_DDC_FLAG_DC_SUB`) and optional `<< 1` Q15 scaling (`NPU_DDC_FLAG_MT7996_SHIFT1`).
2. **Quarter-Wave Q15 NCO Mixer:** Uses a `258`-entry (`516 B`) quarter-wave Q15 sine table with 15-bit branchless linear interpolation and symmetric zero-bias round-to-nearest `rshift15` + `int16` saturation:
   - Measured coherent SFDR: **`109.2 dB`**
   - Measured interpolated (non-power-of-two `N = 1536`) SFDR: **`110.3 dB`**
   - Max sin/cos table error: **`3.2 × 10⁻⁵` (`-89.9 dB`)**
3. **Cascaded Symmetric Q15 Half-Band FIRs:** Exact `round(h * 32768)` quantization of [`services/common/src/ddc_taps.h`](../services/common/src/ddc_taps.h) (`7`-tap `ddc_hb_first`, `15`-tap `ddc_hb_wide`, `47`-tap `ddc_hb_sharp`; center tap exact `16384 = 0.5`). Worst-case 47-tap accumulator L1 norm (`54652 × 32768 = 1.79 × 10⁹ < INT32_MAX`) never overflows 32-bit `int32_t`:
   - `/2` (`SHARP`): `< 0.001 dB` passband error vs float64, `~70.6 dB` alias rejection
   - `/4` (`WIDE -> SHARP`): `< 0.001 dB` passband error, `~63.9 dB` alias rejection
   - `/8` (`FIRST -> WIDE -> SHARP`): `< 0.001 dB` passband error, `~64.2 dB` alias rejection
   - `/16` (`EXTRA_FIRST -> FIRST -> WIDE -> SHARP`): `< 0.001 dB` passband error, `~66.3 dB` alias rejection

---

## 5. Building, Opt-In Activation & Verification

### Build the bare-metal RV32IMAC firmware

```bash
python3 firmware/npu/build.py
```

Outputs `firmware/npu/build/w1700k_npu_ddc.bin` (`4,808 B`, `< 16 KiB`), `w1700k_npu_ddc.elf`, and `npu_firmware.json`, automatically verifying soft-float ELF headers and zero RV32F/RV32D instructions across `.text`.

### Run the full verification suite

```bash
python3 -m unittest -v tests/test_npu_ddc.py
```

This runs:
- Real RV32IMAC firmware compilation and zero-FP opcode audit (`firmware/npu/build.py`),
- GCC `-Os -Wall -Wextra -Werror -Wstack-usage=16384`, GCC `-O3 -Wall -Wextra -Werror`, and fatal ASAN+UBSAN (`-fsanitize=address,undefined -fno-sanitize-recover=all`) runs of [`tests/npu_ddc_check.c`](../tests/npu_ddc_check.c) (including 8-thread concurrent MPMC-CAS and partitioned ring stress tests),
- Default DTS `&npu { status = "disabled"; }`, `tools/check_hw_names.py`, and `tools/pkg_manager.py validate` safety checks.

### Opt-In Hardware Activation (C11 Bridge API)

By default, `npu_ddc_init(&ctx, NULL)` selects `NPU_DDC_BACKEND_CPU_Q15` with zero MMIO access. To opt into hardware NPU execution on an AN7581 unit whose reserved `0x84000000` DRAM region holds `w1700k_npu_ddc.bin`:

1. Set `W1700K_NPU_ENABLE=1` (or `cfg.allow_hw = 1`).
2. Pulse `AN7581_SCU_RST_CTRL2` bit 9 (`AN7581_SCU_RST2_NPU`) before restarting parked cores (`include/hw/an7581/scu.h`).
3. Copy `w1700k_npu_ddc.bin` into uncached DRAM at `AN7581_RSV_NPU_BIN_BASE` (`0x84000000`).
4. Call `npu_ddc_hw_boot(&ctx, AN7581_RSV_NPU_BIN_BASE, fw_bytes, ctx.ring_phys, 0)` (which writes only documented safe `+0x306000` / `+0x30c168` registers).
5. Submit and drain burst jobs with `npu_ddc_submit()`, `npu_ddc_poll()`, or `npu_ddc_exec_batch()`.
