# W1700K SDR Capabilities & Limitations

Authoritative, evidence-backed reference of what the W1700K (MT7996 + AN7581) SDR platform can and cannot do today across RF front ends, multi-chain coherence, gain/AGC control, switched-chain operation, IQ streaming, clocking/synchronization, calibration, and optional full-duplex TX. Every claim is tagged by verification status and tied to its source in this repository.

> **Board note:** The W1700K and Zyxel XR1710G share the same AN7581 SoC and MT7996 + MT7976GN/MT7977BN/MT7977AN radio chipset. Where hardware differs (e.g., W1700K-only AG3352Q GNSS and EFR32MG21, or subtle LO lock-edge variance across individual silicon samples), the distinction is called out explicitly.

## Verification Status Legend

| Badge | Meaning |
| --- | --- |
| **`[Verified on live hardware]`** | Directly measured or observed on physical W1700K / XR1710G hardware in bench tests, soak runs, or live RF captures. |
| **`[Supported in firmware/driver — unmeasured on RF bench]`** | Register path, firmware op, or driver mechanism exists (or is exposed via raw CTL MMIO), but its RF performance has not been characterized on a bench. |
| **`[Hardware/driver limitation]`** | Confirmed silicon, PCB, DMA, firmware, or control-plane constraint. |
| **`[Not tested / Unknown]`** | Not yet exercised or characterized on live hardware. |

---

## Executive Quick-Answer Matrix

| Question | Short Answer | Status |
| --- | --- | --- |
| **1a. Has chain 0/1 coherence been verified with an external cabled RF splitter?** | **No.** Sample-aligned 2-channel coherence has been verified across 2.4 / 5 / 6 GHz on two live units using a stationary over-the-air (OTA) TX and shared ambient noise (`tools/two_channel.py`, PR #38), plus live passive radar and ESB dual-RX AoA. **No cabled RF splitter benchmark into both u.FL connectors has been run.** | OTA & ambient: **`[Verified on live hardware]`**<br>Cabled splitter: **`[Not tested / Unknown]`** |
| **1b. How stable is inter-chain phase/amplitude over minutes–hours and temperature?** | **Unmeasured beyond one afternoon.** Gain holds within a few tenths of a dB across restarts; within a locked LO state (or under `RF_HOLD`), inter-chain phase holds within `1°–6°`. Every full PLL relock (`RF_TUNE`/reload) randomly flips chain 1 by `180°` (~50/50). Multi-hour drift and temperature stability are **unmeasured** (thermal compensation is disabled in `chanset.c`). | Short-term & 180° flip: **`[Verified on live hardware]`**<br>Multi-hour / temp drift: **`[Not tested / Unknown]`** |
| **2a. Can chains 0 and 1 run different fixed gains simultaneously?** | **Silicon: YES. Structured firmware/UAPI: NO (today).** `MT7996_PHY_RXGAIN(band, c)` is an independent per-chain MMIO register and is *not* blocked by `guard.h` raw `W32`, so asymmetric chain 0/1 gain is reachable today via raw CTL MMIO (or a ~10-line `rfctl.c` change). However, `RF_GAIN` (`rfctl.c:494-512`), `ctld.c:464-467`, `radio.c`, and host tools force all chains on a band to the same `(LNA, LPF)`. | Silicon / raw `W32`: **`[Supported in firmware/driver — unmeasured on RF bench]`**<br>`RF_GAIN` / `ctld`: **`[Hardware/driver limitation]`** |
| **2b. Does inter-chain phase move with LNA/LPF gain index?** | **Yes (observed qualitatively); no calibration table exists.** Independent AGC steps shift inter-chain amplitude ratio and phase (the reason `--channels 2` pins fixed `(LNA 2, LPF 5)` and `w1700k-radard` resets Doppler history on gain-ladder changes). Exact `Δφ(LNA, LPF)` in degrees is **unmeasured**. | Phase shifts with gain: **`[Verified on live hardware]`**<br>`Δφ(LNA, LPF)` table: **`[Not tested / Unknown]`** |
| **2c. With AGC off (fixed gain), are there zero runs, DMA gaps, drops, or clipping?** | **No AGC-off zero-run bug exists.** Fixed gain is the production default of all on-unit services and passes 30/30 mode sweeps with 0 lost slices. Observed gaps/zeros come only from mid-stream RF commands (~1–1.5 ms), pool overrun (`ST_OVERRUN`), host NIC/C-state drops (zero-filled by `sdr-recv`), or invalid datapath configs. Under fixed gain, strong blockers hard-clip the 14-bit ADC at `±8192`. | Zero-run absence & clipping: **`[Verified on live hardware]`** |
| **3. Can ICAP/DMA slot 0 stay fixed on chain 0 while slot 1 switches across chains 1–4?** | **Bands 0 & 1 (2.4 / 5 GHz), and Band 2 at BW20–160: NO.** `ICAP0` captures active streams 0–1 only; `DFE_CAP_LANE` is a silicon no-op on the 2-sample datapath; `ICAP1` (streams 2–3) is 16 KiB snapshot-only; non-contiguous RX masks (`0x5`, `0x9`) are untested/unsupported. **Band 2 (6 GHz) at BW320 ONLY: Partially possible in silicon via `DFE_CAP_LANE`**, via a single MMIO write without PLL relock — **but untested**, outputs `640 Msps / 2.56 GB/s` (2× the streaming ceiling, forcing burst capture or unfiltered decimation), aliases 160–320 MHz without narrow analog filtering, has uncharacterized passbands on chains 2–4 (paths 2–3 show ~2× amplitude and DC offsets), and path 4 (`J19`) wrote zeros under RX mask `0xf` (mask `0x1f` untested). | Bands 0/1 & BW≤160: **`[Hardware/driver limitation]`**<br>Band 2 BW320 mux: **`[Supported in firmware/driver — unmeasured on RF bench]`** |

---

## 1. Antenna Ports, RF Front Ends & Inter-Chain Coherence

### 1.1 Physical Antenna Ports, A-Dies, FEMs & Shared LO Architecture

The MT7996 baseband (`0x7996`) drives three external RF A-dies (`include/hw/adie/adie.h:8-18`, `include/hw/mt7996/phy.h:40-53`, `docs/boards/xr1710g.md:62,175-178`). Each band's normal RX chains share a **single active RX frequency synthesizer (LO)** on its A-die (`include/hw/adie/sx.h:8-17`, `include/hw/adie/mt7976.h:11-17`, `include/hw/adie/mt7977.h:14-16`).

| Band | A-Die Silicon | Active RX Chains | Shared RX LO | PCB u.FL Connectors | External Front End (FEM / Filter) | Status |
| --- | --- | --- | --- | --- | --- | --- |
| **Band 0 (2.4 GHz)** | Die 0 `MT7976GN` (`0x79768a20`) | 4 normal (`WF0..WF3`) | Shared `SX0` (`k=0`) | `CONA1`–`CONA4` (rear edge, diplexed with Band 1) | External 2.4/5 GHz diplexer + eLNA/FEM (`EEPROM 0x196`) | **`[Verified on live hardware]`** |
| **Band 0 Monitor (DFS/SM)** | Die 0 `MT7976GN` `WF4` (`k=4`) | 1 monitor (`WF4`) | **Separate** `TTG PLL` (**incoherent** with `WF0..WF3`) | `CONG5` | Band-switched 2.4/5 GHz via board GPIO 4 (`1 = 5 GHz`, `mt7976.h:489-490`). RDD pulse detector only; IQ capture negative. | **`[Verified on live hardware]`** |
| **Band 1 (5 GHz)** | Die 1 `MT7977BN` (`0x79778a10`) | 4 (`WF0..WF3`) | Shared `SX` (`k=4`) | `CONA1`–`CONA4` (diplexed with Band 0; `CONA1` verified shared by B0C0 & B1C0, `adie.h:17`) | External 5 GHz FEM/diplexer: strong `4.8–5.8 GHz`, **gone by `6.0 GHz`** (`mt7977.h:27-29`). | **`[Verified on live hardware]`** |
| **Band 2 (6 GHz)** | Die 2 `MT7977AN` (`0x79778a10`) | **5** (`WF0..WF3` + RX-only `WF4`) | Shared `SX` (`k=4`) | `J15`–`J18` (`WF0..WF3`, side edge) + `J19` (`WF4`, dedicated LNA) | External 6 GHz FEM: strong `≥5.9 GHz`, **`25–45 dB` attenuated across `4.8–5.9 GHz`** (`mt7977.h:27-30`). | **`[Verified on live hardware]`** |

**Other onboard radios (independent of MT7996 SDR):**
- **EFR32MG21** (BLE / Zigbee / 802.15.4, W1700K only — absent on XR1710G): dedicated printed PCB antenna (`include/hw/an7581/w1700k_board.h:66-68`).
- **AG3352Q** (GNSS L1, W1700K only — absent on XR1710G): dedicated GNSS L1 RF front end (`docs/ag3352.md`).

### 1.2 Inter-Chain Coherence: What Has & Has Not Been Verified

Evidence comes from upstream PR #38 (`git show 1efa136:host/w1700k/README.md`), `tools/two_channel.py`, `include/hw/mt7996/probe_page.h:458-503`, `firmware/radio/rfctl.c:415-488`, `services/radar/`, and `services/esb/` (`services/common/src/aoa.c`).

- **Sample alignment (`[Verified on live hardware]`):** Chains 0 and 1 captured on `ICAP0` are **0 whole samples apart** across all three bands (2.4, 5, and 6 GHz). Residual inter-channel difference consists of a fixed gain delta, a few nanoseconds of analog group-delay skew, and a static phase offset.
- **How coherence was tested (`[Verified on live hardware]`):**
  1. **Stationary over-the-air (OTA) transmitter** measured simultaneously on chains 0 and 1 across 2.4, 5, and 6 GHz on two separate units (because the TX did not move, phase/amplitude variations reflected the receiver unit).
  2. **Correlated ambient noise floor** (`tools/two_channel.py:178-271`, `Noise` class) measured on two units at fixed `(LNA 2, LPF 5)` (inter-channel floor correlation `0.4–0.7` on 2.4 GHz, `0.02–0.4` on 5/6 GHz).
  3. **Live multi-chain applications:** Passive bistatic radar (`services/radar/`, coherent reference + surveillance cross-ambiguity) and ESB dual-RX Maximal Ratio Combining / phase-difference AoA (`services/esb/`, `services/common/src/aoa.c`).
- **External cabled RF splitter into both u.FL antenna ports (`[Not tested / Unknown]`):**
  - `tools/two_channel.py:18-19` and PR #38 describe the exact cabled-splitter calibration procedure (*"from one source split by cable into both connectors it is the unit's own"*), **but no cabled-splitter phase/amplitude benchmark results exist in the codebase or logs.**
  - Similarly, on-die loopback (`ADIE_CHAIN_EN_LOOP`) was used only for single-chain TX-to-RX verification (`docs/tx-sdr.md`), not for inter-chain phase characterization.

### 1.3 The 180° Relock Phase Ambiguity & Phase-Preserving Retunes

- **180° LO divider state flip (`[Verified on live hardware]`):** Every full PLL relock (`RF_TUNE`, firmware reload, or power cycle) leaves chain 1 relative to chain 0 in one of **two phase states exactly 180° apart at random** (~50/50 across 10–30 retunes on Unit 1 across all three bands). Within a given state, phase repeats to within a few degrees.
- **Root cause (`[Verified on live hardware]`):** The ambiguity lives inside **each chain's local LO divider/buffer**, not only in the shared synthesizer (`probe_page.h:473-480`).
- **Phase-preserving small retune — `RF_HOLD` (`[Verified on live hardware]`):**
  - Implementation: `firmware/radio/rfctl.c:415-462` (`MT7996_PROBE_CTL_RF_HOLD`) writes `ADIE_SX_INT`/`ADIE_SX_FRAC` without toggling PLL lock or chain enables.
  - Verified reach: **`±12 MHz` on 2.4 GHz**, **`±16 MHz` on 5/6 GHz** (must not cross the `5926 MHz` `5/8` ↔ `3/4` VCO divider boundary).
  - Verified phase stability (2 units, 14 moves across full reach and back): inter-chain phase remained within **`1°` (5960 MHz)**, **`2°` (2390 MHz)**, and **`6°` (5250 / 5530 MHz)** with **zero 180° flips**.
  - Verified settling time: `<5 ms` up to `±8 MHz`, `~20 ms` at `12 MHz`, `~30 ms` at `16 MHz`.
- **Resolving the 180° flip — `RF_REPHASE` & `two_channel.py align` (`[Verified on live hardware]`):**
  - `MT7996_PROBE_CTL_RF_REPHASE` (`rfctl.c:476-488`) pulses chain 1's `ADIE_CHAIN_OVR`/`ADIE_CHAIN_EN` low for `1 ms` and restores it, re-rolling its 180° divider state (~50% flip probability on Unit 1 all bands and Unit 2 2.4 GHz; ~20% / 3-of-16 on Unit 2 5/6 GHz).
  - `tools/two_channel.py align` compares quiet-floor inter-channel correlation sign against a saved reference and calls `RF_REPHASE` until restored: verified **16/16** at `2442/2391 MHz`, **50/50** at `5220 MHz`, and **14/14** across `5.3–7.1 GHz` on two units. **Limitation:** Fails when the channel is dominated by strong external AP traffic (e.g., saturated `5180 MHz`), because ambient signal overrides the unit's internal correlated noise floor.

### 1.4 Long-Term & Thermal Coherence Stability

- **Short-term gain stability (`[Verified on live hardware]`):** Inter-channel gain ratio holds to **a few tenths of a dB** across stream restarts, sample-rate changes, and band switches (PR #38).
- **Multi-hour / multi-day phase drift (`[Not tested / Unknown]`):** PR #38 explicitly notes that noise-reference validity *"has not been measured beyond an afternoon."* No continuous multi-hour phase-drift log exists.
- **Phase & gain vs. temperature (`[Not tested / Unknown]`):** Never measured on an RF bench. Note that `firmware/radio/chanset.c:327-329` hardcodes `c->temp = 0` (normal temperature bin), **omitting MediaTek's thermal-compensation register updates** across temperature excursions.

---

## 2. Per-Chain Gain, AGC & Fixed-Gain Stream Integrity

### 2.1 Simultaneous Asymmetric Fixed Gains (Chain 0 ≠ Chain 1)

| Layer | Capability | Details & Citation | Status |
| --- | --- | --- | --- |
| **MT7996 PHY Silicon** | **Independent per-chain gain** | `MT7996_PHY_RXGAIN(band, c)` (`0x830000c4 + (band << 20) + (c << 16)`, `include/hw/mt7996/phy.h:117-175`) is a separate 32-bit MMIO register for every chain (`c = 0..3` on Bands 0/1; `0..4` on Band 2). Writing `MT7996_PHY_RXGAIN_FORCE_AB(lna, lpf)` forces LNA (`0..4`) and LPF (`0..9`) on that single chain mid-stream with no A-die SPI traffic. Already used independently on Band 0 chain 4 (`firmware/radio/chanset.c:1329`, `firmware/radio/rdd_mon.c:164`). | **`[Supported in firmware/driver — unmeasured on RF bench]`** |
| **Raw CTL MMIO (`OP_W32`)** | **Reachable today on locked WM** | `firmware/stream/guard.h:26-45` denies raw `W32` only to eFuse, CONN semaphores, `ARB_SCR`, and `CAP_ROUTE` grants. **`MT7996_PHY_RXGAIN(band, c)` is NOT denied**, so a host or on-unit client can write distinct `(LNA, LPF)` values to chain 0 and chain 1 today via `MT7996_PROBE_CTL_OP_W32`. | **`[Supported in firmware/driver — unmeasured on RF bench]`** |
| **Structured Firmware `RF_GAIN` & Services** | **Band-wide only (identical across chains)** | `MT7996_PROBE_CTL_RF_GAIN` (`firmware/radio/rfctl.c:494-512`) accepts only `(band, lna, lpf)` and loops `for (c = 0; c < chains[band]; c++)` writing the same word to every chain. `services/hub/src/ctld.c:464-467` explicitly rejects a per-chain argument (`"per-chain gain is not supported by hardware RF_GAIN (omit chain)"`). `services/common/src/radio.c:305`, `host/w1700k/rf.py:416`, and SoapySDR expose band-wide gain only. | **`[Hardware/driver limitation]`** *(trivial ~10-line firmware extension)* |
| **RF Bench Behavior under Asymmetric Gain** | **Crosstalk / isolation / phase** | Running chain 0 at low gain (e.g., strong direct reference) and chain 1 at high gain (e.g., weak surveillance path) has **not** been measured for on-die LO/substrate leakage, inter-chain isolation, or phase shift. | **`[Not tested / Unknown]`** |

**Measured Gain Step Architecture (`include/hw/mt7996/phy.h:117-166`):** **`[Verified on live hardware]`**
- **LNA (`0..4`):** 5 states, `~5.6–6.8 dB/step`, **`~24.3 dB` total span** (`0` = min / bypass, `4` = max).
- **LPF / VGA (`0..9`):** 10 states, **`~2 dB/step`** across `1..9`, **`~16 dB` total span** (index `0` is non-linear; `9` = max).
- **Combined fixed-gain range:** `~40 dB` total dynamic gain adjustment, applied cleanly mid-stream without stopping DMA.

### 2.2 Inter-Chain Phase vs. Gain Index

- **Qualitative phase step (`[Verified on live hardware]`):**
  - `host/w1700k/controller.py:877-879` and PR #38 confirm that under hardware AGC, *"each chain's gain steps by itself, and with it the ratio and the phase between the channels."* Consequently, `w1700k start --channels 2` automatically forces both chains to fixed `(LNA 2, LPF 5)` (AGC off).
  - `include/hw/mt7996/dfe.h:259-260` notes capture-to-capture amplitude-ratio and inter-path phase switching under hardware AGC.
  - `services/radar/src/main.c:1853-1877` explicitly flushes coherent Doppler/CSI history whenever its software gain ladder changes LNA/LPF rung (`"reset Doppler on LNA phase change"`).
- **Quantitative `Δφ(LNA, LPF)` characterization (`[Not tested / Unknown]`):**
  - No measured lookup table of inter-chain phase shift versus LNA (`0..4`) or LPF (`0..9`) index exists — neither for symmetric steps (both chains moving together) nor for asymmetric steps (`chain 0 ≠ chain 1`).

### 2.3 AGC-Off (Fixed Gain) Stream Integrity: Zero Runs, Gaps, Drops & Clipping

- **No AGC-off zero-run or DMA-gap bug (`[Verified on live hardware]`):**
  - Fixed gain (`MT7996_PHY_RXGAIN_FORCE_AB`, AGC disabled) is the **default production operating mode** for `w1700k-sniffd`, `w1700k-esbd`, `w1700k-elrsd`, `w1700k-radard`, `w1700k-droneidd`, `w1700k start --channels 2`, and `tools/rfbench/bench.py`.
  - `tools/unit_sweep.py` passes **30/30 modes with 0 lost slices** (`docs/boards/xr1710g.md:232-235`); a **9 h 23 min** continuous soak at `320 Msps` had `0.00003%` loss attributable solely to the host USB NIC (`docs/host-tools.md:125`).
- **Actual causes of zero-runs, gaps, or dropped samples (`[Verified on live hardware]`):**
  1. **Mid-stream RF commands:** `RF_TUNE` (`~1.5 ms` A-die SPI) and `RF_REPHASE` (`1 ms` chain power cycle) produce transient invalid samples bounded by `CTL_CHUNK0..CTL_CHUNK1` in the probe page (`include/hw/mt7996/probe_page.h:375-376`, `host/w1700k/rf.py:9-10`). `RF_HOLD` settles in `<5–30 ms` depending on step size.
  2. **ICAP0 pool overrun (`ST_OVERRUN = 3`):** If WFDMA/producer falls within `SAFETY = 128 KiB` of the 1 MiB ICAP0 circular pool lap (`819 µs` at `320 Msps`), `firmware/stream/producer.c:155-159` cleanly halts the stream rather than emitting torn data.
  3. **Host NIC / CPU C-state packet drops:** `sdr-recv` zero-fills missing slices (`docs/host-tools.md:153`); SoapySDR returns `SOAPY_SDR_OVERFLOW` (`docs/host-tools.md:169`). Eliminated on Linux hosts by holding `/dev/cpu_dma_latency` and pinning NIC IRQs (`docs/boards/xr1710g.md:236-247`).
  4. **Misconfigured datapath / expected zero lanes:** Single-chain RX mask writes Path 1 as all zeros (`iq_format.h:58`); Band 1 at `BW320` outputs all zeros (`git show 17a8802`); `D6_MONITOR` (`0x60024000`) writes all zeros (`dfe.h:229-231`); invalid `DFE_CAP_MUX_SEL0` writes `0x00442233` (`dfe.h:69-74`); `DFE_CAP_MODE_ZERO` (bit 28) forces all zeros (`dfe.h:51`).
- **ADC clipping & saturation with AGC off (`[Verified on live hardware]`):**
  - Raw IQ words are **14-bit signed two's complement** (`[-8192, +8191]`, `include/hw/mt7996/iq_format.h:27-37`). Without hardware AGC, strong in-band blockers hard-clip at `±8192`, creating broadband IMD3 and elevating the noise floor.
  - On-unit services mitigate this with **software anti-hunt forced-gain ladders**: `w1700k-esbd` runs a 10 Hz LPF-first ladder (`{4,9}→{4,7}→{4,5}→{3,7}→...→{0,0}`, clip threshold `7800`, `services/esb/src/main.c:45-115`), `w1700k-sniffd` clips at `7000`, and `w1700k-radard` adjusts at 1 Hz and resets coherent state on step transitions.
  - **Pre-filter tap quirk (`DFE SEL 0x05`):** At `BW160/320 Msps`, tapping `SEL 0x05` clips early at **`±4094` (13-bit)** with irregular passband ripple (`dfe.h:272-274`).
  - **Host `flatten` FIR saturation:** `w1700k-stream` boosts band-edge roll-off (up to `+22.9 dB` at `155 MHz`); near-full-scale tones can saturate `int16` (`±32767`), counted in `saturated` (`host/stream/include/w1700k_stream.h:92`).

---

## 3. Multi-Element & Switched-Chain Operation (Chains 0–4)

Can **ICAP/DMA slot 0 stay fixed on chain 0** while **slot 1 switches across chains 1–4** (e.g., for narrowband time-multiplexed DF)? The answer splits sharply between the **2-sample datapath** (Bands 0/1 and Band 2 `BW20–160`) and the **4-sample wide datapath** (Band 2 `BW320` only).

### 3.1 Summary by Band & Engine

| Band / Mode | Can Slot 0 = Chain 0 + Slot 1 = Switched Chains 1–4? | Governing Constraint | Status |
| --- | --- | --- | --- |
| **Band 0 (2.4 GHz), all BWs** | **NO** | `ICAP0` captures active streams 0–1 only; `DFE_CAP_LANE` is a silicon no-op (`dfe.h:145-147`). `ICAP1` (streams 2–3) is **16 KiB snapshot-only** (no UMAC pool DMA). `WF4` (`CONG5`) has a separate incoherent `TTG PLL` and outputs all zeros to `ICAP0`. | **`[Hardware/driver limitation]`** |
| **Band 1 (5 GHz), all BWs** | **NO** | Same 2-sample datapath constraint (`DFE_CAP_LANE` no-op; `BW320` on Band 1 writes all zeros, commit `17a8802`). Only 4 chains (`WF0..WF3`, no chain 4). | **`[Hardware/driver limitation]`** |
| **Band 2 (6 GHz), BW20–BW160** | **NO** | Uses the 2-sample datapath; `DFE_CAP_LANE` has no effect. | **`[Hardware/driver limitation]`** |
| **Band 2 (6 GHz), BW320 (`u4BW = 5`)** | **Silicon mux YES (chains 0–3, possibly 4) — UNTESTED, burst/aliased only** | `MT7996_DFE_CAP_LANE(2)` (`0x832ad468`) freely maps any path `0..7` into beat low half and high half via a single `W32`, **but** subject to 4 major constraints below. | **`[Supported in firmware/driver — unmeasured on RF bench]`** |

### 3.2 Exact Hardware/Firmware Mux Constraints (2-Sample Datapath)

1. **Only `ICAP0` can stream continuously (`include/hw/mt7996/cap_route.h:19-20`, `icap.h:17-21`):**
   - `ICAP0` is the sole capture engine routed to the 1 MiB UMAC pool (`0xe0400000`) for continuous WFDMA streaming. It captures active streams 0 and 1 (chains 0 and 1 under full 4-chain RX mask `0xf`).
   - `ICAP1` carries streams 2–3 on Band 0 (`icap.h:19`, `iq_format.h:226-227`), **but is wired only to the 16 KiB SYSRAM capture window** (`0x00464000`, 1024 beats = `2 × 2048` samples: `51.2 µs @ 40 Msps`, `25.6 µs @ 80 Msps`, `6.4 µs @ 320 Msps`). Note that `cap_route.h:169-170` confirms `ICAP0` (pool) and `ICAP1` (window) can run simultaneously for **short 4-chain snapshots**, though this is not integrated into streaming firmware.
2. **`DFE_CAP_LANE` & `DFE_CAP_LANE2` do not work on the 2-sample datapath (`include/hw/mt7996/dfe.h:145-147,184-187`):**
   - `DFE_CAP_LANE(b)` (`0x830ad468 + b<<20`) *"acts only on the wide (4 samples per 160 MHz clock per path) datapath of band 2 on a 320 MHz channel; no effect at all on band 0 BW20, even after toggling every enable."*
   - `DFE_CAP_LANE2` (`+0x46c`) has **no effect on any band**.
3. **Non-contiguous RX chain masks (`{0,2}` = `0x5`, `{0,3}` = `0x9`) (`[Not tested / Unknown]` / `[Hardware/driver limitation]`):**
   - Single-chain vendor masks (`1, 2, 4, 8`) were observed to collapse the lone enabled chain into stream 0 (`dfe.h:246-249`, `phy.h:59-60`), and `phy_cal.h:985` records that `UNI_CHSW_TAG_RX_PATH` updates MAC words only (`RMAC_SMPS_CTRL`, MIB, TMAC/RATE, BF).
   - Arbitrary non-contiguous 2-bit masks (`0x5`, `0x9`) have **never been tested** to see whether the DFE packs chain 2 or 3 into stream 1, and our firmware (`firmware/radio/chanset.c:332,1212-1218`) hardcodes contiguous `nss_rx = 4` (requiring a full channel reconfigure if changed, which would also risk perturbing phase).
4. **Band 0 Chain 4 (`WF4` / `CONG5`) is unusable for coherent IQ (`[Hardware/driver limitation]`):**
   - Uses an independent `TTG PLL` (not phase-coherent with `WF0..WF3`).
   - IQ capture via `D6_MONITOR` (`0x60024000`) writes all zeros; setting RX mask `0x10` crashes the WM (`dfe.h:228-235`, `phy.h:51-53,61-62`). Usable only for hardware RDD radar pulse descriptors (`firmware/radio/rdd_mon.c`).

### 3.3 Band 2 BW320 Wide-Datapath Lane Switching (`DFE_CAP_LANE`) — Capabilities & Caveats

On **Band 2 at `BW320` (`u4BW = 5`)**, `MT7996_DFE_CAP_LANE(2)` (`0x832ad468`, `dfe.h:144-175`) selects any 64-bit lane (2 samples) into the 128-bit beat's low half (`[4:0]`) and high half (`[12:8]`):
- Bits `[2:0]` = path `0..7`; bit `3` = `0` (even pair `t, t+2`) or `1` (odd pair `t+1, t+3`).
- Setting `low = 0x00` (Path 0 even) and `high = 0x01 / 0x02 / 0x03 / 0x04` (Path `p` even) keeps slot 0 fixed on chain 0 while switching slot 1 across chains `1..4`.
- **Switching speed & phase perturbation (`[Supported in firmware/driver — unmeasured on RF bench]`):** Writing `0x832ad468` is a **single 32-bit CTL MMIO write** (not denied by `guard.h`; latency is microseconds via the CTL mailbox). Because it touches neither the synthesizer (`SX`) nor `ADIE_CHAIN_EN`, it should **not** trigger a 180° LO relock — **however, actual phase repeatability and transient sample count across `DFE_CAP_LANE` writes are untested on live hardware.**

**Four major limitations of Band 2 BW320 switched-chain operation:**
1. **Exceeds continuous streaming ceiling (`[Hardware/driver limitation]`):** Keeping both beat halves (`ICAPCR10 = 0`, no packer) produces **`2 × 320 Msps = 640 Msps` aggregate (`2.56 GB/s` raw)** (`iq_format.h:229-231`), which is **2× the `1.28 GB/s` continuous WFDMA/PCIe streaming limit**. Continuous operation is impossible without either:
   - Short burst/snapshot captures (1 MiB pool = **`410 µs`** at `2.56 GB/s`; 16 KiB window = **`6.4 µs`**), or
   - Unfiltered `DFE_CAP_MUX_RATE0` decimation (aliases out-of-band energy).
2. **Unfiltered 640→320 Msps aliasing & band coverage (`[Verified on live hardware]`):** Taking only the even lane (`t, t+2`) decimates 640→320 Msps with **no digital anti-alias filter**, folding energy `160–320 MHz` away at **`-2 to -32 dB`** (`docs/architecture.md:85-87`, commit `17a8802`). Narrowing Band 2's analog `RF_FILTER` to `20 MHz` or `40 MHz` restores a clean narrowband passband before the ADC, **but** Band 2's external 6 GHz FEM attenuates `4.8–5.9 GHz` by **`25–45 dB`** (`mt7977.h:28-29`), and Band 2 cannot tune 2.4 GHz (`4.7–7.6 GHz` LO only).
3. **Paths 2 & 3 measured amplitude/offset anomalies & uncharacterized passband (`[Verified on live hardware]` / `[Not tested / Unknown]`):**
   - `dfe.h:162-165` records that under RX mask `0xf`, **paths 2 and 3 carry ~`2×` path 0's amplitude, each with its own constant DC offset**.
   - Clean passband width, spurious-free dynamic range, and any "~40 MHz clean bandwidth" claim on chains 2–4 have **NOT been measured on an RF bench**.
4. **Chain 4 (`J19`) capture unverified (`[Not tested / Unknown]`):**
   - Band 2 `WF4` (`J19`) is physically present with its own LNA (`boards/xr1710g.md:177-178`), shares Band 2's `SX`, is initialized by `chanset.c` (`wf_last = 4`), and is DCOC-calibrated (`dcoc.c`, `MT7996_PHY_BAND_RX_CHAINS(2) == 5`).
   - However, under RX mask `0xf`, `dfe.h:164-165` observed **path 4 outputting all zeros** in `DFE_CAP_LANE`. Enabling 5-chain RX mask `0x1f` to feed path 4 into `DFE_CAP_LANE` has **not been verified on live hardware**.

---

## 4. Full SDR Capabilities & Limitations Inventory

### 4.1 Frequency Bands & LO Tuning Ranges

Measured on physical W1700K and XR1710G hardware (`include/hw/adie/mt7976.h:21-29,218-220`, `include/hw/adie/mt7977.h:14-30`, `include/hw/adie/sx.h:8-17`, `docs/boards/xr1710g.md:221-224`).

| Band | A-Die | PFD / Ratio | Measured Lock Range (W1700K / XR1710G) | Freq Step | Usable RF Front-End Window | Status |
| --- | --- | --- | --- | --- | --- | --- |
| **Band 0** | `MT7976GN` | `80 MHz`, `5/16` (high core) | `2080.70–2748.05 MHz` / `2070.0–2734.6 MHz` | **`2.98 Hz`** (2 FRAC LSBs; bit 0 ignored) | `~2.08–2.74 GHz` (2.4 GHz FEM) | **`[Verified on live hardware]`** |
| **Band 1** | `MT7977BN` | `160 MHz`, `5/8` (`<5926 MHz`) / `3/4` (`≥5926 MHz`) | `4646.56–7509.05 MHz` / `4672.5–7561.3 MHz` | **`11.92 Hz`** (`<5926`) / **`14.31 Hz`** (`≥5926`) | **`4.8–5.8 GHz` strong**; gone by `6.0 GHz` (5 GHz FEM) | **`[Verified on live hardware]`** |
| **Band 2** | `MT7977AN` | `160 MHz`, `5/8` (`<5926 MHz`) / `3/4` (`≥5926 MHz`) | `4707.15–7576.22 MHz` / `4700.5–7585.9 MHz`* | **`11.92 Hz`** (`<5926`) / **`14.31 Hz`** (`≥5926`) | **`≥5.9 GHz` strong**; `25–45 dB` down `4.8–5.9 GHz` (6 GHz FEM) | **`[Verified on live hardware]`** |

*\*XR1710G Band 2 lock above `7.41 GHz` confirmed via PLL lock flag only.*
- **Coverage gap (`[Hardware/driver limitation]`):** No tuning below `~2.07 GHz`, between `~2.75–4.65 GHz`, or above `~7.58 GHz` without external up/down-conversion.

### 4.2 Sample Rates, Instantaneous Bandwidth, Analog Filters & IQ Format

- **Native hardware sample rates (`[Verified on live hardware]`):**
  - **1-RX (all 3 bands):** `40`, `80`, `160`, `320 Msps` (`include/hw/mt7996/iq_format.h:186-225`).
  - **2-RX (all 3 bands, sample-aligned chains 0 & 1):** `2 × 40`, `2 × 80`, `2 × 160 Msps`.
  - **Band 2 wide-flat (`640/2`):** `320 Msps` (1-RX, every-other-sample of the 640 Msps path). Flat to `±155 MHz` (`<1 dB`), but signals `160–320 MHz` away fold in at `-2 to -32 dB` (`docs/architecture.md:85-87`, commit `17a8802`).
  - **Sub-40 Msps rates (`[Hardware/driver limitation]`):** No native hardware sample rate below `40 Msps`. Lower rates are produced by software decimation (`w1700k-stream --decimate 1..32`, on-unit `w1700k-ddcd` serving up to 4 VFOs at `1.25–20 Msps`, or optional NPU Q15 DDC).
- **Digital decimation roll-off (`[Verified on live hardware]`):**
  - Standard capture classes roll off past `~60%` of Nyquist (`include/hw/mt7996/dfe.h:262-268`): at `320 Msps`, attenuation is `-2.2 dB @ 100 MHz`, `-6.8 dB @ 120 MHz`, `-14.1 dB @ 140 MHz`, `-19.3 dB @ 150 MHz`, `-22.9 dB @ 155 MHz`.
  - `w1700k-stream` includes a 129-tap zero-phase FIR equalizer (`--flatten`) flattening response within **`0.15 dB` to `0.95×` Nyquist** (`docs/host-tools.md:88`).
- **MT7976 (2.4 GHz) Analog Baseband Filter (`RF_FILTER`, `include/hw/adie/mt7976.h:67-146`):** **`[Verified on live hardware]`**

| `RF_FILTER` Setting | Measured `-3 dB` Corner | 320 MHz ADC Nyquist Alias Rejection | Notes |
| --- | --- | --- | --- |
| `20 MHz` | `±11 MHz` | **`-76 to -78 dB`** | Cleanest narrowband rejection |
| `40 MHz` | `±27 MHz` | `~-60 dB` range | Good narrowband / DF setting |
| `80 MHz` | `±45 MHz` | Intermediate | Default Wi-Fi 80 MHz filter |
| `160 MHz` | `±68 MHz` | Intermediate | Widened via `ADIE_RCTRIM` |
| `320 MHz` (widened) | `~±100 MHz` | **`-18.4 to -19.7 dB`** | `ADIE_RCTRIM` clamped **`≥ 8`** to avoid filter self-oscillation at `±143–148 MHz` (`RCTRIM < 5`) |

- **IQ Word Format (`[Verified on live hardware]`, `include/hw/mt7996/iq_format.h:27-37`):**
  - 32-bit little-endian word per complex sample: **I in `[29:16]`**, **Q in `[13:0]`** (14-bit signed two's complement `[-8192, +8191]`), spare bits `[31:30]` and `[15:14]` always `0`.
  - Spectrum polarity: `I + jQ` at `+f` corresponds to `RF = LO + f` (non-inverted).

### 4.3 Streaming vs. Burst/ICAP Capture, DMA & Network Throughput Limits

| Subsystem | Limit / Behavior | Citation | Status |
| --- | --- | --- | --- |
| **ICAP Hardware Writer** | 128-bit beat @ 160 MHz = `640 Msps` (`2.56 GB/s` peak) into **1 MiB UMAC pool** (`0xe0400000`, `ICAP0` only) or **16 KiB SYSRAM window** (`0x00464000`, `ICAP0/1/2`). | `icap.h:17-21`, `cap_route.h:19-20` | **`[Verified on live hardware]`** |
| **Continuous DMA Ceiling** | **`1.28 GB/s` raw** (`320 Msps` 1-RX or `2 × 160 Msps` 2-RX) over PCIe Gen3 x2 (MPS 128 B). **PCIe ASPM must stay disabled** (ASPM on drops DMA from `1.44 GB/s` to `0.32 GB/s`). 2nd PCIe function (`14c3:7991`, Gen2 x1) is unused. | `pcie.h:49-65`, `architecture.md:92-107` | **`[Verified on live hardware]`** |
| **AN7581 DRAM Ring** | **1 GiB** (`131,072 × 8 KiB` slices; 1536 WFDMA RX0 descriptors; `~0.82 s` cushion @ `1.28 GB/s`). Non-cache-coherent DMA (explicit cache invalidation). | `architecture.md:92-107`, `w1700k_sdr.h` | **`[Verified on live hardware]`** |
| **Snapshot / Burst Mode** | `w1700k-specd` uses locked-WM one-shot `ICAP0` SYSRAM window captures (`2048` path-0 samples/trigger, repeated up to `8192` samples without retune, `spec_capture.c:1-10`). | `services/spectrum/src/spec_capture.c:1-10` | **`[Verified on live hardware]`** |
| **Ethernet IQ Export Packing** | **10 GbE:** `half` 28-bit lossless @ `320 Msps` (97% line rate). **5 GbE:** `full` 28-bit lossless @ `160 Msps`; `split` 14-bit (radio+SoC) @ `320 Msps` (verified 9 h 23 min soak, `0.00003%` host-NIC loss). **2.5 GbE / 1 GbE:** arithmetic modes defined, **untested on live 2.5G/1G export links** (`docs/roadmap.md:210-212`); on-unit `w1700k-ddcd` streams 4 VFOs over 1 GbE. | `README.md:70-79`, `host-tools.md:125`, `roadmap.md:210-212` | 10G / 5G: **`[Verified on live hardware]`**<br>2.5G / 1G full export: **`[Not tested / Unknown]`** |
| **Single-Owner `/dev/w1700k-sdr`** | **Only one capture service may own `ICAP0` DMA at a time** (`w1700k-sniffd`, `w1700k-esbd`, `w1700k-elrsd`, `w1700k-radard`, `w1700k-droneidd`, `w1700k-specd`, `w1700k-ddcd`, `w1700k-sdr`). **Exceptions:** Band 1/2 HW-MAC monitor (`mac_mon`) and Band 0 `WF4` DFS pulse monitor (`rdd_mon`) run concurrently inside the WM producer without taking `ICAP0`; control/mesh/UI services (`hub`, `netd`, `meshd`, `gpsd`, `sigwatch`, `esb-video`) do not open the DMA ring. | `architecture.md:138`, `rdd_mon.c`, `docs/services.md` | **`[Hardware/driver limitation]`** |

---

## 5. Clocking, Timestamping & Multi-Unit Synchronization

| Capability | Details & Citations | Status |
| --- | --- | --- |
| **Shared Radio XTAL & Trim** | Single crystal drives all three A-die LOs (`80 MHz` PFD on MT7976; `160 MHz` doubled PFD on MT7977) and the ADC sample clock. Trimmed by 7-bit `ADIE_TOP_XTAL_TRIM0/1` (`0x654/0x658` on Die 2 TOP, loaded from EEPROM `0x1269 + 0x126f`, `include/hw/adie/adie.h:380-399`), scaling all LOs and sample rates proportionally. | Trim path: **`[Verified on live hardware]`**<br>PPM drift vs. temp/aging: **`[Not tested / Unknown]`** |
| **Sample-Clock Timestamps** | Each 8 KiB DMA slice carries a monotonic 64-bit sequence counter (`seq`) and `CLOCK_MONOTONIC` nanosecond host timestamp (`W1700K_SDR_STREAM_RX`, `include/uapi/w1700k_sdr.h:209`). Exact sample-index-to-UTC lock is bounded by OS scheduling jitter (`tens of µs` to `ms` without hardware PPS). | **`[Verified on live hardware]`** |
| **Onboard GNSS (`AG3352Q`)** | Present on W1700K only (absent on XR1710G). Connected on UART0 `/dev/ttyS2` at `921600` baud (actual `912,475 bps`, `-0.99%` error, `docs/ag3352.md`). On-unit sniffers step system UTC with a `0.25 s` deadband (`docs/services.md:35,173`); NMEA serial latency limits host clock sync to tens of milliseconds. | **`[Verified on live hardware]`** |
| **Hardware 1PPS Signal** | AG3352Q silicon & firmware output `<10 ns` (1σ) 1PPS on **`GPIO10` (Pin 18, Mode 4)** — already active at boot. **PCB Limitation:** On W1700K, Pin 18 is **NOT routed to the AN7581 SoC** (terminates under the front RF shield at unpopulated `GR651`/`GR660`, `docs/ag3352.md:192-243`). Wired 1PPS requires a physical bodge wire. | **`[Hardware/driver limitation]`** |
| **Mesh RF Timestamp Alignment (`rf_ts_us`)** | `services/mesh/src/federate.c:335-456` normalizes RTC-less peer `rf_ts_us` timestamps into the mesh leader's clock domain when skew exceeds `5 s` and tracks offset via EWMA (`delta_off / 8`) on matched packets (packet-level, sub-ms relative precision). | **`[Verified on live hardware]`** |
| **Multi-Unit Stock-HW IQ TDOA** | `services/mesh/src/tdoa.{h,c}` implements Ambient Common-Beacon `GCC-PHAT` IQ TDOA, estimating free-running inter-node ADC clock offsets from a shared stationary beacon without wired PPS. Verified in isolated 3-node ARM64 loopback synthetic tests (`0.19/0.35 ns` timing error, `0.06 m` position error, `OVERNIGHT_PROGRESS.md:101`). **Live multi-unit over-the-air field TDOA has NOT yet been bench-tested.** | Synthetic loopback: **`[Verified on live hardware]`**<br>Live multi-unit OTA TDOA: **`[Not tested / Unknown]`** |

---

## 6. Calibration Artifacts, Spurs, Noise Figure & Weak-Signal Findings

| Artifact / Parameter | Behavior & Citations | Status |
| --- | --- | --- |
| **DC Offset Calibration (DCOC)** | Run per band and per chain at `SETUP` (`firmware/radio/dcoc.c`, fine + per-step coarse DCOC). Lowers the DC spur cleanly; **not** re-run on mid-stream `RF_TUNE` (DC residual shifts slightly if retuning far). | **`[Verified on live hardware]`** |
| **RX IQ Imbalance (`RXIQC` / `FIQ`)** | **Uncalibrated in raw IQ stream.** MediaTek's TTG RX IQ calibration filter bank sits **downstream of the ICAP capture tap** (`docs/architecture.md:56-57`, `docs/roadmap.md:49-50`), so raw IQ carries native analog I/Q imbalance. Uncalibrated TX+RX loopback SSB image rejection ratio (IMRR) measured **`44.4–52.7 dB`** across bands (`docs/tx-sdr.md:50`). Services such as `sniffer` and `esb` apply conjugate-coherence mirror rejection in software (`docs/services.md:178`). | **`[Hardware/driver limitation]`** |
| **LO Leakage & RF Image Spurs** | - **MT7976 (2.4 GHz):** Known `3/16` VCO SSB image at `1.25–1.65 GHz`, measured **`44–52 dB` down** (`mt7976.h:25-29`).<br>- **MT7977 (5/6 GHz):** No VCO `/8`, `/4`, `/2`, or `3/8` image above **`-79 dB`** (`mt7977.h:20-21`).<br>- **320 MHz ADC Nyquist alias (MT7976):** `-76..-78 dB` (`20 MHz` filter) degrading to `-18.4..-19.7 dB` (`320 MHz` widened filter).<br>- **Filter self-oscillation (MT7976):** Widened `RCTRIM < 5` oscillates at `±143–148 MHz`; firmware enforces floor `RCTRIM ≥ 8` (`mt7976.h:122-146`). | **`[Verified on live hardware]`** |
| **Noise Figure & Absolute dBm Calibration** | **Not measured / not calibrated on an RF bench** (`docs/roadmap.md:165-167`, `docs/services.md:174`). Services such as `w1700k-sniffd` estimate dBm heuristically (`-95 dBm + SNR`) unless given a user-measured `--cal DB` offset. | **`[Not tested / Unknown]`** |
| **Weak-Signal & Near-Far Bottlenecks** | Documented in `ESB_WEAK_SIGNAL_RESEARCH.md`: under fixed gain on 2.4 GHz, strong nearby Wi-Fi/BLE/ESB transmitters drive the anti-hunt gain ladder down (protecting the 14-bit ADC from `±8192` clipping), which raises the effective noise floor for distant weak narrowband signals. Dual-RX MRC (`services/esb/`) and adaptive per-channel thresholding partially recover weak-signal margin. | **`[Verified on live hardware]`** |

---

## 7. Optional Full-Duplex TX (`--with-tx`), Thermal/Power & Hardware Hazards

### 7.1 Optional Full-Duplex TX (`docs/tx-sdr.md`)

- **Strict opt-in build (`[Verified on live hardware]`):** Disabled by default (`TX_ENABLE=0`). When built with `--with-tx`, defaults to `TX_MODE=loopback` (external PAs OFF, on-die `ADIE_CHAIN_EN_LOOP` loopback, guarded by `'LPBK'` in `firmware/stream/guard.h`).
- **Hard silicon TX rate & format ceiling (`[Hardware/driver limitation]`):**
  - DSP write rate to `BN +0xfc08` is fixed at `36.00 cycles @ 640 MHz` = **`17.78 Msps` max per band** (`±8.89 MHz` Nyquist, `~15–17 MHz` usable).
  - Effective amplitude resolution is **11-bit symmetric I/Q** (due to a hardwired `+1024` Q bias in the DSP register path).
  - On-chip DTCM buffer is `60 KiB`; continuous host TX streaming (`W1700K_SDR_STREAM_TX`) runs via WFDMA TX17 → MEM_DMA (`718–852 MB/s`). Simultaneous 3-band TX: `53.33 Msps` ceiling, **`48.0 Msps` verified**.
- **External over-the-air RF TX (`ePA ON`) (`[Not tested / Unknown]`):** **Not enabled and not characterized** (loopback ePA-OFF only).

### 7.2 Thermal & Power Envelope

- **Power supply (`[Verified on live hardware]`):** 12 V / 5 A DC (60 W adapter, `include/hw/an7581/w1700k_board.h:375-380`). Exact continuous watt draw during `320 Msps` streaming is **`[Not tested / Unknown]`**.
- **Thermal management (`[Verified on live hardware]`):** Cast heatsink + 4-wire PWM fan controlled via Nuvoton `NCT7511Y`/`NCT7512S` on I2C0 `0x2e` (`nct7802` driver; ~`25–27 °C` board idle at `~1950 RPM`). AN7581 CPU thermal zone idles at `~41 °C` (`<1 °C` rise under 4-core load; hot trip `95 °C`, critical `120 °C`, `docs/boards/xr1710g.md:64-73,173`). `w1700k-meshd` triggers automatic thermal failover above sustained `85 °C`.

### 7.3 Hardware & Bench Safety Hazard: Stock Firmware Reload TX Burst

- **`[Verified on live hardware]` (`include/hw/mt7996/phy.h:70-71`, `mt7976.h:32-35`, `mt7977.h:32-34`):** Loading stock MediaTek Wi-Fi firmware or triggering stock channel-switch calibration emits a **full-scale TX burst (`+1 dBFS` on a nearby receiver)**.
- Our receive-only SDR firmware and runtime RF register programs **never transmit** (MAC `TX_DIS` asserted, TX calibration omitted, `guard.h` blocks `ADIE_CHAIN_EN_TX_MASK` and FEM TX pins). **Always disconnect sensitive cabled lab instruments (or insert ≥30 dB attenuation) before running stock firmware reloads.**

---

## 8. Recommended Bench Verification Checklist

To close the remaining `[Not tested / Unknown]` and `[Supported in firmware/driver — unmeasured on RF bench]` items for passive radar, AoA/DF, or precision TDOA work:

1. **Cabled RF splitter coherence & drift test (Chains 0 & 1):** Feed one CW/chirp generator through a matched 2-way splitter into `CONA1`+`CONA2` (2.4/5 GHz) and `J15`+`J16` (6 GHz) at fixed `(LNA 2, LPF 5)` over **2–8 hours** while logging board/CPU temperature (`nct7802` + CPU thermal zone) to bound phase/amplitude drift vs. time and temperature.
2. **Per-`(LNA, LPF)` phase-shift calibration & asymmetric-gain test:** With the cabled splitter attached, step chain 0 and chain 1 both symmetrically and asymmetrically via raw `MT7996_PHY_RXGAIN(band, c)` `W32` (or a small `RF_GAIN_CHAIN` extension in `rfctl.c`) across all `5 × 10` `(LNA, LPF)` states to measure `Δφ(LNA, LPF)`, inter-chain isolation, and maximum usable gain delta before bleed-through.
3. **Band 2 `BW320` `DFE_CAP_LANE` switched-chain test (Chains 0 + 1..4):** Test live mid-capture `W32` updates to `0x832ad468` (Slot 0 = `0x00`, Slot 1 = `0x01..0x04`) with `RF_FILTER = 20/40 MHz` to measure: (a) switching settling time and phase repeatability without `RF_REPHASE`, (b) clean passband/spurious response on paths 2 and 3 (correcting their ~2× amplitude and DC offsets), and (c) whether 5-chain RX mask `0x1f` activates path 4 (`J19`).
4. **Absolute sensitivity / Noise Figure & live multi-unit OTA TDOA:** Measure MDS and Noise Figure per band with a calibrated signal generator (producing real `--cal DB` tables), and validate `services/mesh/src/tdoa.c` across ≥3 physical units over the air.
