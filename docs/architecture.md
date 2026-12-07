# Architecture

The W1700K is a Wi-Fi 7 router: an Airoha AN7581 SoC (four Cortex-A53 cores,
2 GiB DRAM, 10 GbE) with a MediaTek MT7996 radio on PCIe. The MT7996 has three
RF front ends (A-dies): an MT7976 for 2.4 GHz and two MT7977s for 5 and 6 GHz.
This project turns it into a wideband receiver that streams raw 14-bit IQ at up
to 320 Msps to a host over 10 GbE, with a browser spectrum/waterfall and live
receiver controls. The MT7996 runs only our firmware.

## Components

| Where it runs | Component | Role |
| --- | --- | --- |
| AN7581 NAND | U-Boot loader | boots the system FIT from UBI; recovery prompt |
| AN7581 | Linux kernel and root filesystem | minimal musl/BusyBox system; 10 GbE |
| AN7581 | `w1700k_sdr` kernel module | owns the MT7996: firmware download, the DRAM stream ring, the zero-copy UDP export, the firmware's command mailbox |
| AN7581 | `mt7996-*` clients | small static programs the host drives over ssh |
| AN7581 | `services/` on-unit daemons | `w1700k-hubd` (Control Hub + Fleet UI + `/work/captures/` 512 MiB RAM burst recorder + non-blocking `/svc/` & SSRF-safe `/peer/` reverse proxy), `w1700k-netd` (DHCP-client-first + ARP-guarded fallback network supervisor & mDNS/LLMNR responder), `w1700k-meshd` (multi-unit LAN discovery, HMAC-SHA256 pairing, deterministic leader election writing `/run/w1700k-mesh/leader.state`, and RF role partitioning), `w1700k-sdrd` (Wideband SDR launcher), `w1700k-sniffd` (tri-band 802.11 Wi-Fi), `w1700k-sigwatchd` (Wi-Fi + passive EFR32 BLE counter-surveillance), `w1700k-gpsd` (AG3352Q GNSS, WAAS/RTK RTCM3 & L1 RF Jamming SPA), `w1700k-elrsd` (ExpressLRS 2.4 GHz), `w1700k-esbd` (126-ch nRF24/ESB/XN297 + `esb_rc` Bayang/SymaX/Hubsan/CX-10/H8 + `rc_gfsk` FrSky ACCST D8/D16 & FlySky AFHDS 2A + `rc_spektrum` Spektrum DSM2/DSMX CYRF6936 DSSS + `rc_cc2500_ext` Graupner HoTT / Futaba S/T-FHSS / Jeti Duplex EX unified multi-protocol RC engine, dual-gimbal 16-ch HUD SPA & non-blocking `/tmp/w1700k-events.sock` SigWatch fusion), `w1700k-esb-videod` (optional native C11 ESB 4:2:0 JPEG video monitor over `unix:///tmp/esb.sock`), `w1700k-droneidd` (DJI OcuSync DroneID), `w1700k-specd` (on-unit 2.4/5/6 GHz RF Spectrum, Waterfall & Click-and-Listen `AM`/`NBFM`/`WBFM`/`USB`/`LSB`/`CW`/`Sonify` 48 kHz PCM Audio Demodulator on `:57022`), `w1700k-radard` (passive Wi-Fi/OFDM Micro-Doppler Radar & PC1 Vitals/Range SPA on `:57023`), `w1700k-ddcd` (on-unit 1 GbE 4-VFO narrowband DDC & `rtl_tcp` exporter on `:57025`/`:57026–57029`/`:1234`), `w1700k-fpvd` (analog 5.8 GHz 48-ch & 2.4 GHz 16-ch NTSC/PAL FM FPV video receiver with dual-RX diversity, H-sync auto-scanner & MJPEG SPA on `:57030`), optional `w1700k-wfbd` (zero-contention companion to `w1700k-sniffd` `:57012` decoding OpenIPC / WFB-ng 5.8 GHz HD FPV with GF(2^8) RS FEC, optional RFC 7539 ChaCha20-Poly1305 AEAD, RTP/Annex-B H.264/H.265 depacketizer & browser `WebCodecs` GPU WebSocket SPA on `:57031` / `/svc/wfb/`), optional `w1700k-auracastd` (2.4 GHz BLE 5.x Extended Advertising + `BAAS`/`BASE`/`BIGInfo`, opt-in AES-128-CCM `Broadcast_Code` decryption, pure-C LC3+PLC decoder & muted-by-default WebAudio `s16le` PCM SPA on `:57032` / `/svc/auracast/`), optional `w1700k-tapd` (strictly passive `AF_PACKET` L2/L3/L4/TLS network tap with zero TX & zero SDR contention, bounded `/work/captures/tap/` RAM PCAPng ring, and LLDP/CDP/802.1Q/ARP-spoof/DHCP/DNS/mDNS/JA4 SPA on `:57033` / `/svc/tap/`), optional `w1700k-ismd` (wideband 160 Msps 40-ch BLE 1M/2M Adv+Data & 16-ch IEEE 802.15.4 Zigbee/Thread/Matter O-QPSK DSSS sniffer with Dual-LinkType PCAPng `DLT 256`+`DLT 195` TCP `:57035`, `/work/captures/ism/` ring recorder, and passive audit SPA on `:57034` / `/svc/ism/`), and opt-in `--with-tx` `w1700k-txd` (3-band arbitrary-IQ TX SDR + embedded RV32 DSP/WM firmware); all on-unit services are native C11 and share `services/common/` (`radio`, `gps`, `server`, `viterbi`, `aoa`, `kissfft`, `minmea`, plus `web/w1700k_geo.js` offline Canvas geospatial map & GeoJSON/KML/WigleCSV export module inlined into `droneid`, `sigwatch`, `gps`, and `elrs` (Meshtastic 2.4 GHz node map) with 0 B NAND tile storage); see [services.md](services.md), [ag3352.md](ag3352.md), and [tx-sdr.md](tx-sdr.md) |
| AN7581 NPU (opt-in) | `firmware/npu/` + `services/common/src/npu_ddc.{h,c}` | opt-in bare-metal 8-core RV32IMAC fixed-point Q15 DDC coprocessor (`w1700k_npu_ddc.bin`, `< 16 KiB`, 0 FP instructions, 64 B cache-line-aligned lock-free DRAM ring ABI in `include/hw/an7581/npu_ddc_abi.h`, strict compile-time + runtime `0x1e900000..0x1ebfffff` A53 hard-lock guard, and bit-exact CPU Q15 fallback; `&npu` stays disabled in default DTS); see [npu-ddc.md](npu-ddc.md) |
| MT7996 ROM patch | our hooks | firmware loading, the SYSRAM pool layout (1 MiB for capture), a start without MediaTek's DSP image |
| MT7996 DSP cores | our occupancy program | core 0 takes the spectrum of chunks of the stream and keeps account of what is in the air |
| MT7996 WM MCU | our WM | brings the radio up from cold; sets each band's LO, sample rate, filter and capture path on command; runs the stream producer |
| MT7996 WA MCU | our WA | packs its share of chunks to 28 bits per sample pair |
| Host (x86 Linux) | `w1700k` | load, configure, stream, RF control: commands to our firmware |
| Host | `w1700k-stream` | receives the export; serves the IQ stream to every consumer through shared memory, unpacked, gap-tagged, optionally corrected for the decimation's roll-off or digitally shifted & decimated (`--decimate 1..32`, `--offset-hz`); checks the export's integrity |
| Host | `w1700k-spectrum` | FFT and web UI over the served stream; drives the unit through `w1700k serve` |
| Host | `sdr-recv` | records the served stream to raw `ci16` + JSON or GPS-tagged SigMF v1.x (`.sigmf-data` + `.sigmf-meta`) |
| Host | `libw1700kSupport.so` | the SoapySDR module (`host/soapy`): the served stream and the controller as a SoapySDR device |
| Host (dev/CI) | `tools/dev_sandbox.py` | hardware-free local multi-service dev sandbox (0 B NAND): launches real host-built `w1700k-hubd`, `w1700k-radard --demo`, `w1700k-ddcd --synth-tone-hz`, `w1700k-meshd` (1–4 nodes), `w1700k-sigwatchd`, `w1700k-esb-videod`, and `w1700k-gpsd` on loopback (`127.0.0.1`) with synthetic 802.11/BLE/ESB/GNSS feeds, single-radio mock wrappers, and `--smoke` CI checks |
| Host (authorized lab, 0 B SDR rootfs) | `tools/lab_compliance.py` & `platform/lab-ap/` | opt-in host-side shielded-lab RF compliance suite (`T3-10`): generates & verifies FCC Part 15.407 / ETSI EN 301 893 DFS radar (incl. LFM chirp & staggered PRI) and CW/OFDM/AWGN adjacent-channel blocker IQ + SigMF v1.2 waveforms for `--with-tx` with fail-closed `--i-confirm-shielded-chamber` + `>= 30 dB` attenuation interlocks, plus a completely separate dual-boot/RAM-boot `mt76`/`hostapd` lab AP recipe (`platform/lab-ap/`, 0 B impact on default blob-free SDR rootfs) |

## Bring-up

The host downloads our ROM patch, WM and WA, writes the unit's calibration
EEPROM into our WM, and sends commands; our WM does the rest:

1. **BRINGUP**, from a cold radio: what MediaTek's ROM patch does at download
   (XO, pin mux, the CONN AFE calibration pulse per band, the A-die TOP init
   by chip ID, pads and CONN switch, the A-dies' eFuse trims); the UMAC pool
   layout; the common and per-band PHY initialisation; on each A-die the RF
   init tables, the resistor calibration and the RC filter calibration; the
   FEM outputs and the crystal trim.
2. **FILTER** and **SETUP** per band: the analog filter, then everything
   MediaTek's receive-only channel set wrote, computed from the band's LO (Hz)
   and bandwidth class (the sample rate) alone (per-frequency-group A-die
   tables, PHY tables, RX front end, the D-die RX setup, the RX gain offsets),
   the synthesizer by the TUNE program, then the RX DC-offset calibration at
   that LO and filter. No channel numbers anywhere.
3. **CAPTURE** per band: the capture path (DFE capture mux, trigger block,
   clocks) and the MAC receive enable; **SELECT** points the capture engine at
   the band to stream.

About 2 s from a cold radio. Every procedure is MediaTek's, decoded against a
trace of every register access of MediaTek's firmware on a power-cycled unit,
reduced to what reception needs, and written from the register headers
(`include/hw/`). The transmit calibrations, TX power control and the TTG IQ
calibration (whose filters sit after the capture tap) are left out; the MAC's
transmit path stays disabled.

## Data path

```
 A-die (LNA, mixer, LO, analog filter)
   │ analog IQ
 MT7996 PHY ── DFE / lane mux ── ICAP0 capture engine
   │ 16-byte beats, 14-bit I/Q, ring over 1 MiB of the SYSRAM pool
 WM producer: follows the capture pointer (ICAPCR9), publishes 8 KiB chunks
   │ (WM and WA pack half the chunks to 7 KiB each: 28 bits per I/Q pair)
 MCU DMA TX0 ──PCIe──▶ host WFDMA0 RX0 (1536 descriptors)
   │
 AN7581 DRAM: one 1 GiB ring of 131,072 × 8 KiB slices, written by DMA,
   │          mapped read-only into userspace, never copied
 kernel export: one UDP datagram per slice, pages attached (zero copy),
   │            sent on the 10 GbE port at line rate
 host: w1700k-stream (8 receive threads → reorder ring → workers: unpack,
   │    optional correction) → shared ring of complex int16
   └──→ consumers: w1700k-spectrum (FFT workers → browser), sdr-recv, SoapySDR programs (host/soapy), …
```

Rates. The sample rate is twice the radio's bandwidth class (20, 40, 80 or
160 MHz): 40 to 320 Msps on every band; at 160 MHz the radio gives two 320 Msps
paths, and the stream carries one. Each class's decimation rolls off past about
60 % of Nyquist (-19 dB at 94 %), signal and noise alike, so the edges lose
level, not SNR. Band 2 also has the 320 MHz class: one 640 Msps path on its own
IP's wide datapath, of which the capture keeps every other sample ("640/2",
320 Msps): flat to about ±155 MHz, but signals 160–320 MHz from the LO fold in
at -2 to -32 dB. The other bands have no wide datapath (each A-die is wired to
its band) and deliver no data at that class; band 2 tunes 4.7–7.6 GHz, so 640/2
covers band 1's range too. Band 0 above 40 MHz is our set-up, MediaTek's 2.4 GHz tables ending there. The
LO and the analog filter are set apart from the rate, on every band.

Throughput. 320 Msps × 32 bits is 1.28 GB/s from the radio. One 10 GbE link
carries about 1.24 GB/s of payload, so half of the chunks are packed on the
MT7996 (8 KiB → 7 KiB), which puts the link at about 97 %. The 1 GiB ring
absorbs short stalls (about 0.8 s at full rate).

Slower links. The packing follows the speed the unit's port negotiates. Every
chunk packed carries 160 Msps on 5 Gbit/s, lossless and still zero-copy. Below
what the lossless packings fit, samples are requantised to fewer bits, and
where that happens is set by what each part can do: the SoC's memory bus
carries about 1.0 GB/s of reads beside the capture, so up to 160 Msps the SoC
reduces the stream alone (two threads of `mt7996-stream`, NEON, each on a CPU
of its own, sending through sockets); at 320 Msps neither the SoC nor the
radio's two cores can touch every sample, so the radio reduces 10 of every 16
chunks itself (they still leave zero-copy) and the SoC the 6 between: 14 bits
per sample pair, 4.6 Gbit/s, on a 5 Gbit/s link. The host puts both back as
14-bit samples in one stream; see the top-level README's table.

## Control path

The host talks to our WM through words in its mailbox page in patch SRAM,
which the driver writes and reads (`W1700K_SDR_CTL`); during a stream the
driver's pump performs them between sweeps. Two mechanisms share it:

- **Radio commands** (BRINGUP, SETUP, RATE, DCOC, CAPTURE, SELECT, STREAM) in our WM's
  status block, each acknowledged with a result, the first hardware failure
  and its duration. A STREAM command runs the producer and is acknowledged
  when the stream ends.
- **RF commands** in the control mailbox: tune, gain, filter, RC trim, status,
  lock state and band switch. Our WM builds each command's register program
  and its interpreter runs it in slices between stream chunks (or at once
  without a stream), never waiting inside a slice, so a retune does not stall
  a 320 Msps stream. Each program is stamped with the chunk numbers at which
  it started and finished, so samples after a change can be selected exactly.

What is controllable mid-stream: the LO of each A-die (any Hz it locks at,
found per unit at load; on its 2.98 Hz or 11.9–14.3 Hz grid), AGC on/off,
manual LNA and LPF gain, the analog filter bandwidth (20–320 MHz) and its RC
trim, and the captured band. Every band is set up at load, so switching bands
is one write of the capture engine's source field (ICAPCR8); the stream's rate
follows the band. A new sample rate is a RATE between streams.

The same mailbox also takes raw register programs (MMIO and A-die SPI) for
development and register discovery; regular operation uses only commands.

## On-unit service coexistence

Because the MT7996 has a single capture DMA ring, radio-owning services (`sniffer`, `elrs`, `esb`, `droneid`, `spectrum`, `radar`, `ddc`, `fpv`, `wfb`, `auracast`, `ism`, `sdr`, opt-in `--with-tx` `tx`, or host `w1700k load`) are mutually exclusive and record ownership in `/tmp/w1700k-state.json`. For unattended multi-protocol sweeps within that single-radio constraint, `w1700k-hubd` includes a non-blocking **Patrol Mode** mission scheduler (`services/hub/src/patrol.{h,c}`, `T1-08`) that time-slices allowlisted receive-only radio services (never `tx`) using Hub's async script runner, automatically extends dwell on live targets/alerts (sticky dwell), gracefully skips uninstalled `PKG-01` services, and yields immediately on manual `/api/action` overrides. `w1700k-netd` (networking + flexible `EXPORT2_ROLE`/`LAN4_ROLE` modes `auto`/`off`/`mgmt`/`export`/`aux`/`bridge`/`tap_passive` with graceful `CONFIG_BRIDGE` fallback + L2-silent mDNS/LLMNR guards), `w1700k-meshd` (default `MESH_TRUST=open` multi-transport LAN discovery — per-interface multicast + subnet directed broadcast + `255.255.255.255` limited broadcast via `IP_PKTINFO`, plus `CONFIG_IP_MULTICAST=y` kernel support and BusyBox `brd +` broadcast routes — auto-linking siblings across disconnected, private DHCP, and local interface subnets, opt-in HMAC-SHA256 PSK mode via Hub/config selector `POST /api/mesh/trust`, deterministic leader election, and RF role partitioning; boot path strictly honors the zero-boot-NAND invariant — never calling `durable-run`/`ubiattach`, with explicit post-boot `w1700k-mesh save-key` / `w1700k-mesh load-key` for `/durable/w1700k/mesh.key`), `w1700k-hubd` (Control Hub + Patrol Mode + 60 s red/blue LED Identify `/api/identify` via `/run/w1700k-led/identify` polled by `w1700k-led` + opt-in bearer-authenticated TCP `:7703` RF control socket `ctld.{h,c}` + single-origin reverse proxy + all-interfaces sysfs/IPv4/active-role NIC inventory via `net_info.{h,c}`), and `w1700k-gpsd` (`gpsview`, `/dev/ttyS2` only) never claim the `/dev/w1700k-sdr` capture DMA ring (`w1700k-hubd` never opens `/dev/w1700k-sdr` at all unless opt-in `ctld` is enabled, in which case it opens `/dev/w1700k-sdr` transiently per authenticated `W1700K_SDR_CTL` ioctl and closes it immediately), so all four stay available alongside any radio service. All user-space service wrappers default to `0.0.0.0` wildcard binds so units remain reachable across DHCP LAN leases, direct-attached fallback subnets (`10.77.0.1`, `192.168.1.1`), and zero-DNS `w1700k.local` / `w1700k` hostnames (claimed exclusively by the elected cluster leader via `/run/w1700k-mesh/leader.state`). `w1700k-sigwatchd` attaches as a local companion to `w1700k-sniffd` (`TCP 127.0.0.1:57012`) plus passive EFR32 BLE (`/dev/ttyS1`), runs the **Live Tri-Band Wi-Fi Airspace Explorer** (`airspace.{h,c}`, `GET /api/airspace`: 2.4/5/6 GHz channel heatmap, Probe/SSID ticker, and `ToDS`/`FromDS` Client ↔ AP traffic graph with zero radio contention), the **Live BLE Neighborhood IoT & Environmental Sensor Wall** (`ble_sensors.{h,c}`, `GET /api/sensors`: passive BTHome v2, RuuviTag RAWv2/v1, Govee, Xiaomi ATC1441/PVVX, and BLE TPMS decoder with zero MT7996 contention), alongside a 100% passive Wi-Fi security posture & spoofed-MAC Evil-Twin auditor (`audit.c`, optionally fusing local passive `w1700k-esbd` HID/MouseJack status from `/run/w1700k-esb/status.json`), and optionally reads Band-0 WF4 DFS/RDD radar pulse descriptors from the WM's lock-free patch-SRAM mailbox/ring (`0x0090b580` / ring `0x0090b5c0`, [`firmware/radio/rdd_mon.c`](../firmware/radio/rdd_mon.c)) via `W1700K_SDR_CTL` (which the kernel stream pump services between capture sweeps without claiming the DMA ring or interfering with `CTL_BASE`). `w1700k-esb-videod` attaches as a local companion to `w1700k-esbd` over `unix:///tmp/esb.sock` (or leader-merged `unix:///tmp/esb-mesh.sock` when 2+ mesh units partition ESB across sub-bands), without opening `/dev/w1700k-sdr`. Inside `w1700k-meshd`, modular pure-C11 coordination and precision-geolocation engines (`partition.{h,c}`, `federate.{h,c}`, `trilat.{h,c}`, `coord.{h,c}`, `geoloc.{h,c}`, `tdoa.{h,c}`, `T3-02`/`T3-03`) add deterministic same-role sub-band partitioning, 120 ms ESB packet dedup + DLT_USER0 PCAP relay, 500 ms federated track dedup + damped Gauss-Newton 2D RSSI trilateration (`>= 3` anchors), coherent 2-ch AoA cross-bearing triangulation with `2^N` 180° mirror resolution, stock-HW Ambient Common-Beacon `GCC-PHAT` IQ TDOA (clock-free zero-1PPS/PTP hyperbolic geolocation), multi-node RTK Base→Rover (`:57020`) coordination, follower-first Rolling Fleet OTA planning (`tools/fleet_ota.py`), stitched tri-band spectrum merging, Sentry→Tracker Cue-and-Track handoffs, and sustained `> 85 °C` / disconnect failover with zero libm bloat and zero boot-time NAND writes. Inside `w1700k-specd` (`:57022`), both the **Click-and-Listen Waterfall Audio Demodulator** (`audio_demod.{h,c}`, `T2-03`) and the **2.4 & 5.8 GHz Wireless Audio / Lavalier RF Coordinator** Production Mode (`micmon.{h,c}`, `T2-20`, `GET`/`POST /api/micmon`) tap the existing ICAP0 sweep pipeline with zero extra daemons, zero radio contention, and 0% CPU overhead when disabled. Similarly, the **Encrypted Digital FPV & Modern SX1280 RC RF Link Classifier** (`T2-16`) integrates as modular C11 libraries directly inside `w1700k-droneidd` (`fpv_links.{h,c}`, `GET /api/links` + SSE `rf_links`, 5.8/2.4 GHz DJI O3/O4, Walksnail, HDZero, and Analog FPV fingerprinting) and `w1700k-elrsd` (`rc_classifier.{h,c}`, `GET /api/links`, 2.4 GHz TBS Tracer, ImmersionRC Ghost, FrSky ACCESS/Twin, and FlySky AFHDS 3 hop-cadence fingerprinting), reusing `services/common/src/aoa.{h,c}` with zero new daemons and zero boot-time NAND writes. See [services.md](services.md).

### Declarative package management & SquashFS budgeting

The root filesystem UBI volume (`ubi0_3`) is capped at **7,618,560 bytes (7.27 MiB)**, and automatic transactional OTA rollback on W25N04LV (256 KiB-block) NAND units requires keeping `rootfs.squashfs` under **~5.5 MiB (`5,500,000 B`)** so `/durable` can hold two copies. [`services/manifest.json`](../services/manifest.json) and [`tools/pkg_manager.py`](../tools/pkg_manager.py) declare all 21 implemented packages (`base`, `hub`, `netd`, `mesh`, `sdr`, `sniffer`, `sigwatch`, `gps`, `elrs`, `esb`, `esb-video`, `droneid`, `spectrum`, `radar`, `ddcd`, `fpvd`, `wfb`, `auracast`, `tap`, `ism`, and opt-in `tx`) along with each package's status, dependencies, radio ownership, unit binaries, overlay scripts/configs, `/etc/inittab` entries, and compressed SquashFS byte budget. Both `build.py` and `tools/sandbox_deploy.py` accept `--profile`, `--packages`, and `--exclude-packages` (and `--prune-unselected` when repacking) to build tailored images while stamping `/etc/w1700k/packages.json` and enforcing hardcoded anti-brick protection for core OS, Dropbear SSH, `authorized_keys`, `network.conf`, `system-update`, firmware, `w1700k-netd`, and `w1700k-hubd`.

## Firmware

The MT7996's three processor types (WM, WA, DSP) are RISC-V. The ROM
authenticates neither the patch's hook table nor, behind our CRC hook, the RAM
images, so our code runs from the patch onward. See
[platform-and-firmware.md](platform-and-firmware.md#5-mt7996-risc-v-firmware-firmware).

## Hardware reference

`include/hw/` documents every register the project knows as C headers; our
firmware reaches registers only by these names. See
[platform-and-firmware.md](platform-and-firmware.md#6-hardware-register-reference-includehw).
